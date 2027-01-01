# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import errno
import fcntl
import io
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime
from functools import partial
from pathlib import Path
from unittest.mock import Mock, call, patch

import ramcleaner.cli as cli_module
import ramcleaner.detect as detect_module
from ramcleaner.actions import StopResult, stop_finding
from ramcleaner.cli import main
from ramcleaner.config import Config
from ramcleaner.detect import Finding, format_size
from ramcleaner.procscan import Proc, scan_processes
from ramcleaner.watch import load_ignored
from tests.fakeproc import build_tree, exe_id, fixture_user, write_proc


class CleanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_STATE_HOME": str(self.root / "state"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

        self.proc_root, self.cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 100 * 1024,
                    "start_ticks": 100,
                }
                for pid in range(10, 15)
            ],
        )

    def test_non_tty_exits_2_without_scanning(self) -> None:
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=False),
            patch("ramcleaner.cli.load_config") as load,
            patch("ramcleaner.cli.scan_processes") as scan,
            redirect_stderr(stderr),
        ):
            rc = main(self._clean_argv())
        self.assertEqual(rc, 2)
        self.assertEqual(
            stderr.getvalue(),
            "clean needs an interactive terminal; ramcleaner watch sends notifications\n",
        )
        load.assert_not_called()
        scan.assert_not_called()

    def test_root_identity_refuses_clean_and_watch_without_scanning(self) -> None:
        for command in ("clean", "watch"):
            for uid, euid in ((0, 0), (0, 1000), (1000, 0)):
                with self.subTest(command=command, uid=uid, euid=euid):
                    stderr = io.StringIO()
                    with (
                        patch("ramcleaner.cli.os.getuid", return_value=uid),
                        patch("ramcleaner.cli.os.geteuid", return_value=euid),
                        patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                        patch("ramcleaner.cli.load_config") as load,
                        patch("ramcleaner.cli.scan_processes") as scan,
                        redirect_stderr(stderr),
                    ):
                        rc = main([command, "--interval", "0"])
                    self.assertEqual(rc, 2)
                    self.assertEqual(
                        stderr.getvalue(),
                        f"{command} stops your own processes; run it as your user, not root\n",
                    )
                    load.assert_not_called()
                    scan.assert_not_called()

    def test_root_identity_still_allows_report(self) -> None:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.os.getuid", return_value=0),
            patch("ramcleaner.cli.os.geteuid", return_value=0),
            redirect_stdout(stdout),
        ):
            rc = main(
                [
                    "report",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("RAM = anonymous memory", stdout.getvalue())

    def test_no_findings_prints_none_and_exits_0(self) -> None:
        empty_proc, empty_cg = build_tree(self.root / "empty", [])
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input") as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(empty_proc),
                    "--cgroup-root",
                    str(empty_cg),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "Findings: none")
        mock_input.assert_not_called()
        mock_stop.assert_not_called()

    def test_clean_rescans_cpu_activity_before_offering_to_stop(self) -> None:
        def gain_cpu(_interval: float) -> None:
            for pid in range(10, 15):
                write_proc(self.proc_root, {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 100 * 1024,
                    "start_ticks": 100,
                    "cpu_ticks": 100,
                })

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.time.sleep", side_effect=gain_cpu) as sleep,
            patch("builtins.input", return_value="n") as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(["clean", "--interval", "0.25", "--proc-root", str(self.proc_root),
                       "--cgroup-root", str(self.cgroup_root)])
        self.assertEqual(rc, 0)
        sleep.assert_called_once_with(0.25)
        self.assertEqual(stdout.getvalue().strip(), "Findings: none")
        mock_input.assert_not_called()
        mock_stop.assert_not_called()

    def test_approve_stops_finding_and_prints_summary(self) -> None:
        config_path = self.root / "config" / "ramcleaner" / "config.toml"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("term_timeout = 7\n", encoding="utf-8")
        for answer, force in (("y", False), ("YES", True)):
            with self.subTest(answer=answer, force=force):
                stdout = io.StringIO()
                fake_result = StopResult(
                    finding_key="idle-clones",
                    method="SIGTERM+SIGKILL" if force else "SIGTERM",
                    stopped=(10, 11, 12, 13),
                    still_alive=(),
                    skipped=((14, "pid reused"),),
                )
                argv = [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
                if force:
                    argv.append("--force")
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("builtins.input", return_value=answer) as mock_input,
                    patch("ramcleaner.cli.stop_finding", return_value=fake_result) as mock_stop,
                    redirect_stdout(stdout),
                ):
                    rc = main(argv)
                self.assertEqual(rc, 0)
                mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
                self.assertEqual(mock_stop.call_count, 1)
                self.assertEqual(mock_stop.call_args.args[1].term_timeout, 7)
                self.assertEqual(mock_stop.call_args.kwargs["force"], force)
                self.assertEqual(mock_stop.call_args.kwargs["proc_root"], str(self.proc_root))
                output = stdout.getvalue()
                self.assertIn("idle-clones", output)
                self.assertIn(fake_result.method, output)
                self.assertIn("10, 11, 12, 13", output)
                self.assertIn("14 (pid reused)", output)

    def test_rule_scope_precedes_approval(self) -> None:
        command = "codex app-server daemon stop"
        config = Config(stop_rules=(("context-mode/start", command),))
        stdout = io.StringIO()

        def approve(prompt: str) -> str:
            self.assertEqual(prompt, "Stop it? [y/N/d/h/?] ")
            self.assertIn(command, stdout.getvalue())
            self.assertIn("beyond the selected PIDs", stdout.getvalue())
            return "y"

        result = StopResult("idle-clones", f"rule: {command}", (10,), (), ())
        with (
            patch("ramcleaner.cli.load_config", return_value=config),
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=approve) as mock_input,
            patch("ramcleaner.cli.stop_finding", return_value=result) as stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main(self._clean_argv()), 0)
        mock_input.assert_called_once()
        stop.assert_called_once()

    def test_clean_shows_each_pane_pids_before_approval(self) -> None:
        panes = ((4100, 4101, 4102, 4103), (5100, 5101, 5102, 5103))
        self.proc_root, self.cgroup_root = build_tree(
            self.root / "panes",
            [
                {
                    "pid": pid,
                    "tty_nr": tty_nr,
                    "comm": "worker",
                    "cmdline": ("worker",),
                    "cgroup": "/app.slice/tmux.service",
                    "rss_kb": 256 * 1024,
                }
                for tty_nr, pids in enumerate(panes, start=34817)
                for pid in pids
            ],
        )
        stdout = io.StringIO()
        answers = iter(("n", "y"))
        shown_pids: list[tuple[int, ...]] = []

        def answer(_prompt: str) -> str:
            # The finding line may be followed by an `also in tmux.service:` peer line.
            line = [text for text in stdout.getvalue().splitlines() if "  PIDs: " in text][-1]
            summary, _, targets = line.partition("  PIDs: ")
            self.assertIn("tmux  4 pids", summary)
            self.assertTrue(targets, line)
            shown_pids.append(tuple(map(int, targets.split(", "))))
            return next(answers)

        result = StopResult("idle-clones", "SIGTERM", (), (), ())
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=answer),
            patch("ramcleaner.cli.stop_finding", return_value=result) as stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main(self._clean_argv()), 0)
        self.assertCountEqual(shown_pids, panes)
        stop.assert_called_once()
        self.assertEqual(stop.call_args.args[0].pids, shown_pids[1])

    def test_approve_second_finding_stops_only_that_finding(self) -> None:
        first = Finding("first", "idle-clones", "first owner", (10,), 1024, 0, "idle")
        second = Finding("second", "idle-clones", "second owner", (11,), 1024, 0, "idle")
        third = Finding("third", "idle-clones", "third owner", (12,), 1024, 0, "idle")
        result = StopResult(
            finding_key=second.key,
            method="SIGTERM",
            stopped=second.pids,
            still_alive=(),
            skipped=(),
        )
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[first, second, third]),
            patch("builtins.input", side_effect=["n", "y", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding", return_value=result) as mock_stop,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 3)
        self.assertEqual(mock_stop.call_count, 1)
        self.assertIs(mock_stop.call_args.args[0], second)

    def test_history_note_follows_prompts_when_findings_exist(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        stderr_at_prompts: list[str] = []

        def decline(_prompt: str) -> str:
            stderr_at_prompts.append(stderr.getvalue())
            return "n"

        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=decline) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
        self.assertNotIn("Note:", stderr_at_prompts[0])
        mock_stop.assert_not_called()
        self.assertIn("idle-clones", stdout.getvalue())
        self.assertIn("Note: 0 of 4 watch scans", stderr.getvalue())

    def test_decline_or_eof_does_not_stop(self) -> None:
        for side_effect in (
            ["n"],
            [""],
            ["no"],
            ["maybe"],
            ["ok"],
            ["yy"],
            ["1"],
            EOFError,
        ):
            with self.subTest(side_effect=side_effect):
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("builtins.input", side_effect=side_effect),
                    patch("ramcleaner.cli.stop_finding") as mock_stop,
                    redirect_stdout(stdout),
                ):
                    rc = main(
                        [
                            "clean",
                            "--interval",
                            "0",
                            "--proc-root",
                            str(self.proc_root),
                            "--cgroup-root",
                            str(self.cgroup_root),
                        ]
                    )
                self.assertEqual(rc, 0)
                mock_stop.assert_not_called()

    def test_ctrl_c_at_prompt_exits_130_without_traceback(self) -> None:
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=KeyboardInterrupt),
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(io.StringIO()),
            redirect_stderr(stderr),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 130)
        self.assertTrue(stderr.getvalue().endswith("\n"))
        self.assertNotIn("Traceback", stderr.getvalue())
        mock_stop.assert_not_called()

    def test_survivors_exit_1(self) -> None:
        stdout = io.StringIO()
        fake_result = StopResult(
            finding_key="idle-clones",
            method="SIGTERM",
            stopped=(10, 11, 12),
            still_alive=(13, 14),
            skipped=(),
        )
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", return_value="y"),
            patch("ramcleaner.cli.stop_finding", return_value=fake_result) as mock_stop,
            redirect_stdout(stdout),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 1)
        mock_stop.assert_called_once()
        self.assertIn("Still running: 13, 14.", stdout.getvalue())

    def test_partial_stop_checks_survivors_against_both_clone_limits(self) -> None:
        # Four survivors hold 1600 MiB including swap. All five originally held 2000 MiB.
        result = StopResult("idle-clones", "SIGTERM", (10,), (11, 12, 13, 14), ())
        command = ("bun", "/opt/context-mode/start.mjs")
        explanation = "The copies that remain are too few or too small for ramcleaner clean to find them again."
        for config in (
            Config(min_clones=5),
            Config(min_group_mb=1601),
            Config(idle_group_limits=((command, 1601), (("bun",), 1024))),
        ):
            with (
                self.subTest(config=config),
                patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                patch("ramcleaner.cli.load_config", return_value=config),
                patch("builtins.input", return_value="y"),
                patch("ramcleaner.cli.stop_finding", return_value=result),
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(self._clean_argv()), 1)
                self.assertIn("Still running: 11, 12, 13, 14.", out.getvalue())
                self.assertIn(explanation, out.getvalue())
                self.assertNotIn("--force", out.getvalue())
                self.assertNotIn("SIGKILL", out.getvalue())

    def test_surviving_sigterm_names_force(self) -> None:
        hint = "To send SIGKILL, run ramcleaner clean --force in a terminal."
        config = Config(min_group_mb=1900, idle_group_limits=((("bun",), 1600),))
        for force in (False, True):
            with self.subTest(force=force):
                result = StopResult("idle-clones", "SIGTERM", (10,), (11, 12, 13, 14), ())
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.load_config", return_value=config),
                    patch("builtins.input", side_effect=["y"]),
                    patch("ramcleaner.cli.stop_finding", return_value=result) as mock_stop,
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(self._clean_argv() + (["--force"] if force else []))
                self.assertEqual(rc, 1)
                mock_stop.assert_called_once()
                lines = stdout.getvalue().splitlines()
                if force:
                    self.assertNotIn(hint, stdout.getvalue())
                else:
                    self.assertEqual(lines[-1], hint)
                    self.assertIn("Still running: 11, 12, 13, 14.", lines[-2])

    def test_stop_waiting_for_busy_lock_prints_notice(self) -> None:
        notice = (
            "waiting for another ramcleaner run to finish (a watch waits until its "
            "notifications are answered or closed; Ctrl-C quits)"
        )
        finding = Finding("codex", "idle-clones", "codex owner", (10,), 1024, 0, "idle")
        lock = self.root / "state" / "ramcleaner" / "watch.lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        self.enterContext(patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}))
        real_flock = fcntl.flock
        for busy in (True, False):
            with self.subTest(busy=busy):
                stdout = io.StringIO()
                with lock.open("a") as hold:
                    if busy:
                        real_flock(hold.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

                    def release_then_wait(fd, operation, hold=hold):
                        if not operation & fcntl.LOCK_NB and not hold.closed:
                            # Stand in for the other run finishing while clean waits.
                            real_flock(hold.fileno(), fcntl.LOCK_UN)
                        return real_flock(fd, operation)

                    def record_stop(stopped_finding, *args, **kwargs):
                        return StopResult(stopped_finding.key, "SIGTERM", (10,), (), ())

                    with (
                        patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                        patch("ramcleaner.cli.detect", return_value=[finding]),
                        patch("builtins.input", return_value="y"),
                        patch("ramcleaner.cli.stop_finding", side_effect=record_stop) as stop,
                        patch("ramcleaner.actions.fcntl.flock", release_then_wait),
                        redirect_stdout(stdout),
                        redirect_stderr(io.StringIO()),
                    ):
                        rc = main(self._clean_argv())
                self.assertEqual(rc, 0)
                stop.assert_called_once()
                lines = stdout.getvalue().splitlines()
                summary = next(i for i, line in enumerate(lines) if "Method: SIGTERM" in line)
                if busy:
                    self.assertEqual(lines.count(notice), 1)
                    self.assertLess(lines.index(notice), summary)
                else:
                    self.assertNotIn(notice, lines)

    def test_stop_waiting_for_both_locks_prints_notice_once(self) -> None:
        notice = (
            "waiting for another ramcleaner run to finish (a watch waits until its "
            "notifications are answered or closed; Ctrl-C quits)"
        )
        finding = Finding("codex", "idle-clones", "codex owner", (10,), 1024, 0, "idle")
        lock = self.root / "state" / "ramcleaner" / "watch.lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        runtime = self.root / "run"
        runtime.mkdir(mode=0o700)
        (runtime / "ramcleaner").mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime)}))
        real_flock = fcntl.flock
        state_fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, state_fd)
        session_fd = os.open(runtime / "ramcleaner", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, session_fd)
        for busy in ((state_fd, session_fd), (session_fd,)):
            with self.subTest(busy="both" if len(busy) == 2 else "session only"):
                held = set(busy)
                for fd in held:
                    real_flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

                def release_then_wait(fd, operation, held=held):
                    # Each blocking wait stands in for one other run finishing.
                    if not operation & fcntl.LOCK_NB and held:
                        real_flock(held.pop(), fcntl.LOCK_UN)
                    return real_flock(fd, operation)

                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.detect", return_value=[finding]),
                    patch("builtins.input", return_value="y"),
                    patch(
                        "ramcleaner.cli.stop_finding",
                        return_value=StopResult(finding.key, "SIGTERM", (10,), (), ()),
                    ),
                    patch("ramcleaner.actions.fcntl.flock", release_then_wait),
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(self._clean_argv())
                self.assertEqual(rc, 0)
                self.assertEqual(held, set())
                self.assertEqual(stdout.getvalue().splitlines().count(notice), 1)

    def test_rule_follow_up_stop_also_announces_lock_waits(self) -> None:
        finding = Finding("codex", "idle-clones", "codex owner", (10, 11), 2 * 1024, 0, "idle")
        results = [
            StopResult(finding.key, "rule: codex stop", (), (10, 11), ()),
            StopResult(finding.key, "SIGTERM", (10, 11), (), ()),
        ]
        waits: list[object] = []

        def approved(stop, stopped_finding, config, **options):
            waits.append(options.get("on_wait"))
            return results[len(waits) - 1]

        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[finding]),
            patch("builtins.input", side_effect=["y", "y"]),
            patch("ramcleaner.cli.run_approved_stop", side_effect=approved),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv())
        self.assertEqual(rc, 0)
        self.assertEqual(len(waits), 2)
        self.assertTrue(all(callable(wait) for wait in waits), waits)

    def _clean_argv(self) -> list[str]:
        return [
            "clean",
            "--interval",
            "0",
            "--proc-root",
            str(self.proc_root),
            "--cgroup-root",
            str(self.cgroup_root),
        ]

    def test_pidfd_exhaustion_fails_cleanup(self) -> None:
        exhausted = OSError(errno.EMFILE, "Too many open files")
        for error, expected_rc, detail in (
            (exhausted, 1, f"Errors: 10 (pidfd unavailable: {exhausted})"),
            (ProcessLookupError(), 0, "Skipped: 10 (gone)"),
        ):
            with self.subTest(error=error):
                stopper = partial(
                    stop_finding, pidfd_open=Mock(side_effect=error),
                    send_signal=Mock(), close=Mock(), run=Mock(),
                )
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("builtins.input", return_value="y"),
                    patch("ramcleaner.cli.stop_finding", stopper),
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(self._clean_argv())
                self.assertEqual(rc, expected_rc)
                self.assertIn(detail, stdout.getvalue())

    def test_stop_rule_cannot_read_clean_answers(self) -> None:
        config = Config(stop_rules=(("bun", "fixture-stop"),), term_timeout=0)
        runner = Mock(return_value=subprocess.CompletedProcess(["fixture-stop"], 0))
        stopper = partial(
            stop_finding, pidfd_open=lambda pid: pid, pidfd_ready=lambda fd: False,
            send_signal=Mock(side_effect=AssertionError("unexpected signal")), close=Mock(),
            run=runner,
        )
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.load_config", return_value=config),
            patch("builtins.input", side_effect=["y", "n"]) as answers,
            patch("ramcleaner.cli.stop_finding", stopper),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main(self._clean_argv()), 1)
        self.assertEqual(answers.call_count, 2)
        runner.assert_called_once_with(
            ["fixture-stop"], stdin=subprocess.DEVNULL, check=False, timeout=60,
        )

    def test_rule_follow_up_still_targets_awake_or_shrunken_survivors(self) -> None:
        config = Config(stop_rules=(("bun", "fixture-stop"),), term_timeout=0, min_growth_mb=128)
        worker = {"pid": 14, "comm": "bun", "cmdline": ("bun", "/opt/context-mode/start.mjs")}
        history = self.root / "history.json"
        history.write_text(json.dumps([
            {"time": time.time() - 400 + index * 100, "boot_id": "boot-fixture",
             "procs": {"14:100": size * 1024}, "exe_ids": {"14:100": exe_id(self.proc_root, 14)},
             "zombies": []}
            for index, size in enumerate((100, 200, 300, 400))
        ]), encoding="utf-8")

        def run_rule(argv, **kwargs):
            write_proc(self.proc_root, {**worker, "state": "R", "cpu_ticks": 1, "rss_kb": 1024})
            return subprocess.CompletedProcess(argv, 0)

        for rule in ("idle-clones", "growth"):
            with self.subTest(rule=rule):
                write_proc(self.proc_root, {**worker, "rss_kb": 400 * 1024})
                runner = Mock(side_effect=run_rule)
                send = Mock()
                stopper = partial(
                    stop_finding, pidfd_open=lambda pid: pid,
                    pidfd_ready=lambda fd, runner=runner: runner.called and fd != 14,
                    send_signal=send, close=Mock(), run=runner,
                )
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.load_config", return_value=config),
                    patch("builtins.input", side_effect=["y", "y"]),
                    patch("ramcleaner.cli.stop_finding", stopper),
                    redirect_stdout(io.StringIO()) as out,
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main([*self._clean_argv(), "--rule", rule, "--history-file", str(history)])
                runner.assert_called_once()
                self.assertEqual(rc, 1, out.getvalue())
                send.assert_called_once_with(14, signal.SIGTERM)
                self.assertIn("Method: SIGTERM. Still running: 14.", out.getvalue())
                self.assertEqual("too few or too small" in out.getvalue(), rule == "idle-clones")

    def test_rule_follow_up_and_later_finding_preserve_stop_error(self) -> None:
        first = Finding("first", "idle-clones", "first owner", (10, 11), 1024, 0, "idle")
        second = Finding("second", "idle-clones", "second owner", (12,), 1024, 0, "idle")
        rule_result = StopResult(
            first.key, "rule: app stop", (), (11,), (), errors=((10, "pidfd unavailable"),),
        )
        results = iter((
            rule_result,
            StopResult(first.key, "SIGTERM", (11,), (), ()),
            StopResult(second.key, "SIGTERM", (12,), (), ()),
        ))
        lock = self.root / "state" / "ramcleaner" / "watch.lock"

        def approve(prompt: str) -> str:
            if prompt.startswith("Send "):
                with lock.open() as probe:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return "y"

        def stop_while_locked(*args, **kwargs):
            with lock.open() as probe, self.assertRaises(BlockingIOError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return next(results)

        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[first, second]),
            patch("builtins.input", side_effect=approve),
            patch("ramcleaner.cli.stop_finding", side_effect=stop_while_locked) as stop,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv())
        self.assertEqual(rc, 1)
        attempted = [invocation.args[0].pids for invocation in stop.call_args_list]
        self.assertEqual(attempted, [(10, 11), (11,), (12,)])

    def test_rule_survivors_and_yes_send_sigterm_follow_up_to_survivors_only(self) -> None:
        procs = scan_processes(self.proc_root)
        finding = Finding(
            "codex", "zombie", "codex owner", (10, 11, 12), 3 * 1024, 0, "unreaped children",
            procs=(procs[10], procs[11], procs[12]),
            zombies=((30, 200), (31, 201), (32, 202)),
        )
        rule_result = StopResult(
            finding_key=finding.key,
            method="rule failed: codex stop (exit status 1)",
            stopped=(10,),
            still_alive=(11, 12),
            skipped=(),
        )
        for answer, force in (("y", False), ("YES", True)):
            for follow_up, expected_rc in (
                (
                    StopResult(finding.key, "SIGTERM", (11, 12), (), ()),
                    0,
                ),
                (
                    StopResult(finding.key, "SIGTERM", (11,), (12,), ()),
                    1,
                ),
            ):
                with self.subTest(answer=answer, force=force, expected_rc=expected_rc):
                    stdout = io.StringIO()
                    argv = self._clean_argv() + (["--force"] if force else [])
                    with (
                        patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                        patch("ramcleaner.cli.detect", return_value=[finding]),
                        patch("builtins.input", side_effect=["y", answer]) as mock_input,
                        patch(
                            "ramcleaner.cli.stop_finding",
                            side_effect=[rule_result, follow_up],
                        ) as mock_stop,
                        redirect_stdout(stdout),
                        redirect_stderr(io.StringIO()),
                    ):
                        rc = main(argv)
                    self.assertEqual(rc, expected_rc)
                    self.assertEqual(
                        mock_input.call_args_list,
                        [
                            call("Stop it? [y/N/d/h/?] "),
                            call(
                                "Send SIGTERM, then SIGKILL after 10 s, to the 2 still running? [y/N] "
                                if force
                                else "Send SIGTERM to the 2 still running? [y/N] "
                            ),
                        ],
                    )
                    self.assertEqual(mock_stop.call_count, 2)
                    first, second = mock_stop.call_args_list
                    self.assertIs(first.args[0], finding)
                    self.assertNotIn("use_stop_rules", first.kwargs)
                    retried = second.args[0]
                    self.assertEqual(retried.pids, (11, 12))
                    self.assertEqual(retried.procs, finding.procs)
                    self.assertEqual(retried.zombies, finding.zombies)
                    self.assertEqual(retried.key, finding.key)
                    self.assertIs(second.kwargs["use_stop_rules"], False)
                    self.assertIs(second.kwargs["nudge_zombie_parent"], False)
                    self.assertEqual(second.kwargs["force"], force)
                    self.assertEqual(second.kwargs["proc_root"], str(self.proc_root))
                    self.assertIn(rule_result.method, stdout.getvalue())
                    self.assertIn("SIGTERM", stdout.getvalue())

    def test_follow_up_survivors_name_force_after_second_summary(self) -> None:
        procs = scan_processes(self.proc_root)
        finding = Finding(
            "codex", "zombie", "codex owner", (10, 11, 12), 3 * 1024, 0, "unreaped children",
            procs=(procs[10], procs[11], procs[12]),
            zombies=((30, 200), (31, 201), (32, 202)),
        )
        hint = "To send SIGKILL, run ramcleaner clean --force in a terminal."
        for force in (False, True):
            with self.subTest(force=force):
                stdout = io.StringIO()
                argv = self._clean_argv() + (["--force"] if force else [])
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.detect", return_value=[finding]),
                    patch("builtins.input", side_effect=["y", "y"]),
                    patch(
                        "ramcleaner.cli.stop_finding",
                        side_effect=[
                            StopResult(finding.key, "rule: codex stop", (), (11, 12), ()),
                            StopResult(finding.key, "SIGTERM", (11,), (12,), ()),
                        ],
                    ) as mock_stop,
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(argv)
                self.assertEqual(rc, 1)
                self.assertEqual(mock_stop.call_count, 2)
                lines = stdout.getvalue().splitlines()
                if force:
                    self.assertNotIn(hint, lines)
                    continue
                self.assertEqual(lines.count(hint), 1)
                summary = next(
                    index
                    for index, line in enumerate(lines)
                    if "Method: SIGTERM" in line and "Still running: 12." in line
                )
                self.assertEqual(lines[summary + 1], hint)

    def test_rule_survivors_declined_follow_up_does_not_signal_and_exits_1(self) -> None:
        finding = Finding("codex", "idle-clones", "codex owner", (10, 11), 2 * 1024, 0, "idle")
        rule_result = StopResult(finding.key, "rule: codex stop", (), (10, 11), ())
        for side_effect in (["y", "n"], ["y", ""], ["y", "yy"], ["y", EOFError]):
            with self.subTest(side_effect=side_effect):
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.detect", return_value=[finding]),
                    patch("builtins.input", side_effect=side_effect) as mock_input,
                    patch("ramcleaner.cli.stop_finding", return_value=rule_result) as mock_stop,
                    redirect_stdout(io.StringIO()) as stdout,
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(self._clean_argv())
                self.assertEqual(rc, 1)
                self.assertEqual(mock_input.call_count, 2)
                mock_stop.assert_called_once()
                # clean already offered the SIGTERM follow-up, so it names no terminal step.
                self.assertNotIn("in a terminal", stdout.getvalue())

    def test_no_follow_up_prompt_without_rule_survivors(self) -> None:
        finding = Finding("codex", "idle-clones", "codex owner", (10, 11), 2 * 1024, 0, "idle")
        for result, expected_rc in (
            (StopResult(finding.key, "rule: codex stop", (10, 11), (), ()), 0),
            (StopResult(finding.key, "SIGTERM", (10,), (11,), ()), 1),
            (StopResult(finding.key, "SIGCHLD+SIGTERM", (10,), (11,), ()), 1),
        ):
            with self.subTest(method=result.method):
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.detect", return_value=[finding]),
                    patch("builtins.input", side_effect=["y"]) as mock_input,
                    patch("ramcleaner.cli.stop_finding", return_value=result) as mock_stop,
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(self._clean_argv())
                self.assertEqual(rc, expected_rc)
                mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
                mock_stop.assert_called_once()

    def test_details_then_decline_lists_procs_and_does_not_stop(self) -> None:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["d", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_count, 2)
        mock_input.assert_has_calls(
            [
                call("Stop it? [y/N/d/h/?] "),
                call("Stop it? [y/N/d/h/?] "),
            ]
        )
        mock_stop.assert_not_called()
        output = stdout.getvalue()
        for pid in range(10, 15):
            self.assertIn(str(pid), output)
            self.assertIn(f"  {pid}  400 MiB  bun /opt/context-mode/start.mjs", output)
        self.assertIn("bun /opt/context-mode/start.mjs", output)
        self.assertIn(
            "  key: idle-clones:('bun', ('/opt/context-mode/start.mjs',))\n",
            output,
        )

    def test_growth_prompt_names_command_before_input(self) -> None:
        scripts = {5100: "export.py", 5101: "index.py"}
        findings = []
        for pid, script in scripts.items():
            proc = Proc(
                pid=pid, ppid=1, state="S", comm="python3", uid=1000,
                cmdline=("/usr/bin/python3", f"/jobs/{script}"), rss_kb=700 * 1024, swap_kb=0,
                cpu_ticks=0, start_ticks=100,
                cgroup="/app.slice/app-org.kde.konsole-1.scope/tab(20).scope",
            )
            findings.append(Finding(
                key=f"growth:{pid}", rule="growth", owner_label="org.kde.konsole tab 20",
                pids=(pid,), rss_kb=proc.rss_kb, swap_kb=0,
                reason="RAM + swap grew by 600 MiB", procs=(proc,),
            ))

        stdout = io.StringIO()
        rows_at_input = []

        def decline(_prompt: str) -> str:
            rows_at_input.append(stdout.getvalue().splitlines()[-1])
            return "n"

        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=findings),
            patch("builtins.input", side_effect=decline),
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main([*self._clean_argv(), "--rule", "growth"]), 0)
        self.assertCountEqual(rows_at_input, [
            "growth  org.kde.konsole tab 20  1 pid  700 MiB RAM  0 KiB swap  "
            f"python3 {script} — RAM + swap grew by 600 MiB  PIDs: {pid}"
            for pid, script in scripts.items()
        ])

    def test_details_on_growth_finding_prints_samples(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root / "growth",
            [{"pid": 10, "comm": "grower", "rss_kb": 548 * 1024, "swap_kb": 64 * 1024,
              "start_ticks": 100}],
        )
        now = 1_700_000_000
        entries = [
            {"time": now - 400 + index * 100,
             "exe_ids": {"10:100": exe_id(proc_root, 10)},
             "procs": {"10:100": size * 1024}, "zombies": [], "boot_id": "boot-fixture"}
            for index, size in enumerate((100, 200, 300, 612))
        ]
        history = self.root / "history.json"
        history.write_text(json.dumps(entries), encoding="utf-8")
        config_file = self.root / "config" / "ramcleaner" / "config.toml"
        config_file.parent.mkdir(parents=True, exist_ok=True)
        config_file.write_text('protected = ["keep"]\n', encoding="utf-8")

        def grow(_interval: float) -> None:
            write_proc(proc_root, {
                "pid": 10, "comm": "grower", "rss_kb": 648 * 1024,
                "swap_kb": 64 * 1024, "start_ticks": 100,
            })

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.time.sleep", side_effect=grow),
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", side_effect=["d", "n"]),
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(["clean", "--proc-root", str(proc_root), "--cgroup-root",
                       str(cgroup_root), "--interval", "0", "--history-file", str(history)])
        self.assertEqual(rc, 0)
        mock_stop.assert_not_called()
        sample_lines = [
            f"  {datetime.fromtimestamp(entry['time']).isoformat(timespec='seconds')}"
            f"  {format_size(entry['procs']['10:100'])}"
            for entry in entries
        ]
        sample_lines.append(f"  now  {format_size(712 * 1024)}")
        lines = stdout.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("growth "))
        self.assertIn("648 MiB RAM  64 MiB swap", lines[0])
        self.assertTrue(lines[1].startswith("  10  712 MiB  "))
        self.assertEqual(lines[2], "  stop: SIGTERM")
        self.assertEqual(lines[3], "  key: growth:('grower', ())")
        self.assertEqual(
            lines[4],
            '  protect: protected = ["keep", "grower"]'
            "  # replaces the protected line in config.toml",
        )
        self.assertEqual(lines[5:], sample_lines)

    def test_details_escapes_command_line_and_process_name_fallback(self) -> None:
        for cmdline, expected in (
            (("bun", "ev\x1b[2J\x9bil"), r"bun ev\x1b[2J\x9bil"),
            ((), r"ev\x1b[2J\x9bil"),
            (("", ""), r"ev\x1b[2J\x9bil"),
            (("   ", ""), r"ev\x1b[2J\x9bil"),
            (("", "--worker"), r"ev\x1b[2J\x9bil --worker"),
            (("worker: idle", "", ""), "worker: idle"),
        ):
            with self.subTest(cmdline=cmdline):
                proc_root, cgroup_root = build_tree(
                    self.root,
                    [{"pid": pid, "comm": "ev\x1b[2J\x9bil", "cmdline": cmdline,
                      "rss_kb": 300 * 1024, "start_ticks": 100}
                     for pid in range(10, 15)],
                )
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("builtins.input", side_effect=["d", "n"]),
                    patch("ramcleaner.cli.stop_finding") as mock_stop,
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(["clean", "--proc-root", str(proc_root),
                               "--cgroup-root", str(cgroup_root), "--interval", "0"])
                self.assertEqual(rc, 0)
                mock_stop.assert_not_called()
                for pid in range(10, 15):
                    self.assertIn(f"  {pid}  300 MiB  {expected}\n", stdout.getvalue())
                self.assertNotIn("\x1b", stdout.getvalue())
                self.assertNotIn("\x9b", stdout.getvalue())

    def test_clean_history_note_counts_only_recent_scans(self) -> None:
        empty_proc, empty_cg = build_tree(self.root / "empty", [])
        history_path = self.root / "history.json"
        now = 1_700_000_000
        for recent, ages in (
            (3, (60, 120, 180, 25 * 3600)),
            (4, (60, 120, 180, 240)),
        ):
            with self.subTest(recent=recent):
                entries = [
                    {"time": now - age, "procs": {}, "zombies": [], "boot_id": "boot-fixture"}
                    for age in ages
                ]
                history_path.write_text(json.dumps(entries), encoding="utf-8")
                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.time.time", return_value=now),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    rc = main(
                        [
                            "clean",
                            "--interval",
                            "0",
                            "--proc-root",
                            str(empty_proc),
                            "--cgroup-root",
                            str(empty_cg),
                            "--history-file",
                            str(history_path),
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(stdout.getvalue().strip(), "Findings: none")
                if recent == 3:
                    self.assertIn("Note: 3 of 4 watch scans", stderr.getvalue())
                else:
                    self.assertNotIn("Note:", stderr.getvalue())

    def test_clean_history_note_when_scans_under_four(self) -> None:
        empty_proc, empty_cg = build_tree(self.root / "empty", [])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(empty_proc),
                    "--cgroup-root",
                    str(empty_cg),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "Findings: none")
        self.assertEqual(
            stderr.getvalue(),
            "Note: 0 of 4 watch scans in the last 24 h; growth checks need 4 and zombie checks need 1, recorded by the ramcleaner-watch timer\n",
        )

        history_path = self.root / "state" / "ramcleaner" / "history.json"
        history_path.parent.mkdir(parents=True, exist_ok=True)
        now = time.time()
        entries = [
            {"time": now - idx * 60, "procs": {}, "zombies": [], "boot_id": "boot-fixture"}
            for idx in range(4)
        ]
        history_path.write_text(json.dumps(entries), encoding="utf-8")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(empty_proc),
                    "--cgroup-root",
                    str(empty_cg),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "Findings: none")
        self.assertEqual(stderr.getvalue(), "")

    def test_setup_isolates_low_fixture_pids_and_protects_patched_self_pids(self) -> None:
        self.assertEqual(detect_module.os.getpid(), 9000)
        self.assertEqual(detect_module.os.getppid(), 9001)

        for pid in (9000, 9001):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 100 * 1024,
                    "start_ticks": 100,
                },
            )

        result = StopResult("idle-clones", "SIGTERM", (10, 11, 12, 13, 14), (), ())
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", return_value="y"),
            patch("ramcleaner.cli.stop_finding", return_value=result) as mock_stop,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )

        self.assertEqual(rc, 0)
        mock_stop.assert_called_once()
        finding = mock_stop.call_args.args[0]
        self.assertEqual(finding.pids, (10, 11, 12, 13, 14))


class CleanHideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_dir = self.root / "state" / "ramcleaner"
        self.ignored_file = self.state_dir / "ignored.json"
        environment = patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_STATE_HOME": str(self.root / "state"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

        self.proc_root, self.cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 100 * 1024,
                    "start_ticks": 100,
                }
                for pid in range(10, 15)
            ],
        )

    def test_unreadable_folders_keep_reading_commands_and_the_config_error(self) -> None:
        roots = ["--proc-root", str(self.proc_root), "--cgroup-root", str(self.cgroup_root)]
        config = self.root / "config" / "ramcleaner" / "config.toml"
        config.parent.mkdir(parents=True)
        self.state_dir.mkdir(parents=True)
        history = self.state_dir / "history.json"
        lock = self.state_dir / "watch.lock"
        lock.symlink_to(lock)
        # A link to itself fails for root too, unlike a folder without permissions.
        for command, expected in (
            (["report"], 0), (["ignored"], 0), (["ignored", "--clear"], 2), (["clean"], 2),
        ):
            with (
                self.subTest(command=command),
                patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(
                    main([*roots, *command, "--history-file", str(history)]), expected)
                self.assertEqual("cannot validate" in err.getvalue(), expected == 2)
        lock.unlink()
        config.symlink_to(config)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main([*roots, "ignored", "--history-file", str(history)]), 0)
            self.assertEqual(err.getvalue(), "")
            with (
                patch("ramcleaner.cli.NotifySend") as notifier,
                patch("ramcleaner.cli._journal_prefix", return_value="<3>"),
                self.assertRaises(SystemExit) as stop,
            ):
                main([*roots, "watch", "--history-file", str(history)])
        self.assertEqual(stop.exception.code, 2)
        notifier.return_value.inform.assert_called_once()

    def test_history_conflicts_rejected_before_opening_config_or_state(self) -> None:
        config = self.root / "config" / "ramcleaner" / "config.toml"
        config.parent.mkdir(parents=True)
        config.write_text("min_clones = 5\n", encoding="utf-8")
        self.state_dir.mkdir(parents=True)
        roots = ["--proc-root", str(self.proc_root), "--cgroup-root", str(self.cgroup_root)]
        for reserved in (config, self.ignored_file, self.state_dir / "watch.lock"):
            link = self.state_dir / f"alias-{reserved.name}"
            link.symlink_to(reserved)
            for command in (
                ["report"], ["clean"], ["watch"], ["watch", "--record-only"],
                ["ignored"], ["ignored", "--clear"], ["ignored", "--clear-key", "job"],
                ["ignored", "--hide-key", "job"],
            ):
                for path in (reserved, link):
                    with (
                        self.subTest(command=command, history=path),
                        patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                        patch.object(Path, "open", side_effect=AssertionError("opened a file")),
                        redirect_stderr(io.StringIO()) as err,
                    ):
                        self.assertEqual(main([*roots, *command, "--history-file", str(path)]), 2)
                        self.assertIn("--history-file", err.getvalue())
                        self.assertIn(str(path), err.getvalue())
                        self.assertIn(str(reserved), err.getvalue())
        self.assertEqual(config.read_bytes(), b"min_clones = 5\n")
        self.assertFalse((self.state_dir / "watch.lock").exists())

    def test_state_writers_reject_history_alias_before_opening_lock(self) -> None:
        self.state_dir.mkdir(parents=True)
        self.ignored_file.write_bytes(b"{broken hides")
        history = self.state_dir / "scans.json"
        history.hardlink_to(self.ignored_file)
        for command in (
            ["clean"],
            ["ignored", "--clear"],
            ["ignored", "--clear-key", "key"],
            ["ignored", "--hide-key", "key", "--hours", "1"],
        ):
            with (
                self.subTest(command=command),
                patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                patch("ramcleaner.cli._scan_and_detect", side_effect=AssertionError("started scan")),
                redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(main([*command, "--history-file", str(history)]), 2)
                self.assertIn("--history-file", err.getvalue())
                self.assertEqual(set(self.state_dir.iterdir()), {history, self.ignored_file})
                self.assertEqual(self.ignored_file.read_bytes(), b"{broken hides")

    def test_manual_writers_preserve_unbacked_hides(self) -> None:
        backup = self.ignored_file.with_name("ignored.json.corrupt")
        backup.mkdir(parents=True)
        original = b'{"zombie:keep": 1800000000,\n'
        for command in (
            ["clean", "--interval", "0", "--cgroup-root", str(self.cgroup_root)],
            ["ignored", "--hide-key", "zombie:new", "--hours", "1"],
            ["ignored", "--clear"],
        ):
            with (
                self.subTest(command=command),
                patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                patch("builtins.input", return_value="h"),
                redirect_stdout(io.StringIO()) as stdout,
                redirect_stderr(io.StringIO()) as stderr,
            ):
                self.ignored_file.write_bytes(original)
                rc = main(["--proc-root", str(self.proc_root), *command])
                self.assertEqual(rc, 1)
                self.assertEqual(self.ignored_file.read_bytes(), original)
                self.assertIn(f"cannot keep a copy at {backup}", stderr.getvalue())
                if command[0] == "clean":
                    self.assertNotIn("hidden from watch until", stdout.getvalue())
                else:
                    self.assertEqual(stdout.getvalue(), "")

    def test_hide_writes_ignore_key_with_configured_expiry_without_stopping(self) -> None:
        config_path = self.root / "config" / "ramcleaner" / "config.toml"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("ignore_for_hours = 6\n", encoding="utf-8")
        now = 1_700_000_000.0
        expected_until = now + 6 * 3600
        expected_iso = datetime.fromtimestamp(expected_until).isoformat(timespec="seconds")
        expected_key = "idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs',))"

        for answer in ("h", "HIDE"):
            with self.subTest(answer=answer):
                self.ignored_file.unlink(missing_ok=True)
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.time.time", return_value=now),
                    patch("builtins.input", return_value=answer) as mock_input,
                    patch("ramcleaner.cli.stop_finding") as mock_stop,
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(
                        [
                            "clean",
                            "--interval",
                            "0",
                            "--proc-root",
                            str(self.proc_root),
                            "--cgroup-root",
                            str(self.cgroup_root),
                        ]
                    )
                self.assertEqual(rc, 0)
                mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
                mock_stop.assert_not_called()
                self.assertEqual(load_ignored(self.ignored_file), {expected_key: expected_until})
                self.assertIn(f"hidden from watch until {expected_iso}\n", stdout.getvalue())

    def test_hide_when_ignore_for_hours_zero_writes_nothing_and_does_not_stop(self) -> None:
        config_path = self.root / "config" / "ramcleaner" / "config.toml"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("ignore_for_hours = 0\n", encoding="utf-8")
        expected_key = "idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs',))"

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", return_value="h") as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
        mock_stop.assert_not_called()
        self.assertIn("not hidden (ignore_for_hours = 0)\n", stdout.getvalue())
        self.assertNotIn("hidden from watch until", stdout.getvalue())
        self.assertNotIn(expected_key, load_ignored(self.ignored_file))

    def test_hide_prompts_next_finding_and_writes_job_key_not_finding_key(self) -> None:
        first = Finding(
            key="idle-clones:/app.slice/first.scope:('/usr/bin/bun', ('a.mjs',))",
            rule="idle-clones",
            owner_label="first owner",
            pids=(10,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('a.mjs',))",
        )
        second = Finding(
            key="idle-clones:/app.slice/second.scope:('/usr/bin/bun', ('b.mjs',))",
            rule="idle-clones",
            owner_label="second owner",
            pids=(11,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('b.mjs',))",
        )
        now = 1_700_000_000.0
        expected_until = now + 24 * 3600
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[first, second]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", side_effect=["h", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        stored = load_ignored(self.ignored_file)
        self.assertEqual(stored, {first.ignore_key: expected_until})
        self.assertNotIn(first.key, stored)

    def test_hide_waits_for_watch_lock_with_notice(self) -> None:
        notice = (
            "waiting for another ramcleaner run to finish (a watch waits until its "
            "notifications are answered or closed; Ctrl-C quits)"
        )
        first = Finding(
            key="idle-clones:/app.slice/first.scope:('/usr/bin/bun', ('a.mjs',))",
            rule="idle-clones",
            owner_label="first owner",
            pids=(10,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('a.mjs',))",
        )
        now = 1_700_000_000.0
        expected_until = now + 24 * 3600
        self.state_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_dir / "watch.lock"
        real_flock = fcntl.flock
        for busy in (True, False):
            with self.subTest(busy=busy):
                self.ignored_file.unlink(missing_ok=True)
                stdout = io.StringIO()
                with lock_path.open("a", encoding="utf-8") as hold:
                    if busy:
                        real_flock(hold.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

                    def release_then_wait(fd, operation, hold=hold):
                        if not operation & fcntl.LOCK_NB and not hold.closed:
                            # Stand in for the watch finishing while clean waits.
                            real_flock(hold.fileno(), fcntl.LOCK_UN)
                        return real_flock(fd, operation)

                    with (
                        patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                        patch("ramcleaner.cli.detect", return_value=[first]),
                        patch("ramcleaner.cli.time.time", return_value=now),
                        patch("builtins.input", return_value="h"),
                        patch("ramcleaner.cli.stop_finding") as mock_stop,
                        patch("ramcleaner.actions.fcntl.flock", release_then_wait),
                        redirect_stdout(stdout),
                        redirect_stderr(io.StringIO()),
                    ):
                        rc = main(
                            [
                                "clean",
                                "--interval",
                                "0",
                                "--proc-root",
                                str(self.proc_root),
                                "--cgroup-root",
                                str(self.cgroup_root),
                            ]
                        )
                self.assertEqual(rc, 0)
                mock_stop.assert_not_called()
                lines = stdout.getvalue().splitlines()
                hidden = next(
                    i for i, line in enumerate(lines) if line.startswith("hidden from watch until ")
                )
                if busy:
                    self.assertEqual(lines.count(notice), 1)
                    self.assertLess(lines.index(notice), hidden)
                else:
                    self.assertNotIn(notice, lines)
                self.assertEqual(load_ignored(self.ignored_file), {first.ignore_key: expected_until})

    def test_hide_on_unwritable_state_dir_keeps_prompting(self) -> None:
        first = Finding(
            key="idle-clones:/app.slice/first.scope:('/usr/bin/bun', ('a.mjs',))",
            rule="idle-clones",
            owner_label="first owner",
            pids=(10,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('a.mjs',))",
        )
        second = replace(
            first,
            key="idle-clones:/app.slice/second.scope:('/usr/bin/bun', ('a.mjs',))",
            owner_label="second owner",
            pids=(11,),
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[first, second]),
            patch("builtins.input", side_effect=["h", "n"]) as mock_input,
            patch(
                "ramcleaner.cli.save_ignored",
                side_effect=OSError(28, "No space left on device"),
            ),
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(
                [
                    "clean",
                    "--skip-hidden",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 1)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        self.assertFalse(self.ignored_file.exists())
        self.assertIn(
            "cannot save hide: [Errno 28] No space left on device; not hidden\n",
            stdout.getvalue(),
        )
        self.assertNotIn("Traceback", stderr.getvalue())


class IgnoredHideKeyTest(unittest.TestCase):
    KEY = "idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs',))"

    # Same fake tree and XDG directories as clean's hide tests, without re-running them.
    setUp = CleanHideTest.setUp

    def _ignored(self, *extra: str, now: float = 1_700_000_000.0) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored", *extra])
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_hide_key_keeps_corrupt_ignored_aside(self) -> None:
        self.ignored_file.parent.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text("{bad", encoding="utf-8")
        rc, _, err = self._ignored("--hide-key", self.KEY, "--hours", "1")
        self.assertEqual(rc, 0)
        corrupt = self.ignored_file.with_name("ignored.json.corrupt")
        self.assertEqual(corrupt.read_text(encoding="utf-8"), "{bad")
        self.assertEqual(set(load_ignored(self.ignored_file)), {self.KEY})
        self.assertIn(f"; kept as {corrupt}", err)

    def test_hide_key_preserves_dangling_ignored_link(self) -> None:
        self.state_dir.mkdir(parents=True)
        target = Path("missing.json")
        self.ignored_file.symlink_to(target)
        rc, out, err = self._ignored("--hide-key", self.KEY, "--hours", "1")
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("cannot save hide:", err)
        self.assertIn(str(self.ignored_file), err)
        self.assertEqual(self.ignored_file.readlink(), target)
        self.assertFalse(self.ignored_file.exists())

    def test_hours_stores_expiry_and_lists_back(self) -> None:
        now = 1_700_000_000.0
        until = now + 6 * 3600
        iso = datetime.fromtimestamp(until).isoformat(timespec="seconds")
        rc, out, err = self._ignored("--hide-key", self.KEY, "--hours", "6", now=now)
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(out, f"hidden from watch until {iso}\n")
        self.assertEqual(load_ignored(self.ignored_file), {self.KEY: until})
        rc, out, _ = self._ignored(now=now)
        self.assertEqual(rc, 0)
        self.assertEqual(out, f"{self.KEY}  until {iso}\n")

    def test_default_hours_come_from_ignore_for_hours(self) -> None:
        config_path = self.root / "config" / "ramcleaner" / "config.toml"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("ignore_for_hours = 3\n", encoding="utf-8")
        now = 1_700_000_000.0
        rc, _, _ = self._ignored("--hide-key", self.KEY, now=now)
        self.assertEqual(rc, 0)
        self.assertEqual(load_ignored(self.ignored_file), {self.KEY: now + 3 * 3600})

    def test_default_with_ignore_for_hours_zero_writes_nothing(self) -> None:
        config_path = self.root / "config" / "ramcleaner" / "config.toml"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("ignore_for_hours = 0\n", encoding="utf-8")
        rc, out, err = self._ignored("--hide-key", self.KEY)
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("ignore_for_hours = 0", err)
        self.assertFalse(self.ignored_file.exists())

    def test_until_reboot_stores_boot_id_and_lists_back(self) -> None:
        rc, out, _ = self._ignored("--hide-key", self.KEY, "--until-reboot")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "hidden from watch until reboot\n")
        self.assertEqual(
            load_ignored(self.ignored_file), {self.KEY: {"boot_id": "boot-fixture"}}
        )
        rc, out, _ = self._ignored()
        self.assertEqual(out, f"{self.KEY}  until reboot\n")

    def test_until_reboot_reads_boot_once(self) -> None:
        self.state_dir.mkdir(parents=True)
        self.ignored_file.write_text('{"zombie:old": {"boot_id": "old-boot"}}', encoding="utf-8")
        with patch("ramcleaner.cli.read_boot_id", side_effect=("current-boot", None)) as read_id:
            rc, _, err = self._ignored("--hide-key", self.KEY, "--until-reboot")
        self.assertEqual((rc, err), (0, ""))
        read_id.assert_called_once_with(str(self.proc_root))
        self.assertEqual(load_ignored(self.ignored_file), {self.KEY: {"boot_id": "current-boot"}})

    def test_until_reboot_without_boot_id_fails(self) -> None:
        (self.proc_root / "sys/kernel/random/boot_id").unlink()
        rc, out, err = self._ignored("--hide-key", self.KEY, "--until-reboot")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("no boot id", err)
        self.assertFalse(self.ignored_file.exists())

    def test_keeps_other_entries(self) -> None:
        now = 1_700_000_000.0
        self.state_dir.mkdir(parents=True)
        self.ignored_file.write_text(
            json.dumps({"zombie:other": now + 60, "zombie:old": now - 60}), encoding="utf-8"
        )
        rc, _, _ = self._ignored("--hide-key", self.KEY, "--hours", "1", now=now)
        self.assertEqual(rc, 0)
        self.assertEqual(
            load_ignored(self.ignored_file),
            {"zombie:other": now + 60, self.KEY: now + 3600},
        )

    def test_unreadable_hides_block_update(self) -> None:
        self.state_dir.mkdir(parents=True)
        original = b'{"zombie:other": 1800000000}\n'
        for args, error in (
            (("--hide-key", self.KEY, "--hours", "1"), "cannot save hide"),
            (("--clear-key", "zombie:other"), "cannot update ignored.json"),
            (("--clear",), "cannot update ignored.json"),
        ):
            with self.subTest(args=args):
                self.ignored_file.write_bytes(original)
                with patch.object(Path, "read_text", side_effect=PermissionError("denied")):
                    rc, out, err = self._ignored(*args)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn(f"{error}: denied", err)
                self.assertEqual(self.ignored_file.read_bytes(), original)

    NOTICE = (
        "waiting for another ramcleaner run to finish (a watch waits until its "
        "notifications are answered or closed; Ctrl-C quits)"
    )

    def _main_behind_held_lock(
        self, argv: list[str], on_wait: Callable[[], None] = lambda: None,
    ) -> tuple[int, str, str]:
        # Another thread holds watch.lock until the CLI announces its wait, then releases it.
        self.state_dir.mkdir(parents=True, exist_ok=True)
        held = threading.Event()
        waiting = threading.Event()
        real_notice = cli_module._print_stop_wait

        def hold_lock() -> None:
            with (self.state_dir / "watch.lock").open("a", encoding="utf-8") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                held.set()
                waiting.wait(timeout=10)
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

        def announce() -> None:
            real_notice()
            on_wait()
            waiting.set()

        stdout = io.StringIO()
        stderr = io.StringIO()
        holder = threading.Thread(target=hold_lock)
        holder.start()
        try:
            self.assertTrue(held.wait(timeout=10))
            with (
                patch("ramcleaner.cli._print_stop_wait", announce),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = main(argv)
        finally:
            waiting.set()
            holder.join()
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_writers_wait_for_held_lock_and_save(self) -> None:
        now = 1_700_000_000.0
        keep = {"zombie:keep": now + 3600}
        self.state_dir.mkdir(parents=True)
        self.ignored_file.write_text(json.dumps(keep), encoding="utf-8")
        for args, expected in (
            (("--hide-key", self.KEY, "--hours", "6"), {**keep, self.KEY: now + 6 * 3600}),
            (("--clear-key", self.KEY), keep),
            (("--clear",), {}),
        ):
            with self.subTest(args=args):
                with patch("ramcleaner.cli.time.time", return_value=now):
                    rc, out, err = self._main_behind_held_lock(
                        ["--proc-root", str(self.proc_root), "ignored", *args]
                    )
                self.assertEqual((rc, err), (0, ""))
                lines = out.splitlines()
                self.assertEqual(lines[0], self.NOTICE)
                self.assertEqual(lines.count(self.NOTICE), 1)
                self.assertEqual(load_ignored(self.ignored_file), expected)

    def test_no_wait_writers_refuse_held_lock_and_write_nothing(self) -> None:
        # A waiting writer would announce the wait, get the lock released and save (rc 0).
        original = json.dumps({"zombie:keep": 1_700_003_600.0, self.KEY: 1_700_003_600.0})
        self.state_dir.mkdir(parents=True)
        for args in (
            ("--hide-key", self.KEY, "--hours", "6"),
            ("--clear-key", self.KEY),
            ("--clear",),
        ):
            with self.subTest(args=args):
                self.ignored_file.write_text(original, encoding="utf-8")
                rc, out, err = self._main_behind_held_lock(
                    ["--proc-root", str(self.proc_root), "ignored", *args, "--no-wait"]
                )
                self.assertEqual((rc, out), (1, ""))
                self.assertEqual(err, "another watch is running\n")
                self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)

    def test_no_wait_without_a_writer_is_a_usage_error(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            main(["--proc-root", str(self.proc_root), "ignored", "--no-wait"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--no-wait needs --hide-key, --clear or --clear-key", stderr.getvalue())
        self.assertFalse(self.ignored_file.exists())

    def test_hide_expiry_counts_from_the_save_after_a_lock_wait(self) -> None:
        start = 1_700_000_000.0
        waited = 900.0
        finding = Finding(
            key="idle-clones:/app.slice/first.scope:('/usr/bin/bun', ('a.mjs',))",
            rule="idle-clones",
            owner_label="first owner",
            pids=(10,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('a.mjs',))",
        )
        clean_argv = [
            "clean", "--interval", "0",
            "--proc-root", str(self.proc_root), "--cgroup-root", str(self.cgroup_root),
        ]
        hide_argv = ["--proc-root", str(self.proc_root), "ignored", "--hide-key", self.KEY]
        for name, argv, key, hours in (
            ("ignored --hide-key", [*hide_argv, "--hours", "6"], self.KEY, 6),
            ("clean h", clean_argv, finding.ignore_key, 24),
        ):
            with self.subTest(name):
                self.ignored_file.unlink(missing_ok=True)
                clock = [start]

                def advance(clock: list[float] = clock) -> None:
                    clock[0] += waited

                with (
                    patch("ramcleaner.cli.time.time", side_effect=lambda clock=clock: clock[0]),
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.detect", return_value=[finding]),
                    patch("builtins.input", return_value="h"),
                    patch("ramcleaner.cli.stop_finding") as mock_stop,
                ):
                    rc, out, _ = self._main_behind_held_lock(argv, on_wait=advance)
                self.assertEqual(rc, 0)
                mock_stop.assert_not_called()
                self.assertEqual(out.splitlines().count(self.NOTICE), 1)
                self.assertEqual(
                    load_ignored(self.ignored_file), {key: start + waited + hours * 3600}
                )

    def test_hide_writers_accept_read_only_lock(self) -> None:
        self.state_dir.mkdir(parents=True)
        lock_path = self.state_dir / "watch.lock"
        lock_path.touch(mode=0o444)
        keep = {"zombie:keep": 7200.0}
        self.ignored_file.write_text(json.dumps(keep), encoding="utf-8")
        real_open = Path.open

        def open_read_only_lock(path: Path, mode: str = "r", *args, **kwargs):
            # Enforce the mode even when the tests run as root.
            if path == lock_path and any(flag in mode for flag in "awx+"):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_open(path, mode, *args, **kwargs)

        with patch.object(Path, "open", open_read_only_lock):
            for args, expected in (
                (("--hide-key", self.KEY, "--hours", "1"), {**keep, self.KEY: 4600.0}),
                (("--clear-key", self.KEY), keep),
                (("--clear",), {}),
            ):
                with self.subTest(args=args):
                    rc, _, err = self._ignored(*args, now=1000.0)
                    self.assertEqual((rc, err), (0, ""))
                    stored = json.loads(self.ignored_file.read_text(encoding="utf-8"))
                    self.assertEqual(stored, expected)

    def test_hide_key_on_unwritable_state_dir_fails_without_traceback(self) -> None:
        with patch(
            "ramcleaner.cli.save_ignored",
            side_effect=OSError(28, "No space left on device"),
        ):
            rc, out, err = self._ignored("--hide-key", self.KEY, "--hours", "6")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "cannot save hide: [Errno 28] No space left on device\n")
        self.assertNotIn("Traceback", err)

    def test_clear_on_unwritable_state_dir_fails_without_traceback(self) -> None:
        with patch(
            "ramcleaner.cli.save_ignored",
            side_effect=OSError(28, "No space left on device"),
        ):
            rc, out, err = self._ignored("--clear")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "cannot update ignored.json: [Errno 28] No space left on device\n")
        self.assertNotIn("Traceback", err)

    def test_clear_keeps_corrupt_ignored_aside(self) -> None:
        corrupt = self.ignored_file.with_name("ignored.json.corrupt")
        for content in ("{bad", '["not", "a", "dict"]'):
            with self.subTest(content=content):
                self.ignored_file.parent.mkdir(parents=True, exist_ok=True)
                self.ignored_file.write_text(content, encoding="utf-8")
                corrupt.unlink(missing_ok=True)
                rc, _, err = self._ignored("--clear")
                self.assertEqual(rc, 0)
                self.assertEqual(corrupt.read_text(encoding="utf-8"), content)
                self.assertEqual(load_ignored(self.ignored_file), {})
                self.assertEqual(
                    json.loads(self.ignored_file.read_text(encoding="utf-8")), {}
                )
                self.assertIn("Warning: cannot read ignored", err)
                self.assertIn(f"; kept as {corrupt}", err)

    def test_clear_key_leaves_corrupt_ignored_in_place(self) -> None:
        self.ignored_file.parent.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text("{bad", encoding="utf-8")
        rc, _, err = self._ignored("--clear-key", self.KEY)
        self.assertEqual(rc, 1)
        self.assertIn("Warning: cannot read ignored", err)
        self.assertIn("no such suppression:", err)
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), "{bad")
        self.assertFalse(self.ignored_file.with_name("ignored.json.corrupt").exists())

    def test_clear_with_corrupt_ignored_on_full_disk_keeps_corrupt_copy(self) -> None:
        self.ignored_file.parent.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text("{bad", encoding="utf-8")
        with patch(
            "ramcleaner.cli.save_ignored",
            side_effect=OSError(errno.ENOSPC, "No space left on device"),
        ):
            rc, out, err = self._ignored("--clear")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("cannot update ignored.json:", err)
        self.assertNotIn("Traceback", err)
        corrupt = self.ignored_file.with_name("ignored.json.corrupt")
        self.assertEqual(corrupt.read_text(encoding="utf-8"), "{bad")

    def test_control_characters_in_key_exit_2(self) -> None:
        for key in ("zombie:a\nb", "zombie:\x1b[31m", ""):
            with self.subTest(key=key):
                rc, out, err = self._ignored("--hide-key", key, "--hours", "1")
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("invalid key", err)
                self.assertFalse(self.ignored_file.exists())

    def test_usage_errors(self) -> None:
        for extra in (
            ("--hide-key", self.KEY, "--clear"),
            ("--hide-key", self.KEY, "--clear-key", self.KEY),
            ("--hide-key", self.KEY, "--hours", "1", "--until-reboot"),
            ("--hide-key", self.KEY, "--hours", "0"),
            ("--hide-key", self.KEY, "--hours", "-2"),
            ("--hide-key", self.KEY, "--hours", "x"),
            ("--hide-key", self.KEY, "--hours", "1" + "0" * 305),
            ("--hide-key", self.KEY, "--hours", "876001"),
            ("--hours", "1"),
            ("--until-reboot",),
            ("--clear", "--hours", "1"),
        ):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as error:
                    self._ignored(*extra)
                self.assertEqual(error.exception.code, 2)
                self.assertFalse(self.ignored_file.exists())

    def test_report_marks_finding_hidden_by_hide_key(self) -> None:
        rc, _, _ = self._ignored("--hide-key", self.KEY, "--until-reboot")
        self.assertEqual(rc, 0)
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main(
                [
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "report",
                    "--interval",
                    "0",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("  hidden by watch until reboot\n", stdout.getvalue())


class CleanRuleFilterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_STATE_HOME": str(self.root / "state"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

        procs = [
            {
                "pid": pid,
                "ppid": 20,
                "comm": "bun",
                "cmdline": ("bun", "/opt/context-mode/start.mjs"),
                "rss_kb": 300 * 1024,
                "swap_kb": 100 * 1024,
                "start_ticks": 100,
            }
            for pid in range(10, 15)
        ]
        procs.append({
            "pid": 20,
            "ppid": 1,
            "comm": "daemon",
            "cmdline": ("daemon",),
            "rss_kb": 1000,
            "start_ticks": 50,
        })
        procs.append({
            "pid": 30,
            "ppid": 20,
            "comm": "worker",
            "cmdline": ("worker",),
            "rss_kb": 0,
            "state": "Z",
            "start_ticks": 100,
        })
        self.proc_root, self.cgroup_root = build_tree(self.root, procs)
        self.history_file = self.root / "history.json"
        self.history_file.write_text(
            json.dumps([
                {
                    "time": 1000,
                    "procs": {},
                    "zombies": ["30:100"],
                    "zombie_parents": {"30:100": "20:50"},
                    "boot_id": "boot-fixture",
                }
            ]),
            encoding="utf-8",
        )

    def test_clean_rule_zombie_prompts_once_and_stops_only_zombie_parent(self) -> None:
        recorded_keys: list[str] = []

        def fake_stop(finding, config, proc_root="/proc", cgroup_root="/sys/fs/cgroup", force=False):
            recorded_keys.append(finding.key)
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=finding.pids,
                still_alive=(),
                skipped=(),
            )

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", return_value="y") as mock_input,
            patch("ramcleaner.cli.stop_finding", side_effect=fake_stop) as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--rule",
                    "zombie",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--history-file",
                    str(self.history_file),
                ]
            )
        self.assertEqual(rc, 0)
        mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
        mock_stop.assert_called_once()
        finding = mock_stop.call_args.args[0]
        self.assertEqual(finding.rule, "zombie")
        self.assertEqual(finding.pids, (20,))
        self.assertEqual(recorded_keys, [finding.key])
        output = stdout.getvalue()
        self.assertIn("zombie ", output)
        self.assertNotIn("idle-clones", output)
        self.assertIn("1 process stopped: 20", output)
        self.assertIn(
            "1 process stopped: 20. Method: SIGTERM. At scan time, readings for stopped processes "
            "summed to 1000 KiB RAM and 0 KiB swap.",
            output.splitlines(),
        )

    def test_details_zombie_finding_names_sigchld(self) -> None:
        for extra, expected in (
            ((), "  stop: SIGCHLD, then SIGTERM if zombies remain"),
            (("--force",), "  stop: SIGCHLD, then SIGTERM if zombies remain, then SIGKILL"),
        ):
            with self.subTest(extra=extra):
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("builtins.input", side_effect=["d", "n"]),
                    patch("ramcleaner.cli.stop_finding") as mock_stop,
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = main(
                        [
                            "clean",
                            "--rule",
                            "zombie",
                            "--interval",
                            "0",
                            "--proc-root",
                            str(self.proc_root),
                            "--cgroup-root",
                            str(self.cgroup_root),
                            "--history-file",
                            str(self.history_file),
                            *extra,
                        ]
                    )
                self.assertEqual(rc, 0)
                mock_stop.assert_not_called()
                lines = stdout.getvalue().splitlines()
                self.assertTrue(any(line.startswith("zombie ") for line in lines))
                self.assertIn(expected, lines)
                stop_lines = [line for line in lines if line.startswith("  stop:")]
                self.assertEqual(stop_lines, [expected])

    def test_clean_rule_growth_with_no_growth_finding_prints_findings_none(self) -> None:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input") as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--rule",
                    "growth",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--history-file",
                    str(self.history_file),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "Findings: none")
        mock_input.assert_not_called()
        mock_stop.assert_not_called()

    def test_without_rule_both_findings_are_prompted_in_current_order(self) -> None:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["n", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--history-file",
                    str(self.history_file),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        output = stdout.getvalue()
        idle_pos = output.find("idle-clones")
        zombie_pos = output.find("zombie")
        self.assertNotEqual(idle_pos, -1)
        self.assertNotEqual(zombie_pos, -1)
        self.assertLess(idle_pos, zombie_pos)

    def test_rule_given_twice_keeps_both_rules(self) -> None:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["n", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--rule",
                    "idle-clones",
                    "--rule",
                    "zombie",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--history-file",
                    str(self.history_file),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_count, 2)
        mock_stop.assert_not_called()

    def test_unknown_rule_is_argparse_error_exit_2(self) -> None:
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as error,
        ):
            main(["clean", "--rule", "unknown"])
        self.assertEqual(error.exception.code, 2)


class HelpAnswerTest(unittest.TestCase):
    setUp = CleanTest.setUp

    def test_help_then_decline_prints_legend_reprompts_and_does_not_stop(self) -> None:
        recorded_stops: list[Finding] = []

        def recording_stopper(finding, *args, **kwargs):
            recorded_stops.append(finding)
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=finding.pids,
                still_alive=(),
                skipped=(),
            )

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["?", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding", side_effect=recording_stopper) as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        self.assertEqual(len(recorded_stops), 0)
        legend = "y stop it, N skip (default), d show processes, h hide from watch for 24 h\n"
        self.assertEqual(stdout.getvalue().count(legend), 1)

    def test_help_then_approve_stops_finding_once(self) -> None:
        recorded_stops: list[Finding] = []

        def recording_stopper(finding, *args, **kwargs):
            recorded_stops.append(finding)
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=finding.pids,
                still_alive=(),
                skipped=(),
            )

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["?", "y"]) as mock_input,
            patch("ramcleaner.cli.stop_finding", side_effect=recording_stopper) as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_called_once()
        self.assertEqual(len(recorded_stops), 1)
        legend = "y stop it, N skip (default), d show processes, h hide from watch for 24 h\n"
        self.assertEqual(stdout.getvalue().count(legend), 1)
        self.assertIn("Method: SIGTERM", stdout.getvalue())

    def test_help_when_ignore_for_hours_zero_prints_alternate_wording(self) -> None:
        config_path = self.root / "config" / "ramcleaner" / "config.toml"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text("ignore_for_hours = 0\n", encoding="utf-8")

        recorded_stops: list[Finding] = []

        def recording_stopper(finding, *args, **kwargs):
            recorded_stops.append(finding)
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=finding.pids,
                still_alive=(),
                skipped=(),
            )

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["?", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding", side_effect=recording_stopper) as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        self.assertEqual(len(recorded_stops), 0)
        legend = (
            "y stop it, N skip (default), d show processes, "
            "h hide unavailable (ignore_for_hours = 0)\n"
        )
        self.assertEqual(stdout.getvalue().count(legend), 1)

    def test_help_word_also_prints_legend_and_reprompts(self) -> None:
        recorded_stops: list[Finding] = []

        def recording_stopper(finding, *args, **kwargs):
            recorded_stops.append(finding)
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=finding.pids,
                still_alive=(),
                skipped=(),
            )

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["help", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding", side_effect=recording_stopper) as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        self.assertEqual(len(recorded_stops), 0)
        legend = "y stop it, N skip (default), d show processes, h hide from watch for 24 h\n"
        self.assertEqual(stdout.getvalue().count(legend), 1)


class CleanSkipHiddenTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_dir = self.root / "state" / "ramcleaner"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file = self.state_dir / "ignored.json"
        self.history_file = self.state_dir / "history.json"
        environment = patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_STATE_HOME": str(self.root / "state"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

        self.proc_root, self.cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 100 * 1024,
                    "start_ticks": 100,
                }
                for pid in range(10, 15)
            ],
        )
        self.first = Finding(
            key="idle-clones:/app.slice/first.scope:('/usr/bin/bun', ('a.mjs',))",
            rule="idle-clones",
            owner_label="first owner",
            pids=(10,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('a.mjs',))",
        )
        self.second = Finding(
            key="idle-clones:/app.slice/second.scope:('/usr/bin/bun', ('b.mjs',))",
            rule="idle-clones",
            owner_label="second owner",
            pids=(11,),
            rss_kb=1024,
            swap_kb=0,
            reason="idle",
            job="idle-clones:('/usr/bin/bun', ('b.mjs',))",
        )

    def _clean_argv(self, *extra: str) -> list[str]:
        return [
            "clean",
            "--interval",
            "0",
            "--proc-root",
            str(self.proc_root),
            "--cgroup-root",
            str(self.cgroup_root),
            "--history-file",
            str(self.history_file),
            *extra,
        ]

    def test_unreadable_suppressions_abort_before_approval(self) -> None:
        read_text = Path.read_text

        def deny_ignored(path: Path, *args, **kwargs) -> str:
            if path == self.ignored_file:
                raise PermissionError("denied")
            return read_text(path, *args, **kwargs)

        hidden = json.dumps({self.first.ignore_key: {"boot_id": "boot-fixture"}}).encode()
        for content, reader in (
            (hidden, deny_ignored),
            (b"{", read_text),
            (b'{"job": false}', read_text),
            (None, read_text),
        ):
            with self.subTest(content=content):
                self.ignored_file.unlink(missing_ok=True)
                if content is None:
                    self.ignored_file.symlink_to("missing")
                else:
                    self.ignored_file.write_bytes(content)
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("ramcleaner.cli.detect", return_value=[self.first]),
                    patch.object(Path, "read_text", reader),
                    patch("builtins.input", return_value="y") as prompt,
                    patch("ramcleaner.cli.stop_finding") as stop,
                    patch("ramcleaner.watch.write_json_atomic") as write,
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()) as stderr,
                ):
                    rc = main(self._clean_argv("--skip-hidden"))
                self.assertEqual(rc, 1)
                self.assertIn(f"cannot read ignored {self.ignored_file}:", stderr.getvalue())
                prompt.assert_not_called()
                stop.assert_not_called()
                write.assert_not_called()
                if content is None:
                    self.assertEqual(self.ignored_file.readlink(), Path("missing"))
                else:
                    self.assertEqual(self.ignored_file.read_bytes(), content)
                self.assertEqual(set(self.state_dir.iterdir()), {self.ignored_file})

    def test_hide_skips_next_shared_key(self) -> None:
        second = replace(
            self.second,
            key="idle-clones:/app.slice/second.scope:('/usr/bin/bun', ('a.mjs',))",
            job=self.first.job,
        )
        now = 1_700_000_000.0
        until = now + 24 * 3600
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[self.first, second]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", return_value="h") as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(io.StringIO()) as stdout,
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv("--skip-hidden"))
        self.assertEqual(rc, 0)
        mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
        mock_stop.assert_not_called()
        self.assertEqual(load_ignored(self.ignored_file), {self.first.ignore_key: until})
        expected_iso = datetime.fromtimestamp(until).isoformat(timespec="seconds")
        self.assertIn(f"  hidden by watch until {expected_iso}; skipped\n", stdout.getvalue())

    def test_hidden_by_future_expiry_skipped_and_unhidden_prompted(self) -> None:
        now = 1_700_000_000.0
        until = now + 3600
        self.ignored_file.write_text(
            json.dumps({self.first.ignore_key: until}), encoding="utf-8"
        )
        stopped_findings: list[Finding] = []

        def fake_stop(finding, *args, **kwargs):
            stopped_findings.append(finding)
            return StopResult(finding.key, "SIGTERM", finding.pids, (), ())

        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[self.first, self.second]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", return_value="y") as mock_input,
            patch("ramcleaner.cli.stop_finding", side_effect=fake_stop) as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv("--skip-hidden"))
        self.assertEqual(rc, 0)
        mock_input.assert_called_once_with("Stop it? [y/N/d/h/?] ")
        mock_stop.assert_called_once()
        self.assertIs(mock_stop.call_args.args[0], self.second)
        self.assertEqual(stopped_findings, [self.second])
        expected_iso = datetime.fromtimestamp(until).isoformat(timespec="seconds")
        output = stdout.getvalue()
        self.assertIn(f"  hidden by watch until {expected_iso}; skipped\n", output)
        self.assertIn(self.first.owner_label, output)
        self.assertIn(self.second.owner_label, output)

    def test_expired_entry_and_other_boot_entry_prompted(self) -> None:
        now = 1_700_000_000.0
        self.ignored_file.write_text(
            json.dumps({
                self.first.ignore_key: now - 3600,
                self.second.ignore_key: {"boot_id": "other-boot-uuid"},
            }),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[self.first, self.second]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", side_effect=["n", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv("--skip-hidden"))
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        self.assertNotIn("; skipped", stdout.getvalue())

    def test_without_flag_every_finding_prompted(self) -> None:
        now = 1_700_000_000.0
        self.ignored_file.write_text(
            json.dumps({
                self.first.ignore_key: now + 3600,
                self.second.ignore_key: {"boot_id": "boot-fixture"},
            }),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[self.first, self.second]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", side_effect=["n", "n"]) as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv())
        self.assertEqual(rc, 0)
        self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
        mock_stop.assert_not_called()
        self.assertNotIn("; skipped", stdout.getvalue())

    def test_ignored_json_stays_byte_identical_afterwards(self) -> None:
        now = 1_700_000_000.0
        raw_bytes = (
            b"{\n"
            b"  \"idle-clones:('/usr/bin/bun', ('a.mjs',))\": 1700003600.0,\n"
            b"  \"expired\": 1699999999.0,\n"
            b"  \"boot\": {\"boot_id\": \"other-boot\"}\n"
            b"}\n"
        )
        self.ignored_file.write_bytes(raw_bytes)
        fake_result = StopResult(self.second.key, "SIGTERM", self.second.pids, (), ())
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[self.first, self.second]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input", return_value="y"),
            patch("ramcleaner.cli.stop_finding", return_value=fake_result) as mock_stop,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(self._clean_argv("--skip-hidden"))
        self.assertEqual(rc, 0)
        mock_stop.assert_called_once()
        self.assertEqual(self.ignored_file.read_bytes(), raw_bytes)

    def test_all_findings_hidden_prints_findings_none_and_note(self) -> None:
        now = 1_700_000_000.0
        until = now + 3600
        self.ignored_file.write_text(
            json.dumps({self.first.ignore_key: until}), encoding="utf-8"
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.detect", return_value=[self.first]),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("builtins.input") as mock_input,
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main(self._clean_argv("--skip-hidden"))
        self.assertEqual(rc, 0)
        mock_input.assert_not_called()
        mock_stop.assert_not_called()
        expected_iso = datetime.fromtimestamp(until).isoformat(timespec="seconds")
        lines = stdout.getvalue().splitlines()
        self.assertIn(f"  hidden by watch until {expected_iso}; skipped", lines)
        self.assertEqual(lines[-1], "Findings: none")
        self.assertIn("Note: 0 of 4 watch scans", stderr.getvalue())


class CleanOwnerFilterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_dir = self.root / "state" / "ramcleaner"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file = self.state_dir / "ignored.json"
        self.history_file = self.state_dir / "history.json"
        environment = patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_STATE_HOME": str(self.root / "state"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

        self.now = 1_700_000_000.0
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        yakuake_cg = f"{base}/app-org.kde.yakuake-1234.scope/tab(567).scope"
        svc_child_cg = f"{base}/my\\x2dsvc.service/sub/worker"
        alpha_cg = f"{base}/app-alpha-9999.scope"
        procs = [
            *(
                {
                    "pid": 100 + idx,
                    "ppid": 1,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": yakuake_cg,
                }
                for idx in range(4)
            ),
            {
                "pid": 200,
                "ppid": 1,
                "comm": "svc-daemon",
                "cmdline": ("/usr/bin/svc-daemon",),
                "rss_kb": 4096,
                "swap_kb": 0,
                "start_ticks": 50,
                "cgroup": svc_child_cg,
            },
            {
                "pid": 201,
                "ppid": 200,
                "comm": "child",
                "cmdline": ("/usr/bin/child",),
                "rss_kb": 0,
                "swap_kb": 0,
                "state": "Z",
                "start_ticks": 100,
                "cgroup": svc_child_cg,
            },
            *(
                {
                    "pid": 300 + idx,
                    "ppid": 1,
                    "comm": "worker-a",
                    "cmdline": ("/usr/bin/worker-a", "--serve"),
                    "rss_kb": 260 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": alpha_cg,
                }
                for idx in range(4)
            ),
        ]
        self.proc_root, self.cgroup_root = build_tree(self.root, procs)
        self.history_file.write_text(
            json.dumps([
                {
                    "time": self.now - 60,
                    "procs": {},
                    "zombies": ["201:100"],
                    "zombie_parents": {"201:100": "200:50"},
                    "boot_id": "boot-fixture",
                }
            ]),
            encoding="utf-8",
        )

    def test_clean_owner_filters_findings_and_scopes_skip_hidden(self) -> None:
        all_labels = {"org.kde.yakuake tab 567", "alpha", "my-svc"}

        def run(
            *extra: str,
            answers: tuple[str, ...] = ("y",),
        ) -> tuple[int, str, str, list[Finding], Mock]:
            stopped: list[Finding] = []

            def fake_stop(finding, *args, **kwargs):
                stopped.append(finding)
                return StopResult(finding.key, "SIGTERM", finding.pids, (), ())

            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                patch("ramcleaner.cli.time.time", return_value=self.now),
                patch("ramcleaner.detect.time.time", return_value=self.now),
                patch("builtins.input", side_effect=list(answers)) as mock_input,
                patch("ramcleaner.cli.stop_finding", side_effect=fake_stop),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = main([
                    "clean",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--history-file",
                    str(self.history_file),
                    *extra,
                ])
            return rc, stdout.getvalue(), stderr.getvalue(), stopped, mock_input

        with self.subTest("without_owner_unchanged"):
            rc, out, _, stopped, mock_input = run(answers=("n", "n", "n"))
            self.assertEqual(rc, 0)
            self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 3)
            self.assertEqual(stopped, [])
            positions = [
                out.find("org.kde.yakuake tab 567"),
                out.find("alpha"),
                out.find("my-svc"),
            ]
            self.assertTrue(all(pos != -1 for pos in positions), out)
            self.assertEqual(positions, sorted(positions))

        for pattern, expected_label, expected_pids in (
            ("TAB 567", "org.kde.yakuake tab 567", (100, 101, 102, 103)),
            ("YAKUAKE-1234", "org.kde.yakuake tab 567", (100, 101, 102, 103)),
            ("MY-SVC", "my-svc", (200,)),
            (r"MY\X2DSVC.SERVICE", "my-svc", (200,)),
            ("ALPHA-9999", "alpha", (300, 301, 302, 303)),
        ):
            with self.subTest(pattern=pattern):
                rc, out, _, stopped, mock_input = run("--owner", pattern, answers=("y",))
                self.assertEqual(rc, 0)
                self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")])
                self.assertEqual([finding.owner_label for finding in stopped], [expected_label])
                self.assertEqual([finding.pids for finding in stopped], [expected_pids])
                self.assertIn(expected_label, out)
                for other in all_labels - {expected_label}:
                    self.assertNotIn(other, out)

        with self.subTest("repeated_owner_or_semantics"):
            rc, out, _, stopped, mock_input = run(
                "--owner", "MY-SVC", "--owner", "yakuake-1234", answers=("n", "y"),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")] * 2)
            self.assertEqual([finding.owner_label for finding in stopped], ["my-svc"])
            self.assertEqual([finding.pids for finding in stopped], [(200,)])
            self.assertIn("org.kde.yakuake tab 567", out)
            self.assertIn("my-svc", out)
            self.assertNotIn("alpha", out)

        for pattern in ("no-such-owner", "sub/worker"):
            with self.subTest(unmatched=pattern):
                rc, out, _, stopped, mock_input = run("--owner", pattern, answers=())
                self.assertEqual(rc, 0)
                self.assertEqual(out.strip(), "Findings: none")
                mock_input.assert_not_called()
                self.assertEqual(stopped, [])

        with self.subTest("rule_and_owner_scoping"):
            rc, out, _, stopped, mock_input = run(
                "--rule", "zombie", "--owner", "yakuake", answers=(),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.strip(), "Findings: none")
            mock_input.assert_not_called()
            self.assertEqual(stopped, [])

            rc, out, _, stopped, mock_input = run(
                "--rule", "idle-clones", "--owner", "ALPHA", answers=("y",),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")])
            self.assertEqual([finding.owner_label for finding in stopped], ["alpha"])
            self.assertEqual([finding.pids for finding in stopped], [(300, 301, 302, 303)])
            self.assertNotIn("org.kde.yakuake tab 567", out)
            self.assertNotIn("my-svc", out)

            rc, out, _, stopped, mock_input = run(
                "--rule", "zombie", "--owner", "my-svc", answers=("y",),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")])
            self.assertEqual([finding.owner_label for finding in stopped], ["my-svc"])
            self.assertEqual([finding.pids for finding in stopped], [(200,)])
            self.assertNotIn("org.kde.yakuake tab 567", out)
            self.assertNotIn("alpha", out)

        with self.subTest("skip_hidden_scoped_to_matched_owners"):
            scanned = scan_processes(proc_root=self.proc_root)
            yakuake_job = detect_module.job_key("idle-clones", scanned[100])
            until = self.now + 3600
            expected_iso = datetime.fromtimestamp(until).isoformat(timespec="seconds")
            self.ignored_file.write_text(json.dumps({yakuake_job: until}), encoding="utf-8")

            rc, out, _, stopped, mock_input = run(
                "--owner", "yakuake", "--skip-hidden", answers=(),
            )
            self.assertEqual(rc, 0)
            mock_input.assert_not_called()
            self.assertEqual(stopped, [])
            lines = out.splitlines()
            self.assertIn("org.kde.yakuake tab 567", out)
            self.assertIn(f"  hidden by watch until {expected_iso}; skipped", lines)
            self.assertEqual(lines[-1], "Findings: none")
            self.assertNotIn("alpha", out)
            self.assertNotIn("my-svc", out)

            rc, out, _, stopped, mock_input = run(
                "--owner", "alpha", "--skip-hidden", answers=("y",),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")])
            self.assertEqual([finding.owner_label for finding in stopped], ["alpha"])
            self.assertNotIn("; skipped", out)
            self.assertNotIn("org.kde.yakuake tab 567", out)
            self.assertNotIn("my-svc", out)

            rc, out, _, stopped, mock_input = run(
                "--owner", "yakuake", "--owner", "alpha", "--skip-hidden", answers=("y",),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_input.call_args_list, [call("Stop it? [y/N/d/h/?] ")])
            self.assertEqual([finding.owner_label for finding in stopped], ["alpha"])
            self.assertIn(f"  hidden by watch until {expected_iso}; skipped", out)
            self.assertNotIn("my-svc", out)

        with self.subTest("skip_hidden_skips_ignored_json_when_no_matched_findings"):
            self.ignored_file.write_text("{bad", encoding="utf-8")
            with patch(
                "ramcleaner.cli.read_ignored",
                side_effect=AssertionError("unexpected ignored.json read"),
            ):
                for extra in (
                    ("--owner", "no-such-owner", "--skip-hidden"),
                    ("--rule", "zombie", "--owner", "yakuake", "--skip-hidden"),
                ):
                    rc, out, err, stopped, mock_input = run(*extra, answers=())
                    self.assertEqual(rc, 0, err)
                    self.assertEqual(out.strip(), "Findings: none")
                    self.assertNotIn("cannot read ignored", err)
                    mock_input.assert_not_called()
                    self.assertEqual(stopped, [])

            rc, _, err, stopped, mock_input = run(
                "--owner", "alpha", "--skip-hidden", answers=(),
            )
            self.assertEqual(rc, 1)
            self.assertIn(f"cannot read ignored {self.ignored_file}:", err)
            mock_input.assert_not_called()
            self.assertEqual(stopped, [])

        for argv in (
            ["clean", "--owner", ""],
            ["clean", "--owner", "   "],
            ["clean", "--owner", "\t\n"],
            ["clean", "--owner", "alpha", "--owner", "  "],
        ):
            with self.subTest(blank_argv=argv):
                stderr = io.StringIO()
                with (
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch(
                        "ramcleaner.cli.load_config",
                        side_effect=AssertionError("unexpected config load"),
                    ),
                    patch(
                        "ramcleaner.cli.scan_processes",
                        side_effect=AssertionError("unexpected scan"),
                    ),
                    redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as error,
                ):
                    main(argv)
                self.assertEqual(error.exception.code, 2)
                self.assertIn("--owner", stderr.getvalue())


class CleanUnitPeersTest(unittest.TestCase):
    """clean names a .service unit's other processes before asking to stop its target."""

    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(os.environ, {
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
        })
        environment.start()
        self.addCleanup(environment.stop)

    def _clean(self, grower_cg: str, tree: str) -> tuple[list[tuple[str, str]], str]:
        proc_root, cgroup_root = build_tree(self.root / tree, [
            {"pid": 30, "comm": "indexer", "cmdline": ("/usr/bin/indexer",),
             "rss_kb": 700 * 1024, "cgroup": grower_cg},
            {"pid": 31, "comm": "worker", "cmdline": ("/usr/bin/worker",),
             "rss_kb": 10 * 1024, "cgroup": grower_cg, "ppid": 30},
        ])
        now = 1_700_000_000.0
        identity = {"30:100": exe_id(proc_root, 30)}
        history = self.root / tree / "history.json"
        history.write_text(json.dumps([
            {"time": now - hours * 3600, "boot_id": "boot-fixture", "zombies": [],
             "procs": {"30:100": size * 1024}, "exe_ids": identity}
            for hours, size in ((4, 100), (3, 300), (2, 500), (1, 700))
        ]), encoding="utf-8")
        stdout = io.StringIO()
        # Each event records stdout as it stood when it happened, so order is explicit.
        events: list[tuple[str, str]] = []

        def fake_input(prompt: str) -> str:
            events.append((prompt, stdout.getvalue()))
            return "n"

        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=fake_input),
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main([
                "clean", "--rule", "growth", "--interval", "0",
                "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--history-file", str(history),
            ])
        self.assertEqual(rc, 0)
        mock_stop.assert_not_called()
        return events, stdout.getvalue()

    def test_service_siblings_shown_before_first_prompt(self) -> None:
        unit_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/indexer.service"
        events, output = self._clean(unit_cg, "unit")
        self.assertEqual([prompt for prompt, _ in events], ["Stop it? [y/N/d/h/?] "])
        before = events[0][1].splitlines()
        finding_at = next(i for i, line in enumerate(before) if line.endswith("PIDs: 30"))
        peer_line = (
            "  also in indexer.service: 31 worker "
            "(if a stopped process is the unit's main process, systemd stops these too)"
        )
        self.assertEqual(before[finding_at + 1:], [peer_line])
        self.assertEqual(output.count("also in"), 1)

        scope_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-indexer-1.scope"
        events, output = self._clean(scope_cg, "scope")
        self.assertEqual([prompt for prompt, _ in events], ["Stop it? [y/N/d/h/?] "])
        self.assertIn("PIDs: 30", events[0][1])
        self.assertNotIn("also in", output)


if __name__ == "__main__":
    unittest.main()
