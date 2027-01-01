# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import errno
import inspect
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import Mock, patch

from ramcleaner.actions import (
    StopResult,
    _read_proc,
    match_stop_rule,
    stop_finding,
    stop_rule_preview,
)
from ramcleaner.config import Config
from ramcleaner.detect import Finding, detect
from ramcleaner.procscan import _parse_stat, _parse_status, scan_processes
from tests.fakeproc import build_tree, write_proc


class ActionsTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.specs = [
            {
                "pid": pid,
                "ppid": 20,
                "comm": "bun",
                "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs", "--original"),
                "rss_kb": 256 * 1024,
                "swap_kb": 64 * 1024,
                "start_ticks": 100,
                "cgroup": f"/user.slice/user-1000.slice/app.slice/worker-{pid}.service",
            }
            for pid in (10, 11)
        ]
        self.proc_root, self.cgroup_root = build_tree(self.root, self.specs)
        self.procs = scan_processes(self.proc_root)
        self.finding = Finding(
            key="idle-clones:/app.slice/app.scope:('bun', '/opt/context-mode/start.mjs')",
            rule="idle-clones",
            owner_label="app",
            pids=(10, 11),
            rss_kb=512 * 1024,
            swap_kb=128 * 1024,
            reason="2 idle copies",
            procs=(self.procs[10], self.procs[11]),
        )
        self.now = 0.0
        self.sleeps: list[float] = []
        self.signals: list[tuple[int, int]] = []
        self.runs: list[tuple[list[str], bool, int]] = []
        self.ignore_sigterm: set[int] = set()
        self.zombie_on_sigterm: set[int] = set()
        self.next_token = 100
        self.token_to_pid: dict[int, int] = {}
        self.token_start_ticks: dict[int, int] = {}
        self.opened_tokens: list[int] = []
        self.closed_tokens: list[int] = []
        self.enterContext(patch("ramcleaner.actions._pidfd_ready", self.fake_pidfd_ready))

        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def fake_monotonic(self) -> float:
        return self.now

    def fake_sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds

    def fake_pidfd_open(self, pid: int) -> int:
        pid_dir = self.proc_root / str(pid)
        if not pid_dir.exists():
            raise ProcessLookupError(pid)
        token = self.next_token
        self.next_token += 1
        self.token_to_pid[token] = pid
        stat = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace")
        self.token_start_ticks[token] = _parse_stat(stat)[-1]
        self.opened_tokens.append(token)
        return token

    def fake_pidfd_ready(self, token: int) -> bool:
        self.assertNotIn(token, self.closed_tokens)
        pid_dir = self.proc_root / str(self.token_to_pid[token])
        if not pid_dir.is_dir():
            return True
        stat = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace")
        _, _, state, *_, ticks = _parse_stat(stat)
        if ticks != self.token_start_ticks[token]:
            return True
        if state == "Z":
            status = (pid_dir / "status").read_text(encoding="utf-8")
            return _parse_status(status)[-1] in (0, 1)
        return False

    def fake_send_signal(self, token: int, sig: int) -> None:
        self.assertIn(token, self.token_to_pid)
        self.assertNotIn(token, self.closed_tokens)
        pid = self.token_to_pid[token]
        self.signals.append((pid, sig))
        pid_dir = self.proc_root / str(pid)
        if not pid_dir.exists():
            raise ProcessLookupError(pid)
        if sig == signal.SIGKILL:
            shutil.rmtree(pid_dir)
        elif sig == signal.SIGTERM:
            if pid in self.zombie_on_sigterm:
                spec = next(item for item in self.specs if item["pid"] == pid)
                write_proc(self.proc_root, {**spec, "state": "Z"})
            elif pid not in self.ignore_sigterm:
                shutil.rmtree(pid_dir)

    def fake_close(self, token: int) -> None:
        self.assertIn(token, self.token_to_pid)
        self.assertNotIn(token, self.closed_tokens)
        self.closed_tokens.append(token)

    def fake_run(
        self,
        argv: list[str],
        *,
        stdin: int | None = None,
        check: bool = False,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess:
        self.assertEqual(stdin, subprocess.DEVNULL)
        self.runs.append((argv, check, timeout))
        for pid in self.finding.pids:
            pid_dir = self.proc_root / str(pid)
            if pid_dir.exists():
                shutil.rmtree(pid_dir)
        return subprocess.CompletedProcess(argv, 0)

    def stop(
        self,
        finding: Finding | None = None,
        config: Config | None = None,
        *,
        force: bool = False,
        use_stop_rules: bool = True,
    ) -> StopResult:
        return stop_finding(
            finding or self.finding,
            config or Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=force,
            use_stop_rules=use_stop_rules,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )

    def test_stop_finding_defaults_use_pidfd_bindings(self) -> None:
        parameters = inspect.signature(stop_finding).parameters
        self.assertIs(parameters["pidfd_open"].default, os.pidfd_open)
        self.assertIs(parameters["send_signal"].default, signal.pidfd_send_signal)
        self.assertIs(parameters["close"].default, os.close)

    def test_stop_finding_defaults_use_runtime_bindings(self) -> None:
        parameters = inspect.signature(stop_finding).parameters
        self.assertIs(parameters["run"].default, subprocess.run)
        self.assertIs(parameters["sleep"].default, time.sleep)
        self.assertIs(parameters["monotonic"].default, time.monotonic)

    @contextmanager
    def _mock_live_bindings(self) -> Iterator[Mock]:
        live = Mock(wraps=self)
        names = ("pidfd_open", "send_signal", "close", "run")
        live_defaults = {name: getattr(live, f"fake_{name}") for name in names}
        with (
            patch.multiple(
                "ramcleaner.actions",
                _LIVE_PIDFD_OPEN=live.fake_pidfd_open,
                _LIVE_SEND_SIGNAL=live.fake_send_signal,
                _LIVE_CLOSE=live.fake_close,
                _LIVE_RUN=live.fake_run,
            ),
            patch.dict(stop_finding.__kwdefaults__, live_defaults),
        ):
            yield live

    def test_alternate_roots_block_live_stops(self) -> None:
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        fixture_ops = {
            "pidfd_open": self.fake_pidfd_open,
            "send_signal": self.fake_send_signal,
            "close": self.fake_close,
            "run": self.fake_run,
        }
        expected = StopResult(
            finding_key=self.finding.key,
            method="skipped",
            stopped=(),
            still_alive=(),
            skipped=((10, "alternate scan roots"), (11, "alternate scan roots")),
        )
        with self._mock_live_bindings() as live:
            for roots in ({"proc_root": self.proc_root}, {"cgroup_root": self.cgroup_root}):
                with self.subTest(roots=roots):
                    self.assertEqual(stop_finding(self.finding, config, **roots), expected)
                for name in fixture_ops:
                    with self.subTest(roots=roots, live_operation=name):
                        operations = fixture_ops.copy()
                        del operations[name]
                        result = stop_finding(self.finding, config, **roots, **operations)
                        self.assertEqual(result, expected)

        self.assertEqual(live.mock_calls, [])
        self.assertEqual(self.opened_tokens, [])
        self.assertEqual(self.stop(config=config).stopped, self.finding.pids)
        self.assertEqual(self.runs, [(["fixture-stop"], False, 60)])

    def test_ancestor_procfs_blocks_live_stops(self) -> None:
        mounts = {"/proc": self.proc_root, "/sys/fs/cgroup": self.cgroup_root}
        status = self.proc_root / "self/status"
        status.parent.mkdir()
        pid = os.getpid()
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        with (
            self._mock_live_bindings() as live,
            patch("ramcleaner.actions.Path", side_effect=mounts.__getitem__),
        ):
            # Even identical PID numbers in two namespaces are separate levels.
            status.write_text(f"Pid:\t{pid}\nNSpid:\t{pid}\t{pid}\n", encoding="ascii")
            blocked = stop_finding(self.finding, config)
            reason = "/proc is mounted in an ancestor PID namespace"
            self.assertEqual(
                blocked,
                StopResult(
                    self.finding.key, "skipped", (), (), (), errors=((10, reason), (11, reason)),
                ),
            )
            self.assertEqual(live.mock_calls, [])

            status.write_text(f"Pid:\t{pid}\nNSpid:\t{pid}\n", encoding="ascii")
            allowed = stop_finding(self.finding, config)
            self.assertEqual(allowed.stopped, self.finding.pids)
            live.fake_run.assert_called_once_with(
                ["fixture-stop"], stdin=subprocess.DEVNULL, check=False, timeout=60,
            )

    def test_namespace_init_is_protected_in_scan_and_stop(self) -> None:
        for child, parent in ((30, 10), (31, 11)):
            write_proc(self.proc_root, {"pid": child, "ppid": parent, "state": "Z"})
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        history = [{
            "time": 0.0, "boot_id": "boot-fixture",
            "zombie_parents": {"30:100": "10:100", "31:100": "11:100"},
        }]

        def scan_findings() -> list[Finding]:
            procs = scan_processes(self.proc_root)
            return detect(
                {}, procs, config, 100000.0, 100, history, now=1.0, boot_id="boot-fixture",
                cgroup_root=self.cgroup_root, rules={"zombie"},
            )

        approved = next(finding for finding in scan_findings() if finding.pids == (10,))
        for pid, nested_pids in ((10, "4\t1"), (11, "5\t2")):
            with (self.proc_root / f"{pid}/status").open("a", encoding="ascii") as status:
                status.write(f"NSpid:\t{pid}\t{nested_pids}\n")

        control, = scan_findings()
        self.assertEqual(control.pids, (11,))
        for use_rules in (False, True):
            with self.subTest(use_stop_rules=use_rules):
                result = self.stop(approved, config, force=True, use_stop_rules=use_rules)
                self.assertEqual(result.skipped, ((10, "protected"),))
                self.assertEqual(self.signals, [])
                self.assertEqual(self.runs, [])
        self.assertEqual(self.stop(control, config, use_stop_rules=False).stopped, (11,))

    def test_sigterm_stops_processes(self) -> None:
        result = self.stop()
        self.assertEqual(
            result,
            StopResult(
                finding_key=self.finding.key,
                method="SIGTERM",
                stopped=(10, 11),
                still_alive=(),
                skipped=(),
            ),
        )
        self.assertEqual(
            self.signals,
            [(10, signal.SIGTERM), (11, signal.SIGTERM)],
        )
        self.assertEqual(self.runs, [])

    def test_reaped_child_cpu_invalidates_idle_clone(self) -> None:
        config = Config()
        pids = (10, 11, 12, 13)
        worker = {**self.specs[0], "swap_kb": 0, "cstime": 20}
        for pid in pids:
            write_proc(self.proc_root, {**worker, "pid": pid})
        first = scan_processes(self.proc_root)

        reaper = {**worker, "pid": 11, "cutime": 80}
        write_proc(self.proc_root, reaper)
        second = scan_processes(self.proc_root)
        self.assertEqual((second[11].cpu_ticks, second[11].child_cpu_ticks), (0, 100))
        self.assertEqual(
            detect(first, second, config, 100000.0, 100, [], cgroup_root=self.cgroup_root), [],
        )

        third = scan_processes(self.proc_root)
        finding, = detect(second, third, config, 100000.0, 100, [], cgroup_root=self.cgroup_root)
        self.assertEqual(finding.pids, pids)

        write_proc(self.proc_root, {**reaper, "cstime": 40})
        result = self.stop(finding, config)
        self.assertEqual(result.skipped, ((11, "no longer an idle clone"),))
        self.assertEqual(result.stopped, (10, 12, 13))
        self.assertEqual(self.signals, [(pid, signal.SIGTERM) for pid in (10, 12, 13)])

    def test_waking_sibling_is_skipped_before_sigterm(self) -> None:
        sibling = {**self.specs[1], "cpu_ticks": 2}
        write_proc(self.proc_root, sibling)
        write_proc(self.proc_root, {**sibling, "pid": 12})
        group = replace(
            self.finding, pids=(10, 11, 12), procs=tuple(scan_processes(self.proc_root).values())
        )
        self.ignore_sigterm.add(10)

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if self.token_to_pid[token] == 10 and sig == signal.SIGTERM:
                write_proc(self.proc_root, {**self.specs[0], "cpu_ticks": 1})
                write_proc(self.proc_root, {**sibling, "cpu_ticks": 7})

        result = stop_finding(
            group, Config(term_timeout=1),
            proc_root=self.proc_root, cgroup_root=self.cgroup_root, force=True,
            pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
            run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
        )

        self.assertEqual(
            self.signals, [(10, signal.SIGTERM), (12, signal.SIGTERM), (10, signal.SIGKILL)]
        )
        self.assertEqual(result.skipped, ((11, "no longer an idle clone"),))
        self.assertEqual(result.stopped, (10, 12))
        self.assertEqual(result.still_alive, ())

    def test_owner_transfer_before_sigterm_spares_clone(self) -> None:
        clone = {**self.specs[0], "cgroup": "/source.service"}
        pids = (10, 11, 12)
        for pid in pids:
            write_proc(self.proc_root, {**clone, "pid": pid})
        group = replace(
            self.finding, pids=pids, procs=tuple(scan_processes(self.proc_root).values())
        )

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if self.token_to_pid[token] == 10 and sig == signal.SIGTERM:
                for pid, cgroup in ((11, "/destination.service"), (12, "/source.service/delegated")):
                    write_proc(self.proc_root, {**clone, "pid": pid, "cgroup": cgroup})

        result = stop_finding(
            group, Config(term_timeout=1),
            proc_root=self.proc_root, cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
            run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
        )

        self.assertEqual(self.signals, [(10, signal.SIGTERM), (12, signal.SIGTERM)])
        self.assertEqual(result.skipped, ((11, "no longer an idle clone"),))
        self.assertEqual(result.stopped, (10, 12))
        self.assertEqual(result.still_alive, ())

    def test_growth_stop_requires_the_scanned_owner_path(self) -> None:
        config = Config(min_growth_mb=64)
        finding = self._growth_finding(config)
        worker = self.specs[0]
        # The label and unit name still match in the other slice.
        moved = {**worker, "cgroup": "/other.slice/app.slice/worker-10.service"}
        for rules in (
            {},
            {"stop_rules": (("bun", "fixture-stop"),)},
            {"owner_stop_rules": (("worker-10", "fixture-stop"),)},
        ):
            with self.subTest(rules=rules):
                write_proc(self.proc_root, moved)
                self.signals.clear()
                self.runs.clear()
                result = self.stop(finding, replace(config, **rules))
                self.assertEqual(result.skipped, ((10, "owner changed"),))
                self.assertEqual(self.signals, [])
                self.assertEqual(self.runs, [])
                self._assert_stop_partition(result)

        write_proc(self.proc_root, {**worker, "cgroup": worker["cgroup"] + "/pool"})
        self.assertEqual(self.stop(finding, config).stopped, (10,))
        self.assertEqual(self.signals, [(10, signal.SIGTERM)])

    def test_zombie_parent_owner_rechecked_between_signals(self) -> None:
        stages = (signal.SIGCHLD, signal.SIGTERM, signal.SIGKILL)
        for index, stage in enumerate(stages):
            with self.subTest(before=stage):
                self._reset_stop_tracking()
                finding = self._zombie_finding()
                self.ignore_sigterm.add(20)
                moved = {**asdict(finding.procs[0]), "cgroup": "/other.slice/daemon.service"}

                def send(token: int, sig: int, index: int = index, moved: dict = moved) -> None:
                    self.fake_send_signal(token, sig)
                    if len(self.signals) == index:
                        write_proc(self.proc_root, moved)

                if index == 0:
                    write_proc(self.proc_root, moved)
                result = stop_finding(
                    finding, Config(term_timeout=0), force=True,
                    proc_root=self.proc_root, cgroup_root=self.cgroup_root,
                    pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
                    run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
                )
                self.assertEqual(self.signals, [(20, sig) for sig in stages[:index]])
                self.assertEqual(result.skipped, ((20, "owner changed"),))
                self._assert_stop_partition(result)

    def test_clone_terminal_change_blocks_sigterm(self) -> None:
        worker = {**self.specs[0], "tty_nr": 34817}
        for pid in range(10, 14):
            write_proc(self.proc_root, {**worker, "pid": pid})
        procs = scan_processes(self.proc_root)
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        finding, = detect(procs, procs, config, 100000.0, 100, [], cgroup_root=self.cgroup_root)
        moved = {**worker, "pid": 11, "tty_nr": 34818}
        write_proc(self.proc_root, moved)
        blocked = self.stop(finding, config)
        self.assertIn((11, "no longer an idle clone"), blocked.skipped)
        self.assertEqual(self.runs, [])

        write_proc(self.proc_root, {**worker, "pid": 11})

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if self.token_to_pid[token] == 10 and sig == signal.SIGTERM:
                write_proc(self.proc_root, moved)

        result = stop_finding(
            finding, config, use_stop_rules=False,
            proc_root=self.proc_root, cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
            run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.skipped, ((11, "no longer an idle clone"),))
        self.assertEqual(result.stopped, (10, 12, 13))
        self.assertEqual(self.signals, [(pid, signal.SIGTERM) for pid in (10, 12, 13)])

    def test_first_stop_rechecks_clone_command_and_cwd(self) -> None:
        alias = self.root / "cwd-alias"
        alias.symlink_to(self.proc_root)
        config = Config(min_clones=2, min_group_mb=1, stop_rules=(("worker", "fixture-stop"),))
        excluded = (11, "no longer an idle clone")
        for cmdline, peer_change, sibling_change in (
            (("worker",), {"cwd": alias, "comm": "renamed"}, {"cwd": self.root}),
            (("worker",), {"cwd": alias}, {"cwd": None}),
            (("", "--worker"), {}, {"comm": "job-b"}),
        ):
            with self.subTest(cmdline=cmdline, change=sibling_change):
                self._reset_stop_tracking()
                self.runs.clear()
                worker = {**self.specs[0], "comm": cmdline[0] or "job-a", "cmdline": cmdline}
                sibling = {**worker, "pid": 11}
                write_proc(self.proc_root, worker)
                write_proc(self.proc_root, sibling)
                procs = scan_processes(self.proc_root)
                finding, = detect(
                    procs, procs, config, 100000.0, 100, [], cgroup_root=self.cgroup_root,
                )

                write_proc(self.proc_root, {**worker, **peer_change})
                changed = {**sibling, **sibling_change}
                write_proc(self.proc_root, changed)
                blocked = self.stop(finding, config)
                self.assertEqual(
                    blocked.skipped, (excluded, (10, "rule skipped for unverified member")),
                )
                self.assertEqual(self.runs, [])
                self.assertEqual(self.signals, [])

                write_proc(self.proc_root, sibling)

                def send(token: int, sig: int, changed: dict = changed) -> None:
                    self.fake_send_signal(token, sig)
                    if self.token_to_pid[token] == 10 and sig == signal.SIGTERM:
                        write_proc(self.proc_root, changed)

                direct = stop_finding(
                    finding, config, use_stop_rules=False,
                    proc_root=self.proc_root, cgroup_root=self.cgroup_root,
                    pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
                    run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
                )
                self.assertEqual(self.signals, [(10, signal.SIGTERM)])
                self.assertEqual(direct, StopResult(finding.key, "SIGTERM", (10,), (), (excluded,)))

    def test_moved_language_server_is_skipped(self) -> None:
        worker = {
            **self.specs[0], "comm": "rust-analyzer", "cmdline": ("/usr/bin/rust-analyzer",),
        }
        for pid in range(10, 14):
            write_proc(self.proc_root, {**worker, "pid": pid})
        procs = scan_processes(self.proc_root)
        config = Config()
        finding, = detect(procs, procs, config, 100000.0, 100, [], cgroup_root=self.cgroup_root)

        write_proc(self.proc_root, {**worker, "pid": 11, "cwd": self.root})
        result = self.stop(finding, config)
        self.assertEqual(result.skipped, ((11, "no longer an idle clone"),))
        self.assertEqual(result.stopped, (10, 12, 13))
        self.assertEqual(self.signals, [(pid, signal.SIGTERM) for pid in (10, 12, 13)])

    def test_force_rechecks_clone_cwd_and_owner_but_allows_activity(self) -> None:
        worker = self.specs[0]
        changes = {
            10: {"cwd": self.root},
            11: {"cwd": None},
            12: {"cgroup": "/other.slice/app.slice/worker-10.service"},
            13: {"cgroup": worker["cgroup"] + "/pool", "state": "R", "cpu_ticks": 1},
        }
        for pid in changes:
            write_proc(self.proc_root, {**worker, "pid": pid})
        procs = scan_processes(self.proc_root)
        config = Config(term_timeout=0)
        finding, = detect(procs, procs, config, 100000.0, 100, [], cgroup_root=self.cgroup_root)
        self.ignore_sigterm.update(finding.pids)

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM:
                pid = self.token_to_pid[token]
                write_proc(self.proc_root, {**worker, "pid": pid, **changes[pid]})

        result = stop_finding(
            finding, config, force=True, proc_root=self.proc_root, cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
            run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
        )
        terms = [(pid, signal.SIGTERM) for pid in changes]
        self.assertEqual(self.signals, terms + [(13, signal.SIGKILL)])
        self.assertEqual(
            result.skipped, tuple((pid, "no longer an idle clone") for pid in (10, 11, 12)),
        )
        self.assertEqual(result.stopped, (13,))
        self._assert_stop_partition(result)

    def test_rule_follow_up_allows_activity_but_rechecks_the_approved_workers(self) -> None:
        worker = {**self.specs[0], "comm": "python3", "cmdline": ("python3", "worker.py")}
        changes = {
            10: {"start_ticks": 200},
            11: {"uid": os.getuid() + 1},
            12: {"comm": "gnome-shell"},
            13: {"cgroup": "/other.slice/app.slice/worker-10.service"},
            14: {"cwd": self.root},
            15: {"tty_nr": 42},
            16: {},
        }
        for pid in changes:
            write_proc(self.proc_root, {**worker, "pid": pid})
        procs = scan_processes(self.proc_root)
        config = Config(stop_rules=(("worker", "fixture-stop"),), term_timeout=0)
        finding, = detect(procs, procs, config, 100000.0, 100, [], cgroup_root=self.cgroup_root)
        for pid, change in changes.items():
            write_proc(self.proc_root, {**worker, "pid": pid, "cpu_ticks": 1, **change})

        self.ignore_sigterm.add(16)
        result = self.stop(finding, config, use_stop_rules=False, force=True)
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [(16, signal.SIGTERM), (16, signal.SIGKILL)])
        self.assertEqual(result.stopped, (16,))
        self.assertEqual(result.skipped, (
            (10, "pid reused"), (11, "not permitted"), (12, "protected"),
            (13, "no longer an idle clone"), (14, "no longer an idle clone"),
            (15, "no longer an idle clone"),
        ))
        self._assert_stop_partition(result)

    def test_protection_is_checked_at_each_signal(self) -> None:
        last_sibling = {**self.specs[0], "pid": 12}
        write_proc(self.proc_root, last_sibling)
        group = replace(
            self.finding, pids=(10, 11, 12), procs=tuple(scan_processes(self.proc_root).values())
        )
        zombies = []
        for pid in group.pids:
            child_pid = pid + 20
            write_proc(
                self.proc_root, {"pid": child_pid, "ppid": pid, "state": "Z", "start_ticks": 200}
            )
            zombies.append((child_pid, 200))
        zombie_finding = replace(group, rule="zombie", zombies=tuple(zombies))
        for finding, stages in (
            (group, (signal.SIGTERM, signal.SIGKILL)),
            (zombie_finding, (signal.SIGCHLD, signal.SIGTERM, signal.SIGKILL)),
        ):
            for index, stage in enumerate(stages):
                with self.subTest(rule=finding.rule, stage=stage):
                    self._reset_stop_tracking()
                    for spec in (*self.specs, last_sibling):
                        write_proc(self.proc_root, spec)
                    self.ignore_sigterm.update(finding.pids)

                    def send(token: int, sig: int, stage: int = stage) -> None:
                        self.fake_send_signal(token, sig)
                        if self.token_to_pid[token] == 10 and sig == stage:
                            write_proc(self.proc_root, {**self.specs[1], "comm": "gnome-shell"})

                    result = stop_finding(
                        finding,
                        Config(term_timeout=1),
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                        force=True,
                        pidfd_open=self.fake_pidfd_open,
                        send_signal=send,
                        close=self.fake_close,
                        run=self.fake_run,
                        sleep=self.fake_sleep,
                        monotonic=self.fake_monotonic,
                    )

                    expected = []
                    for step, sig in enumerate(stages):
                        eligible = finding.pids if step < index else (10, 12)
                        expected.extend((pid, sig) for pid in eligible)
                    self.assertEqual(self.signals, expected)
                    self.assertEqual(result.skipped, ((11, "protected"),))
                    self.assertEqual(result.stopped, (10, 12))
                    self.assertEqual(result.still_alive, ())
                    self._assert_stop_partition(result)

    def test_non_utf8_comm_and_cmdline_target_is_stopped(self) -> None:
        stat = self.proc_root / "10/stat"
        stat.write_bytes(stat.read_bytes().replace(b"(bun)", b"(bun\xff)"))
        (self.proc_root / "10/cmdline").write_bytes(b"/usr/bin/bun\x00--arg=\xff\x00")
        procs = scan_processes(self.proc_root)
        self.assertEqual(procs[10].comm, "bun\ufffd")
        self.assertEqual(procs[10].cmdline, ("/usr/bin/bun", "--arg=\ufffd"))
        finding = replace(self.finding, procs=(procs[10], procs[11]))

        result = self.stop(finding)

        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.skipped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.signals, [(10, signal.SIGTERM), (11, signal.SIGTERM)])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_ignoring_sigterm_stays_alive_by_default(self) -> None:
        self.ignore_sigterm.add(11)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )

        self.assertEqual(result.still_alive, (11,))
        self.assertEqual(self.signals, [(10, signal.SIGTERM), (11, signal.SIGTERM)])

    def test_ignoring_sigterm_stays_alive_without_force_and_stops_with_force(self) -> None:
        self.ignore_sigterm.add(11)
        without_force = self.stop(config=Config(term_timeout=1), force=False)
        self.assertEqual(without_force.method, "SIGTERM")
        self.assertEqual(without_force.stopped, (10,))
        self.assertEqual(without_force.still_alive, (11,))
        self.assertEqual(without_force.skipped, ())
        self.assertEqual(
            self.signals,
            [(10, signal.SIGTERM), (11, signal.SIGTERM)],
        )
        self.assertGreaterEqual(self.now, 1.0)

        write_proc(self.proc_root, self.specs[0])
        self.signals.clear()
        self.sleeps.clear()
        self.now = 0.0
        with_force = self.stop(config=Config(term_timeout=1), force=True)
        self.assertEqual(with_force.method, "SIGTERM+SIGKILL")
        self.assertEqual(with_force.stopped, (10, 11))
        self.assertEqual(with_force.still_alive, ())
        self.assertEqual(
            self.signals,
            [
                (10, signal.SIGTERM),
                (11, signal.SIGTERM),
                (11, signal.SIGKILL),
            ],
        )

    def test_exit_during_sigterm_grace_counts_as_stopped(self) -> None:
        self.ignore_sigterm.add(11)

        def sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if len(self.sleeps) == 1:
                shutil.rmtree(self.proc_root / "11")

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.sleeps, [0.2])
        self._assert_stop_partition(result)

    def test_force_waits_for_configured_sigterm_grace(self) -> None:
        self.ignore_sigterm.add(11)

        def sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if self.now >= 2 and (self.proc_root / "11").exists():
                shutil.rmtree(self.proc_root / "11")

        result = stop_finding(
            self.finding,
            Config(term_timeout=3),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.signals, [(10, signal.SIGTERM), (11, signal.SIGTERM)])
        self._assert_stop_partition(result)

    def test_force_sigkills_by_configured_sigterm_timeout(self) -> None:
        self.ignore_sigterm.add(11)
        sigkill_times: list[float] = []

        def send(token: int, sig: int) -> None:
            if sig == signal.SIGKILL:
                sigkill_times.append(self.now)
            self.fake_send_signal(token, sig)

        result = stop_finding(
            self.finding,
            Config(term_timeout=3),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(len(sigkill_times), 1)
        self.assertLessEqual(sigkill_times[0], 3.2)
        self._assert_stop_partition(result)

    def test_force_waits_beyond_default_sigterm_timeout(self) -> None:
        self.ignore_sigterm.add(11)

        def sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if self.now >= 15 and (self.proc_root / "11").exists():
                shutil.rmtree(self.proc_root / "11")

        result = stop_finding(
            self.finding,
            Config(term_timeout=20),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.signals, [(10, signal.SIGTERM), (11, signal.SIGTERM)])
        self._assert_stop_partition(result)

    def test_exit_during_post_sigkill_wait_counts_as_stopped(self) -> None:
        self.ignore_sigterm.add(11)

        def send(token: int, sig: int) -> None:
            if sig == signal.SIGKILL:
                self.signals.append((self.token_to_pid[token], sig))
            else:
                self.fake_send_signal(token, sig)

        def sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if (11, signal.SIGKILL) in self.signals:
                pid_dir = self.proc_root / "11"
                if pid_dir.exists():
                    shutil.rmtree(pid_dir)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertIn((11, signal.SIGKILL), self.signals)
        self._assert_stop_partition(result)

    def test_survivor_after_sigkill_is_still_alive(self) -> None:
        self.ignore_sigterm.add(11)
        post_kill_sleeps: list[float] = []

        def send(token: int, sig: int) -> None:
            if sig == signal.SIGKILL:
                self.signals.append((self.token_to_pid[token], sig))
            else:
                self.fake_send_signal(token, sig)

        def sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if (11, signal.SIGKILL) in self.signals:
                post_kill_sleeps.append(seconds)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertIn(11, result.still_alive)
        self.assertNotIn(11, result.stopped)
        self.assertIn((11, signal.SIGTERM), self.signals)
        self.assertIn((11, signal.SIGKILL), self.signals)
        self.assertTrue(post_kill_sleeps)
        self._assert_stop_partition(result)

    def test_reused_or_gone_pid_is_skipped_and_never_signaled(self) -> None:
        write_proc(self.proc_root, {**self.specs[0], "start_ticks": 999})
        result = self.stop()
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "pid reused"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])

        self.signals.clear()
        write_proc(self.proc_root, {**self.specs[0], "cmdline": ("/bin/other",)})
        result_gone = self.stop()
        self.assertEqual(
            result_gone.skipped,
            ((10, "pid reused"), (11, "gone")),
        )
        self.assertEqual(result_gone.errors, ())
        self.assertEqual(self.signals, [])

    def test_changed_arguments_after_scan_is_skipped_and_never_signaled(self) -> None:
        write_proc(
            self.proc_root,
            {**self.specs[0], "cmdline": (*self.specs[0]["cmdline"][:2], "--changed")},
        )

        result = self.stop()

        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "pid reused"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_changed_argument_bytes_block_stop(self) -> None:
        cmdline = self.proc_root / "10/cmdline"
        cmdline.write_bytes(b"/usr/bin/bun\x00--arg=\xff\x00")
        procs = scan_processes(self.proc_root)
        finding = replace(self.finding, procs=(procs[10], procs[11]))
        cmdline.write_bytes(b"/usr/bin/bun\x00--arg=\xfe\x00")

        result = self.stop(finding)

        self.assertEqual(result.skipped, ((10, "pid reused"),))
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])

    def test_same_argv_exec_invalidates_stop_approval(self) -> None:
        replacement = self.root / "replacement"
        replacement.touch()
        alias = self.root / "alias"
        alias.hardlink_to(self.proc_root / "executable")
        write_proc(self.proc_root, {**self.specs[0], "exe": replacement})
        write_proc(self.proc_root, {**self.specs[1], "exe": alias})

        blocked = self.stop(config=Config(stop_rules=(("bun", "fixture-stop"),)))
        self.assertEqual(
            blocked.skipped, ((10, "pid reused"), (11, "rule skipped for unverified member")),
        )
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])

        direct = self.stop()
        self.assertEqual(direct.skipped, ((10, "pid reused"),))
        self.assertEqual(direct.stopped, (11,))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])

        (self.proc_root / "10/exe").unlink()
        remaining = replace(self.finding, pids=(10,), procs=(self.procs[10],))
        self.assertEqual(self.stop(remaining).skipped, ((10, "protection unverified"),))
        command_scan = replace(remaining, procs=(scan_processes(self.proc_root)[10],))
        self.assertEqual(self.stop(command_scan).stopped, (10,))

    def test_changed_fallback_identity_blocks_stop(self) -> None:
        for pid in self.finding.pids:
            entry = self.proc_root / str(pid)
            (entry / "exe").unlink()
            stat = entry / "stat"
            stat.write_bytes(stat.read_bytes().replace(b"(bun)", b"(bun\r\xff)"))
        procs = scan_processes(self.proc_root)
        finding = replace(self.finding, procs=(procs[10], procs[11]))
        stat = self.proc_root / "10/stat"
        stat.write_bytes(stat.read_bytes().replace(b"(bun\r\xff)", b"(bun\r\xfe)"))
        self.assertEqual(procs[10].comm, scan_processes(self.proc_root)[10].comm)

        blocked = self.stop(finding, Config(stop_rules=(("bun", "fixture-stop"),)))
        self.assertEqual(
            blocked.skipped, ((10, "pid reused"), (11, "rule skipped for unverified member")),
        )
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])

        direct = self.stop(finding)
        self.assertEqual(direct.skipped, ((10, "pid reused"),))
        self.assertEqual(direct.stopped, (11,))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])

    def _growth_finding(self, config: Config) -> Finding:
        history = [
            {"time": stamp, "boot_id": "boot-fixture", "procs": {"10:100": size_mb * 1024},
             "exe_ids": {"10:100": self.procs[10].exe_id}, "zombies": []}
            for stamp, size_mb in enumerate((64, 128, 256, 319))
        ]
        finding, = detect(
            {}, self.procs, config, 100000.0, 100, history, now=4.0, boot_id="boot-fixture",
            cgroup_root=self.cgroup_root,
        )
        return finding

    def test_growth_target_that_grew_further_is_stopped(self) -> None:
        proc = replace(self.procs[10], rss_kb=900 * 1024, swap_kb=0)
        finding = Finding(
            "k", "growth", "worker", (10,), proc.rss_kb, 0, "", procs=(proc,),
            samples=tuple((i, mb * 1024) for i, mb in enumerate((100, 300, 500, 700, 900))),
        )
        write_proc(self.proc_root, {**self.specs[0], "rss_kb": 3000 * 1024, "swap_kb": 0})
        self.assertEqual(self.stop(finding).stopped, (10,))
        self.assertEqual(self.signals, [(10, signal.SIGTERM)])

    def test_growth_recheck_rejects_shrinking_or_missing_anonymous_rss(self) -> None:
        worker = {**self.specs[0], "rss_kb": 1000 * 1024, "swap_kb": 0}
        write_proc(self.proc_root, {**worker, "rss_anon_kb": 900 * 1024})
        proc = scan_processes(self.proc_root)[10]
        finding = Finding(
            "k", "growth", "worker", (10,), proc.rss_kb, 0, "", procs=(proc,),
            samples=tuple((i, mb * 1024) for i, mb in enumerate((100, 300, 500, 700, 900))),
        )
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        for current in ({"rss_anon_kb": 880 * 1024}, {}):
            with self.subTest(current=current):
                write_proc(self.proc_root, {**worker, **current})
                result = self.stop(finding, config)
                self.assertEqual(result.skipped, ((10, "growth subsided"),))
                self.assertEqual(self.runs, [])
                self.assertEqual(self.signals, [])
                self._assert_stop_partition(result)

        # A 1% drop is still allowed, even if file-backed memory has spiked.
        write_proc(self.proc_root, {**worker, "rss_kb": 3100 * 1024, "rss_anon_kb": 891 * 1024})
        self.assertEqual(self.stop(finding).stopped, (10,))
        self.assertEqual(self.signals, [(10, signal.SIGTERM)])

    def test_same_command_after_an_exec_is_not_stopped(self) -> None:
        write_proc(self.proc_root, {**self.specs[0], "startstack": 4096})
        scanned = scan_processes(self.proc_root)[10]
        finding = Finding("k", "growth", "worker", (10,), scanned.rss_kb, 0, "", procs=(scanned,))
        for use_stop_rules in (True, False):
            for stack, skipped in ((8192, ((10, "pid reused"),)), (0, ())):
                with self.subTest(use_stop_rules=use_stop_rules, stack=stack):
                    self._reset_stop_tracking()
                    write_proc(self.proc_root, {**self.specs[0], "startstack": stack})
                    result = self.stop(finding, use_stop_rules=use_stop_rules)
                    self.assertEqual(result.skipped, skipped)
                    self.assertEqual(self.signals, [] if skipped else [(10, signal.SIGTERM)])

    def test_growth_can_subside_only_before_the_first_signal(self) -> None:
        config = Config(min_growth_mb=64, term_timeout=0)
        finding = self._growth_finding(config)
        original = self.procs[10]
        smaller = replace(original, rss_kb=100 * 1024)
        for reads, expected, skipped in (
            ([original, smaller, smaller], [], ((10, "growth subsided"),)),
            ([original, original, smaller], [(10, signal.SIGTERM), (10, signal.SIGKILL)], ()),
        ):
            with self.subTest(expected=expected):
                self._reset_stop_tracking()
                self.ignore_sigterm.add(10)
                write_proc(self.proc_root, self.specs[0])
                with patch("ramcleaner.actions._read_proc", side_effect=reads):
                    result = self.stop(finding, config, force=True)
                self.assertEqual(self.signals, expected)
                self.assertEqual(result.skipped, skipped)
                self._assert_stop_partition(result)

    def test_resolved_idle_and_growth_findings_skip_stop(self) -> None:
        first, second = self.specs
        write_proc(self.proc_root, {**first, "cpu_ticks": 1})
        write_proc(self.proc_root, {**second, "state": "I", "cgroup": second["cgroup"] + "/pool"})

        result = self.stop()

        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.skipped, ((10, "no longer an idle clone"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])
        self._assert_stop_partition(result)
        self.signals.clear()

        rule_config = Config(stop_rules=(("bun", "fixture-stop"),), min_growth_mb=64)
        write_proc(self.proc_root, {**first, "cgroup": "/other.slice/app.slice/worker-10.service"})
        write_proc(self.proc_root, {**second, "state": "R"})
        result = self.stop(config=rule_config)

        self.assertEqual(
            result.skipped, ((10, "no longer an idle clone"), (11, "no longer an idle clone")),
        )
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [])
        self._assert_stop_partition(result)

        # Shrink by over 1% while still above the command's growth threshold.
        config = replace(rule_config, growth_limits=((("/usr/bin/bun",), 128),))
        finding = self._growth_finding(config)
        write_proc(self.proc_root, {**first, "swap_kb": 60 * 1024})
        result = self.stop(finding, config)

        self.assertEqual(result.skipped, ((10, "growth subsided"),))
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [])
        self._assert_stop_partition(result)

    def test_unreaped_exit_is_gone_not_pid_reused(self) -> None:
        write_proc(self.proc_root, {**self.specs[0], "state": "Z", "cmdline": ()})
        result = self.stop()
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "gone"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_reused_after_pidfd_open_is_skipped_and_never_signaled(self) -> None:
        def open_then_reuse_10(pid: int) -> int:
            token = self.fake_pidfd_open(pid)
            if pid == 10:
                write_proc(self.proc_root, {**self.specs[0], "start_ticks": 999})
            return token

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=open_then_reuse_10,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "pid reused"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_protected_comm_is_skipped(self) -> None:
        write_proc(self.proc_root, {**self.specs[0], "comm": "kwin_wayland"})
        result = self.stop(config=Config(protected=("bun",)))
        self.assertEqual(result.stopped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(
            result.skipped,
            ((10, "protected"), (11, "protected")),
        )
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [])

    def test_comm_that_becomes_protected_after_scan_is_skipped(self) -> None:
        write_proc(self.proc_root, {**self.specs[0], "comm": "kwin_wayland"})
        result = self.stop(config=Config(term_timeout=1))
        self.assertEqual(result.stopped, (11,))
        self.assertIn((10, "protected"), result.skipped)
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_scanned_protected_comm_is_skipped(self) -> None:
        finding = replace(
            self.finding,
            procs=(replace(self.procs[10], comm="kwin_wayland"), self.procs[11]),
        )
        for force in (False, True):
            with self.subTest(force=force):
                self._reset_stop_tracking()
                for spec in self.specs:
                    write_proc(self.proc_root, spec)
                if force:
                    self.ignore_sigterm.add(10)

                result = self.stop(finding, force=force)
                self.assertEqual(result.stopped, (11,))
                self.assertEqual(result.still_alive, ())
                self.assertEqual(result.skipped, ((10, "protected"),))
                self.assertNotIn(10, [pid for pid, _ in self.signals])
                self.assertEqual(self.signals, [(11, signal.SIGTERM)])
                self._assert_stop_partition(result)

    def test_cgroup_marked_oomd_spared_between_scan_and_stop_is_skipped(self) -> None:
        live_cgroup = os.fsencode(self.procs[10].cgroup) + b"/jobs\xff "
        spared_dir = self.cgroup_root / os.fsdecode(live_cgroup.lstrip(b"/"))
        spared_dir.mkdir()

        for attr in ("user.oomd_omit", "user.oomd_avoid"):
            with self.subTest(attr=attr):
                for spec in self.specs:
                    write_proc(self.proc_root, spec)
                (self.proc_root / "10/cgroup").write_bytes(b"0::" + live_cgroup + b"\n")
                self.signals.clear()
                self.opened_tokens.clear()
                self.closed_tokens.clear()

                def fake_getxattr(path: str | Path, name: str, attr: str = attr) -> bytes:
                    if Path(path) == spared_dir and name == attr:
                        return b"1"
                    raise OSError(errno.ENODATA, "No data available")

                with patch(
                    "ramcleaner.procscan.os.getxattr", side_effect=fake_getxattr
                ):
                    result = self.stop(config=Config(term_timeout=1))

                self.assertEqual(result.stopped, (11,))
                self.assertEqual(result.still_alive, ())
                self.assertEqual(result.skipped, ((10, "protected"),))
                self.assertEqual(self.signals, [(11, signal.SIGTERM)])
                self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_unmappable_cgroup_blocks_stop(self) -> None:
        proc = self.procs[10]
        unmappable = "/../sibling"
        finding = replace(
            self.finding, procs=(replace(proc, cgroup=unmappable), self.procs[11]),
        )
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        spared_dir = self.cgroup_root / proc.cgroup.lstrip("/")

        def getxattr(path: str | Path, name: str) -> bytes:
            self.assertNotIn("..", Path(path).parts)
            return b"1" if Path(path) == spared_dir and name == "user.oomd_omit" else b"0"

        with patch("ramcleaner.procscan.os.getxattr", getxattr):
            mixed = self.stop(finding, config, force=True)
            self.assertEqual(
                mixed.skipped,
                ((10, "protection unverified"), (11, "rule skipped for unverified member")),
            )
            self.assertEqual(self.runs, [])
            self.assertEqual(self.signals, [])

            (self.proc_root / "10/cgroup").write_text(f"0::{unmappable}\n", encoding="utf-8")
            direct = self.stop(force=True)
        self.assertEqual(direct.skipped, ((10, "protection unverified"),))
        self.assertEqual(direct.stopped, (11,))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])

    def test_unverified_protection_blocks_stop(self) -> None:
        config = Config(min_growth_mb=255)
        rule_config = replace(config, stop_rules=(("bun", "fixture-stop"),))
        finding = self._growth_finding(config)

        def assert_blocked() -> None:
            for stop_config in (config, rule_config):
                result = self.stop(finding, stop_config, force=True)
                self.assertEqual(result.skipped, ((10, "protection unverified"),))
                self.assertEqual(self.signals, [])
                self.assertEqual(self.runs, [])
                self._assert_stop_partition(result)

        (self.proc_root / "10/cgroup").unlink()
        assert_blocked()

        # A verified sibling also matches the same finding-wide rule.
        mixed = self.stop(config=rule_config)
        self.assertEqual(
            mixed.skipped,
            ((10, "protection unverified"), (11, "rule skipped for unverified member")),
        )
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(mixed)

        ancestor = (self.cgroup_root / self.procs[10].cgroup.lstrip("/")).parent
        for error in (errno.EACCES, errno.EIO, errno.ENOENT, errno.ENODATA, errno.EOPNOTSUPP):
            def getxattr(path: str | Path, name: str, error: int = error) -> bytes:
                if Path(path) == ancestor and name == "user.oomd_avoid":
                    raise OSError(error, os.strerror(error))
                raise OSError(errno.ENODATA, "No data available")

            with self.subTest(errno=error), patch("ramcleaner.procscan.os.getxattr", getxattr):
                write_proc(self.proc_root, self.specs[0])
                if error in (errno.EACCES, errno.EIO, errno.ENOENT):
                    assert_blocked()
                else:
                    result = self.stop(finding, config)
                    self.assertEqual(result.stopped, (10,))
                    self.assertEqual(self.signals, [(10, signal.SIGTERM)])
                    self.signals.clear()

    def test_pid_gone_after_pidfd_open_is_skipped(self) -> None:
        def open_then_exit_10(pid: int) -> int:
            token = self.fake_pidfd_open(pid)
            if pid == 10:
                shutil.rmtree(self.proc_root / "10")
            return token

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=open_then_exit_10,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.skipped, ((10, "gone"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])
        self.assertIn(self.opened_tokens[0], self.closed_tokens)

    def test_pidfd_open_permission_denied_is_skipped(self) -> None:
        def deny_10(pid: int) -> int:
            if pid == 10:
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return self.fake_pidfd_open(pid)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=deny_10,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.skipped, ((10, "not permitted"),))
        self.assertEqual(self.signals, [(11, signal.SIGTERM)])

    def test_protected_command_is_never_signaled(self) -> None:
        config = Config(
            term_timeout=1,
            protected_commands=(("/usr/bin/bun", "/opt/context-mode/start.mjs"),),
        )
        self.ignore_sigterm.update(self.finding.pids)
        result = self.stop(config=config, force=True)
        self.assertEqual(result.stopped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "protected"), (11, "protected")))
        self.assertEqual(result.errors, ())
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_nonmatching_stop_rule_stops_processes_with_sigterm(self) -> None:
        result = self.stop(config=Config(stop_rules=(("nonmatching", "ignore this"),)))
        self.assertEqual(self.runs, [])
        self.assertEqual(result.method, "SIGTERM")
        self.assertEqual(
            self.signals,
            [(10, signal.SIGTERM), (11, signal.SIGTERM)],
        )
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())

    def test_matching_stop_rule_runs_split_argv_without_signaling(self) -> None:
        config = Config(
            stop_rules=(
                ("nonmatching", "ignore this"),
                ("context-mode/start\\.mjs", "codex app-server daemon stop"),
            )
        )
        result = self.stop(config=config)
        self.assertEqual(result.method, "rule: codex app-server daemon stop")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())
        self.assertEqual(
            self.runs,
            [(["codex", "app-server", "daemon", "stop"], False, 60)],
        )
        self.assertEqual(self.signals, [])

    def test_daemon_rule_respects_excluded_members(self) -> None:
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        spared_dir = self.cgroup_root / self.procs[11].cgroup.lstrip("/")
        skipped_peer = (10, "rule skipped for unverified member")

        def getxattr(path: str | Path, name: str) -> bytes:
            return b"1" if Path(path) == spared_dir and name == "user.oomd_omit" else b"0"

        with patch("ramcleaner.procscan.os.getxattr", getxattr):
            protected = self.stop(config=config)
        self.assertEqual(
            protected,
            StopResult(self.finding.key, "skipped", (), (), ((11, "protected"), skipped_peer)),
        )
        self._assert_stop_partition(protected)

        error = OSError(errno.EMFILE, "Too many open files")
        open_pidfd = self.fake_pidfd_open

        def limited_open(pid: int) -> int:
            if pid == 11:
                raise error
            return open_pidfd(pid)

        with patch.object(self, "fake_pidfd_open", limited_open):
            unverified = self.stop(config=config)
        self.assertEqual(
            unverified,
            StopResult(
                self.finding.key, "skipped", (), (), (skipped_peer,),
                errors=((11, f"pidfd unavailable: {error}"),),
            ),
        )
        self._assert_stop_partition(unverified)
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])

        verified = self.stop(config=config)
        self.assertEqual(verified.stopped, self.finding.pids)
        self.assertEqual(self.runs, [(["fixture-stop"], False, 60)])
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(verified)

        # A member that already exited does not block the rule for the rest.
        self.runs.clear()
        write_proc(self.proc_root, self.specs[0])
        shutil.rmtree(self.proc_root / "11", ignore_errors=True)
        exited = self.stop(config=config)
        self.assertEqual(exited.skipped, ((11, "gone"),))
        self.assertEqual(self.runs, [(["fixture-stop"], False, 60)])
        self._assert_stop_partition(exited)

    def _detect_worker_clones(self, config: Config) -> Finding:
        worker = {**self.specs[0], "comm": "worker", "cmdline": ("worker", "--serve")}
        write_proc(self.proc_root, worker)
        write_proc(self.proc_root, {**worker, "pid": 11, "cmdline": ("", "--serve")})
        procs = scan_processes(self.proc_root)
        finding, = detect(procs, procs, config, 100000.0, 100, [], cgroup_root=self.cgroup_root)
        return finding

    def test_stop_rule_skipped_when_all_verified_pidfds_are_ready(self) -> None:
        config = Config(stop_rules=(("bun", "fixture-stop"),))
        with patch("ramcleaner.actions._pidfd_ready", return_value=True):
            result = self.stop(config=config, force=True)
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])
        self.assertEqual(
            result, StopResult(self.finding.key, "skipped", (), (), ((10, "gone"), (11, "gone"))),
        )
        self._assert_stop_partition(result)

    def test_stop_rule_must_still_match_after_pidfd_poll(self) -> None:
        config = Config(
            min_clones=2, min_group_mb=1,
            stop_rules=(("^worker ", "stop-A"), ("--serve", "stop-B")),
        )
        finding = self._detect_worker_clones(config)

        def ready(token: int) -> bool:
            # PID 10 exits while PID 11 is being verified.
            if self.token_to_pid[token] == 10 and len(self.opened_tokens) == 2:
                return True
            return self.fake_pidfd_ready(token)

        with patch("ramcleaner.actions._pidfd_ready", ready):
            blocked = self.stop(finding, config)
            self.assertEqual(self.runs, [])
            self.assertEqual(self.signals, [])
            self.assertEqual(
                blocked.skipped, ((10, "gone"), (11, "stop rule changed since preview")),
            )
            self._assert_stop_partition(blocked)

            self._reset_stop_tracking()
            same_rule = replace(config, stop_rules=(("--serve", "stop-B"),))
            allowed = self.stop(finding, same_rule)
        self.assertEqual(allowed, StopResult(finding.key, "rule: stop-B", (11,), (), ((10, "gone"),)))
        self.assertEqual(self.runs, [(["stop-B"], False, 60)])
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(allowed)

    def test_vanished_member_cannot_switch_approved_stop_rule(self) -> None:
        config = Config(
            min_clones=2, min_group_mb=1,
            stop_rules=(("^worker ", "stop-A"), ("--serve", "stop-B")),
        )
        finding = self._detect_worker_clones(config)
        self.assertIn("Stop rule: stop-A\n", stop_rule_preview(finding, config) or "")

        shutil.rmtree(self.proc_root / "10")
        blocked = self.stop(finding, config)
        self.assertEqual(
            blocked,
            StopResult(
                finding.key, "skipped", (), (),
                ((10, "gone"), (11, "stop rule changed since preview")),
            ),
        )
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])

        same_command_config = replace(
            config, stop_rules=(("^worker ", "stop-A"), ("--serve", "stop-A")),
        )
        allowed = self.stop(finding, same_command_config)
        self.assertEqual(
            allowed, StopResult(finding.key, "rule: stop-A", (11,), (), ((10, "gone"),)),
        )
        self.assertEqual(self.runs, [(["stop-A"], False, 60)])
        self.assertEqual(self.signals, [])

    def test_vanished_only_rule_match_does_not_signal(self) -> None:
        config = Config(min_clones=2, min_group_mb=1, stop_rules=(("^worker ", "stop-A"),))
        finding = self._detect_worker_clones(config)
        self.assertIn("Stop rule: stop-A\n", stop_rule_preview(finding, config) or "")
        shutil.rmtree(self.proc_root / "10")
        self.ignore_sigterm.add(11)

        for force in (False, True):
            with self.subTest(force=force):
                blocked = self.stop(finding, config, force=force)
                self.assertEqual(
                    blocked,
                    StopResult(
                        finding.key, "skipped", (), (),
                        ((10, "gone"), (11, "stop rule changed since preview")),
                    ),
                )
                self.assertEqual(self.runs, [])
                self.assertEqual(self.signals, [])

        follow_up = self.stop(
            replace(finding, pids=(11,)), config, force=True, use_stop_rules=False,
        )
        self.assertEqual(follow_up, StopResult(finding.key, "SIGTERM+SIGKILL", (11,), (), ()))
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [(11, signal.SIGTERM), (11, signal.SIGKILL)])

    def test_stop_rule_waits_beyond_default_term_timeout(self) -> None:
        def run(
            argv: list[str],
            *,
            stdin: int,
            check: bool = False,
            timeout: int = 60,
        ) -> subprocess.CompletedProcess:
            self.runs.append((argv, check, timeout))
            return subprocess.CompletedProcess(argv, 0)

        def sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if self.now >= 15:
                for pid in self.finding.pids:
                    pid_dir = self.proc_root / str(pid)
                    if pid_dir.exists():
                        shutil.rmtree(pid_dir)

        result = stop_finding(
            self.finding,
            Config(term_timeout=20, stop_rules=(("start\\.mjs", "codex stop"),)),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=run,
            sleep=sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "rule: codex stop")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.runs, [(["codex", "stop"], False, 60)])
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(result)

    def test_stop_rule_preserves_quoted_argument(self) -> None:
        config = Config(
            stop_rules=(("start\\.mjs", 'stopper --name "two words"'),)
        )
        result = self.stop(config=config)
        self.assertEqual(self.runs, [(["stopper", "--name", "two words"], False, 60)])
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.signals, [])

    def test_first_matching_stop_rule_wins(self) -> None:
        config = Config(
            stop_rules=(
                ("context-mode/start\\.mjs", "codex app-server daemon stop"),
                ("start\\.mjs", "other-stopper stop"),
            )
        )
        self.assertEqual(
            match_stop_rule(list(self.finding.procs), config),
            "codex app-server daemon stop",
        )
        self.assertIsNone(
            match_stop_rule(
                list(self.finding.procs),
                Config(stop_rules=(("nonmatching", "ignore this"),)),
            )
        )
        result = self.stop(config=config)
        self.assertEqual(
            self.runs,
            [(["codex", "app-server", "daemon", "stop"], False, 60)],
        )
        self.assertEqual(result.method, "rule: codex app-server daemon stop")

    def test_failing_stop_rule_reports_survivors_without_raising(self) -> None:
        def missing_command(argv, **kwargs):
            raise FileNotFoundError(2, "No such file or directory", argv[0])

        result = stop_finding(
            self.finding,
            Config(term_timeout=1, stop_rules=(("start\\.mjs", "no-such-stopper"),)),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=missing_command,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertTrue(result.method.startswith("rule failed: no-such-stopper"))
        self.assertEqual(result.still_alive, (10, 11))
        self.assertEqual(self.signals, [])

    def test_timed_out_stop_rule_reports_survivors_without_raising(self) -> None:
        def hung_command(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, 60)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1, stop_rules=(("start\\.mjs", "hung-stopper"),)),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=hung_command,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertTrue(result.method.startswith("rule failed: hung-stopper"))
        self.assertEqual(result.still_alive, (10, 11))
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(result)

    def test_force_never_sigkills_stop_rule_survivors(self) -> None:
        def run(
            argv: list[str],
            *,
            stdin: int,
            check: bool = False,
            timeout: int = 60,
        ) -> subprocess.CompletedProcess:
            self.runs.append((argv, check, timeout))
            return subprocess.CompletedProcess(argv, 0)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1, stop_rules=(("start\\.mjs", "codex stop"),)),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "rule: codex stop")
        self.assertEqual(result.still_alive, (10, 11))
        self.assertEqual(result.stopped, ())
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [(["codex", "stop"], False, 60)])
        self._assert_stop_partition(result)

    def test_use_stop_rules_false_skips_matching_rule_and_sends_sigterm(self) -> None:
        def run(argv, **kwargs):
            self.fail(f"stop rule ran despite use_stop_rules=False: {argv}")

        result = stop_finding(
            self.finding,
            Config(term_timeout=1, stop_rules=(("start\\.mjs", "codex stop"),)),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            use_stop_rules=False,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.signals, [(10, signal.SIGTERM), (11, signal.SIGTERM)])
        # Each SIGTERM went through a pidfd opened for that pid.
        self.assertEqual(sorted(self.token_to_pid.values()), [10, 11])
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))
        self._assert_stop_partition(result)

    def test_stop_rule_nonzero_exit_is_reported_as_failed(self) -> None:
        def run(
            argv: list[str],
            *,
            stdin: int,
            check: bool = False,
            timeout: int = 60,
        ) -> subprocess.CompletedProcess:
            self.runs.append((argv, check, timeout))
            return subprocess.CompletedProcess(argv, 3)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1, stop_rules=(("start\\.mjs", "codex stop"),)),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "rule failed: codex stop (exit status 3)")
        self.assertEqual(result.still_alive, (10, 11))
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(result)

    def test_pid_missing_from_scan_is_never_signaled(self) -> None:
        finding = Finding(**{**self.finding.__dict__, "procs": (self.procs[10],)})
        result = self.stop(finding)
        self.assertEqual(result.skipped, ((11, "not in scan"),))
        self.assertEqual(self.signals, [(10, signal.SIGTERM)])

    def test_permission_denied_is_skipped_not_raised(self) -> None:
        def denied_for_11(token: int, sig: int) -> None:
            if self.token_to_pid[token] == 11:
                raise PermissionError(1, "Operation not permitted")
            self.fake_send_signal(token, sig)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=denied_for_11,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (10,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((11, "not permitted"),))

    def test_pidfd_open_enosys_reports_errors_without_signaling(self) -> None:
        error = OSError(errno.ENOSYS, "Function not implemented")
        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=Mock(side_effect=error),
            send_signal=self.fake_send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())
        reason = f"pidfd unavailable: {error}"
        self.assertEqual(result.errors, ((10, reason), (11, reason)))
        self.assertEqual(self.signals, [])
        self.assertEqual(self.opened_tokens, [])
        self.assertEqual(self.closed_tokens, [])

    def test_proc_read_exhaustion_fails_stop(self) -> None:
        target = self.proc_root / "10/cmdline"
        cmdline = target.read_bytes()
        read_bytes = Path.read_bytes
        for code in (errno.EMFILE, errno.ENFILE):
            error = OSError(code, os.strerror(code))
            for reads in ((error,), (cmdline, error)):
                with self.subTest(errno=code, failed_read=len(reads)):
                    self._reset_stop_tracking()
                    write_proc(self.proc_root, self.specs[1])
                    read_cmdline = Mock(side_effect=reads)

                    def read(path: Path, read_cmdline: Mock = read_cmdline) -> bytes:
                        if path == target:
                            self.assertIn(10, self.token_to_pid.values())
                            return read_cmdline()
                        return read_bytes(path)

                    with patch.object(Path, "read_bytes", read):
                        result = self.stop(force=True)

                    self.assertEqual(result.errors, ((10, f"proc read failed: {error}"),))
                    self.assertEqual(self.signals, [(11, signal.SIGTERM)])
                    self.assertEqual(result.stopped, (11,))
                    self.assertEqual(result.still_alive, ())
                    self.assertEqual(result.skipped, ())
                    self.assertCountEqual(self.closed_tokens, self.opened_tokens)

    def test_every_opened_token_is_closed_on_all_paths(self) -> None:
        def reset_procs() -> None:
            for spec in self.specs:
                write_proc(self.proc_root, spec)
            self.opened_tokens.clear()
            self.closed_tokens.clear()
            self.ignore_sigterm.clear()

        # SIGTERM path
        reset_procs()
        self.stop()
        self.assertEqual(len(self.opened_tokens), 2)
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

        # force path
        reset_procs()
        self.ignore_sigterm.add(11)
        self.stop(force=True)
        self.assertEqual(len(self.opened_tokens), 2)
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

        # rule path
        reset_procs()
        self.stop(config=Config(stop_rules=(("start\\.mjs", "codex stop"),)))
        self.assertEqual(len(self.opened_tokens), 2)
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

        # all-skipped path
        reset_procs()
        self.stop(config=Config(protected=("bun",)))
        self.assertEqual(len(self.opened_tokens), 2)
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

        # unexpected OSError from send_signal
        reset_procs()

        def failing_send_signal(token: int, sig: int) -> None:
            raise OSError(errno.EINVAL, "Invalid argument")

        with self.assertRaises(OSError):
            stop_finding(
                self.finding,
                Config(term_timeout=1),
                proc_root=self.proc_root,
                cgroup_root=self.cgroup_root,
                pidfd_open=self.fake_pidfd_open,
                send_signal=failing_send_signal,
                close=self.fake_close,
                run=self.fake_run,
                sleep=self.fake_sleep,
                monotonic=self.fake_monotonic,
            )
        self.assertEqual(len(self.opened_tokens), 2)
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_zombie_counts_as_exited(self) -> None:
        self.zombie_on_sigterm.add(10)
        result = self.stop()
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())

    def test_exit_and_reap_require_positive_evidence(self) -> None:
        def send(token: int, sig: int) -> None:
            pid = self.token_to_pid[token]
            self.signals.append((pid, sig))
            if sig == signal.SIGTERM:
                if pid == 10:
                    (self.proc_root / "10/status").unlink()
                else:
                    write_proc(self.proc_root, {**self.specs[1], "state": "Z", "threads": 2})

        def ready(token: int) -> bool:
            self.assertNotIn(token, self.closed_tokens)
            return (self.token_to_pid[token], signal.SIGKILL) in self.signals and self.now >= 0.2

        for force in (False, True):
            with self.subTest(force=force):
                self._reset_stop_tracking()
                for spec in self.specs:
                    write_proc(self.proc_root, spec)
                result = stop_finding(
                    self.finding, Config(term_timeout=0), force=force,
                    proc_root=self.proc_root, cgroup_root=self.cgroup_root,
                    pidfd_open=self.fake_pidfd_open, pidfd_ready=ready,
                    send_signal=send, close=self.fake_close, run=self.fake_run,
                    sleep=self.fake_sleep, monotonic=self.fake_monotonic,
                )
                self.assertEqual(result.stopped, (11,) if force else ())
                self.assertEqual(result.still_alive, () if force else (10, 11))
                self.assertEqual(result.skipped, ((10, "protection unverified"),) if force else ())
                self.assertEqual(self.sleeps, [0.2] if force else [])
                self._assert_stop_partition(result)

        self.assertEqual(
            _read_proc(self.proc_root, 11),
            replace(self.procs[11], state="Z", threads=2, exe_id=None, cwd_id=None),
        )
        self._reset_stop_tracking()
        finding = self._zombie_finding()
        child_stat = self.proc_root / "30/stat"

        def replace_child(seconds: float) -> None:
            self.fake_sleep(seconds)
            if len(self.sleeps) == 1:
                child_stat.unlink()
            else:
                write_proc(self.proc_root, {"pid": 30, "start_ticks": 999})

        read_text = Path.read_text

        def deny_child_stat(path: Path, *args, **kwargs) -> str:
            if path == child_stat and (20, signal.SIGCHLD) in self.signals and not self.sleeps:
                raise PermissionError(errno.EACCES, "Permission denied")
            return read_text(path, *args, **kwargs)

        with patch.object(Path, "read_text", deny_child_stat):
            result = stop_finding(
                finding, Config(term_timeout=1),
                proc_root=self.proc_root, cgroup_root=self.cgroup_root,
                pidfd_open=self.fake_pidfd_open, pidfd_ready=self.fake_pidfd_ready,
                send_signal=self.fake_send_signal, close=self.fake_close, run=self.fake_run,
                sleep=replace_child, monotonic=self.fake_monotonic,
            )
        self.assertEqual(result, StopResult(finding.key, "SIGCHLD (zombies reaped: 30)", (), (), ()))
        self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
        self.assertEqual(self.sleeps, [0.2, 0.2])
        self._assert_stop_partition(result)

    def _assert_stop_partition(self, result: StopResult) -> None:
        skipped_pids = {pid for pid, _reason in result.skipped}
        self.assertTrue(set(result.stopped).isdisjoint(result.still_alive))
        self.assertTrue(set(result.stopped).isdisjoint(skipped_pids))
        self.assertTrue(set(result.still_alive).isdisjoint(skipped_pids))
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_pid_gone_before_sigterm_counts_as_stopped(self) -> None:
        def send(token: int, sig: int) -> None:
            if sig == signal.SIGTERM and self.token_to_pid[token] == 10:
                shutil.rmtree(self.proc_root / "11")
            self.fake_send_signal(token, sig)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=False,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())
        self._assert_stop_partition(result)

    def test_force_skips_cmdline_change_as_pid_reused(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM and self.token_to_pid[token] == 10:
                write_proc(self.proc_root, {**self.specs[0], "cmdline": ("/bin/other",)})

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "pid reused"),))
        self.assertEqual(
            self.signals,
            [
                (10, signal.SIGTERM),
                (11, signal.SIGTERM),
                (11, signal.SIGKILL),
            ],
        )
        self._assert_stop_partition(result)

    def test_force_skips_comm_that_became_protected(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM and self.token_to_pid[token] == 10:
                write_proc(self.proc_root, {**self.specs[0], "comm": "kwin_wayland"})

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "protected"),))
        self.assertNotIn((10, signal.SIGKILL), self.signals)
        self.assertIn((11, signal.SIGKILL), self.signals)
        self._assert_stop_partition(result)

    def test_force_changed_arguments_before_sigkill_is_skipped(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM and self.token_to_pid[token] == 10:
                write_proc(
                    self.proc_root,
                    {**self.specs[0], "cmdline": (*self.specs[0]["cmdline"][:2], "--changed")},
                )

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "pid reused"),))
        self.assertEqual(
            self.signals,
            [
                (10, signal.SIGTERM),
                (11, signal.SIGTERM),
                (11, signal.SIGKILL),
            ],
        )
        self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))
        self._assert_stop_partition(result)

    def test_force_sigkill_permission_denied_skips_and_continues(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            if sig == signal.SIGKILL and self.token_to_pid[token] == 10:
                raise PermissionError(1, "Operation not permitted")
            self.fake_send_signal(token, sig)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "not permitted"),))
        self.assertEqual(
            self.signals,
            [
                (10, signal.SIGTERM),
                (11, signal.SIGTERM),
                (11, signal.SIGKILL),
            ],
        )
        self._assert_stop_partition(result)

    def test_force_start_ticks_change_during_wait_stays_stopped(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM and self.token_to_pid[token] == 10:
                write_proc(self.proc_root, {**self.specs[0], "start_ticks": 999})

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())
        self.assertNotIn((10, signal.SIGKILL), self.signals)
        self.assertIn((11, signal.SIGKILL), self.signals)
        self._assert_stop_partition(result)

    def test_force_survivor_exiting_before_sigkill_counts_as_stopped(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def ending_10_at_grace(kind: str):
            ended = False

            # Fires on the deadline check, after the grace wait already counted 10 alive.
            def monotonic() -> float:
                nonlocal ended
                if self.now >= 1.0 and not ended:
                    ended = True
                    if kind == "gone":
                        shutil.rmtree(self.proc_root / "10")
                    else:
                        write_proc(self.proc_root, {**self.specs[0], "state": "Z", "cmdline": ()})
                return self.now

            return monotonic

        for kind in ("gone", "zombie"):
            with self.subTest(kind=kind):
                for spec in self.specs:
                    write_proc(self.proc_root, spec)
                self.now = 0.0
                self.signals.clear()
                self.opened_tokens.clear()
                self.closed_tokens.clear()
                result = stop_finding(
                    self.finding,
                    Config(term_timeout=1),
                    proc_root=self.proc_root,
                    cgroup_root=self.cgroup_root,
                    force=True,
                    pidfd_open=self.fake_pidfd_open,
                    send_signal=self.fake_send_signal,
                    close=self.fake_close,
                    run=self.fake_run,
                    sleep=self.fake_sleep,
                    monotonic=ending_10_at_grace(kind),
                )
                self.assertEqual(result.method, "SIGTERM+SIGKILL")
                self.assertEqual(result.stopped, (10, 11))
                self.assertEqual(result.still_alive, ())
                self.assertEqual(result.skipped, ())
                self.assertNotIn((10, signal.SIGKILL), self.signals)
                self._assert_stop_partition(result)

    def test_force_sigkill_on_an_exited_pid_counts_as_stopped(self) -> None:
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            if sig == signal.SIGKILL and self.token_to_pid[token] == 10:
                shutil.rmtree(self.proc_root / "10")
                raise ProcessLookupError(10)
            self.fake_send_signal(token, sig)

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (10, 11))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ())
        self._assert_stop_partition(result)

    def test_foreign_scanned_uid_skips_as_not_permitted(self) -> None:
        foreign_uid = os.getuid() + 1000
        foreign_procs = (
            replace(self.procs[10], uid=foreign_uid),
            replace(self.procs[11], uid=foreign_uid),
        )
        finding = replace(self.finding, procs=foreign_procs)

        result = self.stop(
            finding,
            Config(term_timeout=1, stop_rules=((".*", "never-run"),)),
        )

        self.assertEqual(result.stopped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(
            result.skipped,
            ((10, "not permitted"), (11, "not permitted")),
        )
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [])
        self._assert_stop_partition(result)

    def test_uid_change_before_sigterm_skips_and_excludes_stop_rule(self) -> None:
        foreign_uid = os.getuid() + 1000
        write_proc(self.proc_root, {**self.specs[0], "uid": foreign_uid})
        write_proc(self.proc_root, {**self.specs[1], "uid": foreign_uid})

        result = self.stop(
            config=Config(term_timeout=1, stop_rules=((".*", "never-run"),)),
        )

        self.assertEqual(result.stopped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(
            result.skipped,
            ((10, "not permitted"), (11, "not permitted")),
        )
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [])
        self._assert_stop_partition(result)

    def test_force_skips_uid_change_as_not_permitted_without_sigkill(self) -> None:
        self.ignore_sigterm.update({10, 11})
        foreign_uid = os.getuid() + 1000

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM and self.token_to_pid[token] == 10:
                write_proc(self.proc_root, {**self.specs[0], "uid": foreign_uid})

        result = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )

        self.assertEqual(result.method, "SIGTERM+SIGKILL")
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "not permitted"),))
        self.assertNotIn((10, signal.SIGKILL), self.signals)
        self.assertIn((10, signal.SIGTERM), self.signals)
        self.assertIn((11, signal.SIGKILL), self.signals)
        self._assert_stop_partition(result)

    def test_mixed_uid_finding_stops_own_pid_and_excludes_foreign_from_stop_rule(self) -> None:
        foreign_uid = os.getuid() + 1000
        write_proc(
            self.proc_root,
            {**self.specs[1], "uid": foreign_uid, "cmdline": ("/bin/foreign-only",)},
        )
        procs = (
            self.procs[10],
            scan_processes(self.proc_root, uid=foreign_uid)[11],
        )
        finding = replace(self.finding, procs=procs)

        result = self.stop(
            finding,
            Config(term_timeout=1, stop_rules=(("foreign-only", "never-run"),)),
        )

        self.assertEqual(result.method, "SIGTERM")
        self.assertEqual(result.stopped, (10,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((11, "not permitted"),))
        self.assertEqual(self.signals, [(10, signal.SIGTERM)])
        self.assertEqual(self.runs, [])
        self._assert_stop_partition(result)

    def test_status_without_uid_or_malformed_uid_fails_closed_initial_and_force(self) -> None:
        (self.proc_root / "10/status").write_text("Name:\tbun\nState:\tS\nPid:\t10\n", encoding="utf-8")
        (self.proc_root / "11/status").write_text("Name:\tbun\nUid:\tabc\n", encoding="utf-8")
        initial = self.stop(config=Config(term_timeout=1))
        self.assertEqual(initial.stopped, ())
        self.assertEqual(initial.still_alive, ())
        self.assertEqual(
            initial.skipped,
            ((10, "not permitted"), (11, "not permitted")),
        )
        self.assertEqual(self.signals, [])
        self._assert_stop_partition(initial)

        self.opened_tokens.clear()
        self.closed_tokens.clear()
        self.token_to_pid.clear()
        self.signals.clear()

        # Re-establish valid own-UID initially, then corrupt/strip Uid: before --force SIGKILL.
        write_proc(self.proc_root, self.specs[0])
        write_proc(self.proc_root, self.specs[1])
        self.ignore_sigterm.update({10, 11})

        def send(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGTERM:
                pid = self.token_to_pid[token]
                if pid == 10:
                    (self.proc_root / "10/status").write_text("Name:\tbun\n", encoding="utf-8")
                elif pid == 11:
                    (self.proc_root / "11/status").write_text("Uid:\tbad\n", encoding="utf-8")

        forced = stop_finding(
            self.finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )

        self.assertEqual(forced.method, "SIGTERM+SIGKILL")
        self.assertEqual(forced.stopped, ())
        self.assertEqual(forced.still_alive, ())
        self.assertEqual(
            forced.skipped,
            ((10, "not permitted"), (11, "not permitted")),
        )
        self.assertNotIn((10, signal.SIGKILL), self.signals)
        self.assertNotIn((11, signal.SIGKILL), self.signals)
        self._assert_stop_partition(forced)

    def test_missing_status_file_skips_unverified_target(self) -> None:
        (self.proc_root / "10/status").unlink()

        result = self.stop()
        self.assertEqual(result.stopped, (11,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(result.skipped, ((10, "protection unverified"),))
        self._assert_stop_partition(result)

    def _zombie_finding(self, child_pids: tuple[int, ...] = (30,)) -> Finding:
        parent_spec = {
            "pid": 20,
            "ppid": 1,
            "comm": "daemon",
            "cmdline": ("/usr/bin/daemon", "--serve"),
            "rss_kb": 64 * 1024,
            "swap_kb": 0,
            "start_ticks": 50,
            "cgroup": "/user.slice/user-1000.slice/app.slice/daemon.service",
        }
        write_proc(self.proc_root, parent_spec)
        history_zombies: list[str] = []
        for idx, cpid in enumerate(child_pids):
            ticks = 200 + idx
            write_proc(
                self.proc_root,
                {
                    "pid": cpid,
                    "ppid": 20,
                    "comm": "defunct",
                    "state": "Z",
                    "rss_kb": 0,
                    "swap_kb": 0,
                    "start_ticks": ticks,
                    "cgroup": parent_spec["cgroup"],
                },
            )
            history_zombies.append(f"{cpid}:{ticks}")
        procs = scan_processes(self.proc_root)
        findings = detect(
            procs,
            procs,
            Config(),
            100000.0,
            100,
            [{"time": 900.0, "boot_id": "boot-fixture", "procs": {}, "zombies": history_zombies,
              "zombie_parents": dict.fromkeys(history_zombies, "20:50")}],
            now=1000.0,
            boot_id="boot-fixture",
            cgroup_root=self.cgroup_root,
        )
        zombie_findings = [f for f in findings if f.rule == "zombie"]
        self.assertEqual(len(zombie_findings), 1)
        return zombie_findings[0]

    def test_zombie_child_descriptor_exhaustion_fails_stop(self) -> None:
        finding = self._zombie_finding()
        real_open = os.open

        def check_failure(target: Path | str, failed_check: int, code: int) -> None:
            self._reset_stop_tracking()
            error = OSError(code, os.strerror(code))
            checks = 0

            def limited_open(path, flags, *, dir_fd=None):
                nonlocal checks
                if path == target:
                    checks += 1
                    if checks == failed_check:
                        raise error
                return real_open(path, flags, dir_fd=dir_fd)

            with patch("ramcleaner.actions.os.open", limited_open):
                result = self.stop(finding, force=True)

            self.assertEqual(
                result,
                StopResult(finding.key, "skipped", (), (), (), errors=((20, f"proc read failed: {error}"),)),
            )
            self.assertEqual(self.signals, [])
            self.assertEqual(len(self.opened_tokens), 1)
            self.assertEqual(self.closed_tokens, self.opened_tokens)

        for code in (errno.EMFILE, errno.ENFILE):
            for target in (self.proc_root / "30", "stat", "status"):
                for failed_check in (1, 2):
                    with self.subTest(errno=code, target=target, failed_check=failed_check):
                        check_failure(target, failed_check, code)

    def test_resolved_zombie_skips_parent_actions(self) -> None:
        for pid, change in (
            (30, None),
            (30, {"start_ticks": 999}),
            (30, {"ppid": 1}),
            (30, {"state": "S"}),
            (30, {"threads": 2}),
            (20, {"state": "T"}),
            (20, {"state": "t"}),
            (20, {"state": "X"}),
            (20, {"state": "x"}),
        ):
            with self.subTest(pid=pid, change=change):
                finding = self._zombie_finding()
                if change is None:
                    shutil.rmtree(self.proc_root / str(pid))
                else:
                    proc = scan_processes(self.proc_root)[pid]
                    write_proc(self.proc_root, {**asdict(proc), **change})

                reason = "no reapable zombie children" if pid == 30 else "parent cannot reap"
                expected = StopResult(finding.key, "skipped", (), (), ((20, reason),))
                for rules in ((), (("daemon", "daemonctl stop"),)):
                    result = self.stop(finding, Config(stop_rules=rules), force=True)
                    self.assertEqual(result, expected)
                    self._assert_stop_partition(result)
                self.assertEqual(self.signals, [])
                self.assertEqual(self.runs, [])
                self.assertTrue((self.proc_root / "20").is_dir())

    def test_zombie_resolving_during_escalation_spares_parent(self) -> None:
        for first_signal in (signal.SIGCHLD, signal.SIGTERM):
            with self.subTest(first_signal=first_signal):
                self._reset_stop_tracking()
                finding = self._zombie_finding()
                self.ignore_sigterm.add(20)

                def send(token: int, sig: int) -> None:
                    self.fake_send_signal(token, sig)
                    if sig == signal.SIGCHLD:
                        write_proc(
                            self.proc_root, {"pid": 30, "ppid": 1, "state": "Z", "start_ticks": 200}
                        )
                    elif sig == signal.SIGTERM:
                        shutil.rmtree(self.proc_root / "30")

                result = stop_finding(
                    finding, Config(term_timeout=1, stop_rules=(("daemon", "daemonctl stop"),)),
                    proc_root=self.proc_root, cgroup_root=self.cgroup_root, force=True,
                    use_stop_rules=False,
                    nudge_zombie_parent=first_signal == signal.SIGCHLD,
                    pidfd_open=self.fake_pidfd_open, send_signal=send, close=self.fake_close,
                    run=self.fake_run, sleep=self.fake_sleep, monotonic=self.fake_monotonic,
                )
                self.assertEqual(self.signals, [(20, first_signal)])
                self.assertEqual(
                    result,
                    StopResult(
                        finding.key, first_signal.name, (), (), ((20, "no reapable zombie children"),)
                    ),
                )
                self._assert_stop_partition(result)

    def test_zombie_reaped_on_sigchld_leaves_parent_alive(self) -> None:
        finding = self._zombie_finding((30, 31))
        self.assertEqual(finding.zombies, ((30, 200), (31, 201)))

        def reap_on_sigchld(token: int, sig: int) -> None:
            self.fake_send_signal(token, sig)
            if sig == signal.SIGCHLD:
                shutil.rmtree(self.proc_root / "30")

        def reap_31_on_sleep(seconds: float) -> None:
            self.fake_sleep(seconds)
            if (self.proc_root / "31").exists():
                shutil.rmtree(self.proc_root / "31")

        result = stop_finding(
            finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=reap_on_sigchld,
            close=self.fake_close,
            run=self.fake_run,
            sleep=reap_31_on_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(
            result,
            StopResult(
                finding_key=finding.key,
                method="SIGCHLD (zombies reaped: 30, 31)",
                stopped=(),
                still_alive=(),
                skipped=(),
            ),
        )
        self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
        self.assertEqual(self.sleeps, [0.2])
        self.assertTrue((self.proc_root / "20").exists())
        self.assertFalse((self.proc_root / "30").exists())
        self._assert_stop_partition(result)

    def test_zombie_staying_after_sigchld_falls_back_to_sigterm_and_force_sigkill(self) -> None:
        finding = self._zombie_finding((30,))
        result = self.stop(finding, Config(term_timeout=1))
        self.assertEqual(
            result,
            StopResult(
                finding_key=finding.key,
                method="SIGCHLD+SIGTERM",
                stopped=(20,),
                still_alive=(),
                skipped=(),
            ),
        )
        self.assertEqual(
            self.signals,
            [(20, signal.SIGCHLD), (20, signal.SIGTERM)],
        )
        self.assertGreaterEqual(self.now, 2.0)
        self._assert_stop_partition(result)

        # Under --force when parent ignores SIGTERM: SIGCHLD, SIGTERM, then SIGKILL.
        self.signals.clear()
        self.sleeps.clear()
        self.opened_tokens.clear()
        self.closed_tokens.clear()
        self.now = 0.0
        finding = self._zombie_finding((30,))
        self.ignore_sigterm.add(20)
        forced = self.stop(finding, Config(term_timeout=1), force=True)
        self.assertEqual(forced.method, "SIGCHLD+SIGTERM+SIGKILL")
        self.assertEqual(forced.stopped, (20,))
        self.assertEqual(forced.still_alive, ())
        self.assertEqual(
            self.signals,
            [(20, signal.SIGCHLD), (20, signal.SIGTERM), (20, signal.SIGKILL)],
        )
        self._assert_stop_partition(forced)

    def test_zombie_parent_failing_uid_pid_reuse_or_protected_check_gets_no_signal(self) -> None:
        foreign_uid = os.getuid() + 1000
        cases = (
            ("uid", {"uid": foreign_uid}, Config(term_timeout=1), ((20, "not permitted"),)),
            ("pid-reuse", {"start_ticks": 999}, Config(term_timeout=1), ((20, "pid reused"),)),
            (
                "protected",
                {},
                Config(term_timeout=1, protected=("daemon",)),
                ((20, "protected"),),
            ),
        )
        for label, override, config, expected_skipped in cases:
            with self.subTest(check=label):
                self.signals.clear()
                self.sleeps.clear()
                self.opened_tokens.clear()
                self.closed_tokens.clear()
                finding = self._zombie_finding((30,))
                if override:
                    write_proc(
                        self.proc_root,
                        {
                            "pid": 20,
                            "ppid": 1,
                            "comm": "daemon",
                            "cmdline": ("/usr/bin/daemon", "--serve"),
                            "rss_kb": 64 * 1024,
                            "swap_kb": 0,
                            "start_ticks": 50,
                            "cgroup": "/user.slice/user-1000.slice/app.slice/daemon.service",
                            **override,
                        },
                    )
                result = self.stop(finding, config)
                self.assertEqual(result.stopped, ())
                self.assertEqual(result.still_alive, ())
                self.assertEqual(result.skipped, expected_skipped)
                self.assertEqual(self.signals, [])
                self._assert_stop_partition(result)

    def test_idle_clones_and_growth_findings_never_get_sigchld(self) -> None:
        config = Config(term_timeout=1, min_growth_mb=255)
        for finding in (self.finding, self._growth_finding(config)):
            with self.subTest(rule=finding.rule):
                for spec in self.specs:
                    write_proc(self.proc_root, spec)
                self.signals.clear()
                self.sleeps.clear()
                self.opened_tokens.clear()
                self.closed_tokens.clear()
                result = self.stop(replace(finding, zombies=((30, 200),)), config)
                self.assertEqual(result.method, "SIGTERM")
                self.assertEqual(result.stopped, finding.pids)
                self.assertEqual(
                    self.signals,
                    [(pid, signal.SIGTERM) for pid in finding.pids],
                )
                self._assert_stop_partition(result)

    def test_matching_stop_rule_on_zombie_finding_runs_instead_of_sigchld(self) -> None:
        finding = self._zombie_finding((30,))
        self.finding = finding
        config = Config(
            term_timeout=1,
            stop_rules=(("daemon --serve", "daemonctl stop"),),
        )
        result = self.stop(finding, config)
        self.assertEqual(result.method, "rule: daemonctl stop")
        self.assertEqual(result.stopped, (20,))
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.signals, [])
        self.assertEqual(self.runs, [(["daemonctl", "stop"], False, 60)])
        self._assert_stop_partition(result)

    def test_parent_refusing_sigchld_nudge_is_never_signalled_further(self) -> None:
        finding = self._zombie_finding((30,))
        signals: list[tuple[int, int]] = []

        def send_signal(token: int, sig: int) -> None:
            pid = self.token_to_pid[token]
            signals.append((pid, sig))
            if sig == signal.SIGCHLD:
                self.signals.append((pid, sig))
                raise PermissionError(errno.EPERM, "Operation not permitted")
            self.fake_send_signal(token, sig)

        result = stop_finding(
            finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            force=True,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send_signal,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(signals, [(20, signal.SIGCHLD)])
        self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
        self.assertEqual(result.skipped, ((20, "not permitted"),))
        self.assertEqual(result.stopped, ())
        self.assertEqual(result.still_alive, ())
        self.assertEqual(self.sleeps, [])
        self._assert_stop_partition(result)

        # Second case: SIGCHLD raises ProcessLookupError and proceeds to SIGTERM.
        self.signals.clear()
        self.sleeps.clear()
        self.opened_tokens.clear()
        self.closed_tokens.clear()
        self.now = 0.0
        finding = self._zombie_finding((30,))
        lookup_signals: list[tuple[int, int]] = []

        def send_signal_lookup(token: int, sig: int) -> None:
            pid = self.token_to_pid[token]
            lookup_signals.append((pid, sig))
            if sig == signal.SIGCHLD:
                self.signals.append((pid, sig))
                raise ProcessLookupError(pid)
            self.fake_send_signal(token, sig)

        result2 = stop_finding(
            finding,
            Config(term_timeout=1),
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            pidfd_open=self.fake_pidfd_open,
            send_signal=send_signal_lookup,
            close=self.fake_close,
            run=self.fake_run,
            sleep=self.fake_sleep,
            monotonic=self.fake_monotonic,
        )
        self.assertEqual(result2.method, "SIGCHLD+SIGTERM")
        self.assertEqual(result2.stopped, (20,))
        self.assertEqual(result2.still_alive, ())
        self.assertEqual(result2.skipped, ())
        self.assertEqual(lookup_signals, [(20, signal.SIGCHLD), (20, signal.SIGTERM)])
        self.assertEqual(self.signals, [(20, signal.SIGCHLD), (20, signal.SIGTERM)])
        self._assert_stop_partition(result2)

    def _reset_stop_tracking(self) -> None:
        self.signals.clear()
        self.sleeps.clear()
        self.opened_tokens.clear()
        self.closed_tokens.clear()
        self.token_to_pid.clear()
        self.token_start_ticks.clear()
        self.ignore_sigterm.clear()
        self.now = 0.0

    def test_zombie_parent_exiting_during_sigchld_wait_gets_no_sigterm(self) -> None:
        parent_cgroup = "/user.slice/user-1000.slice/app.slice/daemon.service"
        for kind in ("gone", "zombie"):
            for force in (False, True):
                with self.subTest(kind=kind, force=force):
                    self._reset_stop_tracking()
                    finding = self._zombie_finding((30,))

                    def sleep_once(seconds: float, kind: str = kind) -> None:
                        self.fake_sleep(seconds)
                        if len(self.sleeps) == 1:
                            if kind == "gone":
                                shutil.rmtree(self.proc_root / "20")
                            else:
                                write_proc(
                                    self.proc_root,
                                    {
                                        "pid": 20,
                                        "ppid": 1,
                                        "comm": "daemon",
                                        "cmdline": (),
                                        "state": "Z",
                                        "rss_kb": 0,
                                        "swap_kb": 0,
                                        "start_ticks": 50,
                                        "cgroup": parent_cgroup,
                                    },
                                )

                    result = stop_finding(
                        finding,
                        Config(term_timeout=1),
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                        force=force,
                        pidfd_open=self.fake_pidfd_open,
                        send_signal=self.fake_send_signal,
                        close=self.fake_close,
                        run=self.fake_run,
                        sleep=sleep_once,
                        monotonic=self.fake_monotonic,
                    )
                    self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
                    self.assertEqual(result.stopped, (20,))
                    self.assertEqual(result.still_alive, ())
                    self.assertEqual(result.skipped, ())
                    self._assert_stop_partition(result)
                    self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_zombie_parent_reused_during_sigchld_wait_is_skipped(self) -> None:
        base_parent = {
            "pid": 20,
            "ppid": 1,
            "comm": "daemon",
            "cmdline": ("/usr/bin/daemon", "--serve"),
            "rss_kb": 64 * 1024,
            "swap_kb": 0,
            "start_ticks": 50,
            "cgroup": "/user.slice/user-1000.slice/app.slice/daemon.service",
        }
        cases = (
            ("start_ticks", {"start_ticks": 999}, Config(term_timeout=1)),
            ("cmdline", {"cmdline": ("/usr/bin/other", "--run")}, Config(term_timeout=1)),
            (
                "protected_command_rewrite",
                {"cmdline": ("/usr/bin/keep", "--safe", "--extra")},
                Config(
                    term_timeout=1,
                    protected_commands=(("/usr/bin/keep", "--safe"),),
                ),
            ),
        )
        for label, override, config in cases:
            for force in (False, True):
                with self.subTest(case=label, force=force):
                    self._reset_stop_tracking()
                    finding = self._zombie_finding((30,))

                    def sleep_once(
                        seconds: float,
                        override: dict[str, object] = override,
                    ) -> None:
                        self.fake_sleep(seconds)
                        if len(self.sleeps) == 1:
                            write_proc(self.proc_root, {**base_parent, **override})

                    result = stop_finding(
                        finding,
                        config,
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                        force=force,
                        pidfd_open=self.fake_pidfd_open,
                        send_signal=self.fake_send_signal,
                        close=self.fake_close,
                        run=self.fake_run,
                        sleep=sleep_once,
                        monotonic=self.fake_monotonic,
                    )
                    self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
                    self.assertEqual(result.stopped, ())
                    self.assertEqual(result.still_alive, ())
                    self.assertEqual(result.skipped, ((20, "pid reused"),))
                    self._assert_stop_partition(result)
                    self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_zombie_parent_uid_change_during_sigchld_wait_is_skipped(self) -> None:
        foreign_uid = os.getuid() + 1000
        base_parent = {
            "pid": 20,
            "ppid": 1,
            "comm": "daemon",
            "cmdline": ("/usr/bin/daemon", "--serve"),
            "rss_kb": 64 * 1024,
            "swap_kb": 0,
            "start_ticks": 50,
            "cgroup": "/user.slice/user-1000.slice/app.slice/daemon.service",
        }
        for kind in ("foreign_uid", "missing_uid", "malformed_uid"):
            for force in (False, True):
                with self.subTest(kind=kind, force=force):
                    self._reset_stop_tracking()
                    finding = self._zombie_finding((30,))

                    def sleep_once(seconds: float, kind: str = kind) -> None:
                        self.fake_sleep(seconds)
                        if len(self.sleeps) == 1:
                            if kind == "foreign_uid":
                                write_proc(self.proc_root, {**base_parent, "uid": foreign_uid})
                            elif kind == "missing_uid":
                                (self.proc_root / "20/status").write_text(
                                    "Name:\tdaemon\nState:\tS\nPid:\t20\n",
                                    encoding="utf-8",
                                )
                            else:
                                (self.proc_root / "20/status").write_text(
                                    "Name:\tdaemon\nUid:\tbad\n",
                                    encoding="utf-8",
                                )

                    result = stop_finding(
                        finding,
                        Config(term_timeout=1),
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                        force=force,
                        pidfd_open=self.fake_pidfd_open,
                        send_signal=self.fake_send_signal,
                        close=self.fake_close,
                        run=self.fake_run,
                        sleep=sleep_once,
                        monotonic=self.fake_monotonic,
                    )
                    self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
                    self.assertEqual(result.stopped, ())
                    self.assertEqual(result.still_alive, ())
                    self.assertEqual(result.skipped, ((20, "not permitted"),))
                    self._assert_stop_partition(result)
                    self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))

    def test_zombie_parent_protected_during_sigchld_wait_is_skipped(self) -> None:
        parent_cgroup = "/user.slice/user-1000.slice/app.slice/daemon.service"
        base_parent = {
            "pid": 20,
            "ppid": 1,
            "comm": "daemon",
            "cmdline": ("/usr/bin/daemon", "--serve"),
            "rss_kb": 64 * 1024,
            "swap_kb": 0,
            "start_ticks": 50,
            "cgroup": parent_cgroup,
        }
        spared_dir = self.cgroup_root / parent_cgroup.lstrip("/")
        cases = (
            ("builtin_comm", "gnome-shell", Config(term_timeout=1), None),
            (
                "config_protected_comm",
                "custom-guard",
                Config(term_timeout=1, protected=("custom-guard",)),
                None,
            ),
            ("oomd_omit", None, Config(term_timeout=1), "user.oomd_omit"),
            ("oomd_avoid", None, Config(term_timeout=1), "user.oomd_avoid"),
        )
        for label, new_comm, config, xattr_name in cases:
            for force in (False, True):
                with self.subTest(case=label, force=force):
                    self._reset_stop_tracking()
                    finding = self._zombie_finding((30,))

                    def sleep_once(
                        seconds: float,
                        new_comm: str | None = new_comm,
                    ) -> None:
                        self.fake_sleep(seconds)
                        if len(self.sleeps) == 1 and new_comm is not None:
                            write_proc(self.proc_root, {**base_parent, "comm": new_comm})

                    def fake_getxattr(
                        path: str | Path,
                        name: str,
                        xattr_name: str | None = xattr_name,
                    ) -> bytes:
                        if (
                            self.sleeps
                            and xattr_name is not None
                            and Path(path) == spared_dir
                            and name == xattr_name
                        ):
                            return b"1"
                        raise OSError(errno.ENODATA, "No data available")

                    with patch(
                        "ramcleaner.procscan.os.getxattr", side_effect=fake_getxattr
                    ):
                        result = stop_finding(
                            finding,
                            config,
                            proc_root=self.proc_root,
                            cgroup_root=self.cgroup_root,
                            force=force,
                            pidfd_open=self.fake_pidfd_open,
                            send_signal=self.fake_send_signal,
                            close=self.fake_close,
                            run=self.fake_run,
                            sleep=sleep_once,
                            monotonic=self.fake_monotonic,
                        )
                    self.assertEqual(self.signals, [(20, signal.SIGCHLD)])
                    self.assertEqual(result.stopped, ())
                    self.assertEqual(result.still_alive, ())
                    self.assertEqual(result.skipped, ((20, "protected"),))
                    self._assert_stop_partition(result)
                    self.assertEqual(sorted(self.closed_tokens), sorted(self.opened_tokens))


class OwnerStopRulesTest(unittest.TestCase):
    # Reuse ActionsTest's pidfd, signal and run fakes without rerunning its tests.
    setUp = ActionsTest.setUp
    fake_monotonic = ActionsTest.fake_monotonic
    fake_sleep = ActionsTest.fake_sleep
    fake_pidfd_open = ActionsTest.fake_pidfd_open
    fake_pidfd_ready = ActionsTest.fake_pidfd_ready
    fake_send_signal = ActionsTest.fake_send_signal
    fake_close = ActionsTest.fake_close
    fake_run = ActionsTest.fake_run
    stop = ActionsTest.stop
    _reset_stop_tracking = ActionsTest._reset_stop_tracking

    USER = f"/user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service"
    UNIT_CG = f"{USER}/background.slice/indexer.service"
    FLATPAK_CG = f"{USER}/app.slice/app-flatpak-org.example.App-123.scope"
    TERMINAL_CG = f"{USER}/app.slice/app-org.kde.konsole-1.scope"
    TAB_CG = f"{TERMINAL_CG}/tab(42).scope"

    def _owner_finding(self, *specs: dict) -> Finding:
        self._reset_stop_tracking()
        self.runs.clear()
        self.specs = [
            {"ppid": 20, "rss_kb": 1024, "start_ticks": 100, **spec} for spec in specs
        ]
        for spec in self.specs:
            write_proc(self.proc_root, spec)
        procs = scan_processes(self.proc_root)
        pids = tuple(spec["pid"] for spec in self.specs)
        self.finding = Finding(
            key=f"idle-clones:{pids}",
            rule="idle-clones",
            owner_label="fixture",
            pids=pids,
            rss_kb=1024 * len(pids),
            swap_kb=0,
            reason="fixture",
            procs=tuple(procs[pid] for pid in pids),
        )
        return self.finding

    def test_owner_rule_requires_one_path_with_only_slices_and_own_manager_above(self) -> None:
        config = Config(owner_stop_rules=(
            ("indexer.service", "stop-indexer"),
            ("org.example.App", "stop-app"),
            ("org.kde.konsole tab 42", "stop-tab"),
        ))
        for paths in (
            (self.UNIT_CG, f"{self.USER}/app.slice/indexer.service"),
            (self.FLATPAK_CG, self.FLATPAK_CG.replace("123.scope", "456.scope")),
            (f"{self.FLATPAK_CG}/indexer.service",),
            (f"{self.USER}/outer.service/app.slice/indexer.service",),
            (f"{self.USER}/outer.scope/app.slice/indexer.service",),
            (f"{self.USER}/delegated/app.slice/indexer.service",),
            (f"/user.slice/user@{os.getuid() + 1}.service/app.slice/indexer.service",),
            (self.TAB_CG,),
        ):
            with self.subTest(paths=paths):
                finding = self._owner_finding(*(
                    {"pid": pid, "cgroup": path} for pid, path in enumerate(paths, 30)
                ))
                self.assertIsNone(match_stop_rule(finding.procs, config))
                self.assertIsNone(stop_rule_preview(finding, config))
                result = self.stop(finding, config)
                self.assertEqual(result.stopped, finding.pids)
                self.assertEqual(self.signals, [(pid, signal.SIGTERM) for pid in finding.pids])
                self.assertEqual(self.runs, [])

        # A system unit that runs as this user is not the user manager's unit of the same name.
        user_rule = Config(owner_stop_rules=(("indexer.service", "systemctl --user stop indexer"),))
        finding = self._owner_finding({"pid": 30, "cgroup": "/system.slice/indexer.service"})
        self.assertIsNone(match_stop_rule(finding.procs, user_rule))
        self.assertEqual(match_stop_rule(finding.procs, config), "stop-indexer")
        finding = self._owner_finding({"pid": 30, "cgroup": self.UNIT_CG})
        self.assertEqual(match_stop_rule(finding.procs, user_rule), "systemctl --user stop indexer")

        finding = self._owner_finding(
            {"pid": 30, "cgroup": "/background.slice/indexer.service/a"},
            {"pid": 31, "cgroup": "/background.slice/indexer.service/b"},
        )
        self.assertEqual(match_stop_rule(finding.procs, config), "stop-indexer")
        self.assertEqual(self.stop(finding, config).stopped, finding.pids)
        self.assertEqual(self.runs, [(["stop-indexer"], False, 60)])
        self.assertEqual(self.signals, [])

    def test_owner_stop_rules_match_unit_and_app_without_matching_tabs(self) -> None:
        indexer = ({"pid": 30, "comm": "node", "cmdline": ("/usr/bin/node", "/opt/indexer/main.js"),
                    "cgroup": self.UNIT_CG},
                   {"pid": 31, "comm": "node", "cmdline": ("/usr/bin/node", "/opt/indexer/worker.js"),
                    "cgroup": self.UNIT_CG})
        app = {"pid": 40, "comm": "example", "cmdline": ("/app/bin/example",),
               "cgroup": self.FLATPAK_CG}
        tab = {"pid": 50, "comm": "agent", "cmdline": ("/usr/bin/agent", "--serve"),
               "cgroup": self.TAB_CG}
        terminal = {"pid": 51, "comm": "konsole", "cmdline": ("/usr/bin/konsole",),
                    "cgroup": self.TERMINAL_CG}
        unit_stop = "systemctl --user stop indexer.service"
        app_stop = "flatpak kill org.example.App"

        # A systemd user unit matches by label and by unit name; the command runs split, no shell.
        for owner in ("indexer", "indexer.service"):
            with self.subTest(owner=owner):
                finding = self._owner_finding(*indexer)
                config = Config(term_timeout=1, owner_stop_rules=(("other", "never-run"),
                                                                  (owner, unit_stop)))
                self.assertEqual(match_stop_rule(finding.procs, config), unit_stop)
                self.assertEqual(
                    stop_rule_preview(finding, config),
                    f"Stop rule: {unit_stop}\n"
                    "This may stop the whole daemon, affecting processes beyond the selected PIDs.",
                )
                result = self.stop(finding, config)
                self.assertEqual(result.method, f"rule: {unit_stop}")
                self.assertEqual(result.stopped, (30, 31))
                self.assertEqual(
                    self.runs, [(["systemctl", "--user", "stop", "indexer.service"], False, 60)]
                )
                self.assertEqual(self.signals, [])

        # A Flatpak app matches by app id and by its scope name.
        for owner in ("org.example.App", "app-flatpak-org.example.App-123.scope"):
            with self.subTest(owner=owner):
                finding = self._owner_finding(app)
                config = Config(term_timeout=1, owner_stop_rules=((owner, app_stop),))
                self.assertIn(f"Stop rule: {app_stop}\n", stop_rule_preview(finding, config) or "")
                result = self.stop(finding, config)
                self.assertEqual(result.method, f"rule: {app_stop}")
                self.assertEqual(self.runs, [(["flatpak", "kill", "org.example.App"], False, 60)])

        # A terminal tab is its own owner: the terminal app's rule never stops work in its tabs.
        terminal_rule = Config(term_timeout=1, owner_stop_rules=(("org.kde.konsole", "never-run"),))
        finding = self._owner_finding(tab)
        self.assertIsNone(match_stop_rule(finding.procs, terminal_rule))
        self.assertIsNone(stop_rule_preview(finding, terminal_rule))
        result = self.stop(finding, terminal_rule)
        self.assertEqual((result.method, result.stopped), ("SIGTERM", (50,)))
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [(50, signal.SIGTERM)])
        finding = self._owner_finding(terminal)
        self.assertEqual(match_stop_rule(finding.procs, terminal_rule), "never-run")
        self.assertIsNone(match_stop_rule(finding.procs[:0], terminal_rule))

        # Every target must belong to the owner, so a finding spanning two owners never matches.
        mixed = self._owner_finding(indexer[0], app)
        both = Config(owner_stop_rules=(("indexer", unit_stop), ("org.example.App", app_stop)))
        self.assertIsNone(match_stop_rule(mixed.procs, both))

        # stop_rules are tried first and win over a matching owner rule.
        finding = self._owner_finding(*indexer)
        precedence = Config(
            term_timeout=1,
            stop_rules=(("indexer/main", "regex-stop"),),
            owner_stop_rules=(("indexer", unit_stop),),
        )
        self.assertEqual(match_stop_rule(finding.procs, precedence), "regex-stop")
        self.assertEqual(self.stop(finding, precedence).method, "rule: regex-stop")

        # An owner rule receives no PID list, so an unverified member blocks it.
        finding = self._owner_finding(*indexer)
        write_proc(self.proc_root, {**self.specs[1], "start_ticks": 999})
        config = Config(term_timeout=1, owner_stop_rules=(("indexer", unit_stop),))
        blocked = self.stop(finding, config)
        self.assertEqual(blocked.method, "skipped")
        self.assertEqual(
            blocked.skipped, ((31, "pid reused"), (30, "rule skipped for unverified member")),
        )
        self.assertEqual(self.runs, [])
        self.assertEqual(self.signals, [])


if __name__ == "__main__":
    unittest.main()
