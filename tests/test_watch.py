# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import dataclasses
import errno
import fcntl
import html
import inspect
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime
from functools import partial
from multiprocessing import get_context
from pathlib import Path
from threading import Event, Thread
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

import ramcleaner.cli as cli_module
import ramcleaner.detect as detect_module
import ramcleaner.notify as notify_module
import ramcleaner.watch as watch_module
from ramcleaner.actions import StopResult, run_approved_stop, stop_finding
from ramcleaner.cli import main
from ramcleaner.config import Config
from ramcleaner.detect import Finding, format_size
from ramcleaner.history import _valid_entry, load_history
from ramcleaner.notify import (
    NotifySend,
    _format_notification,
    run_details_dialog,
    run_hide_dialog,
)
from ramcleaner.owner import resolve_owner
from ramcleaner.procscan import Proc, read_boot_id, scan_processes
from ramcleaner.watch import (
    _journal_prefix,
    _raise_on_sigterm,
    _session_idle,
    _session_locked,
    format_finding,
    format_stop_result,
    load_ignored,
    other_user_groups,
    run_watch,
    save_ignored,
)
from tests.fakeproc import build_tree, exe_id, fixture_user, write_proc


class _FakeNotifier:
    def __init__(self, answers: dict[str, str] | str = "ignore") -> None:
        self.answers = answers
        self.asked: list[list[Finding]] = []
        self.timeouts: list[int] = []
        self.informed: list[tuple[str, str]] = []

    def ask(
        self, findings: list[Finding], timeout_s: int = 600, *, on_hide=None
    ) -> dict[str, str]:
        self.asked.append(list(findings))
        self.timeouts.append(timeout_s)
        answers = {}
        for finding in findings:
            answer = (
                self.answers if isinstance(self.answers, str) else self.answers.get(finding.key, "")
            )
            answers[finding.key] = answer
            if on_hide is not None and answer in notify_module._HIDE_CHOICES:
                on_hide(finding, answer)
        return answers

    def inform(self, summary: str, body: str = "") -> None:
        self.informed.append((summary, body))


class _FakeStopper:
    def __init__(
        self,
        still_alive: tuple[int, ...] = (),
        skipped: tuple[tuple[int, str], ...] = (),
        stopped: tuple[int, ...] = (10, 11, 12, 13),
        method: str = "SIGTERM",
    ) -> None:
        self.still_alive = still_alive
        self.skipped = skipped
        self.stopped = stopped
        self.method = method
        self.calls: list[tuple[Finding, Config, object, object]] = []

    def __call__(
        self,
        finding: Finding,
        config: Config,
        *,
        proc_root: object,
        cgroup_root: object = None,
    ) -> StopResult:
        self.calls.append((finding, config, proc_root, cgroup_root))
        return StopResult(
            finding_key=finding.key,
            method=self.method,
            stopped=self.stopped,
            still_alive=self.still_alive,
            skipped=self.skipped,
        )


class _FakePopen:
    def __init__(
        self,
        argv: list[str],
        stdout_text: str = "",
        returncode: int = 0,
        *,
        expire_on_first_communicate: bool = False,
        expire_cleanup_communicate: bool = False,
        fail_cleanup_wait: bool = False,
        finish_at: float | None = None,
    ) -> None:
        self.argv = argv
        self._stdout_text = stdout_text
        self.returncode = returncode
        self._expire_on_first = expire_on_first_communicate
        self._expire_cleanup = expire_cleanup_communicate
        self._fail_cleanup_wait = fail_cleanup_wait
        # None: already exited. Otherwise the notify clock must reach this time.
        self._finish_at = finish_at
        self.communicated = False
        self.communicate_timeouts: list[float | None] = []
        self.wait_timeouts: list[float | None] = []
        self.killed = False
        self.reaped = False
        self._timed_out = False
        # Cleanup closes any open pipes if communicate fails.
        self.stdout = None
        self.stderr = None

    def kill(self) -> None:
        # Like subprocess, SIGKILL only changes the status of a child still running.
        if self._timed_out or self.poll() is None:
            self.returncode = -signal.SIGKILL
        self.killed = True

    def poll(self) -> int | None:
        if self.killed:
            return self.returncode
        finish_at = self._finish_at
        if finish_at is None:
            return self.returncode
        if notify_module.time.monotonic() >= finish_at:
            return self.returncode
        return None

    def wait(self, timeout: float | None = None) -> int:
        self.wait_timeouts.append(timeout)
        if self._fail_cleanup_wait:
            raise subprocess.TimeoutExpired(self.argv, timeout or 0.0)
        self.reaped = True
        return self.returncode

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        self.communicated = True
        self.communicate_timeouts.append(timeout)
        # Popen.communicate(timeout=0) raises even when the child has already exited.
        if timeout is not None and timeout <= 0:
            raise subprocess.TimeoutExpired(self.argv, timeout)
        if self._expire_on_first:
            self._expire_on_first = False
            self._timed_out = True
            raise subprocess.TimeoutExpired(self.argv, timeout or 0.0)
        if self.killed and self._expire_cleanup:
            raise subprocess.TimeoutExpired(self.argv, timeout or 0.0)
        if self.killed:
            self.reaped = True
        return self._stdout_text, ""


def _assert_positive_timeouts(test: unittest.TestCase, timeouts: list[float | None]) -> None:
    test.assertTrue(timeouts)
    for timeout in timeouts:
        test.assertIsInstance(timeout, (int, float))
        test.assertGreater(timeout, 0)


_STOP_WAIT_NOTICE = (
    "waiting for another ramcleaner run to finish (a watch waits until its "
    "notifications are answered or closed; Ctrl-C quits)"
)


def _main_behind_held_lock(state_dir: Path, argv: list[str]) -> tuple[int, str, str]:
    # Another thread holds watch.lock until the CLI announces its wait (or 10 s pass),
    # then releases it, so a waiting writer can never hang the suite.
    held = Event()
    waiting = Event()
    real_notice = cli_module._print_stop_wait

    def hold_lock() -> None:
        with (state_dir / "watch.lock").open("a", encoding="utf-8") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            held.set()
            waiting.wait(timeout=10)
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def announce() -> None:
        real_notice()
        waiting.set()

    stdout = io.StringIO()
    stderr = io.StringIO()
    holder = Thread(target=hold_lock)
    holder.start()
    try:
        if not held.wait(timeout=10):
            raise AssertionError("lock holder thread did not take watch.lock")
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


class WatchDefaultsTest(unittest.TestCase):
    def test_run_watch_defaults_use_runtime_bindings(self) -> None:
        parameters = inspect.signature(run_watch).parameters
        self.assertIs(parameters["stopper"].default, stop_finding)
        self.assertIs(parameters["now"].default, time.time)
        self.assertIs(parameters["session_locked"].default, watch_module._session_locked)
        self.assertIs(parameters["session_idle"].default, watch_module._session_idle)
        self.assertIs(
            parameters["read_memory_pressure"].default,
            watch_module.read_memory_pressure,
        )
        self.assertIs(
            parameters["read_memory_used_percent"].default,
            watch_module.read_memory_used_percent,
        )
        self.assertIs(cli_module.run_watch, watch_module.run_watch)

    def test_session_locked_defaults_use_subprocess_run(self) -> None:
        parameters = inspect.signature(_session_locked).parameters
        self.assertIs(parameters["run"].default, subprocess.run)

    def test_session_idle_defaults_use_subprocess_run(self) -> None:
        parameters = inspect.signature(_session_idle).parameters
        self.assertIs(parameters["run"].default, subprocess.run)


class WatchTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        # Keep watch tests independent of the host's graphical session.
        session = patch.dict(
            run_watch.__kwdefaults__,
            session_locked=lambda: False,
            session_idle=lambda: False,
        )
        session.start()
        self.addCleanup(session.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_dir = self.root / "state" / "ramcleaner"
        self.history_file = self.state_dir / "history.json"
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

        self.cgroup = "/app.slice/app-org.kde.yakuake-1.scope/tab(850422).scope"
        self.proc_root, self.cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 256 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                    "cpu_ticks": 10,
                    "cgroup": self.cgroup,
                }
                for pid in range(10, 15)
            ]
            + [
                {
                    "pid": 30,
                    "ppid": 20,
                    "comm": "defunct",
                    "state": "Z",
                    "rss_kb": 0,
                    "swap_kb": 0,
                    "start_ticks": 200,
                    "cgroup": self.cgroup,
                }
            ],
        )

    def _args(self, interval: float = 0.0) -> argparse.Namespace:
        return argparse.Namespace(
            interval=interval,
            history_file=self.history_file,
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
        )

    def _other_user_args(self) -> tuple[argparse.Namespace, str]:
        service_uid = 0 if os.getuid() != 0 else 65534
        journald = "/system.slice/systemd-journald.service"
        proc_root, cgroup_root = build_tree(
            self.root / "other-users",
            [
                {
                    "pid": 80,
                    "ppid": 1,
                    "comm": "systemd-journald",
                    "uid": service_uid,
                    "rss_kb": 512 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": journald,
                },
                {
                    "pid": 81,
                    "ppid": 1,
                    "comm": "tiny",
                    "uid": service_uid,
                    "rss_kb": 100 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": "/system.slice/tiny.service",
                },
            ],
        )
        args = argparse.Namespace(
            interval=0.0,
            history_file=self.history_file,
            proc_root=proc_root,
            cgroup_root=cgroup_root,
        )
        _, owner_cg = resolve_owner(journald)
        return args, f"other-user:{owner_cg}"

    def _run_hide(self, config: Config, stamp: float, runner) -> tuple[int, str, str]:
        def fake_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="hide\n")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", return_value=1000.0),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = run_watch(
                self._args(),
                config,
                notifier=NotifySend(dialog_runner=runner),
                now=lambda: stamp,
            )
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_locked_session_records_history_without_asking(self) -> None:
        def fake_run(argv, **kwargs):
            stdout = "c1\n" if argv[1] == "show-user" else "yes\n"
            return subprocess.CompletedProcess(argv, 0, stdout=stdout)

        self.state_dir.mkdir(parents=True)
        original = '{"expired": 1, "active": 2000}\n'
        self.ignored_file.write_text(original, encoding="utf-8")
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1000.0,
                session_locked=lambda: _session_locked(run=fake_run),
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(notifier.informed, [])
        self.assertEqual(stopper.calls, [])
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)
        history = load_history(self.history_file)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["time"], 1000.0)
        self.assertEqual(history[0]["procs"]["10:100"], 320 * 1024)
        self.assertIn("idle-clones", stdout.getvalue())
        self.assertIn("session locked, will ask again\n", stdout.getvalue())

    def test_idle_session_defers_when_defer_when_idle_configured(self) -> None:
        def fake_run(argv, **kwargs):
            stdout = "c1\n" if argv[1] == "show-user" else "yes\n"
            return subprocess.CompletedProcess(argv, 0, stdout=stdout)

        self.state_dir.mkdir(parents=True)
        original = '{"expired": 1, "active": 2000}\n'
        self.ignored_file.write_text(original, encoding="utf-8")
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(defer_when_idle=True),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1000.0,
                session_idle=lambda: _session_idle(run=fake_run),
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(notifier.informed, [])
        self.assertEqual(stopper.calls, [])
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)
        history = load_history(self.history_file)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["time"], 1000.0)
        self.assertEqual(history[0]["procs"]["10:100"], 320 * 1024)
        self.assertIn("idle-clones", stdout.getvalue())
        self.assertIn("session idle, will ask again\n", stdout.getvalue())

    def test_idle_session_asks_when_defer_when_idle_is_false(self) -> None:
        def fake_run(argv, **kwargs):
            stdout = "c1\n" if argv[1] == "show-user" else "yes\n"
            return subprocess.CompletedProcess(argv, 0, stdout=stdout)

        self.state_dir.mkdir(parents=True)
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(defer_when_idle=False),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1000.0,
                session_idle=lambda: _session_idle(run=fake_run),
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertNotEqual(stopper.calls, [])
        self.assertNotIn("session idle", stdout.getvalue())

    def test_idle_session_asks_when_not_idle_or_probe_fails(self) -> None:
        def fake_not_idle_run(argv, **kwargs):
            stdout = "c1\n" if argv[1] == "show-user" else "no\n"
            return subprocess.CompletedProcess(argv, 0, stdout=stdout)

        def fake_failing_run(argv, **kwargs):
            raise OSError("loginctl failure")

        cases = (
            ("not_idle", lambda: _session_idle(run=fake_not_idle_run)),
            ("failing_probe", lambda: _session_idle(run=fake_failing_run)),
            ("session_idle_false", lambda: False),
        )
        for name, idle_func in cases:
            with self.subTest(case=name):
                self.history_file.unlink(missing_ok=True)
                self.ignored_file.unlink(missing_ok=True)
                notifier = _FakeNotifier("stop")
                stopper = _FakeStopper()
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = run_watch(
                        self._args(),
                        Config(defer_when_idle=True),
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 1000.0,
                        session_idle=idle_func,
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(len(notifier.asked), 1)
                self.assertNotEqual(stopper.calls, [])
                self.assertNotIn("session idle", stdout.getvalue())

    def test_quiet_hours_record_history_without_asking(self) -> None:
        cases = (
            (("22:00", "07:00"), 22, 0, True),
            (("22:00", "07:00"), 23, 30, True),
            (("22:00", "07:00"), 3, 0, True),
            (("22:00", "07:00"), 6, 59, True),
            (("22:00", "07:00"), 7, 0, False),
            (("22:00", "07:00"), 21, 59, False),
            (("22:00", "07:00"), 12, 0, False),
            (("09:00", "17:00"), 9, 0, True),
            (("09:00", "17:00"), 16, 59, True),
            (("09:00", "17:00"), 17, 0, False),
            (("09:00", "17:00"), 8, 59, False),
            ((), 3, 0, False),
        )
        for quiet_hours, hour, minute, quiet in cases:
            with self.subTest(quiet_hours=quiet_hours, hour=hour, minute=minute):
                self.history_file.unlink(missing_ok=True)
                self.state_dir.mkdir(parents=True, exist_ok=True)
                original = '{"expired": 1, "active": 9999999999}\n'
                self.ignored_file.write_text(original, encoding="utf-8")
                # A naive datetime is local time, so the case holds in every TZ.
                stamp = datetime(2026, 1, 15, hour, minute).timestamp()
                notifier = _FakeNotifier("stop")
                stopper = _FakeStopper()
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = run_watch(
                        self._args(),
                        Config(quiet_hours=quiet_hours),
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda stamp=stamp: stamp,
                    )
                self.assertEqual(rc, 0)
                history = load_history(self.history_file)
                self.assertEqual(len(history), 1)
                self.assertEqual(history[0]["time"], stamp)
                self.assertIn("idle-clones", stdout.getvalue())
                if quiet:
                    self.assertIn("quiet hours, will ask again\n", stdout.getvalue())
                    self.assertEqual(notifier.asked, [])
                    self.assertEqual(notifier.informed, [])
                    self.assertEqual(stopper.calls, [])
                    self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)
                else:
                    self.assertNotIn("quiet hours", stdout.getvalue())
                    self.assertEqual(len(notifier.asked), 1)
                    self.assertNotEqual(stopper.calls, [])

    def test_min_memory_pressure_holds_asking_until_threshold(self) -> None:
        pressure_file = self.proc_root / "pressure/memory"
        cases = (
            (10, "2.00", False),
            (10, "10.00", True),
            (10, "15.50", True),
            (10, None, True),
            (0, "2.00", True),
            (0, None, True),
        )
        for threshold, avg60, should_ask in cases:
            with self.subTest(threshold=threshold, avg60=avg60):
                self.history_file.unlink(missing_ok=True)
                self.ignored_file.unlink(missing_ok=True)
                if avg60 is None:
                    pressure_file.unlink(missing_ok=True)
                else:
                    pressure_file.parent.mkdir(parents=True, exist_ok=True)
                    pressure_file.write_text(
                        f"some avg10=0.00 avg60={avg60} avg300=0.00 total=100\n"
                        "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                        encoding="utf-8",
                    )
                notifier = _FakeNotifier("stop")
                stopper = _FakeStopper()
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = run_watch(
                        self._args(),
                        Config(min_memory_pressure=threshold),
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 1000.0,
                    )
                self.assertEqual(rc, 0)
                history = load_history(self.history_file)
                self.assertEqual(len(history), 1)
                self.assertEqual(history[0]["time"], 1000.0)
                self.assertIn("idle-clones", stdout.getvalue())
                if not should_ask:
                    self.assertIn(
                        f"memory pressure {float(avg60)}% below {threshold}%, will ask again\n",
                        stdout.getvalue(),
                    )
                    self.assertEqual(notifier.asked, [])
                    self.assertEqual(notifier.informed, [])
                    self.assertEqual(stopper.calls, [])
                    self.assertFalse(self.ignored_file.exists())
                else:
                    self.assertNotIn("memory pressure", stdout.getvalue())
                    self.assertEqual(len(notifier.asked), 1)
                    self.assertNotEqual(stopper.calls, [])

        # Injected reader is also respected.
        self.history_file.unlink(missing_ok=True)
        self.ignored_file.unlink(missing_ok=True)
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(min_memory_pressure=10),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 2000.0,
                read_memory_pressure=lambda _root: 3.5,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(stopper.calls, [])
        self.assertFalse(self.ignored_file.exists())
        self.assertIn("memory pressure 3.5% below 10%, will ask again\n", stdout.getvalue())

    def test_min_memory_used_percent_holds_asking_until_threshold(self) -> None:
        meminfo_file = self.proc_root / "meminfo"
        original_ignored = '{"expired": 1, "active": 9999999999}\n'
        cases: tuple[tuple[int, str | None, str | None], ...] = (
            (80, "MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\n", "50.0"),
            (80, "MemTotal:         100000 kB\nMemAvailable:      20001 kB\n", "79.9"),
            (80, "MemTotal:         100000 kB\nMemAvailable:      20000 kB\n", None),
            (80, "MemTotal:         100000 kB\nMemAvailable:      10000 kB\n", None),
            (80, None, None),
            (80, "MemTotal: bad kB\nMemAvailable: 500 kB\n", None),
            (0, "MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\n", None),
            (0, None, None),
        )
        for threshold, meminfo_text, expected_deferred in cases:
            with self.subTest(threshold=threshold, meminfo=meminfo_text):
                self.history_file.unlink(missing_ok=True)
                self.state_dir.mkdir(parents=True, exist_ok=True)
                self.ignored_file.write_text(original_ignored, encoding="utf-8")
                if meminfo_text is None:
                    meminfo_file.unlink(missing_ok=True)
                else:
                    meminfo_file.write_text(meminfo_text, encoding="utf-8")
                notifier = _FakeNotifier("stop")
                stopper = _FakeStopper()
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = run_watch(
                        self._args(),
                        Config(min_memory_used_percent=threshold),
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 1000.0,
                    )
                self.assertEqual(rc, 0)
                history = load_history(self.history_file)
                self.assertEqual(len(history), 1)
                self.assertEqual(history[0]["time"], 1000.0)
                self.assertEqual(history[0]["procs"]["10:100"], 320 * 1024)
                self.assertIn("idle-clones", stdout.getvalue())
                if expected_deferred is not None:
                    self.assertIn(
                        f"memory used {expected_deferred}% below {threshold}%, will ask again\n",
                        stdout.getvalue(),
                    )
                    self.assertEqual(notifier.asked, [])
                    self.assertEqual(notifier.informed, [])
                    self.assertEqual(stopper.calls, [])
                    self.assertEqual(
                        self.ignored_file.read_text(encoding="utf-8"), original_ignored
                    )
                else:
                    self.assertNotIn("memory used", stdout.getvalue())
                    self.assertEqual(len(notifier.asked), 1)
                    self.assertNotEqual(stopper.calls, [])

        # Injected reader is respected.
        self.history_file.unlink(missing_ok=True)
        self.ignored_file.unlink(missing_ok=True)
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(min_memory_used_percent=80),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 2000.0,
                read_memory_used_percent=lambda _root: 42.5,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(notifier.informed, [])
        self.assertEqual(stopper.calls, [])
        self.assertFalse(self.ignored_file.exists())
        self.assertIn("memory used 42.5% below 80%, will ask again\n", stdout.getvalue())

        # Journal stream adds <6> info prefix to deferral line and <5> to findings.
        self.history_file.unlink(missing_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text(original_ignored, encoding="utf-8")
        meminfo_file.write_text(
            "MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\n",
            encoding="utf-8",
        )
        out_path = self.root / "memused-journal-stdout.txt"
        out_path.unlink(missing_ok=True)
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        with out_path.open("w", encoding="utf-8") as out:
            info = os.fstat(out.fileno())
            with (
                patch.dict(os.environ, {"JOURNAL_STREAM": f"{info.st_dev}:{info.st_ino}"}),
                redirect_stdout(out),
            ):
                rc = run_watch(
                    self._args(),
                    Config(min_memory_used_percent=80),
                    notifier=notifier,
                    stopper=stopper,
                    now=lambda: 3000.0,
                )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(stopper.calls, [])
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original_ignored)
        lines = out_path.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(line.startswith("<5>idle-clones  ") for line in lines), lines)
        self.assertIn("<6>memory used 50.0% below 80%, will ask again", lines)

        # CLI watch loads min_memory_used_percent from config.toml.
        cfg_path = self.root / "config" / "ramcleaner" / "config.toml"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text("min_memory_used_percent = 80\n", encoding="utf-8")
        watch_argv = [
            "watch",
            "--interval",
            "0",
            "--proc-root",
            str(self.proc_root),
            "--cgroup-root",
            str(self.cgroup_root),
            "--history-file",
            str(self.history_file),
        ]
        self.history_file.unlink(missing_ok=True)
        self.ignored_file.write_text(original_ignored, encoding="utf-8")
        notifier = _FakeNotifier("later")
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.NotifySend", return_value=notifier),
            redirect_stdout(stdout),
        ):
            rc = main(watch_argv)
        self.assertEqual(rc, 0)
        self.assertEqual(len(load_history(self.history_file)), 1)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(notifier.informed, [])
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original_ignored)
        self.assertIn("idle-clones", stdout.getvalue())
        self.assertIn("memory used 50.0% below 80%, will ask again\n", stdout.getvalue())

        meminfo_file.write_text(
            "MemTotal:         100000 kB\nMemAvailable:      20000 kB\n",
            encoding="utf-8",
        )
        self.history_file.unlink(missing_ok=True)
        notifier = _FakeNotifier("later")
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.NotifySend", return_value=notifier),
            redirect_stdout(stdout),
        ):
            rc = main(watch_argv)
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertNotIn("memory used", stdout.getvalue())

    def test_session_locked_probe_parses_loginctl(self) -> None:
        cases = [
            ("c1\n", "yes\n", True),
            ("c1\n", "no\n", False),
            ("c1\n", "", False),
            ("c1\n", "unknown\n", False),
            ("\n", "yes\n", False),
        ]
        for error in (
            FileNotFoundError("loginctl"),
            subprocess.TimeoutExpired("loginctl", 2),
            subprocess.CalledProcessError(1, "loginctl"),
            UnicodeError("invalid output"),
        ):
            cases.extend([(error, "yes\n", False), ("c1\n", error, False)])
        for display, locked, expected in cases:
            with self.subTest(display=display, locked=locked):
                calls = []
                replies = iter((display, locked))

                def fake_run(
                    argv, *, capture_output, text, check, timeout,
                    calls=calls, replies=replies,
                ):
                    calls.append(argv)
                    self.assertTrue(capture_output)
                    self.assertTrue(text)
                    self.assertTrue(check)
                    self.assertGreater(timeout, 0)
                    self.assertLessEqual(timeout, 2)
                    reply = next(replies)
                    if isinstance(reply, Exception):
                        raise reply
                    return subprocess.CompletedProcess(argv, 0, stdout=reply)

                self.assertIs(_session_locked(run=fake_run), expected)
                self.assertEqual(
                    calls[0],
                    ["loginctl", "show-user", str(os.getuid()), "-p", "Display", "--value"],
                )
                if isinstance(display, str) and display.strip():
                    self.assertEqual(
                        calls[1],
                        ["loginctl", "show-session", "c1", "-p", "LockedHint", "--value"],
                    )
                else:
                    self.assertEqual(len(calls), 1)

    def test_session_idle_probe_parses_loginctl(self) -> None:
        cases = [
            ("c1\n", "yes\n", True),
            ("c1\n", "no\n", False),
            ("c1\n", "", False),
            ("c1\n", "unknown\n", False),
            ("\n", "yes\n", False),
        ]
        for error in (
            FileNotFoundError("loginctl"),
            subprocess.TimeoutExpired("loginctl", 2),
            subprocess.CalledProcessError(1, "loginctl"),
            UnicodeError("invalid output"),
        ):
            cases.extend([(error, "yes\n", False), ("c1\n", error, False)])
        for display, idle, expected in cases:
            with self.subTest(display=display, idle=idle):
                calls = []
                replies = iter((display, idle))

                def fake_run(
                    argv, *, capture_output, text, check, timeout,
                    calls=calls, replies=replies,
                ):
                    calls.append(argv)
                    self.assertTrue(capture_output)
                    self.assertTrue(text)
                    self.assertTrue(check)
                    self.assertGreater(timeout, 0)
                    self.assertLessEqual(timeout, 2)
                    reply = next(replies)
                    if isinstance(reply, Exception):
                        raise reply
                    return subprocess.CompletedProcess(argv, 0, stdout=reply)

                self.assertIs(_session_idle(run=fake_run), expected)
                self.assertEqual(
                    calls[0],
                    ["loginctl", "show-user", str(os.getuid()), "-p", "Display", "--value"],
                )
                if isinstance(display, str) and display.strip():
                    self.assertEqual(
                        calls[1],
                        ["loginctl", "show-session", "c1", "-p", "IdleHint", "--value"],
                    )
                else:
                    self.assertEqual(len(calls), 1)

    def test_records_history_entry_per_run(self) -> None:
        notifier = _FakeNotifier("ignore")
        with redirect_stdout(io.StringIO()):
            rc1 = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
            rc2 = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1900.0)
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        history = load_history(self.history_file)
        self.assertEqual([entry["time"] for entry in history], [1000.0, 1900.0])
        self.assertEqual(history[0]["procs"]["10:100"], 320 * 1024)
        self.assertEqual(history[0]["zombies"], ["30:200"])
        self.assertEqual(history[0]["zombie_parents"], {})

    def test_file_and_shared_growth_leave_history_and_changes_flat(self) -> None:
        args = self._args()
        args.record_only = True
        for stamp, mb in enumerate((100, 300, 500, 700, 900), 1):
            for pid, field in ((41, "rss_file_kb"), (42, "rss_shmem_kb")):
                write_proc(self.proc_root, {
                    "pid": pid, "rss_kb": (mb + 4) * 1024, field: mb * 1024,
                    "rss_anon_kb": 4 * 1024, "swap_kb": 2 * 1024,
                })
            if stamp < 5:
                self.assertEqual(run_watch(args, Config(), now=lambda stamp=stamp: stamp), 0)

        with patch("ramcleaner.cli.time.time", return_value=5), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main([
                "report", "--rule", "growth", "--changes", "--json",
                "--proc-root", str(self.proc_root), "--cgroup-root", str(self.cgroup_root),
            ]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["changes"], [])
        for entry in load_history(self.history_file):
            for pid in (41, 42):
                self.assertEqual(entry["procs"][f"{pid}:100"], 6 * 1024)

    def test_growth_after_upgrade_waits_for_comparable_scans(self) -> None:
        self.state_dir.mkdir(parents=True)
        legacy = [
            {"time": stamp, "boot_id": "boot-fixture", "zombies": [],
             "exe_ids": {"10:100": exe_id(self.proc_root, 10)}, "procs": {"10:100": mb * 1024}}
            for stamp, mb in enumerate((100, 300, 500, 700), 1)
        ]
        self.history_file.write_text(json.dumps(legacy), encoding="utf-8")
        args = self._args()
        args.rules = ["growth"]
        fresh = (900, 1100, 1300, 1500, 1700)
        for stamp, mb in enumerate(fresh, 5):
            write_proc(self.proc_root, {
                "pid": 10, "rss_kb": (mb + 50) * 1024, "rss_anon_kb": mb * 1024,
            })
            notifier = _FakeNotifier("later")
            with redirect_stdout(io.StringIO()):
                rc = run_watch(args, Config(), notifier=notifier, now=lambda stamp=stamp: stamp)
            self.assertEqual(rc, 0)
            if stamp < 9:
                self.assertEqual(notifier.asked, [])
        finding, = notifier.asked[0]
        self.assertEqual(finding.samples, tuple((t, mb * 1024) for t, mb in enumerate(fresh, 5)))
        history = load_history(self.history_file)
        self.assertEqual(history[:4], legacy)
        change, = detect_module.memory_changes(
            scan_processes(self.proc_root), Config(), history[:-1], 9, boot_id="boot-fixture",
        )
        self.assertEqual((change.start_kb, change.scans), (900 * 1024, 5))

        # A later fallback to VmRSS must not bridge the anonymous readings to 0.4.1.
        write_proc(self.proc_root, {"pid": 10, "rss_kb": 1900 * 1024})
        self.assertEqual(detect_module.memory_changes(
            scan_processes(self.proc_root), Config(), history, 10, boot_id="boot-fixture",
        ), [])

    def test_same_interpreter_exec_and_title_rewrite(self) -> None:
        job = {
            "pid": 42, "comm": "python3", "cmdline": ("python3", "old.py"),
            "startstack": 140737488340000,
        }
        args = self._args()
        args.record_only = True
        for stamp, mb in enumerate((100, 200, 300, 612), 1):
            write_proc(self.proc_root, {**job, "rss_kb": mb * 1024})
            self.assertEqual(run_watch(args, Config(), now=lambda stamp=stamp: stamp), 0)

        for change, expected in (
            ({"cmdline": ("python3", "new.py"), "startstack": 140737488342000}, []),
            ({"startstack": 140737488342000}, []),
            ({"comm": "pool ) worker", "cmdline": ("pool worker: busy", "")}, [42]),
            ({"startstack": 0}, [42]),
        ):
            with self.subTest(change=change):
                write_proc(self.proc_root, {**job, **change, "rss_kb": 700 * 1024})
                with (
                    patch("ramcleaner.cli.time.time", return_value=5),
                    redirect_stdout(io.StringIO()) as out,
                ):
                    rc = main([
                        "report", "--rule", "growth", "--changes", "--json",
                        "--proc-root", str(self.proc_root), "--cgroup-root", str(self.cgroup_root),
                        "--history-file", str(self.history_file),
                    ])
                self.assertEqual(rc, 0)
                report = json.loads(out.getvalue())
                findings = [f["pids"][0] for f in report["findings"]]
                changes = [c["pid"] for c in report["changes"]]
                self.assertEqual((findings, changes), (expected, expected))

    def test_history_records_only_readable_stack_ids(self) -> None:
        write_proc(self.proc_root, {"pid": 10, "comm": "a ) b", "startstack": 140737488340000})
        write_proc(self.proc_root, {"pid": 11, "startstack": "bad"})
        stat = self.proc_root / "12/stat"
        stat.write_text(" ".join(stat.read_text(encoding="utf-8").split()[:22]), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=_FakeNotifier("later"))
        self.assertEqual(rc, 0)
        entry, = load_history(self.history_file)
        self.assertLessEqual({"10:100", "11:100", "12:100", "13:100"}, entry["procs"].keys())
        self.assertEqual(set(entry.get("stack_ids", {})), {"10:100"})
        self.assertNotIn("140737488340000", self.history_file.read_text(encoding="utf-8"))

    def test_watch_reads_history_once(self) -> None:
        self.state_dir.mkdir(parents=True)
        kept = self.state_dir / "history.json.corrupt"
        for prior in ({"time": 900, "procs": {}, "zombies": []}, None):
            with self.subTest(prior=prior):
                original = json.dumps([prior]).encode("utf-8")
                self.history_file.write_bytes(original)
                stderr = io.StringIO()
                with (
                    patch.object(Path, "read_text", autospec=True, side_effect=Path.read_text) as read,
                    patch("ramcleaner.history._valid_entry", wraps=_valid_entry) as validate,
                    redirect_stderr(stderr),
                    redirect_stdout(io.StringIO()),
                ):
                    rc = run_watch(
                        self._args(), Config(), notifier=_FakeNotifier("later"), now=lambda: 1000.0
                    )
                self.assertEqual(rc, 0)
                paths_read = [call.args[0] for call in read.call_args_list]
                self.assertEqual(paths_read.count(self.history_file), 1)
                validate.assert_called_once_with(prior)
                history = load_history(self.history_file)
                self.assertEqual(history[-1]["time"], 1000.0)
                self.assertEqual(history[:-1], [] if prior is None else [prior])
                if prior is None:
                    self.assertEqual(kept.read_bytes(), original)
                    self.assertEqual(
                        stderr.getvalue(),
                        f"Warning: cannot read history {self.history_file}: "
                        f"invalid history entries; kept as {kept}\n",
                    )
                else:
                    self.assertEqual(stderr.getvalue(), "")

    def test_history_records_second_scan_sizes_and_zombies(self) -> None:
        worker = self.root / "worker"
        worker.touch()

        def change_processes(_interval: float) -> None:
            write_proc(self.proc_root, {"pid": 20, "start_ticks": 50})
            write_proc(
                self.proc_root,
                {
                    "pid": 10,
                    "ppid": 20,
                    "comm": "bun",
                    "exe": worker,
                    "rss_kb": 384 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                    "cgroup": self.cgroup,
                },
            )
            write_proc(
                self.proc_root,
                {
                    "pid": 11,
                    "ppid": 20,
                    "comm": "bun",
                    "exe": None,
                    "state": "Z",
                    "rss_kb": 0,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": self.cgroup,
                },
            )

        with (
            patch("ramcleaner.watch.time.sleep", side_effect=change_processes),
            redirect_stdout(io.StringIO()),
        ):
            rc = run_watch(
                self._args(), Config(), notifier=_FakeNotifier("ignore"), now=lambda: 1000.0
            )
        self.assertEqual(rc, 0)
        history = load_history(self.history_file)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["procs"]["10:100"], 448 * 1024)
        self.assertEqual(history[0]["exe_ids"]["10:100"], exe_id(self.proc_root, 10))
        self.assertEqual(history[0]["procs"]["11:100"], 0)
        self.assertNotIn("11:100", history[0]["exe_ids"])
        self.assertEqual(history[0]["zombies"], ["11:100", "30:200"])
        self.assertEqual(history[0]["zombie_parents"], {"11:100": "20:50", "30:200": "20:50"})

    def test_history_keeps_entries_within_configured_hours(self) -> None:
        stamp = 200000.0
        expired_entry = {"time": stamp - 49 * 3600, "procs": {}, "zombies": []}
        old_entry = {"time": stamp - 30 * 3600, "procs": {}, "zombies": []}
        self.state_dir.mkdir(parents=True)
        self.history_file.write_text(json.dumps([expired_entry, old_entry]), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            rc = run_watch(
                self._args(),
                Config(history_hours=48),
                notifier=_FakeNotifier("ignore"),
                now=lambda: stamp,
            )
        self.assertEqual(rc, 0)
        history = load_history(self.history_file)
        self.assertIn(old_entry, history)
        self.assertEqual([entry["time"] for entry in history], [old_entry["time"], stamp])

    def test_history_zombies_omit_leader_with_live_threads(self) -> None:
        write_proc(
            self.proc_root,
            {
                "pid": 31,
                "ppid": 20,
                "comm": "leader",
                "state": "Z",
                "threads": 2,
                "rss_kb": 0,
                "swap_kb": 0,
                "start_ticks": 300,
                "cgroup": self.cgroup,
            },
        )
        with redirect_stdout(io.StringIO()):
            rc = run_watch(
                self._args(), Config(), notifier=_FakeNotifier("ignore"), now=lambda: 1000.0
            )
        self.assertEqual(rc, 0)
        history = load_history(self.history_file)
        self.assertIn("31:300", history[0]["procs"])
        self.assertEqual(history[0]["zombies"], ["30:200"])

    def test_same_boot_history_zombie_prompts(self) -> None:
        write_proc(self.proc_root, {"pid": 20, "comm": "daemon"})
        self.state_dir.mkdir(parents=True)
        self.history_file.write_text(json.dumps([{
            "time": 900,
            "procs": {},
            "zombies": ["30:200"],
            "zombie_parents": {"30:200": "20:100"},
            "boot_id": "boot-fixture",
        }]), encoding="utf-8")
        notifier = _FakeNotifier()
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000)
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual(
            [finding.pids for finding in notifier.asked[0] if finding.rule == "zombie"],
            [(20,)],
        )

    def test_terminal_popup_and_checklist_count_tabs_without_targeting_them(self) -> None:
        app = self.cgroup.rsplit("/", 1)[0]
        write_proc(self.proc_root, {"pid": 20, "comm": "yakuake", "cgroup": app + "/main.scope"})
        for pid in range(40, 46):
            write_proc(self.proc_root, {"pid": pid, "comm": "sh", "cgroup": app + "/tab(2).scope"})
        args = self._args()
        args.rules = ("zombie",)
        args.record_only = True
        self.assertEqual(run_watch(args, Config(), now=lambda: 900), 0)
        args.record_only = False
        note = "+11 other processes in 2 tabs of app-org.kde.yakuake-1.scope"
        for dialog in ("zenity", "kdialog"):
            runner = Mock(return_value=subprocess.CompletedProcess([], 0, "1", ""))
            stopper = _FakeStopper(stopped=(20,))
            with (
                self.subTest(dialog=dialog),
                patch(
                    "ramcleaner.notify.subprocess.Popen", return_value=_FakePopen([], "details\n")
                ) as popup,
                redirect_stdout(io.StringIO()),
            ):
                rc = run_watch(
                    args, Config(), notifier=NotifySend(dialog_runner=runner, dialog=dialog),
                    stopper=stopper, now=lambda: 1000,
                )
                self.assertEqual(rc, 0)
                body = popup.call_args_list[0].args[0][-1]
                argv = runner.call_args.args[0]
                # Zenity puts the PIDs in the column before the reason.
                row = argv[-1] if dialog == "zenity" else argv[-2]
                self.assertIn("(PIDs: 20)\n" + note, body)
                if dialog == "zenity":
                    self.assertEqual(argv[-2], "20")
                else:
                    self.assertIn("PIDs: 20", row)
                for text in (body, row):
                    self.assertEqual(text.count(note), 1, text)
                    self.assertIn("closing the terminal closes its tabs", text)
                    self.assertNotIn("systemd", text)
                    self.assertNotIn("40 sh", text)
                (finding, *_), = stopper.calls
                self.assertEqual(finding.pids, (20,))
                self.assertEqual([p.pid for p in finding.procs], [20])

    def test_same_boot_history_growth_prompts(self) -> None:
        self.state_dir.mkdir(parents=True)
        self.history_file.write_text(json.dumps([
            {
                "time": stamp,
                "procs": {"10:100": size_mb * 1024},
                "exe_ids": {"10:100": exe_id(self.proc_root, 10)},
                "zombies": [],
                "boot_id": "boot-fixture",
            }
            for stamp, size_mb in ((600, 64), (700, 128), (800, 192), (900, 256))
        ]), encoding="utf-8")

        def grow(_interval: float) -> None:
            write_proc(self.proc_root, {
                "pid": 10, "ppid": 20, "comm": "bun",
                "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                "rss_kb": 384 * 1024, "swap_kb": 64 * 1024,
                "start_ticks": 100, "cpu_ticks": 10, "cgroup": self.cgroup,
            })

        notifier = _FakeNotifier()
        with (
            patch("ramcleaner.watch.time.sleep", side_effect=grow),
            redirect_stdout(io.StringIO()),
        ):
            rc = run_watch(
                self._args(), Config(min_growth_mb=128), notifier=notifier, now=lambda: 1000
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual(
            [(finding.pids, finding.rss_kb)
             for finding in notifier.asked[0] if finding.rule == "growth"],
            [((10,), 384 * 1024)],
        )

    def test_watch_rule_filters_popups_and_keeps_complete_history(self) -> None:
        java_exe = self.root / "java"
        java_exe.touch()
        write_proc(self.proc_root, {
            "pid": 14, "comm": "java", "cmdline": ("/usr/bin/java", "-jar", "app.jar"),
            "exe": java_exe, "rss_kb": 768 * 1024, "swap_kb": 64 * 1024,
        })
        write_proc(self.proc_root, {
            "pid": 80, "uid": 0, "cgroup": "/system.slice/other.service", "rss_kb": 512 * 1024,
        })
        java_id = exe_id(self.proc_root, 14)
        now = time.time()
        history = [
            {"time": now - seconds_ago, "boot_id": "boot-fixture", "zombies": [],
             "procs": {"14:100": size_mb * 1024}, "exe_ids": {"14:100": java_id}}
            for seconds_ago, size_mb in ((400, 128), (300, 320), (200, 512), (100, 704))
        ]
        self.state_dir.mkdir(parents=True)
        argv = [
            "watch", "--proc-root", str(self.proc_root), "--cgroup-root", str(self.cgroup_root),
            "--history-file", str(self.history_file),
        ]
        workers = (10, 11, 12, 13)
        clones = ("idle-clones", workers)
        growth = ("growth", (14,))
        notice = ("other-user", (80,))
        for flags, notify_others, samples, expected in (
            ([], False, 2, [clones, growth]),
            (["--rule", "idle-clones"], False, 2, [clones]),
            (["--rule", "growth", "--rule", "idle-clones"], False, 2, [clones, growth]),
            (["--rule", "growth"], False, 1, [growth]),
            (["--rule", "growth"], True, 1, [growth, notice]),
            (["--rule", "zombie"], True, 1, [notice]),
        ):
            config = Config(other_users_notify=notify_others)
            notifier = _FakeNotifier("timeout")
            with (
                self.subTest(flags=flags, notify_others=notify_others),
                patch("ramcleaner.cli.load_config", return_value=config),
                patch("ramcleaner.cli.NotifySend", return_value=notifier),
                patch("ramcleaner.watch.scan_processes", wraps=scan_processes) as scan,
                patch("ramcleaner.watch.time.sleep") as sleep,
                redirect_stdout(io.StringIO()),
            ):
                self.history_file.write_text(json.dumps(history), encoding="utf-8")
                self.assertEqual(main([*argv, *flags]), 0)
                asked, = notifier.asked
                self.assertEqual([(finding.rule, finding.pids) for finding in asked], expected)
                self.assertEqual(scan.call_count, samples)
                self.assertEqual(sleep.call_count, samples - 1)
                latest = load_history(self.history_file)[-1]
                self.assertEqual(latest["procs"], {
                    **{f"{pid}:100": 320 * 1024 for pid in workers},
                    "14:100": 832 * 1024, "30:200": 0,
                })
                self.assertEqual(latest["exe_ids"]["14:100"], java_id)
                self.assertEqual(latest["zombies"], ["30:200"])

    def test_record_only_builds_history_for_terminal_review(self) -> None:
        worker_exe = self.root / "python3"
        worker_exe.touch()
        worker_cgroup = "/app.slice/app-org.kde.konsole-1.scope/tab(7).scope"
        write_proc(self.proc_root, {
            "pid": 80, "uid": 0, "cgroup": "/system.slice/other.service", "rss_kb": 512 * 1024,
        })
        self.state_dir.mkdir(parents=True)
        original_ignored = b'{"expired:key": 1,  "active:key": 9999999999}\n'
        self.ignored_file.write_bytes(original_ignored)

        def write_worker(rss_mb: int) -> None:
            write_proc(self.proc_root, {
                "pid": 42,
                "ppid": 20,
                "comm": "python3",
                "cmdline": ("/usr/bin/python3", "/jobs/export.py"),
                "exe": worker_exe,
                "rss_kb": rss_mb * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": worker_cgroup,
            })

        base = 1_700_000_000.0
        watch_argv = [
            "watch",
            "--record-only",
            "--proc-root",
            str(self.proc_root),
            "--cgroup-root",
            str(self.cgroup_root),
            "--history-file",
            str(self.history_file),
        ]
        samples = (
            (base, 128),
            (base + 300.0, 320),
            (base + 600.0, 512),
            (base + 900.0, 704),
        )
        for stamp, rss_mb in samples:
            write_worker(rss_mb)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch.dict(run_watch.__kwdefaults__, now=lambda stamp=stamp: stamp),
                patch("ramcleaner.cli.NotifySend") as notify_cls,
                patch("ramcleaner.notify.subprocess.Popen") as popen,
                patch("ramcleaner.watch.scan_processes", wraps=scan_processes) as scan,
                patch("ramcleaner.watch.time.sleep") as sleep,
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = main(watch_argv)
            self.assertEqual(rc, 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")
            scan.assert_called_once_with(proc_root=str(self.proc_root))
            sleep.assert_not_called()
            notify_cls.assert_not_called()
            popen.assert_not_called()
            self.assertEqual(self.ignored_file.read_bytes(), original_ignored)

        worker_id = exe_id(self.proc_root, 42)
        history = load_history(self.history_file)
        self.assertEqual(len(history), 4)
        self.assertEqual([entry["time"] for entry in history], [stamp for stamp, _ in samples])
        self.assertEqual(
            [entry["procs"]["42:100"] for entry in history],
            [rss_mb * 1024 for _, rss_mb in samples],
        )
        for entry in history:
            self.assertEqual(entry["boot_id"], "boot-fixture")
            self.assertEqual(entry["exe_ids"]["42:100"], worker_id)
            self.assertEqual(entry["zombies"], ["30:200"])
            self.assertNotIn("80:100", entry["procs"])

        write_worker(896)
        report_now = base + 1200.0
        report_stdout = io.StringIO()
        report_stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=report_now),
            patch("ramcleaner.detect.time.time", return_value=report_now),
            redirect_stdout(report_stdout),
            redirect_stderr(report_stderr),
        ):
            rc = main([
                "report",
                "--rule",
                "growth",
                "--details",
                "--proc-root",
                str(self.proc_root),
                "--cgroup-root",
                str(self.cgroup_root),
                "--history-file",
                str(self.history_file),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(report_stderr.getvalue(), "")
        findings_lines = report_stdout.getvalue().partition("Findings:\n")[2].splitlines()
        self.assertEqual(
            findings_lines[:2],
            [
                (
                    "growth  org.kde.konsole tab 7  1 pid  896 MiB RSS  0 KiB swap  "
                    "python3 export.py — RSS + swap grew by 768 MiB across 5 scans in 20 min"
                ),
                "  42  896 MiB  /usr/bin/python3 /jobs/export.py",
            ],
        )
        self.assertEqual(self.ignored_file.read_bytes(), original_ignored)

    def test_record_only_reuses_validation_lock_and_write_status(self) -> None:
        self.state_dir.mkdir(parents=True)
        original_ignored = b'{"expired:key": 1}\n'
        self.ignored_file.write_bytes(original_ignored)

        def record_argv(history_file: Path) -> list[str]:
            return [
                "watch",
                "--record-only",
                "--proc-root",
                str(self.proc_root),
                "--cgroup-root",
                str(self.cgroup_root),
                "--history-file",
                str(history_file),
            ]

        with (
            patch("ramcleaner.watch.scan_processes") as scan,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            rc = main(record_argv(self.ignored_file))
        self.assertEqual(rc, 2)
        self.assertIn("--history-file", stderr.getvalue())
        scan.assert_not_called()

        lock_path = self.state_dir / "watch.lock"
        with lock_path.open("w", encoding="utf-8") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (
                patch("ramcleaner.watch.scan_processes") as scan,
                redirect_stderr(io.StringIO()) as stderr,
            ):
                rc = main(record_argv(self.history_file))
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue().strip(), "another watch is running")
        scan.assert_not_called()
        self.assertFalse(self.history_file.exists())

        full = OSError(errno.ENOSPC, "No space left on device")
        with (
            patch("ramcleaner.cli.NotifySend") as notify_cls,
            patch("ramcleaner.watch.append_scan", side_effect=full),
            redirect_stdout(io.StringIO()) as stdout,
        ):
            rc = main(record_argv(self.history_file))
        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue().splitlines(), [f"cannot record history: {full}"])
        notify_cls.assert_not_called()
        self.assertEqual(self.ignored_file.read_bytes(), original_ignored)

    def test_previous_boot_zombie_does_not_prompt(self) -> None:
        write_proc(self.proc_root, {"pid": 20, "comm": "daemon"})
        self.state_dir.mkdir(parents=True)
        self.history_file.write_text(json.dumps([{
            "time": 900,
            "procs": {},
            "zombies": ["30:200"],
            "zombie_parents": {"30:200": "20:100"},
            "boot_id": "previous-boot",
        }]), encoding="utf-8")
        notifier = _FakeNotifier()
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000)
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual([finding.rule for finding in notifier.asked[0]], ["idle-clones"])

    def test_required_scan_failure_is_not_recorded(self) -> None:
        history = b'[{"time": 1, "procs": {}, "zombies": []}]'
        self.state_dir.mkdir(parents=True)
        self.history_file.write_bytes(history)

        def assert_failure(path: Path) -> None:
            stderr = io.StringIO()
            with (
                patch("ramcleaner.cli.NotifySend", return_value=_FakeNotifier("later")),
                redirect_stderr(stderr),
            ):
                rc = main(["watch", "--interval", "0", "--proc-root", str(self.proc_root),
                           "--cgroup-root", str(self.cgroup_root),
                           "--history-file", str(self.history_file)])
            self.assertEqual(rc, 1)
            self.assertIn(str(path), stderr.getvalue())
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
            self.assertEqual(self.history_file.read_bytes(), history)

        denied = PermissionError(errno.EACCES, "denied")
        for reads in ([denied], [list(self.proc_root.iterdir()), denied]):
            with self.subTest(sample=len(reads)), patch.object(Path, "iterdir", side_effect=reads):
                assert_failure(self.proc_root)

        uptime = self.proc_root / "uptime"
        uptime.unlink()
        assert_failure(uptime)
        for raw in (b"", b"invalid", b"\xff", b"-1", b"nan", b"inf"):
            with self.subTest(raw=raw):
                uptime.write_bytes(raw)
                assert_failure(uptime)

    def test_descriptor_exhaustion_preserves_watch_history(self) -> None:
        history = (
            b'[{"time": 1, "boot_id": "boot-fixture", "procs": {"20:100": 0, "30:200": 0}, '
            b'"zombies": ["30:200"], "zombie_parents": {"30:200": "20:100"}}]\n'
        )
        self.state_dir.mkdir(parents=True)
        real_open = os.open

        def limited_open(target, error, path, *args, **kwargs):
            if os.fspath(path) == target:
                raise OSError(error, os.strerror(error), target)
            return real_open(path, *args, **kwargs)

        for target in (str(self.proc_root / "30"), "status"):
            for error in (errno.EMFILE, errno.ENFILE):
                self.history_file.write_bytes(history)
                notifier = _FakeNotifier("later")
                stderr = io.StringIO()
                with (
                    self.subTest(target=target, errno=error),
                    patch("ramcleaner.procscan.os.open", partial(limited_open, target, error)),
                    patch("ramcleaner.cli.NotifySend", return_value=notifier),
                    redirect_stderr(stderr),
                ):
                    rc = main(["watch", "--interval", "0", "--proc-root", str(self.proc_root),
                               "--cgroup-root", str(self.cgroup_root),
                               "--history-file", str(self.history_file)])
                    self.assertEqual(rc, 1)
                    self.assertIn("cannot scan processes", stderr.getvalue())
                    self.assertIn(os.strerror(error), stderr.getvalue())
                    self.assertIn(target, stderr.getvalue())
                    self.assertEqual(self.history_file.read_bytes(), history)
                    self.assertEqual(notifier.asked, [])
                    self.assertEqual(notifier.informed, [])

    def test_invalid_config_alerts_under_service(self) -> None:
        home = self.root / "home"
        home.mkdir()
        self.enterContext(patch.dict(os.environ, HOME=str(home)))
        cfg_path = self.root / "config" / "ramcleaner" / "config.toml"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text('protect = ["x"]\n', encoding="utf-8")
        watch_argv = ["watch", "--interval", "0", "--proc-root", str(self.proc_root),
                      "--cgroup-root", str(self.cgroup_root),
                      "--history-file", str(self.history_file)]
        # A --record-only service run shows no popups, so it sends no alert either.
        for under_service, extra in ((True, []), (False, []), ("record-only", ["--record-only"])):
            notifier = _FakeNotifier("stop")
            out_path = self.root / f"invalid-config-stdout-{under_service}.txt"
            stderr = io.StringIO()
            with (
                self.subTest(under_service=under_service),
                out_path.open("w", encoding="utf-8") as out,
            ):
                info = os.fstat(out.fileno())
                with (
                    patch.dict(os.environ),
                    patch("ramcleaner.cli.NotifySend", return_value=notifier),
                    redirect_stdout(out),
                    redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as raised,
                ):
                    os.environ.pop("JOURNAL_STREAM", None)
                    if under_service:
                        os.environ["JOURNAL_STREAM"] = f"{info.st_dev}:{info.st_ino}"
                    main([*watch_argv, *extra])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("Unknown configuration key: protect", stderr.getvalue())
                self.assertEqual(notifier.asked, [])
                self.assertFalse(self.history_file.exists())
                if under_service is True:
                    self.assertEqual(len(notifier.informed), 1, notifier.informed)
                    summary, body = notifier.informed[0]
                    self.assertEqual(summary, "ramCleaner watch cannot run")
                    self.assertIn("Unknown configuration key: protect", body)
                    self.assertIn("ramcleaner check", body)
                else:
                    self.assertEqual(notifier.informed, [])

    def test_boot_id_recorded_when_readable(self) -> None:
        notifier = _FakeNotifier("ignore")
        with (
            patch("ramcleaner.watch.read_boot_id", wraps=read_boot_id) as mocked,
            redirect_stdout(io.StringIO()),
        ):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        mocked.assert_called_once_with(self.proc_root)
        history = load_history(self.history_file)
        self.assertEqual(history[0]["boot_id"], "boot-fixture")

    def test_boot_id_omitted_when_unavailable(self) -> None:
        boot = self.proc_root / "sys/kernel/random/boot_id"
        write_proc(self.proc_root, {"pid": 20, "comm": "daemon"})
        previous = [
            {"time": stamp, "boot_id": "boot-fixture", "procs": {"10:100": size_mb * 1024},
             "exe_ids": {"10:100": exe_id(self.proc_root, 10)}, "zombies": ["30:200"],
             "zombie_parents": {"30:200": "20:100"}}
            for stamp, size_mb in ((600, 64), (700, 128), (800, 192), (900, 256))
        ]
        self.state_dir.mkdir(parents=True)
        for case in ("missing", "unreadable", "undecodable"):
            with self.subTest(case=case):
                self.history_file.write_text(json.dumps(previous), encoding="utf-8")
                if boot.is_dir():
                    boot.rmdir()
                elif boot.exists():
                    boot.unlink()
                if case == "unreadable":
                    boot.parent.mkdir(parents=True, exist_ok=True)
                    boot.mkdir()
                elif case == "undecodable":
                    boot.write_bytes(b"\xff")
                notifier = _FakeNotifier("later")
                with redirect_stdout(io.StringIO()):
                    rc = run_watch(
                        self._args(), Config(min_growth_mb=128), notifier=notifier, now=lambda: 1000
                    )
                self.assertEqual(rc, 0)
                asked, = notifier.asked
                self.assertEqual([finding.rule for finding in asked], ["idle-clones"])
                history = load_history(self.history_file)
                self.assertEqual(len(history), len(previous) + 1)
                self.assertNotIn("boot_id", history[-1])

    def test_suppression_window_and_expiry_pruning(self) -> None:
        config = Config(ignore_for_hours=2)
        for outcome in ("ignore", ""):
            with self.subTest(outcome=outcome):
                self.ignored_file.unlink(missing_ok=True)
                self.history_file.unlink(missing_ok=True)
                notifier = _FakeNotifier(outcome)
                stopper = _FakeStopper()

                with redirect_stdout(io.StringIO()):
                    rc1 = run_watch(
                        self._args(),
                        config,
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 1000.0,
                    )
                    rc2 = run_watch(
                        self._args(),
                        config,
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 1000.0 + 3600.0,
                    )
                self.assertEqual((rc1, rc2), (0, 0))
                self.assertEqual(len(notifier.asked), 1)
                self.assertEqual(stopper.calls, [])
                ignored = load_ignored(self.ignored_file)
                self.assertEqual(len(ignored), 1)
                key = next(iter(ignored))
                self.assertEqual(ignored[key], 1000.0 + 7200.0)

                # Add a stale key and advance past expiry: finding is asked again and stale key is dropped.
                raw = json.loads(self.ignored_file.read_text(encoding="utf-8"))
                raw["stale:key"] = 2000.0
                self.ignored_file.write_text(json.dumps(raw), encoding="utf-8")

                with redirect_stdout(io.StringIO()):
                    rc3 = run_watch(
                        self._args(),
                        config,
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 1000.0 + 7200.0,
                    )
                self.assertEqual(rc3, 0)
                self.assertEqual(len(notifier.asked), 2)
                updated = load_ignored(self.ignored_file)
                self.assertEqual(set(updated.keys()), {key})
                self.assertEqual(updated[key], 1000.0 + 14400.0)

    def test_zero_hour_dismissal_skips_empty_write(self) -> None:
        notifier = _FakeNotifier("")
        watch = partial(
            run_watch, self._args(), Config(ignore_for_hours=0), notifier=notifier, now=lambda: 1000.0
        )
        with (
            patch("ramcleaner.watch.save_ignored", side_effect=OSError("read-only")) as saved,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(watch(), 0)

        self.assertEqual(len(notifier.asked), 1)
        self.assertTrue(notifier.asked[0])
        saved.assert_not_called()
        self.assertFalse(self.ignored_file.exists())

        save_ignored(self.ignored_file, {"stale:key": 999.0, "active:key": 2000.0}, 900.0)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(watch(), 0)
        self.assertEqual(load_ignored(self.ignored_file), {"active:key": 2000.0})

    def test_explicit_hide_survives_pending_popup(self) -> None:
        chosen = Finding("chosen", "growth", "worker", (41,), 1024, 0, "growing", job="shared")
        sibling = dataclasses.replace(chosen, key="pending", pids=(42,))
        noon = 12 * 3600.0
        ten_past = noon + 10 * 60
        expected = {"shared": noon + 3600}

        def run_case(*, interrupt: bool) -> int:
            now = Mock(return_value=noon - 60)
            pending_popup = _FakePopen([], finish_at=ten_past)
            popups = (pending_popup, _FakePopen([], stdout_text="hide\n"))

            def choose_one_hour(argv, timeout_s):
                now.return_value = noon
                return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

            def wait(_seconds: float) -> None:
                self.assertIsNone(pending_popup.poll())
                self.assertEqual(load_ignored(self.ignored_file), expected)
                if interrupt:
                    raise KeyboardInterrupt
                now.return_value = ten_past

            with (
                patch("ramcleaner.watch.detect", return_value=[sibling, chosen]),
                patch("ramcleaner.notify.subprocess.Popen", side_effect=popups),
                patch.object(notify_module, "time", SimpleNamespace(monotonic=now, sleep=wait)),
                redirect_stdout(io.StringIO()),
            ):
                return run_watch(
                    self._args(),
                    Config(ask_timeout_minutes=20),
                    notifier=NotifySend(dialog_runner=choose_one_hour),
                    now=now,
                )

        with self.assertRaises(KeyboardInterrupt):
            run_case(interrupt=True)
        self.assertEqual(load_ignored(self.ignored_file), expected)

        self.ignored_file.unlink()
        self.assertEqual(run_case(interrupt=False), 0)
        self.assertEqual(load_ignored(self.ignored_file), expected)

    def test_details_stop_retracts_hides_only_for_ticked_rows(self) -> None:
        first = Finding("first", "growth", "worker", (41,), 1024, 0, "growing", job="shared")
        sibling = dataclasses.replace(first, key="second", pids=(42,))
        opener = dataclasses.replace(first, key="details", job="other", pids=(43,))
        prior = {"shared": {"boot_id": "previously-read"}}
        for second, selected, initial, expected in (
            ("later", "1", {}, {}),
            ("later", "1", prior, prior),  # Boot id unavailable during this scan.
            ("", "1", {}, {"shared": 1100 + 24 * 3600}),
            ("hide", "2", {}, {"shared": 1000 + 3600}),
            ("hide", "1", {}, {"shared": {"boot_id": "boot-fixture"}}),
            ("hide", "1|2", {}, {}),
        ):
            now = Mock(return_value=1000)
            save_ignored(self.ignored_file, initial, 1000)
            popups = [_FakePopen([], action) for action in ("hide", second, "details")]
            choices = iter(("1 hour", "Until reboot"))

            def dialog(argv, timeout_s, choices=choices, now=now, selected=selected):
                if "--forms" in argv:
                    return subprocess.CompletedProcess(argv, 0, next(choices), "")
                now.return_value = 1100
                return subprocess.CompletedProcess(argv, 0, selected, "")

            def stop(finding, config, expected=expected, **kwargs):
                self.assertEqual(load_ignored(self.ignored_file), expected)
                return StopResult(finding.key, "SIGTERM", finding.pids, (), ())

            notifier = NotifySend(dialog_runner=dialog)
            stopper = Mock(side_effect=stop)
            with (
                self.subTest(second=second, selected=selected, initial=initial),
                patch("ramcleaner.watch.detect", return_value=[first, sibling, opener]),
                patch("ramcleaner.watch.read_boot_id", return_value=None if initial else "boot-fixture"),
                patch("ramcleaner.notify.subprocess.Popen", side_effect=popups),
                patch.object(notifier, "inform"),
                redirect_stdout(io.StringIO()) as out,
            ):
                rc = run_watch(self._args(), Config(), notifier=notifier, stopper=stopper, now=now)
                self.assertEqual(rc, 0)
                self.assertEqual(
                    [call.args[0].key for call in stopper.call_args_list],
                    [(first, sibling)[int(row) - 1].key for row in selected.split("|")],
                )
                self.assertEqual(load_ignored(self.ignored_file), expected)
                if second == "later":
                    self.assertIn("worker: later, will ask again", out.getvalue())

    def test_unsaved_hide_notice_omits_findings_stopped_in_details(self) -> None:
        first = Finding("one", "growth", "worker", (41,), 1024, 0, "growing", job="shared")
        second = dataclasses.replace(first, key="two", owner_label="helper", pids=(42,))
        opener = dataclasses.replace(first, key="details", job="other", pids=(43,))
        for selected in ("1", "1|2"):
            dialog = Mock(side_effect=[
                subprocess.CompletedProcess([], 0, choice, "")
                for choice in ("1 hour", "6 hours", selected)
            ])
            notifier = NotifySend(dialog_runner=dialog)
            stopper = _FakeStopper()
            with (
                self.subTest(selected=selected),
                patch("ramcleaner.watch.detect", return_value=[first, second, opener]),
                patch("ramcleaner.watch.save_ignored", side_effect=OSError("no space")),
                patch("ramcleaner.notify.subprocess.Popen", side_effect=[
                    _FakePopen([], action) for action in ("hide", "hide", "details")
                ]),
                patch.object(notifier, "inform") as inform,
                redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(run_watch(self._args(), Config(), notifier=notifier, stopper=stopper), 1)
                self.assertEqual(len(stopper.calls), len(selected.split("|")))
                self.assertNotIn("worker: hide not saved", out.getvalue())
                notices = [body for (title, body), _ in inform.call_args_list if "could not save" in title]
                if selected == "1":
                    self.assertIn("helper: hide not saved", out.getvalue())
                    self.assertEqual(len(notices), 1)
                    self.assertTrue(notices[0].startswith("helper:"))
                else:
                    self.assertNotIn("hide not saved", out.getvalue())
                    self.assertEqual(notices, [])

    def test_explicit_hide_survives_same_job_dismissal(self) -> None:
        # Two zombie parents share one job key. The heavier one is asked first.
        command = ("/bin/bash", ("script.sh",))
        ignore_key = f"zombie:{command}"
        heavy_key = "zombie:boot-fixture:41:400"
        light_key = "zombie:boot-fixture:42:400"
        for pid, rss_kb in ((41, 200 * 1024), (42, 100 * 1024)):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": 1,
                    "comm": "bash",
                    "cmdline": ("/bin/bash", "script.sh"),
                    "rss_kb": rss_kb,
                    "swap_kb": 0,
                    "start_ticks": 400,
                    "cpu_ticks": 10,
                    "cgroup": self.cgroup,
                },
            )
        for pid, ppid, start_ticks in ((51, 41, 501), (52, 42, 502)):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": ppid,
                    "comm": "defunct",
                    "state": "Z",
                    "rss_kb": 0,
                    "swap_kb": 0,
                    "start_ticks": start_ticks,
                    "cgroup": self.cgroup,
                },
            )
        history = json.dumps([{
            "time": 900.0,
            "procs": {},
            "zombies": ["51:501", "52:502"],
            "zombie_parents": {"51:501": "41:400", "52:502": "42:400"},
            "boot_id": "boot-fixture",
        }])
        cases = (
            ("Until reboot", "", {"boot_id": "boot-fixture"}),
            ("", "Until reboot", {"boot_id": "boot-fixture"}),
            ("6 hours", "", 1000.0 + 6 * 3600),
            ("", "6 hours", 1000.0 + 6 * 3600),
            # Later and a cancelled Hide record nothing, in either order; Stop does not block
            # the dismissal of the other finding.
            ("later", "", None),
            ("", "later", None),
            ("stop", "", 1000.0 + 24 * 3600),
            ("", "stop", 1000.0 + 24 * 3600),
            ("cancel", "", None),
            ("", "cancel", None),
        )
        for heavy_answer, light_answer, expected in cases:
            with self.subTest(heavy=heavy_answer, light=light_answer):
                self.state_dir.mkdir(parents=True, exist_ok=True)
                self.history_file.write_text(history, encoding="utf-8")
                self.ignored_file.unlink(missing_ok=True)
                notifier = _FakeNotifier({heavy_key: heavy_answer, light_key: light_answer})
                with redirect_stdout(io.StringIO()):
                    rc = run_watch(
                        self._args(),
                        Config(),
                        notifier=notifier,
                        stopper=_FakeStopper(),
                        now=lambda: 1000.0,
                    )
                self.assertEqual(rc, 0)
                zombies = [
                    finding for finding in notifier.asked[0] if finding.rule == "zombie"
                ]
                self.assertEqual(
                    [(finding.key, finding.ignore_key) for finding in zombies],
                    [(heavy_key, ignore_key), (light_key, ignore_key)],
                )
                stored = load_ignored(self.ignored_file)
                if expected is None:
                    self.assertNotIn(ignore_key, stored)
                else:
                    self.assertEqual(stored[ignore_key], expected)

    def test_shared_key_retry_blocks_implicit_hide(self) -> None:
        unanswered = Finding(
            "unanswered", "zombie", "worker", (41,), 1024, 0, "zombie child", job="shared"
        )
        sibling = dataclasses.replace(unanswered, key="sibling", pids=(42,))
        watch = partial(run_watch, self._args(), Config(), stopper=_FakeStopper())

        for retry in ("timeout", "unavailable"):
            for findings in ([unanswered, sibling], [sibling, unanswered]):
                with (
                    self.subTest(retry=retry, first=findings[0].key),
                    patch("ramcleaner.watch.detect", return_value=findings),
                    redirect_stdout(io.StringIO()),
                ):
                    self.ignored_file.unlink(missing_ok=True)
                    notifier = _FakeNotifier({unanswered.key: retry, sibling.key: ""})
                    self.assertEqual(watch(notifier=notifier, now=lambda: 1000.0), 0)
                    self.assertEqual(load_ignored(self.ignored_file), {})

                    notifier.answers = {unanswered.key: retry, sibling.key: "6 hours"}
                    self.assertEqual(watch(notifier=notifier, now=lambda: 1001.0), 0)
                    self.assertEqual(notifier.asked, [findings, findings])
                    self.assertEqual(load_ignored(self.ignored_file), {"shared": 1001.0 + 6 * 3600})

    def test_shared_key_retry_blocks_fallback_hide(self) -> None:
        unanswered = Finding(
            "unanswered", "zombie", "worker", (41,), 1024, 0, "zombie child", job="shared"
        )
        sibling = dataclasses.replace(unanswered, key="sibling", pids=(42,))
        watch = partial(run_watch, self._args(), Config(), stopper=_FakeStopper())

        for retry in ("later", "timeout", "unavailable", "cancel"):
            for findings in ([unanswered, sibling], [sibling, unanswered]):
                stdout = io.StringIO()
                with (
                    self.subTest(retry=retry, first=findings[0].key),
                    patch("ramcleaner.watch.detect", return_value=findings),
                    redirect_stdout(stdout),
                ):
                    self.ignored_file.unlink(missing_ok=True)
                    notifier = _FakeNotifier({unanswered.key: retry, sibling.key: "fallback"})
                    self.assertEqual(watch(notifier=notifier, now=lambda: 1000.0), 0)
                    self.assertEqual(load_ignored(self.ignored_file), {})
                    self.assertIn(
                        "worker: hide dialog unavailable, will ask again", stdout.getvalue()
                    )
                    self.assertNotIn("hidden for", stdout.getvalue())

    def test_shared_key_explicit_hide_reports_sibling_hidden(self) -> None:
        unanswered = Finding(
            "unanswered", "zombie", "worker", (41,), 1024, 0, "zombie child", job="shared"
        )
        sibling = dataclasses.replace(unanswered, key="sibling", owner_label="helper", pids=(42,))
        texts = {
            "later": "later",
            "timeout": "no answer",
            "unavailable": "notification unavailable",
            "cancel": "hide cancelled",
            "fallback": "hide dialog unavailable",
        }
        hidden = "hidden by a Hide choice for the same job"
        for saving in ("saved", "not saved"):
            for answer, text in texts.items():
                failure = (
                    patch("ramcleaner.watch.save_ignored", side_effect=OSError("No space left"))
                    if saving == "not saved"
                    else nullcontext()
                )
                stdout = io.StringIO()
                with (
                    self.subTest(saving=saving, answer=answer),
                    patch("ramcleaner.watch.detect", return_value=[unanswered, sibling]),
                    failure,
                    redirect_stdout(stdout),
                ):
                    self.ignored_file.unlink(missing_ok=True)
                    notifier = _FakeNotifier({unanswered.key: answer, sibling.key: "6 hours"})
                    run_watch(
                        self._args(),
                        Config(),
                        notifier=notifier,
                        stopper=_FakeStopper(),
                        now=lambda: 1000.0,
                    )
                    lines = [
                        line
                        for line in stdout.getvalue().splitlines()
                        if line.startswith(f"{unanswered.owner_label}: {text}")
                    ]
                    self.assertEqual(len(lines), 1, stdout.getvalue())
                    if saving == "saved":
                        self.assertEqual(lines[0], f"{unanswered.owner_label}: {text}, {hidden}")
                        self.assertNotIn("will ask again", lines[0])
                        self.assertEqual(
                            load_ignored(self.ignored_file), {"shared": 1000.0 + 6 * 3600}
                        )
                    else:
                        self.assertEqual(
                            lines[0], f"{unanswered.owner_label}: {text}, will ask again"
                        )
                        self.assertIn(
                            f"{sibling.owner_label}: hide not saved, will ask again\n",
                            stdout.getvalue(),
                        )

    def test_suppression_starts_when_answers_return(self) -> None:
        config = Config(ignore_for_hours=2)
        for answer, hours in (
            ("1 hour", 1),
            ("6 hours", 6),
            ("24 hours", 24),
            ("ignore", 2),
            ("", 2),
        ):
            with self.subTest(answer=answer):
                self.history_file.unlink(missing_ok=True)
                save_ignored(self.ignored_file, {"stale:key": 1200.0}, 1000.0)
                notifier = _FakeNotifier(answer)

                def now(notifier: _FakeNotifier = notifier) -> float:
                    return 1540.0 if notifier.asked else 1000.0

                with redirect_stdout(io.StringIO()):
                    rc = run_watch(self._args(), config, notifier=notifier, now=now)

                self.assertEqual(rc, 0)
                self.assertEqual(len(notifier.asked), 1)
                self.assertEqual(
                    load_ignored(self.ignored_file),
                    {finding.ignore_key: 1540.0 + hours * 3600 for finding in notifier.asked[0]},
                )
                self.assertEqual(
                    [entry["time"] for entry in load_history(self.history_file)],
                    [1000.0],
                )

    def test_boot_suppression_same_boot_other_boot_prune_and_mixed_round_trip(self) -> None:
        key = f"idle-clones:{('/usr/bin/bun', ('/opt/context-mode/start.mjs',))}"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        mixed = {key: {"boot_id": "boot-fixture"}, "kept:number": 9000.0}
        self.ignored_file.write_text(json.dumps(mixed), encoding="utf-8")

        notifier = _FakeNotifier("ignore")
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(load_ignored(self.ignored_file), mixed)

        save_ignored(self.ignored_file, load_ignored(self.ignored_file), 1000.0, "boot-fixture")
        raw = json.loads(self.ignored_file.read_text(encoding="utf-8"))
        self.assertEqual(raw[key], {"boot_id": "boot-fixture"})
        self.assertEqual(raw["kept:number"], 9000.0)
        self.assertEqual(load_ignored(self.ignored_file), mixed)

        self.history_file.unlink(missing_ok=True)
        self.ignored_file.write_text(
            json.dumps({key: {"boot_id": "other-boot"}}),
            encoding="utf-8",
        )
        notifier = _FakeNotifier("timeout")
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 2000.0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual(load_ignored(self.ignored_file), {})

    def test_unknown_boot_preserves_saved_hides(self) -> None:
        boot_hide = {"zombie:saved": {"boot_id": "boot-a"}}
        save_ignored(self.ignored_file, boot_hide | {"zombie:expired": 1000.0}, 900.0, "boot-a")
        notifier = _FakeNotifier("1 hour")
        with (
            patch("ramcleaner.watch.read_boot_id", side_effect=(None, "boot-b")),
            redirect_stdout(io.StringIO()),
        ):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
            self.assertEqual(rc, 0)
            finding, = notifier.asked[0]
            timed_hide = {finding.ignore_key: 4600.0}
            saved = load_ignored(self.ignored_file)
            self.assertEqual(saved, boot_hide | timed_hide)
            self.assertFalse(watch_module._active(saved["zombie:saved"], 1000.0, None))

            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1001.0)
        self.assertEqual(rc, 0)
        self.assertEqual(load_ignored(self.ignored_file), timed_hide)

    def test_pruning_an_expired_entry_keeps_a_current_boot_entry(self) -> None:
        key = f"idle-clones:{('/usr/bin/bun', ('/opt/context-mode/start.mjs',))}"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text(
            json.dumps({key: {"boot_id": "boot-fixture"}, "expired:number": 500.0}),
            encoding="utf-8",
        )
        notifier = _FakeNotifier("ignore")
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertEqual(load_ignored(self.ignored_file), {key: {"boot_id": "boot-fixture"}})

    def test_malformed_ignored_warns_and_treats_as_empty(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text("{bad json", encoding="utf-8")
        notifier = _FakeNotifier("ignore")
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        self.assertIn("Warning:", stderr.getvalue())
        self.assertEqual(len(notifier.asked), 1)

    def test_watch_keeps_corrupt_state_files_aside(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        history_bytes = b"[{broken history"
        ignored_bytes = b'{"k": null}'
        self.history_file.write_bytes(history_bytes)
        self.ignored_file.write_bytes(ignored_bytes)
        kept_history = self.state_dir / "history.json.corrupt"
        kept_ignored = self.state_dir / "ignored.json.corrupt"
        kept_ignored.write_bytes(b"older copy")
        notifier = _FakeNotifier("ignore")
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        self.assertEqual(kept_history.read_bytes(), history_bytes)
        self.assertEqual(kept_ignored.read_bytes(), ignored_bytes)
        history = json.loads(self.history_file.read_text(encoding="utf-8"))
        self.assertEqual(len(history), 1)
        self.assertEqual(load_history(self.history_file), history)
        self.assertNotIn("k", load_ignored(self.ignored_file))
        self.assertIn(f"kept as {kept_history}", stderr.getvalue())
        self.assertIn(f"kept as {kept_ignored}", stderr.getvalue())

    def test_watch_preserves_dangling_state_links(self) -> None:
        target = Path("missing.json")
        for name, diagnostic in (
            ("history", "cannot record history:"),
            ("ignored", "cannot save hides:"),
        ):
            with self.subTest(name=name):
                state_dir = self.root / name
                state_dir.mkdir()
                args = self._args()
                args.history_file = state_dir / "history.json"
                path = state_dir / f"{name}.json"
                path.symlink_to(target)
                notifier = _FakeNotifier("1 hour")
                with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()):
                    rc = run_watch(args, Config(), notifier=notifier, now=lambda: 1000.0)
                self.assertEqual(rc, 1)
                self.assertTrue(any(notifier.asked))
                self.assertIn(diagnostic, stdout.getvalue())
                self.assertIn(str(path), stdout.getvalue())
                self.assertEqual(path.readlink(), target)
                self.assertFalse(path.exists())

    def test_watch_warns_and_carries_on_when_keeping_a_copy_fails(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text("{bad json", encoding="utf-8")
        real_replace = os.replace

        def refuse_corrupt(source, target):
            if str(target).endswith(".corrupt"):
                raise PermissionError("denied")
            return real_replace(source, target)

        notifier = _FakeNotifier("ignore")
        stderr = io.StringIO()
        with (
            patch("ramcleaner.history.os.replace", side_effect=refuse_corrupt),
            redirect_stdout(io.StringIO()),
            redirect_stderr(stderr),
        ):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 1)
        self.assertEqual(len(notifier.asked), 1)
        self.assertIn("cannot keep a copy at", stderr.getvalue())
        self.assertIn(f"leaving {self.ignored_file} in place", stderr.getvalue())
        self.assertEqual(self.ignored_file.read_bytes(), b"{bad json")
        self.assertFalse((self.state_dir / "ignored.json.corrupt").exists())

    def test_blocked_state_write_fails_watch(self) -> None:
        hide = Finding("hide", "growth", "worker", (10,), 1024, 0, "growing")
        stop = Finding("stop", "growth", "other worker", (11,), 1024, 0, "growing")
        original = b"{bad json\n"
        for name, error in (
            ("history", "cannot record history"),
            ("ignored", "cannot save hides"),
        ):
            with (
                self.subTest(name=name),
                tempfile.TemporaryFile(mode="w+", encoding="utf-8", dir=self.root) as journal,
            ):
                state_dir = self.root / name
                args = self._args()
                args.history_file = state_dir / "history.json"
                path = state_dir / f"{name}.json"
                # A directory at the backup path makes the rename fail.
                path.with_suffix(".json.corrupt").mkdir(parents=True)
                path.write_bytes(original)
                stopper = _FakeStopper(stopped=stop.pids)
                info = os.fstat(journal.fileno())
                with (
                    patch.dict(os.environ, JOURNAL_STREAM=f"{info.st_dev}:{info.st_ino}"),
                    patch("ramcleaner.watch.detect", return_value=[hide, stop]),
                    redirect_stdout(journal),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = run_watch(
                        args, Config(ignore_for_hours=0),
                        notifier=_FakeNotifier({hide.key: "1 hour", stop.key: "stop"}),
                        stopper=stopper,
                    )

                self.assertEqual(rc, 1)
                self.assertEqual(path.read_bytes(), original)
                journal.seek(0)
                self.assertIn(f"<3>{error}: leaving {path} in place", journal.read())
                self.assertEqual([call[0] for call in stopper.calls], [stop])

    def test_gates_keep_failed_state_write_status(self) -> None:
        finding = Finding("stop", "growth", "worker", (10,), 1024, 0, "growing")
        # A naive datetime is local time, so 03:00 is inside 22:00-07:00 in every TZ.
        stamp = datetime(2026, 1, 15, 3, 0).timestamp()
        cases: tuple[tuple[str, Config, dict[str, Any], str], ...] = (
            ("session_locked", Config(), {"session_locked": lambda: True}, "session locked"),
            (
                "defer_when_idle",
                Config(defer_when_idle=True),
                {"session_idle": lambda: True},
                "session idle",
            ),
            ("quiet_hours", Config(quiet_hours=("22:00", "07:00")), {}, "quiet hours"),
            (
                "min_memory_pressure",
                Config(min_memory_pressure=10),
                {"read_memory_pressure": lambda _root: 3.5},
                "memory pressure 3.5% below 10%",
            ),
            (
                "min_memory_used_percent",
                Config(min_memory_used_percent=80),
                {"read_memory_used_percent": lambda _root: 50.0},
                "memory used 50.0% below 80%",
            ),
        )
        for name, config, hooks, message in cases:
            with self.subTest(gate=name):
                state_dir = self.root / f"gate-{name}"
                args = self._args()
                args.history_file = state_dir / "history.json"
                # A directory at the backup path makes the history write fail.
                args.history_file.with_suffix(".json.corrupt").mkdir(parents=True)
                args.history_file.write_bytes(b"{bad json\n")
                notifier = _FakeNotifier("stop")
                stdout = io.StringIO()
                with (
                    patch("ramcleaner.watch.detect", return_value=[finding]),
                    redirect_stdout(stdout),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = run_watch(
                        args, config, notifier=notifier, now=lambda: stamp, **hooks
                    )

                self.assertEqual(rc, 1)
                self.assertIn("cannot record history", stdout.getvalue())
                self.assertIn(f"{message}, will ask again\n", stdout.getvalue())
                self.assertEqual(notifier.asked, [])
                self.assertEqual(notifier.informed, [])

    def test_report_never_moves_corrupt_ignored(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_bytes(b"{bad json")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertEqual(self.ignored_file.read_bytes(), b"{bad json")
        self.assertFalse((self.state_dir / "ignored.json.corrupt").exists())
        self.assertNotIn("kept as", stderr.getvalue())

    def test_unreadable_ignored_is_not_moved_aside(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        original = b'{"other:key": 2000}\n'
        self.ignored_file.write_bytes(original)
        read_text = Path.read_text

        def deny_ignored(path, *args, **kwargs):
            if path == self.ignored_file:
                raise PermissionError("denied")
            return read_text(path, *args, **kwargs)

        notifier = _FakeNotifier("1 hour")
        stdout = io.StringIO()
        with patch.object(Path, "read_text", deny_ignored), redirect_stdout(stdout):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 1)
        self.assertIn("cannot save hides: denied", stdout.getvalue())
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual([entry["time"] for entry in load_history(self.history_file)], [1000.0])
        self.assertEqual(self.ignored_file.read_bytes(), original)
        self.assertFalse((self.state_dir / "ignored.json.corrupt").exists())

    def test_unsaved_hide_choice_is_reported(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        read_text = Path.read_text

        def deny_ignored(path, *args, **kwargs):
            if path == self.ignored_file:
                raise PermissionError("denied")
            return read_text(path, *args, **kwargs)

        def run(answer: str, failure) -> tuple[int, str, _FakeNotifier]:
            self.ignored_file.unlink(missing_ok=True)
            self.history_file.unlink(missing_ok=True)
            notifier = _FakeNotifier(answer)
            stdout = io.StringIO()
            with failure, redirect_stdout(stdout):
                rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
            return rc, stdout.getvalue(), notifier

        cases = (
            ("unreadable", lambda: patch.object(Path, "read_text", deny_ignored), "denied"),
            (
                "save fails",
                lambda: patch(
                    "ramcleaner.watch.save_ignored", side_effect=OSError("No space left")
                ),
                "No space left",
            ),
        )
        for name, failure, reason in cases:
            with self.subTest(name):
                rc, out, notifier = run("1 hour", failure())
                self.assertEqual(rc, 1)
                self.assertIn(f"cannot save hides: {reason}", out)
                self.assertEqual(len(notifier.asked), 1)
                owners = [finding.owner_label for finding in notifier.asked[0]]
                self.assertTrue(owners)
                for owner in owners:
                    self.assertIn(f"{owner}: hide not saved, will ask again\n", out)
                self.assertEqual(len(notifier.informed), 1)
                summary, body = notifier.informed[0]
                self.assertIn("could not save a hide", summary)
                self.assertIn(owners[0], body)
                self.assertIn("journalctl --user -u ramcleaner-watch.service", body)

                # A dismissal under the same failure sends no notice and claims no lost hide.
                rc, out, notifier = run("", failure())
                self.assertEqual(rc, 1)
                self.assertNotIn("hide not saved", out)
                self.assertEqual(notifier.informed, [])

        # A saved hide sends no notice.
        rc, out, notifier = run("1 hour", nullcontext())
        self.assertEqual(rc, 0)
        self.assertNotIn("hide not saved", out)
        self.assertEqual(notifier.informed, [])
        self.assertTrue(load_ignored(self.ignored_file))

        # A failed write retried successfully at the end of the run persisted the hide.
        real_save = watch_module.save_ignored
        calls = []

        def fail_once(*args, **kwargs):
            calls.append(args)
            if len(calls) == 1:
                raise OSError("busy")
            return real_save(*args, **kwargs)

        rc, out, notifier = run("1 hour", patch("ramcleaner.watch.save_ignored", fail_once))
        self.assertEqual(rc, 1)
        self.assertEqual(len(calls), 2)
        self.assertNotIn("hide not saved", out)
        self.assertEqual(notifier.informed, [])
        self.assertTrue(load_ignored(self.ignored_file))

    def test_load_ignored_rejects_malformed_entries_with_a_warning(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        for body in ("[]", '{"k": null}', '{"k": {"boot_id": 1}}', '{"k": Infinity}'):
            with self.subTest(body=body):
                self.ignored_file.write_text(body, encoding="utf-8")
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    self.assertEqual(load_ignored(self.ignored_file), {})
                self.assertIn("Warning: cannot read ignored", stderr.getvalue())

    def test_load_ignored_unreadable_file_warns_and_treats_as_empty(self) -> None:
        stderr = io.StringIO()
        with (
            patch.object(Path, "read_text", side_effect=PermissionError("access\rdenied")),
            redirect_stderr(stderr),
        ):
            self.assertEqual(load_ignored(self.state_dir / "bad\nname.json"), {})
        self.assertEqual(stderr.getvalue().splitlines(), [
            rf"Warning: cannot read ignored {self.state_dir}/bad\x0aname.json: access\x0ddenied",
        ])

    def _stopper_with_blocking_rule(
        self, rule_started, reviewer_waiting, exited, *, expected_lock: Path | None = None,
    ):
        real_flock = fcntl.flock

        def observe_flock(fd, operation):
            if operation == fcntl.LOCK_EX:
                try:
                    return real_flock(fd, operation | fcntl.LOCK_NB)
                except BlockingIOError:
                    self.assertTrue(rule_started.is_set(), "first approval tried to lock twice")
                    if expected_lock is not None:
                        self.assertTrue(os.path.samefile(fd, expected_lock))
                    reviewer_waiting.set()
            return real_flock(fd, operation)

        self.enterContext(patch("fcntl.flock", observe_flock))

        def run_rule(argv, **kwargs):
            self.assertFalse(rule_started.is_set(), "rule ran twice for the same target")
            rule_started.set()
            self.assertTrue(reviewer_waiting.wait(5), "second approval did not wait for the rule")
            exited.set()
            return subprocess.CompletedProcess(argv, 0)

        def pidfd_open(pid):
            if exited.is_set():
                raise ProcessLookupError(pid)
            return pid

        runner = Mock(side_effect=run_rule)
        stopper = partial(
            stop_finding,
            pidfd_open=pidfd_open,
            pidfd_ready=lambda fd: exited.is_set(),
            send_signal=Mock(side_effect=AssertionError("unexpected signal")),
            close=Mock(),
            run=runner,
        )
        return stopper, runner

    def test_overlapping_reviewers_run_one_stop_rule(self) -> None:
        config = Config(stop_rules=(("context-mode/start", "fixture-stop"),), term_timeout=0)
        rule_started = Event()
        clean_waiting = Event()
        exited = Event()
        stopper, runner = self._stopper_with_blocking_rule(rule_started, clean_waiting, exited)
        args = self._args()
        histories = (
            (self.root / "watch" / "history.json", self.root / "clean" / "history.json"),
            (self.history_file, self.history_file),
        )
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli.load_config", return_value=config),
            patch("ramcleaner.cli.stop_finding", stopper),
            patch("builtins.input", return_value="y"),
            redirect_stderr(io.StringIO()),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            for watch_history, clean_history in histories:
                with self.subTest(watch_history=watch_history), redirect_stdout(io.StringIO()) as out:
                    rule_started.clear()
                    clean_waiting.clear()
                    exited.clear()
                    runner.reset_mock()
                    args.history_file = watch_history
                    watch = pool.submit(
                        run_watch, args, config, notifier=_FakeNotifier("stop"), stopper=stopper,
                    )
                    self.assertTrue(rule_started.wait(5), "watch did not launch the rule")
                    rc = main([
                        "clean", "--interval", "0", "--proc-root", str(self.proc_root),
                        "--cgroup-root", str(self.cgroup_root), "--history-file", str(clean_history),
                    ])
                    self.assertEqual(watch.result(timeout=5), 0)
                    self.assertEqual(rc, 0)
                    runner.assert_called_once_with(
                        ["fixture-stop"], stdin=subprocess.DEVNULL, check=False, timeout=60,
                    )
                    skipped = ", ".join(f"{pid} (gone)" for pid in range(10, 15))
                    self.assertIn(f"Skipped: {skipped}.", out.getvalue())

    def test_crossed_watch_locks_finish(self) -> None:
        context = get_context("fork")
        scans_ready = context.Barrier(2, timeout=5)
        config = Config(stop_rules=(("context-mode/start", "fixture-stop"),), term_timeout=0)

        class ReviewerNotifier(_FakeNotifier):
            def ask(self, findings, timeout_s=600, *, on_hide=None):
                scans_ready.wait()
                return super().ask(findings, timeout_s, on_hide=on_hide)

        def lock_id(state_dir: Path) -> tuple[int, int]:
            info = (state_dir / "watch.lock").stat()
            return info.st_dev, info.st_ino

        def review(scan_dir: Path, default_dir: Path) -> None:
            args = self._args()
            args.history_file = scan_dir / "history.json"
            runner = Mock(return_value=SimpleNamespace(returncode=0))
            stopper = partial(
                stop_finding, pidfd_open=lambda pid: pid, pidfd_ready=lambda fd: runner.called,
                send_signal=Mock(side_effect=AssertionError("unexpected signal")),
                close=Mock(), run=runner,
            )
            with (
                patch.dict(os.environ, XDG_STATE_HOME=str(default_dir.parent)),
                redirect_stdout(io.StringIO()) as out,
            ):
                rc = run_watch(args, config, notifier=ReviewerNotifier("stop"), stopper=stopper)

            if lock_id(scan_dir) > lock_id(default_dir):
                self.assertEqual(rc, 1, out.getvalue())
                self.assertIn("stop lock unavailable", out.getvalue())
                runner.assert_not_called()
            else:
                self.assertEqual(rc, 0, out.getvalue())
                runner.assert_called_once_with(
                    ["fixture-stop"], stdin=subprocess.DEVNULL, check=False, timeout=60,
                )

        other = self.root / "other" / "ramcleaner"
        reviewers = (
            context.Process(target=review, args=(self.state_dir, other)),
            context.Process(target=review, args=(other, self.state_dir)),
        )
        try:
            for reviewer in reviewers:
                reviewer.start()
            for reviewer in reviewers:
                reviewer.join(5)
                self.assertIsNotNone(reviewer.exitcode, "crossed watch locks deadlocked")
                self.assertEqual(reviewer.exitcode, 0)
        finally:
            for reviewer in reviewers:
                if reviewer.is_alive():
                    reviewer.kill()
                    reviewer.join(5)

    def test_approvals_share_runtime_lock_across_state_homes(self) -> None:
        runtime = self.root / "runtime"
        runtime.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, XDG_RUNTIME_DIR=str(runtime)))
        # Give the fake target and its callers the runtime directory's actual owner.
        uid = runtime.stat().st_uid
        self.enterContext(patch.multiple(os, getuid=lambda: uid, geteuid=lambda: uid))
        write_proc(self.proc_root, {"pid": 42, "cmdline": ("fixture-job",)})
        proc = scan_processes(self.proc_root)[42]
        finding = Finding(
            "fixture-job", "idle-clones", "fixture-job", (proc.pid,), proc.rss_kb, proc.swap_kb,
            "idle copy", procs=(proc,),
        )
        config = Config(stop_rules=(("fixture-job", "fixture-stop"),), term_timeout=0)
        context = get_context("fork")
        rule_started = context.Event()
        shell_waiting = context.Event()
        stopper, runner = self._stopper_with_blocking_rule(
            rule_started, shell_waiting, context.Event(), expected_lock=runtime / "ramcleaner",
        )

        def approve(state_home: Path) -> StopResult:
            with patch.dict(os.environ, XDG_STATE_HOME=str(state_home)):
                return run_approved_stop(
                    stopper, finding, config, proc_root=self.proc_root, cgroup_root=self.cgroup_root,
                )

        def timer_approval() -> None:
            self.assertEqual(approve(self.root / "timer" / "state").stopped, finding.pids)
            runner.assert_called_once_with(
                ["fixture-stop"], stdin=subprocess.DEVNULL, check=False, timeout=60,
            )

        timer = context.Process(target=timer_approval)
        timer.start()
        try:
            self.assertTrue(rule_started.wait(5), "timer did not launch the rule")
            shell = approve(self.root / "shell" / "state")
            self.assertEqual(shell.skipped, ((proc.pid, "gone"),))
            runner.assert_not_called()
        finally:
            shell_waiting.set()
            timer.join(5)
            if timer.is_alive():
                timer.kill()
                timer.join()
        self.assertEqual(timer.exitcode, 0)

    def test_stop_action_calls_stopper_and_informs_and_reports_survivors(self) -> None:
        config = Config(term_timeout=7)
        cases = (
            ((), (), 0),
            ((14,), ((16, "protected"),), 1),
        )
        for still_alive, skipped, expected_rc in cases:
            with self.subTest(still_alive=still_alive, skipped=skipped):
                self.ignored_file.unlink(missing_ok=True)
                self.history_file.unlink(missing_ok=True)
                notifier = _FakeNotifier("stop")
                stopper = _FakeStopper(still_alive=still_alive, skipped=skipped)

                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = run_watch(
                        self._args(),
                        config,
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 5000.0,
                    )
                self.assertEqual(rc, expected_rc)
                self.assertIn("idle-clones", stdout.getvalue())
                self.assertEqual(len(stopper.calls), 1)
                self.assertIs(stopper.calls[0][1], config)
                self.assertEqual(stopper.calls[0][2], self.proc_root)
                self.assertEqual(stopper.calls[0][3], self.cgroup_root)
                self.assertEqual(len(notifier.informed), 1)
                summary, body = notifier.informed[0]
                self.assertIn("org.kde.yakuake tab 850422", summary)
                self.assertNotIn("still_alive", body)
                stopped = "4 processes stopped: 10, 11, 12, 13. Method: SIGTERM."
                # Each of the four stopped pids had 256 MiB RSS and 64 MiB swap at scan time.
                memory = (
                    "At scan time, readings for stopped processes summed to "
                    "1.0 GiB resident memory (RSS) and 256 MiB swap."
                )
                if still_alive:
                    body_text = (
                        f"{stopped} Still running: 14. Skipped: 16 (protected). {memory} "
                        "The copies that remain are too few or too small for ramcleaner clean to find them again."
                    )
                else:
                    body_text = f"{stopped} {memory}"
                self.assertEqual(body, body_text)
                self.assertIn(
                    f"org.kde.yakuake tab 850422: {body_text}",
                    stdout.getvalue(),
                )
                self.assertFalse(self.ignored_file.exists())

    def test_surviving_stop_names_next_step(self) -> None:
        sigkill = "To send SIGKILL, run ramcleaner clean --force in a terminal."
        rule = (
            "Run ramcleaner clean in a terminal; after the rule it offers SIGTERM "
            "for the processes still running."
        )
        too_few = "The copies that remain are too few or too small for ramcleaner clean to find them again."
        # Each copy holds 320 MiB. Four meet the default limit but miss the override by 1 MiB.
        four = (11, 12, 13, 14)
        limit = Config(idle_group_limits=((("/usr/bin/bun",), 1281),))
        cases = (
            ("SIGTERM", four, Config(), sigkill),
            ("rule failed: fixture-stop (exit status 1)", four, Config(), rule),
            ("rule: fixture-stop", four, Config(min_clones=5), too_few),
            ("SIGTERM", four, limit, too_few),
            ("rule failed: fixture-stop (exit status 1)", four, limit, too_few),
            ("SIGTERM", (), Config(), None),
            ("rule: fixture-stop", (), Config(), None),
        )
        for method, still_alive, config, expected in cases:
            with self.subTest(method=method, still_alive=still_alive, expected=expected):
                self.ignored_file.unlink(missing_ok=True)
                self.history_file.unlink(missing_ok=True)
                notifier = _FakeNotifier("stop")
                stopped = tuple(pid for pid in range(10, 15) if pid not in still_alive)
                stopper = _FakeStopper(still_alive=still_alive, stopped=stopped, method=method)
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = run_watch(
                        self._args(),
                        config,
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 5000.0,
                    )
                self.assertEqual(rc, 1 if still_alive else 0)
                self.assertEqual(len(notifier.informed), 1)
                _, body = notifier.informed[0]
                journal = [line for line in stdout.getvalue().splitlines() if "stopped:" in line]
                self.assertEqual(len(journal), 1)
                if expected is None:
                    self.assertNotIn(sigkill, body)
                    self.assertNotIn(rule, body)
                    self.assertNotIn("ramcleaner clean", journal[0])
                else:
                    self.assertIn("Still running: 11, 12, 13, 14.", body)
                    self.assertTrue(body.endswith(f". {expected}"), body)
                    self.assertTrue(journal[0].endswith(body), journal[0])
                    if expected == too_few:
                        self.assertNotIn("Run ramcleaner clean", body)
                        self.assertNotIn("SIGKILL", body)

    def test_stop_action_passes_args_cgroup_root_to_stopper(self) -> None:
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        custom_cgroup_root = self.root / "custom-cgroup"
        args = self._args()
        args.cgroup_root = custom_cgroup_root
        with redirect_stdout(io.StringIO()):
            rc = run_watch(
                args,
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 5000.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(stopper.calls), 1)
        self.assertEqual(stopper.calls[0][3], custom_cgroup_root)

    def test_stop_action_stopper_type_error_propagates_without_retry(self) -> None:
        calls = []

        def failing_stopper(
            finding: Finding,
            config: Config,
            *,
            proc_root: object,
            cgroup_root: object = None,
        ) -> StopResult:
            calls.append((finding, config, proc_root, cgroup_root))
            raise TypeError("stopper failure")

        notifier = _FakeNotifier("stop")
        with redirect_stdout(io.StringIO()), self.assertRaises(TypeError):
            run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=failing_stopper,
                now=lambda: 5000.0,
            )
        self.assertEqual(len(calls), 1)

    def _run_watch_to_file(
        self,
        stopper,
        notifier_answer: str = "stop",
        journal_stream: str | None = "match",
    ) -> tuple[int, str]:
        out_path = self.root / "journal-stdout.txt"
        out_path.unlink(missing_ok=True)
        with out_path.open("w", encoding="utf-8") as out:
            info = os.fstat(out.fileno())
            environ = {}
            if journal_stream == "match":
                environ["JOURNAL_STREAM"] = f"{info.st_dev}:{info.st_ino}"
            elif journal_stream is not None:
                environ["JOURNAL_STREAM"] = journal_stream
            with patch.dict(os.environ, environ), redirect_stdout(out):
                if journal_stream is None:
                    os.environ.pop("JOURNAL_STREAM", None)
                rc = run_watch(
                    self._args(),
                    Config(),
                    notifier=_FakeNotifier(notifier_answer),
                    stopper=stopper,
                    now=lambda: 5000.0,
                )
        self.ignored_file.unlink(missing_ok=True)
        self.history_file.unlink(missing_ok=True)
        return rc, out_path.read_text(encoding="utf-8")

    def test_pidfd_exhaustion_fails_cleanup(self) -> None:
        first = Finding("first", "idle-clones", "first owner", (10,), 1024, 0, "idle")
        second = Finding("second", "idle-clones", "second owner", (11,), 1024, 0, "idle")
        error = OSError(errno.EMFILE, "Too many open files")
        stopper = partial(
            stop_finding, pidfd_open=Mock(side_effect=[error, ProcessLookupError()]),
            send_signal=Mock(), close=Mock(), run=Mock(),
        )
        with patch("ramcleaner.watch.detect", return_value=[first, second]):
            rc, text = self._run_watch_to_file(stopper)
        self.assertEqual(rc, 1)
        self.assertIn(
            "<3>first owner: 0 processes stopped. Method: SIGTERM. "
            f"Errors: 10 (pidfd unavailable: {error}).",
            text.splitlines(),
        )
        self.assertIn(
            "<6>second owner: 0 processes stopped. Method: SIGTERM. Skipped: 11 (gone).",
            text.splitlines(),
        )

    def test_journal_stream_prefixes_lines_with_syslog_priorities(self) -> None:
        owner = "org.kde.yakuake tab 850422"
        rc, text = self._run_watch_to_file(_FakeStopper(still_alive=(14,)))
        self.assertEqual(rc, 1)
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("<5>idle-clones  "), lines)
        self.assertIn(
            f"<3>{owner}: 4 processes stopped: 10, 11, 12, 13. Method: SIGTERM. "
            "Still running: 14. At scan time, readings for stopped processes summed to "
            "1.0 GiB resident memory (RSS) and 256 MiB swap. "
            "The copies that remain are too few or too small for ramcleaner clean to find them again.",
            lines,
        )

        rc, text = self._run_watch_to_file(_FakeStopper())
        self.assertEqual(rc, 0)
        self.assertIn(
            f"<6>{owner}: 4 processes stopped: 10, 11, 12, 13. Method: SIGTERM. "
            "At scan time, readings for stopped processes summed to "
            "1.0 GiB resident memory (RSS) and 256 MiB swap.",
            text.splitlines(),
        )

        def failed_rule(finding, config, *, proc_root, cgroup_root=None):
            return StopResult(
                finding_key=finding.key,
                method="rule failed: stop-it (exit status 2)",
                stopped=(),
                still_alive=(),
                skipped=(),
            )

        rc, text = self._run_watch_to_file(failed_rule)
        self.assertEqual(rc, 0)
        self.assertIn(
            f"<3>{owner}: 0 processes stopped. "
            "Method: rule failed: stop-it (exit status 2).",
            text.splitlines(),
        )

        rc, text = self._run_watch_to_file(_FakeStopper(), notifier_answer="later")
        self.assertEqual(rc, 0)
        self.assertIn(f"<6>{owner}: later, will ask again", text.splitlines())

    def test_journal_prefix_absent_without_matching_journal_stream(self) -> None:
        _, unset = self._run_watch_to_file(
            _FakeStopper(still_alive=(14,)), journal_stream=None
        )
        _, mismatched = self._run_watch_to_file(
            _FakeStopper(still_alive=(14,)), journal_stream="1:2"
        )
        self.assertEqual(mismatched, unset)
        self.assertNotIn("<", unset)
        self.assertTrue(unset.startswith("idle-clones  "), unset)
        self.assertIn("Still running: 14.", unset)

    def test_journal_prefix_requires_a_matching_file_descriptor(self) -> None:
        self.assertEqual(
            _journal_prefix(3, environ={"JOURNAL_STREAM": "1:2"}, stream=io.StringIO()),
            "",
        )
        with (self.root / "fd.txt").open("w", encoding="utf-8") as out:
            info = os.fstat(out.fileno())
            stream_id = f"{info.st_dev}:{info.st_ino}"
            self.assertEqual(
                _journal_prefix(5, environ={"JOURNAL_STREAM": stream_id}, stream=out),
                "<5>",
            )
            self.assertEqual(_journal_prefix(5, environ={}, stream=out), "")
            self.assertEqual(
                _journal_prefix(5, environ={"JOURNAL_STREAM": "0:0"}, stream=out), ""
            )
        # A closed stream raises ValueError from fileno().
        self.assertEqual(
            _journal_prefix(5, environ={"JOURNAL_STREAM": stream_id}, stream=out), ""
        )

    def test_stop_second_finding_stops_only_that_finding(self) -> None:
        first = Finding("first", "idle-clones", "first owner", (10,), 1024, 0, "idle")
        second = Finding("second", "idle-clones", "second owner", (11,), 1024, 0, "idle")
        notifier = _FakeNotifier({first.key: "later", second.key: "stop"})
        stopper = _FakeStopper(stopped=second.pids)
        with (
            patch("ramcleaner.watch.detect", return_value=[first, second]),
            redirect_stdout(io.StringIO()),
        ):
            rc = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 5000.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [[first, second]])
        self.assertEqual(len(stopper.calls), 1)
        self.assertIs(stopper.calls[0][0], second)

    def test_other_user_threshold_and_stop_summary_use_anonymous_rss(self) -> None:
        write_proc(self.proc_root, {
            "pid": 80, "uid": 0, "cgroup": "/system.slice/other.service",
            "rss_kb": 700 * 1024, "rss_anon_kb": 10 * 1024,
        })
        for pid in range(10, 15):
            write_proc(self.proc_root, {
                "pid": pid, "cmdline": ("worker",), "rss_kb": 700 * 1024,
                "rss_anon_kb": 200 * 1024, "swap_kb": 10 * 1024,
            })
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper(stopped=tuple(range(10, 15)))
        with redirect_stdout(io.StringIO()):
            rc = run_watch(self._args(), Config(), notifier=notifier, stopper=stopper)
        self.assertEqual(rc, 0)
        self.assertEqual([f.rule for f in notifier.asked[0]], ["idle-clones"])
        self.assertIn("1000 MiB resident memory (RSS) and 50 MiB swap", notifier.informed[0][1])

    def test_stop_inform_summary_uses_process_count(self) -> None:
        cases = (
            ((10,), "org.kde.yakuake tab 850422: stopped 1 process"),
            ((10, 11), "org.kde.yakuake tab 850422: stopped 2 processes"),
        )
        for stopped, expected_summary in cases:
            with self.subTest(stopped=stopped):
                notifier = _FakeNotifier("stop")
                stopper = _FakeStopper(stopped=stopped)
                with redirect_stdout(io.StringIO()):
                    rc = run_watch(
                        self._args(),
                        Config(),
                        notifier=notifier,
                        stopper=stopper,
                        now=lambda: 5000.0,
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(len(notifier.informed), 1)
                self.assertEqual(notifier.informed[0][0], expected_summary)

        write_proc(
            self.proc_root,
            {
                "pid": 20,
                "ppid": 1,
                "comm": "daemon",
                "cmdline": ("/usr/bin/daemon",),
                "rss_kb": 64 * 1024,
                "swap_kb": 0,
                "start_ticks": 50,
                "cgroup": self.cgroup,
            },
        )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.history_file.write_text(
            json.dumps([
                {
                    "time": 900.0,
                    "procs": {},
                    "zombies": ["30:200"],
                    "zombie_parents": {"30:200": "20:50"},
                    "boot_id": "boot-fixture",
                }
            ]),
            encoding="utf-8",
        )
        zombie_key = "zombie:boot-fixture:20:50"
        notifier = _FakeNotifier({zombie_key: "stop"})

        def reap_stopper(finding, config, *, proc_root, cgroup_root=None):
            return StopResult(
                finding_key=finding.key,
                method="SIGCHLD (zombies reaped: 30)",
                stopped=(),
                still_alive=(),
                skipped=(),
            )

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=reap_stopper,
                now=lambda: 1000.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(
            notifier.informed,
            [
                (
                    "org.kde.yakuake tab 850422: reaped 1 zombie",
                    "0 processes stopped. Method: SIGCHLD (zombies reaped: 30).",
                )
            ],
        )
        self.assertIn(
            "org.kde.yakuake tab 850422: 0 processes stopped. "
            "Method: SIGCHLD (zombies reaped: 30).",
            stdout.getvalue(),
        )

    def test_timeout_outcome_neither_stops_nor_suppresses_and_passes_configured_timeout(
        self,
    ) -> None:
        config = Config(ask_timeout_minutes=7)
        notifier = _FakeNotifier("timeout")
        stopper = _FakeStopper()

        stdout1 = io.StringIO()
        stdout2 = io.StringIO()
        with redirect_stdout(stdout1):
            rc1 = run_watch(
                self._args(),
                config,
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1000.0,
            )
        with redirect_stdout(stdout2):
            rc2 = run_watch(
                self._args(),
                config,
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1900.0,
            )

        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(notifier.timeouts, [420, 420])
        self.assertEqual(len(notifier.asked), 2)
        self.assertEqual(stopper.calls, [])
        self.assertEqual(notifier.informed, [])
        self.assertFalse(self.ignored_file.exists())
        self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertIn("no answer, will ask again", stdout1.getvalue())
        self.assertIn("no answer, will ask again", stdout2.getvalue())

    def test_unavailable_outcome_neither_stops_nor_suppresses(self) -> None:
        notifier = _FakeNotifier("unavailable")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1000.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual(stopper.calls, [])
        self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertIn("notification unavailable, will ask again", stdout.getvalue())

    def test_later_records_nothing_and_is_asked_again(self) -> None:
        notifier = _FakeNotifier("later")
        stopper = _FakeStopper()
        stdout1 = io.StringIO()
        stdout2 = io.StringIO()
        with redirect_stdout(stdout1):
            rc1 = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1000.0,
            )
        with redirect_stdout(stdout2):
            rc2 = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: 1900.0,
            )
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(len(notifier.asked), 2)
        self.assertEqual(stopper.calls, [])
        self.assertFalse(self.ignored_file.exists())
        self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertIn("later, will ask again", stdout1.getvalue())
        self.assertIn("later, will ask again", stdout2.getvalue())
        self.assertNotIn("processes stopped", stdout1.getvalue())
        self.assertNotIn("processes stopped", stdout2.getvalue())

    def test_other_user_warning_is_sent_without_stop_action(self) -> None:
        args, _key = self._other_user_args()
        created: list[_FakePopen] = []
        stopper = _FakeStopper()

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, stdout_text="later\n")
            created.append(proc)
            return proc

        stdout = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            redirect_stdout(stdout),
        ):
            rc = run_watch(
                args,
                Config(),
                notifier=NotifySend(),
                stopper=stopper,
                now=lambda: 1000.0,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(created), 1)
        actions = [arg for arg in created[0].argv if arg.startswith("--action=")]
        self.assertEqual(
            actions,
            ["--action=hide=Hide..."],
        )
        self.assertNotIn("--action=details=Details...", created[0].argv)
        self.assertNotIn("--action=stop=Stop", created[0].argv)
        self.assertIn("systemd-journald.service", created[0].argv[-2])
        self.assertIn("information only, not stopped", created[0].argv[-1])
        self.assertNotIn("tiny", " ".join(created[0].argv))
        self.assertIn("other-user", stdout.getvalue())
        self.assertIn("systemd-journald.service", stdout.getvalue())
        self.assertIn("later, will ask again", stdout.getvalue())
        self.assertNotIn("tiny", stdout.getvalue())
        self.assertEqual(stopper.calls, [])
        self.assertFalse(self.ignored_file.exists())

    def test_other_user_warning_is_never_stopped_even_on_a_stop_answer(self) -> None:
        args, key = self._other_user_args()
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        with (
            patch("ramcleaner.watch.pwd.getpwuid", return_value=SimpleNamespace(pw_name="service-user")),
            redirect_stdout(io.StringIO()),
        ):
            rc = run_watch(args, Config(), notifier=notifier, stopper=stopper, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        self.assertEqual([finding.key for finding in notifier.asked[0]], [key])
        warning = notifier.asked[0][0]
        self.assertEqual(warning.pids, (80,))
        self.assertEqual(warning.rss_kb, 512 * 1024)
        self.assertIn("service-user", warning.reason)
        self.assertEqual(stopper.calls, [])
        self.assertEqual(notifier.informed, [])
        self.assertFalse(self.ignored_file.exists())

    def test_other_user_warning_respects_configured_threshold(self) -> None:
        args, _key = self._other_user_args()
        write_proc(
            args.proc_root,
            {
                "pid": 80,
                "ppid": 1,
                "comm": "systemd-journald",
                "uid": 0 if os.getuid() != 0 else 65534,
                "rss_kb": 600 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": "/system.slice/systemd-journald.service",
            },
        )
        notifier = _FakeNotifier("later")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                args,
                Config(other_users_min_mb=1024),
                notifier=notifier,
                stopper=_FakeStopper(),
                now=lambda: 1000.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertNotIn("other-user", stdout.getvalue())

    def test_other_users_notify_false_sends_no_warning(self) -> None:
        args, key = self._other_user_args()
        notifier = _FakeNotifier("later")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                args,
                Config(other_users_notify=False),
                notifier=notifier,
                stopper=_FakeStopper(),
                now=lambda: 1000.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(notifier.asked, [])
        self.assertNotIn(key, stdout.getvalue())
        self.assertNotIn("other-user", stdout.getvalue())

    def test_other_user_warning_is_sent_alongside_own_processes(self) -> None:
        journald = "/system.slice/systemd-journald.service"
        write_proc(
            self.proc_root,
            {
                "pid": 80,
                "ppid": 1,
                "comm": "systemd-journald",
                "uid": 0 if os.getuid() != 0 else 65534,
                "rss_kb": 512 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": journald,
            },
        )
        key = f"other-user:{resolve_owner(journald)[1]}"
        notifier = _FakeNotifier("later")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(self._args(), Config(), notifier=notifier, now=lambda: 1000.0)
        self.assertEqual(rc, 0)
        self.assertIn(key, [finding.key for finding in notifier.asked[0]])
        self.assertIn("systemd-journald.service", stdout.getvalue())

    def test_other_users_notify_false_still_samples_cpu_a_second_time(self) -> None:
        def busy_sleep(seconds: float) -> None:
            for pid in range(10, 15):
                write_proc(
                    self.proc_root,
                    {
                        "pid": pid,
                        "ppid": 20,
                        "comm": "bun",
                        "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                        "rss_kb": 256 * 1024,
                        "swap_kb": 64 * 1024,
                        "start_ticks": 100,
                        "cpu_ticks": 500,
                        "cgroup": self.cgroup,
                    },
                )

        notifier = _FakeNotifier("later")
        stdout = io.StringIO()
        with (
            patch("ramcleaner.watch.time.sleep", side_effect=busy_sleep) as sleep,
            redirect_stdout(stdout),
        ):
            rc = run_watch(
                self._args(interval=0.25),
                Config(other_users_notify=False),
                notifier=notifier,
                now=lambda: 1000.0,
            )
        self.assertEqual(rc, 0)
        sleep.assert_called_once_with(0.25)
        asked = [finding.key for findings in notifier.asked for finding in findings]
        self.assertFalse([key for key in asked if key.startswith("idle-clones")])
        self.assertNotIn("idle-clones", stdout.getvalue())

    def test_hidden_other_user_warning_stays_hidden(self) -> None:
        args, key = self._other_user_args()
        stamp = 1000.0
        notifier = _FakeNotifier("6 hours")
        stopper = _FakeStopper()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = run_watch(
                args,
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: stamp,
            )
        self.assertEqual(rc, 0)
        self.assertEqual([finding.key for finding in notifier.asked[0]], [key])
        self.assertEqual(load_ignored(self.ignored_file), {key: stamp + 6 * 3600})
        self.assertNotIn("will ask again", stdout.getvalue())
        self.assertEqual(stopper.calls, [])

        stdout2 = io.StringIO()
        with redirect_stdout(stdout2):
            rc2 = run_watch(
                args,
                Config(),
                notifier=notifier,
                stopper=stopper,
                now=lambda: stamp + 10,
            )
        self.assertEqual(rc2, 0)
        self.assertEqual(len(notifier.asked), 1)
        self.assertEqual(stdout2.getvalue(), "")
        self.assertEqual(load_ignored(self.ignored_file), {key: stamp + 6 * 3600})

    def test_other_user_groups_escapes_unprintable_account_names(self) -> None:
        proc = Proc(
            pid=80,
            ppid=1,
            state="S",
            comm="service",
            cmdline=(),
            uid=1001,
            rss_kb=1024 * 1024,
            swap_kb=0,
            cpu_ticks=0,
            start_ticks=100,
            cgroup="/system.slice/service.service",
        )
        with patch(
            "ramcleaner.watch.pwd.getpwuid",
            return_value=SimpleNamespace(pw_name="bad\x1b[2Juser"),
        ):
            groups = other_user_groups({80: proc}, min_mb=0)
        self.assertEqual(len(groups), 1)
        self.assertNotIn("\x1b", groups[0].names)
        self.assertIn(r"\x1b", groups[0].names)
        self.assertEqual(groups[0].names, r"bad\x1b[2Juser")

    def test_account_lookups_follow_threshold_and_cache_uid(self) -> None:
        alpha = Proc(
            pid=80, ppid=1, state="S", comm="worker", cmdline=(), uid=1002,
            rss_kb=512, swap_kb=512, cpu_ticks=0, start_ticks=100,
            cgroup="/system.slice/alpha.service",
        )
        beta = dataclasses.replace(alpha, pid=81, cgroup="/system.slice/beta.service")
        beta_peer = dataclasses.replace(beta, pid=82, uid=1001)
        gamma = dataclasses.replace(alpha, pid=83, cgroup="/system.slice/gamma.service")
        procs = {proc.pid: proc for proc in (gamma, alpha, beta, beta_peer)}
        accounts = {
            1001: SimpleNamespace(pw_name="worker"),
            1002: SimpleNamespace(pw_name="service"),
        }
        with patch("ramcleaner.watch.pwd.getpwuid", side_effect=accounts.__getitem__) as lookup:
            self.assertEqual(other_user_groups(procs, min_mb=3), [])
            lookup.assert_not_called()

            groups = other_user_groups(procs, min_mb=1)
            self.assertCountEqual([call.args[0] for call in lookup.call_args_list], [1001, 1002])
            self.assertEqual(
                [(group.owner_cg, group.names) for group in groups],
                [
                    (beta.cgroup, "worker, service"),
                    (alpha.cgroup, "service"),
                    (gamma.cgroup, "service"),
                ],
            )

            accounts[1002].pw_name = "renamed"
            groups = other_user_groups(procs, min_mb=2)
            self.assertEqual([group.names for group in groups], ["worker, renamed"])

    def test_hide_menu_records_choice_or_leaves_finding_open(self) -> None:
        config = Config(ignore_for_hours=2)
        stamp = 1000.0
        key = f"idle-clones:{('/usr/bin/bun', ('/opt/context-mode/start.mjs',))}"
        zenity_argv = [
            "zenity",
            "--forms",
            "--title=ramCleaner",
            "--text=Hide org.kde.yakuake tab 850422 (1.6 GiB) for:",
            "--add-combo=Hide for",
            "--combo-values=1 hour|6 hours|24 hours|Until reboot",
            "--timeout=600",
        ]

        def run_answered(respond):
            self.ignored_file.unlink(missing_ok=True)
            self.history_file.unlink(missing_ok=True)
            seen: list[tuple[list[str], float]] = []

            def runner(argv, timeout_s, respond=respond, seen=seen):
                seen.append((list(argv), timeout_s))
                return respond(argv, timeout_s)

            rc, stdout, stderr = self._run_hide(config, stamp, runner)
            return rc, stdout, stderr, seen

        def chosen(text: str):
            def respond(argv, timeout_s):
                return subprocess.CompletedProcess(argv, 0, text, "")

            return respond

        expected = {
            "1 hour\n": stamp + 3600,
            "6 hours\n": stamp + 6 * 3600,
            "24 hours\n": stamp + 24 * 3600,
            "Until reboot\n": {"boot_id": "boot-fixture"},
        }
        for text, value in expected.items():
            with self.subTest(choice=text.strip()):
                rc, stdout, stderr, seen = run_answered(chosen(text))
                self.assertEqual(rc, 0)
                self.assertEqual(stderr, "")
                self.assertNotIn("will ask again", stdout)
                self.assertEqual(load_ignored(self.ignored_file), {key: value})
                self.assertEqual(seen, [(zenity_argv, 600.0)])

        def cancelled(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 1, "", "")

        with self.subTest(choice="cancel"):
            rc, stdout, stderr, seen = run_answered(cancelled)
            self.assertEqual(rc, 0)
            self.assertEqual(stderr, "")
            self.assertIn("hide cancelled, will ask again", stdout)
            self.assertFalse(self.ignored_file.exists())
            self.assertEqual(seen, [(zenity_argv, 600.0)])

        def closed(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 0, "\n", "")

        with self.subTest(choice="closed"):
            rc, stdout, stderr, _seen = run_answered(closed)
            self.assertEqual(rc, 0)
            self.assertEqual(stderr, "")
            self.assertIn("hide cancelled, will ask again", stdout)
            self.assertFalse(self.ignored_file.exists())

        def zenity_timeout(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 5, "", "")

        with self.subTest(choice="zenity-timeout"):
            rc, stdout, stderr, _seen = run_answered(zenity_timeout)
            self.assertEqual(rc, 0)
            self.assertEqual(stderr, "")
            self.assertIn("no answer, will ask again", stdout)
            self.assertFalse(self.ignored_file.exists())

        def expired(argv, timeout_s):
            raise subprocess.TimeoutExpired(argv, timeout_s)

        with self.subTest(choice="dialog-wait-expired"):
            rc, stdout, stderr, _seen = run_answered(expired)
            self.assertEqual(rc, 0)
            self.assertEqual(stderr, "")
            self.assertIn("no answer, will ask again", stdout)
            self.assertFalse(self.ignored_file.exists())

        def missing(argv, timeout_s):
            raise FileNotFoundError("no zenity")

        with self.subTest(choice="missing"):
            rc, stdout, stderr, _seen = run_answered(missing)
            self.assertEqual(rc, 0)
            self.assertEqual(
                stderr.splitlines(),
                ["Warning: zenity unavailable, treating Hide... as closing the popup: no zenity"],
            )
            self.assertNotIn("will ask again", stdout)
            self.assertIn("hide dialog unavailable, hidden for 2 h", stdout)
            self.assertEqual(load_ignored(self.ignored_file), {key: stamp + 2 * 3600})

        def failed(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 2, "", "")

        with self.subTest(choice="failed"):
            rc, stdout, stderr, _seen = run_answered(failed)
            self.assertEqual(rc, 0)
            self.assertEqual(
                stderr.strip(),
                "Warning: zenity exited with status 2, treating Hide... as closing the popup",
            )
            self.assertIn("hide dialog unavailable, hidden for 2 h", stdout)
            self.assertEqual(load_ignored(self.ignored_file), {key: stamp + 2 * 3600})

        boot = self.proc_root / "sys/kernel/random/boot_id"
        saved_boot = boot.read_text(encoding="utf-8")
        boot.unlink()
        try:
            with self.subTest(choice="until reboot without boot id"):
                rc, stdout, stderr, _seen = run_answered(chosen("Until reboot\n"))
                self.assertEqual(rc, 0)
                self.assertEqual(stderr, "")
                self.assertIn("no boot id, will ask again", stdout)
                self.assertFalse(self.ignored_file.exists())
        finally:
            boot.write_text(saved_boot, encoding="utf-8")

    def test_zero_hour_hide_fallback_reports_no_hide(self) -> None:
        def missing(argv, timeout_s):
            raise FileNotFoundError("no zenity")

        rc, stdout, stderr = self._run_hide(Config(ignore_for_hours=0), 1000.0, missing)

        self.assertEqual(rc, 0)
        self.assertFalse(self.ignored_file.exists())
        self.assertNotIn("hiding for", stderr)
        self.assertNotIn("hidden for", stdout)
        self.assertIn("hide dialog unavailable, will ask again", stdout)

    def test_hide_fallback_with_unsaved_state_reports_no_hide(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        read_text = Path.read_text

        def deny_ignored(path, *args, **kwargs):
            if path == self.ignored_file:
                raise PermissionError("denied")
            return read_text(path, *args, **kwargs)

        def missing(argv, timeout_s):
            raise FileNotFoundError("no zenity")

        cases = (
            ("unreadable", lambda: patch.object(Path, "read_text", deny_ignored), "denied"),
            (
                "save fails",
                lambda: patch(
                    "ramcleaner.watch.save_ignored", side_effect=OSError("No space left")
                ),
                "No space left",
            ),
        )
        original = b"{}\n"
        for name, failure, reason in cases:
            with self.subTest(name):
                self.history_file.unlink(missing_ok=True)
                self.ignored_file.write_bytes(original)
                with failure():
                    rc, stdout, _stderr = self._run_hide(Config(), 1000.0, missing)
                self.assertEqual(rc, 1)
                self.assertIn(f"cannot save hides: {reason}", stdout)
                self.assertNotIn("hidden for", stdout)
                self.assertIn("hide dialog unavailable, will ask again", stdout)
                self.assertEqual(self.ignored_file.read_bytes(), original)

    def test_record_only_rejects_history_underlying_the_config(self) -> None:
        config = self.root / "config" / "ramcleaner" / "config.toml"
        config.parent.mkdir(parents=True)
        self.state_dir.mkdir(parents=True)
        self.history_file.write_bytes(b"min_clones = 5\n")
        args = self._args()
        args.record_only = True
        for make_link in (config.symlink_to, config.hardlink_to):
            with self.subTest(link=make_link.__name__):
                config.unlink(missing_ok=True)
                make_link(self.history_file)
                with (
                    patch.object(Path, "open", side_effect=AssertionError("opened a file")),
                    redirect_stderr(io.StringIO()) as err,
                ):
                    self.assertEqual(run_watch(args, Config()), 2)
                self.assertIn(str(self.history_file), err.getvalue())
                self.assertIn(str(config), err.getvalue())
                self.assertFalse((self.state_dir / "watch.lock").exists())

    def test_history_aliases_rejected_before_state_io(self) -> None:
        args = self._args()
        notifier = _FakeNotifier("later")

        def assert_rejected(history: Path, reserved: str) -> None:
            args.history_file = history
            with (
                patch.object(Path, "open", side_effect=AssertionError("opened a state file")),
                redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(run_watch(args, Config(), notifier=notifier), 2)
            self.assertIn("--history-file", err.getvalue())
            self.assertIn(reserved, err.getvalue())

        names = ("watch.lock", "ignored.json", "ignored.json.corrupt")
        for name in names:
            with self.subTest(missing=name):
                assert_rejected(self.state_dir / "unused" / ".." / name, name)
        self.assertFalse(self.state_dir.exists())

        self.state_dir.mkdir(parents=True)
        for index, name in enumerate(names):
            with self.subTest(reserved=name):
                reserved = self.state_dir / name
                symlink = self.state_dir / f"symlink-{index}.json"
                symlink.symlink_to(name)
                assert_rejected(symlink, name)
                reserved.write_bytes(b"{}")
                inode = reserved.stat().st_ino
                hardlink = self.state_dir / f"hardlink-{index}.json"
                hardlink.hardlink_to(reserved)
                for history in (reserved, symlink, hardlink):
                    assert_rejected(history, name)
                self.assertEqual(reserved.stat().st_ino, inode)
                self.assertEqual(reserved.read_bytes(), b"{}")

        custom = self.state_dir / "scans.json"
        args.history_file = custom
        with redirect_stdout(io.StringIO()):
            self.assertEqual(run_watch(args, Config(), notifier=notifier), 0)
        self.assertEqual(len(load_history(custom)), 1)

        recovery = self.state_dir / "scans.json.corrupt"
        recovery.hardlink_to(self.state_dir / "watch.lock")
        assert_rejected(custom, "watch.lock")

    def test_held_lock_returns_0_without_scanning(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_dir / "watch.lock"
        with lock_path.open("w", encoding="utf-8") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            stderr = io.StringIO()
            notifier = _FakeNotifier("stop")
            with (
                patch("ramcleaner.watch.scan_processes") as scan,
                redirect_stderr(stderr),
            ):
                rc = run_watch(self._args(), Config(), notifier=notifier)
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue().strip(), "another watch is running")
        scan.assert_not_called()
        self.assertEqual(notifier.asked, [])

    def test_watch_reports_flock_io_error(self) -> None:
        error = OSError(errno.EIO, "Input/output error")
        with (
            patch("fcntl.flock", side_effect=error),
            patch("ramcleaner.watch.scan_processes") as scan,
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            rc = run_watch(self._args(), Config(), notifier=_FakeNotifier())

        self.assertEqual(rc, 1)
        self.assertEqual(out.getvalue().splitlines(), [f"cannot lock watch.lock: {error}"])
        self.assertEqual(err.getvalue(), "")
        scan.assert_not_called()

    def test_shared_lock_prevents_watch_without_writing_history(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_dir / "watch.lock"
        with lock_path.open("w", encoding="utf-8") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            stderr = io.StringIO()
            notifier = _FakeNotifier("ignore")
            with redirect_stderr(stderr), redirect_stdout(io.StringIO()):
                rc = run_watch(self._args(), Config(), notifier=notifier)

        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue().strip(), "another watch is running")
        self.assertFalse(self.history_file.exists())
        self.assertEqual(notifier.asked, [])

    @staticmethod
    def _deny_append_open() -> Any:
        real_open = Path.open
        opened_modes: list[str] = []

        def fake_open(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            opened_modes.append(mode)
            if "a" in mode:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_open(path, mode, *args, **kwargs)

        denial = patch.object(Path, "open", fake_open)
        denial.opened_modes = opened_modes  # type: ignore[attr-defined]
        return denial

    def test_watch_asks_with_read_only_lock_when_append_open_fails(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_dir / "watch.lock"
        lock_path.touch()
        args = self._args()
        concurrent: dict[str, object] = {}

        class _ConcurrentNotifier(_FakeNotifier):
            def ask(
                self, findings: list[Finding], timeout_s: int = 600, *, on_hide=None
            ) -> dict[str, str]:
                # While the first run holds its read-only lock, a second run must be excluded.
                stderr = io.StringIO()
                inner_notifier = _FakeNotifier("stop")
                with redirect_stderr(stderr):
                    concurrent["rc"] = run_watch(args, Config(), notifier=inner_notifier)
                concurrent["stderr"] = stderr.getvalue()
                concurrent["asked"] = inner_notifier.asked
                with open(lock_path, encoding="utf-8") as probe:
                    try:
                        fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        concurrent["probe_blocked"] = True
                return super().ask(findings, timeout_s, on_hide=on_hide)

        notifier = _ConcurrentNotifier("stop")
        stopper = _FakeStopper()
        denied = PermissionError(errno.EACCES, "Permission denied")
        denial = self._deny_append_open()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            denial,
            patch("ramcleaner.watch.append_scan", side_effect=denied),
            patch("ramcleaner.watch.save_ignored", side_effect=denied),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = run_watch(args, Config(), notifier=notifier, stopper=stopper)

        self.assertIn("a", denial.opened_modes)  # type: ignore[attr-defined]
        self.assertEqual(rc, 1)
        self.assertEqual(len(notifier.asked), 1)
        asked_keys = [finding.key for finding in notifier.asked[0]]
        self.assertTrue(asked_keys)
        self.assertEqual([call[0].key for call in stopper.calls], asked_keys)
        self.assertIn("cannot record history: [Errno 13] Permission denied", stdout.getvalue())
        self.assertEqual(concurrent["rc"], 0)
        self.assertEqual(str(concurrent["stderr"]).strip(), "another watch is running")
        self.assertEqual(concurrent["asked"], [])
        self.assertIs(concurrent.get("probe_blocked"), True)
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertNotIn("cannot open watch.lock", stdout.getvalue())

    def test_watch_reports_missing_unwritable_lock_without_traceback(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_dir / "watch.lock"
        notifier = _FakeNotifier("stop")
        stopper = _FakeStopper()
        out_path = self.root / "missing-lock-stdout.txt"
        stderr = io.StringIO()
        with out_path.open("w", encoding="utf-8") as out:
            info = os.fstat(out.fileno())
            environ = {"JOURNAL_STREAM": f"{info.st_dev}:{info.st_ino}"}
            with (
                patch.dict(os.environ, environ),
                self._deny_append_open(),
                patch("ramcleaner.watch.scan_processes") as scan,
                redirect_stdout(out),
                redirect_stderr(stderr),
            ):
                rc = run_watch(self._args(), Config(), notifier=notifier, stopper=stopper)

        self.assertEqual(rc, 1)
        self.assertEqual(
            out_path.read_text(encoding="utf-8").splitlines(),
            [f"<3>cannot open watch.lock: [Errno 13] Permission denied: '{lock_path}'"],
        )
        self.assertEqual(stderr.getvalue(), "")
        scan.assert_not_called()
        self.assertEqual(notifier.asked, [])
        self.assertEqual(stopper.calls, [])
        self.assertFalse(lock_path.exists())

    def test_cli_watch_dispatches_to_run_watch(self) -> None:
        with (
            patch("ramcleaner.cli.run_watch", return_value=0) as mocked_watch,
            redirect_stdout(io.StringIO()),
        ):
            rc = main(
                [
                    "watch",
                    "--interval",
                    "0",
                    "--history-file",
                    str(self.history_file),
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                ]
            )
        self.assertEqual(rc, 0)
        mocked_watch.assert_called_once()
        self.assertIsInstance(mocked_watch.call_args.kwargs["notifier"], NotifySend)

    def test_ignored_listing_hides_expired_and_preserves_history(self) -> None:
        history_file = self.root / "custom" / "history.json"
        ignored_file = history_file.with_name("ignored.json")
        history_file.parent.mkdir(parents=True)
        now = 1000.0
        active_until = now + 3600.0
        expired_until = now - 50.0
        ignored_file.write_text(
            json.dumps(
                {
                    "idle-clones:tab(850422).scope": active_until,
                    "expired:tab(850422).scope": expired_until,
                }
            ),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(stdout),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored",
                       "--history-file", str(history_file)])
        self.assertEqual(rc, 0)
        expected_iso = datetime.fromtimestamp(active_until).isoformat(timespec="seconds")
        expected_line = f"idle-clones:tab(850422).scope  until {expected_iso}"
        self.assertEqual(stdout.getvalue().splitlines(), [expected_line])
        self.assertFalse(history_file.exists())

        rc_clear = main(["ignored", "--history-file", str(history_file), "--clear"])
        self.assertEqual(rc_clear, 0)
        self.assertEqual(load_ignored(ignored_file), {})
        self.assertFalse(history_file.exists())

    def test_ignored_listing_prints_until_reboot_for_current_boot(self) -> None:
        def fixture_boot_id(proc_root: str | Path) -> str | None:
            self.assertEqual(Path(proc_root), self.proc_root)
            return read_boot_id(proc_root)

        self.state_dir.mkdir(parents=True, exist_ok=True)
        now = 1000.0
        active_until = now + 3600.0
        self.ignored_file.write_text(
            json.dumps(
                {
                    "idle-clones:same": {"boot_id": "boot-fixture"},
                    "idle-clones:other": {"boot_id": "other-boot"},
                    "idle-clones:timed": active_until,
                }
            ),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.read_boot_id", side_effect=fixture_boot_id),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(stdout),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored",
                       "--history-file", str(self.history_file)])
        self.assertEqual(rc, 0)
        expected_iso = datetime.fromtimestamp(active_until).isoformat(timespec="seconds")
        self.assertEqual(
            stdout.getvalue().splitlines(),
            [
                "idle-clones:same  until reboot",
                f"idle-clones:timed  until {expected_iso}",
            ],
        )

    def test_ignored_listing_prints_out_of_range_expiry(self) -> None:
        def fixture_boot_id(proc_root: str | Path) -> str | None:
            self.assertEqual(Path(proc_root), self.proc_root)
            return read_boot_id(proc_root)

        self.state_dir.mkdir(parents=True, exist_ok=True)
        now = 1000.0
        self.ignored_file.write_text(
            json.dumps(
                {
                    "idle-clones:far": 9999999999999.0,
                    "idle-clones:huge": 1e20,
                }
            ),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.read_boot_id", side_effect=fixture_boot_id),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(stdout),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored",
                       "--history-file", str(self.history_file)])
        self.assertEqual(rc, 0)
        self.assertEqual(
            stdout.getvalue().splitlines(),
            [
                "idle-clones:far  until 9999999999999.0",
                f"idle-clones:huge  until {1e20}",
            ],
        )

    def test_ignored_listing_escapes_control_characters_in_keys(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        now = 1000.0
        active_until = now + 3600.0
        original = json.dumps(
            {
                "other-user:boot\x1b[2J\n": {"boot_id": "boot-fixture"},
                "other-user:timed\x1b[2J\t": active_until,
            }
        )
        self.ignored_file.write_text(original, encoding="utf-8")
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(stdout),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored",
                       "--history-file", str(self.history_file)])
        self.assertEqual(rc, 0)
        expected_iso = datetime.fromtimestamp(active_until).isoformat(timespec="seconds")
        self.assertEqual(
            stdout.getvalue(),
            "other-user:boot\\x1b[2J\\x0a  until reboot\n"
            f"other-user:timed\\x1b[2J\\x09  until {expected_iso}\n",
        )
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)

    def test_ignored_listing_when_none_or_all_expired(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main(["--proc-root", str(self.proc_root), "ignored",
                       "--history-file", str(self.history_file)])
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "Suppressed findings: none")

        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text(
            json.dumps({"expired:key": 500.0}),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=1000.0),
            redirect_stdout(stdout),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored",
                       "--history-file", str(self.history_file)])
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "Suppressed findings: none")
        self.assertFalse(self.history_file.exists())

    def test_ignored_listing_fails_when_state_is_unreadable(self) -> None:
        state_dir = self.root / "bad\nstate"
        state_dir.mkdir()
        ignored = state_dir / "ignored.json"
        args = [
            "--proc-root", str(self.proc_root), "ignored",
            "--history-file", str(state_dir / "history.json"),
        ]

        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(main(args), 0)
        self.assertEqual(stdout.getvalue(), "Suppressed findings: none\n")
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(list(state_dir.iterdir()), [])

        def assert_failed_listing() -> None:
            with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(main(args), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn(rf"{self.root}/bad\x0astate/ignored.json", stderr.getvalue())
            self.assertEqual(list(state_dir.iterdir()), [ignored])

        ignored.write_text("{}", encoding="utf-8")
        denied = PermissionError(errno.EACCES, "Permission denied")
        with patch.object(Path, "read_text", side_effect=denied):
            assert_failed_listing()
        self.assertEqual(ignored.read_text(encoding="utf-8"), "{}")

        for contents in ("{", '{"key": null}'):
            with self.subTest(contents=contents):
                ignored.write_text(contents, encoding="utf-8")
                assert_failed_listing()
                self.assertEqual(ignored.read_text(encoding="utf-8"), contents)

    def test_ignored_clear_empties_file_and_allows_reask(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text(
            json.dumps({"idle-clones:app.slice/app-org.kde.yakuake-1.scope/tab(850422).scope": 5000.0}),
            encoding="utf-8",
        )
        self.assertEqual(len(load_ignored(self.ignored_file)), 1)

        rc = main(["ignored", "--history-file", str(self.history_file), "--clear"])
        self.assertEqual(rc, 0)
        self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertFalse(self.history_file.exists())

        notifier = _FakeNotifier("ignore")
        with redirect_stdout(io.StringIO()):
            rc_watch = run_watch(
                self._args(), Config(), notifier=notifier, now=lambda: 1000.0
            )
        self.assertEqual(rc_watch, 0)
        self.assertEqual(len(notifier.asked), 1)

    def test_ignored_clear_waits_for_held_lock_and_clears(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        initial_data = {"idle-clones:tab(850422).scope": 5000.0}
        self.ignored_file.write_text(json.dumps(initial_data), encoding="utf-8")

        rc, out, err = _main_behind_held_lock(
            self.state_dir, ["ignored", "--history-file", str(self.history_file), "--clear"]
        )

        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(out.splitlines().count(_STOP_WAIT_NOTICE), 1)
        self.assertEqual(out.splitlines()[0], _STOP_WAIT_NOTICE)
        self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertFalse(self.history_file.exists())

    def test_ignored_writers_with_no_wait_refuse_held_lock(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        key = "idle-clones:tab(850422).scope"
        original = json.dumps({key: 9_999_999_999.0})
        for args in (("--clear",), ("--clear-key", key), ("--hide-key", key, "--hours", "1")):
            with self.subTest(args=args):
                self.ignored_file.write_text(original, encoding="utf-8")
                rc, out, err = _main_behind_held_lock(
                    self.state_dir,
                    [
                        "--proc-root", str(self.proc_root), "ignored",
                        "--history-file", str(self.history_file), *args, "--no-wait",
                    ],
                )
                self.assertEqual((rc, out, err), (1, "", "another watch is running\n"))
                self.assertNotIn(_STOP_WAIT_NOTICE, out)
                self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)
                self.assertFalse(self.history_file.exists())

    def test_ignored_clear_key_keeps_other_hides(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        later = 9_999_999_999.0
        stored = {
            "idle-clones:drop": later,
            "idle-clones:keep": later + 10.0,
            "idle-clones:reboot": {"boot_id": "boot-fixture"},
        }
        self.ignored_file.write_text(json.dumps(stored), encoding="utf-8")

        rc = main(
            [
                "--proc-root",
                str(self.proc_root),
                "ignored",
                "--history-file",
                str(self.history_file),
                "--clear-key",
                "idle-clones:drop",
            ]
        )

        self.assertEqual(rc, 0)
        self.assertEqual(
            load_ignored(self.ignored_file),
            {
                "idle-clones:keep": later + 10.0,
                "idle-clones:reboot": {"boot_id": "boot-fixture"},
            },
        )
        self.assertFalse(self.history_file.exists())

    def test_ignored_clear_key_unknown_key_exits_1(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        original = json.dumps(
            {
                "idle-clones:keep": 9_999_999_999.0,
                "idle-clones:reboot": {"boot_id": "boot-fixture"},
            }
        )
        self.ignored_file.write_text(original, encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = main(
                [
                    "ignored",
                    "--history-file",
                    str(self.history_file),
                    "--clear-key",
                    "idle-clones:missing",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertEqual(stderr.getvalue().strip(), "no such suppression: idle-clones:missing")
        self.assertEqual(self.ignored_file.read_text(encoding="utf-8"), original)

        rc_locked, out, err = _main_behind_held_lock(
            self.state_dir,
            [
                "--proc-root",
                str(self.proc_root),
                "ignored",
                "--history-file",
                str(self.history_file),
                "--clear-key",
                "idle-clones:keep",
            ],
        )
        self.assertEqual((rc_locked, err), (0, ""))
        self.assertEqual(out.splitlines().count(_STOP_WAIT_NOTICE), 1)
        self.assertEqual(out.splitlines()[0], _STOP_WAIT_NOTICE)
        self.assertEqual(
            load_ignored(self.ignored_file), {"idle-clones:reboot": {"boot_id": "boot-fixture"}}
        )
        self.assertFalse(self.history_file.exists())

    def test_ignored_clear_key_accepts_escaped_key(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        later = 9_999_999_999.0
        stored = {
            "idle-clones:cmd\targ": later,
            "idle-clones:keep": later + 10.0,
        }
        self.ignored_file.write_text(json.dumps(stored), encoding="utf-8")

        rc = main(
            [
                "--proc-root",
                str(self.proc_root),
                "ignored",
                "--history-file",
                str(self.history_file),
                "--clear-key",
                "idle-clones:cmd\\x09arg",
            ]
        )

        self.assertEqual(rc, 0)
        self.assertEqual(
            load_ignored(self.ignored_file),
            {"idle-clones:keep": later + 10.0},
        )

        ambiguous = {
            "ambiguous:\t\t": later,
            "ambiguous:\t\\x09": later,
        }
        self.ignored_file.write_text(json.dumps(ambiguous), encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = main(
                [
                    "ignored",
                    "--history-file",
                    str(self.history_file),
                    "--clear-key",
                    "ambiguous:\\x09\\x09",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertEqual(
            stderr.getvalue().strip(),
            "no such suppression: ambiguous:\\x09\\x09",
        )
        self.assertEqual(load_ignored(self.ignored_file), ambiguous)

    def test_ignored_uses_default_history_file(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ignored_file.write_text(
            json.dumps({"default:key": 2000.0}),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=1000.0),
            redirect_stdout(stdout),
        ):
            rc = main(["--proc-root", str(self.proc_root), "ignored"])
        self.assertEqual(rc, 0)
        expected_iso = datetime.fromtimestamp(2000.0).isoformat()
        self.assertEqual(
            stdout.getvalue().strip(),
            f"default:key  until {expected_iso}",
        )

        rc_clear = main(["ignored", "--clear"])
        self.assertEqual(rc_clear, 0)
        self.assertEqual(load_ignored(self.ignored_file), {})
        self.assertFalse(self.history_file.exists())

    def test_inform_failure_after_stop_keeps_later_finding_and_releases_lock(self) -> None:
        second_cgroup = "/app.slice/app-org.kde.kate-1.scope/tab(7).scope"
        for pid in range(40, 44):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 256 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                    "cpu_ticks": 10,
                    "cgroup": second_cgroup,
                },
            )
        command = ("/usr/bin/bun", ("/opt/context-mode/start.mjs",))
        expected_key = f"idle-clones:{command}"
        stamp = 5000.0
        config = Config()
        modes = ("timeout", "failed_cleanup", "oserror", "nonzero")

        for mode in modes:
            for still_alive, expected_rc in (((), 0), ((14,), 1)):
                with self.subTest(mode=mode, still_alive=still_alive):
                    self.ignored_file.unlink(missing_ok=True)
                    self.history_file.unlink(missing_ok=True)
                    created: list[_FakePopen] = []

                    def fake_popen(argv, *, stdout=None, text=None, created=created, mode=mode):
                        if "--action=stop=Stop" in argv:
                            answered = any("--action=stop=Stop" in proc.argv for proc in created)
                            answer = "ignore\n" if answered else "stop\n"
                            proc = _FakePopen(argv, stdout_text=answer)
                            created.append(proc)
                            return proc
                        if mode == "oserror":
                            raise OSError("inform notify-send failed")
                        if mode == "nonzero":
                            proc = _FakePopen(argv, returncode=1)
                        elif mode == "failed_cleanup":
                            proc = _FakePopen(
                                argv,
                                expire_on_first_communicate=True,
                                expire_cleanup_communicate=True,
                                fail_cleanup_wait=True,
                            )
                        else:
                            proc = _FakePopen(argv, expire_on_first_communicate=True)
                        created.append(proc)
                        return proc

                    stopper = _FakeStopper(still_alive=still_alive)
                    stderr = io.StringIO()
                    with (
                        patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
                        redirect_stdout(io.StringIO()),
                        redirect_stderr(stderr),
                    ):
                        rc = run_watch(
                            self._args(),
                            config,
                            notifier=NotifySend(),
                            stopper=stopper,
                            now=lambda: stamp,
                        )

                    self.assertEqual(rc, expected_rc)
                    self.assertEqual(len(stopper.calls), 1)
                    self.assertEqual(stopper.calls[0][0].pids, (10, 11, 12, 13, 14))
                    self.assertEqual(stopper.calls[0][2], self.proc_root)
                    self.assertEqual(
                        load_ignored(self.ignored_file),
                        {expected_key: stamp + config.ignore_for_hours * 3600},
                    )
                    action_procs = [proc for proc in created if "--action=stop=Stop" in proc.argv]
                    inform_procs = [proc for proc in created if "--action=stop=Stop" not in proc.argv]
                    self.assertEqual(len(action_procs), 2)
                    if mode == "oserror":
                        self.assertEqual(inform_procs, [])
                        self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                        self.assertIn("Warning:", stderr.getvalue())
                    else:
                        self.assertEqual(len(inform_procs), 1)
                        proc = inform_procs[0]
                        self.assertIn("stopped", proc.argv[-2])
                        _assert_positive_timeouts(self, proc.communicate_timeouts)
                        if mode == "timeout":
                            self.assertEqual(len(proc.communicate_timeouts), 2)
                            self.assertTrue(proc.killed)
                            self.assertTrue(proc.reaped)
                            self.assertEqual(proc.wait_timeouts, [])
                            self.assertEqual(
                                stderr.getvalue(),
                                "Warning: notify-send exited with status -9\n",
                            )
                        elif mode == "failed_cleanup":
                            self.assertEqual(len(proc.communicate_timeouts), 2)
                            self.assertTrue(proc.killed)
                            self.assertFalse(proc.reaped)
                            _assert_positive_timeouts(self, proc.wait_timeouts)
                            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                            self.assertIn("Warning:", stderr.getvalue())
                        else:
                            self.assertEqual(len(proc.communicate_timeouts), 1)
                            self.assertFalse(proc.killed)
                            self.assertFalse(proc.reaped)
                            self.assertEqual(proc.wait_timeouts, [])
                            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                            self.assertIn("Warning:", stderr.getvalue())

                    lock_path = self.state_dir / "watch.lock"
                    with lock_path.open("a", encoding="utf-8") as held:
                        fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self.assertFalse(held.closed)

    def test_hide_is_saved_before_an_interrupted_stop(self) -> None:
        second_cgroup = "/app.slice/app-org.kde.kate-1.scope/tab(7).scope"
        for pid in range(40, 44):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 256 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                    "cpu_ticks": 10,
                    "cgroup": second_cgroup,
                },
            )
        command = ("/usr/bin/bun", ("/opt/context-mode/start.mjs",))
        _, stop_owner = resolve_owner(self.cgroup)
        _, hide_owner = resolve_owner(second_cgroup)
        stop_key = f"idle-clones:{stop_owner}:{command}"
        hide_key = f"idle-clones:{hide_owner}:{command}"
        notifier = _FakeNotifier({stop_key: "stop", hide_key: "6 hours"})
        stopped: list[str] = []

        def interrupted_stopper(finding, config, *, proc_root, cgroup_root=None):
            stopped.append(finding.key)
            raise KeyboardInterrupt

        with redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=interrupted_stopper,
                now=lambda: 5000.0,
            )

        self.assertEqual([finding.key for finding in notifier.asked[0]], [stop_key, hide_key])
        self.assertEqual(stopped, [stop_key])
        self.assertEqual(load_ignored(self.ignored_file), {f"idle-clones:{command}": 5000.0 + 6 * 3600})
        lock_path = self.state_dir / "watch.lock"
        with lock_path.open("a", encoding="utf-8") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertFalse(held.closed)

    def test_sigterm_during_ask_and_stop_is_journaled(self) -> None:
        second_cgroup = "/app.slice/app-org.kde.kate-1.scope/tab(7).scope"
        for pid in range(40, 44):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/other.mjs"),
                    "rss_kb": 256 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                    "cpu_ticks": 10,
                    "cgroup": second_cgroup,
                },
            )
        first_command = ("/usr/bin/bun", ("/opt/context-mode/start.mjs",))
        second_command = ("/usr/bin/bun", ("/opt/context-mode/other.mjs",))
        first_owner, first_owner_cg = resolve_owner(self.cgroup)
        _, second_owner_cg = resolve_owner(second_cgroup)
        first_key = f"idle-clones:{first_owner_cg}:{first_command}"
        second_key = f"idle-clones:{second_owner_cg}:{second_command}"
        previous_handler = signal.getsignal(signal.SIGTERM)

        class _SigtermNotifier(_FakeNotifier):
            def ask(
                self, findings: list[Finding], timeout_s: int = 600, *, on_hide=None
            ) -> dict[str, str]:
                self.asked.append(list(findings))
                self.timeouts.append(timeout_s)
                signal.raise_signal(signal.SIGTERM)
                return {finding.key: "stop" for finding in findings}

        ask_notifier = _SigtermNotifier()
        ask_stopper = _FakeStopper()
        out_path = self.root / "sigterm-ask-stdout.txt"
        with out_path.open("w", encoding="utf-8") as out:
            info = os.fstat(out.fileno())
            with (
                patch.dict(os.environ, {"JOURNAL_STREAM": f"{info.st_dev}:{info.st_ino}"}),
                redirect_stdout(out),
                self.assertRaises(SystemExit) as ask_cm,
                _raise_on_sigterm(),
            ):
                run_watch(
                    self._args(),
                    Config(),
                    notifier=ask_notifier,
                    stopper=ask_stopper,
                    now=lambda: 5000.0,
                )
        self.assertEqual(ask_cm.exception.code, 143)
        self.assertIs(signal.getsignal(signal.SIGTERM), previous_handler)
        self.assertEqual(ask_stopper.calls, [])
        self.assertFalse(self.ignored_file.exists())
        ask_lines = out_path.read_text(encoding="utf-8").splitlines()
        self.assertIn("<5>interrupted while asking, will ask again", ask_lines)

        self.history_file.unlink(missing_ok=True)
        stop_notifier = _FakeNotifier({first_key: "stop", second_key: "stop"})
        stopped_keys: list[str] = []

        def sigterm_stopper(
            finding: Finding,
            config: Config,
            *,
            proc_root: object,
            cgroup_root: object = None,
        ) -> StopResult:
            stopped_keys.append(finding.key)
            signal.raise_signal(signal.SIGTERM)
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=finding.pids,
                still_alive=(),
                skipped=(),
            )

        out_path = self.root / "sigterm-stop-stdout.txt"
        with out_path.open("w", encoding="utf-8") as out:
            info = os.fstat(out.fileno())
            with (
                patch.dict(os.environ, {"JOURNAL_STREAM": f"{info.st_dev}:{info.st_ino}"}),
                redirect_stdout(out),
                self.assertRaises(SystemExit) as stop_cm,
                _raise_on_sigterm(),
            ):
                run_watch(
                    self._args(),
                    Config(),
                    notifier=stop_notifier,
                    stopper=sigterm_stopper,
                    now=lambda: 5000.0,
                )
        self.assertEqual(stop_cm.exception.code, 143)
        self.assertIs(signal.getsignal(signal.SIGTERM), previous_handler)
        self.assertEqual([finding.key for finding in stop_notifier.asked[0]], [first_key, second_key])
        self.assertEqual(stopped_keys, [first_key])
        self.assertEqual(stop_notifier.informed, [])
        stop_lines = out_path.read_text(encoding="utf-8").splitlines()
        self.assertIn(f"<3>{first_owner.label}: stop interrupted", stop_lines)

    def test_state_write_failure_still_asks_and_stops(self) -> None:
        second_cgroup = "/app.slice/app-org.kde.kate-1.scope/tab(7).scope"
        for pid in range(40, 44):
            write_proc(
                self.proc_root,
                {
                    "pid": pid,
                    "ppid": 20,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/other.mjs"),
                    "rss_kb": 256 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                    "cpu_ticks": 10,
                    "cgroup": second_cgroup,
                },
            )
        stop_command = ("/usr/bin/bun", ("/opt/context-mode/start.mjs",))
        hide_command = ("/usr/bin/bun", ("/opt/context-mode/other.mjs",))
        _, stop_owner = resolve_owner(self.cgroup)
        _, hide_owner = resolve_owner(second_cgroup)
        stop_key = f"idle-clones:{stop_owner}:{stop_command}"
        hide_key = f"idle-clones:{hide_owner}:{hide_command}"

        def run_case(fail_writes: bool) -> tuple[int, str, _FakeNotifier, _FakeStopper]:
            self.ignored_file.unlink(missing_ok=True)
            self.history_file.unlink(missing_ok=True)
            notifier = _FakeNotifier({stop_key: "stop", hide_key: "1 hour"})
            stopper = _FakeStopper()
            out_path = self.root / "state-write-stdout.txt"
            out_path.unlink(missing_ok=True)
            with out_path.open("w", encoding="utf-8") as out:
                info = os.fstat(out.fileno())
                environ = {"JOURNAL_STREAM": f"{info.st_dev}:{info.st_ino}"}
                if fail_writes:
                    full = OSError(errno.ENOSPC, "No space left on device")
                    with (
                        patch.dict(os.environ, environ),
                        patch("ramcleaner.watch.append_scan", side_effect=full),
                        patch("ramcleaner.watch.save_ignored", side_effect=full),
                        redirect_stdout(out),
                    ):
                        rc = run_watch(
                            self._args(),
                            Config(),
                            notifier=notifier,
                            stopper=stopper,
                            now=lambda: 5000.0,
                        )
                else:
                    with patch.dict(os.environ, environ), redirect_stdout(out):
                        rc = run_watch(
                            self._args(),
                            Config(),
                            notifier=notifier,
                            stopper=stopper,
                            now=lambda: 5000.0,
                        )
            return rc, out_path.read_text(encoding="utf-8"), notifier, stopper

        rc, text, notifier, stopper = run_case(fail_writes=True)
        self.assertEqual(rc, 1)
        self.assertEqual([finding.key for finding in notifier.asked[0]], [stop_key, hide_key])
        self.assertEqual([call[0].key for call in stopper.calls], [stop_key])
        self.assertEqual(stopper.calls[0][0].pids, (10, 11, 12, 13, 14))
        lines = text.splitlines()
        self.assertIn("<3>cannot record history: [Errno 28] No space left on device", lines)
        self.assertIn("<3>cannot save hides: [Errno 28] No space left on device", lines)

        # Control case with working writes returns 0 and prints no error line.
        rc_ok, text_ok, notifier_ok, stopper_ok = run_case(fail_writes=False)
        self.assertEqual(rc_ok, 0)
        self.assertEqual([finding.key for finding in notifier_ok.asked[0]], [stop_key, hide_key])
        self.assertEqual([call[0].key for call in stopper_ok.calls], [stop_key])
        self.assertNotIn("cannot record history:", text_ok)
        self.assertNotIn("cannot save hides:", text_ok)
        self.assertNotIn("<3>", text_ok)
        self.assertEqual(
            load_ignored(self.ignored_file),
            {f"idle-clones:{hide_command}": 5000.0 + 3600},
        )
        self.assertEqual(len(load_history(self.history_file)), 1)

        # Expiry-only pruning with no pending findings also logs and exits 1 when save_ignored fails.
        self.ignored_file.write_text(
            json.dumps({
                f"idle-clones:{stop_command}": 9000.0,
                f"idle-clones:{hide_command}": 9000.0,
                "stale:key": 100.0,
            }),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        full = OSError(errno.EROFS, "Read-only file system")
        with (
            patch("ramcleaner.watch.save_ignored", side_effect=full),
            redirect_stdout(stdout),
        ):
            rc_prune = run_watch(
                self._args(),
                Config(),
                notifier=_FakeNotifier("stop"),
                stopper=_FakeStopper(),
                now=lambda: 5000.0,
            )
        self.assertEqual(rc_prune, 1)
        self.assertIn("cannot save hides: [Errno 30] Read-only file system", stdout.getvalue())

    def test_setup_isolates_low_fixture_pids_and_protects_patched_self_pids(self) -> None:
        self.assertEqual(detect_module.os.getpid(), 9000)
        self.assertEqual(detect_module.os.getppid(), 9001)

        second_cgroup = "/app.slice/app-org.kde.kate-1.scope/tab(7).scope"
        third_cgroup = "/app.slice/app-org.kde.dolphin-1.scope/tab(9).scope"
        for cgroup, pids in (
            (second_cgroup, range(40, 44)),
            (third_cgroup, range(9000, 9006)),
        ):
            for pid in pids:
                write_proc(
                    self.proc_root,
                    {
                        "pid": pid,
                        "ppid": 20,
                        "comm": "bun",
                        "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                        "rss_kb": 256 * 1024,
                        "swap_kb": 64 * 1024,
                        "start_ticks": 100,
                        "cpu_ticks": 10,
                        "cgroup": cgroup,
                    },
                )

        notifier = _FakeNotifier("ignore")
        with redirect_stdout(io.StringIO()):
            rc = run_watch(
                self._args(),
                Config(),
                notifier=notifier,
                stopper=_FakeStopper(),
                now=lambda: 5000.0,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(notifier.asked), 1)
        by_pids = sorted(finding.pids for finding in notifier.asked[0])
        self.assertEqual(
            by_pids,
            [
                (10, 11, 12, 13, 14),
                (40, 41, 42, 43),
                (9002, 9003, 9004, 9005),
            ],
        )


class FormatTest(unittest.TestCase):
    def _finding(self, rss_kb: int, swap_kb: int = 0) -> Finding:
        return Finding(
            key="k",
            rule="idle-clones",
            owner_label="org.kde.yakuake",
            pids=(10, 11),
            rss_kb=rss_kb,
            swap_kb=swap_kb,
            reason="2 idle copies of bun start.mjs, running for at least 6 h",
        )

    def test_format_finding_counts_one_pid_in_the_singular(self) -> None:
        one = Finding(key="k", rule="other-user", owner_label="x", pids=(1,), rss_kb=0, swap_kb=0, reason="")
        two = Finding(key="k", rule="other-user", owner_label="x", pids=(1, 2), rss_kb=0, swap_kb=0, reason="")
        self.assertIn("  1 pid  ", format_finding(one))
        self.assertIn("  2 pids  ", format_finding(two))

    def test_format_finding_and_notification_size(self) -> None:
        small = self._finding(1023 * 1024)
        large = self._finding(1024 * 1024)
        self.assertIn("1023 MiB RSS", format_finding(small))
        self.assertIn("0 KiB swap", format_finding(small))
        self.assertIn("1.0 GiB RSS", format_finding(large))
        self.assertEqual(format_size(1023 * 1024), "1023 MiB")
        self.assertEqual(format_size(1024 * 1024), "1.0 GiB")
        small_summary, _ = _format_notification(small)
        large_summary, _ = _format_notification(large)
        self.assertEqual(small_summary, "org.kde.yakuake: 1023 MiB in 2 processes")
        self.assertEqual(large_summary, "org.kde.yakuake: 1.0 GiB in 2 processes")

    def test_notification_body_escapes_markup_in_label(self) -> None:
        finding = Finding(
            key="k",
            rule="other-user",
            owner_label="<b>x</b>",
            pids=(1,),
            rss_kb=1024,
            swap_kb=0,
            reason="held by <b>x</b>; information only, not stopped",
        )
        summary, body = _format_notification(finding)
        self.assertEqual(summary, "<b>x</b>: 1 MiB in 1 process")
        self.assertIn("&lt;b&gt;", body)
        self.assertNotIn("<", body)

    def test_label_starting_with_dash_is_never_parsed_as_an_option(self) -> None:
        finding = Finding(
            key="k",
            rule="other-user",
            owner_label="--icon=evil",
            pids=(1,),
            rss_kb=1024,
            swap_kb=0,
            reason="held by other; information only, not stopped",
        )
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, stdout_text="later\n")
            created.append(proc)
            return proc

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            NotifySend().ask([finding], 30)
            NotifySend().inform("--icon=evil: 1 process stopped", "body")

        for proc in created:
            separator = proc.argv.index("--")
            self.assertEqual(proc.argv[separator + 1].split(":")[0], "--icon=evil")
            self.assertEqual(len(proc.argv), separator + 3)

    def test_format_stop_result_sentences(self) -> None:
        self.assertEqual(
            format_stop_result(StopResult("k", "SIGTERM", (10, 11, 12, 13), (), ())),
            "4 processes stopped: 10, 11, 12, 13. Method: SIGTERM.",
        )
        self.assertEqual(
            format_stop_result(StopResult("k", "SIGTERM", (10,), (14, 15), ())),
            "1 process stopped: 10. Method: SIGTERM. Still running: 14, 15.",
        )
        self.assertEqual(
            format_stop_result(StopResult(
                "k", "rule: app stop", (), (), ((14, "pid reused"), (15, "not permitted")),
            )),
            "0 processes stopped. Method: rule: app stop. "
            "Skipped: 14 (pid reused), 15 (not permitted).",
        )

    def test_stop_method_is_one_log_line(self) -> None:
        result = StopResult(
            "k", "rule: app\nstop\x1b[2J", (), (),
            skipped=((14, "pid\rreused"),),
            errors=((15, "failed\u2028again"),),
        )
        self.assertEqual(
            format_stop_result(result),
            r"0 processes stopped. Method: rule: app\x0astop\x1b[2J. "
            r"Skipped: 14 (pid\x0dreused). Errors: 15 (failed\u2028again).",
        )

    def _sized_finding(self) -> Finding:
        def proc(pid: int, rss_kb: int, swap_kb: int) -> Proc:
            return Proc(
                pid=pid, ppid=1, state="S", comm="bun", cmdline=("bun",), uid=1000,
                rss_kb=rss_kb, swap_kb=swap_kb, cpu_ticks=0, start_ticks=pid, cgroup="",
            )

        procs = (
            proc(10, 1024 * 1024, 512 * 1024),
            proc(11, 1536 * 1024, 640 * 1024),
            proc(12, 4096 * 1024, 2048 * 1024),
        )
        return Finding(
            key="k", rule="idle-clones", owner_label="x", pids=(10, 11, 12),
            rss_kb=sum(p.rss_kb for p in procs), swap_kb=sum(p.swap_kb for p in procs),
            reason="", procs=procs,
        )

    def test_format_stop_result_sums_only_stopped_pids(self) -> None:
        result = StopResult("k", "SIGTERM", (10, 11), (12,), ())
        self.assertEqual(
            format_stop_result(result, self._sized_finding()),
            "2 processes stopped: 10, 11. Method: SIGTERM. Still running: 12. "
            "At scan time, readings for stopped processes summed to "
            "2.5 GiB resident memory (RSS) and 1.1 GiB swap.",
        )

    def test_stop_summary_labels_scan_time_memory(self) -> None:
        result = StopResult("k", "SIGTERM", (10,), (11,), ((12, "protected"),))
        self.assertEqual(
            format_stop_result(result, self._sized_finding()),
            "1 process stopped: 10. Method: SIGTERM. Still running: 11. Skipped: 12 (protected). "
            "At scan time, readings for stopped processes summed to "
            "1.0 GiB resident memory (RSS) and 512 MiB swap.",
        )

    def test_format_stop_result_no_memory_line_when_nothing_stopped(self) -> None:
        result = StopResult("k", "SIGTERM", (), (10, 11), ((12, "pid reused"),))
        text = format_stop_result(result, self._sized_finding())
        self.assertNotIn("At scan time", text)
        self.assertEqual(text, format_stop_result(result))

    def test_format_stop_result_no_memory_line_for_reaped_zombies(self) -> None:
        finding = dataclasses.replace(
            self._sized_finding(), rule="zombie", zombies=((20, 5), (21, 6)),
        )
        result = StopResult("k", "SIGCHLD (zombies reaped: 20, 21)", (), (), ())
        self.assertEqual(
            format_stop_result(result, finding),
            "0 processes stopped. Method: SIGCHLD (zombies reaped: 20, 21).",
        )

    def test_format_stop_result_without_finding_is_unchanged(self) -> None:
        result = StopResult("k", "SIGTERM", (10, 11), (12,), ())
        self.assertEqual(
            format_stop_result(result),
            "2 processes stopped: 10, 11. Method: SIGTERM. Still running: 12.",
        )


def _g_strcompress(text: str) -> str:
    """Model GLib's backslash escapes, including octal bytes and unknown escapes."""
    escapes = {b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"v": b"\v"}

    def expand(match: re.Match[bytes]) -> bytes:
        token = match[1]
        if token[0] in b"01234567":
            return bytes([int(token, 8) & 255])
        return escapes.get(token, token)

    data = re.sub(rb"\\([0-7]{1,3}|.)", expand, text.encode(), flags=re.DOTALL)
    return data.decode(errors="replace")


class NotifySendTest(unittest.TestCase):
    def _finding(self, key: str = "k1", pids: tuple[int, ...] = (10, 11)) -> Finding:
        return Finding(
            key=key,
            rule="idle-clones",
            owner_label="org.kde.yakuake",
            pids=pids,
            rss_kb=512 * 1024,
            swap_kb=256 * 1024,
            reason="2 idle copies of bun start.mjs, running for at least 6 h",
        )

    def _assert_short_collect_timeout(self, proc: _FakePopen) -> None:
        self.assertEqual(len(proc.communicate_timeouts), 1)
        _assert_positive_timeouts(self, proc.communicate_timeouts)
        self.assertLessEqual(proc.communicate_timeouts[0], 0.2)

    def test_backslashes_survive_popup_and_dialog_rendering(self) -> None:
        label = r"my\x20app <&> \074b\076 \200 \n \\"
        reason = f"Stop rule: stop '{label}'"
        finding = dataclasses.replace(self._finding(), owner_label=label, reason=reason)
        other = dataclasses.replace(finding, rule="other-user", key="info")
        with patch("ramcleaner.notify.subprocess.Popen", return_value=_FakePopen([], "later")) as popen:
            NotifySend().ask([finding], 30)
            NotifySend().inform(label, reason)
        ask, inform = [call.args[0] for call in popen.call_args_list]
        self.assertEqual(ask[-2], f"{label}: 768 MiB in 2 processes")
        self.assertEqual(inform[-2], label)

        runner = Mock(return_value=subprocess.CompletedProcess([], 1, "", ""))
        for dialog in ("zenity", "kdialog"):
            run_hide_dialog(finding, 30, runner, dialog)
            run_details_dialog([finding, other], 30, runner, dialog)
        hide, details, kde_hide, kde_details = [call.args[0] for call in runner.call_args_list]
        self.assertEqual(details[-4], label)
        self.assertEqual(details[-1], reason)
        self.assertIn(html.escape(label, quote=False), kde_hide[4])
        self.assertIn(html.escape(label, quote=False), kde_details[5])
        self.assertEqual(kde_details[-2], f"{label} (768 MiB, PIDs: 10, 11) — {reason}")

        prompt = f"Select processes to stop\n{label} 768 MiB (another user, information only)"
        for name, argument, original in (
            ("ask", ask[-1], f"{reason} (PIDs: 10, 11)"),
            ("inform", inform[-1], reason),
            ("hide", hide[3].removeprefix("--text="), f"Hide {label} (768 MiB) for:"),
            ("details", details[4].removeprefix("--text="), prompt),
        ):
            with self.subTest(name=name):
                markup = _g_strcompress(argument)
                self.assertNotIn("<", markup)
                self.assertEqual(html.unescape(markup), original)

    def test_rule_scope_precedes_approval(self) -> None:
        config = Config(stop_rules=((r"start\.mjs", "codex app-server daemon stop '<&>\x1b'"),))
        dialog = Mock(return_value=subprocess.CompletedProcess([], 0, "1\n", ""))
        stopper = _FakeStopper()
        with fixture_user(), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc_root, cgroup_root = build_tree(root, [
                {"pid": pid, "comm": "bun", "cmdline": ("bun", "/opt/context-mode/start.mjs"),
                 "rss_kb": 300 * 1024}
                for pid in range(10, 16)
            ])
            args = SimpleNamespace(
                proc_root=proc_root, cgroup_root=cgroup_root, interval=0,
                history_file=root / "history.json",
            )
            with (
                # The approved-stop lock lives under the default state directory.
                patch.dict(os.environ, {"XDG_STATE_HOME": str(root / "state")}),
                patch("ramcleaner.notify.subprocess.Popen",
                      side_effect=[_FakePopen([], "details\n"), _FakePopen([])]) as popup,
                redirect_stdout(io.StringIO()),
            ):
                rc = run_watch(
                    args, config, notifier=NotifySend(dialog_runner=dialog),
                    stopper=stopper, session_locked=lambda: False,
                )

        self.assertEqual(rc, 0)
        self.assertEqual(len(stopper.calls), 1)
        argv = popup.call_args_list[0].args[0]
        self.assertIn("--action=stop=Stop", argv)
        body = _g_strcompress(argv[-1])
        row_reason = dialog.call_args.args[0][-1]
        self.assertIn(r"codex app-server daemon stop '&lt;&amp;&gt;\x1b'", body)
        self.assertIn(r"codex app-server daemon stop '<&>\x1b'", row_reason)
        for text in (body, row_reason):
            self.assertIn("beyond the selected PIDs", text)
            self.assertNotIn("\x1b", text)

    def test_growth_approval_names_scanned_command(self) -> None:
        evidence = "RSS + swap grew by 512 MiB across 5 scans in 6 h"
        config = Config(stop_rules=((r"export\.py$", "daemon stop"),))
        warning = (
            "Stop rule: daemon stop\n"
            "This may stop the whole daemon, affecting processes beyond the selected PIDs.\n"
        )
        for script, prefix, popup_label, row_label in (
            ("export.py", warning, "python3 export.py", "python3 export.py"),
            ("job<&>\x1b.py", "", r"python3 job&lt;&amp;&gt;\x1b.py", r"python3 job<&>\x1b.py"),
        ):
            with self.subTest(script=script):
                proc = Proc(
                    pid=4101, ppid=1, state="S", comm="python3", uid=os.getuid(),
                    cmdline=("/usr/bin/python3", f"/home/user/{script}"),
                    rss_kb=768 * 1024, swap_kb=0, cpu_ticks=0, start_ticks=100, cgroup="",
                )
                finding = Finding(
                    key="growth:boot:4101:100", rule="growth", owner_label="org.kde.konsole tab 20",
                    pids=(proc.pid,), rss_kb=proc.rss_kb, swap_kb=proc.swap_kb,
                    reason=evidence, procs=(proc,),
                )
                displayed = notify_module.findings_for_approval([finding], config)
                dialog = Mock(return_value=subprocess.CompletedProcess([], 1, "", ""))
                with patch(
                    "ramcleaner.notify.subprocess.Popen", return_value=_FakePopen([], "details\n")
                ) as popup:
                    NotifySend(dialog_runner=dialog).ask(displayed, 30)

                self.assertEqual(
                    _g_strcompress(popup.call_args.args[0][-1]),
                    f"{prefix}{popup_label} — {evidence} (PIDs: 4101)",
                )
                self.assertEqual(
                    dialog.call_args.args[0][-2:], ["4101", f"{prefix}{row_label} — {evidence}"]
                )

    def test_ask_runs_notify_send_concurrently_and_maps_answers(self) -> None:
        f1 = self._finding("k1", (10, 11))
        f2 = self._finding("k2", (12, 13))
        f3 = self._finding("k3", (14, 15))
        created: list[_FakePopen] = []
        outputs = iter(["stop\n", "later\n", ""])

        def fake_popen(argv, *, stdout=None, text=None):
            self.assertEqual(stdout, -1)
            self.assertTrue(text)
            # Every Popen must be started before any communicate() call waits.
            self.assertTrue(all(not p.communicated for p in created))
            proc = _FakePopen(argv, stdout_text=next(outputs), returncode=0)
            created.append(proc)
            return proc

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            answers = NotifySend().ask([f1, f2, f3], 300)

        self.assertEqual(answers, {"k1": "stop", "k2": "later", "k3": ""})
        self.assertEqual(len(created), 3)
        argv = created[0].argv
        self.assertEqual(
            argv[:9],
            [
                "notify-send",
                "--app-name=ramCleaner",
                "--urgency=normal",
                "--expire-time=360000",
                "--action=stop=Stop",
                "--action=later=Later",
                "--action=hide=Hide...",
                "--action=details=Details...",
                "--action=default=Details...",
            ],
        )
        self.assertEqual(argv[9], "--")
        self.assertEqual(argv[10], "org.kde.yakuake: 768 MiB in 2 processes")
        self.assertIn("2 idle copies of bun start.mjs, running for at least 6 h", argv[11])
        self.assertIn("10, 11", argv[11])

    def test_ask_uses_shared_deadline_and_kills_timed_out_process(self) -> None:
        f1 = self._finding("k1", (10, 11))
        f2 = self._finding("k2", (12, 13))
        f3 = self._finding("k3", (14, 15))
        created: list[_FakePopen] = []
        # Deadline is 700. p1 has already exited. p2 stays open and is killed
        # at the deadline. p3 exits at the deadline; its answer is still kept.
        clock = {"now": 100.0}

        def fake_popen(argv, *, stdout=None, text=None):
            if len(created) == 1:
                proc = _FakePopen(argv, stdout_text="", finish_at=10**9)
            elif len(created) == 2:
                proc = _FakePopen(argv, stdout_text="stop\n", finish_at=700.0)
            else:
                proc = _FakePopen(argv, stdout_text="stop\n")
            created.append(proc)
            return proc

        def sleep(seconds: float) -> None:
            self.assertEqual(seconds, 0.2)
            clock["now"] = 705.0

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: clock["now"]),
            patch("ramcleaner.notify.time.sleep", side_effect=sleep),
        ):
            answers = NotifySend().ask([f1, f2, f3], 600)

        self.assertEqual(answers, {"k1": "stop", "k2": "timeout", "k3": "stop"})
        self.assertEqual(created[0].communicate_timeouts, [600.0])
        self.assertFalse(created[0].killed)
        self._assert_short_collect_timeout(created[1])
        self.assertTrue(created[1].killed)
        self.assertTrue(created[1].reaped)
        self._assert_short_collect_timeout(created[2])
        self.assertFalse(created[2].killed)

    def test_exited_helper_with_open_pipe_respects_deadline(self) -> None:
        for output, expected in ((b"stop\n", "stop"), (None, "timeout")):
            with self.subTest(output=output):
                proc = _FakePopen(["notify-send"])
                proc.stdout = io.StringIO()
                # A descendant holds the pipe open after communicate reads the available bytes.
                expired = subprocess.TimeoutExpired(proc.argv, 2.0, output=output)
                with (
                    patch("ramcleaner.notify.subprocess.Popen", return_value=proc),
                    patch("ramcleaner.notify.time.monotonic", side_effect=[100.0, 103.0]),
                    patch.object(proc, "communicate", side_effect=expired) as communicate,
                ):
                    answers = NotifySend().ask([self._finding()], 5)

                communicate.assert_called_once_with(timeout=2.0)
                self.assertEqual(answers, {"k1": expected})
                self.assertTrue(proc.killed)
                self.assertTrue(proc.stdout.closed)

    def test_killed_popup_with_closed_stdout_reaps_without_sleep_polling(self) -> None:
        proc = self.enterContext(subprocess.Popen(
            [sys.executable, "-c", "import os, signal; os.close(1); signal.pause()"],
            stdout=subprocess.PIPE, text=True,
        ))
        self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.read(), "")
        wait = proc.wait

        def wait_after_eof(timeout: float | None = None) -> int:
            if proc.returncode is None:
                self.assertIsNone(timeout, "a timed wait can sleep after EOF")
            return wait(timeout=timeout)

        with (
            patch("ramcleaner.notify.subprocess.Popen", return_value=proc),
            patch.object(proc, "wait", side_effect=wait_after_eof),
        ):
            answers = NotifySend().ask([self._finding()], 0)

        self.assertEqual(answers, {"k1": "timeout"})
        self.assertTrue(proc.stdout.closed)
        self.assertEqual(proc.returncode, -signal.SIGKILL)

    def test_exited_answer_is_kept_when_a_hide_dialog_reaches_the_deadline(self) -> None:
        first = self._finding("k1", (10, 11))
        second = self._finding("k2", (12, 13))
        created: list[_FakePopen] = []
        clock = {"now": 100.0}

        def fake_popen(argv, *, stdout=None, text=None):
            answer = "hide\n" if not created else "stop\n"
            proc = _FakePopen(argv, stdout_text=answer)
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            clock["now"] = 1000.0
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: clock["now"]),
        ):
            answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

        self.assertEqual(answers, {"k1": "1 hour", "k2": "stop"})
        self._assert_short_collect_timeout(created[1])
        self.assertFalse(created[1].killed)

    def test_previously_polled_stop_survives_a_later_dialog_deadline(self) -> None:
        first = self._finding("k1", (10, 11))
        second = self._finding("k2", (12, 13))
        created: list[_FakePopen] = []
        clock = {"now": 100.0}

        def fake_popen(argv, *, stdout=None, text=None):
            if not created:
                proc = _FakePopen(argv, stdout_text="stop\n", finish_at=150.0)
            else:
                proc = _FakePopen(argv, stdout_text="hide\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            clock["now"] = 200.0
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: clock["now"]),
        ):
            answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

        self.assertEqual(answers, {"k1": "stop", "k2": "1 hour"})
        self._assert_short_collect_timeout(created[0])
        self.assertFalse(created[0].killed)

    def test_popup_exiting_with_hide_or_details_after_the_deadline_is_not_reopened(self) -> None:
        for stdout_text, expected in (
            ("hide\n", "timeout"),
            ("details\n", "later"),
            ("default\n", "later"),
        ):
            with self.subTest(stdout_text=stdout_text):
                first = self._finding("k1", (10, 11))
                second = self._finding("k2", (12, 13))
                created: list[_FakePopen] = []
                clock = {"now": 100.0}
                runs: list[list[str]] = []

                def fake_popen(argv, *, stdout=None, text=None, created=created, stdout_text=stdout_text):
                    if not created:
                        proc = _FakePopen(argv, stdout_text=stdout_text, finish_at=150.0)
                    else:
                        proc = _FakePopen(argv, stdout_text="hide\n")
                    created.append(proc)
                    return proc

                def runner(argv, timeout_s, clock=clock, runs=runs):
                    runs.append(argv)
                    clock["now"] = 1000.0
                    return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

                with (
                    patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
                    patch("ramcleaner.notify.time.monotonic", side_effect=lambda clock=clock: clock["now"]),
                ):
                    answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

                self.assertEqual(answers, {"k1": expected, "k2": "1 hour"})
                self.assertEqual(len(runs), 1)

    def test_popup_exiting_with_empty_output_after_the_deadline_keeps_empty_answer(self) -> None:
        first = self._finding("k1", (10, 11))
        second = self._finding("k2", (12, 13))
        created: list[_FakePopen] = []
        clock = {"now": 100.0}

        def fake_popen(argv, *, stdout=None, text=None):
            if not created:
                proc = _FakePopen(argv, stdout_text="", returncode=0, finish_at=150.0)
            else:
                proc = _FakePopen(argv, stdout_text="hide\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            self.assertFalse(created[0].communicated)
            clock["now"] = 1000.0
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: clock["now"]),
        ):
            answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

        self.assertEqual(answers, {"k1": "", "k2": "1 hour"})
        self._assert_short_collect_timeout(created[0])
        self.assertFalse(created[0].killed)

    def test_popup_failing_after_the_deadline_is_unavailable(self) -> None:
        first = self._finding("k1", (10, 11))
        second = self._finding("k2", (12, 13))
        created: list[_FakePopen] = []
        clock = {"now": 100.0}

        def fake_popen(argv, *, stdout=None, text=None):
            if not created:
                proc = _FakePopen(argv, returncode=1, finish_at=150.0)
            else:
                proc = _FakePopen(argv, stdout_text="hide\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            clock["now"] = 1000.0
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: clock["now"]),
            redirect_stderr(stderr),
        ):
            answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

        self.assertEqual(answers["k1"], "unavailable")
        self.assertIn("Warning: notify-send exited with status 1", stderr.getvalue())

    def test_unanswered_notification_is_killed_as_timeout_at_the_deadline(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, stdout_text="stop\n", finish_at=10**9)
            created.append(proc)
            return proc

        clock = iter(range(0, 10**6, 10))
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: float(next(clock))),
            patch("ramcleaner.notify.time.sleep"),
        ):
            answers = NotifySend().ask([self._finding("k1")], 30)

        self.assertEqual(answers, {"k1": "timeout"})
        self.assertTrue(created[0].killed)
        self.assertTrue(created[0].communicated)

    def test_later_hide_runs_before_an_earlier_notification_is_answered(self) -> None:
        first = self._finding("k1", (10, 11))
        second = Finding(
            key="k2",
            rule="other-user",
            owner_label="clamav-daemon.service",
            pids=(20,),
            rss_kb=600 * 1024,
            swap_kb=0,
            reason="information only, not stopped",
        )
        created: list[_FakePopen] = []
        events: list[str] = []
        clock = {"now": 100.0}

        def fake_popen(argv, *, stdout=None, text=None):
            if not created:
                proc = _FakePopen(argv, stdout_text="later\n", finish_at=100.25)
            else:
                proc = _FakePopen(argv, stdout_text="hide\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            self.assertFalse(created[0].communicated)
            self.assertTrue(created[1].communicated)
            events.append(next(arg for arg in argv if arg.startswith("--text=")))
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        def monotonic() -> float:
            return clock["now"]

        def sleep(seconds: float) -> None:
            self.assertEqual(seconds, 0.2)
            clock["now"] += seconds

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=monotonic),
            patch("ramcleaner.notify.time.sleep", side_effect=sleep),
        ):
            answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

        self.assertEqual(answers, {"k1": "later", "k2": "1 hour"})
        self.assertEqual(events, ["--text=Hide clamav-daemon.service (600 MiB) for:"])
        self.assertTrue(created[0].communicated)
        self.assertFalse(created[0].killed)

    def test_hide_passes_remaining_ask_time_to_zenity(self) -> None:
        finding = self._finding()
        seen: dict[str, object] = {}

        def fake_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="hide\n")

        def runner(argv, timeout_s):
            seen["argv"] = list(argv)
            seen["timeout_s"] = timeout_s
            return subprocess.CompletedProcess(argv, 0, "6 hours\n", "")

        ticks = iter([100.0, 250.0, 400.0])
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: next(ticks)),
        ):
            answers = NotifySend(dialog_runner=runner).ask([finding], 600)

        self.assertEqual(answers, {"k1": "6 hours"})
        self.assertEqual(seen["timeout_s"], 300.0)
        self.assertEqual(
            seen["argv"],
            [
                "zenity",
                "--forms",
                "--title=ramCleaner",
                "--text=Hide org.kde.yakuake (768 MiB) for:",
                "--add-combo=Hide for",
                "--combo-values=1 hour|6 hours|24 hours|Until reboot",
                "--timeout=300",
            ],
        )

    def test_hide_dialogs_name_each_finding(self) -> None:
        first = self._finding("k1")
        second = Finding(
            key="k2",
            rule="other-user",
            owner_label="clamav-daemon.service",
            pids=(20,),
            rss_kb=600 * 1024,
            swap_kb=0,
            reason="information only, not stopped",
        )
        texts: list[str] = []

        def fake_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="hide\n")

        def runner(argv, timeout_s):
            texts.append(next(arg for arg in argv if arg.startswith("--text=")))
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            answers = NotifySend(dialog_runner=runner).ask([first, second], 30)

        self.assertEqual(answers, {"k1": "1 hour", "k2": "1 hour"})
        self.assertEqual(
            texts,
            [
                "--text=Hide org.kde.yakuake (768 MiB) for:",
                "--text=Hide clamav-daemon.service (600 MiB) for:",
            ],
        )

    def test_hide_dialog_escapes_markup_in_the_label(self) -> None:
        finding = Finding(
            key="k",
            rule="other-user",
            owner_label="<b>clamav</b>",
            pids=(1,),
            rss_kb=1024,
            swap_kb=0,
            reason="information only, not stopped",
        )
        seen: list[str] = []

        def fake_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="hide\n")

        def runner(argv, timeout_s):
            seen.extend(argv)
            return subprocess.CompletedProcess(argv, 0, "1 hour\n", "")

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            NotifySend(dialog_runner=runner).ask([finding], 30)

        self.assertIn("--text=Hide &lt;b&gt;clamav&lt;/b&gt; (1 MiB) for:", seen)

    def test_spawn_dialog_returns_decoded_text(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":0"}, clear=True):
            completed = notify_module._spawn_dialog(
                [sys.executable, "-c", "print('6 hours')"], 10.0
            )

        self.assertEqual(completed.returncode, 0)
        self.assertIsInstance(completed.stdout, str)
        self.assertEqual(completed.stdout, "6 hours\n")

    def test_spawn_dialog_replaces_invalid_utf8_on_both_streams(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":0"}, clear=True):
            completed = notify_module._spawn_dialog(
                [sys.executable, "-c", r"import os; os.write(1, b'1|\xff'); os.write(2, b'\xfe!')"],
                10.0,
            )
        self.assertEqual(completed.stdout, "1|\ufffd")
        self.assertEqual(completed.stderr, "\ufffd!")

    def test_spawn_dialog_without_a_display_raises(self) -> None:
        for environment in ({}, {"DISPLAY": "", "WAYLAND_DISPLAY": ""}):
            with (
                self.subTest(environment=environment),
                patch.dict(os.environ, environment, clear=True),
                patch("ramcleaner.notify.subprocess.Popen") as popen,
                self.assertRaisesRegex(OSError, "^no display$"),
            ):
                notify_module._spawn_dialog([sys.executable, "-c", "print('6 hours')"], 10.0)
            popen.assert_not_called()

    def test_hide_dialog_without_a_display_falls_back_instead_of_cancelling(self) -> None:
        environ = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        with (
            patch.dict(os.environ, environ, clear=True),
            patch("ramcleaner.notify.subprocess.Popen") as popen,
        ):
            token, warning = run_hide_dialog(self._finding(), 5.0)

        popen.assert_not_called()
        self.assertEqual(token, "fallback")
        self.assertEqual(
            warning, "Warning: zenity unavailable, treating Hide... as closing the popup: no display"
        )

    def test_stale_display_uses_hide_fallback(self) -> None:
        fallback = (
            "fallback", "Warning: zenity cannot open display, treating Hide... as closing the popup"
        )
        for diagnostic, expected in (
            ("(zenity:42): Gtk-WARNING **: cannot open display: :99\n", fallback),
            ("Gtk-WARNING **: Failed to open display\n", fallback),
            ("Gtk-WARNING **: Theme parsing error\n", ("cancel", None)),
        ):
            with (
                self.subTest(diagnostic=diagnostic),
                patch.dict(os.environ, {"DISPLAY": ":99"}, clear=True),
                patch("ramcleaner.notify.subprocess.Popen") as popen,
            ):
                popen.return_value.returncode = 1
                popen.return_value.communicate.return_value = ("", diagnostic)
                self.assertEqual(run_hide_dialog(self._finding(), 5.0), expected)
                self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.PIPE)

    def test_hide_fallback_warning_claims_no_duration(self) -> None:
        def missing(argv, timeout_s):
            raise FileNotFoundError("no dialog")

        def failed(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 2, "", "")

        def no_display(argv, timeout_s):
            # One stderr carrying both tools' display markers.
            diagnostic = "could not connect to display :99\ncannot open display: :99\n"
            return subprocess.CompletedProcess(argv, 1, "", diagnostic)

        for dialog in ("zenity", "kdialog"):
            for label, runner in (
                ("missing", missing),
                ("failed", failed),
                ("no-display", no_display),
            ):
                with self.subTest(dialog=dialog, case=label):
                    token, warning = run_hide_dialog(
                        self._finding(), 5.0, runner, dialog=dialog
                    )
                    self.assertEqual(token, "fallback")
                    self.assertIsNotNone(warning)
                    self.assertNotIn("hiding for", warning)
                    self.assertNotIn("default duration", warning)

    def test_hide_dialog_opens_on_an_x11_only_session(self) -> None:
        environ = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        environ["DISPLAY"] = ":0"
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout, stderr, text=None, encoding=None, errors=None):
            proc = _FakePopen(argv, stdout_text="6 hours\n")
            created.append(proc)
            return proc

        with (
            patch.dict(os.environ, environ, clear=True),
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
        ):
            result = run_hide_dialog(self._finding(), 5.0)

        self.assertEqual(result, ("6 hours", None))
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].argv[0], "zenity")

    def test_hide_dialog_does_not_start_when_under_one_second(self) -> None:
        def runner(argv, timeout_s):
            raise AssertionError("zenity started")

        self.assertEqual(run_hide_dialog(self._finding(), 0.4, runner), ("timeout", None))

    def test_missing_zenity_warns_once_for_every_hide(self) -> None:
        findings = [self._finding("k1"), self._finding("k2")]

        def fake_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="hide\n")

        def runner(argv, timeout_s):
            raise FileNotFoundError("no zenity")

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            redirect_stderr(stderr),
        ):
            answers = NotifySend(dialog_runner=runner).ask(findings, 30)

        self.assertEqual(answers, {"k1": "fallback", "k2": "fallback"})
        self.assertEqual(
            stderr.getvalue().splitlines(),
            ["Warning: zenity unavailable, treating Hide... as closing the popup: no zenity"],
        )

    def test_hide_dialog_kills_zenity_when_the_ask_time_runs_out(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout, stderr, text=None, encoding=None, errors=None):
            self.assertIs(stderr, subprocess.PIPE)
            proc = _FakePopen(argv, expire_on_first_communicate=True)
            created.append(proc)
            return proc

        with (
            patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-test"}),
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
        ):
            token, warning = run_hide_dialog(self._finding(), 5.0)

        self.assertEqual((token, warning), ("timeout", None))
        self.assertEqual(len(created), 1)
        proc = created[0]
        self.assertEqual(proc.argv[-1], "--timeout=5")
        self.assertEqual(proc.communicate_timeouts[0], 5.0)
        self.assertTrue(proc.killed)
        self.assertTrue(proc.reaped)

    def test_details_argv_escapes_text_and_keeps_cells_literal(self) -> None:
        other = Finding(
            key="other",
            rule="other-user",
            owner_label="<b>&",
            pids=(20,),
            rss_kb=600 * 1024,
            swap_kb=0,
            reason="information only, not stopped",
        )
        stoppable = Finding(
            key="k1",
            rule="idle-clones",
            owner_label="<b>&",
            pids=(10, 11),
            rss_kb=512 * 1024,
            swap_kb=256 * 1024,
            reason="because <b>&",
        )
        created: list[_FakePopen] = []
        seen: list[list[str]] = []

        def fake_popen(argv, *, stdout=None, text=None):
            answer = "details\n" if "--action=details=Details..." in argv else "\n"
            proc = _FakePopen(argv, stdout_text=answer)
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "1\n", "")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", return_value=100.0),
        ):
            answers = NotifySend(dialog_runner=runner).ask([other, stoppable], 30)

        self.assertEqual(answers, {"other": "", "k1": "stop"})
        self.assertEqual(
            [arg for arg in created[0].argv if arg.startswith("--action=")],
            ["--action=hide=Hide..."],
        )
        self.assertEqual(len(seen), 1)
        argv = seen[0]
        self.assertEqual(
            argv,
            [
                "zenity",
                "--list",
                "--checklist",
                "--title=ramCleaner",
                (
                    "--text=Select processes to stop\n"
                    "&lt;b&gt;&amp; 600 MiB (another user, information only)"
                ),
                "--column=Stop",
                "--column=#",
                "--column=Owner",
                "--column=Size",
                "--column=PIDs",
                "--column=Reason",
                "--hide-column=2",
                "--print-column=2",
                "--separator=|",
                "--width=800",
                "--height=400",
                "--timeout=30",
                "--",
                "FALSE",
                "1",
                "<b>&",
                "768 MiB",
                "10, 11",
                "because <b>&",
            ],
        )
        self.assertNotIn("<b>", argv[4])
        cells = argv[argv.index("--") + 1 :]
        self.assertNotIn("information only, not stopped", cells)
        self.assertEqual(cells.count("FALSE"), 1)

    def test_details_distinguishes_equal_rows_by_pid(self) -> None:
        first = dataclasses.replace(
            self._finding("growth-10", (10,)),
            rule="growth",
            reason="RSS + swap grew by 256 MiB across 5 scans in 6 h",
        )
        second = dataclasses.replace(first, key="growth-11", pids=(11,))
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "2\n", ""))

        result = run_details_dialog([first, second], 5.0, runner)

        argv = runner.call_args.args[0]
        columns = [arg for arg in argv if arg.startswith("--column=")]
        cells = argv[argv.index("--") + 1 :]
        pid_column = columns.index("--column=PIDs")
        self.assertEqual(cells[pid_column::len(columns)], ["10", "11"])
        self.assertEqual(result, ({second.key}, None))

    def test_details_selection_stops_those_rows_and_kills_their_popups(self) -> None:
        alpha = self._finding("k-alpha", (10,))
        bravo = self._finding("k-bravo", (11,))
        charlie = self._finding("k-charlie", (12,))
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            if len(created) == 1:
                proc = _FakePopen(argv, stdout_text="details\n")
            elif len(created) == 2:
                proc = _FakePopen(argv, stdout_text="later\n", finish_at=float("inf"))
            else:
                proc = _FakePopen(argv, stdout_text="later\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 0, "2|3|9|nope\n", "")

        def fail_if_waiting(seconds: float) -> None:
            raise AssertionError("still waiting")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.sleep", side_effect=fail_if_waiting),
        ):
            answers = NotifySend(dialog_runner=runner).ask([alpha, bravo, charlie], 30)

        self.assertEqual(
            answers,
            {"k-alpha": "later", "k-bravo": "stop", "k-charlie": "stop"},
        )
        self.assertFalse(created[0].killed)
        self.assertFalse(created[1].killed)
        self.assertTrue(created[2].killed)
        self.assertTrue(created[2].reaped)

    def test_ask_body_click_opens_details_checklist(self) -> None:
        opener = self._finding("k-opener", (10,))
        second = self._finding("k-second", (11,))
        created: list[_FakePopen] = []
        seen: list[list[str]] = []

        def fake_popen(argv, *, stdout=None, text=None):
            # A body click prints the spec's "default" action key.
            proc = _FakePopen(argv, stdout_text="later\n" if created else "default\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "2\n", "")

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            answers = NotifySend(dialog_runner=runner).ask([opener, second], 30)

        self.assertEqual(answers, {"k-opener": "later", "k-second": "stop"})
        self.assertIn("--action=default=Details...", created[0].argv)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][:3], ["zenity", "--list", "--checklist"])

    def test_details_stopping_the_last_pending_popup_ends_the_wait(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            if not created:
                proc = _FakePopen(argv, stdout_text="later\n", finish_at=float("inf"))
            else:
                proc = _FakePopen(argv, stdout_text="details\n")
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 0, "1\n", "")

        def fail_if_waiting(seconds: float) -> None:
            raise AssertionError("still waiting")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.sleep", side_effect=fail_if_waiting),
        ):
            answers = NotifySend(dialog_runner=runner).ask(
                [self._finding("k1"), self._finding("k2", (12,))],
                30,
            )

        self.assertEqual(answers, {"k1": "stop", "k2": "later"})
        self.assertTrue(created[0].killed)
        self.assertTrue(created[0].reaped)

    def test_details_twice_in_same_poll_does_not_recollect_reaped_popup(self) -> None:
        alpha = self._finding("k-alpha", (10,))
        bravo = self._finding("k-bravo", (11,))
        charlie = self._finding("k-charlie", (12,))
        real_popen = subprocess.Popen
        spawned: list[subprocess.Popen[str]] = []

        def spawn_real_popen(argv, *, stdout=None, text=None):
            code = "print('details')" if len(spawned) < 2 else "import time; time.sleep(5)"
            proc = real_popen(
                [sys.executable, "-c", code],
                stdout=stdout,
                text=text,
            )
            spawned.append(proc)

            def cleanup(p: subprocess.Popen[str] = proc) -> None:
                if p.poll() is None:
                    p.kill()
                if p.stdout is not None and not p.stdout.closed:
                    p.communicate(timeout=5)
                else:
                    p.wait()

            self.addCleanup(cleanup)
            if len(spawned) <= 2:
                proc.wait()
            return proc

        def runner(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 0, "3\n", "")

        def fail_if_waiting(seconds: float) -> None:
            raise AssertionError("still waiting")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=spawn_real_popen),
            patch("ramcleaner.notify.time.sleep", side_effect=fail_if_waiting),
        ):
            answers = NotifySend(dialog_runner=runner).ask([alpha, bravo, charlie], 30)

        self.assertEqual(
            answers,
            {"k-alpha": "later", "k-bravo": "later", "k-charlie": "stop"},
        )
        self.assertEqual(len(spawned), 3)
        self.assertIsNotNone(spawned[2].poll())

    def test_details_cancel_answers_later_and_stops_nothing(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            answer = "details\n" if not created else "later\n"
            proc = _FakePopen(argv, stdout_text=answer)
            created.append(proc)
            return proc

        def runner(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 1, "1|2\n", "")

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            answers = NotifySend(dialog_runner=runner).ask(
                [self._finding("k1"), self._finding("k2", (12,))],
                30,
            )

        self.assertEqual(answers, {"k1": "later", "k2": "later"})
        self.assertFalse(any(proc.killed for proc in created))

    def test_details_empty_selection_stops_nothing(self) -> None:
        def runner(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 0, "", "")

        self.assertEqual(run_details_dialog([self._finding()], 5.0, runner), (set(), None))

    def test_zenity_display_error_on_details_warns(self) -> None:
        def display_error(argv, timeout_s):
            return subprocess.CompletedProcess(
                argv, 1, "", "(zenity:42): Gtk-WARNING **: cannot open display: :99\n"
            )

        def cancelled(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 1, "", "")

        self.assertEqual(
            run_details_dialog([self._finding()], 5.0, display_error),
            (None, "Warning: zenity cannot open display, Details stopped nothing"),
        )
        self.assertEqual(run_details_dialog([self._finding()], 5.0, cancelled), (None, None))

    def test_details_ignores_out_of_range_row_ids(self) -> None:
        findings = [self._finding("k1"), self._finding("k2", (12,))]
        for stdout, expected in (("0|3|x\n", set()), ("2|0\n", {"k2"})):
            with self.subTest(stdout=stdout):

                def runner(argv, timeout_s, stdout=stdout):
                    return subprocess.CompletedProcess(argv, 0, stdout, "")

                self.assertEqual(run_details_dialog(findings, 5.0, runner), (expected, None))

    def test_details_timeout_answers_later_and_opens_nothing_under_one_second(self) -> None:
        def fake_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="details\n")

        def runner(argv, timeout_s):
            raise subprocess.TimeoutExpired(argv, timeout_s)

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            redirect_stderr(stderr),
        ):
            answers = NotifySend(dialog_runner=runner).ask([self._finding()], 30)

        self.assertEqual(answers, {"k1": "later"})
        self.assertEqual(stderr.getvalue(), "")

        def fail_if_opened(argv, timeout_s):
            raise AssertionError("zenity started")

        self.assertEqual(run_details_dialog([self._finding()], 0.4, fail_if_opened), (None, None))
        self.assertEqual(run_details_dialog([self._finding()], 5.0, runner), (None, None))

        def status_five(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 5, "1\n", "")

        self.assertEqual(run_details_dialog([self._finding()], 5.0, status_five), (None, None))

        def status_error(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 255, "1\n", "")

        self.assertEqual(
            run_details_dialog([self._finding()], 5.0, status_error),
            (None, "Warning: zenity exited with status 255, Details stopped nothing"),
        )

        def missing(argv, timeout_s):
            raise OSError("no zenity")

        keys, warning = run_details_dialog([self._finding()], 5.0, missing)
        self.assertIsNone(keys)
        self.assertEqual(
            warning,
            "Warning: zenity unavailable, Details stopped nothing: no zenity",
        )

    def test_missing_or_failing_zenity_on_details_warns_once_and_answers_later(self) -> None:
        def missing(argv, timeout_s):
            raise FileNotFoundError("no zenity")

        def status_error(argv, timeout_s):
            return subprocess.CompletedProcess(argv, 255, "1\n", "")

        cases = (
            ("missing", missing, "Warning: zenity unavailable, Details stopped nothing: no zenity"),
            ("status-255", status_error, "Warning: zenity exited with status 255, Details stopped nothing"),
        )
        for label, runner, expected_warning in cases:
            with self.subTest(case=label):
                findings = [
                    self._finding("k1", (10,)),
                    self._finding("k2", (11,)),
                    self._finding("k3", (12,)),
                ]
                responses = iter(["details\n", "details\n", "stop\n"])

                def fake_popen(argv, *, stdout=None, text=None, responses=responses):
                    return _FakePopen(argv, stdout_text=next(responses))

                stderr = io.StringIO()
                with (
                    patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
                    redirect_stderr(stderr),
                ):
                    answers = NotifySend(dialog_runner=runner).ask(findings, 30)

                self.assertEqual(answers, {"k1": "later", "k2": "later", "k3": "stop"})
                self.assertEqual(stderr.getvalue().splitlines(), [expected_warning])

    def test_missing_or_failing_notify_send_returns_unavailable_with_one_warning(self) -> None:
        findings = [self._finding("k1"), self._finding("k2")]

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=FileNotFoundError("no notify-send")),
            redirect_stderr(stderr),
        ):
            answers = NotifySend().ask(findings, 600)
        self.assertEqual(answers, {"k1": "unavailable", "k2": "unavailable"})
        self.assertEqual(len(stderr.getvalue().splitlines()), 1)

        stderr = io.StringIO()
        with (
            patch(
                "ramcleaner.notify.subprocess.Popen",
                side_effect=lambda argv, **kw: _FakePopen(argv, returncode=1),
            ),
            redirect_stderr(stderr),
        ):
            answers = NotifySend().ask(findings, 600)
        self.assertEqual(answers, {"k1": "unavailable", "k2": "unavailable"})
        self.assertEqual(len(stderr.getvalue().splitlines()), 1)

    def test_killed_notify_send_returns_unavailable(self) -> None:
        finding = self._finding()
        with (
            patch(
                "ramcleaner.notify.subprocess.Popen",
                side_effect=lambda argv, **kw: _FakePopen(argv, returncode=-9),
            ),
            redirect_stderr(io.StringIO()),
        ):
            answers = NotifySend().ask([finding], 30)

        self.assertEqual(answers, {finding.key: "unavailable"})

    def test_inform_runs_without_actions(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, returncode=0)
            created.append(proc)
            return proc

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            NotifySend().inform("Stopped yakuake", "method=SIGTERM  stopped=10")

        self.assertEqual(len(created), 1)
        self.assertEqual(
            created[0].argv,
            [
                "notify-send",
                "--app-name=ramCleaner",
                "--urgency=normal",
                "--",
                "Stopped yakuake",
                "method=SIGTERM  stopped=10",
            ],
        )

    def test_inform_escapes_body_and_keeps_summary_plain(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, returncode=0)
            created.append(proc)
            return proc

        with patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen):
            NotifySend().inform("Stopped a & b <x>", "a && b <x>")

        self.assertEqual(len(created), 1)
        self.assertEqual(
            created[0].argv[-2:],
            ["Stopped a & b <x>", "a &amp;&amp; b &lt;x&gt;"],
        )

    def test_inform_timeout_kills_and_reaps_only_after_successful_cleanup(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, expire_on_first_communicate=True)
            created.append(proc)
            return proc

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            redirect_stderr(stderr),
        ):
            result = NotifySend().inform("Stopped yakuake", "method=SIGTERM")

        self.assertIsNone(result)
        self.assertEqual(len(created), 1)
        proc = created[0]
        self.assertEqual(len(proc.communicate_timeouts), 2)
        _assert_positive_timeouts(self, proc.communicate_timeouts)
        self.assertTrue(proc.killed)
        self.assertTrue(proc.reaped)
        self.assertEqual(proc.wait_timeouts, [])
        self.assertEqual(stderr.getvalue(), "Warning: notify-send exited with status -9\n")

    def test_inform_cleanup_timeout_waits_with_positive_timeout(self) -> None:
        for fail_wait, warning in (
            (False, "Warning: notify-send exited with status -9"),
            (True, "Warning: failed to reap notify-send"),
        ):
            with self.subTest(fail_wait=fail_wait):
                created: list[_FakePopen] = []

                def fake_popen(argv, *, stdout=None, text=None, created=created,
                               fail_wait=fail_wait):
                    proc = _FakePopen(
                        argv,
                        expire_on_first_communicate=True,
                        expire_cleanup_communicate=True,
                        fail_cleanup_wait=fail_wait,
                    )
                    created.append(proc)
                    return proc

                stderr = io.StringIO()
                with (
                    patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
                    redirect_stderr(stderr),
                ):
                    result = NotifySend().inform("Stopped yakuake", "method=SIGTERM")

                self.assertIsNone(result)
                self.assertEqual(len(created), 1)
                proc = created[0]
                self.assertEqual(len(proc.communicate_timeouts), 2)
                _assert_positive_timeouts(self, proc.communicate_timeouts)
                self.assertTrue(proc.killed)
                self.assertEqual(proc.reaped, not fail_wait)
                self.assertEqual(len(proc.wait_timeouts), 1)
                _assert_positive_timeouts(self, proc.wait_timeouts)
                self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                self.assertTrue(stderr.getvalue().startswith(warning))

    def test_inform_spawn_error_warns_once_and_returns(self) -> None:
        for exc_type in (OSError, FileNotFoundError):
            with self.subTest(exc_type=exc_type.__name__):
                stderr = io.StringIO()
                with (
                    patch(
                        "ramcleaner.notify.subprocess.Popen",
                        side_effect=exc_type("no notify-send"),
                    ),
                    redirect_stderr(stderr),
                ):
                    result = NotifySend().inform("Stopped yakuake", "method=SIGTERM")
                self.assertIsNone(result)
                self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                self.assertIn("Warning:", stderr.getvalue())

    def test_inform_communicate_oserror_kills_reaps_and_warns_once(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv)
            orig_communicate = proc.communicate

            def communicate_with_error(timeout: float | None = None) -> tuple[str, str]:
                if not proc.killed:
                    raise OSError("broken\npipe\x1b[2J")
                return orig_communicate(timeout)

            proc.communicate = unittest.mock.Mock(  # type: ignore[method-assign]
                side_effect=communicate_with_error,
            )
            created.append(proc)
            return proc

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            redirect_stderr(stderr),
        ):
            result = NotifySend().inform("Stopped yakuake", "method=SIGTERM")

        self.assertIsNone(result)
        self.assertEqual(len(created), 1)
        proc = created[0]
        self.assertTrue(proc.killed)
        self.assertTrue(proc.reaped)
        self.assertEqual(proc.communicate.call_count, 2)
        _assert_positive_timeouts(self, proc.communicate_timeouts)
        self.assertEqual(
            stderr.getvalue().splitlines(),
            [r"Warning: notify-send unavailable: broken\x0apipe\x1b[2J"],
        )

    def test_inform_nonzero_exit_warns_once_and_returns(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, returncode=1)
            created.append(proc)
            return proc

        stderr = io.StringIO()
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            redirect_stderr(stderr),
        ):
            result = NotifySend().inform("Stopped yakuake", "method=SIGTERM")

        self.assertIsNone(result)
        self.assertEqual(len(created), 1)
        proc = created[0]
        self.assertEqual(len(proc.communicate_timeouts), 1)
        _assert_positive_timeouts(self, proc.communicate_timeouts)
        self.assertFalse(proc.killed)
        self.assertFalse(proc.reaped)
        self.assertEqual(proc.wait_timeouts, [])
        self.assertEqual(len(stderr.getvalue().splitlines()), 1)
        self.assertIn("Warning:", stderr.getvalue())

    def test_interrupted_ask_kills_and_reaps_uncollected_popups(self) -> None:
        first = self._finding("k1", (10, 11))
        second = self._finding("k2", (12, 13))
        third = self._finding("k3", (14, 15))
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            if not created:
                proc = _FakePopen(argv, stdout_text="hide\n")
            elif len(created) == 1:
                proc = _FakePopen(argv, stdout_text="stop\n", finish_at=10**9)
            else:
                proc = _FakePopen(argv, stdout_text="later\n")
            created.append(proc)
            return proc

        def interrupted_dialog(argv, timeout_s):
            raise KeyboardInterrupt

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", return_value=100.0),
            self.assertRaises(KeyboardInterrupt),
        ):
            NotifySend(dialog_runner=interrupted_dialog).ask([first, second, third], 30)

        self.assertEqual(len(created), 3)
        # First popup was already collected before the dialog interrupted.
        self.assertEqual(created[0].communicate_timeouts, [30.0])
        self.assertFalse(created[0].killed)
        # Second popup was still open; it is killed and reaped.
        self.assertTrue(created[1].killed)
        self.assertTrue(created[1].reaped)
        # Third popup had exited but was uncollected; its output is drained without SIGKILL.
        self.assertFalse(created[2].killed)
        self.assertTrue(created[2].communicated)

    def test_interrupted_sleep_in_ask_kills_running_popups(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout=None, text=None):
            proc = _FakePopen(argv, stdout_text="stop\n", finish_at=10**9)
            created.append(proc)
            return proc

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            patch("ramcleaner.notify.time.monotonic", return_value=100.0),
            patch("ramcleaner.notify.time.sleep", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            NotifySend().ask([self._finding("k1"), self._finding("k2")], 30)

        self.assertEqual(len(created), 2)
        for proc in created:
            self.assertTrue(proc.killed)
            self.assertTrue(proc.reaped)

    def test_interrupted_dialog_and_inform_kill_and_reap_child(self) -> None:
        created: list[_FakePopen] = []

        def fake_popen(argv, *, stdout, stderr=None, text=None, encoding=None, errors=None):
            proc = _FakePopen(argv)
            proc.communicate = unittest.mock.Mock(  # type: ignore[method-assign]
                side_effect=[KeyboardInterrupt(), ("", "")]
            )
            created.append(proc)
            return proc

        with (
            patch.dict(os.environ, {"DISPLAY": ":0"}, clear=True),
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            self.assertRaises(KeyboardInterrupt),
        ):
            notify_module._spawn_dialog(["zenity", "--forms"], 10.0)
        self.assertTrue(created[0].killed)
        self.assertEqual(created[0].communicate.call_count, 2)

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_popen),
            self.assertRaises(KeyboardInterrupt),
        ):
            NotifySend().inform("Stopped yakuake", "body")
        self.assertTrue(created[1].killed)
        self.assertEqual(created[1].communicate.call_count, 2)


class KdialogTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(
            os.environ,
            {
                "HOME": str(self.root / "home"),
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_STATE_HOME": str(self.root / "state"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)

    def _finding(
        self,
        key: str = "k1",
        pids: tuple[int, ...] = (10, 11),
        owner_label: str = "<b>yakuake</b>",
        rss_kb: int = 512 * 1024,
        swap_kb: int = 256 * 1024,
        rule: str = "idle-clones",
        reason: str = "4 idle copies of bun",
    ) -> Finding:
        return Finding(
            key=key,
            rule=rule,
            owner_label=owner_label,
            pids=pids,
            rss_kb=rss_kb,
            swap_kb=swap_kb,
            reason=reason,
        )

    def test_kdialog_hide_and_details_dialogs(self) -> None:
        finding = self._finding()

        # Hide selection via NotifySend(dialog="kdialog") under remaining ask deadline.
        seen_hide: dict[str, object] = {}
        on_hide_calls: list[tuple[Finding, str]] = []

        def fake_hide_popen(argv, *, stdout=None, text=None):
            return _FakePopen(argv, stdout_text="hide\n")

        def hide_select_runner(argv, timeout_s):
            seen_hide["argv"] = list(argv)
            seen_hide["timeout_s"] = timeout_s
            return subprocess.CompletedProcess(argv, 0, "6 hours\n", "")

        ticks = iter([100.0, 250.0, 400.0])
        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_hide_popen),
            patch("ramcleaner.notify.time.monotonic", side_effect=lambda: next(ticks)),
        ):
            answers = NotifySend(dialog_runner=hide_select_runner, dialog="kdialog").ask(
                [finding],
                600,
                on_hide=lambda f, choice: on_hide_calls.append((f, choice)),
            )

        self.assertEqual(answers, {"k1": "6 hours"})
        self.assertEqual(on_hide_calls, [(finding, "6 hours")])
        self.assertEqual(seen_hide["timeout_s"], 300.0)
        self.assertEqual(
            seen_hide["argv"],
            [
                "kdialog",
                "--title",
                "ramCleaner",
                "--combobox",
                "<qt>Hide &lt;b&gt;yakuake&lt;/b&gt; (768 MiB) for:</qt>",
                "--",
                "1 hour",
                "6 hours",
                "24 hours",
                "Until reboot",
            ],
        )

        # Hide cancel, display error, signal death (-6 with empty stderr), and other exit codes.
        hide_display_fallback = (
            "fallback",
            "Warning: kdialog cannot open display, treating Hide... as closing the popup",
        )
        for label, rc, stdout_text, stderr_text, expected in (
            ("empty-ok", 0, "", "", ("cancel", None)),
            ("unknown-choice", 0, "forever\n", "", ("cancel", None)),
            ("cancel", 1, "", "", ("cancel", None)),
            ("cancel-unrelated-stderr", 1, "", "kf.notifications: unrelated\n", ("cancel", None)),
            (
                "display-qt-xcb",
                1,
                "",
                "qt.qpa.xcb: could not connect to display :99\n",
                hide_display_fallback,
            ),
            (
                "display-x-server",
                1,
                "",
                "kdialog: cannot connect to X server :99\n",
                hide_display_fallback,
            ),
            (
                "display-wayland",
                1,
                "",
                "Failed to create wl_display\n",
                hide_display_fallback,
            ),
            (
                "sigabrt-empty-stderr",
                -6,
                "",
                "",
                ("fallback", "Warning: kdialog exited with status -6, treating Hide... as closing the popup"),
            ),
            (
                "sigabrt-with-display-hint",
                -6,
                "",
                "qt.qpa.xcb: could not connect to display :99\n",
                hide_display_fallback,
            ),
            (
                "status-2",
                2,
                "",
                "",
                ("fallback", "Warning: kdialog exited with status 2, treating Hide... as closing the popup"),
            ),
            (
                "status-5",
                5,
                "",
                "",
                ("fallback", "Warning: kdialog exited with status 5, treating Hide... as closing the popup"),
            ),
        ):
            with self.subTest(hide_case=label):

                def runner(
                    argv,
                    timeout_s,
                    rc=rc,
                    stdout_text=stdout_text,
                    stderr_text=stderr_text,
                ):
                    return subprocess.CompletedProcess(argv, rc, stdout_text, stderr_text)

                self.assertEqual(
                    run_hide_dialog(finding, 5.0, runner, dialog="kdialog"),
                    expected,
                )

        # Hide OSError / missing display fallback.
        def missing_kdialog(argv, timeout_s):
            raise FileNotFoundError("no kdialog")

        self.assertEqual(
            run_hide_dialog(finding, 5.0, missing_kdialog, dialog="kdialog"),
            ("fallback", "Warning: kdialog unavailable, treating Hide... as closing the popup: no kdialog"),
        )
        environ_no_display = {
            k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")
        }
        with (
            patch.dict(os.environ, environ_no_display, clear=True),
            patch("ramcleaner.notify.subprocess.Popen") as popen,
        ):
            self.assertEqual(
                run_hide_dialog(finding, 5.0, dialog="kdialog"),
                ("fallback", "Warning: kdialog unavailable, treating Hide... as closing the popup: no display"),
            )
            popen.assert_not_called()

        # Hide timeout: < 1s does not spawn, runner timeout, and _spawn_dialog kill/reap.
        def fail_if_started(argv, timeout_s):
            raise AssertionError("kdialog started")

        self.assertEqual(
            run_hide_dialog(finding, 0.4, fail_if_started, dialog="kdialog"),
            ("timeout", None),
        )

        def timeout_runner(argv, timeout_s):
            raise subprocess.TimeoutExpired(argv, timeout_s)

        self.assertEqual(
            run_hide_dialog(finding, 5.0, timeout_runner, dialog="kdialog"),
            ("timeout", None),
        )
        timed_out_procs: list[_FakePopen] = []

        def fake_timeout_spawn(argv, *, stdout, stderr, text=None, encoding=None, errors=None):
            proc = _FakePopen(argv, expire_on_first_communicate=True)
            timed_out_procs.append(proc)
            return proc

        with (
            patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-test"}),
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_timeout_spawn),
        ):
            self.assertEqual(
                run_hide_dialog(finding, 5.0, dialog="kdialog"),
                ("timeout", None),
            )
        self.assertEqual(len(timed_out_procs), 1)
        self.assertEqual(timed_out_procs[0].argv[0], "kdialog")
        self.assertEqual(timed_out_procs[0].communicate_timeouts[0], 5.0)
        self.assertTrue(timed_out_procs[0].killed)
        self.assertTrue(timed_out_procs[0].reaped)

        # Details multi-select, multi-line reason joining, and other-user info text.
        other = self._finding(
            key="other",
            pids=(20,),
            owner_label="<b>&",
            rss_kb=600 * 1024,
            swap_kb=0,
            rule="other-user",
            reason="information only, not stopped",
        )
        alpha = self._finding(
            key="k-alpha",
            pids=(10, 11),
            owner_label="<b>alpha</b>",
            rss_kb=512 * 1024,
            swap_kb=256 * 1024,
            reason="Stop rule: runs 'codex stop'\n4 idle copies of bun",
        )
        bravo = self._finding(
            key="k-bravo",
            pids=(12,),
            owner_label="bravo",
            rss_kb=640 * 1024,
            swap_kb=0,
            rule="growth",
            reason="python3 export.py — grew by 512 MiB",
        )
        charlie = self._finding(
            key="k-charlie",
            pids=(13,),
            owner_label="charlie",
            rss_kb=128 * 1024,
            swap_kb=0,
            rule="zombie",
            reason="Parent 13 does not reap",
        )
        created_popups: list[_FakePopen] = []
        seen_details: list[list[str]] = []

        def fake_details_popen(argv, *, stdout=None, text=None):
            idx = len(created_popups)
            if idx == 0:
                proc = _FakePopen(argv, stdout_text="\n")
            elif idx == 1:
                proc = _FakePopen(argv, stdout_text="details\n")
            elif idx == 2:
                proc = _FakePopen(argv, stdout_text="later\n")
            else:
                proc = _FakePopen(argv, stdout_text="later\n", finish_at=float("inf"))
            created_popups.append(proc)
            return proc

        def details_select_runner(argv, timeout_s):
            seen_details.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "1\n3\n99\nnope\n", "")

        with (
            patch("ramcleaner.notify.subprocess.Popen", side_effect=fake_details_popen),
            patch("ramcleaner.notify.time.monotonic", return_value=100.0),
        ):
            answers = NotifySend(dialog_runner=details_select_runner, dialog="kdialog").ask(
                [other, alpha, bravo, charlie],
                30,
            )

        self.assertEqual(
            answers,
            {"other": "", "k-alpha": "stop", "k-bravo": "later", "k-charlie": "stop"},
        )
        self.assertTrue(created_popups[3].killed)
        self.assertTrue(created_popups[3].reaped)
        self.assertEqual(len(seen_details), 1)
        self.assertEqual(
            seen_details[0],
            [
                "kdialog",
                "--title",
                "ramCleaner",
                "--separate-output",
                "--checklist",
                (
                    "<qt>Select processes to stop<br>"
                    "&lt;b&gt;&amp; 600 MiB (another user, information only)</qt>"
                ),
                "--",
                "1",
                "<b>alpha</b> (768 MiB, PIDs: 10, 11) — Stop rule: runs 'codex stop' — 4 idle copies of bun",
                "off",
                "2",
                "bravo (640 MiB, PIDs: 12) — python3 export.py — grew by 512 MiB",
                "off",
                "3",
                "charlie (128 MiB, PIDs: 13) — Parent 13 does not reap",
                "off",
            ],
        )

        # Details empty selection, cancel, display error, SIGABRT (-6), timeout, and OSError.
        for label, rc, stdout_text, stderr_text, expected in (
            ("empty-ok", 0, "", "", (set(), None)),
            ("cancel", 1, "1\n", "", (None, None)),
            (
                "display-error",
                1,
                "",
                "qt.qpa.xcb: could not connect to display :99\n",
                (None, "Warning: kdialog cannot open display, Details stopped nothing"),
            ),
            (
                "sigabrt-empty-stderr",
                -6,
                "",
                "",
                (None, "Warning: kdialog exited with status -6, Details stopped nothing"),
            ),
            (
                "status-5",
                5,
                "",
                "",
                (None, "Warning: kdialog exited with status 5, Details stopped nothing"),
            ),
        ):
            with self.subTest(details_case=label):

                def runner(
                    argv,
                    timeout_s,
                    rc=rc,
                    stdout_text=stdout_text,
                    stderr_text=stderr_text,
                ):
                    return subprocess.CompletedProcess(argv, rc, stdout_text, stderr_text)

                self.assertEqual(
                    run_details_dialog([alpha, bravo], 5.0, runner, dialog="kdialog"),
                    expected,
                )

        self.assertEqual(
            run_details_dialog([alpha], 0.4, fail_if_started, dialog="kdialog"),
            (None, None),
        )
        self.assertEqual(
            run_details_dialog([alpha], 5.0, timeout_runner, dialog="kdialog"),
            (None, None),
        )
        self.assertEqual(
            run_details_dialog([alpha], 5.0, missing_kdialog, dialog="kdialog"),
            (None, "Warning: kdialog unavailable, Details stopped nothing: no kdialog"),
        )

        # CLI watch passes config.dialog into NotifySend.
        proc_root, cgroup_root = build_tree(self.root / "proc-tree", [])
        config_file = self.root / "config" / "ramcleaner" / "config.toml"
        config_file.parent.mkdir(parents=True, exist_ok=True)
        config_file.write_text('dialog = "kdialog"\n', encoding="utf-8")
        watch_argv = [
            "watch",
            "--interval",
            "0",
            "--history-file",
            str(self.root / "state" / "ramcleaner" / "history.json"),
            "--proc-root",
            str(proc_root),
            "--cgroup-root",
            str(cgroup_root),
        ]
        with (
            patch("ramcleaner.cli.run_watch", return_value=0) as mocked_watch,
            redirect_stdout(io.StringIO()),
        ):
            rc = main(watch_argv)
        self.assertEqual(rc, 0)
        notifier = mocked_watch.call_args.kwargs["notifier"]
        self.assertIsInstance(notifier, NotifySend)
        self.assertEqual(notifier._dialog, "kdialog")


if __name__ == "__main__":
    unittest.main()
