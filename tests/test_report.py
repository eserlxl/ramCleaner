# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import inspect
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from collections.abc import Callable
from contextlib import chdir, redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import ramcleaner
import ramcleaner.actions as actions_module
import ramcleaner.cli as cli_module
import ramcleaner.detect as detect_module
from ramcleaner.cli import (
    _check_setup,
    _example_config_candidates,
    _print_service_state,
    main,
)
from ramcleaner.config import Config, load_config
from ramcleaner.detect import format_size, is_protected
from ramcleaner.notify import (
    _format_notification,
    findings_for_approval,
    run_details_dialog,
)
from ramcleaner.procscan import Proc, read_boot_id, scan_processes
from tests.fakeproc import build_tree, exe_id, fixture_user


class ReportTest(unittest.TestCase):
    def test_check_setup_defaults_use_runtime_bindings(self) -> None:
        parameters = inspect.signature(_check_setup).parameters
        self.assertIs(parameters["run"].default, subprocess.run)
        self.assertIs(parameters["which"].default, shutil.which)
        self.assertIs(parameters["monotonic"].default, time.monotonic)
        service_parameters = inspect.signature(_print_service_state).parameters
        self.assertIs(service_parameters["monotonic"].default, time.monotonic)
        self.assertIsNone(service_parameters["budget_s"].default)

    def test_cli_uses_stop_finding_binding(self) -> None:
        self.assertIs(cli_module.stop_finding, actions_module.stop_finding)

    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.history = self.root / "state" / "ramcleaner" / "history.json"
        environment = patch.dict(os.environ, {
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
        })
        environment.start()
        self.addCleanup(environment.stop)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_report_reference_incident(self) -> None:
        yakuake_cg = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.yakuake-850410.scope"
        )
        yakuake_tab_cg = f"{yakuake_cg}/tab(850422).scope"
        kwin_cg = (
            "/user.slice/user-1000.slice/user@1000.service/session.slice/"
            "plasma-kwin_wayland.service"
        )

        procs = [
            {
                "pid": 850410,
                "ppid": 1,
                "comm": "yakuake",
                "cmdline": ("/usr/bin/yakuake",),
                "rss_kb": 90000,
                "swap_kb": 0,
                "cgroup": yakuake_cg,
            },
            {
                "pid": 850500,
                "ppid": 1,
                "comm": "codex",
                "cmdline": ("codex", "app-server"),
                "rss_kb": 120000,
                "swap_kb": 40000,
                "cgroup": yakuake_tab_cg,
            },
            {
                "pid": 1200,
                "ppid": 1,
                "comm": "kwin_wayland",
                "cmdline": ("/usr/bin/kwin_wayland",),
                "rss_kb": 250000,
                "swap_kb": 0,
                "cgroup": kwin_cg,
            },
        ]
        for idx in range(5):
            procs.append(
                {
                    "pid": 851000 + idx,
                    "ppid": 850500,
                    "comm": "bun",
                    "cmdline": ("bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 600000,
                    "swap_kb": 600000,
                    "start_ticks": 100,
                    "cgroup": yakuake_tab_cg,
                }
            )

        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                procs,
                cgroups={
                    # The kernel charges the tab to the terminal's scope as well.
                    yakuake_cg: (1024**3 + 100 * 1024**2, 7 * 1024**3),
                    yakuake_tab_cg: (1024**3, 7 * 1024**3),
                    kwin_cg: (250 * 1024 * 1024, 0),
                },
            )
            tab_dir = cgroup_root / yakuake_tab_cg.lstrip("/")
            (tab_dir / "memory.current").write_text(str(7 * 1024**3), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "--proc-root",
                        str(proc_root),
                        "--cgroup-root",
                        str(cgroup_root),
                        "report",
                        "--interval",
                        "0",
                        "--top",
                        "5",
                    ]
                )
            self.assertEqual(rc, 0)
            lines = [line for line in buf.getvalue().splitlines() if line.strip()]
            self.assertEqual(lines[0], "RAM = anonymous memory, page cache excluded")
            top_row = lines[1]
            self.assertIn("org.kde.yakuake", top_row)
            self.assertIn("codex", top_row)
            self.assertIn("850500", top_row)
            self.assertIn("1.0 GiB RAM", top_row)
            self.assertIn("Findings:", lines)
            findings = [line for line in lines if line.startswith("idle-clones")]
            self.assertEqual(len(findings), 1)
            self.assertIn("org.kde.yakuake tab 850422", findings[0])
            self.assertIn("5 pids", findings[0])
            self.assertEqual(lines[-1], findings[0])
            self.assertFalse(self.history.parent.exists())
            # The new interpreter needs the same UID as the fixture processes.
            launcher = (
                "import runpy\n"
                "from tests.fakeproc import fixture_user\n"
                "with fixture_user():\n"
                "    runpy.run_module('ramcleaner', run_name='__main__', alter_sys=True)"
            )
            result = subprocess.run(
                [sys.executable, "-B", "-c", launcher, "report", "--top", "3",
                 "--interval", "0", "--proc-root", str(proc_root),
                 "--cgroup-root", str(cgroup_root)],
                cwd=Path(__file__).resolve().parents[1],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                result.stderr,
                "Note: 0 of 4 watch scans in the last 24 h; growth checks need 4 and zombie checks need 1, recorded by the ramcleaner-watch timer\n",
            )
            self.assertEqual(result.stdout, buf.getvalue())
            self.assertFalse(self.history.parent.exists())

    def test_finding_rss_is_distinct_from_owner_anon(self) -> None:
        cgroup = "/app.slice/workers.scope"
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": pid, "comm": "worker", "rss_kb": 300 * 1024, "cgroup": cgroup}
             for pid in range(10, 14)],
            cgroups={cgroup: (32 * 1024**2, 0)},
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main([
                "report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0",
            ])
        self.assertEqual(rc, 0)
        lines = stdout.getvalue().splitlines()
        owner = next(line for line in lines if line.startswith("workers.scope "))
        finding = next(line for line in lines if line.startswith("idle-clones "))
        self.assertIn("32 MiB RAM", owner)
        self.assertIn("4 pids  1.2 GiB RAM", finding)

    def test_closed_report_pipe_exits_quietly(self) -> None:
        proc_root, cgroup_root = build_tree(self.root, [])
        # Supply recent scans so a complete report has no history note on stderr.
        sample = {"time": time.time(), "boot_id": "boot-fixture", "procs": {}, "zombies": []}
        self.history.parent.mkdir(parents=True)
        self.history.write_text(json.dumps([sample] * 4), encoding="utf-8")

        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        self.addCleanup(os.close, write_fd)
        for launcher in (("-m", "ramcleaner"), ("bin/ramcleaner",)):
            for flags in ((), ("-u",)):
                with self.subTest(launcher=launcher, unbuffered=bool(flags)):
                    result = subprocess.run(
                        [sys.executable, "-E", "-B", *flags, *launcher, "report",
                         "--interval", "0", "--proc-root", str(proc_root),
                         "--cgroup-root", str(cgroup_root)],
                        cwd=Path(__file__).resolve().parents[1],
                        stdout=write_fd, stderr=subprocess.PIPE, text=True, timeout=10, check=False,
                    )
                    self.assertEqual(result.returncode, 141, result.stderr)
                    self.assertEqual(result.stderr, "")

    def test_report_escapes_process_name(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": 10, "comm": "ev\x1b[2J\x9bil", "rss_kb": 1024}],
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main(["report", "--proc-root", str(proc_root),
                       "--cgroup-root", str(cgroup_root), "--interval", "0"])
        self.assertEqual(rc, 0)
        self.assertIn(r"ev\x1b[2J\x9bil (pid 10)", stdout.getvalue())
        self.assertNotIn("\x1b", stdout.getvalue())
        self.assertNotIn("\x9b", stdout.getvalue())

    def test_report_names_holding_command(self) -> None:
        for cmdline, expected in (
            (("/usr/bin/python3", "/opt/app/server.py"), "python3 server.py"),
            (("/usr/bin/python3", "/opt/app/server\x1b[2J\x9b.py"),
             r"python3 server\x1b[2J\x9b.py"),
            ((), r"helper\x1b[2J\x9b"),
            (("/usr/lib/chromium/chromium --type=zygote --enable-crash-reporter",),
             r"helper\x1b[2J\x9b"),
            (("/usr/lib/chromium/chromium --type=zygote --user-data-dir=/tmp/profile", ""),
             r"helper\x1b[2J\x9b"),
            (("sshd: alice@pts/0",), r"helper\x1b[2J\x9b"),
            (("/usr/lib/electron/electron /opt/app/app.asar",), r"helper\x1b[2J\x9b"),
        ):
            with self.subTest(cmdline=cmdline), tempfile.TemporaryDirectory() as tmp:
                proc_root, cgroup_root = build_tree(
                    tmp,
                    [{"pid": 10, "comm": "helper\x1b[2J\x9b", "cmdline": cmdline,
                      "rss_kb": 1024}],
                )
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    rc = main(["report", "--proc-root", str(proc_root),
                               "--cgroup-root", str(cgroup_root), "--interval", "0"])
                self.assertEqual(rc, 0)
                self.assertIn(f"{expected} (pid 10)", stdout.getvalue())
                self.assertNotIn("\x1b", stdout.getvalue())
                self.assertNotIn("\x9b", stdout.getvalue())

    def test_report_reads_history_without_writing_it(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": 10, "ppid": 20, "state": "Z", "start_ticks": 100},
             {"pid": 20, "comm": "daemon", "rss_kb": 1000}],
        )
        history = self.root / "history.json"
        contents = json.dumps([
            {"time": 1000, "procs": {}, "zombies": ["10:100"],
             "zombie_parents": {"10:100": "20:100"}, "boot_id": "boot-fixture"},
        ])
        history.write_text(contents, encoding="utf-8")
        before = history.stat()
        stdout = io.StringIO()
        with redirect_stdout(stdout), patch("ramcleaner.cli.time.sleep") as sleep:
            rc = main(["report", "--proc-root", str(proc_root),
                       "--cgroup-root", str(cgroup_root), "--interval", "0.25",
                       "--history-file", str(history)])
        self.assertEqual(rc, 0)
        sleep.assert_called_once_with(0.25)
        self.assertIn("zombie", stdout.getvalue())
        self.assertIn("Parent 20 (daemon) does not reap", stdout.getvalue())
        self.assertEqual(history.read_text(encoding="utf-8"), contents)
        after = history.stat()
        self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))
        self.assertEqual(set(self.root.iterdir()), {proc_root, cgroup_root, history})

    def test_report_marks_findings_watch_is_hiding_without_writing_state(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": 10, "ppid": 20, "state": "Z", "start_ticks": 100},
             {"pid": 20, "comm": "daemon", "rss_kb": 1000}],
        )
        state_dir = self.root / "watch-state"
        state_dir.mkdir()
        history = state_dir / "history.json"
        history.write_text(json.dumps([
            {"time": 1000, "procs": {}, "zombies": ["10:100"],
             "zombie_parents": {"10:100": "20:100"}, "boot_id": "boot-fixture"},
        ]), encoding="utf-8")
        ignored_path = state_dir / "ignored.json"
        job = detect_module.job_key("zombie", scan_processes(proc_root=proc_root)[20])
        now = 1_700_000_000
        until = now + 3600
        until_text = datetime.fromtimestamp(until).isoformat(timespec="seconds")
        argv = ["report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0", "--history-file", str(history)]

        def run() -> list[str]:
            stdout = io.StringIO()
            with (
                patch("ramcleaner.cli.time.time", return_value=now),
                redirect_stdout(stdout),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(argv), 0)
            return stdout.getvalue().splitlines()

        plain = run()
        zombie_at = plain.index(next(line for line in plain if line.startswith("zombie ")))
        for name, value, marker in (
            ("timed", until, f"  hidden by watch until {until_text}"),
            ("reboot", {"boot_id": "boot-fixture"}, "  hidden by watch until reboot"),
            ("expired", now - 1, None),
            ("other boot", {"boot_id": "previous-boot"}, None),
        ):
            with self.subTest(name):
                ignored_path.write_text(
                    json.dumps({job: value, "zombie:other": until}), encoding="utf-8",
                )
                contents = ignored_path.read_bytes()
                before = ignored_path.stat()
                lines = run()
                expected = (
                    plain
                    if marker is None
                    else [*plain[: zombie_at + 1], marker, *plain[zombie_at + 1 :]]
                )
                self.assertEqual(lines, expected)
                self.assertEqual(ignored_path.read_bytes(), contents)
                after = ignored_path.stat()
                self.assertEqual(
                    (after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns),
                )
                self.assertEqual(set(state_dir.iterdir()), {history, ignored_path})

    def test_report_ignores_zombie_history_from_previous_boot(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": 10, "ppid": 20, "state": "Z", "start_ticks": 100},
             {"pid": 20, "comm": "daemon", "rss_kb": 1000}],
            boot_id="current-boot",
        )
        history = self.root / "history.json"
        history.write_text(json.dumps([
            {"time": 1000, "procs": {}, "zombies": ["10:100"],
             "zombie_parents": {"10:100": "20:100"}, "boot_id": "previous-boot"},
        ]), encoding="utf-8")
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main(["report", "--proc-root", str(proc_root),
                       "--cgroup-root", str(cgroup_root), "--interval", "0",
                       "--history-file", str(history)])
        self.assertEqual(rc, 0)
        self.assertIn("Findings: none", stdout.getvalue())
        self.assertNotIn("zombie", stdout.getvalue())

    def test_plain_growth_rows_name_commands(self) -> None:
        scripts = {5100: "export.py", 5101: "index.py", 5102: "daily\x1b.py"}
        proc_root, cgroup_root = build_tree(self.root, [
            {"pid": pid, "comm": "python3", "rss_kb": 700 * 1024,
             "cmdline": ("/usr/bin/python3", "-u", f"/jobs/{script}"),
             "cgroup": "/app.slice/app-org.kde.konsole-1.scope/tab(20).scope"}
            for pid, script in scripts.items()
        ])
        now = 1_700_000_000
        exe_ids = {f"{pid}:100": exe_id(proc_root, pid) for pid in scripts}
        history = self.root / "history.json"
        history.write_text(json.dumps([
            {"time": now - hours * 3600, "boot_id": "boot-fixture", "zombies": [],
             "procs": dict.fromkeys(exe_ids, size * 1024), "exe_ids": exe_ids}
            for hours, size in ((4, 100), (3, 300), (2, 500), (1, 700))
        ]), encoding="utf-8")

        stdout = io.StringIO()
        with patch("ramcleaner.cli.time.time", return_value=now), redirect_stdout(stdout):
            rc = main([
                "report", "--rule", "growth", "--proc-root", str(proc_root),
                "--cgroup-root", str(cgroup_root), "--history-file", str(history),
            ])
        self.assertEqual(rc, 0)
        rows = [line for line in stdout.getvalue().splitlines() if line.startswith("growth ")]
        self.assertCountEqual(rows, [
            "growth  org.kde.konsole tab 20  1 pid  700 MiB RAM  0 KiB swap  "
            f"python3 {script} — RAM + swap grew by 600 MiB across 5 scans in 4 h"
            for script in ("export.py", "index.py", r"daily\x1b.py")
        ])

    def test_growth_reports_only_continuing_increases_but_changes_keeps_the_window(self) -> None:
        sizes = {
            10: [100] + [700] * 94,
            11: [100, *range(1000, 970, -1)],
            12: [310, *range(306, 1007, 100)],
            13: [100, 300, 500, 700, 900],
        }
        root, cgroups = build_tree(self.root, [
            {"pid": pid, "rss_kb": series[-1] * 1024} for pid, series in sizes.items()
        ])
        now = 1_700_000_000
        entries = []
        executable = exe_id(root, 10)  # All four fixture processes use the same executable.
        for offset in range(len(sizes[10]) - 1, 0, -1):
            procs = {f"{pid}:100": series[-offset - 1] * 1024
                     for pid, series in sizes.items() if offset < len(series)}
            entries.append({
                "time": now - offset * 900, "boot_id": "boot-fixture", "zombies": [],
                "procs": procs, "exe_ids": dict.fromkeys(procs, executable),
            })
        self.history.parent.mkdir(parents=True)
        self.history.write_text(json.dumps(entries), encoding="utf-8")
        with patch("ramcleaner.cli.time.time", return_value=now), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main([
                "report", "--rule", "growth", "--changes", "--json",
                "--proc-root", str(root), "--cgroup-root", str(cgroups),
            ]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(
            {item["pids"][0]: [sample["kb"] // 1024 for sample in item["samples"]]
             for item in report["findings"]},
            {12: sizes[12][1:], 13: sizes[13]},
        )
        self.assertEqual(
            {item["pid"]: (item["delta_kb"], item["scans"]) for item in report["changes"]},
            {pid: ((series[-1] - series[0]) * 1024, len(series)) for pid, series in sizes.items()},
        )

    def test_report_growth_history_prints_samples(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": 10, "comm": "grower", "rss_kb": 548 * 1024, "swap_kb": 64 * 1024,
              "start_ticks": 100}],
        )
        now = 1_700_000_000
        recorded = [
            {"time": now - 400 + index * 100,
             "exe_ids": {"10:100": exe_id(proc_root, 10)},
             "procs": {"10:100": size * 1024}, "zombies": [], "boot_id": "boot-fixture"}
            for index, size in enumerate((100, 200, 300, 612))
        ]
        entries = [
            {**recorded[0], "time": now - 500, "procs": {"10:100": 200 * 1024}},
            {"time": now - 250, "procs": {"11:100": 9 * 1024}, "zombies": [],
             "boot_id": "boot-fixture"},
            recorded[3], recorded[0], recorded[2], recorded[1],
        ]
        history = self.root / "history.json"
        contents = json.dumps(entries)
        history.write_text(contents, encoding="utf-8")
        before = history.stat()
        argv = [
            "report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
            "--interval", "0", "--history-file", str(history),
        ]
        plain = io.StringIO()
        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(plain),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main(argv), 0)
        sample_lines = [
            f"  {datetime.fromtimestamp(entry['time']).isoformat(timespec='seconds')}"
            f"  {format_size(entry['procs']['10:100'])}"
            for entry in recorded
        ]
        sample_lines.append(f"  now  {format_size(612 * 1024)}")
        flagged = io.StringIO()
        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(flagged),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main([*argv, "--growth-history"]), 0)
        plain_lines = plain.getvalue().splitlines()
        flagged_lines = flagged.getvalue().splitlines()
        growth_at = plain_lines.index(
            next(line for line in plain_lines if line.startswith("growth ")),
        )
        self.assertEqual(flagged_lines[: growth_at + 1], plain_lines[: growth_at + 1])
        self.assertEqual(
            flagged_lines[growth_at + 1 : growth_at + 1 + len(sample_lines)],
            sample_lines,
        )
        self.assertEqual(
            flagged_lines[growth_at + 1 + len(sample_lines) :],
            plain_lines[growth_at + 1 :],
        )
        self.assertEqual(history.read_text(encoding="utf-8"), contents)
        after = history.stat()
        self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))

    def test_growth_samples_support_out_of_range_timestamps(self) -> None:
        old_stamp = -1e12
        stamp = 1_700_000_000.5
        finding = detect_module.Finding(
            key="growth:boot-fixture:10:100", rule="growth", owner_label="grower",
            pids=(10,), rss_kb=3072, swap_kb=0, reason="",
            samples=((old_stamp, 1024), (stamp, 2048), (stamp + 1, 3072)),
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            cli_module._print_growth_samples(finding)
        local_time = datetime.fromtimestamp(stamp).isoformat(timespec="seconds")
        self.assertEqual(stdout.getvalue().splitlines(), [
            f"  {old_stamp}  1 MiB",
            f"  {local_time}  2 MiB",
            "  now  3 MiB",
        ])

    def test_report_details_prints_finding_processes(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": 10, "ppid": 20, "state": "Z", "start_ticks": 100},
             {"pid": 20, "comm": "daemon",
              "cmdline": ("/usr/bin/daemon", "--name=ev\x1b[2J\x9bil", ""),
              "rss_kb": 1023 * 1024, "swap_kb": 1024}],
        )
        history = self.root / "history.json"
        history.write_text(json.dumps([
            {"time": 1000, "procs": {}, "zombies": ["10:100"],
             "zombie_parents": {"10:100": "20:100"}, "boot_id": "boot-fixture"},
        ]), encoding="utf-8")
        argv = ["report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0", "--history-file", str(history)]
        plain = io.StringIO()
        with redirect_stdout(plain), redirect_stderr(io.StringIO()):
            self.assertEqual(main(argv), 0)
        flagged = io.StringIO()
        with redirect_stdout(flagged), redirect_stderr(io.StringIO()):
            self.assertEqual(main([*argv, "--details"]), 0)
        detail = r"  20  1.0 GiB  /usr/bin/daemon --name=ev\x1b[2J\x9bil"
        key_line = r"  key: zombie:('/usr/bin/daemon', ('--name=ev\x1b[2J\x9bil', ''))"
        plain_lines = plain.getvalue().splitlines()
        flagged_lines = flagged.getvalue().splitlines()
        zombie_at = plain_lines.index(
            next(line for line in plain_lines if line.startswith("zombie ")),
        )
        self.assertNotIn(detail, plain_lines)
        self.assertNotIn("  stop: SIGCHLD, then SIGTERM if zombies remain", plain_lines)
        self.assertNotIn(key_line, plain_lines)
        self.assertEqual(
            flagged_lines,
            [
                *plain_lines[: zombie_at + 1],
                detail,
                "  stop: SIGCHLD, then SIGTERM if zombies remain",
                key_line,
                r'  protect: protected_commands = [["/usr/bin/daemon", "--name=ev\u001b[2J\u009bil"]]',
                *plain_lines[zombie_at + 1 :],
            ],
        )
        self.assertNotIn("\x1b", flagged.getvalue())
        self.assertNotIn("\x9b", flagged.getvalue())

    def test_report_details_prints_key_for_idle_clones_and_growth(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root / "idle",
            [
                {
                    "pid": pid,
                    "comm": "worker",
                    "cmdline": ("/usr/bin/worker", "--tag=ev\x1b[2J\x9bil"),
                    "rss_kb": 300 * 1024,
                    "start_ticks": 100,
                }
                for pid in range(10, 15)
            ],
        )
        argv = [
            "report",
            "--proc-root",
            str(proc_root),
            "--cgroup-root",
            str(cgroup_root),
            "--interval",
            "0",
        ]
        plain = io.StringIO()
        with redirect_stdout(plain), redirect_stderr(io.StringIO()):
            self.assertEqual(main(argv), 0)
        self.assertNotIn("key:", plain.getvalue())

        flagged = io.StringIO()
        with redirect_stdout(flagged), redirect_stderr(io.StringIO()):
            self.assertEqual(main([*argv, "--details"]), 0)
        expected_idle_key = r"  key: idle-clones:('/usr/bin/worker', ('--tag=ev\x1b[2J\x9bil',))"
        self.assertIn(f"{expected_idle_key}\n", flagged.getvalue())
        self.assertNotIn("\x1b", flagged.getvalue())
        self.assertNotIn("\x9b", flagged.getvalue())

        state_dir = self.root / "state-idle"
        state_dir.mkdir(parents=True, exist_ok=True)
        ignored_file = state_dir / "ignored.json"
        history_file = state_dir / "history.json"
        raw_idle_key = "idle-clones:('/usr/bin/worker', ('--tag=ev\x1b[2J\x9bil',))"
        ignored_file.write_text(
            json.dumps({raw_idle_key: time.time() + 3600}),
            encoding="utf-8",
        )
        ignored_out = io.StringIO()
        ignored_argv = [
            "--proc-root", str(proc_root), "ignored", "--history-file", str(history_file),
        ]
        with redirect_stdout(ignored_out), redirect_stderr(io.StringIO()):
            self.assertEqual(main(ignored_argv), 0)
        escaped_key = expected_idle_key.strip().split(": ", 1)[1]
        self.assertIn(f"{escaped_key}  until", ignored_out.getvalue())
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main([*ignored_argv, "--clear-key", escaped_key]), 0)
        self.assertEqual(json.loads(ignored_file.read_text(encoding="utf-8")), {})

        growth_proc_root, growth_cg_root = build_tree(
            self.root / "growth",
            [
                {
                    "pid": 20,
                    "comm": "grower",
                    "cmdline": ("/usr/bin/grower", "--arg=run\x1b[31m\x9b"),
                    "rss_kb": 548 * 1024,
                    "swap_kb": 64 * 1024,
                    "start_ticks": 100,
                }
            ],
        )
        now = 1_700_000_000
        growth_history = self.root / "growth-history.json"
        entries = [
            {
                "time": now - 400 + index * 100,
                "procs": {"20:100": size * 1024},
                "exe_ids": {"20:100": exe_id(growth_proc_root, 20)},
                "zombies": [],
                "boot_id": "boot-fixture",
            }
            for index, size in enumerate((100, 200, 300, 612))
        ]
        growth_history.write_text(json.dumps(entries), encoding="utf-8")
        growth_argv = [
            "report",
            "--proc-root",
            str(growth_proc_root),
            "--cgroup-root",
            str(growth_cg_root),
            "--interval",
            "0",
            "--history-file",
            str(growth_history),
        ]
        plain_growth = io.StringIO()
        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(plain_growth),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main(growth_argv), 0)
        self.assertNotIn("key:", plain_growth.getvalue())

        flagged_growth = io.StringIO()
        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(flagged_growth),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(main([*growth_argv, "--details"]), 0)
        expected_growth_key = r"  key: growth:('/usr/bin/grower', ('--arg=run\x1b[31m\x9b',))"
        self.assertIn(f"{expected_growth_key}\n", flagged_growth.getvalue())
        self.assertNotIn("\x1b", flagged_growth.getvalue())
        self.assertNotIn("\x9b", flagged_growth.getvalue())

    def test_report_honors_protected_config_and_samples_twice(self) -> None:
        proc_root, cgroup_root = build_tree(
            self.root,
            [{"pid": pid, "comm": "bun", "rss_kb": 300000} for pid in range(10, 15)],
        )
        config_dir = self.root / "config" / "ramcleaner"
        config_dir.mkdir(parents=True)
        (config_dir / "config.toml").write_text('protected = ["bun"]\n', encoding="utf-8")
        with patch("ramcleaner.cli.scan_processes", wraps=scan_processes) as scan:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                main(["report", "--proc-root", str(proc_root),
                      "--cgroup-root", str(cgroup_root), "--interval", "0"])
        self.assertEqual(scan.call_count, 2)
        self.assertTrue(stdout.getvalue().endswith("Findings: none\n"))

    def test_report_default_interval(self) -> None:
        proc_root, cgroup_root = build_tree(self.root, [])
        with redirect_stdout(io.StringIO()), patch("ramcleaner.cli.time.sleep") as sleep:
            main(["report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root)])
        sleep.assert_called_once_with(2.0)

    def test_history_only_rules_use_one_snapshot(self) -> None:
        workers = [{"pid": pid, "comm": "worker", "rss_kb": 256 * 1024} for pid in range(20, 24)]
        proc_root, cgroup_root = build_tree(self.root, [
            *workers,
            {"pid": 10, "ppid": 20, "state": "Z"},
            {"pid": 30, "uid": 0, "cgroup": "/system.slice/other.service", "rss_kb": 512 * 1024},
        ])
        self.history.parent.mkdir(parents=True)
        self.history.write_text(json.dumps([{
            "time": time.time() - 60, "boot_id": "boot-fixture", "procs": {},
            "zombies": ["10:100"], "zombie_parents": {"10:100": "20:100"},
        }]), encoding="utf-8")
        args = ["--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0.25"]
        zombie = "Parent 20 (worker) does not reap zombie 10"
        clones = "4 idle copies of worker"
        for command in ("report", "clean"):
            for rules, scans, expected in (
                (["--rule", "growth"], 1, "Findings: none"),
                (["--rule", "zombie"], 1, zombie),
                (["--rule", "growth", "--rule", "zombie"], 1, zombie),
                (["--rule", "idle-clones"], 2, clones),
                (["--rule", "growth", "--rule", "idle-clones"], 2, clones),
            ):
                with (
                    self.subTest(command=command, rules=rules),
                    patch("ramcleaner.cli.scan_processes", wraps=scan_processes) as scan,
                    patch("ramcleaner.cli.time.sleep") as sleep,
                    patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
                    patch("builtins.input", return_value="n") as prompt,
                    redirect_stdout(io.StringIO()) as stdout,
                    redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(main([command, *args, *rules]), 0)
                    self.assertEqual(scan.call_count, scans)
                    if scans == 2:
                        sleep.assert_called_once_with(0.25)
                    else:
                        sleep.assert_not_called()
                    self.assertIn(expected, stdout.getvalue())
                    if command == "report":
                        self.assertIn("  other.service  512 MiB", stdout.getvalue())
                    elif expected != "Findings: none":
                        prompt.assert_called_once_with("Stop it? [y/N/d/h/?] ")

    def test_version_prints_package_version_without_scanning(self) -> None:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.scan_processes") as scan,
            redirect_stdout(stdout),
            self.assertRaises(SystemExit) as error,
        ):
            main(["--version"])
        self.assertEqual(error.exception.code, 0)
        self.assertEqual(stdout.getvalue(), f"ramcleaner {ramcleaner.__version__}\n")
        scan.assert_not_called()

    def test_help_version_and_history_override_need_no_home(self) -> None:
        proc_root, _ = build_tree(self.root, [])
        (self.root / "ignored.json").write_text(
            json.dumps({"custom:key": time.time() + 3600}), encoding="utf-8"
        )
        with patch("ramcleaner.cli.default_history_path", side_effect=RuntimeError("no home")):
            for argv, expected in (
                (["--help"], "--version"),
                (["report", "--help"], "--history-file"),
                (["--version"], f"ramcleaner {ramcleaner.__version__}"),
            ):
                with self.subTest(argv=argv), redirect_stdout(io.StringIO()) as stdout:
                    with self.assertRaises(SystemExit) as error:
                        main(argv)
                    self.assertEqual(error.exception.code, 0)
                    self.assertIn(expected, stdout.getvalue())

            with redirect_stdout(io.StringIO()) as stdout:
                rc = main(["--proc-root", str(proc_root), "ignored",
                           "--history-file", str(self.root / "history.json")])
            self.assertEqual(rc, 0)
            self.assertIn("custom:key  until ", stdout.getvalue())

    def test_history_file_help_states_what_each_subcommand_does_with_it(self) -> None:
        docs = " ".join((Path(__file__).resolve().parents[1] / "docs" / "cli-reference.md")
                        .read_text(encoding="utf-8").split())
        for command, phrase in (
            (
                "report",
                "History file to read; ignored.json beside it marks findings watch is hiding (default: XDG state directory).",
            ),
            ("watch", "History file to read and append each scan to"),
            ("ignored", "History file whose directory holds ignored.json and watch.lock"),
        ):
            with self.subTest(command=command):
                stdout = io.StringIO()
                with redirect_stdout(stdout), self.assertRaises(SystemExit):
                    main([command, "--help"])
                self.assertIn(phrase, " ".join(stdout.getvalue().split()))
                self.assertIn(phrase, docs)

    def test_docs_describe_idle_clones_limit_and_check_notify(self) -> None:
        proc = Proc(
            pid=10, ppid=1, state="S", comm="bun", cmdline=("/usr/bin/bun", "start.mjs"),
            uid=os.getuid(), rss_kb=300 * 1024, swap_kb=0, cpu_ticks=0, start_ticks=100,
            cgroup="/user.slice",
        )
        finding = detect_module.Finding(
            key="idle-clones:bun", rule="idle-clones", owner_label="bun", pids=(10,),
            rss_kb=300 * 1024, swap_kb=0, reason="idle copies of bun", procs=(proc,),
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            cli_module._print_finding_procs(finding, Config())
        self.assertIn("\n  limit: idle_group_limits = [", stdout.getvalue())

        docs_dir = Path(__file__).resolve().parents[1] / "docs"
        reference = " ".join((docs_dir / "cli-reference.md").read_text(encoding="utf-8").split())
        start = reference.index("Answering `d` or `details`")
        paragraph = reference[start:reference.index("Answering `h` or `hide`", start)]
        self.assertIn("idle-clones finding, the same ` limit: <toml>` line", paragraph)

        design = (docs_dir / "design.md").read_text(encoding="utf-8")
        for phrase in ("limit:", "`limit` snippet", "--notify", "ramcleaner completion"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, design)
        self.assertNotIn("sends notifications, or creates state files", " ".join(design.split()))

    def test_report_rejects_invalid_intervals_before_scanning(self) -> None:
        maximum = min(3_153_600_000, sys.maxsize // 2)
        args = cli_module._build_parser().parse_args(["report", "--interval", str(maximum)])
        self.assertEqual(args.interval, maximum)
        for interval in ("-1", "nan", "inf", str(maximum + 0.5), "1e20"):
            with self.subTest(interval=interval):
                with (
                    patch(
                        "ramcleaner.cli.scan_processes", side_effect=AssertionError("unexpected scan")
                    ),
                    redirect_stderr(io.StringIO()),
                    self.assertRaises(SystemExit) as error,
                ):
                    main(["report", "--interval", interval])
                self.assertEqual(error.exception.code, 2)

    def test_report_rejects_invalid_config_before_scanning(self) -> None:
        config_file = self.root / "config" / "ramcleaner" / "config.toml"
        config_file.parent.mkdir(parents=True)
        for text, key in (
            ("bogus = 1\n", "bogus"),
            ("history_hours = 0\n", "history_hours"),
            ("ask_timeout_minutes = 35791\n", "ask_timeout_minutes"),
            ('stop_rules = [["(", "true"]]\n', "stop_rules"),
        ):
            with self.subTest(key=key):
                config_file.write_text(text, encoding="utf-8")
                stderr = io.StringIO()
                with (
                    patch("ramcleaner.cli.scan_processes") as scan,
                    redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as error,
                ):
                    main(["report"])
                self.assertEqual(error.exception.code, 2)
                self.assertIn(key, stderr.getvalue())
                scan.assert_not_called()

    def test_external_error_text_is_one_line(self) -> None:
        text = "bad\npath\x1b[2J"
        escaped = r"bad\x0apath\x1b[2J"
        for argv, diagnostic in (
            (["report"], escaped),
            (["report", text], f"unrecognized arguments: {escaped}"),
        ):
            with self.subTest(argv=argv):
                with (
                    patch.object(cli_module, "load_config", side_effect=cli_module.ConfigError(text)),
                    redirect_stderr(io.StringIO()) as stderr,
                    self.assertRaises(SystemExit) as error,
                ):
                    main(argv)
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(stderr.getvalue().partition(": error: ")[2], diagnostic + "\n")

    def test_report_shows_zswap_suffix_only_when_present(self) -> None:
        yakuake_cg = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.yakuake-850410.scope"
        )
        yakuake_tab_cg = f"{yakuake_cg}/tab(850422).scope"
        kwin_cg = (
            "/user.slice/user-1000.slice/user@1000.service/session.slice/"
            "plasma-kwin_wayland.service"
        )
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": 850410,
                    "ppid": 1,
                    "comm": "yakuake",
                    "rss_kb": 90000,
                    "swap_kb": 0,
                    "cgroup": yakuake_cg,
                },
                {
                    "pid": 850500,
                    "ppid": 1,
                    "comm": "codex",
                    "rss_kb": 120000,
                    "swap_kb": 40000,
                    "cgroup": yakuake_tab_cg,
                },
                {
                    "pid": 1200,
                    "ppid": 1,
                    "comm": "kwin_wayland",
                    "rss_kb": 250000,
                    "swap_kb": 0,
                    "cgroup": kwin_cg,
                },
            ],
            cgroups={
                yakuake_cg: (1100 * 1024**2, 700 * 1024**2, 150 * 1024**2),
                yakuake_tab_cg: (1000 * 1024**2, 700 * 1024**2, 150 * 1024**2),
                kwin_cg: (250 * 1024**2, 0),
            },
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main(
                [
                    "report",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--interval",
                    "0",
                ]
            )
        self.assertEqual(rc, 0)
        rows = stdout.getvalue().splitlines()[1:4]
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[0].startswith("org.kde.yakuake tab 850422"))
        self.assertTrue(rows[0].endswith("  1000 MiB RAM     700 MiB swap     150 MiB in zswap"))
        self.assertTrue(any(row.startswith("org.kde.yakuake ") for row in rows[1:]))
        self.assertTrue(any(row.startswith("plasma-kwin_wayland ") for row in rows[1:]))
        for row in rows[1:]:
            self.assertNotIn("zswap", row)

    def test_report_marks_rows_without_cgroup_memory(self) -> None:
        readable_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo-1.scope"
        unreadable_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-bar-2.scope"
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {"pid": 100, "ppid": 1, "comm": "foo", "rss_kb": 400000, "cgroup": readable_cg},
                {"pid": 200, "ppid": 1, "comm": "bar", "rss_kb": 300000, "cgroup": unreadable_cg},
            ],
            cgroups={readable_cg: (500 * 1024**2, 0)},
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main([
                "report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0",
            ])
        self.assertEqual(rc, 0)
        rows = stdout.getvalue().splitlines()[1:3]
        self.assertTrue(rows[0].startswith("foo"))
        self.assertNotIn("VmRSS", rows[0])
        self.assertTrue(rows[1].startswith("bar"))
        self.assertTrue(rows[1].endswith("  (process sum: cgroup memory unreadable)"))

    def test_report_marks_ram_estimate_and_vmrss_in_mixed_hierarchy(self) -> None:
        parent = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole-2469.scope"
        )
        child = f"{parent}/tab(20).scope"
        grandchild = f"{child}/tab(21).scope"
        mib = 1024**2
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {"pid": 10, "ppid": 1, "comm": "konsole", "rss_kb": 1, "swap_kb": 0,
                 "cgroup": parent},
                {"pid": 20, "ppid": 10, "comm": "bash", "rss_kb": 500 * 1024,
                 "swap_kb": 250 * 1024, "cgroup": child},
                {"pid": 21, "ppid": 20, "comm": "agent", "rss_kb": 1, "swap_kb": 0,
                 "cgroup": grandchild},
            ],
            cgroups={
                parent: (1000 * mib, 500 * mib, 200 * mib),
                grandchild: (300 * mib, 150 * mib, 60 * mib),
            },
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main([
                "report", "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0",
            ])
        self.assertEqual(rc, 0)
        rows = stdout.getvalue().splitlines()[1:4]
        self.assertEqual(
            [" ".join(row.split()) for row in rows],
            [
                (
                    "org.kde.konsole konsole (pid 10) 700 MiB RAM 100 MiB swap "
                    "140 MiB in zswap (RAM estimate, upper bound includes unmeasured descendants)"
                ),
                (
                    "org.kde.konsole tab 20 bash (pid 20) 500 MiB RAM 250 MiB swap "
                    "(process sum: cgroup memory unreadable)"
                ),
                "org.kde.konsole tab 21 agent (pid 21) 300 MiB RAM 150 MiB swap 60 MiB in zswap",
            ],
        )

    def test_report_top_limits_owner_rows(self) -> None:
        app_slice = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        cgroups = [f"{app_slice}/app-{name}-{index}.scope"
                   for index, name in enumerate(("foo", "bar", "baz"), start=1)]
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {"pid": 100 * index, "ppid": 1, "comm": f"proc{index}", "rss_kb": 100000,
                 "cgroup": cgroup}
                for index, cgroup in enumerate(cgroups, start=1)
            ],
            cgroups={cgroup: (index * 200 * 1024**2, 0)
                     for index, cgroup in enumerate(cgroups, start=1)},
        )
        for top, expected in (("1", 1), ("0", 0), ("-1", 0)):
            with self.subTest(top=top):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = main([
                        "report", "--proc-root", str(proc_root),
                        "--cgroup-root", str(cgroup_root), "--interval", "0", "--top", top,
                    ])
                self.assertEqual(rc, 0)
                lines = stdout.getvalue().splitlines()
                findings = next(i for i, line in enumerate(lines) if line.startswith("Findings"))
                self.assertEqual(lines[0], "RAM = anonymous memory, page cache excluded")
                self.assertEqual(len(lines[1:findings]), expected)
                if top == "1":
                    self.assertTrue(lines[1].startswith("baz  "))
                    self.assertNotIn("foo  ", stdout.getvalue())
                    self.assertNotIn("bar  ", stdout.getvalue())

    def test_narrow_report_skips_excluded_work(self) -> None:
        procs = [{"pid": pid, "comm": "worker", "rss_kb": 256 * 1024} for pid in range(10, 14)]
        procs.append({"pid": 20, "uid": os.getuid() + 1, "cgroup": "/system.slice/other.service",
                      "rss_kb": 512 * 1024})
        proc_root, cgroup_root = build_tree(self.root, procs)
        history = self.root / "history.json"
        history.write_text(json.dumps([{
            "time": time.time() - 60, "boot_id": "boot-fixture", "zombies": [],
            "procs": {"10:100": 1024}, "exe_ids": {"10:100": exe_id(proc_root, 10)},
        }]), encoding="utf-8")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.object(
                detect_module, "_growth_findings", wraps=detect_module._growth_findings,
            ) as growth,
            patch.object(cli_module, "group_by_owner", wraps=cli_module.group_by_owner) as owners,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = main([
                "report", "--rule", "idle-clones", "--top", "0", "--exit-findings",
                "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                "--interval", "0", "--history-file", str(history),
            ])
        growth.assert_not_called()
        owners.assert_not_called()
        self.assertEqual(rc, 3)
        lines = stdout.getvalue().splitlines()
        self.assertEqual(lines[1], "Other users (information only):")
        self.assertTrue(lines[2].endswith("  other.service  512 MiB"))
        self.assertEqual(lines[3], "Findings:")
        self.assertIn("4 idle copies of worker", lines[4])
        self.assertIn("1 of 4 watch scans", stderr.getvalue())

    def test_exit_findings_distinguishes_unreadable_state(self) -> None:
        proc_root, cgroup_root = build_tree(self.root, [
            {"pid": 10, "comm": "grower", "rss_kb": 612 * 1024},
            {"pid": 20, "uid": 0, "rss_kb": 512 * 1024, "cgroup": "/system.slice/other.service"},
        ])
        ignored = self.history.with_name("ignored.json")
        state: dict[Path, str | OSError] = {}
        reads: list[Path] = []
        read_text = Path.read_text

        def read(path: Path, *args, **kwargs) -> str:
            reads.append(path)
            if path in state:
                value = state[path]
                if isinstance(value, OSError):
                    raise value
                return value
            return read_text(path, *args, **kwargs)

        self.enterContext(patch.object(Path, "read_text", read))

        def report(status: int, *options: str, diagnostic: Path | None = None) -> str:
            reads.clear()
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = main(["report", "--interval", "0", "--top", "0", "--proc-root", str(proc_root),
                           "--cgroup-root", str(cgroup_root), "--history-file", str(self.history),
                           *options])
            self.assertEqual(rc, status, stderr.getvalue())
            self.assertEqual(reads.count(self.history), 1)
            if diagnostic is not None:
                self.assertIn(str(diagnostic), stderr.getvalue())
            return stdout.getvalue()

        flag = "--exit-findings"
        growth = (flag, "--rule", "growth")
        self.assertIn("other.service", report(0, *growth))
        now = time.time()
        executable = exe_id(proc_root, 10)
        state[self.history] = json.dumps([
            {"time": now - 4 + index, "boot_id": "boot-fixture", "zombies": [],
             "procs": {"10:100": size * 1024}, "exe_ids": {"10:100": executable}}
            for index, size in enumerate((100, 200, 300, 612))
        ])
        self.assertIn("growth ", report(3, *growth))
        job = detect_module.job_key("growth", scan_processes(proc_root=proc_root)[10])
        state[ignored] = json.dumps({job: {"boot_id": "boot-fixture"}})
        self.assertIn("hidden by watch until reboot", report(0, *growth))

        for path in (self.history, ignored):
            for failure in (PermissionError("denied"), "null"):
                with self.subTest(path=path, failure=failure), patch.dict(state, {path: failure}):
                    report(1, *growth, diagnostic=path)
                    report(0, "--rule", "growth", diagnostic=path)
                    report(0, flag, "--rule", "idle-clones")
        with patch.dict(state, {self.history: "null"}):
            report(1, flag, diagnostic=self.history)
            report(1, flag, "--rule", "zombie", diagnostic=self.history)

    def test_exit_findings_with_dangling_history_directory(self) -> None:
        proc_root, cgroup_root = build_tree(self.root, [])
        volume = self.root / "volume"
        (self.root / "state").symlink_to(volume, target_is_directory=True)
        args = [
            "report", "--exit-findings", "--interval", "0", "--proc-root", str(proc_root),
            "--cgroup-root", str(cgroup_root), "--history-file", str(self.history),
        ]
        for rule in ("growth", "zombie"):
            with (
                self.subTest(rule=rule),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()) as stderr,
            ):
                self.assertEqual(main([*args, "--rule", rule]), 1, stderr.getvalue())
                self.assertIn(str(self.history), stderr.getvalue())

        volume.mkdir()
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(main([*args, "--rule", "growth"]), 0, stderr.getvalue())
        self.assertIn("Findings: none", stdout.getvalue())
        self.assertNotIn("cannot read history", stderr.getvalue())

    def test_report_history_note_when_scans_under_four(self) -> None:
        proc_root, cgroup_root = build_tree(self.root, [])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            rc = main(
                [
                    "report",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--interval",
                    "0",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(
            stderr.getvalue(),
            "Note: 0 of 4 watch scans in the last 24 h; growth checks need 4 and zombie checks need 1, recorded by the ramcleaner-watch timer\n",
        )

        now = time.time()
        self.history.parent.mkdir(parents=True, exist_ok=True)
        # Scans from another boot cannot feed detection, so they must not hide the note.
        for boot_id, expected in (
            ("other-boot", (
                "Note: 0 of 4 watch scans in the last 24 h; growth checks need 4 "
                "and zombie checks need 1, recorded by the ramcleaner-watch timer\n"
            )),
            ("boot-fixture", ""),
        ):
            with self.subTest(boot_id=boot_id):
                entries = [
                    {"time": now - idx * 60, "procs": {}, "zombies": [], "boot_id": boot_id}
                    for idx in range(4)
                ]
                self.history.write_text(json.dumps(entries), encoding="utf-8")

                stdout = io.StringIO()
                stderr = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    rc = main(
                        [
                            "report",
                            "--proc-root",
                            str(proc_root),
                            "--cgroup-root",
                            str(cgroup_root),
                            "--interval",
                            "0",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(stderr.getvalue(), expected)

    def test_report_history_note_respects_configured_hours(self) -> None:
        proc_root, cgroup_root = build_tree(self.root, [])
        config_file = self.root / "config" / "ramcleaner" / "config.toml"
        config_file.parent.mkdir(parents=True)
        config_file.write_text("history_hours = 2\n", encoding="utf-8")
        now = 200000.0
        entries = [
            {
                "time": now - hours * 3600,
                "procs": {},
                "zombies": [],
                "boot_id": "boot-fixture",
            }
            for hours in (3, 1)
        ]
        self.history.parent.mkdir(parents=True)
        self.history.write_text(json.dumps(entries), encoding="utf-8")
        stderr = io.StringIO()
        with (
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(io.StringIO()),
            redirect_stderr(stderr),
        ):
            rc = main(
                [
                    "report",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--interval",
                    "0",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("1 of 4 watch scans", stderr.getvalue())
        self.assertIn("in the last 2 h", stderr.getvalue())

    def test_mixed_user_cgroups_use_caller_figures(self) -> None:
        service = "/system.slice/shared.service"
        child = f"{service}/other.scope"
        mib = 1024**2
        for other_cg, other_mb in ((service, 900), (child, 900), (child, 100)):
            with self.subTest(other_cg=other_cg, other_mb=other_mb):
                proc_root, cgroup_root = build_tree(
                    self.root,
                    [
                        {"pid": 10, "comm": "mine", "rss_kb": 1024, "cgroup": service},
                        {"pid": 20, "uid": os.getuid() + 1, "cgroup": other_cg,
                         "rss_kb": (other_mb - 1) * 1024, "swap_kb": 1024},
                    ],
                    cgroups={service: (other_mb * mib, mib, mib // 2)},
                )
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    rc = main([
                        "report", "--proc-root", str(proc_root),
                        "--cgroup-root", str(cgroup_root), "--interval", "0",
                    ])
                self.assertEqual(rc, 0)
                lines = stdout.getvalue().splitlines()
                self.assertEqual(
                    " ".join(lines[1].split()),
                    "shared.service mine (pid 10) 1 MiB RAM 0 KiB swap (process sum: mixed-user cgroup)",
                )
                if other_mb == 900:
                    self.assertEqual(lines[2], "Other users (information only):")
                    self.assertTrue(lines[3].endswith(f"  {Path(other_cg).name}  900 MiB"))
                else:
                    self.assertNotIn("Other users (information only):", lines)

    def test_report_lists_other_users_at_or_above_threshold(self) -> None:
        # Five idle clones of another uid would be an idle-clones finding if the own-user scan included them.
        service_uid = 0 if os.getuid() != 0 else 65534
        service_name = "root" if service_uid == 0 else "nobody"
        tiny_uid = 42 if os.getuid() != 42 else 43
        journald = "/system.slice/systemd-journald.service"
        postgres = "/system.slice/postgres.service"
        tiny = "/system.slice/tiny.service"
        own = "/user.slice/user-1000.slice/session-1.scope"
        procs = [
            {
                "pid": 20 + idx,
                "ppid": 1,
                "comm": "journald",
                "uid": service_uid,
                "rss_kb": 250 * 1024,
                "swap_kb": 256 * 1024 if idx == 0 else 0,
                "start_ticks": 100,
                "cgroup": journald,
            }
            for idx in range(5)
        ]
        procs.extend(
            [
                {
                    "pid": 10,
                    "ppid": 1,
                    "comm": "mine",
                    "uid": os.getuid(),
                    "rss_kb": 1024,
                    "cgroup": own,
                },
                {
                    "pid": 30,
                    "ppid": 1,
                    "comm": "postgres",
                    "uid": service_uid,
                    "rss_kb": 512 * 1024,
                    "cgroup": postgres,
                },
                {
                    "pid": 40,
                    "ppid": 1,
                    "comm": "tiny",
                    "uid": tiny_uid,
                    "rss_kb": 100 * 1024,
                    "cgroup": tiny,
                },
            ]
        )
        proc_root, cgroup_root = build_tree(self.root, procs)
        (proc_root / "30/cmdline").unlink()

        def names(uid: int) -> SimpleNamespace:
            if uid == service_uid:
                return SimpleNamespace(pw_name=service_name)
            raise KeyError(uid)

        def run() -> str:
            stdout = io.StringIO()
            with (
                redirect_stdout(stdout),
                redirect_stderr(io.StringIO()),
                patch("ramcleaner.watch.pwd.getpwuid", side_effect=names),
            ):
                rc = main(
                    [
                        "report",
                        "--proc-root",
                        str(proc_root),
                        "--cgroup-root",
                        str(cgroup_root),
                        "--interval",
                        "0",
                    ]
                )
            self.assertEqual(rc, 0)
            return stdout.getvalue()

        text = run()
        head, header, tail = text.partition("Other users (information only):\n")
        self.assertEqual(header, "Other users (information only):\n")
        self.assertIn("mine", head)
        self.assertNotIn("systemd-journald.service", head)
        self.assertNotIn("idle-clones", text)
        other, findings_header, findings = tail.partition("Findings:")
        self.assertEqual(findings_header, "Findings:")
        self.assertEqual(findings, " none\n")
        self.assertEqual(
            [line for line in other.splitlines() if line.strip()],
            [
                f"{service_name}  systemd-journald.service  1.5 GiB",
                f"{service_name}  postgres.service  512 MiB",
            ],
        )

        # Watch keys other-user dismissals by owner cgroup; report marks them read-only.
        plain = text.splitlines()
        journald_at = plain.index(f"{service_name}  systemd-journald.service  1.5 GiB")
        until = int(time.time()) + 3600
        until_text = datetime.fromtimestamp(until).isoformat(timespec="seconds")
        ignored_path = self.history.parent / "ignored.json"
        ignored_path.parent.mkdir(parents=True)
        for name, value, marker in (
            ("timed", until, f"  hidden by watch until {until_text}"),
            ("reboot", {"boot_id": "boot-fixture"}, "  hidden by watch until reboot"),
            ("expired", 1.0, None),
            ("other boot", {"boot_id": "previous-boot"}, None),
        ):
            with self.subTest(name):
                ignored_path.write_text(
                    json.dumps({
                        f"other-user:{journald}": value,
                        "other-user:/system.slice/absent.service": until,
                    }),
                    encoding="utf-8",
                )
                contents = ignored_path.read_bytes()
                before = ignored_path.stat()
                lines = run().splitlines()
                expected = (
                    plain
                    if marker is None
                    else [*plain[: journald_at + 1], marker, *plain[journald_at + 1 :]]
                )
                self.assertEqual(lines, expected)
                self.assertEqual(ignored_path.read_bytes(), contents)
                after = ignored_path.stat()
                self.assertEqual(
                    (after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns),
                )
                self.assertEqual(set(ignored_path.parent.iterdir()), {ignored_path})
        ignored_path.unlink()

        config_file = self.root / "config" / "ramcleaner" / "config.toml"
        config_file.parent.mkdir(parents=True)
        config_file.write_text("other_users_min_mb = 513\n", encoding="utf-8")
        text = run()
        self.assertIn(
            f"Other users (information only):\n{service_name}  systemd-journald.service  1.5 GiB\nFindings: none\n",
            text,
        )
        self.assertNotIn("postgres.service", text)
        self.assertNotIn("tiny.service", text)

        config_file.write_text("other_users_min_mb = 2000\n", encoding="utf-8")
        text = run()
        self.assertNotIn("Other users", text)
        self.assertIn("mine", text)
        self.assertTrue(text.endswith("Findings: none\n"))

        config_file.write_text("other_users_min_mb = 100\n", encoding="utf-8")
        text = run()
        _, _, tail = text.partition("Other users (information only):\n")
        other, _, _ = tail.partition("Findings:")
        self.assertEqual(
            [line for line in other.splitlines() if line.strip()],
            [
                f"{service_name}  systemd-journald.service  1.5 GiB",
                f"{service_name}  postgres.service  512 MiB",
                f"{tiny_uid}  tiny.service  100 MiB",
            ],
        )
        self.assertNotIn("idle-clones", text)

    def test_details_exposes_other_user_hide_keys(self) -> None:
        cgroups = ("/batch.slice/backup.service", "/system.slice/backup.service")
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {"pid": pid, "uid": os.getuid() + 1, "rss_kb": 600 * 1024, "cgroup": path}
                for pid, path in enumerate(cgroups, start=50)
            ],
        )
        self.enterContext(patch("ramcleaner.watch._user_name", return_value="backup"))

        def run(*args: str) -> list[str]:
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = main([
                    "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root), *args,
                ])
            self.assertEqual(rc, 0, stderr.getvalue())
            return stdout.getvalue().splitlines()

        report = ("report", "--interval", "0", "--exit-findings")
        headers = ["RAM = anonymous memory, page cache excluded", "Other users (information only):"]
        row = "backup  backup.service  600 MiB"
        first, second = (f"  key: other-user:{path}" for path in cgroups)
        self.assertEqual(run(*report), [*headers, row, row, "Findings: none"])
        details = run(*report, "--details")
        self.assertEqual(details, [*headers, row, first, row, second, "Findings: none"])

        second_key = details[-2].removeprefix("  key: ")
        run("ignored", "--hide-key", second_key, "--until-reboot")
        self.assertEqual(
            run(*report, "--details"),
            [*headers, row, first, row, "  hidden by watch until reboot", second, "Findings: none"],
        )

    def test_report_escapes_other_user_cgroup_controls(self) -> None:
        other_uid = 0 if os.getuid() != 0 else 65534
        raw = "\x1b]0;pwned\x07"
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": 50,
                    "ppid": 1,
                    "comm": "pwned",
                    "uid": other_uid,
                    "rss_kb": 512 * 1024,
                    "cgroup": f"/user.slice/user-{other_uid}.slice/{raw}",
                },
            ],
        )
        stdout = io.StringIO()
        with (
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
            patch(
                "ramcleaner.watch.pwd.getpwuid",
                return_value=SimpleNamespace(pw_name="other"),
            ),
        ):
            rc = main(
                [
                    "report",
                    "--details",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--interval",
                    "0",
                ]
            )
        self.assertEqual(rc, 0)
        text = stdout.getvalue()
        self.assertEqual(
            text,
            "RAM = anonymous memory, page cache excluded\n"
            "Other users (information only):\n"
            "other  \\x1b]0;pwned\\x07  512 MiB\n"
            f"  key: other-user:/user.slice/user-{other_uid}.slice/\\x1b]0;pwned\\x07\n"
            "Findings: none\n",
        )
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_setup_isolates_low_fixture_pids_and_protects_patched_self_pids(self) -> None:
        self.assertEqual(detect_module.os.getpid(), 9000)
        self.assertEqual(detect_module.os.getppid(), 9001)

        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": pid,
                    "comm": "bun",
                    "cmdline": ("bun", "worker.js"),
                    "rss_kb": 300 * 1024,
                    "start_ticks": 100,
                }
                for pid in (*range(10, 14), 9000, 9001)
            ],
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main(
                [
                    "report",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--interval",
                    "0",
                ]
            )

        self.assertEqual(rc, 0)
        text = stdout.getvalue()
        self.assertIn("4 idle copies of bun worker.js", text)
        self.assertNotIn("6 idle copies", text)


def _service_show(
    active: str = "inactive",
    result: str = "success",
    status: str = "0",
    exited: str = "Thu 2026-10-22 18:00:00 +03",
    started_monotonic: str | int | None = None,
) -> str:
    body = (
        f"ActiveState={active}\nResult={result}\nExecMainStatus={status}\n"
        f"ExecMainExitTimestamp={exited}\n"
    )
    if started_monotonic is not None:
        body += f"ExecMainStartTimestampMonotonic={started_monotonic}\n"
    return body


SERVICE_FINISHED = _service_show()


class DocsTest(unittest.TestCase):
    def test_docs_quote_stop_rule_preview(self) -> None:
        proc = Proc(
            pid=10, ppid=1, state="S", comm="bun", cmdline=("/usr/bin/bun", "start.mjs"),
            uid=os.getuid(), rss_kb=300 * 1024, swap_kb=0, cpu_ticks=0, start_ticks=100,
            cgroup="/user.slice",
        )
        finding = detect_module.Finding(
            key="idle-clones:bun", rule="idle-clones", owner_label="bun", pids=(10,),
            rss_kb=300 * 1024, swap_kb=0, reason="idle copies of bun", procs=(proc,),
        )
        preview = actions_module.stop_rule_preview(
            finding, Config(stop_rules=((r"start\.mjs", "systemctl --user stop bun.service"),))
        )
        assert preview is not None
        first, warning = preview.split("\n")
        self.assertEqual(first, "Stop rule: systemctl --user stop bun.service")

        docs_dir = Path(__file__).resolve().parents[1] / "docs"
        reference = (docs_dir / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("### `ramcleaner clean`")
        section = reference[start:reference.index("### `ramcleaner watch`", start)]
        self.assertIn(f"\nStop rule: <command>\n{warning}\n", section)

    def test_docs_name_every_watch_lock_holder(self) -> None:
        docs_dir = Path(__file__).resolve().parents[1] / "docs"
        reference = (docs_dir / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("### `ramcleaner watch`")
        section = reference[start:reference.index("### `ramcleaner ignored`", start)]
        step_start = section.index("\n1. Opens `watch.lock`")
        step = section[step_start:section.index("\n", step_start + 1)]
        self.assertIn("`another watch is running`", step)
        self.assertIn(
            "another ramCleaner run holds the lock (another `watch`, a `clean` stop or hide, "
            "or an `ignored` update)",
            step,
        )
        self.assertIn("records no scan", step)


class CheckTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.proc_root, _ = build_tree(self.root, [])
        self.config_file = self.root / "config" / "ramcleaner" / "config.toml"
        environment = patch.dict(os.environ, {
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.calls: list[list[str]] = []
        self.which_calls: list[tuple[str, str | None]] = []

    def _check(
        self,
        missing: tuple[str, ...] = (),
        session_missing: tuple[str, ...] | set[str] = (),
        timer: str | Exception = "active",
        service: str | Exception = SERVICE_FINISHED,
        service_rc: int = 0,
        environment: str | Exception | None = None,
        environment_rc: int = 0,
        notify_help: str | Exception = "-A, --action=",
        timer_enabled: str | Exception = "enabled",
        enabled: str | Exception | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        session_which: Callable[..., str | None] | None = None,
        notify_results: dict[str, tuple[int, str]] | None = None,
        bus: dict[str, tuple[int, str]] | None = None,
        notify: bool = False,
        notifier_factory: Callable[..., object] | None = None,
        timer_load_state: str | tuple[int, str] | Exception = "loaded",
    ) -> tuple[int, str]:
        bus_replies = {
            "NameHasOwner": (0, "b true\n"),
            "ListActivatableNames": (0, 'as 1 "org.freedesktop.DBus"\n'),
            "GetCapabilities": (0, 'as 3 "actions" "body" "persistence"\n'),
            **(bus or {}),
        }
        if enabled is not None:
            timer_enabled = enabled
        if environment is None:
            environment = (
                "DISPLAY=:0\n"
                f"XDG_CONFIG_HOME={self.root / 'config'}\n"
                f"XDG_STATE_HOME={self.root / 'state'}\n"
            )

        session_missing_set = set(session_missing)

        def which(name: str, path: str | None = None) -> str | None:
            self.which_calls.append((name, path))
            if path is None:
                if name in missing:
                    return None
            else:
                if (
                    name in session_missing_set
                    or f"session:{name}" in session_missing_set
                    or name in missing
                    or f"session:{name}" in missing
                ):
                    return None
                if session_which is not None:
                    return session_which(name, path=path)
            if "/" in name:
                return name
            return f"/usr/bin/{name}"

        def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            self.calls.append(argv)
            if len(argv) > 1 and argv[1] == "--help":
                self.assertEqual(kwargs["timeout"], 5)
                if isinstance(notify_help, Exception):
                    raise notify_help
                status, output = (notify_results or {}).get(argv[0], (0, notify_help))
                return subprocess.CompletedProcess(
                    argv, status, stdout=output, stderr=""
                )
            if argv[0] == "busctl":
                self.assertEqual(kwargs["timeout"], 5)
                method = next(arg for arg in argv if arg in bus_replies)
                status, output = bus_replies[method]
                return subprocess.CompletedProcess(argv, status, stdout=output, stderr="")
            if argv[2] == "show-environment":
                if isinstance(environment, Exception):
                    raise environment
                return subprocess.CompletedProcess(
                    argv, environment_rc, stdout=environment, stderr=""
                )
            if argv[2] == "show" and argv[3] == "ramcleaner-watch.timer":
                self.assertEqual(kwargs["timeout"], 5)
                if isinstance(timer_load_state, Exception):
                    raise timer_load_state
                if isinstance(timer_load_state, tuple):
                    status, output = timer_load_state
                    return subprocess.CompletedProcess(argv, status, stdout=output, stderr="")
                return subprocess.CompletedProcess(
                    argv, 0, stdout=f"{timer_load_state}\n", stderr=""
                )
            if argv[2] == "show":
                if isinstance(service, Exception):
                    raise service
                return subprocess.CompletedProcess(
                    argv, service_rc, stdout=service, stderr=""
                )
            if argv[2] == "is-enabled":
                if isinstance(timer_enabled, Exception):
                    raise timer_enabled
                return subprocess.CompletedProcess(
                    argv,
                    0 if timer_enabled == "enabled" else 1,
                    stdout=f"{timer_enabled}\n",
                    stderr="",
                )
            if isinstance(timer, Exception):
                raise timer
            return subprocess.CompletedProcess(
                argv, 0 if timer == "active" else 3, stdout=f"{timer}\n", stderr=""
            )

        stdout = io.StringIO()
        with redirect_stdout(stdout), patch("ramcleaner.cli.scan_processes") as scan:
            def no_real_notifier(**kwargs: object) -> object:
                raise AssertionError("check tried to show a real notification")

            # Never fall back to the real NotifySend: a test must not open a desktop popup.
            extra: dict[str, object] = {
                "notify": notify,
                "notifier_factory": notifier_factory or no_real_notifier,
            }
            rc = _check_setup(
                run=run, which=which, proc_root=self.proc_root, monotonic=monotonic, **extra
            )
        scan.assert_not_called()
        self.assertFalse((self.root / "state").exists())
        return rc, stdout.getvalue()

    def _fake_notifier(self, answer: str) -> Callable[..., object]:
        self.notifier_calls: list[tuple[dict[str, object], list[object], int, object]] = []

        def factory(**kwargs: object) -> object:
            def ask(findings: list[object], timeout_s: int, *, on_hide: object = None):
                self.notifier_calls.append((kwargs, list(findings), timeout_s, on_hide))
                return {"check:test-notification": answer}

            return SimpleNamespace(ask=ask)

        return factory

    def test_notify_reports_answer_without_stopping(self) -> None:
        with patch(
            "ramcleaner.cli.stop_finding", side_effect=AssertionError("stopped")
        ) as stop:
            rc, out = self._check(notify=True, notifier_factory=self._fake_notifier("6 hours"))
        self.assertEqual(rc, 0)
        stop.assert_not_called()
        self.assertIn(
            "zenity: /usr/bin/zenity\n"
            "notify: test answered Hide... (6 hours) (nothing was stopped or hidden)\n"
            "timer: ",
            out,
        )
        self.assertEqual(len(self.notifier_calls), 1)
        kwargs, findings, timeout_s, on_hide = self.notifier_calls[0]
        self.assertEqual(kwargs["dialog"], "zenity")
        self.assertEqual(timeout_s, cli_module.CHECK_NOTIFY_TIMEOUT_S)
        self.assertIsNone(on_hide)
        self.assertEqual([f.key for f in findings], ["check:test-notification"])
        self.assertEqual(findings[0].pids, ())
        state = self.root / "state"
        self.assertEqual(list(state.rglob("*")) if state.exists() else [], [])

    def test_notify_failure_is_an_error(self) -> None:
        rc, out = self._check(notify=True, notifier_factory=self._fake_notifier("unavailable"))
        self.assertEqual(rc, 1)
        self.assertIn("notify: test notification failed (error)\n", out)

    def test_notify_timeout_is_a_warning(self) -> None:
        rc, out = self._check(notify=True, notifier_factory=self._fake_notifier("timeout"))
        self.assertEqual(rc, 0)
        self.assertIn(
            f"notify: no answer within {cli_module.CHECK_NOTIFY_TIMEOUT_S} s (warning)\n", out
        )

    def test_notify_tells_details_from_stop(self) -> None:
        def factory(**kwargs: object) -> object:
            runner = kwargs["dialog_runner"]

            def ask(findings: list[object], timeout_s: int, *, on_hide: object = None):
                argv = ["zenity", "--list", "--checklist"]
                with patch(
                    "ramcleaner.cli._spawn_dialog",
                    return_value=subprocess.CompletedProcess(argv, 0, stdout="1", stderr=""),
                ) as spawn:
                    runner(argv, 5.0)
                spawn.assert_called_once()
                return {"check:test-notification": "stop"}

            return SimpleNamespace(ask=ask)

        rc, out = self._check(notify=True, notifier_factory=factory)
        self.assertEqual(rc, 0)
        self.assertIn(
            "notify: test answered Details...: selected (nothing was stopped or hidden)\n", out
        )
        rc, out = self._check(notify=True, notifier_factory=self._fake_notifier("stop"))
        self.assertIn("notify: test answered Stop (nothing was stopped or hidden)\n", out)

    def test_notify_reports_unavailable_details_dialog(self) -> None:
        def details_factory(
            dialog: str, spawn_kwargs: dict[str, object], warns: bool = True
        ) -> Callable[..., object]:
            def factory(**kwargs: object) -> object:
                self.assertEqual(kwargs["dialog"], dialog)
                runner = kwargs["dialog_runner"]

                def ask(findings: list[object], timeout_s: int, *, on_hide: object = None):
                    with patch("ramcleaner.cli._spawn_dialog", **spawn_kwargs) as spawn:
                        selected, warning = run_details_dialog(
                            findings, 5.0, runner, dialog=dialog
                        )
                    spawn.assert_called_once()
                    if warns:
                        self.assertIsNone(selected)
                        self.assertIn("Details stopped nothing", warning or "")
                    else:
                        self.assertEqual(selected, set())
                        self.assertIsNone(warning)
                    return {"check:test-notification": "later"}

                return SimpleNamespace(ask=ask)

            return factory

        with self.subTest("zenity cannot start"):
            rc, out = self._check(
                notify=True,
                notifier_factory=details_factory(
                    "zenity", {"side_effect": FileNotFoundError("zenity")}
                ),
            )
            self.assertEqual(rc, 0)
            self.assertIn(
                "notify: test answered Details... (zenity unavailable) "
                "(nothing was stopped or hidden)\n",
                out,
            )
            self.assertNotIn("Details...: none selected", out)

        with self.subTest("checklist opened with nothing selected"):
            empty = subprocess.CompletedProcess(["zenity"], 0, stdout="", stderr="")
            rc, out = self._check(
                notify=True,
                notifier_factory=details_factory(
                    "zenity", {"return_value": empty}, warns=False
                ),
            )
            self.assertEqual(rc, 0)
            self.assertIn(
                "notify: test answered Details...: none selected "
                "(nothing was stopped or hidden)\n",
                out,
            )

        with self.subTest("kdialog dies from a signal"):
            self.config_file.parent.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text('dialog = "kdialog"\n', encoding="utf-8")
            aborted = subprocess.CompletedProcess(["kdialog"], -6, stdout="", stderr="")
            rc, out = self._check(
                notify=True,
                notifier_factory=details_factory("kdialog", {"return_value": aborted}),
            )
            self.assertEqual(rc, 0)
            self.assertIn(
                "notify: test answered Details... (kdialog unavailable) "
                "(nothing was stopped or hidden)\n",
                out,
            )
            self.assertNotIn("Details...: none selected", out)

    def test_notify_reports_details_display_error(self) -> None:
        def details_factory(dialog: str, completed: object) -> Callable[..., object]:
            def factory(**kwargs: object) -> object:
                self.assertEqual(kwargs["dialog"], dialog)
                runner = kwargs["dialog_runner"]

                def ask(findings: list[object], timeout_s: int, *, on_hide: object = None):
                    with patch("ramcleaner.cli._spawn_dialog", return_value=completed) as spawn:
                        selected, warning = run_details_dialog(
                            findings, 5.0, runner, dialog=dialog
                        )
                    spawn.assert_called_once()
                    self.assertIsNone(selected)
                    self.assertEqual(
                        warning, f"Warning: {dialog} cannot open display, Details stopped nothing"
                    )
                    return {"check:test-notification": "later"}

                return SimpleNamespace(ask=ask)

            return factory

        cases = (
            ("zenity", "(zenity:42): Gtk-WARNING **: cannot open display: :99\n"),
            ("kdialog", "qt.qpa.xcb: could not connect to display :99\n"),
        )
        for dialog, stderr in cases:
            with self.subTest(dialog=dialog):
                self.config_file.parent.mkdir(parents=True, exist_ok=True)
                self.config_file.write_text(f'dialog = "{dialog}"\n', encoding="utf-8")
                completed = subprocess.CompletedProcess([dialog], 1, stdout="", stderr=stderr)
                rc, out = self._check(
                    notify=True, notifier_factory=details_factory(dialog, completed)
                )
                self.assertEqual(rc, 0)
                self.assertIn(
                    f"notify: test answered Details... ({dialog} unavailable) "
                    "(nothing was stopped or hidden)\n",
                    out,
                )
                self.assertNotIn("Details...: none selected", out)

    def test_notify_reports_details_unexpected_exit_status(self) -> None:
        def details_factory(
            dialog: str, completed: object, warning: str | None
        ) -> Callable[..., object]:
            def factory(**kwargs: object) -> object:
                self.assertEqual(kwargs["dialog"], dialog)
                runner = kwargs["dialog_runner"]

                def ask(findings: list[object], timeout_s: int, *, on_hide: object = None):
                    with patch("ramcleaner.cli._spawn_dialog", return_value=completed) as spawn:
                        selected, got = run_details_dialog(
                            findings, 5.0, runner, dialog=dialog
                        )
                    spawn.assert_called_once()
                    self.assertIsNone(selected)
                    self.assertEqual(got, warning)
                    return {"check:test-notification": "later"}

                return SimpleNamespace(ask=ask)

            return factory

        def run(dialog: str, status: int, warning: str | None) -> str:
            self.config_file.parent.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(f'dialog = "{dialog}"\n', encoding="utf-8")
            completed = subprocess.CompletedProcess([dialog], status, "", "")
            rc, out = self._check(
                notify=True, notifier_factory=details_factory(dialog, completed, warning)
            )
            self.assertEqual(rc, 0)
            return out

        for dialog, status in (("zenity", 255), ("kdialog", 254)):
            with self.subTest(dialog=dialog, status=status):
                out = run(
                    dialog,
                    status,
                    f"Warning: {dialog} exited with status {status}, Details stopped nothing",
                )
                self.assertIn(
                    f"notify: test answered Details... ({dialog} unavailable) "
                    "(nothing was stopped or hidden)\n",
                    out,
                )
                self.assertNotIn("Details...: none selected", out)

        # Cancel (1) and zenity's timeout (5) stay a plain "none selected" answer.
        for dialog, status in (("zenity", 1), ("zenity", 5), ("kdialog", 1)):
            with self.subTest(dialog=dialog, status=status):
                out = run(dialog, status, None)
                self.assertIn(
                    "notify: test answered Details...: none selected "
                    "(nothing was stopped or hidden)\n",
                    out,
                )
                self.assertNotIn(f"({dialog} unavailable)", out)

    def test_check_without_notify_sends_nothing(self) -> None:
        def factory(**kwargs: object) -> object:
            raise AssertionError("notifier created without --notify")

        rc, out = self._check(notifier_factory=factory)
        self.assertEqual(rc, 0)
        self.assertNotIn("notify:", out)

    def test_notify_skipped_when_notify_send_missing(self) -> None:
        def factory(**kwargs: object) -> object:
            raise AssertionError("notifier created without notify-send")

        rc, out = self._check(
            missing=("notify-send",), notify=True, notifier_factory=factory
        )
        self.assertEqual(rc, 1)
        self.assertNotIn("notify:", out)

    def test_setup_uses_only_fixture_proc(self) -> None:
        def read_fixture_boot_id(proc_root: str | Path) -> str | None:
            self.assertEqual(Path(proc_root), self.proc_root)
            boot_id = read_boot_id(proc_root)
            self.assertEqual(boot_id, "boot-fixture")
            return boot_id

        with patch("ramcleaner.cli.read_boot_id", side_effect=read_fixture_boot_id) as read_id:
            rc, _ = self._check()
        self.assertEqual(rc, 0)
        read_id.assert_called()

    def test_everything_present_exits_zero(self) -> None:
        rc, out = self._check()
        self.assertEqual(rc, 0)
        example = Path(cli_module.__file__).resolve().parents[1] / "config.example.toml"
        self.assertEqual(
            out,
            f"config: {self.config_file} (not found, using defaults)\n"
            f"config:   start from {example} (copy it to {self.config_file})\n"
            f"history: {self.root / 'state' / 'ramcleaner' / 'history.json'} "
            "(no usable watch scans from this boot in the last 24 h)\n"
            "notify-send: /usr/bin/notify-send\n"
            "notifications: server running\n"
            "zenity: /usr/bin/zenity\n"
            "timer: ramcleaner-watch.timer active\n"
            "service: ramcleaner-watch.service last run finished\n",
        )
        self.assertEqual(
            self.calls,
            [
                ["/usr/bin/notify-send", "--help"],
                [
                    "busctl", "--user", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
                    "org.freedesktop.DBus", "NameHasOwner", "s", "org.freedesktop.Notifications",
                ],
                [
                    "busctl", "--user", "--auto-start=no", "call",
                    "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications", "GetCapabilities",
                ],
                ["systemctl", "--user", "show-environment"],
                [
                    "systemctl", "--user", "show", "ramcleaner-watch.service",
                    "-p", "ActiveState", "-p", "Result",
                    "-p", "ExecMainStatus", "-p", "ExecMainExitTimestamp",
                    "-p", "ExecMainStartTimestampMonotonic", "-p", "WorkingDirectory",
                ],
                ["systemctl", "--user", "is-active", "ramcleaner-watch.timer"],
                ["systemctl", "--user", "is-enabled", "ramcleaner-watch.timer"],
            ],
        )

    def test_warns_when_no_notification_server(self) -> None:
        rc, out = self._check(bus={"NameHasOwner": (0, "b false\n")})
        self.assertEqual(rc, 0)
        self.assertIn(
            "notify-send: /usr/bin/notify-send\n"
            "notifications: no server on the session bus "
            "(warning: watch popups fail until a notification daemon runs)\n",
            out,
        )
        self.assertIn(
            [
                "busctl", "--user", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "ListActivatableNames",
            ],
            self.calls,
        )
        self.assertFalse(any("GetCapabilities" in argv for argv in self.calls))

    def test_activatable_notification_server_is_reported(self) -> None:
        rc, out = self._check(bus={
            "NameHasOwner": (0, "b false\n"),
            "ListActivatableNames": (
                0, 'as 2 "org.freedesktop.DBus" "org.freedesktop.Notifications"\n',
            ),
        })
        self.assertEqual(rc, 0)
        self.assertIn("notifications: server activatable on the session bus\n", out)
        self.assertFalse(any("GetCapabilities" in argv for argv in self.calls))

    def test_notification_server_without_actions_warns(self) -> None:
        rc, out = self._check(bus={"GetCapabilities": (0, 'as 2 "body" "persistence"\n')})
        self.assertEqual(rc, 0)
        self.assertIn(
            "notifications: server running (warning: no actions capability; popups show no "
            "Stop, Later, Hide... or Details... buttons, and closing one hides the finding "
            "for ignore_for_hours)\n",
            out,
        )

    def test_busctl_missing_prints_no_notifications_line(self) -> None:
        for missing, expected_rc in ((("busctl",), 0), (("notify-send",), 1)):
            with self.subTest(missing=missing):
                self.calls.clear()
                rc, out = self._check(missing=missing)
                self.assertEqual(rc, expected_rc)
                self.assertNotIn("notifications:", out)
                self.assertFalse(any(argv[0] == "busctl" for argv in self.calls))

    def test_failed_bus_probe_prints_no_notifications_line(self) -> None:
        for bus in (
            {"NameHasOwner": (1, "")},
            {"NameHasOwner": (0, "garbage\n")},
            {"NameHasOwner": (0, "b false\n"), "ListActivatableNames": (1, "")},
            {"GetCapabilities": (1, "")},
            {"GetCapabilities": (0, "s actions\n")},
        ):
            with self.subTest(bus=bus):
                rc, out = self._check(bus=bus)
                self.assertEqual(rc, 0)
                self.assertNotIn("notifications:", out)

    def test_unreadable_config_is_an_error(self) -> None:
        stderr = io.StringIO()
        with patch("ramcleaner.cli.load_config", side_effect=PermissionError("unreadable")):
            with (
                patch("ramcleaner.cli.scan_processes") as scan,
                redirect_stderr(stderr),
                self.assertRaises(SystemExit) as error,
            ):
                main(["report", "--interval", "0"])
            self.assertEqual(error.exception.code, 2)
            self.assertIn("unreadable", stderr.getvalue())
            scan.assert_not_called()
            rc, out = self._check()
        self.assertEqual(rc, 1)
        self.assertIn("config: error: unreadable\n", out)

    def test_dangling_config_is_reported_before_scanning(self) -> None:
        self.config_file.parent.mkdir(parents=True)
        self.config_file.symlink_to("missing.toml")

        rc, out = self._check()
        self.assertEqual(rc, 1)
        self.assertIn("config: error:", out)
        self.assertIn(str(self.config_file), out)

        with (
            patch("ramcleaner.cli.scan_processes") as scan,
            redirect_stderr(io.StringIO()) as stderr,
            self.assertRaises(SystemExit) as error,
        ):
            main(["report", "--interval", "0"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn(str(self.config_file), stderr.getvalue())
        scan.assert_not_called()

        self.config_file.unlink()
        self.assertEqual(load_config(), Config())

    def test_dangling_config_directory_fails_before_scan(self) -> None:
        config_dir = self.config_file.parent
        target = self.root / "dotfiles"
        config_dir.parent.mkdir()
        config_dir.symlink_to(target, target_is_directory=True)

        rc, out = self._check()
        self.assertEqual(rc, 1)
        self.assertIn("config: error:", out)
        self.assertIn(str(self.config_file), out)

        with (
            fixture_user(),
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("ramcleaner.cli._scan_and_detect") as scan,
            patch("ramcleaner.cli.run_watch") as watch,
        ):
            for command in ("report", "clean", "watch"):
                with self.subTest(command=command), redirect_stderr(io.StringIO()) as stderr:
                    with self.assertRaises(SystemExit) as error:
                        main([command])
                    self.assertEqual(error.exception.code, 2)
                    self.assertIn(str(self.config_file), stderr.getvalue())
        scan.assert_not_called()
        watch.assert_not_called()

        target.mkdir()
        self.assertEqual(load_config(), Config())

    def test_timer_probe_failure_only_warns(self) -> None:
        for timer in (OSError("unavailable"), subprocess.TimeoutExpired("systemctl", 5)):
            with self.subTest(timer=timer):
                rc, out = self._check(timer=timer)
                self.assertEqual(rc, 0)
                self.assertIn("timer: unknown (warning: systemctl failed: ", out)
                self.assertIn("service: ramcleaner-watch.service last run finished\n", out)

    def test_timer_enabled_and_disabled(self) -> None:
        for timer_enabled, expected in (
            (
                "disabled",
                (
                    "timer: ramcleaner-watch.timer active, disabled "
                    "(warning: not started at next login; run systemctl --user enable "
                    "ramcleaner-watch.timer)\n"
                ),
            ),
            ("enabled", "timer: ramcleaner-watch.timer active\n"),
            (OSError("unavailable"), "timer: ramcleaner-watch.timer active\n"),
            (subprocess.TimeoutExpired("systemctl", 5), "timer: ramcleaner-watch.timer active\n"),
        ):
            with self.subTest(timer_enabled=timer_enabled):
                rc, out = self._check(timer_enabled=timer_enabled)
                self.assertEqual(rc, 0)
                self.assertIn(expected, out)
                if timer_enabled == "disabled":
                    self.assertIn("warning: not started at next login", out)
                else:
                    self.assertNotIn("warning: not started at next login", out)

        rc, out = self._check(enabled="disabled")
        self.assertEqual(rc, 0)
        self.assertIn(
            "timer: ramcleaner-watch.timer active, disabled "
            "(warning: not started at next login; run systemctl --user enable ramcleaner-watch.timer)\n",
            out,
        )

    TIMER_LOAD_STATE_PROBE = (
        "systemctl", "--user", "show", "ramcleaner-watch.timer", "-p", "LoadState", "--value",
    )

    def test_inactive_timer_names_enable_command(self) -> None:
        rc, out = self._check(timer="inactive")
        self.assertEqual(rc, 0)
        self.assertIn(
            "timer: ramcleaner-watch.timer inactive (warning: watch does not run periodically; "
            "run systemctl --user enable --now ramcleaner-watch.timer)\n",
            out,
        )
        self.assertIn(list(self.TIMER_LOAD_STATE_PROBE), self.calls)
        self.assertNotIn(["systemctl", "--user", "is-enabled", "ramcleaner-watch.timer"], self.calls)

        for failure in (
            OSError("unavailable"),
            subprocess.TimeoutExpired("systemctl", 5),
            (1, "loaded\n"),
        ):
            with self.subTest(failure=failure):
                rc, out = self._check(timer="inactive", timer_load_state=failure)
                self.assertEqual(rc, 0)
                self.assertIn(
                    "timer: ramcleaner-watch.timer inactive "
                    "(warning: watch does not run periodically)\n",
                    out,
                )

        self.calls.clear()
        rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertNotIn(list(self.TIMER_LOAD_STATE_PROBE), self.calls)

    def test_missing_timer_unit_names_search_path(self) -> None:
        rc, out = self._check(timer="inactive", timer_load_state="not-found")
        self.assertEqual(rc, 0)
        self.assertIn(
            "timer: ramcleaner-watch.timer not found (warning: install the units into a "
            "systemd user unit directory with USERUNITDIR=..., then run "
            "systemctl --user daemon-reload)\n",
            out,
        )
        self.assertNotIn("enable --now", out)
        self.assertIn(list(self.TIMER_LOAD_STATE_PROBE), self.calls)

    def test_service_reply_missing_one_field_is_unknown(self) -> None:
        for key in ("ActiveState", "Result", "ExecMainStatus", "ExecMainExitTimestamp"):
            with self.subTest(key=key):
                lines = [
                    line for line in SERVICE_FINISHED.splitlines()
                    if not line.startswith(f"{key}=")
                ]
                rc, out = self._check(service="\n".join(lines) + "\n")
                self.assertEqual(rc, 0)
                self.assertIn(
                    "service: unknown (warning: unparsable systemctl show output)\n", out,
                )
                self.assertNotIn("last run finished", out)

    def test_service_probe_oserror_only_warns(self) -> None:
        for missing, expected_rc in (((), 0), (("notify-send",), 1)):
            with self.subTest(missing=missing):
                rc, out = self._check(missing=missing, service=OSError("unavailable"))
                self.assertEqual(rc, expected_rc)
                self.assertIn("service: unknown (warning: systemctl failed: unavailable)", out)

    def test_display_in_systemd_environment_prints_no_warning(self) -> None:
        for environment in ("DISPLAY=:0\n", "PATH=/usr/bin\nWAYLAND_DISPLAY=wayland-0\n"):
            with self.subTest(environment=environment):
                rc, out = self._check(environment=environment)
                self.assertEqual(rc, 0)
                self.assertNotIn("display:", out)

    def test_missing_display_only_warns(self) -> None:
        for missing, expected_rc, environment in (
            ((), 0, "PATH=/usr/bin\n"),
            (("notify-send",), 1, "PATH=/usr/bin\n"),
            ((), 0, "DISPLAY=\nWAYLAND_DISPLAY=\n"),
        ):
            with self.subTest(missing=missing, environment=environment):
                rc, out = self._check(missing=missing, environment=environment)
                self.assertEqual(rc, expected_rc)
                self.assertIn(
                    "display: none in the systemd user session (warning: Hide... "
                    "falls back to the dismissal duration and Details... is "
                    "unavailable for timer runs; import DISPLAY or WAYLAND_DISPLAY "
                    "with systemctl --user import-environment)\n",
                    out,
                )

    def test_failed_systemd_environment_prints_no_display_line(self) -> None:
        for environment, environment_rc in (
            ("", 1),
            (OSError("unavailable"), 0),
            (subprocess.TimeoutExpired("systemctl", 5), 0),
        ):
            with self.subTest(environment=environment, environment_rc=environment_rc):
                rc, out = self._check(
                    environment=environment, environment_rc=environment_rc
                )
                self.assertEqual(rc, 0)
                self.assertNotIn("display:", out)

    def _session_warning(self, name: str, shell: Path, timer: Path) -> str:
        return (
            f"session: {name} differs (shell {shell}, timer {timer}) (warning: the "
            "timer uses the other path; set it in ~/.config/environment.d/ or run "
            f"systemctl --user import-environment {name})\n"
        )

    def test_session_state_dir_mismatch_warns_once(self) -> None:
        environment = f"DISPLAY=:0\nXDG_CONFIG_HOME={self.root / 'config'}\n"
        rc, out = self._check(environment=environment)
        self.assertEqual(rc, 0)
        warning = self._session_warning(
            "XDG_STATE_HOME",
            self.root / "state" / "ramcleaner",
            Path.home() / ".local" / "state" / "ramcleaner",
        )
        self.assertIn(warning, out)
        self.assertEqual(out.count("session: "), 1)
        self.assertLess(out.index(warning), out.index("timer: "))

    def test_session_config_dir_mismatch_names_both_paths(self) -> None:
        environment = (
            "DISPLAY=:0\n"
            f"XDG_CONFIG_HOME={self.root / 'elsewhere'}\n"
            f"XDG_STATE_HOME={self.root / 'state'}\n"
        )
        rc, out = self._check(environment=environment)
        self.assertEqual(rc, 0)
        self.assertIn(
            self._session_warning(
                "XDG_CONFIG_HOME",
                self.root / "config" / "ramcleaner",
                self.root / "elsewhere" / "ramcleaner",
            ),
            out,
        )
        self.assertEqual(out.count("session: "), 1)

    def test_session_matching_paths_print_no_warning(self) -> None:
        home = Path.home()
        unset = {"XDG_CONFIG_HOME": "", "XDG_STATE_HOME": ""}
        config_line = f"XDG_CONFIG_HOME={self.root / 'config'}\n"
        cases = (
            ({}, f"{config_line[:-1]}/\nXDG_STATE_HOME={self.root / 'state'}\n"),
            (unset, "PATH=/usr/bin\n"),
            (unset, "XDG_CONFIG_HOME=\nXDG_STATE_HOME=\n"),
            (
                unset,
                (
                    f"XDG_CONFIG_HOME={home / '.config'}\n"
                    f"XDG_STATE_HOME={home / '.local' / 'state'}\n"
                ),
            ),
            (
                {"XDG_STATE_HOME": str(self.root / "my state")},
                f"{config_line}XDG_STATE_HOME=$'{self.root / 'my state'}'\n",
            ),
            (
                {"XDG_STATE_HOME": str(self.root / "tab\tstate")},
                f"{config_line}XDG_STATE_HOME=$'{self.root}/tab\\tstate'\n",
            ),
        )
        for shell, environment in cases:
            with self.subTest(shell=shell, environment=environment):
                with patch.dict(os.environ, shell):
                    rc, out = self._check(environment="DISPLAY=:0\n" + environment)
                self.assertEqual(rc, 0)
                self.assertNotIn("session:", out)

    def test_relative_xdg_bases_use_home_defaults(self) -> None:
        home = Path.home()
        config = home / ".config" / "ramcleaner" / "config.toml"
        history = home / ".local" / "state" / "ramcleaner" / "history.json"
        config.parent.mkdir(parents=True)
        config.write_text("min_clones = 7\n", encoding="utf-8")
        shell = {"XDG_CONFIG_HOME": "config", "XDG_STATE_HOME": "state"}
        session = "XDG_CONFIG_HOME=timer-config\nXDG_STATE_HOME=timer-state\n"
        for cwd in (self.root, home):
            with self.subTest(cwd=cwd), chdir(cwd), patch.dict(os.environ, shell):
                rc, out = self._check(environment=session)
                self.assertEqual(rc, 0)
                self.assertIn(f"config: {config} (found)\n", out)
                self.assertIn("config:   min_clones = 7\n", out)
                self.assertIn(
                    f"history: {history} (no usable watch scans from this boot in the last 24 h)\n",
                    out,
                )
                self.assertNotIn("session:", out)

        rc, out = self._check(environment=session)
        self.assertEqual(rc, 0)
        for name, shell_dir, timer_dir in (
            ("XDG_CONFIG_HOME", self.config_file.parent, config.parent),
            ("XDG_STATE_HOME", self.root / "state" / "ramcleaner", history.parent),
        ):
            self.assertIn(self._session_warning(name, shell_dir, timer_dir), out)

    def test_timer_paths_use_manager_home_and_service_cwd(self) -> None:
        shell_home = Path.home()
        manager_home = self.root / "manager home"
        workdir = self.root / "service:workdir"
        for directory, name in ((manager_home, "stop"), (workdir, "helper")):
            executable = directory / "bin" / name
            executable.parent.mkdir(parents=True)
            executable.touch(mode=0o755)
        config = manager_home / ".config/ramcleaner/config.toml"
        config.parent.mkdir(parents=True)
        config.write_text(
            'stop_rules = [["app", "./bin/stop"], ["other", "helper"]]\n', encoding="utf-8"
        )

        session = f"HOME=$'{manager_home}'\nXDG_STATE_HOME=relative\nPATH=bin\n"
        shell = {"XDG_CONFIG_HOME": "", "XDG_STATE_HOME": ""}
        for working_directory, shell_cwd, found, missing in (
            ("", workdir, "./bin/stop", "helper"),
            (str(workdir), manager_home, "helper", "./bin/stop"),
        ):
            with (
                self.subTest(working_directory=working_directory),
                chdir(shell_cwd),
                patch.dict(os.environ, shell),
            ):
                rc, out = self._check(
                    environment=session,
                    service=f"{SERVICE_FINISHED}WorkingDirectory={working_directory}\n",
                    session_which=shutil.which,
                )
                self.assertEqual(rc, 0)
                for name, subdir in (
                    ("XDG_CONFIG_HOME", ".config/ramcleaner"),
                    ("XDG_STATE_HOME", ".local/state/ramcleaner"),
                ):
                    warning = self._session_warning(name, shell_home / subdir, manager_home / subdir)
                    self.assertIn(warning, out)
                self.assertNotIn(f"session: {found} not found", out)
                self.assertIn(f"session: {missing} not found", out)

    def test_timer_diagnostics_use_manager_config(self) -> None:
        timer_config_home = self.root / "timer-config"
        timer_file = timer_config_home / "ramcleaner" / "config.toml"
        for path, command, minutes in (
            (self.config_file, "shellctl", 1),
            (timer_file, "timerctl", 30),
        ):
            path.parent.mkdir(parents=True)
            path.write_text(
                f'stop_rules = [["app", "{command}"]]\nask_timeout_minutes = {minutes}\n',
                encoding="utf-8",
            )

        with patch("ramcleaner.cli.load_config", wraps=load_config) as load:
            rc, out = self._check(
                environment=(
                    f"DISPLAY=:0\nPATH=/usr/bin\nXDG_CONFIG_HOME={timer_config_home}\n"
                    f"XDG_STATE_HOME={self.root / 'state'}\n"
                ),
                session_missing=("timerctl",),
                service=_service_show(
                    active="activating", exited="", started_monotonic=1_000_000_000
                ),
                monotonic=lambda: 1900.0,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(load.call_count, 2)
        self.assertIn(
            f"config: {self.config_file} (found)\n"
            "config:   ask_timeout_minutes = 1\n"
            "config:   stop_rules = (('app', 'shellctl'),)\n",
            out,
        )
        self.assertIn(
            self._session_warning("XDG_CONFIG_HOME", self.config_file.parent, timer_file.parent),
            out,
        )
        self.assertIn(("timerctl", "/usr/bin"), self.which_calls)
        self.assertNotIn(("shellctl", "/usr/bin"), self.which_calls)
        self.assertIn("session: timerctl not found on the systemd user session PATH ", out)
        self.assertIn("service: ramcleaner-watch.service running for 15 min\n", out)

    def test_session_mismatch_escapes_paths(self) -> None:
        environment = (
            f"XDG_CONFIG_HOME={self.root / 'config'}\n"
            "XDG_STATE_HOME=$'/bad\\x1bstate'\n"
        )
        rc, out = self._check(environment=environment)
        self.assertEqual(rc, 0)
        self.assertIn("timer /bad\\x1bstate/ramcleaner)", out)
        self.assertNotIn("\x1b", out)
        self.assertEqual(out.count("session: "), 1)

    def test_session_mismatch_reported_without_zenity(self) -> None:
        rc, out = self._check(missing=("zenity",), environment="PATH=/usr/bin\n")
        self.assertEqual(rc, 0)
        self.assertNotIn("display:", out)
        self.assertEqual(out.count("session: "), 2)
        self.assertIn("session: XDG_CONFIG_HOME differs (", out)
        self.assertIn("session: XDG_STATE_HOME differs (", out)

    def test_failed_systemd_environment_prints_no_session_line(self) -> None:
        for environment, environment_rc in (
            ("PATH=/usr/bin\n", 1),
            (OSError("unavailable"), 0),
            (subprocess.TimeoutExpired("systemctl", 5), 0),
        ):
            with self.subTest(environment=environment, environment_rc=environment_rc):
                rc, out = self._check(
                    environment=environment, environment_rc=environment_rc
                )
                self.assertEqual(rc, 0)
                self.assertNotIn("session:", out)

    def test_service_states_only_warn(self) -> None:
        for service, line in (
            (
                _service_show(active="activating", exited=""),
                "service: ramcleaner-watch.service running\n",
            ),
            (
                _service_show(active="activating", exited="", started_monotonic="unparsable"),
                "service: ramcleaner-watch.service running\n",
            ),
            (
                _service_show(exited=""),
                "service: ramcleaner-watch.service not run yet\n",
            ),
            (
                _service_show(result="exit-code", status="2"),
                (
                    "service: ramcleaner-watch.service last run ended with status 2 "
                    "(Result=exit-code) (warning: see journalctl --user -u "
                    "ramcleaner-watch.service)\n"
                ),
            ),
            (
                _service_show(active="failed", result="resources", status="0", exited=""),
                (
                    "service: ramcleaner-watch.service last run ended with status 0 "
                    "(Result=resources) (warning: see journalctl --user -u "
                    "ramcleaner-watch.service)\n"
                ),
            ),
            (
                "garbage\n",
                "service: unknown (warning: unparsable systemctl show output)\n",
            ),
            (
                subprocess.TimeoutExpired("systemctl", 5),
                "service: unknown (warning: systemctl failed: ",
            ),
        ):
            with self.subTest(line=line):
                rc, out = self._check(service=service)
                self.assertEqual(rc, 0)
                self.assertIn(line, out)
                self.assertNotIn("last run finished", out)

        rc, out = self._check(service=SERVICE_FINISHED, service_rc=1)
        self.assertEqual(rc, 0)
        self.assertIn("service: unknown (warning: systemctl show exited 1)\n", out)
        self.assertNotIn("last run finished", out)

    def test_check_warns_on_watch_run_past_ask_budget(self) -> None:
        service_text = _service_show(
            active="activating",
            exited="",
            started_monotonic="1000000000",
        )

        def fake_monotonic() -> float:
            # 21 min of runtime exceeds the 10 min notification budget plus the 10 min margin.
            return 2260.0

        def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            self.calls.append(argv)
            if len(argv) > 1 and argv[1] == "--help":
                return subprocess.CompletedProcess(argv, 0, stdout="-A, --action=", stderr="")
            if argv[2] == "show-environment":
                return subprocess.CompletedProcess(argv, 0, stdout="DISPLAY=:0\n", stderr="")
            if argv[2] == "show":
                return subprocess.CompletedProcess(argv, 0, stdout=service_text, stderr="")
            if argv[2] == "is-enabled":
                return subprocess.CompletedProcess(argv, 0, stdout="enabled\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="active\n", stderr="")

        stdout = io.StringIO()
        with redirect_stdout(stdout), patch("ramcleaner.cli.scan_processes") as scan:
            rc = _check_setup(
                run=fake_run,
                which=lambda name, path=None: f"/usr/bin/{name}",
                proc_root=self.proc_root,
                monotonic=fake_monotonic,
            )
        scan.assert_not_called()
        self.assertEqual(rc, 0)
        out = stdout.getvalue()
        self.assertIn(
            "service: ramcleaner-watch.service running for 21 min "
            "(warning: runtime is over 10 min past the notification budget set by "
            "ask_timeout_minutes. An approved stop may still be running and delaying "
            "later timer runs. See journalctl --user -u ramcleaner-watch.service)\n",
            out,
        )

    def test_check_running_within_budget_has_no_warning(self) -> None:
        service_text = _service_show(
            active="activating",
            exited="",
            started_monotonic="1000000000",
        )

        def fake_monotonic() -> float:
            # 15 min of runtime is within the 10 min margin after the notification budget.
            return 1900.0

        def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            self.calls.append(argv)
            if len(argv) > 1 and argv[1] == "--help":
                return subprocess.CompletedProcess(argv, 0, stdout="-A, --action=", stderr="")
            if argv[2] == "show-environment":
                return subprocess.CompletedProcess(argv, 0, stdout="DISPLAY=:0\n", stderr="")
            if argv[2] == "show":
                return subprocess.CompletedProcess(argv, 0, stdout=service_text, stderr="")
            if argv[2] == "is-enabled":
                return subprocess.CompletedProcess(argv, 0, stdout="enabled\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="active\n", stderr="")

        stdout = io.StringIO()
        with redirect_stdout(stdout), patch("ramcleaner.cli.scan_processes") as scan:
            rc = _check_setup(
                run=fake_run,
                which=lambda name, path=None: f"/usr/bin/{name}",
                proc_root=self.proc_root,
                monotonic=fake_monotonic,
            )
        scan.assert_not_called()
        self.assertEqual(rc, 0)
        out = stdout.getvalue()
        self.assertIn("service: ramcleaner-watch.service running for 15 min\n", out)
        self.assertNotIn("notification budget", out)

    def test_missing_notify_send_fails(self) -> None:
        rc, out = self._check(missing=("notify-send",))
        self.assertEqual(rc, 1)
        self.assertIn("notify-send: missing (required", out)

    def test_notify_send_without_action_support_fails(self) -> None:
        rc, out = self._check(notify_help="Usage: notify-send [OPTION...] <SUMMARY> [BODY]")
        self.assertEqual(rc, 1)
        self.assertIn(
            "notify-send: /usr/bin/notify-send (error: no --action support; "
            "watch cannot show Stop, Later, Hide... or Details...)\n",
            out,
        )

    def test_notify_send_with_action_support_succeeds(self) -> None:
        rc, out = self._check(notify_help="-A, --action=ACTIONS")
        self.assertEqual(rc, 0)
        self.assertIn("notify-send: /usr/bin/notify-send\n", out)
        self.assertNotIn("error:", out)
        self.assertNotIn("warning:", out)

    def test_notify_capability_checks_both_paths(self) -> None:
        shell = "/usr/bin/notify-send"
        manager = str(self.root / "bin" / "notify-send")
        rc, out = self._check(
            environment="PATH=/usr/bin\n",
            notify_results={shell: (1, "--action")},
        )
        self.assertEqual(rc, 0)
        self.assertIn(f"notify-send: {shell} (warning: cannot probe --action support)\n", out)
        self.assertEqual([argv[0] for argv in self.calls if argv[1:] == ["--help"]], [shell])

        for status, output, message, expected_rc in (
            (0, "Usage: notify-send", "error: no --action support", 1),
            (1, "--action", "warning: cannot probe --action support", 0),
        ):
            with self.subTest(manager_status=status):
                self.calls.clear()
                rc, out = self._check(
                    environment="PATH=bin\n",
                    service=f"{SERVICE_FINISHED}WorkingDirectory={self.root}\n",
                    notify_results={manager: (status, output)},
                )
                self.assertEqual(rc, expected_rc)
                self.assertIn(f"notify-send: {shell}\n", out)
                self.assertIn(f"session: notify-send: {manager} ({message}", out)
                self.assertEqual(
                    [argv[0] for argv in self.calls if argv[1:] == ["--help"]], [shell, manager],
                )

    def test_docs_describe_session_notify_send_probe(self) -> None:
        docs_dir = Path(__file__).resolve().parents[1] / "docs"
        reference = (docs_dir / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("### `ramcleaner check`")
        section = " ".join(
            reference[start:reference.index("### `ramcleaner completion`", start)].split()
        )
        self.assertIn("- `session: notify-send: <path>` when", section)
        for line in (
            (
                "`session: notify-send: <path> (warning: cannot probe --action support)` for an "
                "OSError, ValueError, 5-second timeout, or a nonzero exit"
            ),
            (
                "`session: notify-send: <path> (error: no --action support; watch cannot show "
                "Stop, Later, Hide... or Details...)`"
            ),
            "`notify-send: <path> (warning: cannot probe --action support)` without",
        ):
            self.assertIn(line, section)
        self.assertIn("5-second timeout, or a nonzero exit while running `--help`", section)
        self.assertIn(
            "the systemd user session's different `notify-send` lacks `--action` support",
            section,
        )

    def test_notify_send_probe_failure_only_warns(self) -> None:
        for probe_error in (
            OSError("unavailable"),
            ValueError("probe failed"),
            subprocess.TimeoutExpired(["/usr/bin/notify-send", "--help"], 5),
        ):
            with self.subTest(probe_error=probe_error):
                rc, out = self._check(notify_help=probe_error)
                self.assertEqual(rc, 0)
                self.assertIn(
                    "notify-send: /usr/bin/notify-send (warning: cannot probe --action support)\n",
                    out,
                )

    def test_missing_zenity_or_inactive_timer_only_warns(self) -> None:
        for missing, timer, phrase in (
            (("zenity",), "active", "zenity: missing (warning"),
            ((), "inactive", "timer: ramcleaner-watch.timer inactive (warning"),
            (("systemctl",), "active", "timer: systemctl missing (warning"),
        ):
            with self.subTest(phrase=phrase):
                self.calls.clear()
                rc, out = self._check(missing=missing, timer=timer)
                self.assertEqual(rc, 0)
                self.assertIn(phrase, out)
                probe = ["systemctl", "--user", "show-environment"]
                if "systemctl" in missing:
                    self.assertNotIn(probe, self.calls)
                else:
                    self.assertIn(probe, self.calls)

    def test_missing_dialog_names_installed_alternative(self) -> None:
        plain = (
            "missing (warning: Hide... falls back to the dismissal duration, "
            "Details... is unavailable"
        )
        self.config_file.parent.mkdir(parents=True)
        config_str = str(self.config_file)

        with self.subTest("zenity missing, kdialog present"):
            rc, out = self._check(missing=("zenity",))
            self.assertEqual(rc, 0)
            self.assertIn(
                f'zenity: {plain}; kdialog found: set dialog = "kdialog" at the top of '
                f"{config_str}, above any [table] header)\n",
                out,
            )

        with self.subTest("kdialog configured and missing, zenity present"):
            self.config_file.write_text('dialog = "kdialog"\n', encoding="utf-8")
            rc, out = self._check(missing=("kdialog",))
            self.assertEqual(rc, 0)
            self.assertIn(
                f'kdialog: {plain}; zenity found: set dialog = "zenity" at the top of '
                f"{config_str}, above any [table] header)\n",
                out,
            )

        with self.subTest("invalid config keeps the plain line"):
            self.config_file.write_text("dialog = \n", encoding="utf-8")
            rc, out = self._check(missing=("zenity",))
            self.assertEqual(rc, 1)
            self.assertIn("config: error: ", out)
            self.assertIn(f"zenity: {plain})\n", out)
            self.assertNotIn("found:", out)

        with self.subTest("both missing"):
            self.config_file.unlink()
            rc, out = self._check(missing=("zenity", "kdialog"))
            self.assertEqual(rc, 0)
            self.assertIn(f"zenity: {plain})\n", out)
            self.assertNotIn("found:", out)

    def test_found_config_and_invalid_config(self) -> None:
        self.config_file.parent.mkdir(parents=True)
        self.config_file.write_text("min_clones = 3\n", encoding="utf-8")
        rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertIn(f"config: {self.config_file} (found)\n", out)

        self.config_file.write_text("bogus = 1\n", encoding="utf-8")
        rc, out = self._check()
        self.assertEqual(rc, 1)
        self.assertIn("config: error: Unknown configuration key: bogus\n", out)

    def test_main_dispatches_check(self) -> None:
        with patch("ramcleaner.cli._check_setup", return_value=1) as check:
            self.assertEqual(main(["check"]), 1)
        check.assert_called_once_with(notify=False)
        with patch("ramcleaner.cli._check_setup", return_value=0) as check:
            self.assertEqual(main(["check", "--notify"]), 0)
        check.assert_called_once_with(notify=True)

    def test_systemctl_value_error_and_replace_errors_handled(self) -> None:
        seen_kwargs: list[dict[str, object]] = []

        def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            seen_kwargs.append(kwargs)
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = _check_setup(
                run=fake_run, which=lambda name: f"/usr/bin/{name}", proc_root=self.proc_root
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen_kwargs), 5)
        self.assertTrue(all(kw.get("errors") == "replace" for kw in seen_kwargs))
        out = stdout.getvalue()
        self.assertIn("notify-send:", out)
        self.assertIn("timer:", out)
        self.assertIn("service:", out)

    def test_session_path_missing_stop_rule_executable_warns(self) -> None:
        self.config_file.parent.mkdir(parents=True)
        self.config_file.write_text(
            'stop_rules = [["app", "codex app-server daemon stop"]]\n',
            encoding="utf-8",
        )
        rc, out = self._check(
            missing=("codex",),
            environment=f"DISPLAY=:0\nPATH=/usr/bin\nXDG_CONFIG_HOME={self.root / 'config'}\n",
        )
        self.assertEqual(rc, 0)
        self.assertIn(
            "session: codex not found on the systemd user session PATH "
            "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
            out,
        )
        self.assertLess(out.index("session: codex"), out.index("timer: "))

    def test_session_path_checks_owner_stop_rule_executables(self) -> None:
        self.config_file.parent.mkdir(parents=True)
        self.config_file.write_text(
            'stop_rules = [["app", "/usr/bin/codex app-server daemon stop"]]\n'
            'owner_stop_rules = [\n'
            '  ["indexer.service", "systemctl --user stop indexer.service"],\n'
            '  ["org.example.App", "flatpak kill org.example.App"],\n'
            ']\n',
            encoding="utf-8",
        )
        rc, out = self._check(
            session_missing=("flatpak",),
            environment=f"DISPLAY=:0\nPATH=/opt/session\nXDG_CONFIG_HOME={self.root / 'config'}\n",
        )
        self.assertEqual(rc, 0)
        self.assertIn(("/usr/bin/codex", "/opt/session"), self.which_calls)
        self.assertIn(("systemctl", "/opt/session"), self.which_calls)
        self.assertIn(("flatpak", "/opt/session"), self.which_calls)
        self.assertIn(
            "session: flatpak not found on the systemd user session PATH "
            "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
            out,
        )
        self.assertNotIn("session: systemctl not found", out)

    def test_session_path_absolute_command_found_prints_nothing(self) -> None:
        self.config_file.parent.mkdir(parents=True)
        self.config_file.write_text(
            'stop_rules = [["app", "/usr/bin/codex app-server daemon stop"]]\n',
            encoding="utf-8",
        )
        rc, out = self._check(
            environment=f"DISPLAY=:0\nPATH=/usr/bin\nXDG_CONFIG_HOME={self.root / 'config'}\n",
        )
        self.assertEqual(rc, 0)
        self.assertIn(("/usr/bin/codex", "/usr/bin"), self.which_calls)
        self.assertNotIn("not found on the systemd user session PATH", out)

    def test_session_path_missing_notifier_warns(self) -> None:
        rc, out = self._check(
            missing=("session:notify-send",),
            environment="DISPLAY=:0\nPATH=/usr/bin\n",
        )
        self.assertEqual(rc, 0)
        self.assertIn(
            "session: notify-send not found on the systemd user session PATH "
            "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
            out,
        )

    def test_session_path_lookup_distinguishes_shell_path(self) -> None:
        environment = f"DISPLAY=:0\nPATH=/opt/session\nXDG_CONFIG_HOME={self.root / 'config'}\n"
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(
            'stop_rules = [["app", "codex app-server daemon stop"]]\n',
            encoding="utf-8",
        )
        rc, out = self._check(
            session_missing=("codex",),
            environment=environment,
        )
        self.assertEqual(rc, 0)
        self.assertIn(
            "session: codex not found on the systemd user session PATH "
            "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
            out,
        )
        self.assertIn(("codex", "/opt/session"), self.which_calls)

        with self.subTest("zenity missing only on the session PATH"):
            self.which_calls.clear()
            self.config_file.unlink(missing_ok=True)
            rc, out = self._check(
                session_missing=("zenity",),
                environment=environment,
            )
            self.assertEqual(rc, 0)
            self.assertIn("zenity: /usr/bin/zenity\n", out)
            self.assertIn(
                "session: zenity not found on the systemd user session PATH "
                "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
                out,
            )
            self.assertIn(("zenity", "/opt/session"), self.which_calls)

        with self.subTest("notify-send missing on the shell PATH with a session PATH present"):
            self.which_calls.clear()
            self.config_file.unlink(missing_ok=True)
            rc, out = self._check(
                missing=("notify-send",),
                environment=environment,
            )
            self.assertEqual(rc, 1)
            self.assertIn(
                "notify-send: missing (required: watch cannot show notifications)\n",
                out,
            )
            self.assertNotIn("session: notify-send", out)
            self.assertNotIn(("notify-send", "/opt/session"), self.which_calls)

        with self.subTest("invalid config with a session PATH"):
            self.which_calls.clear()
            self.config_file.write_text(
                'stop_rules = [["app", "codex app-server daemon stop"]]\nbogus = 1\n',
                encoding="utf-8",
            )
            rc, out = self._check(
                session_missing=("codex",),
                environment=environment,
            )
            self.assertEqual(rc, 1)
            self.assertIn("config: error: Unknown configuration key: bogus\n", out)
            self.assertNotIn("session: codex", out)
            self.assertNotIn("not found on the systemd user session PATH", out)
            self.assertNotIn(("codex", "/opt/session"), self.which_calls)

    def test_kdialog_config_checks_shell_display_and_session_path(self) -> None:
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text('dialog = "kdialog"\n', encoding="utf-8")
        session_env = (
            f"DISPLAY=:0\nPATH=/opt/session\n"
            f"XDG_CONFIG_HOME={self.root / 'config'}\n"
            f"XDG_STATE_HOME={self.root / 'state'}\n"
        )

        with self.subTest("kdialog present even without zenity"):
            self.which_calls.clear()
            rc, out = self._check(missing=("zenity",), environment=session_env)
            self.assertEqual(rc, 0)
            self.assertIn("config:   dialog = 'kdialog'\n", out)
            self.assertIn("kdialog: /usr/bin/kdialog\n", out)
            self.assertNotIn("zenity:", out)
            self.assertNotIn(("zenity", None), self.which_calls)
            self.assertIn(("kdialog", "/opt/session"), self.which_calls)
            self.assertNotIn(("zenity", "/opt/session"), self.which_calls)

        with self.subTest("kdialog missing on shell PATH only warns and skips display warning"):
            self.which_calls.clear()
            rc, out = self._check(
                missing=("kdialog", "zenity"),
                environment=(
                    f"PATH=/opt/session\n"
                    f"XDG_CONFIG_HOME={self.root / 'config'}\n"
                    f"XDG_STATE_HOME={self.root / 'state'}\n"
                ),
            )
            self.assertEqual(rc, 0)
            self.assertIn(
                "kdialog: missing (warning: Hide... falls back to the dismissal duration, "
                "Details... is unavailable)\n",
                out,
            )
            self.assertNotIn("display:", out)
            self.assertNotIn("session: kdialog", out)

        with self.subTest("kdialog present without display in systemd session warns"):
            self.which_calls.clear()
            rc, out = self._check(
                environment=(
                    f"PATH=/opt/session\n"
                    f"XDG_CONFIG_HOME={self.root / 'config'}\n"
                    f"XDG_STATE_HOME={self.root / 'state'}\n"
                ),
            )
            self.assertEqual(rc, 0)
            self.assertIn("kdialog: /usr/bin/kdialog\n", out)
            self.assertIn("display: none in the systemd user session (warning:", out)

        with self.subTest("kdialog missing only on systemd session PATH warns"):
            self.which_calls.clear()
            rc, out = self._check(session_missing=("kdialog",), environment=session_env)
            self.assertEqual(rc, 0)
            self.assertIn("kdialog: /usr/bin/kdialog\n", out)
            self.assertIn(
                "session: kdialog not found on the systemd user session PATH "
                "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
                out,
            )
            self.assertIn(("kdialog", "/opt/session"), self.which_calls)

        with self.subTest("separate timer config selects kdialog on session PATH"):
            self.which_calls.clear()
            self.config_file.unlink(missing_ok=True)
            timer_config_home = self.root / "timer-config"
            timer_file = timer_config_home / "ramcleaner" / "config.toml"
            timer_file.parent.mkdir(parents=True, exist_ok=True)
            timer_file.write_text('dialog = "kdialog"\n', encoding="utf-8")
            rc, out = self._check(
                missing=("zenity",),
                session_missing=("kdialog",),
                environment=(
                    f"DISPLAY=:0\nPATH=/opt/session\n"
                    f"XDG_CONFIG_HOME={timer_config_home}\n"
                    f"XDG_STATE_HOME={self.root / 'state'}\n"
                ),
            )
            self.assertEqual(rc, 0)
            self.assertIn("zenity: missing (warning:", out)
            self.assertIn(
                "session: kdialog not found on the systemd user session PATH "
                "(warning: set PATH in ~/.config/environment.d/ or use an absolute path)\n",
                out,
            )
            self.assertIn(("kdialog", "/opt/session"), self.which_calls)
            self.assertNotIn(("zenity", "/opt/session"), self.which_calls)

        with self.subTest("invalid dialog config falls back to checking zenity"):
            self.which_calls.clear()
            self.config_file.write_text('dialog = "yad"\n', encoding="utf-8")
            rc, out = self._check(environment=session_env)
            self.assertEqual(rc, 1)
            self.assertIn("config: error:", out)
            self.assertIn("zenity: /usr/bin/zenity\n", out)
            self.assertIn(("zenity", None), self.which_calls)
            self.assertNotIn(("kdialog", None), self.which_calls)


class CheckConfigValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.proc_root, _ = build_tree(self.root, [])
        self.config_file = self.root / "config" / "ramcleaner" / "config.toml"
        environment = patch.dict(os.environ, {
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
        })
        environment.start()
        self.addCleanup(environment.stop)

    def _check(self, config: str | None) -> tuple[int, list[str], str]:
        if config is not None:
            self.config_file.parent.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text(config, encoding="utf-8")

        def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            raise OSError("stubbed")

        def which(name: str, path: str | None = None) -> str | None:
            return f"/usr/bin/{name}"

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = _check_setup(run=run, which=which, proc_root=self.proc_root)
        out = stdout.getvalue()
        values = [
            line
            for line in out.splitlines()
            if line.startswith("config:   ") and " = " in line
        ]
        return rc, values, out

    def test_overridden_values_printed_in_field_order(self) -> None:
        rc, values, out = self._check(
            'stop_rules = [["app", "codex app-server daemon stop"]]\n'
            "min_clones = 6\n"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(values, [
            "config:   min_clones = 6",
            "config:   stop_rules = (('app', 'codex app-server daemon stop'),)",
        ])
        lines = out.splitlines()
        self.assertEqual(lines[0], f"config: {self.config_file} (found)")
        self.assertEqual(lines[1:3], values)

    def test_missing_and_default_only_configs_print_no_values(self) -> None:
        rc, values, missing_out = self._check(None)
        self.assertEqual(rc, 0)
        self.assertEqual(values, [])
        self.assertIn("(not found, using defaults)\n", missing_out)

        rc, values, default_out = self._check(
            "min_clones = 4\nprotected = []\nother_users_notify = true\n"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(values, [])
        example = Path(cli_module.__file__).resolve().parents[1] / "config.example.toml"
        hint = f"config:   start from {example} (copy it to {self.config_file})\n"
        self.assertEqual(
            default_out.replace("(found)\n", f"(not found, using defaults)\n{hint}"),
            missing_out,
        )

    def test_invalid_config_prints_no_values(self) -> None:
        rc, values, out = self._check("min_clones = 6\nbogus = 1\n")
        self.assertEqual(rc, 1)
        self.assertEqual(values, [])
        self.assertIn("config: error: Unknown configuration key: bogus\n", out)

    def test_control_character_in_stop_rule_command_is_escaped(self) -> None:
        rc, values, out = self._check('stop_rules = [["app", "stop\\u001b[2Jit"]]\n')
        self.assertEqual(rc, 0)
        self.assertNotIn("\x1b", out)
        self.assertEqual(values, ["config:   stop_rules = (('app', 'stop\\x1b[2Jit'),)"])


class CheckHistoryTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_dir = self.root / "state" / "ramcleaner"
        self.history_file = self.state_dir / "history.json"
        self.boot_id = "boot-fixture-1234"
        self.proc_root, self.cgroup_root = build_tree(
            self.root, [], boot_id=self.boot_id
        )
        environment = patch.dict(os.environ, {
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
        })
        environment.start()
        self.addCleanup(environment.stop)

    def _check(self) -> tuple[int, str]:
        def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            if len(argv) > 1 and argv[1] == "--help":
                return subprocess.CompletedProcess(argv, 0, stdout="-A, --action=\n", stderr="")
            if argv[2] == "show-environment":
                return subprocess.CompletedProcess(argv, 0, stdout="DISPLAY=:0\n", stderr="")
            if argv[2] == "is-active":
                return subprocess.CompletedProcess(argv, 0, stdout="active\n", stderr="")
            if argv[2] == "is-enabled":
                return subprocess.CompletedProcess(argv, 0, stdout="enabled\n", stderr="")
            if argv[2] == "show":
                return subprocess.CompletedProcess(argv, 0, stdout=SERVICE_FINISHED, stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        def which(name: str, path: str | None = None) -> str | None:
            return f"/usr/bin/{name}"

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = _check_setup(run=run, which=which, proc_root=self.proc_root)
        return rc, stdout.getvalue()

    def test_missing_history_file(self) -> None:
        self.assertFalse(self.history_file.exists())
        rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertIn(
            f"history: {self.history_file} (no usable watch scans from this boot in the last 24 h)\n",
            out,
        )

    def test_two_same_boot_entries(self) -> None:
        now = time.time()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.history_file.write_text(json.dumps([
            {"time": now - 600, "procs": {}, "zombies": [], "boot_id": self.boot_id},
            {"time": now - 300, "procs": {}, "zombies": [], "boot_id": self.boot_id},
        ]), encoding="utf-8")
        iso = datetime.fromtimestamp(now - 300).isoformat(timespec="seconds")
        with patch("ramcleaner.cli.GROWTH_MIN_RECORDED_SCANS", 6):
            rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertIn(
            f"history: 2 watch scans in the last 24 h, last at {iso}; growth checks need 4 more\n",
            out,
        )

    def test_two_same_boot_entries_default_threshold(self) -> None:
        now = time.time()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.history_file.write_text(json.dumps([
            {"time": now - 600, "procs": {}, "zombies": [], "boot_id": self.boot_id},
            {"time": now - 300, "procs": {}, "zombies": [], "boot_id": self.boot_id},
        ]), encoding="utf-8")
        iso = datetime.fromtimestamp(now - 300).isoformat(timespec="seconds")
        rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertIn(
            f"history: 2 watch scans in the last 24 h, last at {iso}; growth checks need 2 more\n",
            out,
        )

    def test_six_same_boot_entries(self) -> None:
        now = time.time()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        entries = [
            {"time": now - (600 - i * 60), "procs": {}, "zombies": [], "boot_id": self.boot_id}
            for i in range(6)
        ]
        self.history_file.write_text(json.dumps(entries), encoding="utf-8")
        last_stamp = max(e["time"] for e in entries)
        iso = datetime.fromtimestamp(last_stamp).isoformat(timespec="seconds")
        rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertIn(
            f"history: 6 watch scans in the last 24 h, last at {iso}\n",
            out,
        )
        self.assertNotIn("; growth checks need", out)

    def test_older_boot_or_out_of_window_entries_not_counted(self) -> None:
        config_file = self.root / "config" / "ramcleaner" / "config.toml"
        config_file.parent.mkdir(parents=True)
        config_file.write_text("history_hours = 2\n", encoding="utf-8")
        now = time.time()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.history_file.write_text(json.dumps([
            {"time": now - 300, "procs": {}, "zombies": [], "boot_id": "other-boot-uuid"},
            {"time": now - 3 * 3600, "procs": {}, "zombies": [], "boot_id": self.boot_id},
            {"time": now + 3600, "procs": {}, "zombies": [], "boot_id": self.boot_id},
        ]), encoding="utf-8")
        rc, out = self._check()
        self.assertEqual(rc, 0)
        self.assertIn(
            f"history: {self.history_file} (no usable watch scans from this boot in the last 2 h)\n",
            out,
        )
        self.assertNotIn("no watch scans recorded yet", out)


class DetailsStopMethodTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config_file = self.root / "config" / "ramcleaner" / "config.toml"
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
                    "ppid": 1,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                }
                for pid in range(10, 15)
            ],
        )

    def _write_config(self, text: str) -> None:
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(text, encoding="utf-8")

    def _run_report(self, *extra: str) -> str:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            patch("ramcleaner.actions.subprocess.run") as mock_run,
            patch("ramcleaner.actions.signal.pidfd_send_signal") as mock_signal,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "report",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--interval",
                    "0",
                    *extra,
                ]
            )
        self.assertEqual(rc, 0)
        mock_stop.assert_not_called()
        mock_run.assert_not_called()
        mock_signal.assert_not_called()
        return stdout.getvalue()

    def _run_clean_details(self, *extra: str) -> str:
        stdout = io.StringIO()
        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["d", "n"]),
            patch("ramcleaner.cli.stop_finding") as mock_stop,
            patch("ramcleaner.actions.subprocess.run") as mock_run,
            patch("ramcleaner.actions.signal.pidfd_send_signal") as mock_signal,
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main(
                [
                    "clean",
                    "--proc-root",
                    str(self.proc_root),
                    "--cgroup-root",
                    str(self.cgroup_root),
                    "--interval",
                    "0",
                    *extra,
                ]
            )
        self.assertEqual(rc, 0)
        mock_stop.assert_not_called()
        mock_run.assert_not_called()
        mock_signal.assert_not_called()
        return stdout.getvalue()

    def test_matching_stop_rule_prints_rule_command(self) -> None:
        self._write_config(
            "stop_rules = [\n"
            '  ["nonmatching", "systemctl --user stop wrong.service"],\n'
            '  ["/usr/bin/bun /opt/context-mode/start\\\\.mjs", "systemctl --user stop codex.service"],\n'
            "]\n"
        )
        report_out = self._run_report("--details")
        self.assertIn("  stop: rule systemctl --user stop codex.service\n", report_out)
        self.assertNotIn("  stop: SIGTERM", report_out)
        report_lines = report_out.splitlines()
        last_proc = report_lines.index("  14  300 MiB  /usr/bin/bun /opt/context-mode/start.mjs")
        self.assertEqual(
            report_lines[last_proc + 1],
            "  stop: rule systemctl --user stop codex.service",
        )
        self.assertEqual(
            report_lines[last_proc + 2],
            "  key: idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs',))",
        )

        clean_out = self._run_clean_details()
        self.assertIn("  stop: rule systemctl --user stop codex.service\n", clean_out)
        self.assertIn(
            "  key: idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs',))\n",
            clean_out,
        )
        self.assertNotIn("  stop: SIGTERM", clean_out)

        clean_force_out = self._run_clean_details("--force")
        self.assertIn("  stop: rule systemctl --user stop codex.service\n", clean_force_out)
        self.assertIn(
            "  key: idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs',))\n",
            clean_force_out,
        )
        self.assertNotIn("SIGKILL", clean_force_out)

    def test_nonmatching_stop_rule_prints_sigterm(self) -> None:
        self._write_config(
            'stop_rules = [["nonmatching", "systemctl --user stop other.service"]]\n'
        )
        report_out = self._run_report("--details")
        self.assertIn("  stop: SIGTERM\n", report_out)
        self.assertNotIn("  stop: rule", report_out)

        clean_out = self._run_clean_details()
        self.assertIn("  stop: SIGTERM\n", clean_out)
        self.assertNotIn("SIGKILL", clean_out)

        clean_force_out = self._run_clean_details("--force")
        self.assertIn("  stop: SIGTERM, then SIGKILL\n", clean_force_out)

    def test_stop_rule_command_with_control_characters_is_escaped(self) -> None:
        self._write_config(
            'stop_rules = [["start\\\\.mjs", "stopper --tag=\\u001b[2J\\u009b"]]\n'
        )
        for output in (self._run_report("--details"), self._run_clean_details()):
            self.assertIn(r"  stop: rule stopper --tag=\x1b[2J\x9b" + "\n", output)
            self.assertNotIn("\x1b", output)
            self.assertNotIn("\x9b", output)

    def test_without_details_no_stop_line_appears(self) -> None:
        self.assertNotIn("stop:", self._run_report())
        self.assertNotIn("key:", self._run_report())
        self._write_config(
            'stop_rules = [["start\\\\.mjs", "systemctl --user stop codex.service"]]\n'
        )
        self.assertNotIn("stop:", self._run_report())
        self.assertNotIn("key:", self._run_report())

    def test_other_user_rows_print_no_stop_line(self) -> None:
        other_uid = 0 if os.getuid() != 0 else 65534
        proc_root, cgroup_root = build_tree(
            self.root / "other",
            [
                {
                    "pid": 50,
                    "ppid": 1,
                    "comm": "postgres",
                    "cmdline": ("/usr/bin/postgres", "-D", "/var/lib/postgres/data"),
                    "uid": other_uid,
                    "rss_kb": 600 * 1024,
                    "cgroup": "/system.slice/postgres.service",
                },
            ],
        )
        self._write_config(
            'stop_rules = [["postgres", "systemctl stop postgres.service"]]\n'
        )
        stdout = io.StringIO()
        with (
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
            patch(
                "ramcleaner.watch.pwd.getpwuid",
                return_value=SimpleNamespace(pw_name="postgres"),
            ),
        ):
            rc = main(
                [
                    "report",
                    "--details",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--interval",
                    "0",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("Other users (information only):\n", stdout.getvalue())
        self.assertNotIn("stop:", stdout.getvalue())

        other_finding = detect_module.Finding(
            key="other-user:/system.slice/postgres.service",
            rule="other-user",
            owner_label="postgres.service",
            pids=(50,),
            rss_kb=600 * 1024,
            swap_kb=0,
            reason="held by postgres; information only, not stopped",
            procs=tuple(scan_processes(proc_root, all_users=True)[1].values()),
        )
        direct_out = io.StringIO()
        with redirect_stdout(direct_out):
            cli_module._print_finding_procs(
                other_finding,
                cli_module.Config(
                    stop_rules=(("postgres", "systemctl stop postgres.service"),)
                ),
            )
        self.assertEqual(direct_out.getvalue(), "")

    def test_report_rule_idle_clones_drops_zombie_line(self) -> None:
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
        proc_root, cgroup_root = build_tree(self.root, procs)
        history = self.root / "history.json"
        history.write_text(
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
        stdout_unfiltered = io.StringIO()
        with redirect_stdout(stdout_unfiltered), redirect_stderr(io.StringIO()):
            rc = main(
                [
                    "report",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("idle-clones", stdout_unfiltered.getvalue())
        self.assertIn("zombie ", stdout_unfiltered.getvalue())

        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main(
                [
                    "report",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--history-file",
                    str(history),
                    "--rule",
                    "idle-clones",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("idle-clones", stdout.getvalue())
        self.assertNotIn("zombie ", stdout.getvalue())

    def test_report_exit_findings(self) -> None:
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
        proc_root, cgroup_root = build_tree(self.root, procs)
        state_dir = self.root / "state-exit-findings"
        state_dir.mkdir()
        history = state_dir / "history.json"
        ignored_path = state_dir / "ignored.json"

        # Without the flag, the idle-clones finding exits 0.
        stdout_plain = io.StringIO()
        with redirect_stdout(stdout_plain), redirect_stderr(io.StringIO()):
            rc_plain = main(
                [
                    "report",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc_plain, 0)
        self.assertIn("Findings:\n", stdout_plain.getvalue())
        self.assertIn("idle-clones", stdout_plain.getvalue())

        # With the flag, an idle-clones finding exits 3 with unchanged stdout.
        stdout_flag = io.StringIO()
        with redirect_stdout(stdout_flag), redirect_stderr(io.StringIO()):
            rc_flag = main(
                [
                    "report",
                    "--exit-findings",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc_flag, 3)
        self.assertEqual(stdout_flag.getvalue(), stdout_plain.getvalue())

        # The same finding hidden in ignored.json exits 0.
        job = detect_module.job_key(
            "idle-clones", scan_processes(proc_root=proc_root)[10]
        )
        now = time.time()
        ignored_path.write_text(
            json.dumps({job: now + 3600}),
            encoding="utf-8",
        )
        stdout_hidden = io.StringIO()
        with redirect_stdout(stdout_hidden), redirect_stderr(io.StringIO()):
            rc_hidden = main(
                [
                    "report",
                    "--exit-findings",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc_hidden, 0)
        self.assertIn("hidden by watch until", stdout_hidden.getvalue())

        # --rule zombie with only an idle-clones finding exits 0.
        ignored_path.unlink()
        stdout_rule = io.StringIO()
        with redirect_stdout(stdout_rule), redirect_stderr(io.StringIO()):
            rc_rule = main(
                [
                    "report",
                    "--exit-findings",
                    "--rule",
                    "zombie",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root),
                    "--cgroup-root",
                    str(cgroup_root),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc_rule, 0)
        self.assertIn("Findings: none", stdout_rule.getvalue())

        # No findings exits 0.
        proc_root_empty, cgroup_root_empty = build_tree(
            self.root / "empty",
            [
                {
                    "pid": 20,
                    "ppid": 1,
                    "comm": "daemon",
                    "cmdline": ("daemon",),
                    "rss_kb": 1000,
                    "start_ticks": 50,
                }
            ],
        )
        stdout_empty = io.StringIO()
        with redirect_stdout(stdout_empty), redirect_stderr(io.StringIO()):
            rc_empty = main(
                [
                    "report",
                    "--exit-findings",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root_empty),
                    "--cgroup-root",
                    str(cgroup_root_empty),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc_empty, 0)
        self.assertIn("Findings: none", stdout_empty.getvalue())

        # Other-user rows never count.
        service_uid = 0 if os.getuid() != 0 else 65534
        proc_root_other, cgroup_root_other = build_tree(
            self.root / "other",
            [
                {
                    "pid": 20,
                    "ppid": 1,
                    "comm": "daemon",
                    "uid": service_uid,
                    "cgroup": "/system.slice/postgres.service",
                    "rss_kb": 600 * 1024,
                }
            ],
        )
        stdout_other = io.StringIO()
        with redirect_stdout(stdout_other), redirect_stderr(io.StringIO()):
            rc_other = main(
                [
                    "report",
                    "--exit-findings",
                    "--interval",
                    "0",
                    "--proc-root",
                    str(proc_root_other),
                    "--cgroup-root",
                    str(cgroup_root_other),
                    "--history-file",
                    str(history),
                ]
            )
        self.assertEqual(rc_other, 0)
        self.assertIn("Other users (information only):", stdout_other.getvalue())
        self.assertIn("Findings: none", stdout_other.getvalue())


class ProtectSnippetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config_file = self.root / "config" / "ramcleaner" / "config.toml"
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

    def _idle_tree(self, name: str, comm: str, cmdline: tuple[str, ...]) -> tuple[Path, Path]:
        return build_tree(
            self.root / name,
            [
                {
                    "pid": pid,
                    "ppid": 1,
                    "comm": comm,
                    "cmdline": cmdline,
                    "rss_kb": 300 * 1024,
                    "start_ticks": 100,
                }
                for pid in range(10, 15)
            ],
        )

    def _report(self, proc_root: Path, cgroup_root: Path, *extra: str) -> str:
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main(["report", "--proc-root", str(proc_root), "--cgroup-root",
                       str(cgroup_root), "--interval", "0", *extra])
        self.assertEqual(rc, 0)
        return stdout.getvalue()

    @staticmethod
    def _protect_lines(output: str) -> list[str]:
        return [line for line in output.splitlines() if line.startswith("  protect: ")]

    def test_details_prints_protect_line_for_idle_clones_and_growth(self) -> None:
        proc_root, cgroup_root = self._idle_tree(
            "idle", "bun", ("/usr/bin/bun", "/opt/context-mode/start.mjs", ""),
        )
        self.assertEqual(self._protect_lines(self._report(proc_root, cgroup_root)), [])
        detailed = self._report(proc_root, cgroup_root, "--details").splitlines()
        key_at = detailed.index(
            "  key: idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs', ''))",
        )
        self.assertEqual(
            detailed[key_at + 1],
            '  protect: protected_commands = [["/usr/bin/bun", "/opt/context-mode/start.mjs"]]',
        )
        self.assertEqual(len(self._protect_lines("\n".join(detailed))), 1)

        growth_root, growth_cg = build_tree(
            self.root / "growth",
            [{"pid": 20, "comm": "grower", "cmdline": ("/usr/bin/grower", "--serve"),
              "rss_kb": 548 * 1024, "swap_kb": 64 * 1024, "start_ticks": 100}],
        )
        now = 1_700_000_000
        history = self.root / "growth-history.json"
        history.write_text(json.dumps([
            {"time": now - 400 + index * 100, "procs": {"20:100": size * 1024},
             "exe_ids": {"20:100": exe_id(growth_root, 20)},
             "zombies": [], "boot_id": "boot-fixture"}
            for index, size in enumerate((100, 200, 300, 612))
        ]), encoding="utf-8")
        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
        ):
            growth_out = self._report(
                growth_root, growth_cg, "--details", "--history-file", str(history),
            ).splitlines()
        key_at = growth_out.index("  key: growth:('/usr/bin/grower', ('--serve',))")
        self.assertEqual(
            growth_out[key_at + 1],
            '  protect: protected_commands = [["/usr/bin/grower", "--serve"]]',
        )

    def test_pasted_snippet_loads_and_protects_the_command(self) -> None:
        cmdline = ("/opt/t\u00f6ol/run", 'say "hi"', "C:\\path", "ctl\x01\x7fend", "\u015fen", "emoji\U0001f600", "")
        proc_root, cgroup_root = self._idle_tree("tricky", "run", cmdline)
        output = self._report(proc_root, cgroup_root, "--details")
        lines = self._protect_lines(output)
        self.assertEqual(len(lines), 1)
        snippet = lines[0].removeprefix("  protect: ")
        self.assertTrue(snippet.isascii())
        self.assertTrue(snippet.isprintable())
        self.assertEqual(
            tomllib.loads(snippet),
            {"protected_commands": [list(cmdline[:-1])]},
        )

        procs = list(scan_processes(proc_root).values())
        self.assertFalse(any(is_protected(proc, load_config(self.config_file)) for proc in procs))
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(snippet + "\n", encoding="utf-8")
        config = load_config(self.config_file)
        self.assertEqual(config.protected_commands, (cmdline[:-1],))
        self.assertTrue(procs)
        self.assertTrue(all(is_protected(proc, config) for proc in procs))
        self.assertIn("Findings: none", self._report(proc_root, cgroup_root, "--details"))

    def test_blank_argv_falls_back_to_protected_comm(self) -> None:
        for name, cmdline in (("empty", ()), ("blank", ("   ", "--worker"))):
            with self.subTest(name):
                proc_root, cgroup_root = self._idle_tree(name, "worker", cmdline)
                lines = self._protect_lines(self._report(proc_root, cgroup_root, "--details"))
                self.assertEqual(lines, ['  protect: protected = ["worker"]'])
                snippet = lines[0].removeprefix("  protect: ")
                self.assertEqual(tomllib.loads(snippet), {"protected": ["worker"]})

    def _write_config(self, text: str) -> None:
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(text, encoding="utf-8")

    def test_protect_line_merges_existing_protected_commands(self) -> None:
        proc_root, cgroup_root = self._idle_tree(
            "merge", "bun", ("/usr/bin/bun", "/opt/context-mode/start.mjs", ""),
        )
        self._write_config('protected_commands = [["/usr/bin/other", "--x"]]\n')
        merged = (
            'protected_commands = [["/usr/bin/other", "--x"], '
            '["/usr/bin/bun", "/opt/context-mode/start.mjs"]]'
            "  # replaces the protected_commands line in config.toml"
        )
        lines = self._protect_lines(self._report(proc_root, cgroup_root, "--details"))
        self.assertEqual(lines, [f"  protect: {merged}"])
        payload = json.loads(self._report(proc_root, cgroup_root, "--json"))
        self.assertEqual([item["protect"] for item in payload["findings"]], [merged])

        self._write_config(merged + "\n")
        config = load_config(self.config_file)
        self.assertEqual(
            config.protected_commands,
            (("/usr/bin/other", "--x"), ("/usr/bin/bun", "/opt/context-mode/start.mjs")),
        )
        procs = list(scan_processes(proc_root).values())
        self.assertTrue(procs)
        self.assertTrue(all(is_protected(proc, config) for proc in procs))
        self.assertIn("Findings: none", self._report(proc_root, cgroup_root, "--details"))

    def test_protect_comm_fallback_merges_existing_protected(self) -> None:
        proc_root, cgroup_root = self._idle_tree("merge-comm", "worker", ())
        self._write_config('protected = ["keep"]\n')
        merged = (
            'protected = ["keep", "worker"]'
            "  # replaces the protected line in config.toml"
        )
        lines = self._protect_lines(self._report(proc_root, cgroup_root, "--details"))
        self.assertEqual(lines, [f"  protect: {merged}"])
        payload = json.loads(self._report(proc_root, cgroup_root, "--json"))
        self.assertEqual([item["protect"] for item in payload["findings"]], [merged])

        self._write_config(merged + "\n")
        config = load_config(self.config_file)
        self.assertEqual(config.protected, ("keep", "worker"))
        self.assertIn("Findings: none", self._report(proc_root, cgroup_root, "--details"))


class GrowthLimitSnippetTest(unittest.TestCase):
    setUp = ProtectSnippetTest.setUp
    _idle_tree = ProtectSnippetTest._idle_tree
    _report = ProtectSnippetTest._report
    _write_config = ProtectSnippetTest._write_config

    NOW = 1_700_000_000
    LINE = 'growth_limits = [{command = ["/usr/bin/grower", "--serve"], min_growth_mb = 1024}]'

    def _growth_report(
        self, name: str, sizes_mb: tuple[int, ...], *extra: str,
    ) -> str:
        # Recorded samples sizes_mb[:-1] are followed by a live size of sizes_mb[-1] MiB.
        live_mb = sizes_mb[-1]
        root, cgroup_root = build_tree(
            self.root / name,
            [{"pid": 20, "comm": "grower", "cmdline": ("/usr/bin/grower", "--serve"),
              "rss_kb": (live_mb - 64) * 1024, "swap_kb": 64 * 1024, "start_ticks": 100},
             {"pid": 30, "ppid": 31, "state": "Z", "start_ticks": 100},
             {"pid": 31, "comm": "daemon", "rss_kb": 1000, "start_ticks": 100}],
        )
        recorded = sizes_mb[:-1]
        history = self.root / f"{name}-history.json"
        history.write_text(json.dumps([
            {"time": self.NOW - 100 * (len(recorded) - index), "procs": {"20:100": size * 1024},
             "exe_ids": {"20:100": exe_id(root, 20)},
             "zombies": ["30:100"], "zombie_parents": {"30:100": "31:100"},
             "boot_id": "boot-fixture"}
            for index, size in enumerate(recorded)
        ]), encoding="utf-8")
        with (
            patch("ramcleaner.detect.time.time", return_value=self.NOW),
            patch("ramcleaner.cli.time.time", return_value=self.NOW),
        ):
            return self._report(root, cgroup_root, "--history-file", str(history), *extra)

    @staticmethod
    def _limit_lines(output: str) -> list[str]:
        return [line for line in output.splitlines() if line.startswith("  limit: ")]

    def test_details_prints_growth_limit_line(self) -> None:
        output = self._growth_report("growth", (100, 200, 300, 612, 612), "--details")
        lines = output.splitlines()
        protect_at = lines.index('  protect: protected_commands = [["/usr/bin/grower", "--serve"]]')
        self.assertEqual(lines[protect_at + 1], f"  limit: {self.LINE}")
        self.assertIn("Parent 31 (daemon) does not reap zombie 30", output)
        self.assertEqual(self._limit_lines(output), [f"  limit: {self.LINE}"])
        payload = json.loads(
            self._growth_report("growth-json", (100, 200, 300, 612, 612), "--json"),
        )
        self.assertEqual(
            {item["rule"]: item["limit"] for item in payload["findings"]},
            {"growth": self.LINE, "zombie": None},
        )

        proc_root, cgroup_root = self._idle_tree(
            "idle", "bun", ("/usr/bin/bun", "/opt/context-mode/start.mjs", ""),
        )
        idle = self._report(proc_root, cgroup_root, "--details")
        self.assertIn("idle copies of bun", idle)
        self.assertEqual(self._limit_lines(idle), [f"  limit: {IdleGroupLimitSnippetTest.LINE}"])

    def test_pasted_growth_limit_silences_then_flags_faster_growth(self) -> None:
        sizes = (100, 200, 300, 612, 612)
        self.assertEqual(
            self._limit_lines(self._growth_report("before", sizes, "--details")),
            [f"  limit: {self.LINE}"],
        )
        self._write_config(self.LINE + "\n")
        config = load_config(self.config_file)
        self.assertEqual(config.growth_limits, ((("/usr/bin/grower", "--serve"), 1024),))

        after = self._growth_report("after", sizes, "--details")
        self.assertNotIn("grew by", after)
        self.assertIn("does not reap zombie 30", after)

        faster = self._growth_report("faster", (100, 400, 800, 1200, 1212), "--details")
        self.assertIn("RAM + swap grew by 1.1 GiB", faster)
        self.assertEqual(
            self._limit_lines(faster),
            [
                (
                    '  limit: growth_limits = [{command = ["/usr/bin/grower", "--serve"], '
                    "min_growth_mb = 2200}]  # replaces the growth_limits line in config.toml"
                ),
            ],
        )

    def test_growth_limit_merges_existing_entries_first(self) -> None:
        sizes = (100, 200, 300, 612, 612)
        self._write_config('growth_limits = [{command = ["/usr/bin/grower"], min_growth_mb = 100}]\n')
        merged = (
            'growth_limits = [{command = ["/usr/bin/grower", "--serve"], min_growth_mb = 1024}, '
            '{command = ["/usr/bin/grower"], min_growth_mb = 100}]'
            "  # replaces the growth_limits line in config.toml"
        )
        self.assertEqual(
            self._limit_lines(self._growth_report("broad", sizes, "--details")),
            [f"  limit: {merged}"],
        )
        self._write_config(merged + "\n")
        config = load_config(self.config_file)
        self.assertEqual(
            config.growth_limits,
            ((("/usr/bin/grower", "--serve"), 1024), (("/usr/bin/grower",), 100)),
        )
        self.assertNotIn("grew by", self._growth_report("merged", sizes, "--details"))

        # An existing entry with the same prefix is replaced, not repeated.
        self._write_config(
            'growth_limits = [{command = ["/usr/bin/grower", "--serve"], min_growth_mb = 10}, '
            '{command = ["/usr/bin/grower"], min_growth_mb = 100}]\n'
        )
        self.assertEqual(
            self._limit_lines(self._growth_report("same", sizes, "--details")),
            [f"  limit: {merged}"],
        )


class IdleGroupLimitSnippetTest(unittest.TestCase):
    setUp = ProtectSnippetTest.setUp
    _idle_tree = ProtectSnippetTest._idle_tree
    _report = ProtectSnippetTest._report
    _write_config = ProtectSnippetTest._write_config

    CMDLINE = ("/usr/bin/bun", "/opt/context-mode/start.mjs", "")
    # Five 300 MiB copies make a 1500 MiB group; the line allows twice that.
    LINE = (
        'idle_group_limits = [{command = ["/usr/bin/bun", "/opt/context-mode/start.mjs"], '
        "min_group_mb = 3000}]"
    )

    @staticmethod
    def _limit_lines(output: str) -> list[str]:
        return [line for line in output.splitlines() if line.startswith("  limit: ")]

    def test_pasted_idle_group_limit_silences_the_group(self) -> None:
        proc_root, cgroup_root = self._idle_tree("idle", "bun", self.CMDLINE)
        output = self._report(proc_root, cgroup_root, "--details")
        self.assertIn("idle copies of bun", output)
        lines = output.splitlines()
        protect_at = lines.index(
            '  protect: protected_commands = [["/usr/bin/bun", "/opt/context-mode/start.mjs"]]',
        )
        self.assertEqual(lines[protect_at + 1], f"  limit: {self.LINE}")
        self.assertEqual(self._limit_lines(output), [f"  limit: {self.LINE}"])
        payload = json.loads(self._report(proc_root, cgroup_root, "--json"))
        self.assertEqual([item["limit"] for item in payload["findings"]], [self.LINE])

        self._write_config(self.LINE + "\n")
        config = load_config(self.config_file)
        self.assertEqual(
            config.idle_group_limits,
            ((("/usr/bin/bun", "/opt/context-mode/start.mjs"), 3000),),
        )
        self.assertNotIn("idle copies of bun", self._report(proc_root, cgroup_root, "--details"))

        # A group of twice the size reaches the pasted limit and is reported again.
        double_root, double_cgroup = build_tree(
            self.root / "double",
            [
                {"pid": pid, "ppid": 1, "comm": "bun", "cmdline": self.CMDLINE,
                 "rss_kb": 300 * 1024, "start_ticks": 100}
                for pid in range(10, 20)
            ],
        )
        self.assertIn("idle copies of bun", self._report(double_root, double_cgroup, "--details"))

        # Configured entries follow the new one, which wins the first-match lookup.
        self._write_config('idle_group_limits = [{command = ["/usr/bin/bun"], min_group_mb = 100}]\n')
        merged = (
            'idle_group_limits = [{command = ["/usr/bin/bun", "/opt/context-mode/start.mjs"], '
            'min_group_mb = 3000}, {command = ["/usr/bin/bun"], min_group_mb = 100}]'
            "  # replaces the idle_group_limits line in config.toml"
        )
        self.assertEqual(
            self._limit_lines(self._report(proc_root, cgroup_root, "--details")),
            [f"  limit: {merged}"],
        )
        self._write_config(merged + "\n")
        self.assertEqual(
            load_config(self.config_file).idle_group_limits,
            ((("/usr/bin/bun", "/opt/context-mode/start.mjs"), 3000), (("/usr/bin/bun",), 100)),
        )
        self.assertNotIn("idle copies of bun", self._report(proc_root, cgroup_root, "--details"))


class CheckExampleConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.proc_root, _ = build_tree(self.root, [])
        self.config_dir = self.root / "config" / "ramcleaner"
        self.config_file = self.config_dir / "config.toml"
        self.example_file = self.root / "share" / "ramcleaner" / "config.example.toml"
        self.example_file.parent.mkdir(parents=True, exist_ok=True)
        self.example_file.write_text("# example config\n", encoding="utf-8")
        environment = patch.dict(os.environ, {
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
        })
        environment.start()
        self.addCleanup(environment.stop)

    def _check(
        self,
        example_paths: list[Path] | None = None,
    ) -> tuple[int, str]:
        def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            # notify-send --help must advertise --action or check fails.
            stdout = "  -A, --action=[NAME=]Text\n" if "--help" in argv else ""
            return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

        def which(name: str, path: str | None = None) -> str | None:
            return f"/usr/bin/{name}"

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = _check_setup(
                run=run,
                which=which,
                proc_root=self.proc_root,
                example_paths=example_paths,
            )
        return rc, stdout.getvalue()

    def test_missing_config_with_existing_example(self) -> None:
        self.assertFalse(self.config_file.exists())
        self.assertTrue(self.example_file.exists())
        rc, out = self._check(example_paths=[self.example_file])
        self.assertEqual(rc, 0)
        hint = (
            f"config:   start from {self.example_file} "
            f"(copy it to {self.config_file})\n"
        )
        self.assertIn(
            f"config: {self.config_file} (not found, using defaults)\n{hint}",
            out,
        )

    def test_missing_config_with_no_example(self) -> None:
        missing_example = self.root / "missing" / "config.example.toml"
        self.assertFalse(self.config_file.exists())
        self.assertFalse(missing_example.exists())
        rc, out = self._check(example_paths=[missing_example])
        self.assertEqual(rc, 0)
        self.assertIn(
            f"config: {self.config_file} (not found, using defaults)\n",
            out,
        )
        self.assertNotIn("start from", out)

    def test_existing_config(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text("# user config\n", encoding="utf-8")
        self.assertTrue(self.config_file.exists())
        rc, out = self._check(example_paths=[self.example_file])
        self.assertEqual(rc, 0)
        self.assertIn(f"config: {self.config_file} (found)\n", out)
        self.assertNotIn("start from", out)

    def test_example_config_candidates_installed_prefix(self) -> None:
        fake_cli = Path("/opt/PREFIX/lib/ramcleaner/ramcleaner/cli.py")
        candidates = _example_config_candidates(fake_cli)
        expected = Path("/opt/PREFIX/share/ramcleaner/config.example.toml")
        self.assertEqual(candidates[0], expected)
        self.assertIn(expected, candidates)
        self.assertEqual(
            candidates,
            [
                expected,
                Path("/opt/PREFIX/lib/ramcleaner/config.example.toml"),
            ],
        )


class OwnerFilterReportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.history = self.root / "state" / "ramcleaner" / "history.json"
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
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_report_owner_filters_and_lists_processes(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        kate_cg = f"{base}/app-org.kde.kate-100.scope"
        firefox_cg = f"{base}/app-org.mozilla.firefox-200.scope"
        ide_cg = f"{base}/app-antigravity\\x2dide@09ea.service"
        raw_bad = "bad\x1b[31m.scope"
        bad_cg = f"/user.slice/user-1000.slice/{raw_bad}"
        postgres_cg = "/batch.slice/postgres.service"
        redis_cg = "/system.slice/redis.service"
        mib = 1024**2

        procs = [
            *(
                {
                    "pid": 100 + idx,
                    "ppid": 1,
                    "comm": "kate-worker",
                    "cmdline": ("/usr/bin/kate-worker", "/opt/kate/run.js"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": kate_cg,
                }
                for idx in range(4)
            ),
            {
                "pid": 200,
                "ppid": 1,
                "comm": "firefox",
                "cmdline": ("/usr/bin/firefox",),
                "rss_kb": 100 * 1024,
                "swap_kb": 0,
                "cgroup": firefox_cg,
            },
            {
                "pid": 310,
                "ppid": 1,
                "comm": "node",
                "cmdline": ("/usr/bin/node", "/opt/app/worker.js", "--tag=ev\x1b[2J\x9b", ""),
                "state": "S",
                "rss_kb": 400 * 1024,
                "swap_kb": 100 * 1024,
                "cgroup": ide_cg,
            },
            {
                "pid": 305,
                "ppid": 1,
                "comm": "helper",
                "cmdline": (),
                "state": "D",
                "rss_kb": 100 * 1024,
                "swap_kb": 400 * 1024,
                "cgroup": ide_cg,
            },
            {
                "pid": 320,
                "ppid": 1,
                "comm": "runner",
                "cmdline": ("   ", "--flag"),
                "state": "R",
                "rss_kb": 50 * 1024,
                "swap_kb": 0,
                "cgroup": ide_cg,
            },
            *(
                {
                    "pid": 401 + idx,
                    "ppid": 1,
                    "comm": "bgworker",
                    "cmdline": ("/usr/bin/bgworker", "--idle"),
                    "state": "S",
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": bad_cg,
                }
                for idx in range(4)
            ),
            {
                "pid": 500,
                "ppid": 1,
                "uid": 0,
                "comm": "postgres",
                "rss_kb": 600 * 1024,
                "swap_kb": 0,
                "cgroup": postgres_cg,
            },
            {
                "pid": 501,
                "ppid": 1,
                "uid": 0,
                "comm": "redis",
                "rss_kb": 700 * 1024,
                "swap_kb": 0,
                "cgroup": redis_cg,
            },
        ]
        proc_root, cgroup_root = build_tree(
            self.root,
            procs,
            cgroups={
                kate_cg: (2 * 1024**3, 0),
                firefox_cg: (1500 * mib, 0),
                ide_cg: (600 * mib, 200 * mib),
                bad_cg: (400 * mib, 0),
            },
        )

        def run(*extra: str) -> str:
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(stdout),
                redirect_stderr(stderr),
                patch("ramcleaner.watch._user_name", return_value="root"),
            ):
                rc = main([
                    "report", "--interval", "0",
                    "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                    *extra,
                ])
            self.assertEqual(rc, 0, stderr.getvalue())
            return stdout.getvalue()

        # Default report and report --details keep existing output without owner cgroup/proc lines.
        plain = run()
        detailed = run("--details")
        for output in (plain, detailed):
            self.assertNotIn("  cgroup:", output)
            self.assertNotIn("  305  100 MiB RAM", output)
            self.assertIn("org.kde.kate", output)
            self.assertIn("org.mozilla.firefox", output)
            self.assertIn("antigravity-ide", output)
            self.assertIn("root  redis.service  700 MiB", output)
            self.assertIn("root  postgres.service  600 MiB", output)
            self.assertIn("idle-clones  org.kde.kate ", output)
            self.assertIn(r"idle-clones  bad\x1b[31m.scope ", output)
        self.assertIn("  key: idle-clones:", detailed)
        self.assertNotIn("antigravity-ide", run("--top", "2"))

        # Match case-insensitively by label or resolved cgroup path, even when ranked beyond --top.
        expected_ide_tail = [
            f"  cgroup: {ide_cg}",
            "  305  100 MiB RAM  400 MiB swap  D  helper",
            r"  310  400 MiB RAM  100 MiB swap  S  /usr/bin/node /opt/app/worker.js --tag=ev\x1b[2J\x9b",
            "  320  50 MiB RAM  0 KiB swap  R  runner --flag",
            "Findings: none",
        ]
        by_label = run("--top", "1", "--owner", "ANTIGRAVITY-IDE")
        by_cgroup = run("--top", "1", "--owner", "09EA")
        self.assertEqual(by_label, by_cgroup)
        self.assertNotIn("\x1b", by_label)
        self.assertNotIn("\x9b", by_label)
        ide_lines = by_label.splitlines()
        self.assertEqual(len(ide_lines), 7)
        self.assertEqual(ide_lines[0], "RAM = anonymous memory, page cache excluded")
        self.assertEqual(
            " ".join(ide_lines[1].split()),
            "antigravity-ide helper (pid 305) 600 MiB RAM 200 MiB swap",
        )
        self.assertEqual(ide_lines[2:], expected_ide_tail)

        # Repeated --owner is OR; escapes cgroup controls; filters other-user rows and findings.
        combined = run("--owner", "09ea", "--owner", "31M.SCOPE", "--owner", "BATCH.SLICE")
        self.assertNotIn("\x1b", combined)
        self.assertNotIn("\x9b", combined)
        combined_lines = combined.splitlines()
        self.assertIn(f"  cgroup: {ide_cg}", combined_lines)
        bad_cg_line = r"  cgroup: /user.slice/user-1000.slice/bad\x1b[31m.scope"
        bad_at = combined_lines.index(bad_cg_line)
        self.assertTrue(combined_lines[bad_at - 1].startswith(r"bad\x1b[31m.scope "))
        self.assertEqual(
            combined_lines[bad_at + 1 : bad_at + 5],
            [
                f"  {pid}  300 MiB RAM  0 KiB swap  S  /usr/bin/bgworker --idle"
                for pid in range(401, 405)
            ],
        )
        self.assertNotIn("org.kde.kate", combined)
        self.assertNotIn("org.mozilla.firefox", combined)
        self.assertIn("Other users (information only):\nroot  postgres.service  600 MiB\n", combined)
        self.assertNotIn("redis.service", combined)
        finding_lines = [line for line in combined_lines if line.startswith("idle-clones ")]
        self.assertEqual(len(finding_lines), 1)
        self.assertTrue(finding_lines[0].startswith(r"idle-clones  bad\x1b[31m.scope "))

    def test_report_owner_rejects_blank_patterns(self) -> None:
        cases = (
            ["report", "--owner", ""],
            ["report", "--owner", "   "],
            ["report", "--owner", "\t\n"],
            ["report", "--owner", "valid", "--owner", "  "],
        )
        for argv in cases:
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with (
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

    def test_report_owner_preserves_nested_cgroup_deductions(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        parent = f"{base}/my\\x2dsvc.service"
        child = f"{parent}/worker.scope"
        mib = 1024**2
        proc_root, cgroup_root = build_tree(
            self.root,
            [
                {
                    "pid": 10,
                    "ppid": 1,
                    "comm": "supervisor",
                    "cmdline": ("/usr/bin/supervisor",),
                    "rss_kb": 10 * 1024,
                    "swap_kb": 0,
                    "cgroup": parent,
                },
                {
                    "pid": 20,
                    "ppid": 10,
                    "comm": "worker",
                    "cmdline": ("/usr/bin/worker", "--pool"),
                    "rss_kb": 20 * 1024,
                    "swap_kb": 0,
                    "cgroup": child,
                },
            ],
            cgroups={
                parent: (1000 * mib, 200 * mib, 80 * mib),
                child: (800 * mib, 150 * mib, 60 * mib),
            },
        )

        # "my-svc" matches parent's decoded label, not child's label or escaped cgroup path.
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            rc = main([
                "report", "--owner", "my-svc", "--interval", "0",
                "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
            ])
        self.assertEqual(rc, 0)
        lines = stdout.getvalue().splitlines()
        self.assertEqual(lines[0], "RAM = anonymous memory, page cache excluded")
        self.assertEqual(
            " ".join(lines[1].split()),
            "my-svc supervisor (pid 10) 200 MiB RAM 50 MiB swap 20 MiB in zswap",
        )
        self.assertEqual(lines[2], f"  cgroup: {parent}")
        self.assertEqual(lines[3], "  10  10 MiB RAM  0 KiB swap  S  /usr/bin/supervisor")
        self.assertEqual(lines[4], "Findings: none")
        self.assertEqual(len(lines), 5)

        child_out = io.StringIO()
        with redirect_stdout(child_out), redirect_stderr(io.StringIO()):
            rc = main([
                "report", "--owner", "worker.scope", "--interval", "0",
                "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
            ])
        self.assertEqual(rc, 0)
        child_lines = child_out.getvalue().splitlines()
        self.assertEqual(
            " ".join(child_lines[1].split()),
            "worker.scope worker (pid 20) 800 MiB RAM 150 MiB swap 60 MiB in zswap",
        )
        self.assertEqual(child_lines[2], f"  cgroup: {child}")
        self.assertEqual(child_lines[3], "  20  20 MiB RAM  0 KiB swap  S  /usr/bin/worker --pool")
        self.assertEqual(child_lines[4], "Findings: none")
        self.assertEqual(len(child_lines), 5)

    def test_report_owner_scopes_exit_findings_and_ignored(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        alpha_cg = f"{base}/app-alpha-111.scope"
        beta_cg = f"{base}/app-beta-222.scope"
        gamma_cg = f"{base}/app-gamma-333.scope"
        procs = [
            *(
                {
                    "pid": 100 + idx,
                    "ppid": 1,
                    "comm": "worker-a",
                    "cmdline": ("/usr/bin/worker-a", "--serve"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": alpha_cg,
                }
                for idx in range(4)
            ),
            *(
                {
                    "pid": 200 + idx,
                    "ppid": 1,
                    "comm": "worker-b",
                    "cmdline": ("/usr/bin/worker-b", "--serve"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": beta_cg,
                }
                for idx in range(4)
            ),
            {
                "pid": 300,
                "ppid": 1,
                "comm": "gamma",
                "cmdline": ("/usr/bin/gamma",),
                "rss_kb": 50 * 1024,
                "swap_kb": 0,
                "cgroup": gamma_cg,
            },
            {
                "pid": 400,
                "ppid": 1,
                "uid": 0,
                "comm": "gammadb",
                "rss_kb": 600 * 1024,
                "swap_kb": 0,
                "cgroup": "/system.slice/gamma-db.service",
            },
        ]
        proc_root, cgroup_root = build_tree(self.root, procs)
        state_dir = self.root / "state-owner-exit"
        state_dir.mkdir()
        history = state_dir / "history.json"
        ignored_path = state_dir / "ignored.json"

        def run(*extra: str) -> tuple[int, str, str]:
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(stdout),
                redirect_stderr(stderr),
                patch("ramcleaner.watch._user_name", return_value="root"),
            ):
                rc = main([
                    "report", "--interval", "0", "--exit-findings",
                    "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                    "--history-file", str(history), *extra,
                ])
            return rc, stdout.getvalue(), stderr.getvalue()

        # Matching owner with an unsuppressed finding exits 3 (both by label and by cgroup id).
        for pattern in ("alpha", "alpha-111"):
            with self.subTest(pattern=pattern):
                rc, out, err = run("--owner", pattern)
                self.assertEqual(rc, 3, err)
                self.assertIn("idle-clones  alpha ", out)
                self.assertNotIn("idle-clones  beta ", out)

        # Matching owner with no findings (even with a matching other-user row) exits 0.
        rc, out, err = run("--owner", "gamma")
        self.assertEqual(rc, 0, err)
        self.assertIn("Other users (information only):\nroot  gamma-db.service  600 MiB\n", out)
        self.assertIn("Findings: none\n", out)

        # Hiding alpha's finding makes --owner alpha exit 0 while --owner beta and combined exit 3.
        alpha_job = detect_module.job_key("idle-clones", scan_processes(proc_root=proc_root)[100])
        ignored_path.write_text(
            json.dumps({alpha_job: time.time() + 3600}),
            encoding="utf-8",
        )
        rc, out, err = run("--owner", "alpha")
        self.assertEqual(rc, 0, err)
        self.assertIn("  hidden by watch until ", out)
        self.assertNotIn("idle-clones  beta ", out)

        rc, out, err = run("--owner", "beta")
        self.assertEqual(rc, 3, err)
        self.assertIn("idle-clones  beta ", out)
        self.assertNotIn("idle-clones  alpha ", out)

        rc, out, err = run("--owner", "alpha", "--owner", "beta")
        self.assertEqual(rc, 3, err)
        self.assertIn("idle-clones  alpha ", out)
        self.assertIn("idle-clones  beta ", out)

        # Filtering happens before ignored.json lookup: corrupt ignored.json fails only when a
        # matched finding needs a suppression check.
        ignored_path.write_text("null", encoding="utf-8")
        rc, out, err = run("--rule", "idle-clones", "--owner", "gamma-333")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("cannot read ignored", err)
        self.assertIn("Findings: none\n", out)

        rc, out, err = run("--rule", "idle-clones", "--owner", "alpha")
        self.assertEqual(rc, 1, err)
        self.assertIn(str(ignored_path), err)


class ReportJsonTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config_file = self.root / "config" / "ramcleaner" / "config.toml"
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
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_report_json_emits_structured_owners_findings_and_history(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        yakuake_cg = f"{base}/app-org.kde.yakuake-100.scope"
        yakuake_tab_cg = f"{yakuake_cg}/tab(101).scope"
        unmeasured_tab_cg = f"{yakuake_cg}/tab(102).scope"
        grower_cg = f"{base}/grower.service"
        mixed_cg = "/user.slice/user-1000.slice/shared.scope"
        daemon_cg = "/user.slice/user-1000.slice/session-1.scope"
        postgres_cg = "/system.slice/postgres.service"
        mib = 1024**2
        now = 1_700_000_000.0
        until = now + 3600.0

        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(
            '[[stop_rules]]\n'
            'pattern = "context-mode"\n'
            'command = "codex app-server daemon stop"\n',
            encoding="utf-8",
        )

        procs = [
            {
                "pid": 100,
                "ppid": 1,
                "comm": "yakuake",
                "cmdline": ("/usr/bin/yakuake",),
                "rss_kb": 50 * 1024,
                "swap_kb": 0,
                "cgroup": yakuake_cg,
            },
            {
                "pid": 102,
                "ppid": 1,
                "comm": "tiny",
                "cmdline": ("/usr/bin/tiny",),
                "rss_kb": 20 * 1024,
                "swap_kb": 10 * 1024,
                "cgroup": unmeasured_tab_cg,
            },
            {
                "pid": 200,
                "ppid": 1,
                "comm": "codex",
                "cmdline": ("codex", "app-server"),
                "rss_kb": 100 * 1024,
                "swap_kb": 20 * 1024,
                "start_ticks": 100,
                "cgroup": yakuake_tab_cg,
            },
            *(
                {
                    "pid": 201 + idx,
                    "ppid": 200,
                    "comm": "bun",
                    "cmdline": ("/usr/bin/bun", "/opt/context-mode/start.mjs", ""),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 50 * 1024,
                    "start_ticks": 100,
                    "cgroup": yakuake_tab_cg,
                }
                for idx in range(4)
            ),
            {
                "pid": 300,
                "ppid": 1,
                "comm": "grower",
                "cmdline": ("/usr/bin/grower", "--serve"),
                "rss_kb": 548 * 1024,
                "swap_kb": 64 * 1024,
                "start_ticks": 100,
                "cgroup": grower_cg,
            },
            {
                "pid": 400,
                "ppid": 1,
                "comm": "daemon",
                "cmdline": (),
                "rss_kb": 10 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": daemon_cg,
            },
            {
                "pid": 401,
                "ppid": 400,
                "state": "Z",
                "comm": "dead",
                "cmdline": (),
                "rss_kb": 0,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": daemon_cg,
            },
            {
                "pid": 500,
                "ppid": 1,
                "comm": "shared-app",
                "cmdline": ("/usr/bin/shared-app",),
                "rss_kb": 80 * 1024,
                "swap_kb": 5 * 1024,
                "cgroup": mixed_cg,
            },
            {
                "pid": 501,
                "ppid": 1,
                "uid": 0,
                "comm": "shared-root",
                "rss_kb": 10 * 1024,
                "swap_kb": 0,
                "cgroup": mixed_cg,
            },
            {
                "pid": 600,
                "ppid": 1,
                "uid": 0,
                "comm": "postgres",
                "rss_kb": 600 * 1024,
                "swap_kb": 50 * 1024,
                "cgroup": postgres_cg,
            },
            {
                "pid": 601,
                "ppid": 1,
                "uid": 65534,
                "comm": "pghelper",
                "rss_kb": 100 * 1024,
                "swap_kb": 0,
                "cgroup": postgres_cg,
            },
        ]
        proc_root, cgroup_root = build_tree(
            self.root / "main",
            procs,
            cgroups={
                yakuake_cg: (1200 * mib, 300 * mib, 100 * mib),
                yakuake_tab_cg: (1000 * mib, 250 * mib, 80 * mib),
                grower_cg: (548 * mib, 64 * mib, 16 * mib),
                mixed_cg: (999 * mib, 0, 0),
                daemon_cg: (10 * mib, 0, 0),
            },
        )
        state_dir = self.root / "state-main"
        state_dir.mkdir()
        history = state_dir / "history.json"
        ignored_path = state_dir / "ignored.json"
        exe_ids = {
            "300:100": exe_id(proc_root, 300),
            "400:100": exe_id(proc_root, 400),
        }
        history_entries = [
            {
                "time": now - (4 - idx) * 100,
                "boot_id": "boot-fixture",
                "procs": {"300:100": size * 1024, "400:100": 10 * 1024},
                "exe_ids": exe_ids,
                "zombies": ["401:100"] if idx == 3 else [],
                "zombie_parents": {"401:100": "400:100"} if idx == 3 else {},
            }
            for idx, size in enumerate((100, 200, 300, 612))
        ]
        history_text = json.dumps(history_entries)
        history.write_text(history_text, encoding="utf-8")

        user_names = {0: "root", 65534: "nobody"}

        def run(
            *extra: str,
            history_file: Path = history,
            p_root: Path = proc_root,
            cg_root: Path = cgroup_root,
        ) -> tuple[int, str, str]:
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch("ramcleaner.detect.time.time", return_value=now),
                patch("ramcleaner.cli.time.time", return_value=now),
                patch(
                    "ramcleaner.watch._user_name",
                    side_effect=lambda uid: user_names.get(uid, str(uid)),
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = main([
                    "report", "--interval", "0",
                    "--proc-root", str(p_root), "--cgroup-root", str(cg_root),
                    "--history-file", str(history_file), *extra,
                ])
            return rc, stdout.getvalue(), stderr.getvalue()

        rc, raw_out, raw_err = run("--json")
        self.assertEqual(rc, 0, raw_err)
        self.assertEqual(raw_err, "")
        self.assertTrue(raw_out.isascii())
        payload = json.loads(raw_out)
        self.assertEqual(list(payload.keys()), ["owners", "other_users", "findings", "history"])

        expected_owners = [
            {
                "label": "org.kde.yakuake tab 101",
                "app": "org.kde.yakuake",
                "unit": None,
                "tab": "101",
                "cgroup": yakuake_tab_cg,
                "held_by": {
                    "pid": 200,
                    "comm": "codex",
                    "command": "codex app-server",
                    "rss_kb": 100 * 1024,
                    "swap_kb": 20 * 1024,
                },
                "ram_bytes": 1000 * mib,
                "swap_bytes": 250 * mib,
                "zswap_bytes": 80 * mib,
                "total_bytes": 1250 * mib,
                "cgroup_measured": True,
                "mixed_users": False,
                "ram_is_upper_bound": False,
            },
            {
                "label": "grower",
                "app": None,
                "unit": "grower",
                "tab": None,
                "cgroup": grower_cg,
                "held_by": {
                    "pid": 300,
                    "comm": "grower",
                    "command": "/usr/bin/grower --serve",
                    "rss_kb": 548 * 1024,
                    "swap_kb": 64 * 1024,
                },
                "ram_bytes": 548 * mib,
                "swap_bytes": 64 * mib,
                "zswap_bytes": 16 * mib,
                "total_bytes": 612 * mib,
                "cgroup_measured": True,
                "mixed_users": False,
                "ram_is_upper_bound": False,
            },
            {
                "label": "org.kde.yakuake",
                "app": "org.kde.yakuake",
                "unit": None,
                "tab": None,
                "cgroup": yakuake_cg,
                "held_by": {
                    "pid": 100,
                    "comm": "yakuake",
                    "command": "/usr/bin/yakuake",
                    "rss_kb": 50 * 1024,
                    "swap_kb": 0,
                },
                "ram_bytes": 200 * mib,
                "swap_bytes": 40 * mib,
                "zswap_bytes": 20 * mib,
                "total_bytes": 240 * mib,
                "cgroup_measured": True,
                "mixed_users": False,
                "ram_is_upper_bound": True,
            },
            {
                "label": "shared.scope",
                "app": None,
                "unit": "shared.scope",
                "tab": None,
                "cgroup": mixed_cg,
                "held_by": {
                    "pid": 500,
                    "comm": "shared-app",
                    "command": "/usr/bin/shared-app",
                    "rss_kb": 80 * 1024,
                    "swap_kb": 5 * 1024,
                },
                "ram_bytes": 80 * mib,
                "swap_bytes": 5 * mib,
                "zswap_bytes": 0,
                "total_bytes": 85 * mib,
                "cgroup_measured": False,
                "mixed_users": True,
                "ram_is_upper_bound": False,
            },
            {
                "label": "org.kde.yakuake tab 102",
                "app": "org.kde.yakuake",
                "unit": None,
                "tab": "102",
                "cgroup": unmeasured_tab_cg,
                "held_by": {
                    "pid": 102,
                    "comm": "tiny",
                    "command": "/usr/bin/tiny",
                    "rss_kb": 20 * 1024,
                    "swap_kb": 10 * 1024,
                },
                "ram_bytes": 20 * mib,
                "swap_bytes": 10 * mib,
                "zswap_bytes": 0,
                "total_bytes": 30 * mib,
                "cgroup_measured": False,
                "mixed_users": False,
                "ram_is_upper_bound": False,
            },
            {
                "label": "session-1.scope",
                "app": None,
                "unit": "session-1.scope",
                "tab": None,
                "cgroup": daemon_cg,
                "held_by": {
                    "pid": 400,
                    "comm": "daemon",
                    "command": "daemon",
                    "rss_kb": 10 * 1024,
                    "swap_kb": 0,
                },
                "ram_bytes": 10 * mib,
                "swap_bytes": 0,
                "zswap_bytes": 0,
                "total_bytes": 10 * mib,
                "cgroup_measured": True,
                "mixed_users": False,
                "ram_is_upper_bound": False,
            },
        ]
        self.assertEqual(payload["owners"], expected_owners)

        expected_other_users = [
            {
                "users": ["root", "nobody"],
                "uids": [0, 65534],
                "label": "postgres.service",
                "cgroup": postgres_cg,
                "total_kb": 750 * 1024,
                "pids": [600, 601],
                "key": f"other-user:{postgres_cg}",
                "hidden_until": None,
            }
        ]
        self.assertEqual(payload["other_users"], expected_other_users)

        idle_ignore_key = "idle-clones:('/usr/bin/bun', ('/opt/context-mode/start.mjs', ''))"
        growth_ignore_key = "growth:('/usr/bin/grower', ('--serve',))"
        zombie_ignore_key = "zombie:('daemon', ())"
        expected_findings = [
            {
                "key": f"idle-clones:{yakuake_tab_cg}:('/usr/bin/bun', ('/opt/context-mode/start.mjs', ''))",
                "ignore_key": idle_ignore_key,
                "rule": "idle-clones",
                "owner_label": "org.kde.yakuake tab 101",
                "pids": [201, 202, 203, 204],
                "unit_peers": [],
                "rss_kb": 1200 * 1024,
                "swap_kb": 200 * 1024,
                "reason": "4 idle copies of bun start.mjs, running for at least 27 h",
                "hidden_until": None,
                "stop": {"method": "rule", "command": "codex app-server daemon stop"},
                "protect": 'protected_commands = [["/usr/bin/bun", "/opt/context-mode/start.mjs"]]',
                "limit": (
                    'idle_group_limits = [{command = ["/usr/bin/bun", "/opt/context-mode/start.mjs"], '
                    "min_group_mb = 2800}]"
                ),
                "procs": [
                    {
                        "pid": 201 + idx,
                        "comm": "bun",
                        "command": "/usr/bin/bun /opt/context-mode/start.mjs",
                        "rss_kb": 300 * 1024,
                        "swap_kb": 50 * 1024,
                    }
                    for idx in range(4)
                ],
                "samples": [],
            },
            {
                "key": "growth:boot-fixture:300:100",
                "ignore_key": growth_ignore_key,
                "rule": "growth",
                "owner_label": "grower",
                "pids": [300],
                "unit_peers": [],
                "rss_kb": 548 * 1024,
                "swap_kb": 64 * 1024,
                "reason": "RAM + swap grew by 512 MiB across 5 scans in 6 min",
                "hidden_until": None,
                "stop": {"method": "sigterm"},
                "protect": 'protected_commands = [["/usr/bin/grower", "--serve"]]',
                "limit": (
                    'growth_limits = [{command = ["/usr/bin/grower", "--serve"], '
                    "min_growth_mb = 1024}]"
                ),
                "procs": [
                    {
                        "pid": 300,
                        "comm": "grower",
                        "command": "/usr/bin/grower --serve",
                        "rss_kb": 548 * 1024,
                        "swap_kb": 64 * 1024,
                    }
                ],
                "samples": [
                    {"time": now - 400, "kb": 100 * 1024},
                    {"time": now - 300, "kb": 200 * 1024},
                    {"time": now - 200, "kb": 300 * 1024},
                    {"time": now - 100, "kb": 612 * 1024},
                    {"time": now, "kb": 612 * 1024},
                ],
            },
            {
                "key": "zombie:boot-fixture:400:100",
                "ignore_key": zombie_ignore_key,
                "rule": "zombie",
                "owner_label": "session-1.scope",
                "pids": [400],
                "unit_peers": [],
                "rss_kb": 10 * 1024,
                "swap_kb": 0,
                "reason": "Parent 400 (daemon) does not reap zombie 401",
                "hidden_until": None,
                "stop": {"method": "sigchld_sigterm"},
                "protect": 'protected = ["daemon"]',
                "limit": None,
                "procs": [
                    {
                        "pid": 400,
                        "comm": "daemon",
                        "command": "daemon",
                        "rss_kb": 10 * 1024,
                        "swap_kb": 0,
                    }
                ],
                "samples": [],
            },
        ]
        self.assertEqual(payload["findings"], expected_findings)
        self.assertEqual(
            payload["history"],
            {"recent_scans": 4, "required_scans": 4, "history_hours": 24},
        )
        self.assertEqual(history.read_text(encoding="utf-8"), history_text)
        self.assertEqual(set(state_dir.iterdir()), {history})

        with self.subTest("details_and_growth_history_are_no_ops"):
            rc_flags, out_flags, err_flags = run("--json", "--details", "--growth-history")
            self.assertEqual(rc_flags, 0, err_flags)
            self.assertEqual(err_flags, "")
            self.assertEqual(out_flags, raw_out)

        with self.subTest("short_history_omits_stderr_note_in_json_only"):
            missing_history = self.root / "state-short" / "history.json"
            rc_text, out_text, err_text = run(history_file=missing_history)
            self.assertEqual(rc_text, 0)
            self.assertIn("Note: 0 of 4 watch scans in the last 24 h;", err_text)
            self.assertTrue(out_text.startswith("RAM = anonymous memory, page cache excluded\n"))
            self.assertIn("Findings:\n", out_text)

            rc_json, out_json, err_json = run("--json", history_file=missing_history)
            self.assertEqual(rc_json, 0)
            self.assertEqual(err_json, "")
            short_data = json.loads(out_json)
            self.assertEqual(
                short_data["history"],
                {"recent_scans": 0, "required_scans": 4, "history_hours": 24},
            )
            self.assertEqual([f["rule"] for f in short_data["findings"]], ["idle-clones"])

        with self.subTest("top_limits_owners_only"):
            rc_top2, out_top2, err_top2 = run("--json", "--top", "2")
            self.assertEqual(rc_top2, 0, err_top2)
            data_top2 = json.loads(out_top2)
            self.assertEqual(data_top2["owners"], expected_owners[:2])
            self.assertEqual(data_top2["other_users"], expected_other_users)
            self.assertEqual(data_top2["findings"], expected_findings)

            rc_top0, out_top0, err_top0 = run("--json", "--top", "0")
            self.assertEqual(rc_top0, 0, err_top0)
            data_top0 = json.loads(out_top0)
            self.assertEqual(data_top0["owners"], [])
            self.assertEqual(data_top0["other_users"], expected_other_users)
            self.assertEqual(data_top0["findings"], expected_findings)

        with self.subTest("rule_filters_findings"):
            with patch("ramcleaner.cli.scan_processes", wraps=scan_processes) as scan:
                rc_rule, out_rule, err_rule = run("--json", "--rule", "growth")
            self.assertEqual(rc_rule, 0, err_rule)
            self.assertEqual(scan.call_count, 1)
            data_rule = json.loads(out_rule)
            self.assertEqual(data_rule["owners"], expected_owners)
            self.assertEqual([f["rule"] for f in data_rule["findings"]], ["growth"])

            rc_two, out_two, err_two = run("--json", "--rule", "growth", "--rule", "zombie")
            self.assertEqual(rc_two, 0, err_two)
            self.assertEqual(
                [f["rule"] for f in json.loads(out_two)["findings"]],
                ["growth", "zombie"],
            )

        with self.subTest("owner_filters_and_preserves_deductions"):
            rc_owner, out_owner, err_owner = run("--json", "--owner", "org.kde.yakuake")
            self.assertEqual(rc_owner, 0, err_owner)
            data_owner = json.loads(out_owner)
            self.assertEqual(
                [o["cgroup"] for o in data_owner["owners"]],
                [yakuake_tab_cg, yakuake_cg, unmeasured_tab_cg],
            )
            parent_owner = next(o for o in data_owner["owners"] if o["cgroup"] == yakuake_cg)
            self.assertEqual(parent_owner["ram_bytes"], 200 * mib)
            self.assertEqual(parent_owner["swap_bytes"], 40 * mib)
            self.assertEqual(parent_owner["zswap_bytes"], 20 * mib)
            self.assertTrue(parent_owner["ram_is_upper_bound"])
            self.assertEqual(data_owner["other_users"], [])
            self.assertEqual([f["rule"] for f in data_owner["findings"]], ["idle-clones"])

            rc_pg, out_pg, err_pg = run("--json", "--exit-findings", "--owner", "postgres")
            self.assertEqual(rc_pg, 0, err_pg)
            data_pg = json.loads(out_pg)
            self.assertEqual(data_pg["owners"], [])
            self.assertEqual(data_pg["other_users"], expected_other_users)
            self.assertEqual(data_pg["findings"], [])

        with self.subTest("active_hides_and_exit_findings"):
            ignored_path.write_text(
                json.dumps({
                    idle_ignore_key: until,
                    growth_ignore_key: {"boot_id": "boot-fixture"},
                    zombie_ignore_key: now - 1,
                    f"other-user:{postgres_cg}": {"boot_id": "boot-fixture"},
                }),
                encoding="utf-8",
            )
            before_ignored = ignored_path.read_bytes()
            rc_hide, out_hide, err_hide = run("--json", "--exit-findings")
            self.assertEqual(rc_hide, 3, err_hide)
            self.assertEqual(err_hide, "")
            self.assertEqual(ignored_path.read_bytes(), before_ignored)
            data_hide = json.loads(out_hide)
            hidden_by_rule = {f["rule"]: f["hidden_until"] for f in data_hide["findings"]}
            self.assertEqual(hidden_by_rule["idle-clones"], until)
            self.assertIsInstance(hidden_by_rule["idle-clones"], float)
            self.assertEqual(hidden_by_rule["growth"], "reboot")
            self.assertIsNone(hidden_by_rule["zombie"])
            self.assertEqual(data_hide["other_users"][0]["hidden_until"], "reboot")

            # Another boot's hide is inactive; hiding every finding makes --exit-findings exit 0.
            ignored_path.write_text(
                json.dumps({
                    idle_ignore_key: until,
                    growth_ignore_key: {"boot_id": "previous-boot"},
                    zombie_ignore_key: until,
                }),
                encoding="utf-8",
            )
            rc_other_boot, out_other_boot, _ = run("--json", "--exit-findings", "--rule", "growth")
            self.assertEqual(rc_other_boot, 3)
            self.assertIsNone(json.loads(out_other_boot)["findings"][0]["hidden_until"])

            ignored_path.write_text(
                json.dumps({
                    idle_ignore_key: until,
                    growth_ignore_key: {"boot_id": "boot-fixture"},
                    zombie_ignore_key: until,
                }),
                encoding="utf-8",
            )
            rc_all_hidden, _, err_all_hidden = run("--json", "--exit-findings")
            self.assertEqual(rc_all_hidden, 0, err_all_hidden)
            self.assertEqual(err_all_hidden, "")

        with self.subTest("state_warnings_and_exit_code_1"):
            corrupt_dir = self.root / "state-corrupt"
            corrupt_dir.mkdir()
            corrupt_history = corrupt_dir / "history.json"
            corrupt_history.write_text("{not json", encoding="utf-8")

            rc_warn, out_warn, err_warn = run("--json", history_file=corrupt_history)
            self.assertEqual(rc_warn, 0)
            self.assertIn("Warning: cannot read history", err_warn)
            self.assertNotIn("Note:", err_warn)
            self.assertEqual(json.loads(out_warn)["history"]["recent_scans"], 0)

            rc_fail_hist, out_fail_hist, err_fail_hist = run(
                "--json", "--exit-findings", history_file=corrupt_history,
            )
            self.assertEqual(rc_fail_hist, 1)
            self.assertIn("Warning: cannot read history", err_fail_hist)
            self.assertNotIn("Note:", err_fail_hist)
            self.assertIsInstance(json.loads(out_fail_hist), dict)

            corrupt_history.write_text(history_text, encoding="utf-8")
            (corrupt_dir / "ignored.json").write_text("null", encoding="utf-8")
            rc_fail_ign, out_fail_ign, err_fail_ign = run(
                "--json", "--exit-findings", history_file=corrupt_history,
            )
            self.assertEqual(rc_fail_ign, 1)
            self.assertIn("Warning: cannot read ignored", err_fail_ign)
            self.assertNotIn("Note:", err_fail_ign)
            self.assertIsInstance(json.loads(out_fail_ign), dict)

        with self.subTest("surrogate_escaped_keys_and_non_utf8_cgroups"):
            raw_owner_cg = b"/user.slice/user-1000.slice/job\xff.scope"
            raw_other_cg = b"/system.slice/svc-\xfe.service"
            surr_proc, surr_cg = build_tree(
                self.root / "surrogate",
                [
                    *(
                        {
                            "pid": pid,
                            "ppid": 1,
                            "comm": "worker",
                            "cmdline": ("/usr/bin/worker", "/jobs/x"),
                            "rss_kb": 300 * 1024,
                            "swap_kb": 0,
                            "start_ticks": 100,
                        }
                        for pid in range(10, 14)
                    ),
                    {
                        "pid": 20,
                        "ppid": 1,
                        "uid": 0,
                        "comm": "svc",
                        "rss_kb": 600 * 1024,
                        "swap_kb": 0,
                    },
                ],
            )
            for pid in range(10, 14):
                (surr_proc / str(pid) / "cmdline").write_bytes(b"/usr/bin/worker\x00/jobs/\xff\x00")
                (surr_proc / str(pid) / "cgroup").write_bytes(b"0::" + raw_owner_cg + b"\n")
            (surr_proc / "20" / "cgroup").write_bytes(b"0::" + raw_other_cg + b"\n")

            surr_state = self.root / "state-surrogate"
            surr_history = surr_state / "history.json"
            rc_s, out_s, err_s = run(
                "--json",
                history_file=surr_history,
                p_root=surr_proc,
                cg_root=surr_cg,
            )
            self.assertEqual(rc_s, 0, err_s)
            self.assertEqual(err_s, "")
            self.assertTrue(out_s.isascii())
            self.assertTrue(out_s.encode("utf-8"))
            surr_data = json.loads(out_s)
            expected_owner_cg = os.fsdecode(raw_owner_cg)
            expected_other_cg = os.fsdecode(raw_other_cg)
            expected_ignore_key = "idle-clones:('/usr/bin/worker', ('/jobs/\\udcff',))"
            expected_other_key = f"other-user:{expected_other_cg}"
            self.assertEqual(surr_data["owners"][0]["cgroup"], expected_owner_cg)
            self.assertEqual(surr_data["findings"][0]["ignore_key"], expected_ignore_key)
            self.assertEqual(surr_data["other_users"][0]["cgroup"], expected_other_cg)
            self.assertEqual(surr_data["other_users"][0]["key"], expected_other_key)

            # Hide key from JSON round-trips through `ramcleaner ignored --hide-key`.
            hide_out, hide_err = io.StringIO(), io.StringIO()
            with (
                patch("ramcleaner.cli.time.time", return_value=now),
                redirect_stdout(hide_out),
                redirect_stderr(hide_err),
            ):
                rc_hide_cmd = main([
                    "--proc-root", str(surr_proc),
                    "ignored",
                    "--history-file", str(surr_history),
                    "--hide-key", surr_data["findings"][0]["ignore_key"],
                    "--hours", "1",
                ])
            self.assertEqual(rc_hide_cmd, 0, hide_err.getvalue())
            rc_s2, out_s2, err_s2 = run(
                "--json", "--exit-findings",
                history_file=surr_history,
                p_root=surr_proc,
                cg_root=surr_cg,
            )
            self.assertEqual(rc_s2, 0, err_s2)
            self.assertEqual(json.loads(out_s2)["findings"][0]["hidden_until"], until)

            # Non-UTF-8 other-user cgroup keys in ignored.json also round-trip in ASCII JSON.
            (surr_state / "ignored.json").write_text(
                json.dumps({expected_ignore_key: until, expected_other_key: until}),
                encoding="utf-8",
            )
            rc_s3, out_s3, err_s3 = run(
                "--json", "--exit-findings",
                history_file=surr_history,
                p_root=surr_proc,
                cg_root=surr_cg,
            )
            self.assertEqual(rc_s3, 0, err_s3)
            self.assertTrue(out_s3.isascii())
            surr_data3 = json.loads(out_s3)
            self.assertEqual(surr_data3["findings"][0]["hidden_until"], until)
            self.assertEqual(surr_data3["other_users"][0]["hidden_until"], until)

    def test_report_json_owner_filters_like_text_mode(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        alpha_cg = f"{base}/app-alpha-111.scope"
        beta_cg = f"{base}/app-beta-222.scope"
        mib = 1024**2
        procs = [
            *(
                {
                    "pid": 100 + idx,
                    "ppid": 1,
                    "comm": "worker-a",
                    "cmdline": ("/usr/bin/worker-a", "--serve"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": alpha_cg,
                }
                for idx in range(4)
            ),
            *(
                {
                    "pid": 200 + idx,
                    "ppid": 1,
                    "comm": "worker-b",
                    "cmdline": ("/usr/bin/worker-b", "--serve"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": beta_cg,
                }
                for idx in range(4)
            ),
        ]
        proc_root, cgroup_root = build_tree(
            self.root / "owner-filter",
            procs,
            cgroups={
                alpha_cg: (1400 * mib, 0),
                beta_cg: (1200 * mib, 0),
            },
        )

        def run(*extra: str) -> tuple[int, str, str]:
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = main([
                    "report", "--interval", "0",
                    "--proc-root", str(proc_root), "--cgroup-root", str(cgroup_root),
                    *extra,
                ])
            return rc, stdout.getvalue(), stderr.getvalue()

        rc_all, out_all, err_all = run("--json")
        self.assertEqual(rc_all, 0, err_all)
        self.assertEqual(err_all, "")
        all_data = json.loads(out_all)
        self.assertEqual([owner["cgroup"] for owner in all_data["owners"]], [alpha_cg, beta_cg])
        self.assertEqual(
            sorted(finding["owner_label"] for finding in all_data["findings"]),
            ["alpha", "beta"],
        )

        for pattern, expected_label, expected_cg, expected_pids in (
            ("alpha", "alpha", alpha_cg, [100, 101, 102, 103]),
            ("beta-222", "beta", beta_cg, [200, 201, 202, 203]),
        ):
            with self.subTest(pattern=pattern):
                rc_json, out_json, err_json = run("--json", "--owner", pattern)
                self.assertEqual(rc_json, 0, err_json)
                self.assertEqual(err_json, "")
                data = json.loads(out_json)

                rc_text, out_text, _ = run("--owner", pattern)
                self.assertEqual(rc_text, 0)
                text_lines = out_text.splitlines()
                text_cgroups = [
                    line.removeprefix("  cgroup: ")
                    for line in text_lines
                    if line.startswith("  cgroup: ")
                ]
                text_labels = [
                    text_lines[idx - 1].split()[0]
                    for idx, line in enumerate(text_lines)
                    if line.startswith("  cgroup: ")
                ]
                text_finding_owners = [
                    line.split("  ")[1]
                    for line in text_lines
                    if line.startswith("idle-clones  ")
                ]

                self.assertEqual(text_cgroups, [expected_cg])
                self.assertEqual([owner["cgroup"] for owner in data["owners"]], text_cgroups)
                self.assertEqual([owner["label"] for owner in data["owners"]], text_labels)
                self.assertEqual(
                    [finding["owner_label"] for finding in data["findings"]],
                    text_finding_owners,
                )
                self.assertEqual(
                    [finding["owner_label"] for finding in data["findings"]],
                    [expected_label],
                )
                self.assertEqual(
                    [finding["pids"] for finding in data["findings"]],
                    [expected_pids],
                )


class ReportChangesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(fixture_user())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config_file = self.root / "config" / "ramcleaner" / "config.toml"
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
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_report_changes_lists_all_growing_processes_and_honors_filters_and_json(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        plasma_cg = "/user.slice/user-1000.slice/user@1000.service/session.slice/plasma-plasmashell.service"
        firefox_cg = f"{base}/app-firefox-1.scope"
        yakuake_cg = f"{base}/app-org.kde.yakuake-100.scope"
        yakuake_tab_cg = f"{yakuake_cg}/tab(101).scope"
        yakuake_tab_child_cg = f"{yakuake_tab_cg}/child.scope"
        editor_cg = f"{base}/editor.service"
        steady_cg = f"{base}/steady.service"
        postgres_cg = "/system.slice/postgres.service"
        now = 1_700_000_000.0
        mib = 1024**2

        procs = [
            {
                "pid": 100,
                "ppid": 1,
                "comm": "plasmashell",
                "cmdline": ("/usr/bin/plasmashell",),
                "rss_kb": 500 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": plasma_cg,
            },
            {
                "pid": 200,
                "ppid": 1,
                "comm": "firefox",
                "cmdline": ("/usr/lib/firefox/firefox", "-contentproc"),
                "rss_kb": 300 * 1024,
                "swap_kb": 100 * 1024,
                "start_ticks": 100,
                "cgroup": firefox_cg,
            },
            {
                "pid": 300,
                "ppid": 1,
                "comm": "python3",
                "cmdline": ("/usr/bin/python3", "/opt/worker.py"),
                "rss_kb": 220 * 1024,
                "swap_kb": 40 * 1024,
                "start_ticks": 100,
                "cgroup": yakuake_tab_child_cg,
            },
            {
                "pid": 400,
                "ppid": 1,
                "comm": "editor",
                "cmdline": ("/usr/bin/editor", "notes.txt"),
                "rss_kb": 100 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": editor_cg,
            },
            {
                "pid": 500,
                "ppid": 1,
                "comm": "steady",
                "cmdline": ("/usr/bin/steady",),
                "rss_kb": 100 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": steady_cg,
            },
            {
                "pid": 600,
                "ppid": 1,
                "uid": 0,
                "comm": "postgres",
                "cmdline": ("/usr/bin/postgres",),
                "rss_kb": 700 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": postgres_cg,
            },
            {
                "pid": 700,
                "ppid": 1,
                "comm": "execed",
                "cmdline": ("/usr/bin/execed",),
                "rss_kb": 250 * 1024,
                "swap_kb": 0,
                "start_ticks": 100,
                "cgroup": steady_cg,
            },
        ]
        proc_root, cgroup_root = build_tree(
            self.root / "main",
            procs,
            cgroups={
                plasma_cg: (500 * mib, 0),
                firefox_cg: (300 * mib, 100 * mib),
                yakuake_tab_cg: (220 * mib, 40 * mib),
                editor_cg: (100 * mib, 0),
                steady_cg: (350 * mib, 0),
            },
        )
        live_exe = {pid: exe_id(proc_root, pid) for pid in (100, 200, 300, 400, 500, 600, 700)}
        dev700, ino700 = map(int, live_exe[700].split(":"))
        stale_exe700 = f"{dev700}:{ino700 + 1}"

        state_dir = self.root / "state-main"
        state_dir.mkdir()
        history = state_dir / "history.json"
        history_entries = [
            # Expired (> 24 h) and other-boot entries must be ignored.
            {
                "time": now - 25 * 3600,
                "boot_id": "boot-fixture",
                "procs": {"500:100": 10 * 1024},
                "exe_ids": {"500:100": live_exe[500]},
                "zombies": [],
            },
            {
                "time": now - 1000,
                "boot_id": "other-boot",
                "procs": {"500:100": 5 * 1024},
                "exe_ids": {"500:100": live_exe[500]},
                "zombies": [],
            },
            {
                "time": now - 7200,
                "boot_id": "boot-fixture",
                "procs": {
                    "100:100": 100 * 1024,
                    "200:100": 100 * 1024,
                    "300:100": 100 * 1024,
                },
                "exe_ids": {
                    "100:100": live_exe[100],
                    "200:100": live_exe[200],
                    "300:100": live_exe[300],
                },
                "zombies": [],
            },
            {
                "time": now - 3600,
                "boot_id": "boot-fixture",
                "procs": {
                    "100:100": 250 * 1024,
                    "200:100": 200 * 1024,
                    "300:100": 400 * 1024,
                },
                "exe_ids": {
                    "100:100": live_exe[100],
                    "200:100": live_exe[200],
                    "300:100": live_exe[300],
                },
                "zombies": [],
            },
            {
                "time": now - 1800,
                "boot_id": "boot-fixture",
                "procs": {
                    "100:100": 400 * 1024,
                    "200:100": 300 * 1024,
                    "300:100": 50 * 1024,
                },
                "exe_ids": {
                    "100:100": live_exe[100],
                    "200:100": live_exe[200],
                    "300:100": live_exe[300],
                },
                "zombies": [],
            },
            {
                "time": now - 600,
                "boot_id": "boot-fixture",
                "procs": {
                    "200:100": 400 * 1024,
                    "300:100": 180 * 1024,
                    "400:100": 80 * 1024,
                    "500:100": 150 * 1024,
                    "600:100": 100 * 1024,
                    "700:100": 100 * 1024,
                },
                "exe_ids": {
                    "200:100": live_exe[200],
                    "300:100": live_exe[300],
                    "400:100": live_exe[400],
                    "500:100": live_exe[500],
                    "600:100": live_exe[600],
                    "700:100": stale_exe700,
                },
                "zombies": [],
            },
        ]
        history_text = json.dumps(history_entries)
        history.write_text(history_text, encoding="utf-8")

        def run(
            *extra: str,
            history_file: Path = history,
            p_root: Path = proc_root,
            cg_root: Path = cgroup_root,
        ) -> tuple[int, str, str]:
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch("ramcleaner.detect.time.time", return_value=now),
                patch("ramcleaner.cli.time.time", return_value=now),
                patch("ramcleaner.watch._user_name", side_effect=lambda uid: "root" if uid == 0 else str(uid)),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = main([
                    "report", "--interval", "0",
                    "--proc-root", str(p_root), "--cgroup-root", str(cg_root),
                    "--history-file", str(history_file), *extra,
                ])
            return rc, stdout.getvalue(), stderr.getvalue()

        expected_changes = [
            {
                "owner_label": "plasma-plasmashell",
                "cgroup": plasma_cg,
                "pid": 100,
                "comm": "plasmashell",
                "command": "/usr/bin/plasmashell",
                "start_kb": 100 * 1024,
                "current_kb": 500 * 1024,
                "delta_kb": 400 * 1024,
                "first_time": now - 7200,
                "scans": 4,
            },
            {
                "owner_label": "firefox",
                "cgroup": firefox_cg,
                "pid": 200,
                "comm": "firefox",
                "command": "/usr/lib/firefox/firefox -contentproc",
                "start_kb": 100 * 1024,
                "current_kb": 400 * 1024,
                "delta_kb": 300 * 1024,
                "first_time": now - 7200,
                "scans": 5,
            },
            {
                "owner_label": "org.kde.yakuake tab 101",
                "cgroup": yakuake_tab_cg,
                "pid": 300,
                "comm": "python3",
                "command": "/usr/bin/python3 /opt/worker.py",
                "start_kb": 100 * 1024,
                "current_kb": 260 * 1024,
                "delta_kb": 160 * 1024,
                "first_time": now - 7200,
                "scans": 5,
            },
            {
                "owner_label": "editor",
                "cgroup": editor_cg,
                "pid": 400,
                "comm": "editor",
                "command": "/usr/bin/editor notes.txt",
                "start_kb": 80 * 1024,
                "current_kb": 100 * 1024,
                "delta_kb": 20 * 1024,
                "first_time": now - 600,
                "scans": 2,
            },
        ]
        expected_lines = [
            "+400 MiB  plasma-plasmashell  pid 100  100 MiB -> 500 MiB  4 scans in 2 h  /usr/bin/plasmashell",
            "+300 MiB  firefox  pid 200  100 MiB -> 400 MiB  5 scans in 2 h  /usr/lib/firefox/firefox -contentproc",
            "+160 MiB  org.kde.yakuake tab 101  pid 300  100 MiB -> 260 MiB  5 scans in 2 h  /usr/bin/python3 /opt/worker.py",
            "+20 MiB  editor  pid 400  80 MiB -> 100 MiB  2 scans in 10 min  /usr/bin/editor notes.txt",
        ]

        with self.subTest("default_report_unchanged_without_flag"):
            rc_text, out_text, err_text = run()
            self.assertEqual(rc_text, 0, err_text)
            self.assertEqual(err_text, "")
            self.assertNotIn("Changes (", out_text)
            self.assertIn("Other users (information only):\n", out_text)
            self.assertIn("Findings: none\n", out_text)

            rc_json, out_json, err_json = run("--json")
            self.assertEqual(rc_json, 0, err_json)
            self.assertEqual(err_json, "")
            default_payload = json.loads(out_json)
            self.assertEqual(
                list(default_payload.keys()),
                ["owners", "other_users", "findings", "history"],
            )

        with self.subTest("changes_text_output_and_ordering"):
            rc, out, err = run("--changes")
            self.assertEqual(rc, 0, err)
            self.assertEqual(err, "")
            lines = out.splitlines()
            other_idx = lines.index("Other users (information only):")
            changes_idx = lines.index("Changes (last 24 h):")
            findings_idx = lines.index("Findings: none")
            self.assertLess(other_idx, changes_idx)
            self.assertLess(changes_idx, findings_idx)
            self.assertEqual(lines[changes_idx + 1 : findings_idx], expected_lines)
            self.assertEqual(history.read_text(encoding="utf-8"), history_text)
            self.assertEqual(set(state_dir.iterdir()), {history})

        with self.subTest("changes_json_output"):
            rc, out, err = run("--changes", "--json")
            self.assertEqual(rc, 0, err)
            self.assertEqual(err, "")
            self.assertTrue(out.isascii())
            payload = json.loads(out)
            self.assertEqual(payload["changes"], expected_changes)
            self.assertEqual(payload["findings"], [])

        with self.subTest("owner_filters_before_top_slicing"):
            rc_txt, out_txt, err_txt = run("--changes", "--owner", "TAB(101)", "--top", "1")
            self.assertEqual(rc_txt, 0, err_txt)
            lines = out_txt.splitlines()
            changes_idx = lines.index("Changes (last 24 h):")
            findings_idx = lines.index("Findings: none")
            self.assertEqual(lines[changes_idx + 1 : findings_idx], [expected_lines[2]])

            rc_js, out_js, err_js = run("--changes", "--json", "--owner", "TAB(101)", "--top", "1")
            self.assertEqual(rc_js, 0, err_js)
            self.assertEqual(json.loads(out_js)["changes"], [expected_changes[2]])

            rc_multi, out_multi, err_multi = run(
                "--changes", "--json", "--owner", "EDITOR", "--owner", "firefox", "--top", "2",
            )
            self.assertEqual(rc_multi, 0, err_multi)
            self.assertEqual(
                json.loads(out_multi)["changes"],
                [expected_changes[1], expected_changes[3]],
            )

            rc_none, out_none, err_none = run("--changes", "--owner", "steady")
            self.assertEqual(rc_none, 0, err_none)
            self.assertIn("Changes (last 24 h): none\nFindings: none\n", out_none)

            rc_none_js, out_none_js, err_none_js = run("--changes", "--json", "--owner", "steady")
            self.assertEqual(rc_none_js, 0, err_none_js)
            self.assertEqual(json.loads(out_none_js)["changes"], [])

        with self.subTest("top_caps_changes_and_handles_non_positive_top"):
            rc_t2, out_t2, err_t2 = run("--changes", "--top", "2")
            self.assertEqual(rc_t2, 0, err_t2)
            lines = out_t2.splitlines()
            changes_idx = lines.index("Changes (last 24 h):")
            findings_idx = lines.index("Findings: none")
            self.assertEqual(lines[changes_idx + 1 : findings_idx], expected_lines[:2])

            rc_t2_js, out_t2_js, err_t2_js = run("--changes", "--json", "--top", "2")
            self.assertEqual(rc_t2_js, 0, err_t2_js)
            self.assertEqual(json.loads(out_t2_js)["changes"], expected_changes[:2])

            for top in ("0", "-1"):
                rc_t0, out_t0, err_t0 = run("--changes", "--top", top)
                self.assertEqual(rc_t0, 0, err_t0)
                self.assertIn("Changes (last 24 h): none\nFindings: none\n", out_t0)

                rc_t0_js, out_t0_js, err_t0_js = run("--changes", "--json", "--top", top)
                self.assertEqual(rc_t0_js, 0, err_t0_js)
                self.assertEqual(json.loads(out_t0_js)["changes"], [])

        with self.subTest("exit_findings_ignores_informational_changes_and_checks_history"):
            # Informational changes alone never trigger exit status 3.
            rc_ef, _, err_ef = run("--changes", "--exit-findings")
            self.assertEqual(rc_ef, 0, err_ef)
            rc_ef_js, out_ef_js, err_ef_js = run("--changes", "--json", "--exit-findings")
            self.assertEqual(rc_ef_js, 0, err_ef_js)
            self.assertEqual(len(json.loads(out_ef_js)["changes"]), 4)

            # Corrupt history counts as state_error under --exit-findings even with --rule idle-clones.
            corrupt_history = self.root / "state-corrupt" / "history.json"
            corrupt_history.parent.mkdir()
            corrupt_history.write_text("{not json", encoding="utf-8")

            rc_bad, out_bad, err_bad = run(
                "--changes", "--rule", "idle-clones", "--exit-findings",
                history_file=corrupt_history,
            )
            self.assertEqual(rc_bad, 1)
            self.assertIn("Warning: cannot read history", err_bad)
            self.assertIn("Changes (last 24 h): none\nFindings: none\n", out_bad)

            rc_bad_js, out_bad_js, err_bad_js = run(
                "--changes", "--json", "--rule", "idle-clones", "--exit-findings",
                history_file=corrupt_history,
            )
            self.assertEqual(rc_bad_js, 1)
            self.assertIn("Warning: cannot read history", err_bad_js)
            self.assertEqual(json.loads(out_bad_js)["changes"], [])

            # Without --exit-findings, corrupt history warns and exits 0.
            rc_warn, _, err_warn = run(
                "--changes", "--rule", "idle-clones", history_file=corrupt_history,
            )
            self.assertEqual(rc_warn, 0)
            self.assertIn("Warning: cannot read history", err_warn)

            # Without --changes, --rule idle-clones --exit-findings still ignores corrupt history.
            rc_no_changes, _, _ = run(
                "--rule", "idle-clones", "--exit-findings", history_file=corrupt_history,
            )
            self.assertEqual(rc_no_changes, 0)

            # Missing history is empty, not a state error.
            missing_history = self.root / "state-missing" / "history.json"
            rc_miss, out_miss, _ = run("--changes", "--exit-findings", history_file=missing_history)
            self.assertEqual(rc_miss, 0)
            self.assertIn("Changes (last 24 h): none\nFindings: none\n", out_miss)

        with self.subTest("real_finding_still_exits_3_under_exit_findings"):
            clones_cg = f"{base}/clones.service"
            clone_procs = [
                {
                    "pid": 800 + idx,
                    "ppid": 1,
                    "comm": "worker",
                    "cmdline": ("/usr/bin/worker", "--pool"),
                    "rss_kb": 300 * 1024,
                    "swap_kb": 0,
                    "start_ticks": 100,
                    "cgroup": clones_cg,
                }
                for idx in range(4)
            ]
            c_proc, c_cg = build_tree(
                self.root / "with-finding",
                clone_procs,
                cgroups={clones_cg: (1200 * mib, 0)},
            )
            c_hist = self.root / "state-finding" / "history.json"
            c_hist.parent.mkdir()
            c_hist.write_text(
                json.dumps([
                    {
                        "time": now - 600,
                        "boot_id": "boot-fixture",
                        "procs": {"800:100": 100 * 1024},
                        "exe_ids": {"800:100": exe_id(c_proc, 800)},
                        "zombies": [],
                    },
                ]),
                encoding="utf-8",
            )
            rc_f, out_f, _ = run(
                "--changes", "--exit-findings",
                history_file=c_hist, p_root=c_proc, cg_root=c_cg,
            )
            self.assertEqual(rc_f, 3)
            self.assertIn("Changes (last 24 h):\n", out_f)
            self.assertIn("Findings:\nidle-clones", out_f)

        with self.subTest("custom_history_hours_and_escaped_output"):
            self.config_file.parent.mkdir(parents=True, exist_ok=True)
            self.config_file.write_text("history_hours = 1\n", encoding="utf-8")
            rc_h1, out_h1, err_h1 = run("--changes", "--json")
            self.assertEqual(rc_h1, 0, err_h1)
            h1_changes = json.loads(out_h1)["changes"]
            # Within 1 h: pid 100 starts at 250 MiB (+250 MiB, 3 scans); pid 200 starts at 200 MiB (+200 MiB, 4 scans);
            # pid 300 started at 400 MiB at now - 3600 so net is -140 MiB (excluded); pid 400 (+20 MiB, 2 scans).
            self.assertEqual(
                [(c["pid"], c["delta_kb"], c["scans"]) for c in h1_changes],
                [(100, 250 * 1024, 3), (200, 200 * 1024, 4), (400, 20 * 1024, 2)],
            )
            rc_h1_txt, out_h1_txt, _ = run("--changes")
            self.assertEqual(rc_h1_txt, 0)
            self.assertIn("Changes (last 1 h):\n", out_h1_txt)
            self.config_file.unlink()

            raw_cg = b"/user.slice/user-1000.slice/job\xff.scope"
            esc_proc, esc_cg = build_tree(
                self.root / "escaped",
                [
                    {
                        "pid": 900,
                        "ppid": 1,
                        "comm": "evil",
                        "cmdline": ("/usr/bin/evil", "arg\x1b[2J"),
                        "rss_kb": 200 * 1024,
                        "swap_kb": 0,
                        "start_ticks": 100,
                    },
                ],
            )
            (esc_proc / "900" / "cgroup").write_bytes(b"0::" + raw_cg + b"\n")
            esc_hist = self.root / "state-escaped" / "history.json"
            esc_hist.parent.mkdir()
            esc_hist.write_text(
                json.dumps([
                    {
                        "time": now - 300,
                        "boot_id": "boot-fixture",
                        "procs": {"900:100": 100 * 1024},
                        "exe_ids": {"900:100": exe_id(esc_proc, 900)},
                        "zombies": [],
                    },
                ]),
                encoding="utf-8",
            )
            rc_esc, out_esc, _ = run(
                "--changes", history_file=esc_hist, p_root=esc_proc, cg_root=esc_cg,
            )
            self.assertEqual(rc_esc, 0)
            self.assertNotIn("\x1b", out_esc)
            self.assertIn(r"/usr/bin/evil arg\x1b[2J", out_esc)
            rc_esc_js, out_esc_js, err_esc_js = run(
                "--changes", "--json", history_file=esc_hist, p_root=esc_proc, cg_root=esc_cg,
            )
            self.assertEqual(rc_esc_js, 0, err_esc_js)
            self.assertTrue(out_esc_js.isascii())
            self.assertTrue(out_esc_js.encode("utf-8"))
            esc_item, = json.loads(out_esc_js)["changes"]
            self.assertEqual(esc_item["cgroup"], os.fsdecode(raw_cg))
            self.assertEqual(esc_item["owner_label"], r"job\udcff.scope")


class ReportSortTest(unittest.TestCase):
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
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_report_sort_orders_owners_by_metric_before_top_and_in_json(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        mib = 1024**2
        balanced_cg = f"{base}/balanced.service"
        ram_cg = f"{base}/ramhog.service"
        swap_cg = f"{base}/swaphog.service"
        zswap_cg = f"{base}/zswaphog.service"

        proc_root, cgroup_root = build_tree(
            self.root / "main",
            [
                {
                    "pid": 104,
                    "ppid": 1,
                    "comm": "zswaphog",
                    "cmdline": ("/usr/bin/zswaphog",),
                    "rss_kb": 200 * 1024,
                    "swap_kb": 400 * 1024,
                    "cgroup": zswap_cg,
                },
                {
                    "pid": 103,
                    "ppid": 1,
                    "comm": "swaphog",
                    "cmdline": ("/usr/bin/swaphog",),
                    "rss_kb": 100 * 1024,
                    "swap_kb": 800 * 1024,
                    "cgroup": swap_cg,
                },
                {
                    "pid": 102,
                    "ppid": 1,
                    "comm": "ramhog",
                    "cmdline": ("/usr/bin/ramhog",),
                    "rss_kb": 900 * 1024,
                    "swap_kb": 100 * 1024,
                    "cgroup": ram_cg,
                },
                {
                    "pid": 101,
                    "ppid": 1,
                    "comm": "balanced",
                    "cmdline": ("/usr/bin/balanced",),
                    "rss_kb": 600 * 1024,
                    "swap_kb": 500 * 1024,
                    "cgroup": balanced_cg,
                },
            ],
            cgroups={
                balanced_cg: (600 * mib, 500 * mib, 50 * mib),
                ram_cg: (900 * mib, 100 * mib, 20 * mib),
                swap_cg: (100 * mib, 800 * mib, 100 * mib),
                zswap_cg: (200 * mib, 400 * mib, 300 * mib),
            },
        )

        def run(
            *extra: str,
            p_root: Path = proc_root,
            cg_root: Path = cgroup_root,
        ) -> tuple[int, str, str]:
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = main([
                    "report", "--interval", "0",
                    "--proc-root", str(p_root), "--cgroup-root", str(cg_root),
                    *extra,
                ])
            return rc, stdout.getvalue(), stderr.getvalue()

        def owner_labels_from_text(output: str) -> list[str]:
            lines = output.splitlines()
            self.assertEqual(lines[0], "RAM = anonymous memory, page cache excluded")
            findings_idx = lines.index("Findings: none")
            return [
                line.split("  ", 1)[0].strip()
                for line in lines[1:findings_idx]
                if not line.startswith("  ")
            ]

        with self.subTest("default_matches_sort_total_byte_for_byte"):
            rc_default, out_default, err_default = run()
            rc_total, out_total, err_total = run("--sort", "total")
            self.assertEqual(rc_default, 0, err_default)
            self.assertEqual(rc_total, 0, err_total)
            self.assertEqual(out_total, out_default)
            self.assertEqual(err_total, err_default)

            rc_def_js, out_def_js, err_def_js = run("--json")
            rc_tot_js, out_tot_js, err_tot_js = run("--json", "--sort", "total")
            self.assertEqual(rc_def_js, 0, err_def_js)
            self.assertEqual(rc_tot_js, 0, err_tot_js)
            self.assertEqual(err_def_js, "")
            self.assertEqual(err_tot_js, "")
            self.assertEqual(out_tot_js, out_def_js)

        expected_orders = {
            "total": ["balanced", "ramhog", "swaphog", "zswaphog"],
            "ram": ["ramhog", "balanced", "zswaphog", "swaphog"],
            "swap": ["swaphog", "balanced", "zswaphog", "ramhog"],
            "zswap": ["zswaphog", "swaphog", "balanced", "ramhog"],
        }
        for metric, expected in expected_orders.items():
            with self.subTest(metric=metric):
                rc_txt, out_txt, err_txt = run("--sort", metric)
                self.assertEqual(rc_txt, 0, err_txt)
                self.assertEqual(owner_labels_from_text(out_txt), expected)

                rc_js, out_js, err_js = run("--json", "--sort", metric)
                self.assertEqual(rc_js, 0, err_js)
                self.assertEqual(err_js, "")
                payload = json.loads(out_js)
                self.assertEqual(
                    [owner["label"] for owner in payload["owners"]],
                    expected,
                )

                for top in (1, 2):
                    rc_top, out_top, err_top = run("--sort", metric, "--top", str(top))
                    self.assertEqual(rc_top, 0, err_top)
                    self.assertEqual(owner_labels_from_text(out_top), expected[:top])

                    rc_top_js, out_top_js, err_top_js = run(
                        "--json", "--sort", metric, "--top", str(top),
                    )
                    self.assertEqual(rc_top_js, 0, err_top_js)
                    self.assertEqual(err_top_js, "")
                    top_owners = json.loads(out_top_js)["owners"]
                    self.assertEqual(
                        [owner["label"] for owner in top_owners],
                        expected[:top],
                    )
                    if top == 1 and metric != "total":
                        self.assertLess(top_owners[0]["total_bytes"], 1100 * mib)

        with self.subTest("non_positive_top_and_owner_filter_interaction"):
            for top in ("0", "-1"):
                rc_t0, out_t0, err_t0 = run("--sort", "swap", "--top", top)
                self.assertEqual(rc_t0, 0, err_t0)
                self.assertEqual(owner_labels_from_text(out_t0), [])

                rc_t0_js, out_t0_js, err_t0_js = run("--json", "--sort", "swap", "--top", top)
                self.assertEqual(rc_t0_js, 0, err_t0_js)
                self.assertEqual(err_t0_js, "")
                self.assertEqual(json.loads(out_t0_js)["owners"], [])

            rc_own, out_own, err_own = run("--owner", "hog", "--sort", "swap", "--top", "1")
            self.assertEqual(rc_own, 0, err_own)
            self.assertEqual(owner_labels_from_text(out_own), ["swaphog"])
            self.assertIn(f"  cgroup: {swap_cg}\n", out_own)

            rc_own_js, out_own_js, err_own_js = run(
                "--json", "--owner", "hog", "--sort", "zswap", "--top", "2",
            )
            self.assertEqual(rc_own_js, 0, err_own_js)
            self.assertEqual(err_own_js, "")
            self.assertEqual(
                [owner["label"] for owner in json.loads(out_own_js)["owners"]],
                ["zswaphog", "swaphog"],
            )

        with self.subTest("tie_breaking_uses_total_bytes_then_cgroup"):
            alpha_cg = f"{base}/alpha.service"
            beta_cg = f"{base}/beta.service"
            gamma_cg = f"{base}/gamma.service"
            zeta_cg = f"{base}/zeta.service"
            tie_proc, tie_cg = build_tree(
                self.root / "ties",
                [
                    {
                        "pid": 204,
                        "ppid": 1,
                        "comm": "gamma",
                        "cmdline": ("/usr/bin/gamma",),
                        "cgroup": gamma_cg,
                    },
                    {
                        "pid": 202,
                        "ppid": 1,
                        "comm": "beta",
                        "cmdline": ("/usr/bin/beta",),
                        "cgroup": beta_cg,
                    },
                    {
                        "pid": 201,
                        "ppid": 1,
                        "comm": "zeta",
                        "cmdline": ("/usr/bin/zeta",),
                        "cgroup": zeta_cg,
                    },
                    {
                        "pid": 203,
                        "ppid": 1,
                        "comm": "alpha",
                        "cmdline": ("/usr/bin/alpha",),
                        "cgroup": alpha_cg,
                    },
                ],
                cgroups={
                    zeta_cg: (300 * mib, 300 * mib, 100 * mib),
                    beta_cg: (300 * mib, 200 * mib, 100 * mib),
                    alpha_cg: (300 * mib, 200 * mib, 100 * mib),
                    gamma_cg: (200 * mib, 300 * mib, 100 * mib),
                },
            )
            tie_orders = {
                "total": ["zeta", "alpha", "beta", "gamma"],
                "ram": ["zeta", "alpha", "beta", "gamma"],
                "swap": ["zeta", "gamma", "alpha", "beta"],
                "zswap": ["zeta", "alpha", "beta", "gamma"],
            }
            for metric, expected in tie_orders.items():
                rc_t, out_t, err_t = run("--sort", metric, p_root=tie_proc, cg_root=tie_cg)
                self.assertEqual(rc_t, 0, err_t)
                self.assertEqual(owner_labels_from_text(out_t), expected)

                rc_j, out_j, err_j = run(
                    "--json", "--sort", metric, "--top", "2", p_root=tie_proc, cg_root=tie_cg,
                )
                self.assertEqual(rc_j, 0, err_j)
                self.assertEqual(err_j, "")
                self.assertEqual(
                    [owner["label"] for owner in json.loads(out_j)["owners"]],
                    expected[:2],
                )

        with self.subTest("nested_deductions_and_unmeasured_fallback_apply_before_sorting"):
            konsole_cg = f"{base}/app-org.kde.konsole-10.scope"
            tab_cg = f"{konsole_cg}/tab(20).scope"
            unmeasured_cg = f"{base}/unmeasured.service"
            nf_proc, nf_cg = build_tree(
                self.root / "nested-fallback",
                [
                    {
                        "pid": 301,
                        "ppid": 1,
                        "comm": "konsole",
                        "cmdline": ("/usr/bin/konsole",),
                        "rss_kb": 10 * 1024,
                        "swap_kb": 0,
                        "cgroup": konsole_cg,
                    },
                    {
                        "pid": 302,
                        "ppid": 301,
                        "comm": "bash",
                        "cmdline": ("/usr/bin/bash",),
                        "rss_kb": 10 * 1024,
                        "swap_kb": 0,
                        "cgroup": tab_cg,
                    },
                    {
                        "pid": 303,
                        "ppid": 1,
                        "comm": "unmeasured",
                        "cmdline": ("/usr/bin/unmeasured",),
                        "rss_kb": 50 * 1024,
                        "swap_kb": 600 * 1024,
                        "cgroup": unmeasured_cg,
                    },
                ],
                cgroups={
                    konsole_cg: (1000 * mib, 500 * mib, 200 * mib),
                    tab_cg: (200 * mib, 450 * mib, 180 * mib),
                },
            )
            nf_orders = {
                "total": ["org.kde.konsole", "org.kde.konsole tab 20", "unmeasured"],
                "ram": ["org.kde.konsole", "org.kde.konsole tab 20", "unmeasured"],
                "swap": ["unmeasured", "org.kde.konsole tab 20", "org.kde.konsole"],
                "zswap": ["org.kde.konsole tab 20", "org.kde.konsole", "unmeasured"],
            }
            for metric, expected in nf_orders.items():
                rc_nf, out_nf, err_nf = run("--sort", metric, p_root=nf_proc, cg_root=nf_cg)
                self.assertEqual(rc_nf, 0, err_nf)
                self.assertEqual(owner_labels_from_text(out_nf), expected)

                rc_nf_js, out_nf_js, err_nf_js = run(
                    "--json", "--sort", metric, "--top", "1", p_root=nf_proc, cg_root=nf_cg,
                )
                self.assertEqual(rc_nf_js, 0, err_nf_js)
                self.assertEqual(err_nf_js, "")
                self.assertEqual(
                    [owner["label"] for owner in json.loads(out_nf_js)["owners"]],
                    expected[:1],
                )

            rc_all, out_all, err_all = run(
                "--json", "--sort", "zswap", p_root=nf_proc, cg_root=nf_cg,
            )
            self.assertEqual(rc_all, 0, err_all)
            by_label = {owner["label"]: owner for owner in json.loads(out_all)["owners"]}
            self.assertEqual(by_label["org.kde.konsole"]["ram_bytes"], 800 * mib)
            self.assertEqual(by_label["org.kde.konsole"]["swap_bytes"], 50 * mib)
            self.assertEqual(by_label["org.kde.konsole"]["zswap_bytes"], 20 * mib)
            self.assertFalse(by_label["unmeasured"]["cgroup_measured"])
            self.assertEqual(by_label["unmeasured"]["swap_bytes"], 600 * mib)
            self.assertEqual(by_label["unmeasured"]["zswap_bytes"], 0)

        with self.subTest("invalid_sort_values_exit_2_without_scanning"):
            for bad in ("rss", "RAM", "", "invalid", "bad\x1b[31m"):
                for extra in ((), ("--json",)):
                    with self.subTest(bad=bad, extra=extra):
                        stderr = io.StringIO()
                        with (
                            patch(
                                "ramcleaner.cli.scan_processes",
                                side_effect=AssertionError("unexpected scan"),
                            ),
                            redirect_stderr(stderr),
                            self.assertRaises(SystemExit) as error,
                        ):
                            main(["report", "--sort", bad, *extra])
                        self.assertEqual(error.exception.code, 2)
                        self.assertIn("--sort", stderr.getvalue())
                        self.assertNotIn("\x1b", stderr.getvalue())


class UnitPeersTest(unittest.TestCase):
    """Show what else may close when the user stops a service or terminal."""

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

    def _tree(
        self, grower_cg: str, extra: tuple[dict, ...] = (),
    ) -> tuple[Path, Path, Path, float]:
        other_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/other.service"
        proc_root, cgroup_root = build_tree(self.root / "tree", [
            {"pid": 30, "comm": "indexer", "cmdline": ("/usr/bin/indexer",),
             "rss_kb": 700 * 1024, "cgroup": grower_cg},
            # Listed: a live same-user sibling, with an escape in its name.
            {"pid": 31, "comm": "index\x1bworker", "cmdline": ("/usr/bin/worker",),
             "rss_kb": 10 * 1024, "cgroup": grower_cg, "ppid": 30},
            # Not listed: a zombie, another user's process, and a process in another unit.
            {"pid": 32, "comm": "dead", "state": "Z", "cgroup": grower_cg, "ppid": 30},
            {"pid": 33, "comm": "foreign", "uid": 1001, "cgroup": grower_cg},
            {"pid": 34, "comm": "elsewhere", "cgroup": other_cg},
            *({"cgroup": grower_cg, **spec} for spec in extra),
        ])
        now = 1_700_000_000.0
        identity = {"30:100": exe_id(proc_root, 30)}
        history = self.root / "history.json"
        history.write_text(json.dumps([
            {"time": now - hours * 3600, "boot_id": "boot-fixture", "zombies": [],
             "procs": {"30:100": size * 1024}, "exe_ids": identity}
            for hours, size in ((4, 100), (3, 300), (2, 500), (1, 700))
        ]), encoding="utf-8")
        return proc_root, cgroup_root, history, now

    def _run(
        self, grower_cg: str, *flags: str, extra: tuple[dict, ...] = (), command: str = "report",
    ) -> str:
        proc_root, cgroup_root, history, now = self._tree(grower_cg, extra)
        stdout = io.StringIO()
        with (
            patch("ramcleaner.detect.time.time", return_value=now),
            patch("ramcleaner.cli.time.time", return_value=now),
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            rc = main([
                command, "--rule", "growth", "--proc-root", str(proc_root),
                "--cgroup-root", str(cgroup_root), "--history-file", str(history), *flags,
            ])
        self.assertEqual(rc, 0)
        return stdout.getvalue()

    def _displayed(
        self, grower_cg: str, extra: tuple[dict, ...] = (),
    ) -> list[detect_module.Finding]:
        proc_root, cgroup_root, history, now = self._tree(grower_cg, extra)
        procs, others = scan_processes(proc_root, all_users=True)
        # report and watch pass only the user's own processes; a caller that passes others
        # must still not list another user's process as a unit peer.
        everyone = {**procs, **others}
        findings = detect_module.detect(
            procs, everyone, Config(), 100000.0, 100,
            json.loads(history.read_text(encoding="utf-8")),
            now=now, boot_id="boot-fixture", cgroup_root=cgroup_root, rules=("growth",),
        )
        self.assertEqual([finding.pids for finding in findings], [(30,)])
        return findings_for_approval(findings, Config())

    def _popup_body(self, grower_cg: str, extra: tuple[dict, ...] = ()) -> str:
        return _format_notification(self._displayed(grower_cg, extra)[0])[1]

    def test_service_siblings_are_shown_before_approval(self) -> None:
        unit_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/indexer.service"
        details = self._run(unit_cg, "--details")
        lines = details.splitlines()
        process_at = lines.index(next(line for line in lines if line.startswith("  30  ")))
        self.assertEqual(
            lines[process_at + 1],
            r"  also in indexer.service: 31 index\x1bworker "
            "(if a stopped process is the unit's main process, systemd stops these too)",
        )
        self.assertNotIn("\x1b", details)
        self.assertNotIn("also in", self._run(unit_cg))

        payload = json.loads(self._run(unit_cg, "--json"))
        self.assertEqual([item["unit_peers"] for item in payload["findings"]], [[31]])

        body = self._popup_body(unit_cg)
        self.assertTrue(body.endswith("(PIDs: 30)\n+1 other process in indexer.service"), body)

    def test_several_siblings_use_the_plural_note(self) -> None:
        unit_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/indexer.service"
        extra = ({"pid": 35, "comm": "worker2", "cmdline": ("/usr/bin/worker2",),
                  "rss_kb": 10 * 1024, "ppid": 30},)
        body = self._popup_body(unit_cg, extra)
        self.assertTrue(body.endswith("(PIDs: 30)\n+2 other processes in indexer.service"), body)

        lines = self._run(unit_cg, "--details", extra=extra).splitlines()
        process_at = lines.index(next(line for line in lines if line.startswith("  30  ")))
        self.assertEqual(
            lines[process_at + 1],
            r"  also in indexer.service: 31 index\x1bworker, 35 worker2 "
            "(if a stopped process is the unit's main process, systemd stops these too)",
        )

        payload = json.loads(self._run(unit_cg, "--json", extra=extra))
        self.assertEqual([item["unit_peers"] for item in payload["findings"]], [[31, 35]])

    def test_popup_pids_precede_unit_note(self) -> None:
        unit_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/indexer.service"
        body = self._popup_body(unit_cg)
        note = "+1 other process in indexer.service"
        self.assertIn("(PIDs: 30)", body)
        self.assertIn(note, body)
        self.assertLess(body.index("(PIDs: 30)"), body.index(note), body)
        self.assertTrue(body.endswith(note), body)
        self.assertEqual(body.count(note), 1, body)

    def test_zombie_leader_with_live_threads_is_a_peer(self) -> None:
        unit = "/app.slice/indexer.service"
        extra = (
            {"pid": 35, "comm": "leader", "state": "Z", "threads": 2, "exe": None},
            {"pid": 36, "state": "X", "threads": 2},
            {"pid": 37, "state": "x"},
        )
        self.assertIn(r"31 index\x1bworker, 35 leader ", self._run(unit, "--details", extra=extra))
        item, = json.loads(self._run(unit, "--json", extra=extra))["findings"]
        self.assertEqual(item["unit_peers"], [31, 35])

    def test_terminal_scope_lists_only_its_own_live_tab_processes(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        app = base + "/app-org.kde.konsole-3637.scope"
        target = app + "/main.scope"
        extra = (
            {"pid": 36, "comm": "vim", "cgroup": app + "/tab(9).scope/editor.service"},
            {"pid": 35, "comm": "sh\x1b", "cgroup": app + "/tab(8).scope"},
            {"pid": 37, "cgroup": app + "/tab(10).scope", "state": "Z"},
            {"pid": 38, "cgroup": app + "/tab(11).scope", "uid": 1001},
            {"pid": 39, "cgroup": base + "/app-org.kde.konsole-42.scope/tab(8).scope"},
            {"pid": 40, "cgroup": app + "/helper.scope"},
        )
        details = self._run(target, "--details", extra=extra)
        self.assertIn(r"35 sh\x1b, 36 vim", details)
        self.assertIn("closing the terminal closes its tabs", details)
        self.assertNotIn("systemd", details)
        item, = json.loads(self._run(target, "--json", extra=extra))["findings"]
        self.assertEqual(item["pids"], [30])
        self.assertEqual(item["unit_peers"], [35, 36])
        body = self._popup_body(target, extra)
        self.assertIn("+2 other processes in 2 tabs of app-org.kde.konsole-3637.scope", body)
        self.assertIn("closing the terminal closes its tabs", body)
        self.assertNotIn("systemd", body)

        # The same scan with a target inside one tab must not implicate the other.
        tab = app + "/tab(8).scope"
        self.assertNotIn("other process", self._popup_body(tab, extra))
        self.assertNotIn("closing the terminal", self._run(tab, "--details", extra=extra))

    def test_service_includes_tab_scopes_and_nested_units(self) -> None:
        unit = "/app.slice/terminal.service"
        extra = (
            {"pid": 35, "comm": "shell", "cgroup": unit + "/tab(8).scope"},
            {"pid": 36, "comm": "job", "cgroup": unit + "/build/tools.service"},
        )
        details = self._run(unit + "/main.scope", "--details", extra=extra)
        self.assertIn(r"also in terminal.service: 31 index\x1bworker, 35 shell, 36 job ", details)
        self.assertIn("if a stopped process is the unit's main process", details)
        self.assertIn("+3 other processes in terminal.service", self._popup_body(unit, extra))

    def test_tab_includes_a_process_with_its_own_application_scope(self) -> None:
        app = "/app.slice/app-org.kde.konsole-1.scope"
        extra = (
            {"pid": 35, "cgroup": app + "/tab(8).scope/app-editor-35.scope"},
            {"pid": 36, "cgroup": app + "/app-org.kde.konsole-36.scope/tab(8).scope"},
        )
        item, = json.loads(self._run(app, "--json", extra=extra))["findings"]
        self.assertEqual(item["unit_peers"], [35])

    def test_terminal_service_counts_a_tab_peer_once(self) -> None:
        app = "/app.slice/app-org.kde.konsole@123.service"
        extra = ({"pid": 28, "comm": "shell", "cgroup": app + "/tab(8).scope"},)
        details = self._run(app, "--details", extra=extra)
        self.assertEqual(details.count("28 shell"), 1)
        tab_line = next(line for line in details.splitlines() if "28 shell" in line)
        self.assertIn("closing the terminal closes its tabs", tab_line)
        self.assertNotIn("systemd", tab_line)
        self.assertIn(
            "+1 other process in 1 tab of app-org.kde.konsole@123.service",
            self._popup_body(app, extra),
        )
        item, = json.loads(self._run(app, "--json", extra=extra))["findings"]
        self.assertEqual(item["unit_peers"], [28, 31])

    def test_service_lists_ten_peers_then_gives_a_count(self) -> None:
        unit = "/app.slice/indexer.service"
        extra = tuple({"pid": pid, "comm": "worker"} for pid in range(35, 45))
        ten = self._run(unit, "--details", extra=extra[:-1])
        self.assertIn("43 worker (if a stopped process", ten)
        eleven = self._run(unit, "--details", extra=extra)
        self.assertIn("+11 other processes in indexer.service", eleven)
        self.assertIn("if a stopped process is the unit's main process", eleven)
        self.assertNotIn("35 worker", eleven)
        item, = json.loads(self._run(unit, "--json", extra=extra))["findings"]
        self.assertEqual(item["unit_peers"], [31, *range(35, 45)])

    def test_many_tabs_are_counted_before_clean_prompt_and_in_details(self) -> None:
        app = "/app.slice/app-org.kde.konsole-3637.scope"
        target = app + "/main.scope"
        extra = tuple(
            {"pid": pid, "comm": "shell", "cgroup": f"{app}/tab({pid % 7}).scope/jobs"}
            for pid in range(100, 223)
        )
        count = "+123 other processes in 7 tabs of app-org.kde.konsole-3637.scope"
        details = self._run(target, "--details", extra=extra)
        self.assertIn(count, details)
        self.assertNotIn("100 shell", details)
        item, = json.loads(self._run(target, "--json", extra=extra))["findings"]
        self.assertEqual(item["unit_peers"], list(range(100, 223)))

        answers = iter(("d", "n"))

        def answer(prompt: str) -> str:
            print(prompt)
            return next(answers)

        with (
            patch("ramcleaner.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=answer),
            patch("ramcleaner.cli.stop_finding") as stop,
        ):
            output = self._run(target, extra=extra, command="clean")
        stop.assert_not_called()
        before, after_details, _ = output.split("Stop it? [y/N/d/h/?] ")
        for text in (before, after_details):
            self.assertEqual(text.count(count), 1)
            self.assertIn("closing the terminal closes its tabs", text)
            self.assertNotIn("100 shell", text)

    def test_details_row_ends_with_unit_note(self) -> None:
        unit_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/indexer.service"
        displayed = self._displayed(unit_cg)
        note = "+1 other process in indexer.service"
        for dialog in ("zenity", "kdialog"):
            with self.subTest(dialog=dialog):
                runner = Mock(return_value=subprocess.CompletedProcess([], 1, "", ""))
                run_details_dialog(displayed, 5.0, runner, dialog=dialog)
                argv = runner.call_args.args[0]
                if dialog == "zenity":
                    self.assertTrue(argv[-1].endswith(f"\n{note}"), argv[-1])
                else:
                    label = argv[-2]
                    self.assertTrue(label.endswith(f" — {note}"), label)
                    self.assertIn("PIDs: 30", label)

    def test_scope_cgroups_print_no_siblings(self) -> None:
        for cgroup in (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-indexer-1.scope",
            "/app.slice/app-org.kde.konsole-1.scope/tab(20).scope",
        ):
            with self.subTest(cgroup=cgroup):
                shutil.rmtree(self.root / "tree", ignore_errors=True)
                self.assertNotIn("also in", self._run(cgroup, "--details"))
                payload = json.loads(self._run(cgroup, "--json"))
                self.assertEqual([item["unit_peers"] for item in payload["findings"]], [[]])
                self.assertNotIn("other process", self._popup_body(cgroup))


if __name__ == "__main__":
    unittest.main()
