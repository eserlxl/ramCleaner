# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ramcleaner.owner import resolve_owner
from ramcleaner.procscan import (
    _parse_status,
    clock_ticks,
    oomd_spared,
    read_boot_id,
    read_cgroup_memory,
    read_memory_pressure,
    read_memory_used_percent,
    read_uptime,
    scan_processes,
)
from tests.fakeproc import build_tree, exe_id, write_proc


class ProcscanTest(unittest.TestCase):
    def test_non_utf8_status_is_readable_and_cgroup_bytes_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [{"pid": 42, "uid": 1000, "comm": "app"}])
            status = proc_root / "42/status"
            status.write_bytes(status.read_bytes().replace(b"Name:\tapp", b"Name:\tapp\xff"))
            (proc_root / "42/cgroup").write_bytes(b"0::/app.slice/app-\xff.scope\n")
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(set(procs), {42})
            self.assertEqual(procs[42].uid, 1000)
            self.assertEqual(os.fsencode(procs[42].cgroup), b"/app.slice/app-\xff.scope")

    def test_cgroup_path_round_trips_to_lookup(self) -> None:
        groups = (
            (b"jobs", 10, False, "jobs"),
            (b"jobs ", 20, True, "jobs "),
            (b"jobs\r", 30, False, r"jobs\x0d"),
            (b"jobs\xfe", 40, False, r"jobs\udcfe"),
            (b"jobs\xff", 50, True, r"jobs\udcff"),
            (b"jobs..old", 60, True, "jobs..old"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [{"pid": 42, "uid": 1000}],
                cgroups={os.fsdecode(name): (anon, 0) for name, anon, _, _ in groups},
            )
            spared_dirs = {
                cgroup_root / os.fsdecode(name) for name, _, spared, _ in groups if spared
            }

            def getxattr(path: str | Path, attr: str) -> bytes:
                return b"1" if Path(path) in spared_dirs and attr == "user.oomd_omit" else b"0"

            for name, anon, spared, label in groups:
                with self.subTest(name=name):
                    (proc_root / "42/cgroup").write_bytes(b"0::/" + name + b"\n")
                    cgroup = scan_processes(proc_root, uid=1000)[42].cgroup
                    self.assertEqual(os.fsencode(cgroup), b"/" + name)
                    self.assertEqual(read_cgroup_memory(cgroup_root, cgroup), (anon, 0, 0))
                    self.assertEqual(oomd_spared(cgroup_root, cgroup, getxattr), spared)
                    self.assertEqual(resolve_owner(cgroup)[0].label, label)

    def test_permission_denied_status_skips_only_that_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [{"pid": 10, "uid": 1000}, {"pid": 11, "uid": 1000}],
            )
            denied_inode = (proc_root / "11").stat().st_ino
            original_open = os.open

            def open_file(path: str | Path, flags: int, *, dir_fd: int | None = None) -> int:
                if (
                    path == "status"
                    and dir_fd is not None
                    and os.fstat(dir_fd).st_ino == denied_inode
                ):
                    raise PermissionError("denied")
                return original_open(path, flags, dir_fd=dir_fd)

            with patch("ramcleaner.procscan.os.open", open_file):
                self.assertEqual(set(scan_processes(proc_root=proc_root, uid=1000)), {10})

    def test_non_utf8_comm_and_cmdline_use_replacement_characters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [{"pid": 42, "uid": 1000, "comm": "app"}])
            stat = proc_root / "42/stat"
            stat.write_bytes(stat.read_bytes().replace(b"(app)", b"(app\xff)"))
            (proc_root / "42/cmdline").write_bytes(b"/usr/bin/app\x00--arg=\xff\x00")
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(set(procs), {42})
            self.assertEqual(procs[42].comm, "app\ufffd")
            self.assertEqual(procs[42].cmdline, ("/usr/bin/app", "--arg=\ufffd"))

    def test_command_identity_uses_raw_comm_and_first_argument(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [{"pid": 42, "uid": 1000, "comm": "app"}])
            stat = proc_root / "42/stat"
            original = stat.read_bytes()
            readable = scan_processes(proc_root, uid=1000)[42].exe_id
            self.assertEqual(readable, exe_id(proc_root, 42))

            def command_id(comm: bytes, cmdline: bytes) -> str | None:
                stat.write_bytes(original.replace(b"(app)", b"(" + comm + b")"))
                (proc_root / "42/cmdline").write_bytes(cmdline)
                with patch("ramcleaner.procscan.os.stat", side_effect=PermissionError):
                    return scan_processes(proc_root, uid=1000)[42].exe_id

            baseline = command_id(b"app\xff", b"worker\xff\0--one\0")
            self.assertNotEqual(baseline, readable)
            self.assertEqual(baseline, command_id(b"app\xff", b"worker\xff\0--two\0"))
            self.assertNotEqual(baseline, command_id(b"app\xfe", b"worker\xff\0--one\0"))
            self.assertNotEqual(baseline, command_id(b"app\xff", b"worker\xfe\0--one\0"))

    def test_cmdline_preserves_spaces_in_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [{"pid": 42, "uid": 1000, "cmdline": ("/opt/My App/app", "--x")}],
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(procs[42].cmdline, ("/opt/My App/app", "--x"))

    def test_comm_with_spaces_and_parens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {
                        "pid": 42,
                        "ppid": 1,
                        "state": "R",
                        "comm": "Web Content (1) test",
                        "cmdline": ("/usr/lib/firefox/firefox", "-contentproc"),
                        "uid": 1000,
                        "rss_kb": 204800,
                        "swap_kb": 10240,
                        "utime": 120,
                        "stime": 30,
                        "start_ticks": 98765,
                        "cgroup": "/user.slice/user-1000.slice/app.slice/app-firefox-1.scope",
                    }
                ],
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(set(procs.keys()), {42})
            p = procs[42]
            self.assertEqual(p.comm, "Web Content (1) test")
            self.assertEqual(p.state, "R")
            self.assertEqual(p.ppid, 1)
            self.assertEqual(p.cmdline, ("/usr/lib/firefox/firefox", "-contentproc"))
            self.assertEqual(p.rss_kb, 204800)
            self.assertEqual(p.swap_kb, 10240)
            self.assertEqual(p.cpu_ticks, 150)
            self.assertEqual(p.start_ticks, 98765)

    def test_threads_from_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 10, "uid": 1000, "threads": 2},
                    {"pid": 11, "uid": 1000},
                ],
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(procs[10].threads, 2)
            self.assertEqual(procs[11].threads, 1)

    def test_missing_threads_defaults_to_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [{"pid": 10, "uid": 1000}])
            (proc_root / "10/status").write_text("Uid:\t1000\n", encoding="utf-8")
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(procs[10].threads, 1)

    def test_cgroup_uses_the_unified_line_on_hybrid_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [{"pid": 10, "comm": "foo", "uid": 1000}])
            (proc_root / "10/cgroup").write_text(
                "1:name=systemd:/user.slice/x.scope\n0::/app.slice/app-foo-1.scope\n",
                encoding="utf-8",
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(procs[10].cgroup, "/app.slice/app-foo-1.scope")

    def test_missing_unified_cgroup_line_returns_empty_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 10, "comm": "legacy", "uid": 1000},
                    {"pid": 11, "comm": "blank", "uid": 1000},
                ],
            )
            (proc_root / "10/cgroup").write_text(
                "1:name=systemd:/user.slice/x.scope\n2:cpu:/foo\n",
                encoding="utf-8",
            )
            (proc_root / "11/cgroup").write_text("", encoding="utf-8")
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(procs[10].cgroup, "")
            self.assertEqual(procs[11].cgroup, "")

    def test_garbled_stat_skips_only_that_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 10, "comm": "alive", "uid": 1000},
                    {"pid": 11, "comm": "broken", "uid": 1000},
                ],
            )
            (proc_root / "11/stat").write_text("11 (broken) S\n", encoding="utf-8")
            self.assertEqual(set(scan_processes(proc_root=proc_root, uid=1000)), {10})

    def test_vanished_pid_without_status_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 10, "comm": "alive", "uid": 1000, "rss_kb": 1024},
                    {"pid": 11, "comm": "vanished", "uid": 1000, "omit_status": True},
                ],
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(set(procs.keys()), {10})

    def test_pid_vanishing_after_status_read_is_skipped(self) -> None:
        for missing in ("stat", "cmdline", "cgroup"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp:
                proc_root, _ = build_tree(
                    tmp,
                    [
                        {"pid": 10, "comm": "alive", "uid": 1000},
                        {"pid": 11, "comm": "vanished", "uid": 1000},
                    ],
                )
                (proc_root / f"11/{missing}").unlink()
                procs = scan_processes(proc_root=proc_root, uid=1000)
                self.assertEqual(set(procs.keys()), {10})

    def test_pid_replacement_cannot_mix_snapshot_fields(self) -> None:
        for new_uid in (1000, 1001):
            with self.subTest(new_uid=new_uid), tempfile.TemporaryDirectory() as tmp:
                proc_root = Path(tmp) / "proc"
                pid_dir = write_proc(proc_root, {
                    "pid": 42, "uid": 1000, "comm": "old", "rss_kb": 512,
                    "start_ticks": 10, "cmdline": ("old",), "cgroup": "/old",
                })
                replacement = write_proc(Path(tmp) / "next", {
                    "pid": 42, "uid": new_uid, "comm": "new", "rss_kb": 1024,
                    "start_ticks": 20, "cmdline": ("new",), "cgroup": "/new",
                })
                before = scan_processes(proc_root, uid=1000)

                def replace_after_status(
                    text: str,
                    pid_dir: Path = pid_dir,
                    replacement: Path = replacement,
                    proc_root: Path = proc_root,
                ) -> tuple[int | None, int, int, bool, int | None, int]:
                    pid_dir.rename(proc_root / "retired")
                    replacement.rename(pid_dir)
                    return _parse_status(text)

                with patch("ramcleaner.procscan._parse_status", replace_after_status):
                    during = scan_processes(proc_root, uid=1000)

                after = scan_processes(proc_root, uid=1000)
                self.assertNotEqual(before, after)
                self.assertIn(during, (before, after, {}))

    def test_rss_anon_including_zero_takes_precedence_over_vmrss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = build_tree(tmp, [
                {"pid": 10, "uid": 1000, "rss_kb": 900, "rss_anon_kb": 100, "swap_kb": 7},
                {"pid": 11, "uid": 1000, "rss_kb": None, "rss_anon_kb": 0},
                {"pid": 12, "uid": 1000, "rss_kb": 800},
                {"pid": 13, "uid": 1001, "rss_kb": 700, "rss_anon_kb": 200, "swap_kb": 3},
            ])
            # Field order must not turn a zero anonymous reading into a fallback.
            with (root / "11/status").open("a", encoding="utf-8") as status:
                status.write("VmRSS:\t900 kB\n")
            own, others = scan_processes(root, uid=1000, all_users=True)
            self.assertEqual((own[10].rss_kb, own[10].swap_kb), (100, 7))
            self.assertEqual(own[11].rss_kb, 0)
            self.assertEqual(own[12].rss_kb, 800)
            self.assertEqual((others[13].rss_kb, others[13].swap_kb), (200, 3))

            status = root / "10/status"
            status.write_bytes(status.read_bytes().replace(b"900 kB", b"invalid"))
            self.assertEqual(scan_processes(root, uid=1000)[10].rss_kb, 100)

    def test_uid_filter_and_kernel_thread_without_vmrss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 100, "comm": "mine", "uid": 1000, "rss_kb": None, "swap_kb": None},
                    {"pid": 200, "comm": "other", "uid": 1001, "rss_kb": 4096, "swap_kb": 0},
                ],
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(set(procs.keys()), {100})
            self.assertEqual(procs[100].rss_kb, 0)
            self.assertEqual(procs[100].swap_kb, 0)
            self.assertEqual(procs[100].cmdline, ())

    def test_real_uid_decides_ownership_when_effective_uid_differs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 100, "comm": "setuid-root", "uids": (1000, 0, 0, 0), "rss_kb": 1024},
                    {"pid": 200, "comm": "dropped", "uids": (0, 1000, 1000, 1000), "rss_kb": 2048},
                ],
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            self.assertEqual(set(procs.keys()), {100})

    def test_all_users_keeps_own_scan_and_returns_other_uids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(
                tmp,
                [
                    {"pid": 100, "comm": "mine", "uid": 1000, "rss_kb": 1024, "swap_kb": 2},
                    {"pid": 200, "comm": "other", "uid": 1001, "rss_kb": 4096, "swap_kb": 8},
                ],
            )
            own = scan_processes(proc_root=proc_root, uid=1000)
            own_again, others = scan_processes(proc_root=proc_root, uid=1000, all_users=True)
            self.assertEqual(own_again, own)
            self.assertEqual(set(own), {100})
            self.assertEqual(set(others), {200})
            self.assertEqual(others[200].uid, 1001)
            self.assertEqual(others[200].rss_kb, 4096)
            self.assertEqual(others[200].swap_kb, 8)

    def test_foreign_memory_survives_unreadable_cmdline(self) -> None:
        cgroup = "/system.slice/postgres.service"
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [
                {"pid": 20, "uid": 0, "cgroup": cgroup, "rss_kb": 4096, "swap_kb": 1024},
            ])
            original_open = os.open
            reads: list[str] = []

            def spy_open(path: str | Path, flags: int, *, dir_fd: int | None = None) -> int:
                if dir_fd is not None:
                    reads.append(os.fspath(path))
                    if path == "cmdline":
                        raise PermissionError("denied")
                return original_open(path, flags, dir_fd=dir_fd)

            with (
                patch("ramcleaner.procscan.os.open", spy_open),
                patch("ramcleaner.procscan._file_id") as file_id,
            ):
                own, others = scan_processes(proc_root, uid=1000, all_users=True)

            self.assertCountEqual(reads, ["status", "cgroup"])
            file_id.assert_not_called()
            self.assertEqual(own, {})
            foreign = others[20]
            self.assertEqual((foreign.pid, foreign.uid, foreign.cgroup), (20, 0, cgroup))
            self.assertEqual((foreign.rss_kb, foreign.swap_kb), (4096, 1024))

    def test_read_cgroup_memory(self) -> None:
        cg_path = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo-1.scope"
        zswap_cg_path = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-bar-1.scope"
        with tempfile.TemporaryDirectory() as tmp:
            _, cgroup_root = build_tree(
                tmp,
                [],
                cgroups={
                    cg_path: (1048576, 524288),
                    zswap_cg_path: (2097152, 1048576, 262144),
                },
            )
            self.assertEqual(read_cgroup_memory(cgroup_root, cg_path), (1048576, 524288, 0))
            self.assertEqual(
                read_cgroup_memory(cgroup_root, zswap_cg_path),
                (2097152, 1048576, 262144),
            )
            self.assertIsNone(read_cgroup_memory(cgroup_root, "/missing.scope"))
            (cgroup_root / "memory.stat").write_text("anon 9999999\n", encoding="utf-8")
            (cgroup_root / "memory.swap.current").write_text("8888888\n", encoding="utf-8")
            self.assertIsNone(read_cgroup_memory(cgroup_root, "/"))
            self.assertIsNone(read_cgroup_memory(cgroup_root, ""))
            cg_dir = cgroup_root / cg_path.lstrip("/")
            (cg_dir / "memory.current").write_text("9999999999\n", encoding="utf-8")
            (cg_dir / "memory.stat").write_text("file 9999999999\nanon 1048576\n", encoding="utf-8")
            self.assertEqual(read_cgroup_memory(cgroup_root, cg_path), (1048576, 524288, 0))
            for contents in ("file 99\n", "anon bad\n", "anon\n"):
                with self.subTest(contents=contents):
                    (cg_dir / "memory.stat").write_text(contents, encoding="utf-8")
                    self.assertIsNone(read_cgroup_memory(cgroup_root, cg_path))

    def test_missing_swap_file_keeps_anon(self) -> None:
        cg_path = "/app.slice/app-foo.scope"
        with tempfile.TemporaryDirectory() as tmp:
            _, cgroup_root = build_tree(tmp, [], cgroups={cg_path: (4096, 0, 1024)})
            (cgroup_root / cg_path.lstrip("/") / "memory.swap.current").unlink()
            self.assertEqual(read_cgroup_memory(cgroup_root, cg_path), (4096, 0, 1024))

    def test_parent_components_block_cgroup_lookups(self) -> None:
        root = Path("fixture/cgroup")
        with (
            patch.object(Path, "read_text", autospec=True) as read_text,
            patch("ramcleaner.procscan.os.getxattr", return_value=b"1") as getxattr,
        ):
            for cgroup in ("/../sibling", "/child/../sibling", "child/.."):
                with self.subTest(cgroup=cgroup):
                    self.assertIsNone(read_cgroup_memory(root, cgroup))
                    self.assertFalse(oomd_spared(root, cgroup))
                    with self.assertRaises(ValueError):
                        oomd_spared(root, cgroup, strict=True)
            read_text.assert_not_called()
            getxattr.assert_not_called()

    def test_read_cgroup_memory_permission_denied_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cg_path = "/app.slice/app-foo.scope"
            _, cgroup_root = build_tree(tmp, [], cgroups={cg_path: (1048576, 524288)})
            with patch.object(
                Path, "read_text", autospec=True, side_effect=PermissionError("denied"),
            ) as read_text:
                self.assertIsNone(read_cgroup_memory(cgroup_root, cg_path))
            read_text.assert_called_once_with(
                cgroup_root / cg_path.lstrip("/") / "memory.stat", encoding="utf-8",
            )

    def test_read_boot_id_custom_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_a, _ = build_tree(f"{tmp}/a", [], boot_id="boot-a")
            proc_b, _ = build_tree(f"{tmp}/b", [], boot_id="boot-b")
            self.assertEqual(read_boot_id(proc_a), "boot-a")
            self.assertEqual(read_boot_id(proc_b), "boot-b")

    def test_read_boot_id_default_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [])
            self.assertEqual(read_boot_id(proc_root), "boot-fixture")

    def test_undecodable_boot_id_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [])
            (proc_root / "sys/kernel/random/boot_id").write_bytes(b"boot-\xff\n")
            self.assertIsNone(read_boot_id(proc_root))

    def test_read_boot_id_permission_denied_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [])
            boot = proc_root / "sys/kernel/random/boot_id"
            with patch.object(
                Path, "read_text", autospec=True, side_effect=PermissionError("denied"),
            ) as read_text:
                self.assertIsNone(read_boot_id(proc_root))
            read_text.assert_called_once_with(boot, encoding="utf-8")

    def test_read_boot_id_absent_or_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [], boot_id=None)
            self.assertIsNone(read_boot_id(proc_root))
            boot = proc_root / "sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True, exist_ok=True)
            boot.write_text(" \n", encoding="utf-8")
            self.assertIsNone(read_boot_id(proc_root))
            boot.unlink()
            boot.mkdir()
            self.assertIsNone(read_boot_id(proc_root))

    def test_uptime_and_clock_ticks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [], uptime=123456.75)
            self.assertEqual(read_uptime(proc_root), 123456.75)
        with patch("ramcleaner.procscan.os.sysconf", return_value=250) as sysconf:
            self.assertEqual(clock_ticks(), 250)
        sysconf.assert_called_once_with("SC_CLK_TCK")

    def test_read_memory_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [])
            self.assertIsNone(read_memory_pressure(proc_root))
            pressure_file = proc_root / "pressure/memory"
            pressure_file.parent.mkdir(parents=True, exist_ok=True)
            pressure_file.write_text(
                "some avg10=0.00 avg60=2.00 avg300=0.50 total=12345\n"
                "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                encoding="utf-8",
            )
            self.assertEqual(read_memory_pressure(proc_root), 2.0)

            pressure_file.write_text(
                "full avg10=1.00 avg60=9.00 avg300=0.00 total=10\n"
                "some avg10=4.00 avg60=12.75 avg300=3.50 total=99\n",
                encoding="utf-8",
            )
            self.assertEqual(read_memory_pressure(proc_root), 12.75)

            for value in (0.0, 100.0):
                with self.subTest(value=value):
                    pressure_file.write_text(f"some avg60={value:.2f}\n", encoding="utf-8")
                    self.assertEqual(read_memory_pressure(proc_root), value)

            with patch.object(
                Path, "read_text", autospec=True, side_effect=PermissionError("denied")
            ) as read_text:
                self.assertIsNone(read_memory_pressure(proc_root))
            read_text.assert_called_once_with(pressure_file, encoding="utf-8")

            for malformed in (
                "",
                "full avg10=0.00 avg60=5.00 avg300=0.00 total=0\n",
                "some avg10=0.00 avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=bad avg300=0.00 total=0\n",
                "some avg10=0.00 avg60= avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=nan avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=inf avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=-1.00 avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=100.01 avg300=0.00 total=0\n",
            ):
                with self.subTest(malformed=malformed):
                    pressure_file.write_text(malformed, encoding="utf-8")
                    self.assertIsNone(read_memory_pressure(proc_root))

            pressure_file.write_bytes(b"some avg60=\xff\n")
            self.assertIsNone(read_memory_pressure(proc_root))

            pressure_file.unlink()
            pressure_file.mkdir()
            self.assertIsNone(read_memory_pressure(proc_root))

    def test_read_memory_used_percent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, [])
            self.assertIsNone(read_memory_used_percent(proc_root))
            meminfo_file = proc_root / "meminfo"
            meminfo_file.write_text(
                "MemTotal:       16000000 kB\n"
                "MemFree:         2000000 kB\n"
                "MemAvailable:    8000000 kB\n"
                "Buffers:          500000 kB\n",
                encoding="utf-8",
            )
            self.assertEqual(read_memory_used_percent(proc_root), 50.0)

            meminfo_file.write_text(
                "MemAvailable:    2000000 kB\n"
                "MemTotal:       10000000 kB\n",
                encoding="utf-8",
            )
            self.assertEqual(read_memory_used_percent(proc_root), 80.0)

            for total, available, expected in (
                (1000, 1000, 0.0),
                (1000, 0, 100.0),
                (100000, 20001, 79.9),
                (100000, 20000, 80.0),
                (100000, 19999, 80.0),
                (1000000, 1, 99.9),
                (3, 1, 66.6),
            ):
                with self.subTest(total=total, available=available):
                    meminfo_file.write_text(
                        f"MemTotal: {total} kB\nMemAvailable: {available} kB\n",
                        encoding="utf-8",
                    )
                    self.assertEqual(read_memory_used_percent(proc_root), expected)

            meminfo_file.write_text("MemTotal: 1000\nMemAvailable: 250\n", encoding="utf-8")
            self.assertEqual(read_memory_used_percent(proc_root), 75.0)

            with patch.object(
                Path, "read_text", autospec=True, side_effect=PermissionError("denied")
            ) as read_text:
                self.assertIsNone(read_memory_used_percent(proc_root))
            read_text.assert_called_once_with(meminfo_file, encoding="utf-8")

            for malformed in (
                "",
                "MemTotal: 1000 kB\n",
                "MemAvailable: 500 kB\n",
                "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
                "MemTotal: -100 kB\nMemAvailable: 0 kB\n",
                "MemTotal: 1000 kB\nMemAvailable: -1 kB\n",
                "MemTotal: 1000 kB\nMemAvailable: 1001 kB\n",
                "MemTotal: bad kB\nMemAvailable: 500 kB\n",
                "MemTotal: 1000 kB\nMemAvailable: bad kB\n",
                "MemTotal: 1000.5 kB\nMemAvailable: 500 kB\n",
                "MemTotal:\nMemAvailable: 500 kB\n",
                "MemTotal: 1000 kB\nMemAvailable:\n",
                "MemTotal: 1000 MB\nMemAvailable: 500 kB\n",
                "MemTotal: 1000 kB extra\nMemAvailable: 500 kB\n",
                "MemTotal: 1_000 kB\nMemAvailable: 500 kB\n",
            ):
                with self.subTest(malformed=malformed):
                    meminfo_file.write_text(malformed, encoding="utf-8")
                    self.assertIsNone(read_memory_used_percent(proc_root))

            meminfo_file.write_bytes(b"MemTotal: 1000 kB\nMemAvailable: \xff kB\n")
            self.assertIsNone(read_memory_used_percent(proc_root))

            meminfo_file.unlink()
            meminfo_file.mkdir()
            self.assertIsNone(read_memory_used_percent(proc_root))

    def test_foreign_uid_skips_stat_cmdline_and_cgroup_when_not_all_users(self) -> None:
        specs = [
            {"pid": 10, "ppid": 1, "comm": "mine", "uid": 1000},
            {"pid": 20, "ppid": 1, "comm": "rootproc", "uid": 0},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, _ = build_tree(tmp, specs)
            own_inode = (proc_root / "10").stat().st_ino
            foreign_inode = (proc_root / "20").stat().st_ino
            reads: dict[int, list[str]] = {own_inode: [], foreign_inode: []}
            original_open = os.open

            def spy_open(path: str | Path, flags: int, *, dir_fd: int | None = None) -> int:
                if dir_fd is not None:
                    reads[os.fstat(dir_fd).st_ino].append(os.fspath(path))
                return original_open(path, flags, dir_fd=dir_fd)

            with patch("ramcleaner.procscan.os.open", spy_open):
                own = scan_processes(proc_root=proc_root, uid=1000)

            self.assertEqual(set(own), {10})
            self.assertEqual(reads[foreign_inode], ["status"])
            self.assertCountEqual(reads[own_inode], ["status", "stat", "cmdline", "cgroup"])

            own_all, others = scan_processes(proc_root=proc_root, uid=1000, all_users=True)
            self.assertEqual(set(own_all), {10})
            self.assertEqual(set(others), {20})


if __name__ == "__main__":
    unittest.main()
