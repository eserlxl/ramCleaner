# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import errno
import tempfile
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

from ramcleaner.config import Config
from ramcleaner.detect import (
    ProcessChange,
    _is_browser_child,
    command_key,
    command_label,
    detect,
    format_age,
    format_size,
    is_protected,
    job_key,
    memory_changes,
)
from ramcleaner.history import load_history, write_json_atomic
from ramcleaner.procscan import oomd_spared, scan_processes
from ramcleaner.watch import format_finding
from tests.fakeproc import build_tree, write_proc


class DetectFixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cgroup = "/app.slice/app-org.kde.yakuake-1.scope/tab(850422).scope"
        proc_root, cgroup_root = build_tree(
            temporary.name,
            [
                {"pid": pid, "ppid": 20, "comm": "bun",
                 "cmdline": ("/usr/bin/bun", "--silent", "/opt/context-mode/start.mjs"),
                 "rss_kb": 256 * 1024, "swap_kb": 64 * 1024,
                 "start_ticks": 100, "cpu_ticks": 10,
                 "cgroup": self.cgroup + f"/child-{pid}.scope"}
                for pid in range(10, 15)
            ],
        )
        self.cgroup_root = cgroup_root
        self.procs = scan_processes(proc_root)
        for target, value in (
            ("ramcleaner.detect.os.getpid", 9000),
            ("ramcleaner.detect.os.getppid", 9001),
            ("ramcleaner.detect.time.time", 1000000),
        ):
            mock = patch(target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def findings(
        self,
        *,
        first=None,
        second=None,
        config=None,
        history=None,
        boot_id="boot-fixture",
        cgroup_root=None,
    ):
        return detect(
            self.procs if first is None else first,
            self.procs if second is None else second,
            config or Config(), 100000, 100, history or [],
            boot_id=boot_id,
            cgroup_root=self.cgroup_root if cgroup_root is None else cgroup_root,
        )

    def growth_history(self, sizes=(100, 200, 300, 612), *, identity="10:100"):
        return [
            {"time": 1000000 - (len(sizes) - index) * 100, "boot_id": "boot-fixture",
             "procs": {identity: size * 1024}, "exe_ids": {identity: self.procs[10].exe_id},
             "zombies": []}
            for index, size in enumerate(sizes)
        ]

    def zombie_entry(self, parents: dict[str, str], stamp: float = 999900) -> dict:
        return {"time": stamp, "boot_id": "boot-fixture", "procs": {},
                "zombies": list(parents), "zombie_parents": parents}


class DetectTest(DetectFixture):
    def test_command_key(self) -> None:
        proc = self.procs[10]
        self.assertEqual(command_key(proc), ("bun", "/opt/context-mode/start.mjs"))
        self.assertEqual(command_key(replace(proc, cmdline=())), ("bun", ""))
        self.assertEqual(command_key(replace(proc, cmdline=("/usr/bin/bun", "--silent"))),
                         ("bun", ""))
        shared = ("/usr/bin/python3", "-W", "ignore")
        self.assertEqual(
            command_key(replace(proc, cmdline=shared + ("a.py",))),
            ("python3", "ignore"),
        )
        self.assertEqual(
            command_key(replace(proc, cmdline=shared + ("d.py",))),
            ("python3", "ignore"),
        )
        self.assertEqual(
            command_key(replace(proc, cmdline=("/usr/bin/python3", "", "server.py"))),
            ("python3", "server.py"),
        )
        self.assertEqual(
            command_key(replace(proc, comm="tokio/worker-1", cmdline=())),
            ("tokio/worker-1", ""),
        )
        self.assertEqual(
            command_key(replace(proc, comm="pool/", cmdline=("", ""))),
            ("pool/", ""),
        )
        for rewritten, comm in (
            (("sshd: alice@pts/0",), "sshd"),
            (("postgres: 16/main", "", ""), "postgres"),
            (("/usr/lib/electron/electron /opt/app/app.asar",), "electron"),
            (("worker/", "job.py"), "worker"),
        ):
            with self.subTest(rewritten=rewritten):
                self.assertEqual(
                    command_key(replace(proc, comm=comm, cmdline=rewritten)),
                    (comm, ""),
                )

    def test_blanked_cmdline_uses_comm(self) -> None:
        for blanked in (("", ""), ("   ", ""), ("   ",)):
            with self.subTest(blanked=blanked):
                procs = {
                    pid: replace(self.procs[pid], comm=comm, cmdline=blanked)
                    for pid, comm in ((10, "worker-a"), (11, "worker-b"))
                }
                tail = tuple(blanked[1:])
                for proc in procs.values():
                    self.assertEqual(command_key(proc), (proc.comm, ""))
                    self.assertEqual(
                        job_key("idle-clones", proc),
                        f"idle-clones:{(proc.comm, tail)}",
                    )
                findings = self.findings(
                    first=procs,
                    second=procs,
                    config=Config(min_clones=1, min_group_mb=0),
                )
                self.assertEqual(
                    [finding.pids for finding in findings], [(10,), (11,)]
                )
                for finding, proc in zip(findings, procs.values()):
                    self.assertEqual(
                        finding.key,
                        f"idle-clones:{self.cgroup}:{(proc.comm, tail)}",
                    )
                    self.assertEqual(finding.ignore_key, job_key("idle-clones", proc))
                    self.assertEqual(
                        finding.reason,
                        f"1 idle copies of {proc.comm}, running for at least 27 h",
                    )

                limited = self.findings(
                    first=procs,
                    second=procs,
                    config=Config(
                        min_clones=1,
                        min_group_mb=0,
                        idle_group_limits=((("worker-a",), 9999),),
                    ),
                )
                self.assertEqual([finding.pids for finding in limited], [(11,)])

        spaced_arg = replace(self.procs[10], comm="python3", cmdline=("   ", "worker.py"))
        self.assertEqual(command_key(spaced_arg), ("python3", "worker.py"))
        non_blank = replace(self.procs[10], comm="bun", cmdline=(" /usr/bin/bun ", "app.js"))
        self.assertEqual(
            job_key("idle-clones", non_blank),
            f"idle-clones:{(' /usr/bin/bun ', ('app.js',))}",
        )

    def test_idle_clones(self) -> None:
        finding, = self.findings()
        self.assertEqual(finding.rule, "idle-clones")
        self.assertEqual(finding.owner_label, "org.kde.yakuake tab 850422")
        self.assertEqual(finding.pids, (10, 11, 12, 13, 14))
        self.assertEqual(finding.procs, tuple(self.procs[pid] for pid in (10, 11, 12, 13, 14)))
        self.assertEqual(finding.rss_kb, 5 * 256 * 1024)
        self.assertEqual(finding.swap_kb, 5 * 64 * 1024)
        self.assertEqual(
            finding.key,
            f"idle-clones:{self.cgroup}:{('/usr/bin/bun', ('--silent', '/opt/context-mode/start.mjs'))}",
        )
        self.assertEqual(
            finding.reason,
            "5 idle copies of bun start.mjs, running for at least 27 h",
        )
        changed = {pid: replace(proc, rss_kb=proc.rss_kb + 1)
                   for pid, proc in self.procs.items()}
        self.assertEqual(self.findings(second=changed)[0].key, finding.key)

    def test_idle_clones_exclude_shared_memory(self) -> None:
        root, self.cgroup_root = build_tree(self.cgroup_root.parent / "shared", [
            {"pid": pid, "cmdline": ("worker",), "rss_kb": 260 * 1024,
             "rss_anon_kb": 4 * 1024, "rss_shmem_kb": 256 * 1024}
            for pid in range(40, 44)
        ])
        workers = scan_processes(root)
        self.assertEqual(self.findings(first=workers, second=workers), [])
        finding, = self.findings(first=workers, second=workers, config=Config(min_group_mb=16))
        self.assertEqual(finding.rss_kb, 16 * 1024)

    def test_prefork_supervisor_is_excluded_from_idle_clones(self) -> None:
        supervisor = replace(self.procs[10], pid=4100, rss_kb=192 * 1024, swap_kb=64 * 1024)
        first = {4100: supervisor}
        for pid in (4101, 4102, 4103, 4199):
            first[pid] = replace(supervisor, pid=pid, ppid=4100)
        second = {**first, 4199: replace(first[4199], cpu_ticks=first[4199].cpu_ticks + 1)}
        for config in (Config(), Config(min_group_mb=0)):
            self.assertEqual(self.findings(first=first, second=second, config=config), [])

        first[4104] = second[4104] = replace(first[4103], pid=4104)
        finding, = self.findings(first=first, second=second)
        self.assertEqual(finding.pids, (4101, 4102, 4103, 4104))
        self.assertEqual(finding.procs, tuple(second[pid] for pid in finding.pids))
        self.assertEqual(finding.rss_kb, 4 * 192 * 1024)
        self.assertEqual(finding.swap_kb, 4 * 64 * 1024)
        lighter = {**second, 4104: replace(second[4104], rss_kb=second[4104].rss_kb - 1)}
        self.assertEqual(self.findings(first=first, second=lighter), [])

        # A candidate's only child can be a busy worker that just appeared.
        child = replace(second[4199], pid=4200, ppid=4104, state="R")
        second[4200] = child
        self.assertEqual(self.findings(first=first, second=second), [])
        for other in (replace(child, state="Z"), replace(child, tty_nr=34817)):
            second[4200] = other
            self.assertEqual(self.findings(first=first, second=second), [finding])

        # The worker may have moved to another folder, hide its folder or run in a nested service.
        for change in ({"cwd_id": "9:9"}, {"cwd_id": None}, {"cgroup": child.cgroup + "/pool.service"}):
            with self.subTest(change=change):
                second[4200] = replace(child, state="S", **change)
                self.assertEqual(self.findings(first=first, second=second), [])

        # A live thread group still identifies its supervisor, but its Z leader cannot count.
        first[4200] = second[4200] = replace(child, state="Z", threads=2)
        self.assertEqual(self.findings(first=first, second=second), [])

    def test_idle_helper_with_cpu_active_child_is_excluded(self) -> None:
        helper = replace(
            self.procs[10], tty_nr=34817, start_ticks=(100000 - 8 * 3600) * 100,
            rss_kb=240 * 1024, swap_kb=60 * 1024,
        )
        first = {pid: replace(helper, pid=pid) for pid in range(4100, 4104)}
        child = replace(
            self.procs[11], pid=4199, ppid=4100, tty_nr=helper.tty_nr, comm="gzip",
            cmdline=("/usr/bin/gzip",), exe_id="1:99", start_ticks=99990 * 100,
        )
        first[child.pid] = child
        active = replace(child, cpu_ticks=child.cpu_ticks + 200)
        second = {**first, child.pid: active}
        self.assertEqual(self.findings(first=first, second=second), [])

        # The busy child may run in a service nested in the helper's owner.
        nested = {"cgroup": child.cgroup + "/compile.service"}
        self.assertEqual(self.findings(
            first={**first, child.pid: replace(child, **nested)},
            second={**second, child.pid: replace(active, **nested)},
        ), [])

        first[4104] = second[4104] = replace(helper, pid=4104)
        finding, = self.findings(first=first, second=second)
        self.assertEqual(finding.pids, (4101, 4102, 4103, 4104))
        self.assertEqual(finding.procs, tuple(second[pid] for pid in finding.pids))
        self.assertEqual(finding.rss_kb + finding.swap_kb, 1200 * 1024)

        for change in (
            {"tty_nr": 34818}, {"cgroup": "/other.scope"}, {"ppid": 4101},
            {"start_ticks": child.start_ticks + 1}, {"state": "Z"}, {"cpu_ticks": child.cpu_ticks},
        ):
            with self.subTest(change=change):
                second[child.pid] = replace(active, **change)
                finding, = self.findings(first=first, second=second)
                self.assertEqual(finding.pids, (4100, 4101, 4102, 4103, 4104))

    def test_active_threads_of_zombie_leader_spare_waiting_parent(self) -> None:
        helper = replace(
            self.procs[10], pid=30, ppid=10, comm="helper", cmdline=(), exe_id=None,
            state="Z", threads=2,
        )
        active = replace(helper, cpu_ticks=helper.cpu_ticks + 1)
        for before, after, expected in (
            (replace(helper, state="S"), active, (11, 12, 13, 14)),
            (helper, active, (11, 12, 13, 14)),
            (helper, helper, (10, 11, 12, 13, 14)),
            (helper, replace(active, threads=1), (10, 11, 12, 13, 14)),
        ):
            with self.subTest(state=before.state, threads=after.threads, ticks=after.cpu_ticks):
                finding, = self.findings(
                    first={**self.procs, 30: before}, second={**self.procs, 30: after},
                )
                self.assertEqual(finding.pids, expected)

    def test_io_blocked_descendant_spares_idle_helper(self) -> None:
        helper = replace(
            self.procs[10], comm="backup-helper", cmdline=("/usr/bin/backup-helper",),
            start_ticks=(100000 - 8 * 3600) * 100, swap_kb=0,
        )
        sleeping = {pid: replace(helper, pid=pid) for pid in range(4100, 4104)}
        tar = replace(
            helper, pid=4199, ppid=4100, comm="tar", cmdline=("/usr/bin/tar",),
            exe_id="1:99", start_ticks=99990 * 100,
        )
        sleeping[tar.pid] = tar
        finding, = self.findings(first=sleeping, second=sleeping)
        self.assertEqual(finding.pids, (4100, 4101, 4102, 4103))

        blocked = {**sleeping, tar.pid: replace(tar, state="D")}
        extra = {4104: replace(helper, pid=4104)}
        for first, second in ((blocked, blocked), (blocked, sleeping), (sleeping, blocked)):
            with self.subTest(first=first[tar.pid].state, second=second[tar.pid].state):
                self.assertEqual(self.findings(first=first, second=second), [])
                finding, = self.findings(first=first | extra, second=second | extra)
                self.assertEqual(finding.pids, (4101, 4102, 4103, 4104))
                self.assertEqual(finding.rss_kb, 1024**2)

    def test_build_activity_excludes_waiting_helper(self) -> None:
        helper = replace(self.procs[10], tty_nr=34817, rss_kb=256 * 1024, swap_kb=0)
        helpers = {pid: replace(helper, pid=pid) for pid in range(4100, 4104)}
        make = replace(
            self.procs[11], pid=4200, ppid=4100, tty_nr=helper.tty_nr, comm="make",
            cmdline=("make",), exe_id="1:20", start_ticks=99900 * 100,
        )
        compiler = replace(
            make, pid=4201, ppid=make.pid, comm="cc1", cmdline=("cc1",),
            exe_id="1:21", start_ticks=99990 * 100,
        )
        first = {**helpers, make.pid: make, compiler.pid: compiler}
        compiling = replace(compiler, cpu_ticks=compiler.cpu_ticks + 100)
        make_after_reap = replace(make, child_cpu_ticks=make.child_cpu_ticks + 100)
        extra = {4104: replace(helper, pid=4104)}
        for case, second in (
            ("live compiler", {**first, compiler.pid: compiling}),
            ("reaped compiler", {**helpers, make.pid: make_after_reap}),
        ):
            with self.subTest(case=case):
                self.assertEqual(self.findings(first=first, second=second), [])
                finding, = self.findings(first=first | extra, second=second | extra)
                self.assertEqual(finding.rule, "idle-clones")
                self.assertEqual(finding.pids, (4101, 4102, 4103, 4104))
                self.assertEqual(finding.rss_kb + finding.swap_kb, 1024**2)

        other_terminal = replace(make, tty_nr=34818)
        other_owner = replace(make, cgroup="/other.scope")
        for case, before, after in (
            ("different terminal", other_terminal, other_terminal),
            ("different owner", other_owner, other_owner),
            ("reused make PID", make, replace(make, start_ticks=make.start_ticks + 1)),
            ("reparented make", replace(make, ppid=4101), make),
            ("exited make", make, replace(make, state="Z")),
        ):
            with self.subTest(case=case):
                finding, = self.findings(
                    first={**first, make.pid: before},
                    second={**first, make.pid: after, compiler.pid: compiling},
                )
                self.assertEqual(finding.pids, (4100, 4101, 4102, 4103))

    def test_seven_hour_clones_exceed_six_hour_minimum(self) -> None:
        procs = {
            pid: replace(proc, start_ticks=(100000 - 7 * 3600) * 100)
            for pid, proc in self.procs.items()
        }
        finding, = self.findings(
            first=procs, second=procs, config=Config(min_age_hours=6),
        )
        self.assertEqual(finding.rule, "idle-clones")
        self.assertEqual(finding.pids, (10, 11, 12, 13, 14))

    def test_io_blocked_processes_are_not_idle_clones(self) -> None:
        blocked = {pid: replace(proc, state="D") for pid, proc in self.procs.items()}
        # Each scan is checked on its own: blocked in either one is not idle.
        for first, second in ((self.procs, blocked), (blocked, self.procs)):
            with self.subTest(first_state=first[10].state, second_state=second[10].state):
                self.assertEqual(self.findings(first=first, second=second), [])
        self.assertTrue(self.findings(first=self.procs, second=self.procs))

    def test_idle_clones_respect_controlling_terminal(self) -> None:
        pane_a = (10, 11, 12, 13)
        pane_b = (20, 21, 22, 23)
        detached = (50, 51, 52, 53)
        terminals = (
            (34817, pane_a), (34818, pane_b), (34819, (30,)), (34820, (40,)), (0, detached),
        )
        proc_root, cgroup_root = build_tree(self.cgroup_root.parent / "panes", [
            {"pid": pid, "comm": "python3", "cmdline": ("python3",), "tty_nr": tty_nr,
             "cgroup": "/app.slice/tmux.service", "rss_kb": 256 * 1024}
            for tty_nr, pids in terminals for pid in pids
        ])
        procs = scan_processes(proc_root)
        one_per_pane = {pid: procs[pid] for pid in (10, 20, 30, 40)}
        self.assertEqual(
            self.findings(first=one_per_pane, second=one_per_pane, cgroup_root=cgroup_root), [],
        )

        findings = self.findings(first=procs, second=procs, cgroup_root=cgroup_root)
        self.assertCountEqual([f.pids for f in findings], [pane_a, pane_b, detached])
        self.assertEqual(len({f.key for f in findings}), 3)
        self.assertEqual({f.ignore_key for f in findings}, {job_key("idle-clones", procs[10])})

        shared = {pid: procs[pid] for pid in pane_a}
        before_move = {**shared, 10: replace(shared[10], tty_nr=34818)}
        self.assertEqual(
            self.findings(first=before_move, second=shared, cgroup_root=cgroup_root), [],
        )

    def test_idle_clones_with_different_executable_paths_stay_apart(self) -> None:
        procs = {
            pid: replace(self.procs[pid], comm="helper", cmdline=(executable, "--worker"))
            for pid, executable in zip(
                range(10, 14), ("/opt/a/helper", "/opt/a/helper", "/opt/b/helper", "/opt/b/helper"),
            )
        }
        self.assertEqual(self.findings(first=procs, second=procs), [])
        findings = self.findings(
            first=procs, second=procs, config=Config(min_clones=2, min_group_mb=0),
        )
        self.assertEqual([finding.pids for finding in findings], [(10, 11), (12, 13)])
        self.assertEqual(
            [finding.key for finding in findings],
            [f"idle-clones:{self.cgroup}:{(executable, ('--worker',))}"
             for executable in ("/opt/a/helper", "/opt/b/helper")],
        )
        for finding in findings:
            self.assertEqual(
                finding.reason, "2 idle copies of helper, running for at least 27 h",
            )

    def test_raw_argv_separates_clone_groups_and_job_keys(self) -> None:
        cmdline = ("/usr/bin/bun", "/jobs/\ufffd")
        paths = (b"/jobs/\xfe", b"/jobs/\xff", b"/jobs/\xfe", b"/jobs/\xff", cmdline[1].encode())
        procs = {
            pid: replace(self.procs[pid], cmdline=cmdline, cmdline_bytes=(b"/usr/bin/bun", path))
            for pid, path in enumerate(paths, 10)
        }
        config = Config(min_clones=2, min_group_mb=0)
        singles = {pid: procs[pid] for pid in (10, 11)}
        self.assertEqual(self.findings(first=singles, second=singles, config=config), [])

        findings = self.findings(first=procs, second=procs, config=config)
        self.assertCountEqual([finding.pids for finding in findings], [(10, 12), (11, 13)])
        self.assertEqual(len({finding.key for finding in findings}), 2)
        hide_keys = {finding.ignore_key for finding in findings}
        self.assertEqual(len(hide_keys), 2)
        self.assertEqual(hide_keys, {job_key("idle-clones", procs[pid]) for pid in (10, 11)})

        legacy_key = f"idle-clones:{(cmdline[0], cmdline[1:])}"
        self.assertEqual(job_key("idle-clones", procs[14]), legacy_key)
        self.assertNotIn(legacy_key, hide_keys)

    def test_clone_identity_distinguishes_binary_and_cwd(self) -> None:
        root = self.cgroup_root.parent
        for project in ("a", "b"):
            (root / project).mkdir()
            (root / project / "python").touch()
        (root / "alias-a").symlink_to(root / "a")
        contexts = (
            ("a", "a"), ("alias-a", "alias-a"),
            ("b", "a"), ("b", "a"),
            ("a", "b"), ("a", "b"),
            ("missing", "a"), ("missing", "a"),
            ("a", "missing"), ("a", "missing"),
        )
        proc_root, _ = build_tree(root, [
            {"pid": pid, "comm": "python", "cmdline": ("python", "worker.py"),
             "exe": root / binary_dir / "python", "cwd": root / work_dir,
             "cgroup": self.cgroup, "rss_kb": 1024}
            for pid, (binary_dir, work_dir) in enumerate(contexts, 10)
        ])
        procs = scan_processes(proc_root)
        config = Config(min_clones=3, min_group_mb=0)
        self.assertEqual(self.findings(first=procs, second=procs, config=config), [])

        findings = self.findings(first=procs, second=procs, config=replace(config, min_clones=2))
        self.assertCountEqual([f.pids for f in findings], [(10, 11), (12, 13), (14, 15), (16, 17)])
        self.assertEqual(len({f.key for f in findings}), 4)

    def test_language_servers_group_by_working_directory(self) -> None:
        root = self.cgroup_root.parent
        for project in ("a", "b", "c", "d"):
            (root / project).mkdir()
        group = (10, 11, 12, 13)
        for projects, expected in (
            (("a", "b", "c", "d"), []),
            (("a", "a", "b", "b"), []),
            (("missing",) * 4, []),
            (("a",) * 4, [group]),
            (("a",) * 4 + ("b",) * 4, [group, (14, 15, 16, 17)]),
        ):
            with self.subTest(projects=projects):
                proc_root, cgroup_root = build_tree(root / "-".join(projects), [
                    {"pid": pid, "comm": "rust-analyzer", "cmdline": ("/usr/bin/rust-analyzer",),
                     "cwd": root / project, "rss_kb": 256 * 1024}
                    for pid, project in enumerate(projects, 10)
                ])
                procs = scan_processes(proc_root)
                findings = self.findings(first=procs, second=procs, cgroup_root=cgroup_root)
                self.assertCountEqual([f.pids for f in findings], expected)
                self.assertEqual(len({f.key for f in findings}), len(expected))

    def test_idle_clones_need_the_same_cwd_in_both_samples(self) -> None:
        worker = self.procs[10]
        cwd = worker.cwd_id
        for before, after in ((None, cwd), ("1:99", cwd), (cwd, None)):
            with self.subTest(before=before, after=after):
                first = {**self.procs, 10: replace(worker, cwd_id=before)}
                second = {**self.procs, 10: replace(worker, cwd_id=after)}
                finding, = self.findings(first=first, second=second)
                self.assertEqual(finding.pids, (11, 12, 13, 14))

    def test_idle_clones_without_cmdline_use_comm(self) -> None:
        procs = {pid: replace(proc, cmdline=()) for pid, proc in self.procs.items()}
        finding, = self.findings(first=procs, second=procs)
        self.assertEqual(finding.key, f"idle-clones:{self.cgroup}:{('bun', ())}")

    def test_different_argument_lists_are_not_one_idle_clone_group(self) -> None:
        different = {
            pid: replace(
                self.procs[pid],
                comm="python3",
                cmdline=("/usr/bin/python3", "-W", "ignore", script),
            )
            for pid, script in zip(range(10, 14), ("a.py", "b.py", "c.py", "d.py"))
        }
        self.assertEqual(self.findings(first=different, second=different), [])

        same = {
            pid: replace(
                proc,
                cmdline=("/usr/bin/python3", "-W", "ignore", "a.py"),
            )
            for pid, proc in different.items()
        }
        finding, = self.findings(first=same, second=same)
        self.assertEqual(finding.rule, "idle-clones")
        self.assertEqual(finding.pids, (10, 11, 12, 13))
        self.assertEqual(
            finding.key,
            f"idle-clones:{self.cgroup}:{('/usr/bin/python3', ('-W', 'ignore', 'a.py'))}",
        )
        self.assertEqual(
            finding.reason,
            "4 idle copies of python3 ignore, running for at least 27 h",
        )

    def test_idle_reason_escapes_command_label(self) -> None:
        cmdline = ("/usr/bin/b\x1b[2Jun", "ev\x1b[2J\x9bil")
        procs = {pid: replace(proc, cmdline=cmdline) for pid, proc in self.procs.items()}
        finding, = self.findings(first=procs, second=procs)
        self.assertEqual(
            finding.reason,
            r"5 idle copies of b\x1b[2Jun ev\x1b[2J\x9bil, running for at least 27 h",
        )
        self.assertNotIn("\x1b", format_finding(finding))
        self.assertNotIn("\x9b", format_finding(finding))
        self.assertEqual(
            finding.key,
            f"idle-clones:{self.cgroup}:{(cmdline[0], cmdline[1:])}",
        )
        self.assertEqual(finding.procs[0].cmdline, cmdline)

    def test_command_label_path_and_inline_code(self) -> None:
        self.assertEqual(
            command_label("bun", "/opt/context-mode/start.mjs"),
            "bun start.mjs",
        )
        code = "b = bytearray(256 * 1024 * 1024); import time; time.sleep(1)"
        self.assertEqual(command_label("python3", code), "python3")
        self.assertEqual(command_label("python3", "x" * 40), "python3 " + "x" * 40)
        self.assertEqual(command_label("python3", "x" * 41), "python3")

    def test_format_age_boundaries(self) -> None:
        self.assertEqual(format_age(59), "under 1 min")
        self.assertEqual(format_age(60), "1 min")
        self.assertEqual(format_age(3600 - 1), "59 min")
        self.assertEqual(format_age(3600), "1 h")
        self.assertEqual(format_age(48 * 3600 - 1), "47 h")
        self.assertEqual(format_age(48 * 3600), "2 d")

    def test_format_size_below_and_at_one_gib(self) -> None:
        self.assertEqual(format_size(1023 * 1024), "1023 MiB")
        self.assertEqual(format_size(1024 * 1024), "1.0 GiB")

    def test_idle_reason_uses_youngest_member_and_keeps_argument_list(self) -> None:
        code = "b = bytearray(256 * 1024 * 1024); import time; time.sleep(1)"
        cmdline = ("/usr/bin/python3", "-c", code)
        procs = {
            pid: replace(proc, comm="python3", cmdline=cmdline)
            for pid, proc in self.procs.items()
        }
        # 180 s old: uptime 100000 - start_ticks/100 == 180.
        young = replace(procs[10], start_ticks=9_982_000)
        procs[10] = young
        finding, = self.findings(
            first=procs, second=procs, config=Config(min_age_hours=0),
        )
        self.assertEqual(
            finding.reason,
            "5 idle copies of python3, running for at least 3 min",
        )
        self.assertNotIn(code, finding.reason)

        # 30 s old: uptime 100000 - start_ticks/100 == 30.
        procs[10] = replace(young, start_ticks=9_997_000)
        finding, = self.findings(
            first=procs, second=procs, config=Config(min_age_hours=0),
        )
        self.assertEqual(
            finding.reason,
            "5 idle copies of python3, running for under 1 min",
        )
        self.assertEqual(
            finding.key,
            f"idle-clones:{self.cgroup}:{('/usr/bin/python3', ('-c', code))}",
        )
        self.assertIn(code, finding.key)

    def test_browser_renderers_are_not_clones(self) -> None:
        renderers = {pid: replace(proc, cmdline=("/opt/app/electron", "--type=renderer"))
                     for pid, proc in self.procs.items()}
        self.assertEqual(self.findings(first=renderers, second=renderers), [])

    def test_browser_child_matches_type_or_contentproc(self) -> None:
        proc = self.procs[10]
        for child_type in (
            "renderer", "gpu-process", "utility", "zygote", "crashpad-handler", "broker", "ppapi",
        ):
            with self.subTest(child_type=child_type):
                self.assertTrue(_is_browser_child(replace(
                    proc, cmdline=("/opt/app/electron", f"--type={child_type}"))))
        self.assertTrue(_is_browser_child(replace(
            proc, cmdline=("/usr/lib/firefox/firefox", "-contentproc"))))
        self.assertFalse(_is_browser_child(replace(
            proc, cmdline=("/usr/bin/bun", "--silent", "/opt/context-mode/start.mjs"))))

    def test_blank_argv0_preserves_browser_child_markers(self) -> None:
        pids = (10, 11, 12, 13)
        for marker, expected in (
            ("--type=renderer", []),
            ("-contentproc", []),
            ("--type=batch", [("idle-clones", pids), ("growth", (10,))]),
        ):
            with self.subTest(marker=marker):
                workers = {
                    pid: replace(self.procs[pid], comm="notes-app", cmdline=("", marker),
                                 rss_kb=612 * 1024, swap_kb=0)
                    for pid in pids
                }
                findings = self.findings(
                    first=workers, second=workers, history=self.growth_history(),
                )
                self.assertCountEqual(
                    [(finding.rule, finding.pids) for finding in findings], expected,
                )

    def test_single_string_cmdline_browser_child_exclusions(self) -> None:
        for cmdline, expected in (
            (("/usr/lib/chromium/chromium --type=renderer --foo",), []),
            (("/usr/lib/chromium/chromium --type=renderer", "", ""), []),
            (("/usr/lib/chromium/chromium --type=batch",), ["idle-clones", "growth"]),
        ):
            with self.subTest(cmdline=cmdline):
                procs = {
                    pid: replace(proc, cmdline=cmdline, rss_kb=2100 * 1024, swap_kb=0)
                    for pid, proc in self.procs.items()
                }
                findings = self.findings(
                    first=procs, second=procs,
                    history=self.growth_history((100, 800, 1500, 2100)),
                )
                self.assertEqual([finding.rule for finding in findings], expected)
                if expected:
                    clones = findings[0]
                    self.assertEqual(
                        clones.reason,
                        "5 idle copies of bun, running for at least 27 h",
                    )
                    self.assertEqual(
                        clones.ignore_key,
                        f"idle-clones:{(cmdline[0], ())}",
                    )

    def test_non_browser_type_option_does_not_exclude_growth(self) -> None:
        proc = replace(
            self.procs[10], comm="python3",
            cmdline=("/usr/bin/python3", "worker.py", "--type=batch"),
            rss_kb=2100 * 1024, swap_kb=0,
        )
        finding, = self.findings(
            second={10: proc}, history=self.growth_history((100, 800, 1500, 2100)),
        )
        self.assertEqual(finding.rule, "growth")
        self.assertEqual(finding.pids, (10,))
        self.assertEqual(finding.procs, (proc,))

    def test_contentproc_and_renderer_absent_from_clones_and_growth(self) -> None:
        firefox = {
            pid + 100: replace(proc, pid=pid + 100,
                               cmdline=("/usr/lib/firefox/firefox", "-contentproc"))
            for pid, proc in self.procs.items()
        }
        grown = {"rss_kb": 548 * 1024, "swap_kb": 64 * 1024}
        renderer = replace(self.procs[11], pid=201,
                           cmdline=("/opt/app/electron", "--type=renderer"), **grown)
        content = replace(self.procs[12], pid=202,
                          cmdline=("/usr/lib/firefox/firefox", "-contentproc"), **grown)
        second = {**self.procs, **firefox, 10: replace(self.procs[10], **grown),
                  201: renderer, 202: content}
        first = {**self.procs, **firefox, 201: renderer, 202: content}
        history = [
            {"time": 1000000 - 400 + index * 100, "boot_id": "boot-fixture",
             "procs": {"10:100": size * 1024, "201:100": size * 1024,
                       "202:100": size * 1024},
             "exe_ids": {f"{pid}:100": second[pid].exe_id for pid in (10, 201, 202)},
             "zombies": []}
            for index, size in enumerate((100, 200, 300, 612))
        ]
        findings = self.findings(first=first, second=second, history=history)
        self.assertEqual([finding.rule for finding in findings], ["idle-clones", "growth"])
        self.assertEqual(findings[0].pids, (10, 11, 12, 13, 14))
        self.assertEqual(findings[1].pids, (10,))
        cmdlines = [proc.cmdline for finding in findings for proc in finding.procs]
        self.assertNotIn(("/usr/lib/firefox/firefox", "-contentproc"), cmdlines)
        self.assertNotIn(("/opt/app/electron", "--type=renderer"), cmdlines)
        self.assertIn(("/usr/bin/bun", "--silent", "/opt/context-mode/start.mjs"), cmdlines)

    def test_clone_thresholds(self) -> None:
        for config in (
            Config(min_clones=6),
            Config(min_age_hours=28),
            Config(min_group_mb=1601),
        ):
            with self.subTest(config=config):
                self.assertEqual(self.findings(config=config), [])
        self.assertEqual(len(self.findings(config=Config(min_group_mb=1600))), 1)

    def test_idle_group_limits_replace_min_group_mb_for_matching_commands(self) -> None:
        bun = ("/usr/bin/bun",)
        for limits, global_mb, expected in (
            (((bun, 1601),), 1024, 0),
            (((bun, 1600),), 1601, 1),
            ((((*bun, "--silent", "/opt/context-mode/start.mjs"), 1601),), 1024, 0),
            (((("/usr/bin/node",), 1601),), 1024, 1),
            (((("/usr/bin/node",), 0),), 1601, 0),
            (((bun, 1601), ((*bun, "--silent"), 0)), 1024, 0),
            ((((*bun, "--silent"), 0), (bun, 1601)), 1601, 1),
        ):
            with self.subTest(limits=limits, global_mb=global_mb):
                config = Config(min_group_mb=global_mb, idle_group_limits=limits)
                self.assertEqual(len(self.findings(config=config)), expected)

    def test_busy_or_new_members_are_excluded(self) -> None:
        for change in (
            {"cpu_ticks": 11}, {"start_ticks": 101}, {"state": "R"},
            {"start_ticks": 9999999},
        ):
            with self.subTest(change=change):
                second = {**self.procs, 10: replace(self.procs[10], **change)}
                finding, = self.findings(second=second)
                self.assertEqual(finding.pids, (11, 12, 13, 14))
                self.assertEqual(self.findings(second=second, config=Config(min_clones=5)), [])
        first = {pid: proc for pid, proc in self.procs.items() if pid != 10}
        self.assertNotIn(10, self.findings(first=first)[0].pids)
        first[10] = replace(self.procs[10], state="R")
        self.assertNotIn(10, self.findings(first=first)[0].pids)

    def test_clone_owners_and_commands_stay_separate(self) -> None:
        for changes in (
            {"cgroup": "/app.slice/other.service"},
            {"cmdline": ("bun", "/other/start.mjs")},
        ):
            with self.subTest(changes=changes):
                second = {**self.procs, 10: replace(self.procs[10], **changes)}
                self.assertEqual(self.findings(second=second, config=Config(min_clones=5)), [])

    def test_unit_peers_cover_only_the_innermost_service_subtree(self) -> None:
        unit = "/app.slice/outer.service/jobs.slice/worker.service"
        targets = {
            pid: replace(proc, cgroup=f"{unit}/supervisor/{pid}")
            for pid, proc in self.procs.items()
        }
        peer = replace(self.procs[10], comm="helper", cmdline=("helper",))
        second = {
            **targets,
            25: replace(peer, pid=25, cgroup=unit + "/tab(8).scope/child"),
            24: replace(peer, pid=24, cgroup=unit + "/nested.service/job.scope"),
            23: replace(peer, pid=23, cgroup=unit + "/build", comm="systemd"),
            22: replace(peer, pid=22, cgroup=unit),
            21: replace(peer, pid=21, cgroup=unit + "-old/build"),
            20: replace(peer, pid=20, cgroup="/app.slice/outer.service"),
            19: replace(peer, pid=19, cgroup="/elsewhere/worker.service/build"),
            18: replace(peer, pid=18, cgroup=unit + "/build", uid=peer.uid + 1),
        }
        finding, = self.findings(first=targets, second=second)
        self.assertEqual(finding.pids, tuple(sorted(targets)))
        self.assertEqual(finding.procs, tuple(targets[pid] for pid in finding.pids))
        self.assertEqual(finding.unit_peers, (
            ("worker.service", 22, "helper"), ("worker.service", 23, "systemd"),
            ("worker.service", 24, "helper"), ("worker.service", 25, "helper"),
        ))

    def test_user_manager_is_never_the_enclosing_service(self) -> None:
        manager = "/user.slice/user-1000.slice/user@1000.service"
        for cgroup in (manager, manager + "/init.scope", manager + "/app.slice/plain.scope"):
            with self.subTest(cgroup=cgroup):
                targets = {pid: replace(p, cgroup=cgroup) for pid, p in self.procs.items()}
                second = {
                    **targets,
                    21: replace(self.procs[10], pid=21, cgroup=manager),
                    22: replace(self.procs[10], pid=22, cgroup=manager + "/app.slice/a.service"),
                }
                finding, = self.findings(first=targets, second=second)
                self.assertEqual(finding.unit_peers, ())

    def test_zombie_names_parent_and_groups_children(self) -> None:
        parent = replace(
            self.procs[10], pid=20, comm="daemon", rss_kb=42,
            cgroup="/app.slice/app-org.example.daemon-1.scope",
        )
        second = {20: parent, 10: replace(self.procs[10], state="Z"),
                  11: replace(self.procs[11], state="Z")}
        history = [self.zombie_entry({"10:100": "20:100", "11:100": "20:100"})]
        finding, = self.findings(second=second, history=history)
        self.assertEqual(finding.rule, "zombie")
        self.assertEqual(finding.owner_label, "org.example.daemon")
        self.assertEqual(finding.key, "zombie:boot-fixture:20:100")
        self.assertEqual(finding.pids, (20,))
        self.assertEqual(finding.procs, (parent,))
        self.assertEqual(finding.rss_kb, 42)
        self.assertEqual(finding.reason, "Parent 20 (daemon) does not reap zombies 10, 11")

    def test_zombie_leader_with_live_threads_is_not_reported(self) -> None:
        parent = replace(self.procs[10], pid=20, comm="daemon")
        history = [self.zombie_entry({"10:100": "20:100"})]
        for threads, expected_rules in ((1, ["zombie"]), (2, [])):
            with self.subTest(threads=threads):
                second = {20: parent, 10: replace(self.procs[10], state="Z", threads=threads)}
                findings = self.findings(second=second, history=history)
                self.assertEqual([finding.rule for finding in findings], expected_rules)
                if findings:
                    self.assertEqual(findings[0].pids, (20,))

    def test_zombie_reason_escapes_parent_name(self) -> None:
        parent = replace(self.procs[10], pid=20, comm="ev\x1b[2J\x9bil")
        second = {20: parent, 10: replace(self.procs[10], state="Z")}
        history = [self.zombie_entry({"10:100": "20:100"})]
        finding, = self.findings(second=second, history=history)
        self.assertEqual(
            finding.reason,
            r"Parent 20 (ev\x1b[2J\x9bil) does not reap zombie 10",
        )
        self.assertNotIn("\x1b", format_finding(finding))
        self.assertNotIn("\x9b", format_finding(finding))
        self.assertEqual(finding.key, "zombie:boot-fixture:20:100")
        self.assertEqual(finding.procs, (parent,))

    def test_zombie_needs_previous_scan_and_live_parent(self) -> None:
        parent = replace(self.procs[10], pid=20, comm="daemon")
        zombie = replace(self.procs[10], state="Z")
        entry = self.zombie_entry({"10:100": "20:100"})
        cases = (
            ({10: zombie, 20: parent}, []),
            ({10: zombie, 20: parent}, [entry, self.zombie_entry({})]),
            ({10: replace(zombie, start_ticks=101), 20: parent}, [entry]),
            ({10: zombie}, [entry]),
            ({10: zombie, 20: replace(parent, state="Z")}, [entry]),
            ({10: zombie, 20: replace(parent, state="T")}, [entry]),
            ({10: zombie, 20: replace(parent, state="t")}, [entry]),
        )
        for second, history in cases:
            with self.subTest(second=second, history=history):
                self.assertEqual(self.findings(second=second, history=history), [])

    def test_adopted_zombie_needs_same_parent_twice(self) -> None:
        parent = replace(self.procs[10], pid=21, start_ticks=90)
        zombie = replace(self.procs[10], state="Z", ppid=21)
        second = {10: zombie, 21: parent}
        baseline = self.zombie_entry({"10:100": "21:90"}, stamp=999950)
        for previous in (
            self.zombie_entry({"10:100": "20:90", "11:100": "21:90"}),
            self.zombie_entry({"10:100": "21:80"}),
            {"time": 999900, "boot_id": "boot-fixture",
             "procs": {"10:100": 0, "21:90": 42}, "zombies": ["10:100"]},
        ):
            with self.subTest(previous=previous):
                self.assertEqual(self.findings(second=second, history=[previous]), [])
                finding, = self.findings(second=second, history=[previous, baseline])
                self.assertEqual(finding.procs, (parent,))
                self.assertEqual(finding.zombies, ((10, 100),))

    def test_parent_exec_restarts_zombie_persistence(self) -> None:
        parent = replace(self.procs[10], pid=20, ppid=1, exe_id="8:11")
        second = {10: replace(self.procs[10], state="Z", exe_id=None), 20: parent}
        previous = {
            **self.zombie_entry({"10:100": "20:100"}),
            "procs": {"10:100": 0, "20:100": 42},
            "exe_ids": {"20:100": "8:10"},
        }
        self.assertEqual(self.findings(second=second, history=[previous]), [])

        after_exec = {**previous, "time": 999950, "exe_ids": {"20:100": parent.exe_id}}
        finding, = self.findings(second=second, history=[previous, after_exec])
        self.assertEqual(finding.procs, (parent,))
        self.assertEqual(finding.zombies, ((10, 100),))

        for recorded_id, live_id in (("8:10", None), ("8:10", "00:11"), ("00:10", "8:11")):
            with self.subTest(recorded_id=recorded_id, live_id=live_id):
                entry = {**previous, "exe_ids": {"20:100": recorded_id}}
                samples = {**second, 20: replace(parent, exe_id=live_id)}
                finding, = self.findings(second=samples, history=[entry])
                self.assertEqual(finding.zombies, ((10, 100),))

    def test_zombie_ignores_future_dated_entry(self) -> None:
        parent = replace(self.procs[10], pid=20, comm="daemon")
        zombie = replace(self.procs[10], state="Z")
        history = [
            self.zombie_entry({"10:100": "20:100"}),
            self.zombie_entry({}, stamp=1000000 + 3 * 3600),
        ]
        finding, = self.findings(second={10: zombie, 20: parent}, history=history)
        self.assertEqual(finding.rule, "zombie")

    def test_zombie_uses_latest_sample_regardless_of_history_order(self) -> None:
        parent = replace(self.procs[10], pid=20, comm="daemon")
        zombie = replace(self.procs[10], state="Z")
        out_of_order = [
            self.zombie_entry({"10:100": "20:100"}),
            self.zombie_entry({}, stamp=999800),
        ]
        finding, = self.findings(second={10: zombie, 20: parent}, history=out_of_order)
        self.assertEqual(finding.rule, "zombie")
        cleared_newer = [
            self.zombie_entry({}),
            self.zombie_entry({"10:100": "20:100"}, stamp=999800),
        ]
        self.assertEqual(
            self.findings(second={10: zombie, 20: parent}, history=cleared_newer),
            [],
        )

    def test_growth(self) -> None:
        proc = replace(
            self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024,
            cgroup="/app.slice/app-org.example.worker-2.scope",
        )
        for sizes in ((100, 200, 300, 612), (100, 300, 300, 612), (100, 300, 297, 612)):
            with self.subTest(sizes=sizes):
                finding, = self.findings(second={10: proc}, history=self.growth_history(sizes))
                self.assertEqual(finding.rule, "growth")
                self.assertEqual(finding.owner_label, "org.example.worker")
                self.assertEqual(finding.key, "growth:boot-fixture:10:100")
                self.assertEqual(finding.pids, (10,))
                self.assertEqual(finding.procs, (proc,))
                self.assertEqual(
                    finding.reason, "RAM + swap grew by 512 MiB across 5 scans in 6 min",
                )

    def test_growth_needs_four_recordings_after_the_last_large_drop(self) -> None:
        sizes = (400, 300, 500, 700, 600, 900, 1200, 1500)
        proc = replace(self.procs[10], rss_kb=1800 * 1024, swap_kb=0)
        history = self.growth_history(sizes)
        self.assertEqual(self.findings(second={10: proc}, history=history[:-1]), [])
        finding, = self.findings(second={10: proc}, history=history)
        self.assertEqual([kb for _, kb in finding.samples],
                         [mb * 1024 for mb in (600, 900, 1200, 1500, 1800)])
        self.assertEqual(finding.reason, "RAM + swap grew by 1.2 GiB across 5 scans in 6 min")

    def test_growth_step_and_second_half_boundaries(self) -> None:
        proc = replace(self.procs[10], rss_kb=900 * 1024, swap_kb=0)
        for sizes, expected in (
            ((100, 200, 300, 900), True),   # One step contributes exactly 75%.
            ((100, 200, 299, 900), False),
            ((100, 400, 700, 800), True),   # Exactly 25% after the midpoint.
            ((100, 400, 701, 800), False),
            ((100, 200, 400, 800, 850), False),  # Six samples, midpoint at index 3.
        ):
            with self.subTest(sizes=sizes):
                findings = self.findings(second={10: proc}, history=self.growth_history(sizes))
                self.assertEqual(bool(findings), expected)

    def test_growth_after_a_large_startup_load_starts_at_the_loaded_size(self) -> None:
        for load, flat in ((3000, False), (3000, True)):
            sizes = [50, *(load + (0 if flat else 100 * i) for i in range(10))]
            proc = replace(self.procs[10], rss_kb=(load + (0 if flat else 1000)) * 1024, swap_kb=0)
            with self.subTest(flat=flat):
                findings = self.findings(second={10: proc}, history=self.growth_history(sizes))
                if flat:
                    self.assertEqual(findings, [])
                else:
                    finding, = findings
                    self.assertEqual(finding.samples[0][1], load * 1024)
                    self.assertIn("grew by 1000 MiB across 11 scans", finding.reason)

    def test_small_growth_and_binary_unit_boundaries(self) -> None:
        for gain_kb, expected in (
            (1, None), (2, "2 KiB"), (1023, "1023 KiB"), (1024, "1 MiB"),
            (1024**2 - 1, "1023 MiB"), (1024**2, "1.0 GiB"),
        ):
            with self.subTest(gain_kb=gain_kb):
                history = self.growth_history((1, 1, 1, 1))
                history[-2]["procs"]["10:100"] += gain_kb // 2
                history[-1]["procs"]["10:100"] += gain_kb
                proc = replace(self.procs[10], rss_kb=1024, swap_kb=gain_kb)
                findings = self.findings(
                    second={10: proc}, history=history, config=Config(min_growth_mb=0),
                )
                if expected is None:
                    self.assertEqual(findings, [])  # A 1 KiB gain needs a step larger than 75%.
                else:
                    finding, = findings
                    self.assertIn(f"grew by {expected} across", finding.reason)

    def test_unreadable_exe_uses_command_identity(self) -> None:
        worker = {"comm": "worker", "cmdline": ("/bin/worker",), "exe": None, "rss_kb": 700 * 1024}
        proc_root, _ = build_tree(self.cgroup_root.parent, [
            {**worker, "pid": pid} for pid in self.procs
        ])
        self.procs = scan_processes(proc_root)
        path = proc_root.parent / "history.json"
        write_json_atomic(path, self.growth_history())
        history = load_history(path)
        findings = self.findings(second=scan_processes(proc_root), history=history)
        self.assertEqual(
            [(f.rule, f.pids) for f in findings],
            [("idle-clones", (10, 11, 12, 13, 14)), ("growth", (10,))],
        )

        for change in ({"comm": "other"}, {"cmdline": ("/opt/worker",)}):
            with self.subTest(change=change):
                write_proc(proc_root, {**worker, "pid": 10, **change})
                findings = self.findings(second=scan_processes(proc_root), history=history)
                self.assertEqual([(f.rule, f.pids) for f in findings],
                                 [("idle-clones", (11, 12, 13, 14))])

    def test_exec_restarts_growth_series(self) -> None:
        proc = replace(self.procs[10], rss_kb=1200 * 1024, swap_kb=0)
        history = self.growth_history((100, 200, 300, 612, 612, 620, 800, 1000, 1200))
        before, boundary, fresh = history[:4], history[4], history[5:]
        del boundary["exe_ids"]
        device, inode = map(int, proc.exe_id.split(":"))
        expected = tuple((entry["time"], entry["procs"]["10:100"]) for entry in fresh)
        for marker in (
            {"exe_ids": {"10:100": f"{device}:{inode + 1}"}},
            {"exe_ids": {"10:100": f"{device + 1}:{inode}"}},
            {"exe_ids": {}},
            {},
        ):
            with self.subTest(marker=marker):
                interrupted = [*before, {**boundary, **marker}]
                self.assertEqual(self.findings(second={10: proc}, history=interrupted), [])
                self.assertEqual(
                    self.findings(second={10: proc}, history=interrupted + fresh[:3]), [],
                )
                finding, = self.findings(second={10: proc}, history=interrupted + fresh)
                self.assertEqual(finding.samples, (*expected, (1000000, proc.rss_kb)))

        for entry in fresh:
            del entry["exe_ids"]
        unknown = replace(proc, exe_id=None)
        self.assertEqual(self.findings(second={10: unknown}, history=fresh), [])

    def test_growth_keeps_legacy_scans_until_a_known_stack_change(self) -> None:
        proc_root = self.cgroup_root.parent / "proc"
        write_proc(proc_root, {"pid": 10, "startstack": 8192, "rss_kb": 700 * 1024})
        live = {10: scan_processes(proc_root)[10]}
        path = proc_root.parent / "history.json"
        legacy = self.growth_history()
        write_json_atomic(path, legacy)
        loaded = load_history(path)
        self.assertEqual(loaded, legacy)
        finding, = self.findings(second=live, history=loaded)
        samples = tuple((e["time"], e["procs"]["10:100"]) for e in legacy)
        self.assertEqual(finding.samples, (*samples, (1000000, 700 * 1024)))

        # Unknown readings still count, but cannot hide a known change farther back.
        prior = {**legacy[0], "time": 999500, "stack_ids": {"10:100": "a" * 8}}
        self.assertEqual(self.findings(second=live, history=[prior, *legacy]), [finding])
        self.assertEqual(self.findings(second=live, history=[prior, *legacy[1:]]), [])

    def test_growth_finding_carries_its_samples(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        recorded = self.growth_history()
        foreign = {"time": 1000000 - 250, "boot_id": "boot-fixture",
                   "procs": {"11:100": 9 * 1024}, "zombies": []}
        shared = {
            **recorded[2],
            "procs": {"11:100": 1, "10:100": recorded[2]["procs"]["10:100"]},
        }
        history = [foreign, recorded[3], recorded[0], shared, recorded[1]]
        finding, = self.findings(second={10: proc}, history=history)
        self.assertEqual(
            finding.samples,
            (
                (recorded[0]["time"], 100 * 1024),
                (recorded[1]["time"], 200 * 1024),
                (recorded[2]["time"], 300 * 1024),
                (recorded[3]["time"], 612 * 1024),
                (1000000, proc.rss_kb + proc.swap_kb),
            ),
        )

    def test_growth_uses_configured_history_lookback(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        history = self.growth_history()
        history[0]["time"] = 1000000 - 30 * 3600
        finding, = self.findings(
            second={10: proc}, history=history, config=Config(history_hours=48),
        )
        self.assertEqual(finding.rule, "growth")
        self.assertEqual(finding.pids, (10,))
        self.assertEqual(finding.samples[0], (1000000 - 30 * 3600, 100 * 1024))

    def test_documented_hour_window_at_quarter_hour_cadence(self) -> None:
        guide = Path(__file__).resolve().parents[1] / "docs" / "configuration.md"
        row = next(
            line for line in guide.read_text(encoding="utf-8").splitlines()
            if line.startswith("| `history_hours` |")
        )
        self.assertIn("`history_hours = 1` is enough", row)
        self.assertIn("`history_hours = 2` for scheduling slack", row)

        history = self.growth_history((100, 200, 400, 800))
        for entry, minute in zip(history, (0, 15, 30, 45), strict=True):
            entry["time"] = 9 * 3600 + minute * 60
        proc = replace(self.procs[10], rss_kb=900 * 1024, swap_kb=0)
        for hours, delay, expected in ((1, 0, ["growth"]), (1, 1, []), (2, 1, ["growth"])):
            with self.subTest(hours=hours, delay=delay):
                findings = detect(
                    self.procs, {10: proc}, Config(history_hours=hours), 100000, 100, history,
                    now=10 * 3600 + delay, boot_id="boot-fixture", cgroup_root=self.cgroup_root,
                )
                self.assertEqual([finding.rule for finding in findings], expected)

    def test_shorter_history_lookback_excludes_old_growth_sample(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        history = self.growth_history()
        history[0]["time"] = 1000000 - 3 * 3600
        self.assertEqual(
            self.findings(second={10: proc}, history=history, config=Config(history_hours=2)),
            [],
        )
        finding, = self.findings(
            second={10: proc}, history=history, config=Config(history_hours=4),
        )
        self.assertEqual(finding.rule, "growth")
        self.assertEqual(finding.pids, (10,))
        self.assertEqual(finding.samples[0], (1000000 - 3 * 3600, 100 * 1024))

    def test_growth_ignores_spike_only_in_fresh_sample(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        self.assertEqual(
            self.findings(second={10: proc}, history=self.growth_history((100, 200, 300, 400))),
            [],
        )

    def test_growth_ignores_drop_in_live_sample(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=0)
        self.assertEqual(
            self.findings(second={10: proc}, history=self.growth_history(),
                          config=Config(min_growth_mb=400)),
            [],
        )

    def test_growth_thresholds_and_identity(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        history = self.growth_history()
        cases = (
            (history[:3], proc),
            (self.growth_history((100, 300, 200, 612)), proc),
            (self.growth_history((100, 300, 296, 612)), proc),
            (history, replace(proc, rss_kb=547 * 1024)),
            (history, replace(proc, start_ticks=101)),
            ([{**entry, "time": entry["time"] - 86400} for entry in history], proc),
            ([{**entry, "time": entry["time"] + 1000} for entry in history], proc),
        )
        for entries, current in cases:
            with self.subTest(entries=entries, current=current):
                self.assertEqual(self.findings(second={10: current}, history=entries), [])

        config = Config(min_growth_mb=0)
        flat = replace(proc, rss_kb=500 * 1024, swap_kb=0)
        self.assertEqual(
            self.findings(second={10: flat}, config=config,
                          history=self.growth_history((500, 500, 500, 500))),
            [],
        )
        history = self.growth_history((500, 500, 500, 500))
        history[-1]["procs"]["10:100"] += 512
        finding, = self.findings(
            second={10: replace(flat, rss_kb=501 * 1024)}, config=config, history=history,
        )
        self.assertEqual(finding.rule, "growth")
        self.assertIn("1 MiB", finding.reason)

    def test_protected_command_prefix_spares_only_that_script(self) -> None:
        prefix = ("python3", "/home/u/backup.py")
        config = Config(
            min_clones=2, min_group_mb=0,
            protected_commands=(("node", "server.js"), prefix),
        )
        for cmdline, protected in (
            (prefix, True),
            (prefix + ("--daily",), True),
            (("python3", "/home/u/backup.py.old"), False),
            (("/usr/bin/python3", "/home/u/backup.py"), False),
            (("python3", "--", "/home/u/backup.py"), False),
            (("python3",), False),
            ((), False),
        ):
            with self.subTest(cmdline=cmdline):
                self.assertEqual(
                    is_protected(replace(self.procs[10], cmdline=cmdline), config), protected,
                )
        procs = {
            pid: replace(
                self.procs[pid], comm="python3", cmdline=cmdline,
            )
            for pid, cmdline in zip(
                range(10, 14),
                (
                    prefix + ("--daily",), prefix + ("--daily",),
                    ("python3", "/home/u/worker.py"), ("python3", "/home/u/worker.py"),
                ),
            )
        }
        unprotected = self.findings(
            first=procs, second=procs, config=replace(config, protected_commands=()),
        )
        self.assertEqual([finding.pids for finding in unprotected], [(10, 11), (12, 13)])
        finding, = self.findings(first=procs, second=procs, config=config)
        self.assertEqual(finding.rule, "idle-clones")
        self.assertEqual(finding.pids, (12, 13))

    def test_protected_processes_never_appear(self) -> None:
        config = Config(min_clones=1, min_group_mb=1, protected=("custom",))
        self.assertFalse(is_protected(self.procs[10], config))
        history = self.growth_history()
        protected = [replace(self.procs[10], comm=name) for name in
                     ("systemd", "kwin_wayland", "kwin_x11", "Xwayland", "Xorg",
                      "plasmashell", "ksmserver", "gnome-shell", "gnome-session-b",
                      "cinnamon", "cinnamon-sessio", "xfwm4", "xfce4-session",
                      "marco", "mate-session", "lxqt-session", "sway", "Hyprland",
                      "cosmic-comp", "cosmic-session", "gala",
                      "dbus-daemon", "dbus-broker", "dbus-broker-lau",
                      "custom")]
        protected += [replace(self.procs[10], pid=pid) for pid in (1, 9000, 9001)]
        for proc in protected:
            proc = replace(proc, rss_kb=1024 * 1024)
            samples = {proc.pid: proc}
            with self.subTest(proc=proc):
                self.assertTrue(is_protected(proc, config))
                self.assertEqual(self.findings(first=samples, second=samples,
                                               config=config, history=history), [])
                zombie = replace(self.procs[11], state="Z", ppid=proc.pid)
                previous = [self.zombie_entry({"11:100": f"{proc.pid}:{proc.start_ticks}"})]
                self.assertEqual(self.findings(second={**samples, 11: zombie},
                                               config=config, history=previous), [])

    def test_oomd_spared_cgroup_subtree_is_protected(self) -> None:
        spared_tab = "/app.slice/app-org.kde.yakuake-1.scope/tab(850422).scope"
        sibling_tab = "/app.slice/app-org.kde.yakuake-1.scope/tab(999999).scope"
        siblings = {
            pid + 100: replace(
                proc,
                pid=pid + 100,
                cgroup=f"{sibling_tab}/child-{pid + 100}.scope",
            )
            for pid, proc in self.procs.items()
        }
        both = {**self.procs, **siblings}

        xattrs: dict[tuple[Path, str], bytes | Exception] = {}

        def fake_getxattr(path: str | Path, attr: str) -> bytes:
            value = xattrs.get((Path(path), attr))
            if isinstance(value, Exception):
                raise value
            if value is None:
                raise OSError(errno.ENODATA, "No data available")
            return value

        for attr in ("user.oomd_omit", "user.oomd_avoid"):
            with self.subTest(attr=attr):
                xattrs.clear()
                xattrs[(self.cgroup_root / spared_tab.lstrip("/"), attr)] = b"1"
                self.assertTrue(
                    oomd_spared(
                        self.cgroup_root,
                        self.procs[10].cgroup,
                        getxattr=fake_getxattr,
                    )
                )
                self.assertFalse(
                    oomd_spared(
                        self.cgroup_root,
                        siblings[110].cgroup,
                        getxattr=fake_getxattr,
                    )
                )
                self.assertTrue(
                    is_protected(
                        self.procs[10],
                        Config(),
                        spared=lambda cg: oomd_spared(
                            self.cgroup_root, cg, getxattr=fake_getxattr
                        ),
                    )
                )
                self.assertFalse(
                    is_protected(
                        siblings[110],
                        Config(),
                        spared=lambda cg: oomd_spared(
                            self.cgroup_root, cg, getxattr=fake_getxattr
                        ),
                    )
                )
                with patch(
                    "ramcleaner.procscan.os.getxattr", side_effect=fake_getxattr
                ):
                    self.assertEqual(self.findings(), [])
                    finding, = self.findings(first=both, second=both)
                self.assertEqual(finding.rule, "idle-clones")
                self.assertEqual(finding.pids, (110, 111, 112, 113, 114))

        # Values other than 1 and filesystem errors (ENOTSUP, missing path) are unmarked.
        for value in (
            b"0",
            b"",
            OSError(errno.ENOTSUP, "Operation not supported"),
            FileNotFoundError(errno.ENOENT, "No such file or directory"),
        ):
            with self.subTest(value=value):
                xattrs.clear()
                for attr in ("user.oomd_omit", "user.oomd_avoid"):
                    xattrs[(self.cgroup_root / spared_tab.lstrip("/"), attr)] = value
                self.assertFalse(
                    oomd_spared(
                        self.cgroup_root,
                        self.procs[10].cgroup,
                        getxattr=fake_getxattr,
                    )
                )
                with patch(
                    "ramcleaner.procscan.os.getxattr", side_effect=fake_getxattr
                ):
                    findings = self.findings(first=both, second=both)
                self.assertEqual(
                    sorted(finding.pids for finding in findings),
                    [(10, 11, 12, 13, 14), (110, 111, 112, 113, 114)],
                )

    def test_findings_sort_by_combined_memory(self) -> None:
        # The clones hold 1280 MiB RAM + 320 MiB swap: the parent trails them on RAM
        # alone and leads only once its swap counts.
        parent = replace(self.procs[10], pid=20, comm="daemon",
                         rss_kb=1200 * 1024, swap_kb=500 * 1024)
        zombie = replace(self.procs[10], pid=30, state="Z")
        history = [self.zombie_entry({"30:100": "20:100"})]
        for swap_kb, order in ((500 * 1024, ["zombie", "idle-clones"]),
                               (0, ["idle-clones", "zombie"])):
            with self.subTest(swap_kb=swap_kb):
                second = {**self.procs, 20: replace(parent, swap_kb=swap_kb), 30: zombie}
                findings = self.findings(second=second, history=history)
                self.assertEqual([finding.rule for finding in findings], order)

    def test_other_boot_history_is_ignored_when_boot_is_known(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        parent = replace(self.procs[10], pid=20, comm="daemon", rss_kb=42)
        grown = {10: proc}
        zombies = {20: parent, 10: replace(self.procs[10], state="Z")}
        growth = self.growth_history()
        previous = [self.zombie_entry({"10:100": "20:100"})]

        def tagged(entries, token):
            return [{**entry, "boot_id": token} for entry in entries]

        finding, = self.findings(second=grown, history=growth, boot_id="boot-fixture")
        self.assertEqual(finding.rule, "growth")
        finding, = self.findings(second=zombies, history=previous, boot_id="boot-fixture")
        self.assertEqual(finding.rule, "zombie")
        # The last entry from this boot supplies previous zombies, not history[-1].
        finding, = self.findings(
            second=zombies,
            history=previous + [
                {"time": 999950, "procs": {}, "zombies": [], "boot_id": "other-boot"},
            ],
            boot_id="boot-fixture",
        )
        self.assertEqual(finding.rule, "zombie")

        for entry in growth + previous:
            del entry["boot_id"]
        ignored = (
            (tagged(growth, "other-boot"), grown),
            (growth, grown),
            (tagged(previous, "other-boot"), zombies),
            (previous, zombies),
            ([
                {"time": 999800, "procs": {}, "zombies": [], "boot_id": "boot-fixture"},
                {**previous[0], "boot_id": "other-boot"},
            ], zombies),
        )
        for entries, second in ignored:
            with self.subTest(entries=entries):
                self.assertEqual(
                    self.findings(second=second, history=entries, boot_id="boot-fixture"), [])

    def test_unknown_boot_disables_historical_findings(self) -> None:
        second = {
            **self.procs,
            10: replace(self.procs[10], rss_kb=548 * 1024),
            11: replace(self.procs[11], ppid=10, state="Z"),
        }
        history = [*self.growth_history(), self.zombie_entry({"11:100": "10:100"}, stamp=999950)]
        legacy = [
            {key: value for key, value in entry.items() if key != "boot_id"} for entry in history
        ]
        for boot_id, expected in (
            ("boot-fixture", ["idle-clones", "zombie", "growth"]),
            (None, ["idle-clones"]),
        ):
            with self.subTest(boot_id=boot_id):
                findings = self.findings(second=second, history=history + legacy, boot_id=boot_id)
                self.assertCountEqual([finding.rule for finding in findings], expected)

    def test_pid_keys_are_scoped_to_boot(self) -> None:
        proc = replace(self.procs[10], rss_kb=548 * 1024, swap_kb=64 * 1024)
        parent = replace(self.procs[10], pid=20, comm="daemon")
        grown = {10: proc}
        zombies = {20: parent, 10: replace(self.procs[10], state="Z")}
        growth_keys = {}
        zombie_keys = {}
        zombie_scan = self.zombie_entry({"10:100": "20:100"})
        for boot_id in ("boot-a", "boot-b"):
            growth = [{**entry, "boot_id": boot_id} for entry in self.growth_history()]
            finding, = self.findings(second=grown, history=growth, boot_id=boot_id)
            growth_keys[boot_id] = finding.key
            previous = [{**zombie_scan, "boot_id": boot_id}]
            finding, = self.findings(second=zombies, history=previous, boot_id=boot_id)
            zombie_keys[boot_id] = finding.key
        self.assertEqual(growth_keys["boot-a"], "growth:boot-a:10:100")
        self.assertEqual(growth_keys["boot-b"], "growth:boot-b:10:100")
        self.assertNotEqual(growth_keys["boot-a"], growth_keys["boot-b"])
        self.assertEqual(zombie_keys["boot-a"], "zombie:boot-a:20:100")
        self.assertEqual(zombie_keys["boot-b"], "zombie:boot-b:20:100")
        self.assertNotEqual(zombie_keys["boot-a"], zombie_keys["boot-b"])
        clone_a, = self.findings(boot_id="boot-a")
        clone_b, = self.findings(boot_id="boot-b")
        self.assertEqual(clone_a.key, clone_b.key)
        self.assertTrue(clone_a.key.startswith("idle-clones:"))

    def test_ignore_key_follows_the_job_across_restarts(self) -> None:
        def ignore_keys(shift, cgroup, cmdline):
            # A restart: new pids, new start time and a new app scope.
            procs = {
                pid + shift: replace(proc, pid=pid + shift, ppid=20 + shift,
                                     start_ticks=100 + shift, cgroup=cgroup, cmdline=cmdline)
                for pid, proc in self.procs.items()
            }
            pid = 10 + shift
            identity = f"{pid}:{100 + shift}"
            grown = {pid: replace(procs[pid], rss_kb=548 * 1024, swap_kb=64 * 1024)}
            growth = [
                {**entry, "boot_id": "b"} for entry in self.growth_history(identity=identity)
            ]
            parent = replace(procs[pid], pid=20 + shift)
            zombies = {parent.pid: parent, pid: replace(procs[pid], state="Z")}
            entry = self.zombie_entry({identity: f"{parent.pid}:{parent.start_ticks}"})
            previous = [{**entry, "boot_id": "b"}]
            findings = [
                *self.findings(first=procs, second=procs, boot_id="b"),
                *self.findings(second=grown, history=growth, boot_id="b"),
                *self.findings(second=zombies, history=previous, boot_id="b"),
            ]
            self.assertEqual([f.rule for f in findings], ["idle-clones", "growth", "zombie"])
            return [finding.ignore_key for finding in findings]

        cmdline = self.procs[10].cmdline
        first = ignore_keys(0, self.cgroup, cmdline)
        self.assertEqual(
            ignore_keys(100, "/app.slice/app-org.kde.yakuake-2.scope/tab(7).scope", cmdline),
            first,
        )
        self.assertEqual(first[1], f"growth:{(cmdline[0], cmdline[1:])}")
        other = ignore_keys(0, self.cgroup, (*cmdline[:-1], "/opt/other/start.mjs"))
        self.assertTrue(all(a != b for a, b in zip(first, other)))


class GrowthLimitsTest(DetectFixture):
    """A grower of 600 MiB, from 100 MiB in history to 700 MiB now."""

    SIZES = (100, 300, 500, 700)

    def grower(self, cmdline=None):
        proc = replace(self.procs[10], rss_kb=636 * 1024, swap_kb=64 * 1024)
        return proc if cmdline is None else replace(proc, cmdline=cmdline)

    def growth_rules(self, config, proc=None, sizes=SIZES):
        return [
            finding.rule
            for finding in self.findings(
                second={10: proc or self.grower()}, config=config,
                history=self.growth_history(sizes),
            )
        ]

    def test_matching_command_uses_its_own_threshold(self) -> None:
        bun = ("/usr/bin/bun",)
        self.assertEqual(self.growth_rules(Config()), ["growth"])
        self.assertEqual(self.growth_rules(Config(growth_limits=((bun, 1024),))), [])
        self.assertEqual(
            self.growth_rules(Config(growth_limits=(((*bun, "--silent"), 601),))), [],
        )
        self.assertEqual(
            self.growth_rules(Config(growth_limits=(((*bun, "--silent"), 600),))),
            ["growth"],
        )
        # A lower per-command limit catches what the global threshold misses.
        self.assertEqual(self.growth_rules(Config(min_growth_mb=1024)), [])
        self.assertEqual(
            self.growth_rules(Config(min_growth_mb=1024, growth_limits=((bun, 100),))),
            ["growth"],
        )

    def test_unmatched_process_keeps_min_growth_mb(self) -> None:
        node = self.grower(cmdline=("/usr/bin/node", "/srv/app.js"))
        for limits in (
            ((("/usr/bin/bun",), 1024),),
            ((("/usr/bin/node", "/srv/other.js"), 1024),),
            ((("node",), 1024),),
        ):
            with self.subTest(limits=limits):
                config = Config(growth_limits=limits)
                self.assertEqual(self.growth_rules(config, node), ["growth"])
                self.assertEqual(
                    self.growth_rules(replace(config, min_growth_mb=601), node), [],
                )

    def test_blank_cmdline_matches_comm(self) -> None:
        blank = self.grower(cmdline=())
        self.assertEqual(self.growth_rules(Config(), blank), ["growth"])
        self.assertEqual(
            self.growth_rules(Config(growth_limits=((("bun",), 1024),)), blank), [],
        )

    def test_zero_limit_still_needs_continued_growth(self) -> None:
        config = Config(growth_limits=((("/usr/bin/bun",), 0),))
        flat = replace(self.grower(), rss_kb=500 * 1024, swap_kb=0)
        self.assertEqual(self.growth_rules(config, flat, (500, 500, 500, 500)), [])
        self.assertEqual(
            self.growth_rules(config, replace(flat, rss_kb=502 * 1024), (500, 500, 501, 501)),
            ["growth"],
        )

    def test_first_matching_prefix_wins(self) -> None:
        bun = ("/usr/bin/bun",)
        silent = (*bun, "--silent")
        self.assertEqual(self.growth_rules(Config(growth_limits=((bun, 1024), (silent, 0)))), [])
        self.assertEqual(
            self.growth_rules(Config(growth_limits=((silent, 0), (bun, 1024)))), ["growth"],
        )

    def test_growth_limits_leave_idle_clones_alone(self) -> None:
        bun = ("/usr/bin/bun",)
        self.assertEqual(
            self.findings(config=Config(min_group_mb=1601, growth_limits=((bun, 0),))), [],
        )
        self.assertEqual(
            [finding.rule for finding in self.findings(
                config=Config(min_group_mb=1600, growth_limits=((bun, 99999),)),
            )],
            ["idle-clones"],
        )


class MemoryChangesTest(DetectFixture):
    NOW = 1_000_000.0

    def _entry(
        self,
        stamp: float,
        sizes_kb: dict[str, int],
        exe_ids: dict[str, str] | None = None,
        *,
        boot_id: str | None = "boot-fixture",
    ) -> dict:
        entry: dict = {
            "time": stamp,
            "procs": dict(sizes_kb),
            "zombies": [],
        }
        if exe_ids is not None:
            entry["exe_ids"] = dict(exe_ids)
        if boot_id is not None:
            entry["boot_id"] = boot_id
        return entry

    def test_ranks_by_delta_then_current_then_pid_and_populates_frozen_fields(self) -> None:
        # pid 10: +300 MiB (100 -> 400 MiB, rss + swap), nested child cgroup -> owner cgroup
        # pid 11: +100 MiB (400 -> 500 MiB, higher current_kb)
        # pid 12: +100 MiB (150 -> 250 MiB, lower pid than 13)
        # pid 13: +100 MiB (150 -> 250 MiB, higher pid than 12)
        # pid 14: +1 KiB across 1 recorded scan (sub-threshold, single-scan baseline)
        # pid 15: unchanged (0 delta) -> excluded
        # pid 16: shrunk (-50 MiB) -> excluded
        # pid 17: exe_id is None -> excluded
        base = self.procs[10]
        procs = {
            10: replace(base, pid=10, rss_kb=300 * 1024, swap_kb=100 * 1024),
            11: replace(base, pid=11, rss_kb=500 * 1024, swap_kb=0),
            12: replace(base, pid=12, rss_kb=250 * 1024, swap_kb=0),
            13: replace(base, pid=13, rss_kb=250 * 1024, swap_kb=0),
            14: replace(base, pid=14, rss_kb=100 * 1024 + 1, swap_kb=0),
            15: replace(base, pid=15, rss_kb=200 * 1024, swap_kb=0),
            16: replace(base, pid=16, rss_kb=100 * 1024, swap_kb=0),
            17: replace(base, pid=17, rss_kb=500 * 1024, swap_kb=0, exe_id=None),
        }
        exe = base.exe_id
        assert exe is not None
        history = [
            self._entry(
                self.NOW - 600,
                {
                    "10:100": 100 * 1024,
                    "11:100": 400 * 1024,
                    "12:100": 150 * 1024,
                    "13:100": 150 * 1024,
                    "15:100": 200 * 1024,
                    "16:100": 150 * 1024,
                    "17:100": 100 * 1024,
                },
                {f"{pid}:100": exe for pid in (10, 11, 12, 13, 15, 16, 17)},
            ),
            self._entry(
                self.NOW - 300,
                {
                    "10:100": 250 * 1024,
                    "14:100": 100 * 1024,
                },
                {"10:100": exe, "14:100": exe},
            ),
        ]

        changes = memory_changes(procs, Config(), history, self.NOW, boot_id="boot-fixture")
        self.assertEqual([c.proc.pid for c in changes], [10, 11, 12, 13, 14])

        top = changes[0]
        self.assertIsInstance(top, ProcessChange)
        self.assertEqual(top.proc, procs[10])
        self.assertEqual(top.owner_label, "org.kde.yakuake tab 850422")
        self.assertEqual(top.cgroup, self.cgroup)
        self.assertEqual(top.start_kb, 100 * 1024)
        self.assertEqual(top.current_kb, 400 * 1024)
        self.assertEqual(top.delta_kb, 300 * 1024)
        self.assertEqual(top.first_time, self.NOW - 600)
        self.assertEqual(top.scans, 3)

        tiny = changes[-1]
        self.assertEqual(tiny.delta_kb, 1)
        self.assertEqual(tiny.first_time, self.NOW - 300)
        self.assertEqual(tiny.scans, 2)

        with self.assertRaises(FrozenInstanceError):
            top.delta_kb = 0  # type: ignore[misc]

    def test_exec_reset_restarts_baseline_and_skips_unmatched_post_exec(self) -> None:
        proc = replace(self.procs[10], rss_kb=180 * 1024, swap_kb=0)
        assert proc.exe_id is not None
        device, inode = map(int, proc.exe_id.split(":"))
        before = [
            self._entry(
                self.NOW - 500, {"10:100": 50 * 1024}, {"10:100": proc.exe_id},
            ),
        ]
        post_exec = [
            self._entry(
                self.NOW - 200, {"10:100": 100 * 1024}, {"10:100": proc.exe_id},
            ),
            self._entry(
                self.NOW - 100, {"10:100": 130 * 1024}, {"10:100": proc.exe_id},
            ),
        ]
        for boundary_exe in (
            {"10:100": f"{device}:{inode + 1}"},
            {"10:100": f"{device + 1}:{inode}"},
            {},
            None,
        ):
            with self.subTest(boundary_exe=boundary_exe):
                boundary = self._entry(self.NOW - 300, {"10:100": 20 * 1024}, boundary_exe)
                # No post-exec sample -> excluded.
                self.assertEqual(
                    memory_changes(
                        {10: proc}, Config(), [*before, boundary], self.NOW, boot_id="boot-fixture",
                    ),
                    [],
                )
                # With post-exec samples -> baseline resets to post_exec[0].
                change, = memory_changes(
                    {10: proc},
                    Config(),
                    [*before, boundary, *post_exec],
                    self.NOW,
                    boot_id="boot-fixture",
                )
                self.assertEqual(change.start_kb, 100 * 1024)
                self.assertEqual(change.current_kb, 180 * 1024)
                self.assertEqual(change.delta_kb, 80 * 1024)
                self.assertEqual(change.first_time, self.NOW - 200)
                self.assertEqual(change.scans, 3)

        # If post-exec baseline exceeds current size, the process is excluded even if pre-exec was lower.
        higher_post = self._entry(self.NOW - 200, {"10:100": 200 * 1024}, {"10:100": proc.exe_id})
        boundary = self._entry(self.NOW - 300, {"10:100": 20 * 1024}, {"10:100": f"{device}:{inode + 1}"})
        self.assertEqual(
            memory_changes(
                {10: proc}, Config(), [*before, boundary, higher_post], self.NOW, boot_id="boot-fixture",
            ),
            [],
        )

    def test_changes_respect_recorded_exec_when_live_stack_is_unknown(self) -> None:
        history = self.growth_history((50, 100, 130, 150))
        history[0]["stack_ids"] = {"10:100": "a" * 8}
        history[2]["stack_ids"] = {"10:100": "b" * 8}
        change, = memory_changes(
            {10: self.procs[10]}, Config(), history, self.NOW, boot_id="boot-fixture",
        )
        self.assertEqual(change.start_kb, 100 * 1024)
        self.assertEqual(change.first_time, history[1]["time"])
        self.assertEqual(change.scans, 4)

    def test_dip_tolerance_keeps_non_monotonic_net_increases(self) -> None:
        proc = replace(self.procs[10], rss_kb=200 * 1024, swap_kb=0)
        dipped = self.growth_history((100, 300, 50, 120))
        self.assertEqual(self.findings(second={10: proc}, history=dipped), [])
        change, = memory_changes({10: proc}, Config(), dipped, self.NOW, boot_id="boot-fixture")
        self.assertEqual(change.start_kb, 100 * 1024)
        self.assertEqual(change.current_kb, 200 * 1024)
        self.assertEqual(change.delta_kb, 100 * 1024)
        self.assertEqual(change.scans, 5)

        # Partial drop from peak still has positive net delta; full drop to start is excluded.
        peaked = self.growth_history((100, 500))
        change, = memory_changes(
            {10: replace(proc, rss_kb=250 * 1024)}, Config(), peaked, self.NOW, boot_id="boot-fixture",
        )
        self.assertEqual(change.delta_kb, 150 * 1024)
        self.assertEqual(change.scans, 3)
        self.assertEqual(
            memory_changes(
                {10: replace(proc, rss_kb=100 * 1024)}, Config(), peaked, self.NOW, boot_id="boot-fixture",
            ),
            [],
        )

    def test_includes_protected_and_browser_child_processes(self) -> None:
        base = self.procs[10]
        assert base.exe_id is not None
        config = Config(
            protected=("custom-guard",),
            protected_commands=(("/usr/bin/keep-me",),),
        )
        specs = {
            1: replace(base, pid=1, comm="init", rss_kb=200 * 1024, swap_kb=0),
            9000: replace(base, pid=9000, comm="ramcleaner", rss_kb=200 * 1024, swap_kb=0),
            20: replace(base, pid=20, comm="plasmashell", rss_kb=300 * 1024, swap_kb=0),
            21: replace(base, pid=21, comm="kwin_wayland", rss_kb=280 * 1024, swap_kb=0),
            22: replace(base, pid=22, comm="container-init", innermost_pid=1, rss_kb=260 * 1024, swap_kb=0),
            23: replace(base, pid=23, comm="custom-guard", rss_kb=240 * 1024, swap_kb=0),
            24: replace(base, pid=24, comm="keep-me", cmdline=("/usr/bin/keep-me", "--run"), rss_kb=220 * 1024, swap_kb=0),
            25: replace(base, pid=25, comm="electron", cmdline=("/opt/app/electron", "--type=renderer"), rss_kb=210 * 1024, swap_kb=0),
            26: replace(base, pid=26, comm="firefox", cmdline=("/usr/lib/firefox/firefox", "-contentproc"), rss_kb=205 * 1024, swap_kb=0),
        }
        history = [
            self._entry(
                self.NOW - (4 - idx) * 100,
                {f"{pid}:100": (100 + idx * 20) * 1024 for pid in specs},
                {f"{pid}:100": base.exe_id for pid in specs},
            )
            for idx in range(4)
        ]
        # None of these pass detect() because every one is protected or a browser child.
        self.assertEqual(self.findings(second=specs, config=config, history=history), [])

        changes = memory_changes(specs, config, history, self.NOW, boot_id="boot-fixture")
        self.assertEqual(
            [c.proc.pid for c in changes],
            [20, 21, 22, 23, 24, 25, 26, 1, 9000],
        )

    def test_cross_boot_window_future_and_reused_pid_exclusions(self) -> None:
        proc = replace(self.procs[10], rss_kb=300 * 1024, swap_kb=0)
        assert proc.exe_id is not None
        exe = {"10:100": proc.exe_id}
        in_window_early = self._entry(self.NOW - 2 * 3600, {"10:100": 150 * 1024}, exe)
        in_window_late = self._entry(self.NOW - 600, {"10:100": 200 * 1024}, exe)
        too_old = self._entry(self.NOW - 2 * 3600 - 1, {"10:100": 50 * 1024}, exe)
        future = self._entry(self.NOW + 60, {"10:100": 10 * 1024}, exe)
        other_boot = self._entry(self.NOW - 1000, {"10:100": 10 * 1024}, exe, boot_id="other-boot")
        no_boot = self._entry(self.NOW - 1000, {"10:100": 10 * 1024}, exe, boot_id=None)

        # Unsorted mix: only in-window same-boot entries <= now qualify.
        mixed = [in_window_late, future, other_boot, too_old, no_boot, in_window_early]
        change, = memory_changes(
            {10: proc}, Config(history_hours=2), mixed, self.NOW, boot_id="boot-fixture",
        )
        self.assertEqual(change.start_kb, 150 * 1024)
        self.assertEqual(change.delta_kb, 150 * 1024)
        self.assertEqual(change.first_time, self.NOW - 2 * 3600)
        self.assertEqual(change.scans, 3)

        # boot_id=None disables history comparison.
        self.assertEqual(
            memory_changes({10: proc}, Config(history_hours=2), mixed, self.NOW, boot_id=None),
            [],
        )
        # Other boot only -> empty.
        self.assertEqual(
            memory_changes(
                {10: proc}, Config(history_hours=2), [other_boot, no_boot], self.NOW, boot_id="boot-fixture",
            ),
            [],
        )
        # Reused PID with different start_ticks -> empty.
        reused = replace(proc, start_ticks=101)
        self.assertEqual(
            memory_changes(
                {10: reused}, Config(history_hours=2), mixed, self.NOW, boot_id="boot-fixture",
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
