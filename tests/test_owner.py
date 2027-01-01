# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import sys
import tempfile
import unittest

from ramcleaner.owner import Owner, _pick_held_by, group_by_owner, resolve_owner
from ramcleaner.procscan import Proc, scan_processes
from tests.fakeproc import build_tree


class OwnerTest(unittest.TestCase):
    def test_resolve_owner_patterns(self) -> None:
        yakuake = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.yakuake-850410.scope/tab(850422).scope"
        )
        self.assertEqual(
            resolve_owner(yakuake)[0],
            Owner(app="org.kde.yakuake", unit=None, tab="850422"),
        )
        self.assertEqual(
            resolve_owner(yakuake + "/child.scope"), (resolve_owner(yakuake)[0], yakuake)
        )

        konsole = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole@1a2b.service/tab(9100).scope"
        )
        self.assertEqual(
            resolve_owner(konsole)[0],
            Owner(app="org.kde.konsole", unit=None, tab="9100"),
        )

        escaped = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            r"app-antigravity\x2dide@09ea.service"
        )
        self.assertEqual(
            resolve_owner(escaped)[0],
            Owner(app="antigravity-ide", unit=None, tab=None),
        )

        service = (
            "/user.slice/user-1000.slice/user@1000.service/session.slice/"
            "plasma-kwin_wayland.service"
        )
        self.assertEqual(
            resolve_owner(service)[0],
            Owner(app=None, unit="plasma-kwin_wayland", tab=None),
        )

        background = (
            "/user.slice/user-1000.slice/user@1000.service/background.slice/"
            "plasma-baloorunner.service"
        )
        self.assertEqual(
            resolve_owner(background)[0],
            Owner(app=None, unit="plasma-baloorunner", tab=None),
        )

        indexer = (
            "/user.slice/user-1000.slice/user@1000.service/background.slice/"
            "indexer.service"
        )
        self.assertEqual(
            resolve_owner(indexer + "/workers"),
            (Owner(app=None, unit="indexer", tab=None), indexer),
        )

        fallback = "/user.slice/user-1000.slice/session-2.scope"
        self.assertEqual(
            resolve_owner(fallback)[0],
            Owner(app=None, unit="session-2.scope", tab=None),
        )

        self.assertEqual(
            resolve_owner("/system.slice/foo.service"),
            (Owner(app=None, unit="foo.service", tab=None), "/system.slice/foo.service"),
        )
        for root_cg in ("", "/"):
            self.assertEqual(
                resolve_owner(root_cg),
                (Owner(app=None, unit="/", tab=None), "/"),
            )

    def test_children_of_one_system_service_share_its_owner(self) -> None:
        worker = "/system.slice/worker.service"
        expected = (Owner(app=None, unit="worker.service", tab=None), worker)
        self.assertEqual(resolve_owner(worker + "/a"), expected)
        self.assertEqual(resolve_owner(worker + "/b"), expected)

    def test_service_below_an_application_owns_its_subtree(self) -> None:
        for app in ("/app.slice/app-editor-1.scope", "/app.slice/app-editor@1.service"):
            tab = f"{app}/tab(42).scope"
            with self.subTest(app=app):
                self.assertEqual(resolve_owner(f"{app}/main.scope"), (Owner(app="editor"), app))
                self.assertEqual(resolve_owner(f"{app}/pool"), (Owner(app="editor"), app))
                self.assertEqual(
                    resolve_owner(f"{tab}/pool"), (Owner(app="editor", tab="42"), tab),
                )
            for parent in (app, tab):
                service = rf"{parent}/my\x2dworker.service"
                with self.subTest(service=service):
                    expected = (Owner(unit="my-worker"), service)
                    self.assertEqual(resolve_owner(service), expected)
                    self.assertEqual(resolve_owner(f"{service}/pool"), expected)

    def test_delegated_scope_and_vte_children_keep_owner(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        tab = f"{base}/app-gnome-org.gnome.Terminal.slice/vte-spawn-0e9b3c1a.scope"
        for path, owner in (
            ("/system.slice/batch.service/jobs.scope", Owner(unit="jobs.scope")),
            (tab, Owner(app="org.gnome.Terminal", tab="0e9b3c1a")),
            (f"{tab}/jobs.scope", Owner(unit="jobs.scope")),
            (f"{tab}/work.slice", Owner(unit="work.slice")),
        ):
            with self.subTest(path=path):
                self.assertEqual(resolve_owner(path), (owner, path))
                self.assertEqual(resolve_owner(f"{path}/workers/pool"), (owner, path))

    def test_nested_units_under_user_manager_keep_their_own_owner(self) -> None:
        manager = "/user.slice/user-1000.slice/user@1000.service"
        leaf = f"{manager}/work.slice/a.service"
        expected = (Owner(app=None, unit="a.service", tab=None), leaf)
        self.assertEqual(resolve_owner(leaf), expected)
        self.assertEqual(resolve_owner(leaf + "/workers"), expected)

        for scope in (f"{manager}/jobs.slice/x.scope", f"{manager}/init.scope"):
            self.assertEqual(
                resolve_owner(scope),
                (Owner(app=None, unit=scope.rsplit("/", 1)[1], tab=None), scope),
            )

    def test_label_escapes_control_characters_from_cgroup_name(self) -> None:
        raw = "\x1b]0;pwned\x07"
        cgroup = f"/user.slice/user-1000.slice/{raw}"
        owner, owner_cg = resolve_owner(cgroup)
        self.assertEqual(owner_cg, cgroup)
        self.assertEqual(owner.unit, raw)
        self.assertEqual(owner.label, r"\x1b]0;pwned\x07")
        self.assertNotIn("\x1b", owner.label)
        self.assertNotIn("\x07", owner.label)

    def test_label_escapes_bmp_and_astral_non_printable_characters(self) -> None:
        # U+061C and U+202E (bidi marks) take the zero-padded \u branch, U+E0001 (tag) the \U branch.
        raw = "a\u202eb\u061cc\U000e0001.scope"
        cgroup = f"/user.slice/user-1000.slice/{raw}"
        owner, _ = resolve_owner(cgroup)
        self.assertEqual(owner.unit, raw)
        self.assertEqual(owner.label, r"a\u202eb\u061cc\U000e0001.scope")
        self.assertNotIn("\u202e", owner.label)
        self.assertNotIn("\U000e0001", owner.label)

    def test_held_by_picks_heavy_subtree_root_and_sorts_by_cgroup_memory(self) -> None:
        yakuake_cg = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.yakuake-850410.scope"
        )
        yakuake_tab_cg = f"{yakuake_cg}/tab(850422).scope"
        editor_cg = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.kate-1234.scope"
        )

        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    # Light root inside yakuake scope (ppid 1 is outside the group).
                    {
                        "pid": 100,
                        "ppid": 1,
                        "comm": "zsh",
                        "uid": 1000,
                        "rss_kb": 15000,
                        "swap_kb": 0,
                        "cgroup": yakuake_tab_cg,
                    },
                    # Heavy subtree root: small itself, but has heavy children.
                    {
                        "pid": 200,
                        "ppid": 1,
                        "comm": "codex",
                        "uid": 1000,
                        "rss_kb": 10000,
                        "swap_kb": 0,
                        "cgroup": yakuake_tab_cg,
                    },
                    {
                        "pid": 201,
                        "ppid": 200,
                        "comm": "bun",
                        "uid": 1000,
                        "rss_kb": 300000,
                        "swap_kb": 200000,
                        "cgroup": yakuake_tab_cg,
                    },
                    {
                        "pid": 202,
                        "ppid": 200,
                        "comm": "bun",
                        "uid": 1000,
                        "rss_kb": 300000,
                        "swap_kb": 200000,
                        "cgroup": yakuake_tab_cg,
                    },
                    # Second group with larger per-process RAM than kate's cgroup,
                    # used to verify cgroup values win over per-process sums when sorting.
                    {
                        "pid": 300,
                        "ppid": 1,
                        "comm": "kate",
                        "uid": 1000,
                        "rss_kb": 50000,
                        "swap_kb": 0,
                        "cgroup": editor_cg,
                    },
                ],
                cgroups={
                    # Give kate a higher cgroup memory total than yakuake's process sum.
                    editor_cg: (2 * 1024 * 1024 * 1024, 512 * 1024 * 1024),
                },
            )
            procs = scan_processes(proc_root=proc_root, uid=1000)
            usages = group_by_owner(procs, cgroup_root=cgroup_root)

            self.assertEqual(len(usages), 2)
            # kate comes first because its cgroup memory (2.5 GiB) > yakuake process sum (~1 GiB).
            self.assertEqual(usages[0].owner.app, "org.kde.kate")
            self.assertEqual(usages[0].cgroup_bytes, 2 * 1024 * 1024 * 1024)
            self.assertEqual(usages[0].cgroup_swap_bytes, 512 * 1024 * 1024)

            yakuake_usage = usages[1]
            self.assertEqual(yakuake_usage.owner, Owner(app="org.kde.yakuake", unit=None, tab="850422"))
            self.assertEqual(yakuake_usage.cgroup, yakuake_tab_cg)
            self.assertEqual(yakuake_usage.held_by.pid, 200)
            self.assertEqual(yakuake_usage.held_by.comm, "codex")

    def test_each_terminal_tab_is_its_own_owner(self) -> None:
        konsole_cg = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole-2469.scope"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "ppid": 1, "comm": "konsole", "uid": 1000,
                     "rss_kb": 90000, "swap_kb": 0, "cgroup": f"{konsole_cg}/main.scope"},
                    # The tab's shell is the subtree root; the agent under it holds the memory.
                    {"pid": 20, "ppid": 10, "comm": "bash", "uid": 1000,
                     "rss_kb": 5000, "swap_kb": 0, "cgroup": f"{konsole_cg}/tab(20).scope"},
                    {"pid": 21, "ppid": 20, "comm": "claude", "uid": 1000,
                     "rss_kb": 700000, "swap_kb": 100000, "cgroup": f"{konsole_cg}/tab(20).scope"},
                    {"pid": 30, "ppid": 10, "comm": "bash", "uid": 1000,
                     "rss_kb": 5000, "swap_kb": 0, "cgroup": f"{konsole_cg}/tab(30).scope"},
                ],
                cgroups={
                    # The terminal's scope includes both tabs; only tab 20 is readable.
                    konsole_cg: (1000 * 1024**2, 200 * 1024**2),
                    f"{konsole_cg}/tab(20).scope": (800 * 1024**2, 100 * 1024**2),
                },
            )
            usages = group_by_owner(scan_processes(proc_root=proc_root, uid=1000),
                                    cgroup_root=cgroup_root)

        by_label = {u.owner.label: u for u in usages}
        self.assertEqual(set(by_label), {"org.kde.konsole", "org.kde.konsole tab 20",
                                         "org.kde.konsole tab 30"})
        self.assertEqual(usages[0].owner.label, "org.kde.konsole tab 20")
        self.assertEqual(usages[0].held_by.comm, "claude")
        terminal = by_label["org.kde.konsole"]
        self.assertEqual(terminal.ram_bytes, (1000 - 800) * 1024**2)
        self.assertTrue(terminal.ram_is_upper_bound)
        self.assertEqual(terminal.swap_bytes, 100 * 1024**2)

    def test_file_backed_child_preserves_parent_accounting(self) -> None:
        parent = "/system.slice/parent.service"
        child = f"{parent}/child.scope"
        mib = 1024**2
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "cgroup": parent, "rss_kb": 100 * 1024},
                    {"pid": 20, "cgroup": child, "rss_kb": 700 * 1024},
                ],
                cgroups={parent: (800 * mib, 0)},
            )
            # The child's 700 MiB are file-backed in the parent's inclusive counters.
            (cgroup_root / parent.lstrip("/") / "memory.stat").write_text(
                f"anon {100 * mib}\nfile {700 * mib}\n", encoding="utf-8"
            )
            usages = group_by_owner(scan_processes(proc_root), cgroup_root)

        by_cg = {u.cgroup: u for u in usages}
        self.assertIsNone(by_cg[child].cgroup_bytes)
        self.assertEqual(by_cg[child].ram_bytes, 700 * mib)
        self.assertEqual(by_cg[parent].ram_bytes, 100 * mib)
        self.assertTrue(by_cg[parent].ram_is_upper_bound)

    def test_three_level_hierarchy_subtracts_each_descendant_once(self) -> None:
        parent = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole-2469.scope"
        )
        child = f"{parent}/tab(20).scope"
        grandchild = f"{child}/tab(21).scope"
        mib = 1024**2

        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "ppid": 1, "comm": "konsole", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": parent},
                    {"pid": 20, "ppid": 10, "comm": "bash", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": child},
                    {"pid": 21, "ppid": 20, "comm": "agent", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": grandchild},
                ],
                cgroups={
                    parent: (1000 * mib, 500 * mib, 200 * mib),
                    child: (800 * mib, 400 * mib, 160 * mib),
                    grandchild: (300 * mib, 150 * mib, 60 * mib),
                },
            )
            usages = group_by_owner(
                scan_processes(proc_root=proc_root, uid=1000),
                cgroup_root=cgroup_root,
            )

        by_cg = {u.cgroup: u for u in usages}
        self.assertEqual(
            [by_cg[parent].ram_bytes, by_cg[child].ram_bytes, by_cg[grandchild].ram_bytes],
            [200 * mib, 500 * mib, 300 * mib],
        )
        self.assertEqual(
            [by_cg[parent].swap_bytes, by_cg[child].swap_bytes, by_cg[grandchild].swap_bytes],
            [100 * mib, 250 * mib, 150 * mib],
        )
        self.assertEqual(
            [
                by_cg[parent].zswap_bytes,
                by_cg[child].zswap_bytes,
                by_cg[grandchild].zswap_bytes,
            ],
            [40 * mib, 100 * mib, 60 * mib],
        )
        self.assertEqual([u.cgroup for u in usages], [child, grandchild, parent])
        self.assertEqual([u.total_bytes for u in usages], [750 * mib, 450 * mib, 300 * mib])
        self.assertFalse(any(u.ram_is_upper_bound for u in usages))

    def test_measured_child_covers_unreadable_grandchild_for_parent(self) -> None:
        parent = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole-2469.scope"
        )
        child = f"{parent}/tab(20).scope"
        grandchild = f"{child}/tab(21).scope"
        mib = 1024**2

        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "ppid": 1, "comm": "konsole", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": parent},
                    {"pid": 20, "ppid": 10, "comm": "bash", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": child},
                    {"pid": 21, "ppid": 20, "comm": "agent", "uid": 1000,
                     "rss_kb": 300 * 1024, "swap_kb": 150 * 1024, "cgroup": grandchild},
                ],
                cgroups={
                    parent: (1000 * mib, 500 * mib, 200 * mib),
                    child: (800 * mib, 400 * mib, 160 * mib),
                },
            )
            usages = group_by_owner(
                scan_processes(proc_root=proc_root, uid=1000),
                cgroup_root=cgroup_root,
            )

        by_cg = {u.cgroup: u for u in usages}
        self.assertEqual(
            [by_cg[parent].ram_bytes, by_cg[child].ram_bytes, by_cg[grandchild].ram_bytes],
            [200 * mib, 800 * mib, 300 * mib],
        )
        self.assertFalse(by_cg[parent].ram_is_upper_bound)
        self.assertTrue(by_cg[child].ram_is_upper_bound)
        self.assertEqual(
            [by_cg[parent].swap_bytes, by_cg[child].swap_bytes, by_cg[grandchild].swap_bytes],
            [100 * mib, 250 * mib, 150 * mib],
        )
        self.assertEqual(
            [
                by_cg[parent].zswap_bytes,
                by_cg[child].zswap_bytes,
                by_cg[grandchild].zswap_bytes,
            ],
            [40 * mib, 160 * mib, 0 * mib],
        )
        self.assertIsNone(by_cg[grandchild].cgroup_bytes)

    def test_unreadable_child_bucket_excludes_deeper_owners(self) -> None:
        parent = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole-2469.scope"
        )
        child = f"{parent}/tab(20).scope"
        grandchild = f"{child}/tab(21).scope"
        mib = 1024**2

        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "ppid": 1, "comm": "konsole", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": parent},
                    {"pid": 20, "ppid": 10, "comm": "bash", "uid": 1000,
                     "rss_kb": 500 * 1024, "swap_kb": 250 * 1024, "cgroup": child},
                    {"pid": 21, "ppid": 20, "comm": "agent", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": grandchild},
                ],
                cgroups={
                    parent: (1000 * mib, 500 * mib, 200 * mib),
                    grandchild: (300 * mib, 150 * mib, 60 * mib),
                },
            )
            usages = group_by_owner(
                scan_processes(proc_root=proc_root, uid=1000),
                cgroup_root=cgroup_root,
            )

        by_cg = {u.cgroup: u for u in usages}
        self.assertEqual(
            [by_cg[parent].ram_bytes, by_cg[child].ram_bytes, by_cg[grandchild].ram_bytes],
            [700 * mib, 500 * mib, 300 * mib],
        )
        self.assertTrue(by_cg[parent].ram_is_upper_bound)
        self.assertEqual(
            [by_cg[parent].swap_bytes, by_cg[child].swap_bytes, by_cg[grandchild].swap_bytes],
            [100 * mib, 250 * mib, 150 * mib],
        )
        self.assertEqual(
            [
                by_cg[parent].zswap_bytes,
                by_cg[child].zswap_bytes,
                by_cg[grandchild].zswap_bytes,
            ],
            [140 * mib, 0 * mib, 60 * mib],
        )
        self.assertEqual([u.cgroup for u in usages], [parent, child, grandchild])
        self.assertEqual([u.total_bytes for u in usages], [800 * mib, 750 * mib, 450 * mib])
        self.assertIsNone(by_cg[child].cgroup_bytes)

    def test_missing_unified_cgroup_falls_back_to_process_rss_without_root_cgroup_stats(self) -> None:
        mib = 1024 * 1024
        app_cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo-1.scope"
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "ppid": 1, "comm": "legacy", "uid": 1000,
                     "rss_kb": 100 * 1024, "swap_kb": 20 * 1024},
                    {"pid": 20, "ppid": 1, "comm": "foo", "uid": 1000,
                     "rss_kb": 1, "swap_kb": 0, "cgroup": app_cg},
                ],
                cgroups={app_cg: (300 * mib, 50 * mib)},
            )
            (proc_root / "10/cgroup").write_text(
                "1:name=systemd:/user.slice/x.scope\n",
                encoding="utf-8",
            )
            (cgroup_root / "memory.stat").write_text("anon 9999999999\n", encoding="utf-8")
            (cgroup_root / "memory.swap.current").write_text("8888888888\n", encoding="utf-8")
            usages = group_by_owner(
                scan_processes(proc_root=proc_root, uid=1000),
                cgroup_root=cgroup_root,
            )

        by_cg = {u.cgroup: u for u in usages}
        self.assertEqual([u.cgroup for u in usages], [app_cg, "/"])
        self.assertIsNone(by_cg["/"].cgroup_bytes)
        self.assertEqual(by_cg["/"].ram_bytes, 100 * mib)
        self.assertEqual(by_cg["/"].swap_bytes, 20 * mib)
        self.assertEqual(by_cg[app_cg].ram_bytes, 300 * mib)
        self.assertEqual(by_cg[app_cg].swap_bytes, 50 * mib)

    def test_deep_holder_search_has_linear_visits(self) -> None:
        def count_visits(length: int) -> int:
            visits = 0

            class CountedPid(int):
                def __hash__(self) -> int:
                    nonlocal visits
                    visits += 1
                    return super().__hash__()

            chain = [
                Proc(
                    pid=CountedPid(pid), ppid=CountedPid(pid + 1), state="S", comm="worker",
                    cmdline=(), uid=1000, rss_kb=1, swap_kb=0, cpu_ticks=0, start_ticks=pid,
                    cgroup="/",
                )
                for pid in range(1, length + 1)
            ]
            # PID 1 holds exactly half of PID 2's subtree, so the search stops at PID 2.
            self.assertEqual(_pick_held_by(chain).pid, 2)
            return visits

        length = sys.getrecursionlimit() // 2 + 1
        short_visits = count_visits(length)
        long_visits = count_visits(2 * length)
        self.assertGreater(short_visits, 0)
        self.assertAlmostEqual(long_visits, 2 * short_visits, delta=short_visits // 4)

    def test_mixed_root_and_cycle_picks_heavy_component(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 10, "ppid": 1, "rss_kb": 1},
                    {"pid": 30, "ppid": 20, "rss_kb": 1024},
                    {"pid": 20, "ppid": 30, "swap_kb": 1024},
                ],
            )
            procs = scan_processes(proc_root)
            for pids in ((10, 30, 20), (20, 30, 10)):
                with self.subTest(pids=pids):
                    (usage,) = group_by_owner([procs[pid] for pid in pids], cgroup_root)
                    self.assertEqual(usage.held_by.pid, 20)

    def test_cyclic_ppid_chain_terminates_and_picks_heaviest_holder(self) -> None:
        cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo-1.scope"
        cases = (
            (
                "two-node-cycle",
                [
                    {"pid": 100, "ppid": 200, "comm": "shim", "uid": 1000,
                     "rss_kb": 10, "swap_kb": 0, "cgroup": cg},
                    {"pid": 200, "ppid": 100, "comm": "worker", "uid": 1000,
                     "rss_kb": 500, "swap_kb": 0, "cgroup": cg},
                ],
                200,
            ),
            (
                "equal-weight-cycle",
                [
                    {"pid": 100, "ppid": 200, "comm": "alpha", "uid": 1000,
                     "rss_kb": 100, "swap_kb": 0, "cgroup": cg},
                    {"pid": 200, "ppid": 100, "comm": "bravo", "uid": 1000,
                     "rss_kb": 100, "swap_kb": 0, "cgroup": cg},
                ],
                100,
            ),
            (
                "cycle-with-heavier-leaf",
                [
                    {"pid": 100, "ppid": 200, "comm": "shim", "uid": 1000,
                     "rss_kb": 10, "swap_kb": 0, "cgroup": cg},
                    {"pid": 200, "ppid": 100, "comm": "supervisor", "uid": 1000,
                     "rss_kb": 200, "swap_kb": 0, "cgroup": cg},
                    {"pid": 300, "ppid": 200, "comm": "real-holder", "uid": 1000,
                     "rss_kb": 900, "swap_kb": 0, "cgroup": cg},
                ],
                300,
            ),
        )
        for name, specs, expected_pid in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                proc_root, cgroup_root = build_tree(tmp, specs)
                usages = group_by_owner(
                    scan_processes(proc_root=proc_root, uid=1000),
                    cgroup_root=cgroup_root,
                )
                self.assertEqual(len(usages), 1)
                self.assertEqual(usages[0].held_by.pid, expected_pid)

    def test_nested_scope_and_slice_under_user_slice_service_stop_walk(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        delegated = f"{base}/my\\x2dsvc.service/worker"
        self.assertEqual(
            resolve_owner(delegated),
            (Owner(unit="my-svc"), f"{base}/my\\x2dsvc.service"),
        )
        nested_scope = f"{base}/outer.service/sub.scope"
        self.assertEqual(
            resolve_owner(nested_scope),
            (Owner(unit="sub.scope"), nested_scope),
        )
        session_nested_slice = (
            "/user.slice/user-1000.slice/user@1000.service/session.slice/"
            "outer.service/sub.slice"
        )
        self.assertEqual(
            resolve_owner(session_nested_slice),
            (Owner(unit="sub.slice"), session_nested_slice),
        )
        inner_service = (
            "/user.slice/user-1000.slice/user@1000.service/background.slice/"
            "outer.service/sub.slice/inner.service"
        )
        self.assertEqual(
            resolve_owner(inner_service),
            (Owner(unit="inner"), inner_service),
        )

    def test_vte_spawn_scope_is_a_tab_of_its_app_slice(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        gnome_terminal_tab = f"{base}/app-org.gnome.Terminal.slice/vte-spawn-0e9b3c1a.scope"
        owner, owner_cg = resolve_owner(gnome_terminal_tab)
        self.assertEqual(owner_cg, gnome_terminal_tab)
        self.assertEqual(
            owner,
            Owner(app="org.gnome.Terminal", unit=None, tab="0e9b3c1a"),
        )
        self.assertEqual(owner.label, "org.gnome.Terminal tab 0e9b3c1a")

        escaped_slice_tab = (
            f"{base}/app-com.example.my\\x2dterm.slice/vte-spawn-0e9b3c1a.scope"
        )
        esc_owner, esc_cg = resolve_owner(escaped_slice_tab)
        self.assertEqual(esc_cg, escaped_slice_tab)
        self.assertEqual(
            esc_owner,
            Owner(app="com.example.my-term", unit=None, tab="0e9b3c1a"),
        )
        self.assertEqual(esc_owner.label, "com.example.my-term tab 0e9b3c1a")

        launcher_cases = [
            (
                f"{base}/app-gnome-org.gnome.Ptyxis.slice/vte-spawn-0e9b3c1a.scope",
                "org.gnome.Ptyxis",
            ),
            (
                f"{base}/app-flatpak-org.gnome.Console.slice/vte-spawn-0e9b3c1a.scope",
                "org.gnome.Console",
            ),
        ]
        for cgroup, expected in launcher_cases:
            with self.subTest(cgroup=cgroup):
                tab_owner, tab_cg = resolve_owner(cgroup)
                self.assertEqual(tab_cg, cgroup)
                self.assertEqual(
                    tab_owner, Owner(app=expected, unit=None, tab="0e9b3c1a")
                )
                self.assertEqual(tab_owner.label, f"{expected} tab 0e9b3c1a")

        server = f"{base}/app-org.gnome.Terminal.slice/gnome-terminal-server.service"
        server_owner, server_cg = resolve_owner(server)
        self.assertEqual(server_cg, server)
        self.assertEqual(server_owner.unit, "gnome-terminal-server")
        self.assertEqual(
            server_owner,
            Owner(app=None, unit="gnome-terminal-server", tab=None),
        )

        bare_vte = f"{base}/vte-spawn-0e9b3c1a.scope"
        bare_owner, bare_cg = resolve_owner(bare_vte)
        self.assertEqual(bare_cg, bare_vte)
        self.assertEqual(bare_owner.label, "vte-spawn-0e9b3c1a.scope")
        self.assertEqual(
            bare_owner,
            Owner(app=None, unit="vte-spawn-0e9b3c1a.scope", tab=None),
        )

    def test_launcher_prefix_is_not_part_of_the_app_id(self) -> None:
        base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
        cases = [
            (f"{base}/app-gnome-org.gnome.Nautilus-4242.scope", "org.gnome.Nautilus"),
            (f"{base}/app-flatpak-org.mozilla.firefox-5151.scope", "org.mozilla.firefox"),
            (
                f"{base}/app-gnome-org.gnome.Evolution\\x2dalarm\\x2dnotify-77.scope",
                "org.gnome.Evolution-alarm-notify",
            ),
            (f"{base}/app-gnome-foo@1a.service", "foo"),
            (f"{base}/app-org.kde.yakuake-850410.scope", "org.kde.yakuake"),
            (f"{base}/app-org.kde.konsole@1a2b.service", "org.kde.konsole"),
            (f"{base}/app-org.kde.kate-1234.scope", "org.kde.kate"),
            (f"{base}/app-foo-1.scope", "foo"),
            (f"{base}/app-antigravity\\x2dide@09ea.service", "antigravity-ide"),
        ]
        for cgroup, expected in cases:
            with self.subTest(cgroup=cgroup):
                owner, owner_cg = resolve_owner(cgroup)
                self.assertEqual(owner_cg, cgroup)
                self.assertEqual(owner.app, expected)
                self.assertEqual(owner.label, expected)

    def test_group_by_owner_retains_sorted_procs(self) -> None:
        parent = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "app-org.kde.konsole-2469.scope"
        )
        child = f"{parent}/tab(20).scope"
        mib = 1024**2

        with tempfile.TemporaryDirectory() as tmp:
            proc_root, cgroup_root = build_tree(
                tmp,
                [
                    {"pid": 15, "ppid": 1, "comm": "konsole", "uid": 1000,
                     "rss_kb": 40 * 1024, "swap_kb": 10 * 1024, "cgroup": parent},
                    {"pid": 10, "ppid": 1, "comm": "helper", "uid": 1000,
                     "rss_kb": 20 * 1024, "swap_kb": 30 * 1024, "cgroup": parent},
                    {"pid": 25, "ppid": 15, "comm": "worker-b", "uid": 1000,
                     "rss_kb": 300 * 1024, "swap_kb": 0, "cgroup": child},
                    {"pid": 22, "ppid": 15, "comm": "worker-a", "uid": 1000,
                     "rss_kb": 100 * 1024, "swap_kb": 250 * 1024, "cgroup": child},
                    {"pid": 21, "ppid": 15, "comm": "worker-tie", "uid": 1000,
                     "rss_kb": 200 * 1024, "swap_kb": 100 * 1024, "cgroup": child},
                    {"pid": 20, "ppid": 15, "comm": "bash", "uid": 1000,
                     "rss_kb": 5 * 1024, "swap_kb": 0, "cgroup": child},
                ],
                cgroups={
                    parent: (1000 * mib, 200 * mib),
                    child: (700 * mib, 150 * mib),
                },
            )
            usages = group_by_owner(
                scan_processes(proc_root=proc_root, uid=1000),
                cgroup_root=cgroup_root,
            )

        by_cg = {u.cgroup: u for u in usages}
        parent_usage = by_cg[parent]
        child_usage = by_cg[child]
        self.assertIsInstance(parent_usage.procs, tuple)
        self.assertIsInstance(child_usage.procs, tuple)
        self.assertEqual(parent_usage.ram_bytes, 300 * mib)
        self.assertEqual(parent_usage.swap_bytes, 50 * mib)
        self.assertEqual([p.pid for p in parent_usage.procs], [10, 15])
        self.assertEqual([p.pid for p in child_usage.procs], [22, 21, 25, 20])


if __name__ == "__main__":
    unittest.main()
