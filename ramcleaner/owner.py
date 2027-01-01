# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from ramcleaner.procscan import Proc, read_cgroup_memory

_APP_SCOPE_RE = re.compile(r"^app-(.+)-([^-]+)\.scope$")
_APP_SERVICE_RE = re.compile(r"^app-(.+)@([^@]*)\.service$")
_TAB_SCOPE_RE = re.compile(r"^tab\(([^)]+)\)\.scope$")
_VTE_TAB_SCOPE_RE = re.compile(r"^vte-spawn-(.+)\.scope$")
_APP_SLICE_RE = re.compile(r"^app-(.+)\.slice$")


def _escape_unprintable(text: str) -> str:
    # Cgroup names are chosen by the user who owns the delegated subtree.
    parts: list[str] = []
    for char in text:
        if char.isprintable():
            parts.append(char)
            continue
        code = ord(char)
        if code < 0x100:
            parts.append(f"\\x{code:02x}")
        elif code < 0x10000:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(f"\\U{code:08x}")
    return "".join(parts)


@dataclass(frozen=True)
class Owner:
    app: str | None = None
    unit: str | None = None
    tab: str | None = None

    @property
    def label(self) -> str:
        if self.app is not None:
            if self.tab is not None:
                text = f"{self.app} tab {self.tab}"
            else:
                text = self.app
        else:
            text = self.unit or ""
        return _escape_unprintable(text)


@dataclass(frozen=True)
class OwnerUsage:
    owner: Owner
    cgroup: str
    rss_kb: int
    swap_kb: int
    cgroup_bytes: int | None
    cgroup_swap_bytes: int | None
    cgroup_zswap_bytes: int | None
    held_by: Proc
    mixed_users: bool = False
    ram_is_upper_bound: bool = False
    procs: tuple[Proc, ...] = ()

    @property
    def ram_bytes(self) -> int:
        if self.cgroup_bytes is not None:
            return self.cgroup_bytes
        return self.rss_kb * 1024

    @property
    def swap_bytes(self) -> int:
        if self.cgroup_swap_bytes is not None:
            return self.cgroup_swap_bytes
        return self.swap_kb * 1024

    @property
    def zswap_bytes(self) -> int:
        return self.cgroup_zswap_bytes or 0

    @property
    def total_bytes(self) -> int:
        return self.ram_bytes + self.swap_bytes


def _decode_escaped(name: str) -> str:
    return name.replace(r"\x2d", "-")


def _app_id(raw: str) -> str:
    """Drop an XDG launcher prefix (``gnome-``, ``flatpak-``) and decode ``\\x2d``."""
    _, sep, rest = raw.partition("-")
    return _decode_escaped(rest if sep else raw)


def _match_app_component(part: str) -> str | None:
    m = _APP_SCOPE_RE.match(part) or _APP_SERVICE_RE.match(part)
    if m is None:
        return None
    return _app_id(m.group(1))


def resolve_owner(cgroup_path: str) -> tuple[Owner, str]:
    parts = [p for p in cgroup_path.split("/") if p]
    if not parts:
        return Owner(app=None, unit="/", tab=None), "/"

    app_idx: int | None = None
    app_name: str | None = None
    for idx, part in enumerate(parts):
        matched = _match_app_component(part)
        if matched is not None:
            app_idx = idx
            app_name = matched
        elif part.endswith(".service"):
            # A nested service owns its subtree, even under a terminal tab.
            app_idx = None
            app_name = None

    if app_idx is not None and app_name is not None:
        # Each terminal tab runs unrelated work (a shell, an agent session, a daemon
        # started from it), so a tab is its own owner rather than part of the terminal.
        tab: str | None = None
        owner_end = app_idx + 1
        for idx in range(app_idx + 1, len(parts)):
            tm = _TAB_SCOPE_RE.match(parts[idx])
            if tm is not None:
                tab = tm.group(1)
                owner_end = idx + 1
        owner_cg = "/" + "/".join(parts[:owner_end])
        return Owner(app=app_name, unit=None, tab=tab), owner_cg

    # Plain directories inherit their unit. A nested slice inside a service or
    # scope is an owner too, while the leading slice hierarchy only groups units.
    unit_idx: int | None = None
    in_user_slice = False
    for idx, part in enumerate(parts):
        if part in ("app.slice", "session.slice", "background.slice"):
            in_user_slice = True
            unit_idx = None
        elif part.endswith((".service", ".scope")) or (
            unit_idx is not None and part.endswith(".slice")
        ):
            unit_idx = idx

    if unit_idx is not None:
        parts = parts[: unit_idx + 1]
    owner_cg = "/" + "/".join(parts)
    if len(parts) >= 2:
        vm = _VTE_TAB_SCOPE_RE.match(parts[-1])
        sm = _APP_SLICE_RE.match(parts[-2])
        if vm is not None and sm is not None:
            return (
                Owner(app=_app_id(sm.group(1)), unit=None, tab=vm.group(1)),
                owner_cg,
            )

    unit = parts[-1]
    if in_user_slice and unit.endswith(".service"):
        unit = _decode_escaped(unit.removesuffix(".service"))
    return Owner(unit=unit), owner_cg


def _pick_held_by(members: list[Proc]) -> Proc:
    remaining = {p.pid: p for p in members}
    # Repeated PIDs in an iterable can make child subtrees overlap.
    unique_pids = len(remaining) == len(members)
    children: dict[int, list[Proc]] = {p.pid: [] for p in members}
    roots: list[Proc] = []
    for p in members:
        if p.ppid in remaining and p.ppid != p.pid:
            children[p.ppid].append(p)
        else:
            roots.append(p)

    # Members unreachable from any root compete as they would in a purely cyclic group.
    rooted_totals: dict[int, int] = {}
    pending = roots.copy()
    while pending:
        p = pending.pop()
        if remaining.pop(p.pid, None) is not None:
            if unique_pids:
                rooted_totals[p.pid] = p.rss_kb + p.swap_kb
            pending.extend(children[p.pid])
    candidates = [*roots, *remaining.values()]

    # Parents were visited first, so each child's total is ready in reverse order.
    for pid in reversed(rooted_totals):
        rooted_totals[pid] += sum(rooted_totals[child.pid] for child in children[pid])

    def subtree_kb(root: Proc, excluded: set[int] | frozenset[int] = frozenset()) -> int:
        # A rooted subtree never contains an excluded ancestor.
        if (cached := rooted_totals.get(root.pid)) is not None:
            return cached
        total = 0
        stack = [root]
        seen = set(excluded)
        while stack:
            cur = stack.pop()
            if cur.pid in seen:
                continue
            seen.add(cur.pid)
            total += cur.rss_kb + cur.swap_kb
            stack.extend(children.get(cur.pid, ()))
        return total

    held = max(candidates, key=lambda r: (subtree_kb(r), r.rss_kb + r.swap_kb, -r.pid))
    visited: set[int] = set()
    # A tab's shell or a daemon's supervisor is the root but holds little itself:
    # follow the child that holds most of the subtree down to the real holder.
    while True:
        held_kb = subtree_kb(held, visited)
        visited.add(held.pid)
        kids = [c for c in children.get(held.pid, ()) if c.pid not in visited]
        if not kids:
            return held
        heaviest = max(kids, key=lambda c: (subtree_kb(c, visited), -c.pid))
        if subtree_kb(heaviest, visited) * 2 <= held_kb:
            return held
        held = heaviest


def group_by_owner(
    procs: dict[int, Proc] | Iterable[Proc],
    cgroup_root: str | Path = "/sys/fs/cgroup",
    *,
    foreign_cgroups: Iterable[str] = (),
) -> list[OwnerUsage]:
    proc_list = list(procs.values()) if isinstance(procs, dict) else list(procs)
    buckets: dict[str, list[ tuple[Proc, Owner] ]] = {}
    for p in proc_list:
        owner, owner_cg = resolve_owner(p.cgroup)
        buckets.setdefault(owner_cg, []).append((p, owner))

    # Each foreign process contributes to the inclusive counters of all its ancestors.
    cgroups_with_foreign_processes: set[Path] = set()
    for cgroup in foreign_cgroups:
        path = Path(cgroup)
        cgroups_with_foreign_processes.add(path)
        cgroups_with_foreign_processes.update(path.parents)

    usages: list[OwnerUsage] = []
    for owner_cg, items in buckets.items():
        members = [p for p, _ in items]
        # Members of one owner cgroup resolve to the same owner.
        group_owner = items[0][1]

        rss_kb = sum(p.rss_kb for p in members)
        swap_kb = sum(p.swap_kb for p in members)
        mixed_users = Path(owner_cg) in cgroups_with_foreign_processes
        cg_mem = None if mixed_users else read_cgroup_memory(cgroup_root, owner_cg)
        cg_bytes = cg_mem[0] if cg_mem is not None else None
        cg_swap_bytes = cg_mem[1] if cg_mem is not None else None
        cg_zswap_bytes = cg_mem[2] if cg_mem is not None else None
        held_by = _pick_held_by(members)
        ordered = tuple(sorted(members, key=lambda p: (-(p.rss_kb + p.swap_kb), p.pid)))

        usages.append(
            OwnerUsage(
                owner=group_owner,
                cgroup=owner_cg,
                rss_kb=rss_kb,
                swap_kb=swap_kb,
                cgroup_bytes=cg_bytes,
                cgroup_swap_bytes=cg_swap_bytes,
                cgroup_zswap_bytes=cg_zswap_bytes,
                held_by=held_by,
                mixed_users=mixed_users,
                procs=ordered,
            )
        )

    # Charge each owner to its closest measured ancestor. A measured owner's
    # inclusive counters already cover every owner below it.
    nested_by_parent: dict[Path, list[OwnerUsage]] = {
        Path(u.cgroup): [] for u in usages if u.cgroup_bytes is not None
    }
    for usage in usages:
        for ancestor in Path(usage.cgroup).parents:
            if ancestor in nested_by_parent:
                nested_by_parent[ancestor].append(usage)
                break
    usages = [_without_nested(u, nested_by_parent.get(Path(u.cgroup), [])) for u in usages]
    usages.sort(key=lambda u: (-u.total_bytes, u.cgroup))
    return usages


def _without_nested(usage: OwnerUsage, nested: list[OwnerUsage]) -> OwnerUsage:
    if (
        not nested
        or usage.cgroup_bytes is None
        or usage.cgroup_swap_bytes is None
        or usage.cgroup_zswap_bytes is None
    ):
        return usage
    # A process sum can include VmRSS fallbacks. Only deduct known anonymous memory.
    nested_anon = sum(u.cgroup_bytes for u in nested if u.cgroup_bytes is not None)
    return replace(
        usage,
        cgroup_bytes=max(usage.cgroup_bytes - nested_anon, 0),
        cgroup_swap_bytes=max(usage.cgroup_swap_bytes - sum(u.swap_bytes for u in nested), 0),
        cgroup_zswap_bytes=max(usage.cgroup_zswap_bytes - sum(u.zswap_bytes for u in nested), 0),
        ram_is_upper_bound=any(u.cgroup_bytes is None for u in nested),
    )
