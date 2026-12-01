# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ramcleaner.config import Config
from ramcleaner.detect import Finding, is_growing, is_protected, remained_idle
from ramcleaner.owner import resolve_owner
from ramcleaner.procscan import (
    Proc,
    _parse_cgroup,
    _parse_cmdline,
    _parse_stat,
    _parse_status,
    oomd_spared,
)

_LIVE_PIDFD_OPEN = os.pidfd_open
_LIVE_SEND_SIGNAL = signal.pidfd_send_signal
_LIVE_CLOSE = os.close
_LIVE_RUN = subprocess.run


@dataclass(frozen=True)
class StopResult:
    finding_key: str
    method: str
    stopped: tuple[int, ...]
    still_alive: tuple[int, ...]
    skipped: tuple[tuple[int, str], ...]


def _read_proc(proc_root: Path, pid: int) -> Proc | None:
    entry = proc_root / str(pid)
    try:
        stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        cmdline_raw = (entry / "cmdline").read_bytes()
        status_text = (entry / "status").read_text(encoding="utf-8", errors="replace")
        pid_num, comm, state, ppid, cpu_ticks, start_ticks = _parse_stat(stat_text)
    except (OSError, ValueError, IndexError):
        return None
    try:
        cgroup = _parse_cgroup((entry / "cgroup").read_text(encoding="utf-8", errors="replace"))
    except OSError:
        cgroup = ""
    try:
        parsed_uid, rss_kb, swap_kb, _ = _parse_status(status_text)
    except (ValueError, IndexError):
        parsed_uid, rss_kb, swap_kb = None, 0, 0
    # Existing status lacking or corrupting Uid: must remain non-exited and fail closed.
    uid = -1 if parsed_uid is None or parsed_uid < 0 else parsed_uid
    return Proc(
        pid=pid_num,
        ppid=ppid,
        state=state,
        comm=comm,
        cmdline=_parse_cmdline(cmdline_raw),
        uid=uid,
        rss_kb=rss_kb,
        swap_kb=swap_kb,
        cpu_ticks=cpu_ticks,
        start_ticks=start_ticks,
        cgroup=cgroup,
    )


def _has_exited(proc_root: Path, pid: int, start_ticks: int) -> bool:
    current = _read_proc(proc_root, pid)
    return (
        current is None
        or current.start_ticks != start_ticks
        or current.state == "Z"
    )


def _reaped(proc_root: str | Path, pid: int, start_ticks: int) -> bool:
    current = _read_proc(Path(proc_root), pid)
    return current is None or current.start_ticks != start_ticks


def _wait_for_exit(
    proc_root: Path,
    targets: list[tuple[int, int]],
    timeout: float,
    sleep: Callable[[float], None],
    monotonic: Callable[[], float],
) -> list[tuple[int, int]]:
    deadline = monotonic() + timeout
    survivors = [item for item in targets if not _has_exited(proc_root, item[0], item[1])]
    while survivors and monotonic() < deadline:
        sleep(0.2)
        survivors = [item for item in survivors if not _has_exited(proc_root, item[0], item[1])]
    return survivors


def match_stop_rule(targets: list[Proc], config: Config) -> str | None:
    for pattern, command in config.stop_rules:
        if any(re.search(pattern, " ".join(proc.cmdline)) for proc in targets):
            return command
    return None


def stop_finding(
    finding: Finding,
    config: Config,
    *,
    proc_root: str | Path = "/proc",
    cgroup_root: str | Path = "/sys/fs/cgroup",
    force: bool = False,
    use_stop_rules: bool = True,
    pidfd_open: Callable[[int], int] = _LIVE_PIDFD_OPEN,
    send_signal: Callable[[int, int], Any] = _LIVE_SEND_SIGNAL,
    close: Callable[[int], Any] = _LIVE_CLOSE,
    run: Callable[..., Any] = _LIVE_RUN,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> StopResult:
    root = Path(proc_root)
    # A live stop needs identity and protection data from the caller's namespace.
    if (root != Path("/proc") or Path(cgroup_root) != Path("/sys/fs/cgroup")) and (
        pidfd_open is _LIVE_PIDFD_OPEN
        or send_signal is _LIVE_SEND_SIGNAL
        or close is _LIVE_CLOSE
        or run is _LIVE_RUN
    ):
        return StopResult(
            finding_key=finding.key,
            method="skipped",
            stopped=(),
            still_alive=(),
            skipped=tuple((pid, "alternate scan roots") for pid in finding.pids),
        )

    caller_uid = os.getuid()
    scanned_by_pid = {proc.pid: proc for proc in finding.procs}
    skipped: list[tuple[int, str]] = []
    targets: list[Proc] = []
    pidfds: dict[int, int] = {}

    def spared(cgroup: str) -> bool:
        return oomd_spared(cgroup_root, cgroup)

    try:
        for pid in finding.pids:
            # Open the pidfd before reading /proc so the fd pins the process the check verifies.
            try:
                fd = pidfd_open(pid)
            except ProcessLookupError:
                skipped.append((pid, "gone"))
                continue
            except PermissionError:
                skipped.append((pid, "not permitted"))
                continue
            except OSError:
                skipped.append((pid, "pidfd unavailable"))
                continue
            pidfds[pid] = fd

            scanned = scanned_by_pid.get(pid)
            current = _read_proc(root, pid)
            if current is None:
                close(pidfds.pop(pid))
                skipped.append((pid, "gone"))
                continue
            # Without the scanned identity a reused pid cannot be told apart, so never signal it.
            if scanned is None:
                close(pidfds.pop(pid))
                skipped.append((pid, "not in scan"))
                continue
            if current.state == "Z" and current.start_ticks == scanned.start_ticks:
                close(pidfds.pop(pid))
                skipped.append((pid, "gone"))
                continue
            if (
                current.start_ticks != scanned.start_ticks
                or current.cmdline != scanned.cmdline
            ):
                close(pidfds.pop(pid))
                skipped.append((pid, "pid reused"))
                continue
            if scanned.uid != caller_uid or current.uid != caller_uid:
                close(pidfds.pop(pid))
                skipped.append((pid, "not permitted"))
                continue
            if (
                is_protected(current, config, spared=spared)
                or is_protected(scanned, config, spared=spared)
            ):
                close(pidfds.pop(pid))
                skipped.append((pid, "protected"))
                continue
            if finding.rule == "idle-clones" and (
                not remained_idle(scanned, current)
                or resolve_owner(current.cgroup)[1] != resolve_owner(scanned.cgroup)[1]
            ):
                close(pidfds.pop(pid))
                skipped.append((pid, "no longer an idle clone"))
                continue
            if finding.rule == "growth" and not is_growing(current, finding.samples, config):
                close(pidfds.pop(pid))
                skipped.append((pid, "growth subsided"))
                continue
            targets.append(current)

        if not targets:
            return StopResult(
                finding_key=finding.key,
                method="SIGTERM",
                stopped=(),
                still_alive=(),
                skipped=tuple(skipped),
            )

        # clean's follow-up after a rule left survivors skips the rule and sends SIGTERM itself.
        matched_command = match_stop_rule(targets, config) if use_stop_rules else None
        if matched_command is not None:
            method = f"rule: {matched_command}"
            try:
                completed = run(shlex.split(matched_command), check=False, timeout=60)
                if completed.returncode != 0:
                    method = f"rule failed: {matched_command} (exit status {completed.returncode})"
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                # A missing or hung stop command must not abort the remaining findings.
                method = f"rule failed: {matched_command} ({exc})"
            active = [(proc.pid, proc.start_ticks) for proc in targets]
            survivors = _wait_for_exit(root, active, config.term_timeout, sleep, monotonic)
        else:
            method_prefix = ""
            gone_on_kill: set[int] = set()
            if finding.rule == "zombie" and finding.zombies:
                chld_denied: set[int] = set()
                for proc in targets:
                    try:
                        send_signal(pidfds[proc.pid], signal.SIGCHLD)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        chld_denied.add(proc.pid)
                        skipped.append((proc.pid, "not permitted"))
                targets = [proc for proc in targets if proc.pid not in chld_denied]
                if targets:
                    deadline = monotonic() + 2.0
                    unreaped = [
                        item
                        for item in finding.zombies
                        if not _reaped(root, item[0], item[1])
                    ]
                    while unreaped and monotonic() < deadline:
                        sleep(0.2)
                        unreaped = [
                            item
                            for item in unreaped
                            if not _reaped(root, item[0], item[1])
                        ]
                    if not unreaped:
                        reaped_pids = ", ".join(str(pid) for pid, _ in finding.zombies)
                        return StopResult(
                            finding_key=finding.key,
                            method=f"SIGCHLD (zombies reaped: {reaped_pids})",
                            stopped=(),
                            still_alive=(),
                            skipped=tuple(skipped),
                        )
                    method_prefix = "SIGCHLD+"
                    rechecked: list[Proc] = []
                    for proc in targets:
                        pid = proc.pid
                        scanned = scanned_by_pid[pid]
                        current = _read_proc(root, pid)
                        if current is None or (
                            current.state == "Z"
                            and current.start_ticks == scanned.start_ticks
                        ):
                            gone_on_kill.add(pid)
                            rechecked.append(proc)
                            continue
                        if (
                            current.start_ticks != scanned.start_ticks
                            or current.cmdline != scanned.cmdline
                        ):
                            skipped.append((pid, "pid reused"))
                            continue
                        if current.uid != caller_uid:
                            skipped.append((pid, "not permitted"))
                            continue
                        if (
                            is_protected(current, config, spared=spared)
                            or is_protected(scanned, config, spared=spared)
                        ):
                            skipped.append((pid, "protected"))
                            continue
                        rechecked.append(current)
                    targets = rechecked
            method = f"{method_prefix}SIGTERM"
            denied: set[int] = set()
            for proc in targets:
                if proc.pid in gone_on_kill:
                    continue
                try:
                    send_signal(pidfds[proc.pid], signal.SIGTERM)
                except ProcessLookupError:
                    gone_on_kill.add(proc.pid)
                except PermissionError:
                    denied.add(proc.pid)
                    skipped.append((proc.pid, "not permitted"))
            targets = [proc for proc in targets if proc.pid not in denied]
            active = [
                (proc.pid, proc.start_ticks)
                for proc in targets
                if proc.pid not in gone_on_kill
            ]
            survivors = _wait_for_exit(root, active, config.term_timeout, sleep, monotonic)
            if force and survivors:
                method = f"{method_prefix}SIGTERM+SIGKILL"
                still_active: list[tuple[int, int]] = []
                # Dropped here so a post-grace skip is neither stopped nor still alive.
                # The pidfd stays in pidfds for the finally close.
                dropped: set[int] = set()
                for pid, start_ticks in survivors:
                    current = _read_proc(root, pid)
                    if current is None or current.state == "Z":
                        continue
                    scanned = scanned_by_pid[pid]
                    if (
                        current.start_ticks != scanned.start_ticks
                        or current.cmdline != scanned.cmdline
                    ):
                        skipped.append((pid, "pid reused"))
                        dropped.add(pid)
                        continue
                    if current.uid != caller_uid:
                        skipped.append((pid, "not permitted"))
                        dropped.add(pid)
                        continue
                    if (
                        is_protected(current, config, spared=spared)
                        or is_protected(scanned, config, spared=spared)
                    ):
                        skipped.append((pid, "protected"))
                        dropped.add(pid)
                        continue
                    try:
                        send_signal(pidfds[pid], signal.SIGKILL)
                    except ProcessLookupError:
                        continue
                    except PermissionError:
                        skipped.append((pid, "not permitted"))
                        dropped.add(pid)
                        continue
                    still_active.append((pid, start_ticks))
                targets = [proc for proc in targets if proc.pid not in dropped]
                survivors = _wait_for_exit(root, still_active, 2.0, sleep, monotonic)

        alive_set = {pid for pid, _ in survivors}
        stopped = tuple(proc.pid for proc in targets if proc.pid not in alive_set)
        still_alive = tuple(proc.pid for proc in targets if proc.pid in alive_set)
        return StopResult(
            finding_key=finding.key,
            method=method,
            stopped=stopped,
            still_alive=still_alive,
            skipped=tuple(skipped),
        )
    finally:
        for fd in pidfds.values():
            close(fd)
