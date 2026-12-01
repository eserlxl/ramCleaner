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
from functools import partial
from pathlib import Path
from typing import Any

from ramcleaner.config import Config
from ramcleaner.detect import Finding, is_growing, is_protected, remained_idle
from ramcleaner.owner import resolve_owner
from ramcleaner.procscan import (
    _UNKNOWN_CGROUP,
    Proc,
    _has_parent_component,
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
_PROTECTION_UNVERIFIED = "protection unverified"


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
        cgroup = _parse_cgroup((entry / "cgroup").read_bytes())
    except OSError:
        # Exit polling still needs the identity when cgroup membership is unreadable.
        cgroup = _UNKNOWN_CGROUP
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


def _zombie_child_state(root: Path, pid: int, start_ticks: int, parent_pid: int) -> str:
    # Pin the directory so the thread count belongs to the child identified by stat.
    try:
        fd = os.open(root / str(pid), os.O_PATH | os.O_DIRECTORY)
    except FileNotFoundError:
        return "gone"
    except OSError:
        return "ineligible"
    try:
        opener = partial(os.open, dir_fd=fd)
        with open("stat", encoding="utf-8", errors="replace", opener=opener) as stat:
            child_pid, _, state, ppid, _, ticks = _parse_stat(stat.read())
        if (child_pid, ticks, ppid, state) == (pid, start_ticks, parent_pid, "Z"):
            with open("status", "rb", opener=opener) as status:
                for line in status:
                    if line.startswith(b"Threads:"):
                        return "reapable" if int(line.split()[1]) in (0, 1) else "ineligible"
    except (OSError, ValueError, IndexError):
        pass
    finally:
        os.close(fd)
    return "ineligible"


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
    nudge_zombie_parent: bool = True,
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
    pending_children: dict[tuple[int, int], int] = {}
    methods: list[str] = []

    def spared(cgroup: str) -> bool:
        return oomd_spared(cgroup_root, cgroup, strict=True)

    def check_target(
        scanned: Proc, current: Proc
    ) -> tuple[str | None, tuple[tuple[int, int], ...]]:
        """Return a skip reason or the child identities verified for this target."""
        if current.start_ticks != scanned.start_ticks or current.cmdline != scanned.cmdline:
            return "pid reused", ()
        if scanned.uid != caller_uid or current.uid != caller_uid:
            return "not permitted", ()
        # Block finding-wide stop rules even if is_protected would short-circuit.
        if _has_parent_component(current.cgroup) or _has_parent_component(scanned.cgroup):
            return _PROTECTION_UNVERIFIED, ()
        try:
            if (
                is_protected(current, config, spared=spared)
                or is_protected(scanned, config, spared=spared)
            ):
                return "protected", ()
        except (OSError, ValueError):
            return _PROTECTION_UNVERIFIED, ()
        if finding.rule == "zombie":
            if current.state in ("Z", "X", "x", "T", "t"):
                return "parent cannot reap", ()
            children = tuple(
                (pid, ticks) for pid, ticks in finding.zombies
                if _zombie_child_state(root, pid, ticks, current.pid) == "reapable"
            )
            if not children:
                return "no reapable zombie children", ()
            return None, children
        return None, ()

    def signal_targets(
        candidates: list[tuple[int, int]], sig: signal.Signals
    ) -> list[tuple[int, int]]:
        pending: list[tuple[int, int]] = []
        attempted = False
        for pid, start_ticks in candidates:
            current = _read_proc(root, pid)
            if current is None or (
                current.state == "Z"
                and (current.start_ticks == start_ticks or sig == signal.SIGKILL)
            ):
                reason, children = "gone", ()
            else:
                reason, children = check_target(scanned_by_pid[pid], current)
            if reason is None:
                attempted = True
                try:
                    send_signal(pidfds[pid], sig)
                    if sig == signal.SIGCHLD:
                        for child in children:
                            pending_children[child] = pid
                except ProcessLookupError:
                    reason = "gone"
                except PermissionError:
                    reason = "not permitted"
            if reason is None or (sig == signal.SIGCHLD and reason == "gone"):
                pending.append((pid, start_ticks))
            elif reason != "gone":
                skipped.append((pid, reason))
        if attempted or finding.rule != "zombie":
            methods.append(sig.name)
        return pending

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
            reason, _ = check_target(scanned, current)
            if reason is not None:
                close(pidfds.pop(pid))
                skipped.append((pid, reason))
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
                method="skipped" if finding.rule == "zombie" else "SIGTERM",
                stopped=(),
                still_alive=(),
                skipped=tuple(skipped),
            )

        active = [(proc.pid, proc.start_ticks) for proc in targets]
        # clean's follow-up after a rule left survivors skips the rule and sends SIGTERM itself.
        matched_command = match_stop_rule(targets, config) if use_stop_rules else None
        if matched_command is not None:
            if (finding.rule == "zombie" and skipped) or any(
                reason == _PROTECTION_UNVERIFIED for _, reason in skipped
            ):
                # The rule receives no PID list and could also stop the skipped member.
                skipped.extend((proc.pid, "rule skipped for unverified member") for proc in targets)
                return StopResult(
                    finding_key=finding.key,
                    method="skipped",
                    stopped=(),
                    still_alive=(),
                    skipped=tuple(skipped),
                )
            method = f"rule: {matched_command}"
            try:
                completed = run(shlex.split(matched_command), check=False, timeout=60)
                if completed.returncode != 0:
                    method = f"rule failed: {matched_command} (exit status {completed.returncode})"
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                # A missing or hung stop command must not abort the remaining findings.
                method = f"rule failed: {matched_command} ({exc})"
            survivors = _wait_for_exit(root, active, config.term_timeout, sleep, monotonic)
        else:
            if finding.rule == "zombie" and nudge_zombie_parent:
                active = signal_targets(active, signal.SIGCHLD)
                if pending_children:
                    deadline = monotonic() + 2.0
                    reaped = 0
                    while pending_children:
                        for (pid, ticks), parent_pid in tuple(pending_children.items()):
                            state = _zombie_child_state(root, pid, ticks, parent_pid)
                            if state == "reapable":
                                continue
                            del pending_children[pid, ticks]
                            if state == "gone":
                                reaped += 1
                        if not pending_children or monotonic() >= deadline:
                            break
                        sleep(0.2)
                    # The reap summary credits every child in the original finding.
                    if reaped == len(finding.zombies):
                        reaped_pids = ", ".join(str(pid) for pid, _ in finding.zombies)
                        return StopResult(
                            finding_key=finding.key,
                            method=f"SIGCHLD (zombies reaped: {reaped_pids})",
                            stopped=(),
                            still_alive=(),
                            skipped=tuple(skipped),
                        )
            active = signal_targets(active, signal.SIGTERM)
            survivors = _wait_for_exit(root, active, config.term_timeout, sleep, monotonic)
            if force and survivors:
                active = signal_targets(survivors, signal.SIGKILL)
                survivors = _wait_for_exit(root, active, 2.0, sleep, monotonic)
            method = "+".join(methods) or "skipped"

        skipped_pids = {pid for pid, _ in skipped}
        alive_set = {pid for pid, _ in survivors}
        stopped = tuple(
            proc.pid for proc in targets
            if proc.pid not in alive_set and proc.pid not in skipped_pids
        )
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
