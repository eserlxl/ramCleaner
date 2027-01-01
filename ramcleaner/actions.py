# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import errno
import fcntl
import os
import re
import select
import shlex
import signal
import subprocess
import time
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, TextIO

from ramcleaner.config import Config
from ramcleaner.detect import Finding, _command, is_protected, remained_idle
from ramcleaner.history import default_history_path
from ramcleaner.owner import _escape_unprintable, resolve_owner
from ramcleaner.procscan import (
    _UNKNOWN_CGROUP,
    Proc,
    _fallback_exe_id,
    _file_id,
    _has_parent_component,
    _parse_cgroup,
    _parse_cmdline,
    _parse_comm,
    _parse_stat,
    _parse_stat_with_stack,
    _parse_status,
    _stack_id,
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
    errors: tuple[tuple[int, str], ...] = ()


def open_watch_lock(path: Path) -> TextIO:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return path.open("a", encoding="utf-8")
    except OSError as append_error:
        # An existing lock file can still be flocked on a read-only filesystem.
        try:
            return path.open("r", encoding="utf-8")
        except OSError:
            raise append_error


def _flock_exclusive(fd: int, on_wait: Callable[[], None] | None) -> None:
    if on_wait is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            on_wait()
    fcntl.flock(fd, fcntl.LOCK_EX)


def _lock_default_state(
    stack: ExitStack, held_lock: TextIO | None, on_wait: Callable[[], None] | None = None,
) -> None:
    path = default_history_path().with_name("watch.lock")
    held = os.fstat(held_lock.fileno()) if held_lock is not None else None
    try:
        if held is not None and os.path.samestat(held, path.stat()):
            return
    except FileNotFoundError:
        pass

    lock_file = stack.enter_context(open_watch_lock(path))
    if held is not None:
        target = os.fstat(lock_file.fileno())
        # The path may have changed between stat and open.
        if os.path.samestat(held, target):
            return
        # Waiting for an earlier lock could deadlock a watch that needs ours.
        if (target.st_dev, target.st_ino) < (held.st_dev, held.st_ino):
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
    _flock_exclusive(lock_file.fileno(), on_wait)


def _lock_session_stops(stack: ExitStack, on_wait: Callable[[], None] | None = None) -> None:
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
    if not runtime.is_absolute():
        return

    flags = os.O_RDONLY | os.O_DIRECTORY
    try:
        runtime_fd = os.open(runtime, flags)
    except FileNotFoundError:
        return
    stack.callback(os.close, runtime_fd)
    info = os.fstat(runtime_fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError(f"{runtime} must be a private directory owned by the current user")

    try:
        os.mkdir("ramcleaner", mode=0o700, dir_fd=runtime_fd)
    except FileExistsError:
        pass
    lock_fd = os.open("ramcleaner", flags | os.O_NOFOLLOW, dir_fd=runtime_fd)
    stack.callback(os.close, lock_fd)
    _flock_exclusive(lock_fd, on_wait)


def run_approved_stop(
    stopper: Callable[..., StopResult],
    finding: Finding,
    config: Config,
    *,
    held_lock: TextIO | None = None,
    on_wait: Callable[[], None] | None = None,
    **options: Any,
) -> StopResult:
    """Hold the state and available session locks through revalidation and execution.

    on_wait runs at most once, just before the first lock wait that would block.
    """
    announce: Callable[[], None] | None = None
    if on_wait is not None:
        announced = False

        def announce_once() -> None:
            nonlocal announced
            if not announced:
                announced = True
                on_wait()

        announce = announce_once

    with ExitStack() as stack:
        try:
            _lock_default_state(stack, held_lock, announce)
            _lock_session_stops(stack, announce)
        except OSError as exc:
            return StopResult(
                finding.key, "skipped", (), (), (),
                errors=tuple((pid, f"stop lock unavailable: {exc}") for pid in finding.pids),
            )
        return stopper(finding, config, **options)


def _read_proc(proc_root: Path, pid: int, scanned_exe_id: str | None = None) -> Proc | None:
    entry = proc_root / str(pid)
    try:
        with (entry / "stat").open(encoding="utf-8", errors="surrogateescape", newline="") as stat:
            (
                pid_num, comm, state, ppid, tty_nr, cpu_ticks, child_cpu_ticks, start_ticks,
                startstack,
            ) = _parse_stat_with_stack(stat.read())
        cmdline, cmdline_bytes = _parse_cmdline((entry / "cmdline").read_bytes())
        status_text = (entry / "status").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        if exc.errno in (errno.EMFILE, errno.ENFILE):
            raise
        return None
    except (ValueError, IndexError):
        return None
    try:
        cgroup = _parse_cgroup((entry / "cgroup").read_bytes())
    except OSError as exc:
        if exc.errno in (errno.EMFILE, errno.ENFILE):
            raise
        cgroup = _UNKNOWN_CGROUP
    try:
        parsed_uid, rss_kb, swap_kb, rss_is_anon, innermost_pid, threads = _parse_status(status_text)
    except (ValueError, IndexError):
        parsed_uid, rss_kb, swap_kb, rss_is_anon, innermost_pid, threads = None, 0, 0, False, None, -1
    uid = -1 if parsed_uid is None or parsed_uid < 0 else parsed_uid
    comm, comm_bytes = _parse_comm(comm)
    if scanned_exe_id is None:
        exe_id = None
    elif scanned_exe_id.startswith("00:"):
        # Recheck the command bytes even if the executable link has become readable.
        exe_id = _fallback_exe_id(comm_bytes, cmdline_bytes, state)
    else:
        exe_id = _file_id(entry / "exe")
    return Proc(
        pid=pid_num,
        ppid=ppid,
        tty_nr=tty_nr,
        state=state,
        comm=comm,
        cmdline=cmdline,
        cmdline_bytes=cmdline_bytes,
        uid=uid,
        rss_kb=rss_kb,
        swap_kb=swap_kb,
        rss_is_anon=rss_is_anon,
        cpu_ticks=cpu_ticks,
        child_cpu_ticks=child_cpu_ticks,
        start_ticks=start_ticks,
        cgroup=cgroup,
        innermost_pid=innermost_pid,
        threads=threads,
        exe_id=exe_id,
        stack_id=_stack_id(startstack),
    )


def _pidfd_ready(fd: int) -> bool:
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return any(events & (select.POLLIN | select.POLLHUP) for _, events in poller.poll(0))


def _reapable_child(root: Path, pid: int, start_ticks: int, parent_pid: int) -> bool:
    # Pin the directory so the thread count belongs to the child identified by stat.
    fd = None
    try:
        fd = os.open(root / str(pid), os.O_PATH | os.O_DIRECTORY)
        opener = partial(os.open, dir_fd=fd)
        with open("stat", encoding="utf-8", errors="replace", opener=opener) as stat:
            child_pid, _, state, ppid, *_, ticks = _parse_stat(stat.read())
        if (child_pid, ticks, ppid, state) == (pid, start_ticks, parent_pid, "Z"):
            with open("status", "rb", opener=opener) as status:
                for line in status:
                    if line.startswith(b"Threads:"):
                        return int(line.split()[1]) in (0, 1)
    except OSError as exc:
        if exc.errno in (errno.EMFILE, errno.ENFILE):
            raise
    except (ValueError, IndexError):
        pass
    finally:
        if fd is not None:
            os.close(fd)
    return False


def _reaped(root: Path, pid: int, start_ticks: int) -> bool:
    child = root / str(pid)
    try:
        stat = (child / "stat").read_text(encoding="utf-8", errors="replace")
        child_pid, *_, ticks = _parse_stat(stat)
        return child_pid == pid and ticks >= 0 and ticks != start_ticks
    except (FileNotFoundError, ProcessLookupError):
        pass
    except (OSError, ValueError, IndexError):
        return False

    # A missing stat file confirms reaping only if the PID directory has disappeared.
    try:
        child.stat()
    except (FileNotFoundError, ProcessLookupError):
        return True
    except OSError:
        pass
    return False


def _wait_for_exit(
    pidfds: dict[int, int],
    targets: list[int],
    timeout: float,
    pidfd_ready: Callable[[int], bool],
    sleep: Callable[[float], None],
    monotonic: Callable[[], float],
) -> list[int]:
    deadline = monotonic() + timeout
    survivors = targets
    while True:
        survivors = [pid for pid in survivors if not pidfd_ready(pidfds[pid])]
        if not survivors or monotonic() >= deadline:
            return survivors
        sleep(0.2)


def match_stop_rule(targets: Sequence[Proc], config: Config) -> str | None:
    for pattern, command in config.stop_rules:
        if any(re.search(pattern, " ".join(proc.cmdline)) for proc in targets):
            return command
    if not targets or not config.owner_stop_rules:
        return None
    # Equal labels can name distinct app instances or units under another manager.
    owner, owner_cg = resolve_owner(targets[0].cgroup)
    if any(resolve_owner(proc.cgroup)[1] != owner_cg for proc in targets[1:]):
        return None
    *parents, unit = owner_cg.lstrip("/").split("/")
    manager = f"user@{os.getuid()}.service"
    if any(part != manager and not part.endswith(".slice") for part in parents):
        return None
    names = owner.label, unit
    for name, command in config.owner_stop_rules:
        # The user manager's unit can share its name with a system unit that runs as this user.
        if name in names and (manager in parents or "--user" not in command.split()):
            return command
    return None


def _preview_stop_command(finding: Finding, config: Config, caller_uid: int) -> str | None:
    if finding.rule == "other-user":
        return None
    return match_stop_rule([proc for proc in finding.procs if proc.uid == caller_uid], config)


def stop_rule_preview(finding: Finding, config: Config) -> str | None:
    command = _preview_stop_command(finding, config, os.getuid())
    if command is None:
        return None
    return (
        f"Stop rule: {_escape_unprintable(command)}\n"
        "This may stop the whole daemon, affecting processes beyond the selected PIDs."
    )


def _pid_namespace_error(root: Path) -> str | None:
    try:
        with (root / "self/status").open("rb") as status:
            for line in status:
                if line.startswith(b"NSpid:"):
                    # NSpid lists one PID per namespace from the procfs mount to the caller.
                    pids = line.removeprefix(b"NSpid:").split()
                    if len(pids) > 1:
                        return "/proc is mounted in an ancestor PID namespace"
                    if pids == [str(os.getpid()).encode("ascii")]:
                        return None
                    break
    except OSError as exc:
        return f"cannot verify /proc PID namespace: {exc}"
    return "cannot verify PID namespace from /proc/self/status"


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
    pidfd_ready: Callable[[int], bool] | None = None,
    send_signal: Callable[[int, int], Any] = _LIVE_SEND_SIGNAL,
    close: Callable[[int], Any] = _LIVE_CLOSE,
    run: Callable[..., Any] = _LIVE_RUN,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> StopResult:
    """Stop the approved targets. Only clean's follow-up sets use_stop_rules=False.

    The rule may have woken a worker or freed memory, so only the first step
    requires continued idleness or growth. Both steps recheck the target.
    """
    root = Path(proc_root)
    cgroup_root = Path(cgroup_root)
    # A live stop needs identity and protection data from the caller's namespace.
    if (
        pidfd_open is _LIVE_PIDFD_OPEN
        or send_signal is _LIVE_SEND_SIGNAL
        or close is _LIVE_CLOSE
        or run is _LIVE_RUN
    ):
        if root != Path("/proc") or cgroup_root != Path("/sys/fs/cgroup"):
            return StopResult(
                finding_key=finding.key,
                method="skipped",
                stopped=(),
                still_alive=(),
                skipped=tuple((pid, "alternate scan roots") for pid in finding.pids),
            )
        namespace_error = _pid_namespace_error(root)
        if namespace_error is not None:
            return StopResult(
                finding.key, "skipped", (), (), (),
                errors=tuple((pid, namespace_error) for pid in finding.pids),
            )

    if pidfd_ready is None:
        pidfd_ready = _pidfd_ready
    caller_uid = os.getuid()
    scanned_by_pid = {proc.pid: proc for proc in finding.procs}
    skipped: list[tuple[int, str]] = []
    errors: list[tuple[int, str]] = []
    targets: list[Proc] = []
    pidfds: dict[int, int] = {}
    nudged_children: set[tuple[int, int]] = set()
    methods: list[str] = []

    def spared(cgroup: str) -> bool:
        return oomd_spared(cgroup_root, cgroup, strict=True)

    def check_target(
        scanned: Proc, current: Proc | None, sig: signal.Signals | None = None
    ) -> tuple[str | None, tuple[tuple[int, int], ...]]:
        """Return a skip reason or the child identities verified for this target."""
        if current is None:
            reason = "gone" if pidfd_ready(pidfds[scanned.pid]) else _PROTECTION_UNVERIFIED
            return reason, ()
        if (
            current.state == "Z" and current.threads in (0, 1)
            and (current.start_ticks == scanned.start_ticks or sig == signal.SIGKILL)
            and pidfd_ready(pidfds[scanned.pid])
        ):
            return "gone", ()
        if (
            current.start_ticks != scanned.start_ticks
            or current.cmdline_bytes != scanned.cmdline_bytes
            # The same interpreter and arguments can still be a new program after an exec.
            or (current.stack_id and scanned.stack_id and current.stack_id != scanned.stack_id)
        ):
            return "pid reused", ()
        if scanned.uid != caller_uid or current.uid != caller_uid:
            return "not permitted", ()
        if scanned.exe_id is not None and current.exe_id != scanned.exe_id:
            reason = _PROTECTION_UNVERIFIED if current.exe_id is None else "pid reused"
            return reason, ()
        # Report unmappable cgroups even if is_protected would short-circuit.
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
        if (
            current.cgroup != scanned.cgroup
            and resolve_owner(current.cgroup)[1] != resolve_owner(scanned.cgroup)[1]
        ):
            reason = "no longer an idle clone" if finding.rule == "idle-clones" else "owner changed"
            return reason, ()
        # A target that grew further still deserves the approved stop, and one that shrinks while it
        # handles a stop rule or SIGTERM must not escape the next step.
        if finding.rule == "growth" and use_stop_rules and sig in (None, signal.SIGTERM) and (
            current.rss_is_anon != scanned.rss_is_anon
            or (current.rss_kb + current.swap_kb) * 100 < (scanned.rss_kb + scanned.swap_kb) * 99
        ):
            return "growth subsided", ()
        if finding.rule == "idle-clones":
            if sig in (None, signal.SIGTERM) and (
                (use_stop_rules and not remained_idle(scanned, current))
                or current.tty_nr != scanned.tty_nr
                or _command(current, lossless=True) != _command(scanned, lossless=True)
            ):
                return "no longer an idle clone", ()
            cwd_id = _file_id(root / str(scanned.pid) / "cwd")
            if cwd_id is None or cwd_id != scanned.cwd_id:
                return "no longer an idle clone", ()
        if finding.rule == "zombie":
            if current.state in ("Z", "X", "x", "T", "t"):
                return "parent cannot reap", ()
            children = tuple(
                (pid, ticks) for pid, ticks in finding.zombies
                if _reapable_child(root, pid, ticks, current.pid)
            )
            if not children:
                return "no reapable zombie children", ()
            return None, children
        return None, ()

    def signal_targets(candidates: list[int], sig: signal.Signals) -> list[int]:
        pending: list[int] = []
        attempted = False
        for pid in candidates:
            scanned = scanned_by_pid[pid]
            try:
                current = _read_proc(root, pid, scanned.exe_id)
                reason, children = check_target(scanned, current, sig)
            except OSError as exc:
                errors.append((pid, f"proc read failed: {exc}"))
                close(pidfds.pop(pid))
                continue
            if reason is None:
                attempted = True
                try:
                    send_signal(pidfds[pid], sig)
                    if sig == signal.SIGCHLD:
                        nudged_children.update(children)
                except ProcessLookupError:
                    reason = "gone"
                except PermissionError:
                    reason = "not permitted"
            if reason in (None, "gone"):
                pending.append(pid)
            else:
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
            except OSError as exc:
                errors.append((pid, f"pidfd unavailable: {exc}"))
                continue
            pidfds[pid] = fd

            scanned = scanned_by_pid.get(pid)
            # Without the scanned identity a reused pid cannot be told apart, so never signal it.
            if scanned is None:
                close(pidfds.pop(pid))
                skipped.append((pid, "not in scan"))
                continue
            try:
                current = _read_proc(root, pid, scanned.exe_id)
                reason, _ = check_target(scanned, current)
            except OSError as exc:
                errors.append((pid, f"proc read failed: {exc}"))
                close(pidfds.pop(pid))
                continue
            if reason is not None:
                close(pidfds.pop(pid))
                skipped.append((pid, reason))
                continue
            assert current is not None
            targets.append(current)

        if not targets:
            return StopResult(
                finding_key=finding.key,
                method="skipped" if finding.rule == "zombie" else "SIGTERM",
                stopped=(),
                still_alive=(),
                skipped=tuple(skipped),
                errors=tuple(errors),
            )

        active = [proc.pid for proc in targets]
        # clean's follow-up after a rule left survivors skips the rule and sends SIGTERM itself.
        matched_command = None
        if use_stop_rules:
            matched_command = match_stop_rule(targets, config)
            skip_reason = None
            # The rule receives no PID list and could also stop an excluded member.
            if matched_command is not None and (
                errors or any(reason != "gone" for _, reason in skipped)
            ):
                skip_reason = "rule skipped for unverified member"
            elif matched_command != _preview_stop_command(finding, config, caller_uid):
                skip_reason = "stop rule changed since preview"
            elif matched_command is not None:
                # A member can exit while we verify its peers, even the only rule match.
                for pid in active:
                    if pidfd_ready(pidfds[pid]):
                        skipped.append((pid, "gone"))
                        close(pidfds.pop(pid))
                if len(pidfds) != len(active):
                    active = list(pidfds)
                    remaining = [proc for proc in targets if proc.pid in pidfds]
                    if not remaining or match_stop_rule(remaining, config) != matched_command:
                        skip_reason = "stop rule changed since preview"
            if skip_reason is not None:
                skipped.extend((pid, skip_reason) for pid in active)
                return StopResult(
                    finding_key=finding.key,
                    method="skipped",
                    stopped=(),
                    still_alive=(),
                    skipped=tuple(skipped),
                    errors=tuple(errors),
                )
        if matched_command is not None:
            method = f"rule: {matched_command}"
            try:
                completed = run(
                    shlex.split(matched_command), stdin=subprocess.DEVNULL, check=False, timeout=60,
                )
                if completed.returncode != 0:
                    method = f"rule failed: {matched_command} (exit status {completed.returncode})"
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                # A missing or hung stop command must not abort the remaining findings.
                method = f"rule failed: {matched_command} ({exc})"
            survivors = _wait_for_exit(
                pidfds, active, config.term_timeout, pidfd_ready, sleep, monotonic
            )
        else:
            if finding.rule == "zombie" and nudge_zombie_parent:
                active = signal_targets(active, signal.SIGCHLD)
                if nudged_children:
                    deadline = monotonic() + 2.0
                    pending_children = nudged_children
                    while True:
                        pending_children = {
                            child for child in pending_children if not _reaped(root, *child)
                        }
                        if not pending_children or monotonic() >= deadline:
                            break
                        sleep(0.2)
                    # The reap summary credits every child in the original finding.
                    if not pending_children and len(nudged_children) == len(finding.zombies):
                        reaped_pids = ", ".join(str(pid) for pid, _ in finding.zombies)
                        return StopResult(
                            finding_key=finding.key,
                            method=f"SIGCHLD (zombies reaped: {reaped_pids})",
                            stopped=(),
                            still_alive=(),
                            skipped=tuple(skipped),
                            errors=tuple(errors),
                        )
            active = signal_targets(active, signal.SIGTERM)
            survivors = _wait_for_exit(
                pidfds, active, config.term_timeout, pidfd_ready, sleep, monotonic
            )
            if force and survivors:
                active = signal_targets(survivors, signal.SIGKILL)
                survivors = _wait_for_exit(pidfds, active, 2.0, pidfd_ready, sleep, monotonic)
            method = "+".join(methods) or "skipped"

        excluded_pids = {pid for pid, _ in skipped + errors}
        alive_set = set(survivors)
        stopped = tuple(
            proc.pid for proc in targets
            if proc.pid not in alive_set and proc.pid not in excluded_pids
        )
        still_alive = tuple(proc.pid for proc in targets if proc.pid in alive_set)
        return StopResult(
            finding_key=finding.key,
            method=method,
            stopped=stopped,
            still_alive=still_alive,
            skipped=tuple(skipped),
            errors=tuple(errors),
        )
    finally:
        for fd in pidfds.values():
            close(fd)
