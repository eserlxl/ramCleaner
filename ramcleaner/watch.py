# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import fcntl
import json
import math
import os
import pwd
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from functools import cache
from pathlib import Path
from typing import Any, NamedTuple, TextIO

from ramcleaner.actions import (
    StopResult,
    _flock_exclusive,
    open_watch_lock,
    run_approved_stop,
    stop_finding,
)
from ramcleaner.config import Config, _default_config_path
from ramcleaner.detect import Finding, _command, _command_limit, detect, format_size
from ramcleaner.history import (
    HistorySnapshot,
    append_scan,
    keep_corrupt_note,
    read_history_snapshot,
    write_json_atomic,
)
from ramcleaner.notify import _HIDE_HOURS, _UNTIL_REBOOT, findings_for_approval
from ramcleaner.owner import _escape_unprintable, resolve_owner
from ramcleaner.procscan import (
    Proc,
    clock_ticks,
    read_boot_id,
    read_memory_pressure,
    read_memory_used_percent,
    read_uptime,
    scan_processes,
)


def format_finding(finding: Finding) -> str:
    return (
        f"{finding.rule}  {finding.owner_label}  {len(finding.pids)} "
        f"{'pid' if len(finding.pids) == 1 else 'pids'}  "
        f"{format_size(finding.rss_kb)} RAM  {format_size(finding.swap_kb)} swap  "
        f"{finding.reason}"
    )


def format_stop_result(result: StopResult, finding: Finding | None = None) -> str:
    count = len(result.stopped)
    noun = "process" if count == 1 else "processes"
    stopped = ", ".join(str(pid) for pid in result.stopped)
    parts = [f"{count} {noun} stopped: {stopped}." if stopped else f"{count} {noun} stopped."]
    parts.append(f"Method: {_escape_unprintable(result.method)}.")
    if result.still_alive:
        alive = ", ".join(str(pid) for pid in result.still_alive)
        parts.append(f"Still running: {alive}.")
    if result.skipped:
        skipped = ", ".join(f"{pid} ({reason})" for pid, reason in result.skipped)
        parts.append(f"Skipped: {_escape_unprintable(skipped)}.")
    if result.errors:
        errors = ", ".join(f"{pid} ({reason})" for pid, reason in result.errors)
        parts.append(f"Errors: {_escape_unprintable(errors)}.")
    if finding is not None and result.stopped:
        # Sizes are the scan-time figures of the processes that actually exited.
        stopped_pids = set(result.stopped)
        stopped_procs = [proc for proc in finding.procs if proc.pid in stopped_pids]
        if stopped_procs:
            rss_kb = sum(proc.rss_kb for proc in stopped_procs)
            swap_kb = sum(proc.swap_kb for proc in stopped_procs)
            parts.append(
                "At scan time, readings for stopped processes summed to "
                f"{format_size(rss_kb)} RAM and {format_size(swap_kb)} swap."
            )
    return " ".join(parts)


def stop_next_step(
    result: StopResult, finding: Finding, config: Config, *, force: bool, offers_follow_up: bool,
) -> str | None:
    """Suggest a next step only if the survivors could qualify on their own."""
    if not result.still_alive:
        return None
    if finding.rule == "idle-clones":
        alive = set(result.still_alive)
        survivors = [proc for proc in finding.procs if proc.pid in alive]
        total_kb = sum(proc.rss_kb + proc.swap_kb for proc in survivors)
        if len(survivors) < config.min_clones or total_kb < _command_limit(
            config.idle_group_limits, _command(survivors[0]), config.min_group_mb,
        ) * 1024:
            return "The copies that remain are too few or too small for ramcleaner clean to find them again."
    if result.method.startswith("rule"):
        # clean already asks whether to send SIGTERM after a rule; watch cannot.
        if offers_follow_up:
            return None
        return (
            "Run ramcleaner clean in a terminal; after the rule it offers SIGTERM "
            "for the processes still running."
        )
    # Only --force sends SIGKILL, so without it the escalation is still open.
    if not force:
        return "To send SIGKILL, run ramcleaner clean --force in a terminal."
    return None


# Syslog priorities systemd-journald reads from a "<N>" line prefix (SyslogLevelPrefix=yes).
_LOG_ERR = 3
_LOG_NOTICE = 5
_LOG_INFO = 6


def _journal_prefix(
    level: int,
    environ: Mapping[str, str] | None = None,
    stream: Any = None,
) -> str:
    """Return "<level>" when stream is the journal stream systemd connected, else ""."""
    environ = os.environ if environ is None else environ
    stream = sys.stdout if stream is None else stream
    expected = environ.get("JOURNAL_STREAM")
    if not expected:
        return ""
    try:
        info = os.fstat(stream.fileno())
    except (OSError, ValueError, AttributeError):
        # io.StringIO raises io.UnsupportedOperation, an OSError and ValueError subclass.
        return ""
    return f"<{level}>" if expected == f"{info.st_dev}:{info.st_ino}" else ""


@contextmanager
def _raise_on_sigterm() -> Iterator[None]:
    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        raise SystemExit(143)

    previous = signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _expiry(val: object) -> float | None:
    if type(val) in (int, float) and math.isfinite(val):
        return float(val)
    return None


def _boot_id_value(val: object) -> str | None:
    if isinstance(val, dict) and set(val) == {"boot_id"} and isinstance(val["boot_id"], str):
        return val["boot_id"]
    return None


def _valid_ignored(data: object) -> bool:
    return isinstance(data, dict) and all(
        isinstance(key, str) and (_expiry(val) is not None or _boot_id_value(val) is not None)
        for key, val in data.items()
    )


def _active(val: float | dict[str, str], now: float, boot_id: str | None) -> bool:
    if isinstance(val, dict):
        return val["boot_id"] == boot_id
    return val > now


def _expired(val: float | dict[str, str], now: float, boot_id: str | None) -> bool:
    if isinstance(val, dict):
        return boot_id is not None and val["boot_id"] != boot_id
    return val <= now


def read_ignored(path: str | Path) -> dict[str, float | dict[str, str]]:
    """Read suppressions without modifying state. A missing file has no entries."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not _valid_ignored(data):
            raise ValueError("invalid ignored entries")
        loaded: dict[str, float | dict[str, str]] = {}
        for key, val in data.items():
            boot_id = _boot_id_value(val)
            if boot_id is not None:
                loaded[key] = {"boot_id": boot_id}
            else:
                loaded[key] = float(val)
        return loaded
    except FileNotFoundError:
        try:
            path.lstat()  # A dangling link still names a suppression file.
        except FileNotFoundError:
            if not any(parent.is_symlink() and not parent.exists() for parent in path.parents):
                return {}
        raise
    except (OverflowError, RecursionError) as exc:
        raise ValueError(str(exc)) from exc


def load_ignored(
    path: str | Path, *, keep_corrupt: bool = False, for_update: bool = False,
    protected_paths: set[Path] | None = None,
) -> dict[str, float | dict[str, str]]:
    try:
        return read_ignored(path)
    except OSError as exc:
        if for_update:
            raise
        error = str(exc)
    except ValueError as exc:
        note = keep_corrupt_note(path, protected_paths=protected_paths) if keep_corrupt else ""
        error = f"{exc}{note}"
    print(_escape_unprintable(f"Warning: cannot read ignored {path}: {error}"), file=sys.stderr)
    return {}


def save_ignored(
    path: str | Path,
    ignored: dict[str, float | dict[str, str]],
    now: float,
    boot_id: str | None = None,
    *,
    protected_paths: set[Path] | None = None,
) -> None:
    remaining = {key: val for key, val in ignored.items() if not _expired(val, now, boot_id)}
    write_json_atomic(path, remaining, protected_paths=protected_paths)


def _user_name(uid: int) -> str:
    try:
        return _escape_unprintable(pwd.getpwuid(uid).pw_name)
    except KeyError:
        return str(uid)


def _group_total_kb(members: Iterable[Proc]) -> int:
    return sum(proc.rss_kb + proc.swap_kb for proc in members)


class OtherUserGroup(NamedTuple):
    owner_cg: str
    label: str
    names: str
    members: tuple[Proc, ...]

    @property
    def total_kb(self) -> int:
        return _group_total_kb(self.members)


def other_user_groups(procs: dict[int, Proc], min_mb: int) -> list[OtherUserGroup]:
    grouped: dict[str, list[Proc]] = {}
    labels: dict[str, str] = {}
    for proc in procs.values():
        owner, owner_cg = resolve_owner(proc.cgroup)
        grouped.setdefault(owner_cg, []).append(proc)
        labels[owner_cg] = owner.label
    groups: list[OtherUserGroup] = []
    cached_user_name = cache(_user_name)
    min_kb = min_mb * 1024
    for owner_cg, members in grouped.items():
        if _group_total_kb(members) < min_kb:
            continue
        uids = sorted({proc.uid for proc in members})
        group = OtherUserGroup(
            owner_cg=owner_cg,
            label=labels[owner_cg],
            names=", ".join(cached_user_name(uid) for uid in uids),
            members=tuple(sorted(members, key=lambda proc: proc.pid)),
        )
        groups.append(group)
    groups.sort(key=lambda group: (-group.total_kb, group.owner_cg))
    return groups


def _other_user_warnings(procs: dict[int, Proc], min_mb: int) -> list[Finding]:
    return [
        Finding(
            key=f"other-user:{group.owner_cg}",
            rule="other-user",
            owner_label=group.label,
            pids=tuple(proc.pid for proc in group.members),
            rss_kb=sum(proc.rss_kb for proc in group.members),
            swap_kb=sum(proc.swap_kb for proc in group.members),
            reason=f"held by {group.names}; information only, not stopped",
            procs=group.members,
        )
        for group in other_user_groups(procs, min_mb)
    ]


def _session_hint(prop: str, run) -> bool:
    # True when logind reports `prop` as "yes" for the user's Display session.
    try:
        display = run(
            ["loginctl", "show-user", str(os.getuid()), "-p", "Display", "--value"],
            capture_output=True,
            text=True,
            check=True,
            timeout=2,
        ).stdout.strip()
        if not display:
            return False
        value = run(
            ["loginctl", "show-session", display, "-p", prop, "--value"],
            capture_output=True,
            text=True,
            check=True,
            timeout=2,
        ).stdout.strip()
        return value == "yes"
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _session_locked(run=subprocess.run) -> bool:
    return _session_hint("LockedHint", run)


def _session_idle(run=subprocess.run) -> bool:
    return _session_hint("IdleHint", run)


def _in_quiet_hours(stamp: float, quiet_hours: tuple[str, ...]) -> bool:
    if not quiet_hours:
        return False
    local = time.localtime(stamp)
    minute = local.tm_hour * 60 + local.tm_min
    start, end = (int(bound[:2]) * 60 + int(bound[3:]) for bound in quiet_hours)
    if start < end:
        return start <= minute < end
    # A start later than the end spans midnight.
    return minute >= start or minute < end


def _check_state_paths(history_path: Path, *, read_only: bool = False) -> bool:
    state_dir = history_path.parent
    config_path = _default_config_path()
    paths = (
        history_path,
        config_path,
        state_dir / f"{history_path.name}.corrupt",
        state_dir / "watch.lock",
        state_dir / "ignored.json",
        state_dir / "ignored.json.corrupt",
    )
    seen: dict[str | tuple[int, int], Path] = {}
    try:
        for path in paths:
            # Names also cover missing files and dangling links. Inodes catch hard links.
            identities: list[str | tuple[int, int]] = [os.path.realpath(path)]
            try:
                info = path.stat()
            except FileNotFoundError:
                pass
            except OSError:
                # Reading reports its own error later; load_config reports an unreadable config.
                if not read_only and path != config_path:
                    raise
            else:
                identities.append((info.st_dev, info.st_ino))
            for identity in identities:
                if identity in seen:
                    print(
                        f"invalid --history-file: {str(seen[identity])!r} conflicts with {str(path)!r}",
                        file=sys.stderr,
                    )
                    return False
                seen[identity] = path
    except OSError as exc:
        print(f"cannot validate --history-file: {_escape_unprintable(str(exc))}", file=sys.stderr)
        return False
    return True


class WatchLockBusy(Exception):
    """Another writer holds watch.lock."""


@contextmanager
def acquire_watch_lock(
    state_dir: Path, *, on_wait: Callable[[], None] | None = None,
) -> Iterator[TextIO]:
    """Hold the exclusive writer lock.

    Without on_wait, raise WatchLockBusy on contention; with it, call on_wait once
    and block until the lock is free.
    """
    try:
        lock_file = open_watch_lock(state_dir / "watch.lock")
    except OSError as exc:
        raise OSError(f"cannot open watch.lock: {exc}") from exc

    with lock_file:
        try:
            if on_wait is not None:
                _flock_exclusive(lock_file.fileno(), on_wait)
            else:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise WatchLockBusy("another watch is running") from exc
        except OSError as exc:
            raise OSError(f"cannot lock watch.lock: {exc}") from exc
        yield lock_file


def _record_scan(
    history_path: Path,
    procs: Mapping[int, Proc],
    *,
    stamp: float,
    boot_id: str | None,
    keep_hours: float,
    snapshot: HistorySnapshot | None = None,
    protected_paths: set[Path] | None = None,
) -> int:
    # A zombie leader with live threads cannot be reaped yet.
    zombie_parents = {
        f"{proc.pid}:{proc.start_ticks}": procs.get(proc.ppid)
        for proc in procs.values()
        if proc.state == "Z" and proc.threads <= 1
    }
    entry: dict[str, Any] = {
        "time": stamp,
        "procs": {
            f"{proc.pid}:{proc.start_ticks}": proc.rss_kb + proc.swap_kb
            for proc in procs.values()
        },
        # The kernel reports RssAnon for every process with memory or for none.
        "rss_anon": any(proc.rss_is_anon for proc in procs.values()),
        "exe_ids": {
            f"{proc.pid}:{proc.start_ticks}": proc.exe_id
            for proc in procs.values() if proc.exe_id is not None
        },
        "stack_ids": {
            f"{proc.pid}:{proc.start_ticks}": proc.stack_id
            for proc in procs.values() if proc.stack_id is not None
        },
        "zombies": sorted(zombie_parents),
        "zombie_parents": {
            child: f"{parent.pid}:{parent.start_ticks}"
            for child, parent in zombie_parents.items() if parent is not None
        },
    }
    if boot_id is not None:
        entry["boot_id"] = boot_id
    try:
        append_scan(
            history_path, entry, keep_hours=keep_hours, now=stamp,
            snapshot=snapshot, protected_paths=protected_paths,
        )
    except OSError as exc:
        print(f"{_journal_prefix(_LOG_ERR)}cannot record history: {_escape_unprintable(str(exc))}")
        return 1
    return 0


def run_watch(
    args_like: Any,
    config: Config,
    *,
    notifier: Any = None,
    stopper: Callable[..., StopResult] = stop_finding,
    now: Callable[[], float] = time.time,
    session_locked: Callable[[], bool] = _session_locked,
    session_idle: Callable[[], bool] = _session_idle,
    read_memory_pressure: Callable[[str | Path], float | None] = read_memory_pressure,
    read_memory_used_percent: Callable[[str | Path], float | None] = read_memory_used_percent,
) -> int:
    history_path = Path(args_like.history_file)
    if not _check_state_paths(history_path):
        return 2
    state_dir = history_path.parent
    with ExitStack() as stack:
        try:
            lock_file = stack.enter_context(acquire_watch_lock(state_dir))
        except WatchLockBusy as exc:
            print(_escape_unprintable(str(exc)), file=sys.stderr)
            return 0
        except OSError as exc:
            print(f"{_journal_prefix(_LOG_ERR)}{_escape_unprintable(str(exc))}")
            return 1

        if getattr(args_like, "record_only", False):
            procs = scan_processes(proc_root=args_like.proc_root)
            return _record_scan(
                history_path,
                procs,
                stamp=float(now()),
                boot_id=read_boot_id(args_like.proc_root),
                keep_hours=config.history_hours,
            )

        history = read_history_snapshot(history_path)
        if isinstance(history.error, OSError):
            history.handle_error(history_path)
        rules = getattr(args_like, "rules", None)
        if rules is None or "idle-clones" in rules:
            first = scan_processes(proc_root=args_like.proc_root)
            time.sleep(args_like.interval)
        else:
            first = {}
        if config.other_users_notify:
            procs, others = scan_processes(
                proc_root=args_like.proc_root,
                all_users=True,
            )
        else:
            procs = scan_processes(proc_root=args_like.proc_root)
            others = {}
        stamp = float(now())
        boot_id = read_boot_id(args_like.proc_root)

        findings = detect(
            first,
            procs,
            config,
            read_uptime(args_like.proc_root),
            clock_ticks(),
            history.entries,
            now=stamp,
            boot_id=boot_id,
            cgroup_root=args_like.cgroup_root,
            rules=rules,
        )

        protected_paths: set[Path] = set()
        exit_code = _record_scan(
            history_path,
            procs,
            stamp=stamp,
            boot_id=boot_id,
            keep_hours=config.history_hours,
            snapshot=history,
            protected_paths=protected_paths,
        )

        ignored_path = state_dir / "ignored.json"
        try:
            ignored = load_ignored(
                ignored_path, keep_corrupt=True, for_update=True, protected_paths=protected_paths
            )
            hides_loaded = True
        except OSError as exc:
            print(f"{_journal_prefix(_LOG_ERR)}cannot save hides: {_escape_unprintable(str(exc))}")
            exit_code = 1
            ignored = {}
            hides_loaded = False
        needs_save = any(_expired(val, stamp, boot_id) for val in ignored.values())

        # Track unsaved choices by finding, since siblings can share a job and owner.
        unsaved_hides: dict[str, str] = {}
        # Hide table as the last successful write stored it.
        persisted_hides: dict[str, float | dict[str, str]] = {}

        def save_hides(at: float) -> bool:
            nonlocal exit_code, needs_save
            if not hides_loaded:
                return False
            try:
                save_ignored(ignored_path, ignored, at, boot_id, protected_paths=protected_paths)
            except OSError as exc:
                print(f"{_journal_prefix(_LOG_ERR)}cannot save hides: {_escape_unprintable(str(exc))}")
                exit_code = 1
                needs_save = True
                return False
            needs_save = False
            # Each write stores the whole table, so earlier unsaved hides are now persisted.
            unsaved_hides.clear()
            persisted_hides.clear()
            persisted_hides.update(ignored)
            return True

        unsuppressed = [
            finding
            for finding in findings
            if not _active(ignored.get(finding.ignore_key, 0.0), stamp, boot_id)
        ]
        warnings = [
            warning
            for warning in _other_user_warnings(others, config.other_users_min_mb)
            if not _active(ignored.get(warning.ignore_key, 0.0), stamp, boot_id)
        ]
        pending = [*unsuppressed, *warnings]

        if not pending:
            if needs_save:
                save_hides(stamp)
            return exit_code

        for finding in pending:
            print(f"{_journal_prefix(_LOG_NOTICE)}{format_finding(finding)}")

        if session_locked():
            print(f"{_journal_prefix(_LOG_INFO)}session locked, will ask again")
            return exit_code

        if config.defer_when_idle and session_idle():
            print(f"{_journal_prefix(_LOG_INFO)}session idle, will ask again")
            return exit_code

        if _in_quiet_hours(stamp, config.quiet_hours):
            print(f"{_journal_prefix(_LOG_INFO)}quiet hours, will ask again")
            return exit_code

        if config.min_memory_pressure > 0:
            pressure = read_memory_pressure(args_like.proc_root)
            if pressure is not None and pressure < config.min_memory_pressure:
                print(
                    f"{_journal_prefix(_LOG_INFO)}memory pressure {pressure}% below "
                    f"{config.min_memory_pressure}%, will ask again"
                )
                return exit_code

        if config.min_memory_used_percent > 0:
            used_percent = read_memory_used_percent(args_like.proc_root)
            if used_percent is not None and used_percent < config.min_memory_used_percent:
                print(
                    f"{_journal_prefix(_LOG_INFO)}memory used {used_percent}% below "
                    f"{config.min_memory_used_percent}%, will ask again"
                )
                return exit_code

        info = _journal_prefix(_LOG_INFO)
        final_hides = ignored.copy()
        hide_choices: list[tuple[Finding, float | dict[str, str] | None]] = []

        def record_hide(finding: Finding, choice: str) -> None:
            chosen_at = float(now())
            if choice == _UNTIL_REBOOT:
                value = {"boot_id": boot_id} if boot_id is not None else None
            else:
                value = chosen_at + _HIDE_HOURS[choice] * 3600
            hide_choices.append((finding, value))
            if value is None:
                return
            ignored[finding.ignore_key] = value
            if not save_hides(chosen_at):
                unsaved_hides[finding.key] = finding.owner_label

        try:
            displayed = findings_for_approval(pending, config)
            answers = notifier.ask(
                displayed, config.ask_timeout_minutes * 60, on_hide=record_hide
            )
        except SystemExit:
            print(f"{_journal_prefix(_LOG_NOTICE)}interrupted while asking, will ask again")
            raise
        answered_at = float(now())
        # Details can override a Hide already saved while other popups were open.
        # Replay the remaining choices in confirmation order over the pre-run table.
        explicit_hide_keys: set[str] = set()
        for finding, value in hide_choices:
            if answers.get(finding.key) == "stop":
                unsaved_hides.pop(finding.key, None)
                continue
            explicit_hide_keys.add(finding.ignore_key)
            if value is None:
                print(f"{info}{finding.owner_label}: no boot id, will ask again")
            else:
                final_hides[finding.ignore_key] = value
        if final_hides != ignored:
            ignored = final_hides
            needs_save = True

        # A retry or explicit Hide takes precedence even if a sibling is dismissed first.
        keys_blocking_default_hide = explicit_hide_keys | {
            finding.ignore_key
            for finding in pending
            if answers.get(finding.key) in {"later", "timeout", "unavailable", "cancel"}
        }

        retry_texts = {
            "later": "later",
            "timeout": "no answer",
            "unavailable": "notification unavailable",
            "cancel": "hide cancelled",
        }
        # Answer lines reported after the final write, which decides their outcome:
        # (finding, answer text, whether a fallback default hide was recorded).
        answer_lines: list[tuple[Finding, str, bool]] = []
        for finding in pending:
            answer = answers.get(finding.key, "")
            if answer == "stop":
                continue
            elif answer in retry_texts:
                answer_lines.append((finding, retry_texts[answer], False))
            elif answer == "fallback":
                # A missing or failed Hide dialog counts as a dismissal; say what was recorded.
                recorded = (
                    config.ignore_for_hours > 0
                    and finding.ignore_key not in keys_blocking_default_hide
                )
                if recorded:
                    ignored[finding.ignore_key] = answered_at + config.ignore_for_hours * 3600
                    needs_save = True
                answer_lines.append((finding, "hide dialog unavailable", recorded))
            elif config.ignore_for_hours > 0 and finding.ignore_key not in keys_blocking_default_hide:
                # Dismissal or any other answer.
                ignored[finding.ignore_key] = answered_at + config.ignore_for_hours * 3600
                needs_save = True

        saved = save_hides(answered_at) if needs_save else False
        for finding, text, recorded in answer_lines:
            key = finding.ignore_key
            if recorded:
                # Claim a fallback hide only once it is on disk; an unread or unwritten table
                # records none.
                outcome = f"hidden for {config.ignore_for_hours} h" if saved else "will ask again"
            elif (
                key in explicit_hide_keys
                and key in persisted_hides
                and _active(persisted_hides[key], answered_at, boot_id)
            ):
                # A sibling's saved Hide choice suppresses this job until it expires.
                outcome = "hidden by a Hide choice for the same job"
            else:
                outcome = "will ask again"
            print(f"{info}{finding.owner_label}: {text}, {outcome}")

        # Reported after the final write, which retries a failed one, so a hide it saved is not
        # claimed lost.
        if unsaved_hides:
            for owner in unsaved_hides.values():
                print(f"{_journal_prefix(_LOG_ERR)}{owner}: hide not saved, will ask again")
            notifier.inform(
                "ramCleaner could not save a hide",
                f"{', '.join(dict.fromkeys(unsaved_hides.values()))}: ignored.json cannot be read or "
                "written; they will be asked again. "
                "See journalctl --user -u ramcleaner-watch.service",
            )

        for finding in pending:
            # Information warnings are never stopped.
            if answers.get(finding.key, "") != "stop" or finding.rule == "other-user":
                continue
            try:
                result = run_approved_stop(
                    stopper,
                    finding,
                    config,
                    held_lock=lock_file,
                    proc_root=args_like.proc_root,
                    cgroup_root=args_like.cgroup_root,
                )
            except SystemExit:
                print(f"{_journal_prefix(_LOG_ERR)}{finding.owner_label}: stop interrupted")
                raise
            # Journal captures stdout; the notification is transient.
            failed = bool(result.still_alive or result.errors)
            level = _LOG_ERR if failed or result.method.startswith("rule failed") else _LOG_INFO
            body = format_stop_result(result, finding)
            next_step = stop_next_step(result, finding, config, force=False, offers_follow_up=False)
            if next_step is not None:
                body = f"{body} {next_step}"
            print(f"{_journal_prefix(level)}{finding.owner_label}: {body}")
            if result.method.startswith("SIGCHLD ("):
                reaped = len(finding.zombies)
                noun = "zombie" if reaped == 1 else "zombies"
                summary = f"{finding.owner_label}: reaped {reaped} {noun}"
            else:
                count = len(result.stopped)
                noun = "process" if count == 1 else "processes"
                summary = f"{finding.owner_label}: stopped {count} {noun}"
            notifier.inform(summary, body)
            if failed:
                exit_code = 1

        return exit_code
