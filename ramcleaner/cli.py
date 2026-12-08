# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, NoReturn

from ramcleaner import __version__
from ramcleaner.actions import (
    match_stop_rule,
    run_approved_stop,
    stop_finding,
    stop_rule_preview,
)
from ramcleaner.completion import SUPPORTED_SHELLS, render_completion
from ramcleaner.config import (
    MAX_DURATION_HOURS,
    MAX_DURATION_SECONDS,
    Config,
    ConfigError,
    _default_config_path,
    load_config,
)
from ramcleaner.detect import (
    GROWTH_MIN_RECORDED_SCANS,
    Finding,
    ProcessChange,
    command_key,
    command_label,
    detect,
    format_age,
    format_size,
    memory_changes,
    same_boot_history,
    unit_peer_groups,
)
from ramcleaner.history import default_history_path, load_history, read_history_snapshot
from ramcleaner.notify import (
    _HIDE_CHOICES,
    _KDIALOG_DISPLAY_ERRORS,
    _ZENITY_DISPLAY_ERRORS,
    NotifySend,
    _spawn_dialog,
)
from ramcleaner.owner import (
    OwnerUsage,
    _escape_unprintable,
    group_by_owner,
    resolve_owner,
)
from ramcleaner.procscan import (
    Proc,
    ScanError,
    clock_ticks,
    read_boot_id,
    read_uptime,
    scan_processes,
)
from ramcleaner.watch import (
    OtherUserGroup,
    WatchLockBusy,
    _active,
    _check_state_paths,
    _journal_prefix,
    _raise_on_sigterm,
    acquire_watch_lock,
    format_finding,
    format_stop_result,
    load_ignored,
    other_user_groups,
    read_ignored,
    run_watch,
    save_ignored,
    stop_next_step,
)

MAX_HIDE_HOURS = MAX_DURATION_HOURS
# An absolute sleep deadline also needs room for uptime on 32-bit systems.
_MAX_INTERVAL_SECONDS = min(MAX_DURATION_SECONDS, sys.maxsize // 2)
_OWNER_SORT_KEYS: dict[
    str, Callable[[OwnerUsage], tuple[int, str] | tuple[int, int, str]]
] = {
    "total": lambda u: (-u.total_bytes, u.cgroup),
    "ram": lambda u: (-u.ram_bytes, -u.total_bytes, u.cgroup),
    "swap": lambda u: (-u.swap_bytes, -u.total_bytes, u.cgroup),
    "zswap": lambda u: (-u.zswap_bytes, -u.total_bytes, u.cgroup),
}


def _interval_seconds(text: str) -> float:
    try:
        seconds = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number of seconds: {text!r}") from None
    if not 0 <= seconds <= _MAX_INTERVAL_SECONDS:
        raise argparse.ArgumentTypeError(f"must be between 0 and {_MAX_INTERVAL_SECONDS} seconds")
    return seconds


def _add_scan_options(
    subparser: argparse.ArgumentParser,
    history_help: str = "History file to read (default: XDG state directory).",
) -> None:
    subparser.add_argument(
        "--interval",
        type=_interval_seconds,
        default=2.0,
        help="Seconds between CPU samples (default: 2.0).",
    )
    subparser.add_argument("--history-file", help=history_help)
    subparser.add_argument(
        "--proc-root",
        default=argparse.SUPPRESS,
        help=argparse.SUPPRESS,
    )
    subparser.add_argument(
        "--cgroup-root",
        default=argparse.SUPPRESS,
        help=argparse.SUPPRESS,
    )


def _add_rule_option(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--rule",
        action="append",
        choices=("idle-clones", "zombie", "growth"),
        dest="rules",
        help="Limit findings to this rule (repeatable).",
    )


def _add_owner_option(subparser: argparse.ArgumentParser, help_text: str) -> None:
    subparser.add_argument(
        "--owner",
        action="append",
        type=_owner_pattern,
        dest="owners",
        metavar="PATTERN",
        help=help_text,
    )


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid positive integer: {text!r}") from None
    if value <= 0:
        raise argparse.ArgumentTypeError(f"must be a positive integer: {text!r}")
    return value


def _hide_hours(text: str) -> int:
    value = _positive_int(text)
    if value > MAX_HIDE_HOURS:
        raise argparse.ArgumentTypeError(
            f"must be at most {MAX_HIDE_HOURS} hours (100 years): {text!r}"
        )
    return value


def _owner_pattern(text: str) -> str:
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return text


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        super().error(_escape_unprintable(message))


def _build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="ramcleaner",
        description="Report memory usage attributed to owning applications and units.",
    )
    parser.add_argument(
        "--proc-root",
        default="/proc",
        help="Path to /proc root (test aid; default: /proc).",
    )
    parser.add_argument(
        "--cgroup-root",
        default="/sys/fs/cgroup",
        help="Path to cgroup v2 root (test aid; default: /sys/fs/cgroup).",
    )
    parser.add_argument("--version", action="version", version=f"ramcleaner {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    report_p = subparsers.add_parser(
        "report",
        help="Print memory usage grouped by owning application or unit.",
    )
    _add_scan_options(
        report_p,
        "History file to read; ignored.json beside it marks findings watch is hiding (default: XDG state directory).",
    )
    report_p.add_argument(
        "--top",
        type=int,
        default=15,
        help="Maximum number of owners to display (default: 15).",
    )
    report_p.add_argument(
        "--sort",
        choices=("total", "ram", "swap", "zswap"),
        default="total",
        help="Sort owners by memory metric before applying --top (default: total).",
    )
    _add_owner_option(
        report_p,
        "Limit output to matching owners (case-insensitive substring of label or cgroup; repeatable) and list their processes.",
    )
    report_p.add_argument(
        "--growth-history",
        action="store_true",
        help="Print the RSS + swap samples behind each growth finding.",
    )
    report_p.add_argument(
        "--changes",
        action="store_true",
        help="Print live user processes whose RSS + swap grew over the history window (information only).",
    )
    report_p.add_argument(
        "--details",
        action="store_true",
        help="Print the pid, RSS + swap size and command of each finding's processes, "
        "and hide keys for findings and other-user rows.",
    )
    _add_rule_option(report_p)
    report_p.add_argument(
        "--exit-findings",
        action="store_true",
        help="Exit with status 3 for unsuppressed findings or 1 for unreadable or malformed required state.",
    )
    report_p.add_argument(
        "--json",
        action="store_true",
        help="Print the report as JSON, including finding details and growth samples.",
    )

    clean_p = subparsers.add_parser(
        "clean",
        help="Interactively approve and stop reported findings.",
    )
    _add_scan_options(clean_p)
    clean_p.add_argument(
        "--force",
        action="store_true",
        help="Send SIGKILL to processes that survive SIGTERM.",
    )
    _add_rule_option(clean_p)
    _add_owner_option(
        clean_p,
        "Limit findings to matching owners (case-insensitive substring of label or cgroup; repeatable).",
    )
    clean_p.add_argument(
        "--skip-hidden",
        action="store_true",
        help="Skip findings watch is currently hiding; ignored.json beside the history file is only read.",
    )

    watch_p = subparsers.add_parser(
        "watch",
        help="Scan once, record history, and notify about new findings.",
    )
    _add_scan_options(
        watch_p,
        "History file to read and append each scan to (default: XDG state directory).",
    )
    _add_rule_option(watch_p)
    watch_p.add_argument(
        "--record-only",
        action="store_true",
        help="Record one scan to history without checking findings or sending notifications.",
    )

    ignored_p = subparsers.add_parser(
        "ignored",
        help="List, add or clear active watch suppressions.",
    )
    ignored_p.add_argument(
        "--history-file",
        help="History file whose directory holds ignored.json and watch.lock "
        "(default: XDG state directory).",
    )
    clear = ignored_p.add_mutually_exclusive_group()
    clear.add_argument(
        "--clear",
        action="store_true",
        help="Clear all suppressed findings.",
    )
    clear.add_argument(
        "--clear-key",
        metavar="KEY",
        help="Clear one suppressed finding by its stored key.",
    )
    clear.add_argument(
        "--hide-key",
        metavar="KEY",
        help="Hide one finding key from watch notifications (never stops a process).",
    )
    duration = ignored_p.add_mutually_exclusive_group()
    duration.add_argument(
        "--hours",
        type=_hide_hours,
        metavar="N",
        help="With --hide-key, hide for N hours (default: ignore_for_hours).",
    )
    duration.add_argument(
        "--until-reboot",
        action="store_true",
        help="With --hide-key, hide until the next reboot.",
    )
    ignored_p.add_argument(
        "--no-wait",
        action="store_true",
        help="With --hide-key, --clear or --clear-key, exit 1 at once if another "
        "ramcleaner run holds watch.lock instead of waiting.",
    )

    check_p = subparsers.add_parser(
        "check",
        help="Check the config, notification tools, and watch timer without scanning.",
    )
    check_p.add_argument(
        "--notify",
        action="store_true",
        help=(
            "Also show one test notification and report the button used "
            "(nothing is stopped or hidden)."
        ),
    )

    completion_p = subparsers.add_parser(
        "completion",
        help="Print a bash completion script.",
    )
    completion_p.add_argument(
        "shell",
        choices=SUPPORTED_SHELLS,
        help="Target shell to generate completions for.",
    )
    return parser


def _format_row(usage: OwnerUsage) -> str:
    ram = format_size(usage.ram_bytes // 1024)
    swap = format_size(usage.swap_bytes // 1024)
    executable, argument = command_key(usage.held_by)
    name = command_label(executable, argument)
    held = f"{_escape_unprintable(name)} (pid {usage.held_by.pid})"
    row = f"{usage.owner.label:<32}  {held:<28}  {ram:>10} RAM  {swap:>10} swap"
    if usage.zswap_bytes > 0:
        zswap = format_size(usage.zswap_bytes // 1024)
        row += f"  {zswap:>10} in zswap"
    if usage.cgroup_bytes is None:
        # The header promises anonymous memory; VmRSS also counts file-backed pages.
        reason = "mixed-user cgroup" if usage.mixed_users else "cgroup memory unreadable"
        row += f"  (VmRSS: {reason})"
    elif usage.ram_is_upper_bound:
        row += "  (RAM estimate, upper bound includes unmeasured descendants)"
    return row


def _format_change(change: ProcessChange, now: float) -> str:
    delta = f"+{format_size(change.delta_kb)}"
    span = f"{format_size(change.start_kb)} -> {format_size(change.current_kb)}"
    age = format_age(max(0.0, now - change.first_time))
    cmd = _escape_unprintable(_format_proc_command(change.proc))
    return (
        f"{delta}  {change.owner_label}  pid {change.proc.pid}  "
        f"{span}  {change.scans} scans in {age}  {cmd}"
    )


def _format_terminal_finding(finding: Finding) -> str:
    if finding.rule == "growth" and finding.procs:
        label = command_label(*command_key(finding.procs[0]))
        reason = f"{_escape_unprintable(label)} — {finding.reason}"
        finding = dataclasses.replace(finding, reason=reason)
    return format_finding(finding)


def _print_stop_wait() -> None:
    print(
        "waiting for another ramcleaner run to finish (a watch waits until its "
        "notifications are answered or closed; Ctrl-C quits)",
        flush=True,
    )


def _print_growth_samples(finding: Finding) -> None:
    # The last pair is the live sample, not a recorded scan.
    for stamp, kb in finding.samples[:-1]:
        when = _format_until(stamp)
        print(f"  {when}  {format_size(kb)}")
    for _, kb in finding.samples[-1:]:
        print(f"  now  {format_size(kb)}")


def _format_proc_command(proc: Proc) -> str:
    words = list(proc.cmdline)
    while words and not words[-1]:
        words.pop()
    if not words:
        return proc.comm
    if not words[0].strip():
        words[0] = proc.comm
    return " ".join(words).rstrip() or proc.comm


def _toml_string(word: str) -> str:
    # A TOML basic string in printable ASCII: \u/\U escapes take scalar values, so
    # astral characters use \U (json.dumps would emit invalid surrogate pairs).
    parts = []
    for char in word:
        code = ord(char)
        if char in '"\\':
            parts.append("\\" + char)
        elif 0x20 <= code < 0x7F:
            parts.append(char)
        elif code <= 0xFFFF:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(f"\\U{code:08x}")
    return '"' + "".join(parts) + '"'


def _protect_line(key: str, entries: Sequence[str], existing: bool) -> str:
    # TOML rejects a key defined twice, so with entries already configured the
    # line carries them too and is meant to replace the existing key.
    line = f"{key} = [{', '.join(entries)}]"
    if existing:
        line += f"  # replaces the {key} line in config.toml"
    return line


def _toml_prefix(words: Sequence[str]) -> str:
    return f"[{', '.join(_toml_string(word) for word in words)}]"


def _finding_argv(finding: Finding) -> list[str] | None:
    # The first process's argv with trailing empty arguments trimmed, or None when blank.
    if not finding.procs:
        return None
    words = list(finding.procs[0].cmdline)
    while words and not words[-1]:
        words.pop()
    if not words or not words[0].strip():
        return None
    return words


def _protect_snippet(finding: Finding, config: Config) -> str | None:
    words = _finding_argv(finding)
    if words is None:
        return None
    entries = [_toml_prefix(prefix) for prefix in config.protected_commands]
    entries.append(_toml_prefix(words))
    return _protect_line("protected_commands", entries, bool(config.protected_commands))


def _growth_limit_entry(prefix: Sequence[str], limit: int) -> str:
    return f"{{command = {_toml_prefix(prefix)}, min_growth_mb = {limit}}}"


def _idle_limit_entry(prefix: Sequence[str], limit: int) -> str:
    return f"{{command = {_toml_prefix(prefix)}, min_group_mb = {limit}}}"


def _command_limit_snippet(finding: Finding, config: Config) -> str | None:
    if finding.rule == "growth":
        if len(finding.samples) < 2:
            return None
        # The quantity is_growing compares: the smaller of the last two sizes minus the first.
        size_kb = min(finding.samples[-2][1], finding.samples[-1][1]) - finding.samples[0][1]
        key, entry, configured = "growth_limits", _growth_limit_entry, config.growth_limits
    elif finding.rule == "idle-clones":
        # The group size the idle-clones rule compares against min_group_mb.
        size_kb = finding.rss_kb + finding.swap_kb
        key, entry, configured = "idle_group_limits", _idle_limit_entry, config.idle_group_limits
    else:
        return None
    words = _finding_argv(finding)
    if words is None:
        return None
    limit = max(-(-2 * size_kb // 1024), 1)
    prefix = tuple(words)
    # The new entry goes first so it wins the first-match lookup over broader entries.
    entries = [entry(prefix, limit)]
    entries.extend(
        entry(existing, existing_limit)
        for existing, existing_limit in configured
        if existing != prefix
    )
    return _protect_line(key, entries, bool(configured))


def _finding_protect(finding: Finding, config: Config) -> str | None:
    snippet = _protect_snippet(finding, config)
    if snippet is None and finding.procs:
        entries = [_toml_string(name) for name in config.protected]
        entries.append(_toml_string(finding.procs[0].comm))
        return _protect_line("protected", entries, bool(config.protected))
    return snippet


def _proc_json(proc: Proc) -> dict[str, Any]:
    return {
        "pid": proc.pid,
        "comm": proc.comm,
        "command": _format_proc_command(proc),
        "rss_kb": proc.rss_kb,
        "swap_kb": proc.swap_kb,
    }


def _active_hidden_until(
    ignored: Mapping[str, float | dict[str, str]],
    key: str,
    now: float,
    boot_id: str | None,
) -> float | str | None:
    hidden = ignored.get(key)
    if hidden is None or not _active(hidden, now, boot_id):
        return None
    return "reboot" if isinstance(hidden, dict) else float(hidden)


def _finding_stop_preview(finding: Finding, config: Config) -> dict[str, str]:
    command = match_stop_rule(finding.procs, config)
    if command is not None:
        return {"method": "rule", "command": command}
    if finding.rule == "zombie" and finding.zombies:
        return {"method": "sigchld_sigterm"}
    return {"method": "sigterm"}


def _report_json_payload(
    usages: Sequence[OwnerUsage],
    other_groups: Sequence[OtherUserGroup],
    findings: Sequence[Finding],
    ignored: Mapping[str, float | dict[str, str]],
    config: Config,
    *,
    now: float,
    boot_id: str | None,
    recent_scans: int,
    changes: Sequence[ProcessChange] | None = None,
) -> dict[str, Any]:
    owners = [
        {
            "label": usage.owner.label,
            "app": usage.owner.app,
            "unit": usage.owner.unit,
            "tab": usage.owner.tab,
            "cgroup": usage.cgroup,
            "held_by": _proc_json(usage.held_by),
            "ram_bytes": usage.ram_bytes,
            "swap_bytes": usage.swap_bytes,
            "zswap_bytes": usage.zswap_bytes,
            "total_bytes": usage.total_bytes,
            "cgroup_measured": usage.cgroup_bytes is not None,
            "mixed_users": usage.mixed_users,
            "ram_is_upper_bound": usage.ram_is_upper_bound,
        }
        for usage in usages
    ]
    other_users = []
    for group in other_groups:
        key = f"other-user:{group.owner_cg}"
        other_users.append(
            {
                "users": group.names.split(", ") if group.names else [],
                "uids": sorted({proc.uid for proc in group.members}),
                "label": group.label,
                "cgroup": group.owner_cg,
                "total_kb": group.total_kb,
                "pids": [proc.pid for proc in group.members],
                "key": key,
                "hidden_until": _active_hidden_until(ignored, key, now, boot_id),
            }
        )
    finding_items = [
        {
            "key": finding.key,
            "ignore_key": finding.ignore_key,
            "rule": finding.rule,
            "owner_label": finding.owner_label,
            "pids": list(finding.pids),
            "unit_peers": [pid for _, pid, _ in finding.unit_peers],
            "rss_kb": finding.rss_kb,
            "swap_kb": finding.swap_kb,
            "reason": finding.reason,
            "hidden_until": _active_hidden_until(ignored, finding.ignore_key, now, boot_id),
            "stop": _finding_stop_preview(finding, config),
            "protect": _finding_protect(finding, config),
            "limit": _command_limit_snippet(finding, config),
            "procs": [_proc_json(proc) for proc in finding.procs],
            "samples": [{"time": stamp, "kb": kb} for stamp, kb in finding.samples],
        }
        for finding in findings
    ]
    payload: dict[str, Any] = {
        "owners": owners,
        "other_users": other_users,
        "findings": finding_items,
        "history": {
            "recent_scans": recent_scans,
            "required_scans": GROWTH_MIN_RECORDED_SCANS,
            "history_hours": config.history_hours,
        },
    }
    if changes is not None:
        payload["changes"] = [
            {
                "owner_label": change.owner_label,
                "cgroup": change.cgroup,
                "pid": change.proc.pid,
                "comm": change.proc.comm,
                "command": _format_proc_command(change.proc),
                "start_kb": change.start_kb,
                "current_kb": change.current_kb,
                "delta_kb": change.delta_kb,
                "first_time": change.first_time,
                "scans": change.scans,
            }
            for change in changes
        ]
    return payload


def _matches_owner(
    patterns: Sequence[str],
    label: str,
    owner_cg: str | None = None,
) -> bool:
    folded_label = label.casefold()
    folded_cg = owner_cg.casefold() if owner_cg is not None else None
    return any(
        pattern in folded_label or (folded_cg is not None and pattern in folded_cg)
        for pattern in patterns
    )


def _filter_findings_by_owner(
    findings: Sequence[Finding],
    owner_patterns: Sequence[str],
) -> list[Finding]:
    if not owner_patterns:
        return list(findings)
    folded = tuple(pattern.casefold() for pattern in owner_patterns)
    return [
        finding
        for finding in findings
        if _matches_owner(
            folded,
            finding.owner_label,
            resolve_owner(finding.procs[0].cgroup)[1] if finding.procs else None,
        )
    ]


def _print_owner_procs(usage: OwnerUsage) -> None:
    print(f"  cgroup: {_escape_unprintable(usage.cgroup)}")
    for proc in usage.procs:
        rss = format_size(proc.rss_kb)
        swap = format_size(proc.swap_kb)
        state = _escape_unprintable(proc.state)
        cmd = _escape_unprintable(_format_proc_command(proc))
        print(f"  {proc.pid}  {rss} RSS  {swap} swap  {state}  {cmd}")


def _print_unit_peers(finding: Finding) -> None:
    for unit, peers in unit_peer_groups(finding).items():
        listed = ", ".join(f"{pid} {comm}" for pid, comm in peers)
        print(_escape_unprintable(
            f"  also in {unit}: {listed} "
            "(if a stopped process is the unit's main process, systemd stops these too)"
        ))


def _print_finding_procs(
    finding: Finding,
    config: Config,
    force: bool = False,
) -> None:
    if finding.rule == "other-user":
        return
    for proc in finding.procs:
        size = format_size(proc.rss_kb + proc.swap_kb)
        cmd = _format_proc_command(proc)
        print(f"  {proc.pid}  {size}  {_escape_unprintable(cmd)}")
    _print_unit_peers(finding)
    command = match_stop_rule(finding.procs, config)
    if command is not None:
        print(f"  stop: rule {_escape_unprintable(command)}")
    elif finding.rule == "zombie" and finding.zombies:
        # stop_finding nudges the parent with SIGCHLD first; it keeps running if that reaps them.
        suffix = ", then SIGKILL" if force else ""
        print(f"  stop: SIGCHLD, then SIGTERM if zombies remain{suffix}")
    elif force:
        print("  stop: SIGTERM, then SIGKILL")
    else:
        print("  stop: SIGTERM")
    print(f"  key: {_escape_unprintable(finding.ignore_key)}")
    snippet = _finding_protect(finding, config)
    if snippet is not None:
        print(f"  protect: {snippet}")
    limit = _command_limit_snippet(finding, config)
    if limit is not None:
        print(f"  limit: {limit}")


def _print_history_state(config: Config, proc_root: str | Path = "/proc") -> None:
    # Information only: how many same-boot watch scans the growth rule can use.
    history_file = default_history_path()
    now = time.time()
    recent = [
        entry
        for entry in same_boot_history(load_history(history_file), read_boot_id(proc_root))
        if now - config.history_hours * 3600 <= entry["time"] <= now
    ]
    if not recent:
        print(
            f"history: {_escape_unprintable(str(history_file))} "
            f"(no usable watch scans from this boot in the last {config.history_hours} h)"
        )
        return
    n = len(recent)
    last = _format_until(max(entry["time"] for entry in recent))
    more = (
        f"; growth checks need {GROWTH_MIN_RECORDED_SCANS - n} more"
        if n < GROWTH_MIN_RECORDED_SCANS
        else ""
    )
    print(f"history: {n} watch scans in the last {config.history_hours} h, last at {last}{more}")


def _example_config_candidates(package_file: str | Path = __file__) -> list[Path]:
    resolved = Path(package_file).resolve()
    share_path = (
        resolved.parents[3] / "share" / "ramcleaner" / "config.example.toml"
        if len(resolved.parents) > 3
        else resolved.parent / "share" / "ramcleaner" / "config.example.toml"
    )
    source_path = (
        resolved.parents[1] / "config.example.toml"
        if len(resolved.parents) > 1
        else resolved.parent / "config.example.toml"
    )
    return [share_path, source_path]


def _check_setup(
    run=subprocess.run,
    which=shutil.which,
    proc_root: str | Path = "/proc",
    example_paths: Sequence[Path | str] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    notify: bool = False,
    notifier_factory: Callable[..., Any] = NotifySend,
) -> int:
    failed = False
    config_path = _default_config_path()
    config: Config | None = None
    try:
        config = load_config(config_path)
    except (ConfigError, OSError) as exc:
        print(f"config: error: {_escape_unprintable(str(exc))}")
        failed = True
    else:
        state = "found" if config_path.exists() else "not found, using defaults"
        print(f"config: {_escape_unprintable(str(config_path))} ({state})")
        if not config_path.exists():
            candidates = (
                _example_config_candidates()
                if example_paths is None
                else example_paths
            )
            for candidate in candidates:
                candidate_path = Path(candidate)
                if candidate_path.exists():
                    example_str = _escape_unprintable(str(candidate_path))
                    config_str = _escape_unprintable(str(config_path))
                    print(
                        f"config:   start from {example_str} (copy it to {config_str})"
                    )
                    break
        defaults = Config()
        for field in dataclasses.fields(Config):
            value = getattr(config, field.name)
            if value != getattr(defaults, field.name):
                print(f"config:   {field.name} = {_escape_unprintable(repr(value))}")
        _print_history_state(config, proc_root=proc_root)

    def check_notify_actions(path: str, label: str) -> None:
        nonlocal failed
        line = f"{label}: {_escape_unprintable(path)}"
        try:
            completed = run(
                [path, "--help"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            completed = None
        if completed is None or completed.returncode != 0:
            print(f"{line} (warning: cannot probe --action support)")
        elif "--action" not in completed.stdout:
            print(
                f"{line} (error: no --action support; "
                "watch cannot show Stop, Later, Hide... or Details...)"
            )
            failed = True
        else:
            print(line)

    notify_send = which("notify-send")
    if notify_send:
        check_notify_actions(notify_send, "notify-send")
        if which("busctl"):
            notifications_line = _notification_server_line(run)
            if notifications_line is not None:
                print(notifications_line)
    else:
        print("notify-send: missing (required: watch cannot show notifications)")
        failed = True

    dialog_name = config.dialog if config is not None else "zenity"
    dialog = which(dialog_name)
    if dialog:
        print(f"{dialog_name}: {_escape_unprintable(dialog)}")
    else:
        hint = ""
        if config is not None:
            other = "kdialog" if dialog_name == "zenity" else "zenity"
            if which(other):
                config_str = _escape_unprintable(str(config_path))
                hint = (
                    f'; {other} found: set dialog = "{other}" at the top of {config_str}, '
                    "above any [table] header"
                )
        print(
            f"{dialog_name}: missing (warning: Hide... falls back to the dismissal duration, "
            f"Details... is unavailable{hint})"
        )

    if notify and notify_send and not _check_test_notification(notifier_factory, dialog_name):
        failed = True

    if not which("systemctl"):
        print("timer: systemctl missing (warning: watch does not run periodically)")
    else:
        session = _systemd_environment(run)
        service, service_error = _service_properties(run)
        timer_config = config
        if session is not None:
            if dialog and not (session.get("DISPLAY") or session.get("WAYLAND_DISPLAY")):
                print(
                    "display: none in the systemd user session (warning: Hide... "
                    "falls back to the dismissal duration and Details... is "
                    "unavailable for timer runs; import DISPLAY or WAYLAND_DISPLAY "
                    "with systemctl --user import-environment)"
                )
            timer_config_path = _check_session_path(
                session, "XDG_CONFIG_HOME", ".config", config_path
            )
            _check_session_path(session, "XDG_STATE_HOME", ".local/state", default_history_path())
            if timer_config_path != config_path:
                try:
                    timer_config = load_config(timer_config_path)
                except (ConfigError, OSError) as exc:
                    print(
                        f"session: timer config {_escape_unprintable(str(timer_config_path))} "
                        f"(warning: {_escape_unprintable(str(exc))})"
                    )
                    timer_config = None
            if "PATH" in session:
                directory = service.get("WorkingDirectory", "") if service_error is None else None
                session_notify_send = _check_session_executables(
                    session, directory, timer_config, notify_send, dialog_name, dialog, which
                )
                if session_notify_send and not _same_executable(notify_send, session_notify_send):
                    check_notify_actions(session_notify_send, "session: notify-send")
        try:
            completed = run(
                ["systemctl", "--user", "is-active", "ramcleaner-watch.timer"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f"timer: unknown (warning: systemctl failed: {_escape_unprintable(str(exc))})")
        else:
            state = completed.stdout.strip() or f"exit status {completed.returncode}"
            timer_line = f"timer: ramcleaner-watch.timer {_escape_unprintable(state)}"
            if completed.returncode == 0:
                try:
                    enabled = run(
                        ["systemctl", "--user", "is-enabled", "ramcleaner-watch.timer"],
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=5,
                        check=False,
                    )
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    print(timer_line)
                else:
                    enabled_state = (
                        enabled.stdout.strip() or f"exit status {enabled.returncode}"
                    )
                    if enabled.stdout.strip() != "enabled":
                        print(
                            f"timer: ramcleaner-watch.timer active, "
                            f"{_escape_unprintable(enabled_state)} "
                            "(warning: not started at next login; run systemctl --user enable ramcleaner-watch.timer)"
                        )
                    else:
                        print(timer_line)
            else:
                # Only probe LoadState when the timer is not active, so an active setup
                # makes no extra systemctl call.
                try:
                    loaded = run(
                        [
                            "systemctl", "--user", "show", "ramcleaner-watch.timer",
                            "-p", "LoadState", "--value",
                        ],
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=5,
                        check=False,
                    )
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    load_state = None
                else:
                    load_state = loaded.stdout.strip() if loaded.returncode == 0 else None
                if load_state == "not-found":
                    print(
                        "timer: ramcleaner-watch.timer not found (warning: install the units "
                        "into a systemd user unit directory with USERUNITDIR=..., then run "
                        "systemctl --user daemon-reload)"
                    )
                elif load_state:
                    print(
                        f"{timer_line} (warning: watch does not run periodically; "
                        "run systemctl --user enable --now ramcleaner-watch.timer)"
                    )
                else:
                    print(f"{timer_line} (warning: watch does not run periodically)")
        budget_s = (
            timer_config.ask_timeout_minutes * 60 + 600 if timer_config is not None else None
        )
        _print_service_state(service, service_error, budget_s=budget_s, monotonic=monotonic)
    return 1 if failed else 0


CHECK_NOTIFY_TIMEOUT_S = 60
_CHECK_NOTIFY_KEY = "check:test-notification"
_CHECK_NOTIFY_UNTOUCHED = "(nothing was stopped or hidden)"


def _check_test_notification(notifier_factory: Callable[..., Any], dialog: str) -> bool:
    """Show one test popup in this shell's session; return False when notify-send fails."""
    finding = Finding(
        key=_CHECK_NOTIFY_KEY,
        rule="check",
        owner_label="ramCleaner test notification",
        pids=(),
        rss_kb=0,
        swap_kb=0,
        reason="Click any button; nothing is stopped or hidden",
    )
    details_opened = False
    details_unavailable = False

    def dialog_runner(
        argv: Sequence[str], timeout_s: float
    ) -> subprocess.CompletedProcess[str]:
        nonlocal details_opened, details_unavailable
        # Stop and Details with a tick both answer "stop"; the checklist argv tells them apart.
        if "--checklist" not in argv:
            return _spawn_dialog(argv, timeout_s)
        details_opened = True
        try:
            completed = _spawn_dialog(argv, timeout_s)
        except OSError:
            # run_details_dialog still turns the error into its own warning.
            details_unavailable = True
            raise
        # A dialog killed by a signal (kdialog without a display aborts) never showed.
        if completed.returncode < 0:
            details_unavailable = True
        # A display error on stderr also means the checklist never showed.
        markers = _KDIALOG_DISPLAY_ERRORS if dialog == "kdialog" else _ZENITY_DISPLAY_ERRORS
        diagnostic = (completed.stderr or "").lower()
        if any(marker in diagnostic for marker in markers):
            details_unavailable = True
        # Any status run_details_dialog does not accept quietly (zenity's 255 error,
        # kdialog's 254) is a checklist failure too, not a "none selected" answer.
        accepted = (0, 1) if dialog == "kdialog" else (0, 1, 5)
        if completed.returncode not in accepted:
            details_unavailable = True
        return completed

    # on_hide stays None and no answer reaches actions or state: the test only reports.
    answers = notifier_factory(dialog_runner=dialog_runner, dialog=dialog).ask(
        [finding], CHECK_NOTIFY_TIMEOUT_S, on_hide=None
    )
    answer = answers.get(_CHECK_NOTIFY_KEY, "timeout")
    if answer == "unavailable":
        print("notify: test notification failed (error)")
        return False
    if answer == "timeout":
        print(f"notify: no answer within {CHECK_NOTIFY_TIMEOUT_S} s (warning)")
        return True
    # One finding: a checklist that never opened always answers "later".
    if answer == "later" and details_unavailable:
        label = f"Details... ({dialog} unavailable)"
    elif answer == "stop":
        label = "Details...: selected" if details_opened else "Stop"
    elif answer == "later":
        label = "Details...: none selected" if details_opened else "Later"
    elif answer in _HIDE_CHOICES:
        label = f"Hide... ({answer})"
    elif answer == "cancel":
        label = "Hide... (cancelled)"
    elif answer == "fallback":
        label = f"Hide... ({dialog} unavailable)"
    elif answer == "":
        print(f"notify: test closed without a button {_CHECK_NOTIFY_UNTOUCHED}")
        return True
    else:
        label = _escape_unprintable(answer)
    print(f"notify: test answered {label} {_CHECK_NOTIFY_UNTOUCHED}")
    return True


_SYSTEMD_ESCAPE = re.compile(rb"\\(x[0-9A-Fa-f]{1,2}|[0-7]{1,3}|.)", re.DOTALL)
_SYSTEMD_SIMPLE_ESCAPES = {
    b"a": b"\a", b"b": b"\b", b"e": b"\x1b", b"f": b"\f", b"n": b"\n",
    b"r": b"\r", b"t": b"\t", b"v": b"\v",
}


def _unquote_systemd_value(value: str) -> str:
    # show-environment prints values with whitespace or shell metacharacters as $'...'.
    if len(value) < 3 or not value.startswith("$'") or not value.endswith("'"):
        return value

    def replace(match: re.Match[bytes]) -> bytes:
        escape = match.group(1)
        if escape[:1] == b"x" and len(escape) > 1:
            return bytes([int(escape[1:], 16)])
        if escape[:1].isdigit() and escape[:1] not in (b"8", b"9"):
            return bytes([int(escape, 8) & 0xFF])
        return _SYSTEMD_SIMPLE_ESCAPES.get(escape, escape)

    body = value[2:-1].encode("utf-8", "surrogateescape")
    return _SYSTEMD_ESCAPE.sub(replace, body).decode("utf-8", "replace")


NOTIFICATIONS_NAME = "org.freedesktop.Notifications"


def _busctl_reply(run, args: list[str]) -> list[str] | None:
    try:
        completed = run(
            ["busctl", "--user", *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.split()


def _busctl_string_array(reply: list[str] | None) -> list[str] | None:
    if not reply or reply[0] != "as":
        return None
    return reply[2:]


def _notification_server_line(run) -> str | None:
    dbus = ["org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus"]
    owner = _busctl_reply(run, ["call", *dbus, "NameHasOwner", "s", NOTIFICATIONS_NAME])
    if owner == ["b", "false"]:
        names = _busctl_string_array(_busctl_reply(run, ["call", *dbus, "ListActivatableNames"]))
        if names is None:
            return None
        if f'"{NOTIFICATIONS_NAME}"' in names:
            return "notifications: server activatable on the session bus"
        return (
            "notifications: no server on the session bus "
            "(warning: watch popups fail until a notification daemon runs)"
        )
    if owner != ["b", "true"]:
        return None
    capabilities = _busctl_string_array(_busctl_reply(run, [
        "--auto-start=no", "call", NOTIFICATIONS_NAME, "/org/freedesktop/Notifications",
        NOTIFICATIONS_NAME, "GetCapabilities",
    ]))
    if capabilities is None:
        return None
    if '"actions"' in capabilities:
        return "notifications: server running"
    return (
        "notifications: server running (warning: no actions capability; popups show no "
        "Stop, Later, Hide... or Details... buttons, and closing one hides the finding "
        "for ignore_for_hours)"
    )


def _systemd_environment(run) -> dict[str, str] | None:
    try:
        completed = run(
            ["systemctl", "--user", "show-environment"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    environment: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        key, _, value = line.partition("=")
        environment[key] = _unquote_systemd_value(value)
    return environment


def _session_home(session: dict[str, str]) -> Path:
    home = Path(session.get("HOME", ""))
    return home if home.is_absolute() else Path.home()


def _check_session_path(
    session: dict[str, str], name: str, default_dir: str, shell_path: Path
) -> Path:
    """Report a directory mismatch and return the path used by the timer."""
    xdg = Path(session.get(name, ""))
    base = xdg if xdg.is_absolute() else _session_home(session) / default_dir
    timer_dir = base / "ramcleaner"
    if timer_dir != shell_path.parent:
        print(
            f"session: {name} differs (shell "
            f"{_escape_unprintable(str(shell_path.parent))}, timer "
            f"{_escape_unprintable(str(timer_dir))}) (warning: the timer uses "
            "the other path; set it in ~/.config/environment.d/ or run "
            f"systemctl --user import-environment {name})"
        )
    return timer_dir / shell_path.name


def _same_executable(first: str, second: str) -> bool:
    if first == second:
        return True
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _check_session_executables(
    session: dict[str, str],
    working_directory: str | None,
    config: Config | None,
    notify_send: str | None,
    shell_dialog_name: str,
    shell_dialog: str | None,
    which,
) -> str | None:
    """Check the session PATH and return its notify-send executable when found."""
    # None marks a failed probe. An empty setting or "~" selects the user's home.
    cwd = (working_directory or "").removeprefix("-")
    if working_directory is not None and cwd in ("", "~"):
        cwd = str(_session_home(session))
    session_path = session["PATH"]
    directories = session_path.split(os.pathsep)
    absolute_search_path = all(os.path.isabs(entry) for entry in directories)

    def check(exe: str) -> str | None:
        if os.path.dirname(exe):
            lookup = os.path.join(cwd, exe)
            if not os.path.isabs(lookup):
                return None
            found = which(lookup, path=session_path)
        elif absolute_search_path:
            found = which(exe, path=session_path)
        elif os.path.isabs(cwd):
            found = None
            for entry in directories:
                found = which(os.path.join(cwd, entry, exe), path=session_path)
                if found:
                    break
        else:
            # A failed service probe leaves cwd-dependent searches unresolved.
            return None
        if not found:
            print(
                f"session: {_escape_unprintable(exe)} not found on the systemd user "
                "session PATH (warning: set PATH in ~/.config/environment.d/ or use "
                "an absolute path)"
            )
        return found

    if config is not None:
        for _, command in (*config.stop_rules, *config.owner_stop_rules):
            try:
                tokens = shlex.split(command)
            except (ValueError, TypeError):
                continue
            if tokens:
                check(tokens[0])
    session_notify_send = check("notify-send") if notify_send else None
    session_dialog = config.dialog if config is not None else shell_dialog_name
    if session_dialog != shell_dialog_name or shell_dialog:
        check(session_dialog)
    return session_notify_send


def _service_properties(run) -> tuple[dict[str, str], str | None]:
    try:
        completed = run(
            [
                "systemctl", "--user", "show", "ramcleaner-watch.service",
                "-p", "ActiveState", "-p", "Result",
                "-p", "ExecMainStatus", "-p", "ExecMainExitTimestamp",
                "-p", "ExecMainStartTimestampMonotonic", "-p", "WorkingDirectory",
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {}, f"systemctl failed: {exc}"
    if completed.returncode != 0:
        return {}, f"systemctl show exited {completed.returncode}"
    fields = dict(
        line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line
    )
    return fields, None


def _print_service_state(
    fields: dict[str, str],
    error: str | None,
    *,
    budget_s: float | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    # An active timer can still start a service that fails every run.
    if error is not None:
        print(f"service: unknown (warning: {_escape_unprintable(error)})")
        return
    keys = ("ActiveState", "Result", "ExecMainStatus", "ExecMainExitTimestamp")
    if any(key not in fields for key in keys):
        print("service: unknown (warning: unparsable systemctl show output)")
        return
    name = "service: ramcleaner-watch.service"
    if fields["ActiveState"] == "activating":
        start_value = fields.get("ExecMainStartTimestampMonotonic")
        start_us: int | None = None
        if start_value is not None:
            try:
                val = int(start_value)
                # 0 means systemd recorded no start yet.
                if val > 0:
                    start_us = val
            except ValueError:
                pass
        if start_us is not None:
            age_s = max(0.0, monotonic() - start_us / 1_000_000)
            warning = ""
            if budget_s is not None and age_s > budget_s:
                warning = (
                    " (warning: runtime is over 10 min past the notification budget set by "
                    "ask_timeout_minutes. An approved stop may still be running and delaying "
                    "later timer runs. See journalctl --user -u ramcleaner-watch.service)"
                )
            print(f"{name} running for {format_age(age_s)}{warning}")
        else:
            print(f"{name} running")
    elif fields["Result"] != "success":
        # Checked before the exit timestamp: a unit that failed before its main
        # process ran has none. Exit status 1 is a partial stop, a failed state
        # write or an unhandled error, which only the journal tells apart, so only
        # the status is named.
        status = _escape_unprintable(fields["ExecMainStatus"])
        result = _escape_unprintable(fields["Result"])
        print(
            f"{name} last run ended with status {status} (Result={result}) "
            "(warning: see journalctl --user -u ramcleaner-watch.service)"
        )
    elif not fields["ExecMainExitTimestamp"]:
        print(f"{name} not run yet")
    else:
        print(f"{name} last run finished")


def _format_until(value: float | dict[str, str]) -> str:
    # A boot-id entry lasts until reboot; a timestamp prints as local ISO time.
    if isinstance(value, dict):
        return "reboot"
    try:
        return datetime.fromtimestamp(value).isoformat(timespec="seconds")
    except (OverflowError, ValueError, OSError):
        return str(value)


def _hide_from_clean(
    history_file: str | Path,
    finding: Finding,
    config: Config,
    proc_root: str | Path,
) -> float | str | None:
    """Return the saved expiry, a save error, or None when hiding is disabled."""
    if config.ignore_for_hours == 0:
        print("not hidden (ignore_for_hours = 0)")
        return None
    # A duration in seconds always saves a timestamp, never a boot-id entry.
    return _record_hide(
        history_file, finding.ignore_key, config.ignore_for_hours * 3600,
        read_boot_id(proc_root), on_wait=_print_stop_wait,
    )


def _load_ignored_for_edit(path: Path, *, keep_corrupt: bool) -> dict[str, float | dict[str, str]]:
    protected_paths: set[Path] = set()
    ignored = load_ignored(
        path, keep_corrupt=keep_corrupt, for_update=True, protected_paths=protected_paths,
    )
    if path in protected_paths:
        raise OSError(f"leaving {path} in place because the .corrupt rename failed")
    return ignored


def _record_hide(
    history_file: str | Path,
    key: str,
    hide: float | dict[str, str],
    boot_id: str | None,
    *,
    on_wait: Callable[[], None] | None = None,
) -> float | dict[str, str] | str:
    # Records one suppression under watch.lock and returns the saved value, or a string
    # with the failure reason (either another watch holds the lock or an OSError occurred).
    # hide is a duration in seconds, or a boot-id entry stored as given; a duration's
    # expiry is counted from the write, so a lock wait does not shorten it.
    # With on_wait, a busy lock is waited for instead of refused.
    # Hiding only silences notifications, never stops a process.
    history_path = Path(history_file)
    state_dir = history_path.parent
    ignored_path = state_dir / "ignored.json"
    try:
        with acquire_watch_lock(state_dir, on_wait=on_wait):
            # This write overwrites the file, so keep an unparsable one aside first.
            ignored = _load_ignored_for_edit(ignored_path, keep_corrupt=True)
            now = time.time()
            value = hide if isinstance(hide, dict) else now + hide
            ignored[key] = value
            save_ignored(ignored_path, ignored, now, boot_id)
    except WatchLockBusy as exc:
        return str(exc)
    except OSError as exc:
        return f"cannot save hide: {exc}"
    print(f"hidden from watch until {_format_until(value)}")
    return value


def _hide_key(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> int:
    key = args.hide_key
    if not key or _escape_unprintable(key) != key:
        print(
            f"invalid key: {_escape_unprintable(key)} "
            "(empty or contains control characters)",
            file=sys.stderr,
        )
        return 2
    hide: float | dict[str, str]
    boot_id = read_boot_id(args.proc_root)
    if args.until_reboot:
        if boot_id is None:
            print("no boot id; not hidden", file=sys.stderr)
            return 1
        hide = {"boot_id": boot_id}
    else:
        hours = args.hours
        if hours is None:
            try:
                hours = load_config().ignore_for_hours
            except (ConfigError, OSError) as exc:
                parser.error(str(exc))
            if hours == 0:
                print(
                    "not hidden (ignore_for_hours = 0); pass --hours N or --until-reboot",
                    file=sys.stderr,
                )
                return 1
        hide = hours * 3600
    on_wait = None if args.no_wait else _print_stop_wait
    saved = _record_hide(args.history_file, key, hide, boot_id, on_wait=on_wait)
    if isinstance(saved, str):
        print(_escape_unprintable(saved), file=sys.stderr)
        return 1
    return 0


def _scan_and_detect(
    args: argparse.Namespace,
    config: Config,
    history: list[dict],
) -> tuple[dict[int, Proc], dict[int, Proc], list[Finding], list[dict]]:
    if args.rules is None or "idle-clones" in args.rules:
        first = scan_processes(proc_root=args.proc_root)
        time.sleep(args.interval)
    else:
        first = {}
    others: dict[int, Proc] = {}
    if args.command == "report":
        procs, others = scan_processes(proc_root=args.proc_root, all_users=True)
    else:
        procs = scan_processes(proc_root=args.proc_root)
    boot_id = read_boot_id(args.proc_root)
    findings = detect(
        first,
        procs,
        config,
        read_uptime(args.proc_root),
        clock_ticks(),
        history,
        boot_id=boot_id,
        cgroup_root=args.cgroup_root,
        rules=args.rules,
    )
    return procs, others, findings, same_boot_history(history, boot_id)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return _run(parser, args)
    except ScanError as exc:
        print(f"cannot scan processes: {_escape_unprintable(str(exc))}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        # Ctrl-C ends the line the prompt or scan left open; 130 is the shell's SIGINT status.
        print(file=sys.stderr)
        return 130


def run_cli() -> int:
    try:
        try:
            return main()
        finally:
            if sys.stdout is not None:
                sys.stdout.flush()
    except BrokenPipeError:
        # Give the interpreter's shutdown flush a writable destination.
        with open(os.devnull, "wb") as devnull:
            os.dup2(devnull.fileno(), sys.stdout.fileno())
        return 141  # Shell status for SIGPIPE.


def _run(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "completion":
        print(render_completion(parser, args.shell), end="")
        return 0

    if args.command == "check":
        notify = getattr(args, "notify", False)
        if getattr(args, "proc_root", "/proc") == "/proc":
            return _check_setup(notify=notify)
        return _check_setup(proc_root=args.proc_root, notify=notify)

    if args.command == "ignored":
        if args.hide_key is None and (args.hours is not None or args.until_reboot):
            parser.error("--hours and --until-reboot need --hide-key")
        clearing = args.clear or args.clear_key is not None
        if args.no_wait and not clearing and args.hide_key is None:
            parser.error("--no-wait needs --hide-key, --clear or --clear-key")
        if args.history_file is None:
            args.history_file = default_history_path()
        history_path = Path(args.history_file)
        state_dir = history_path.parent
        ignored_path = state_dir / "ignored.json"
        if (clearing or args.hide_key is not None) and not _check_state_paths(history_path):
            return 2
        if args.hide_key is not None:
            return _hide_key(parser, args)
        if clearing:
            try:
                on_wait = None if args.no_wait else _print_stop_wait
                with acquire_watch_lock(state_dir, on_wait=on_wait):
                    ignored = _load_ignored_for_edit(ignored_path, keep_corrupt=args.clear)
                    if args.clear:
                        save_ignored(ignored_path, {}, 0.0)
                        return 0
                    # Accept the escaped key printed by the listing when it uniquely matches.
                    key = args.clear_key
                    if key not in ignored:
                        matches = [k for k in ignored if _escape_unprintable(k) == key]
                        if len(matches) == 1:
                            key = matches[0]
                        else:
                            print(
                                f"no such suppression: {_escape_unprintable(key)}",
                                file=sys.stderr,
                            )
                            return 1
                    ignored.pop(key)
                    save_ignored(
                        ignored_path,
                        ignored,
                        time.time(),
                        read_boot_id(args.proc_root),
                    )
                return 0
            except WatchLockBusy as exc:
                print(_escape_unprintable(str(exc)), file=sys.stderr)
                return 1
            except OSError as exc:
                print(f"cannot update ignored.json: {_escape_unprintable(str(exc))}", file=sys.stderr)
                return 1

        try:
            ignored = read_ignored(ignored_path)
        except (OSError, ValueError) as exc:
            error = f"cannot read ignored {ignored_path}: {exc}"
            print(_escape_unprintable(error), file=sys.stderr)
            return 1
        now = time.time()
        boot_id = read_boot_id(args.proc_root)
        lines: list[str] = []
        for key, value in ignored.items():
            if not _active(value, now, boot_id):
                continue
            lines.append(f"{_escape_unprintable(key)}  until {_format_until(value)}")
        if not lines:
            print("Suppressed findings: none")
            return 0
        for line in lines:
            print(line)
        return 0

    if args.command in ("report", "clean", "watch"):
        # As root the scan would offer system services as findings; report stays allowed.
        if args.command in ("clean", "watch") and 0 in (os.getuid(), os.geteuid()):
            print(
                f"{args.command} stops your own processes; run it as your user, not root",
                file=sys.stderr,
            )
            return 2
        if args.command == "clean" and not sys.stdin.isatty():
            print(
                "clean needs an interactive terminal; ramcleaner watch sends notifications",
                file=sys.stderr,
            )
            return 2
        if args.history_file is None:
            args.history_file = default_history_path()
        if args.command == "clean" and not _check_state_paths(Path(args.history_file)):
            return 2
        try:
            config = load_config()
        except (ConfigError, OSError) as exc:
            # A broken config stops every watch finding; tell the desktop on service runs.
            if args.command == "watch" and not args.record_only and _journal_prefix(3):
                NotifySend().inform(
                    "ramCleaner watch cannot run",
                    f"config.toml error: {_escape_unprintable(str(exc))}. "
                    "Fix the file, then run ramcleaner check.",
                )
            parser.error(str(exc))

        if args.command == "watch":
            with _raise_on_sigterm():
                return run_watch(
                    args,
                    config,
                    notifier=None if args.record_only else NotifySend(dialog=config.dialog),
                )

        snapshot = read_history_snapshot(args.history_file)
        snapshot.handle_error(args.history_file)
        procs, others, findings, history = _scan_and_detect(args, config, snapshot.entries)
        now = time.time()
        recent = sum(
            1
            for entry in history
            if now - config.history_hours * 3600 <= entry["time"] <= now
        )
        note = (
            f"Note: {recent} of {GROWTH_MIN_RECORDED_SCANS} watch scans "
            f"in the last {config.history_hours} h; "
            f"growth checks need {GROWTH_MIN_RECORDED_SCANS} and zombie checks need 1, "
            "recorded by the ramcleaner-watch timer"
            if recent < GROWTH_MIN_RECORDED_SCANS
            else None
        )

        if args.command == "report":
            owner_patterns = tuple(pattern.casefold() for pattern in args.owners or ())
            usages: list[OwnerUsage] = []
            if args.top > 0:
                usages = group_by_owner(
                    procs,
                    cgroup_root=args.cgroup_root,
                    foreign_cgroups={p.cgroup for p in others.values()},
                )
                if owner_patterns:
                    usages = [
                        usage
                        for usage in usages
                        if _matches_owner(owner_patterns, usage.owner.label, usage.cgroup)
                    ]
                usages.sort(key=_OWNER_SORT_KEYS[args.sort])
                usages = usages[:args.top]
            other_groups = other_user_groups(others, config.other_users_min_mb)
            if owner_patterns:
                other_groups = [
                    group
                    for group in other_groups
                    if _matches_owner(owner_patterns, group.label, group.owner_cg)
                ]
                findings = _filter_findings_by_owner(findings, owner_patterns)
            state_error = snapshot.error is not None and (
                args.rules is None
                or "zombie" in args.rules
                or "growth" in args.rules
                or args.changes
            )
            ignored_path = Path(args.history_file).parent / "ignored.json"
            if args.exit_findings and findings:
                try:
                    ignored = read_ignored(ignored_path)
                except (OSError, ValueError) as exc:
                    error = f"Warning: cannot read ignored {ignored_path}: {exc}"
                    print(_escape_unprintable(error), file=sys.stderr)
                    ignored = {}
                    state_error = True
            else:
                ignored = load_ignored(ignored_path) if findings or other_groups else {}
            boot_id = (
                read_boot_id(args.proc_root)
                if ignored or (args.changes and args.top > 0)
                else None
            )
            changes: list[ProcessChange] | None = None
            if args.changes:
                if args.top > 0:
                    changes = memory_changes(
                        procs,
                        config,
                        snapshot.entries,
                        now,
                        boot_id=boot_id,
                    )
                    if owner_patterns:
                        changes = [
                            change
                            for change in changes
                            if _matches_owner(owner_patterns, change.owner_label, change.cgroup)
                        ]
                    changes = changes[:args.top]
                else:
                    changes = []
            unsuppressed = sum(
                1
                for finding in findings
                if _active_hidden_until(ignored, finding.ignore_key, now, boot_id) is None
            )
            if args.json:
                payload = _report_json_payload(
                    usages,
                    other_groups,
                    findings,
                    ignored,
                    config,
                    now=now,
                    boot_id=boot_id,
                    recent_scans=recent,
                    changes=changes,
                )
                print(json.dumps(payload, indent=2))
            else:
                print("RAM = anonymous memory, page cache excluded")
                for usage in usages:
                    print(_format_row(usage))
                    if owner_patterns:
                        _print_owner_procs(usage)
                if other_groups:
                    print("Other users (information only):")
                    for group in other_groups:
                        print(f"{group.names}  {group.label}  {format_size(group.total_kb)}")
                        key = f"other-user:{group.owner_cg}"
                        hidden = ignored.get(key)
                        if hidden is not None and _active(hidden, now, boot_id):
                            print(f"  hidden by watch until {_format_until(hidden)}")
                        if args.details:
                            print(f"  key: {_escape_unprintable(key)}")
                if changes is not None:
                    heading = f"Changes (last {config.history_hours} h):"
                    print(heading if changes else f"{heading} none")
                    for change in changes:
                        print(_format_change(change, now))
                print("Findings:" if findings else "Findings: none")
                for finding in findings:
                    print(_format_terminal_finding(finding))
                    hidden = ignored.get(finding.ignore_key)
                    if hidden is not None and _active(hidden, now, boot_id):
                        print(f"  hidden by watch until {_format_until(hidden)}")
                    if args.details:
                        _print_finding_procs(finding, config)
                    if args.growth_history and finding.rule == "growth":
                        _print_growth_samples(finding)
                if note:
                    print(note, file=sys.stderr)
            if args.exit_findings and state_error:
                return 1
            return 3 if args.exit_findings and unsuppressed > 0 else 0

        findings = _filter_findings_by_owner(findings, args.owners or ())
        ignored = {}
        if args.skip_hidden and findings:
            ignored_path = Path(args.history_file).parent / "ignored.json"
            try:
                ignored = read_ignored(ignored_path)
            except (OSError, ValueError) as exc:
                error = f"cannot read ignored {ignored_path}: {exc}"
                print(_escape_unprintable(error), file=sys.stderr)
                return 1
        boot_id = read_boot_id(args.proc_root) if ignored else None
        exit_code = 0
        prompted = False
        for finding in findings:
            pids = ", ".join(str(pid) for pid in finding.pids)
            print(f"{_format_terminal_finding(finding)}  PIDs: {pids}")
            hidden = ignored.get(finding.ignore_key)
            if hidden is not None and _active(hidden, time.time(), boot_id):
                print(f"  hidden by watch until {_format_until(hidden)}; skipped")
                continue
            prompted = True
            # A stop of the unit's main process takes these down too; name them before any approval.
            _print_unit_peers(finding)
            preview = stop_rule_preview(finding, config)
            if preview:
                print(preview)
            while True:
                try:
                    answer = input("Stop it? [y/N/d/h/?] ")
                except EOFError:
                    answer = ""
                choice = answer.strip().lower()
                if choice in ("?", "help"):
                    if config.ignore_for_hours == 0:
                        print(
                            "y stop it, N skip (default), d show processes, "
                            "h hide unavailable (ignore_for_hours = 0)"
                        )
                    else:
                        print(
                            "y stop it, N skip (default), d show processes, "
                            f"h hide from watch for {config.ignore_for_hours} h"
                        )
                    continue
                if choice in ("d", "details"):
                    _print_finding_procs(finding, config, force=args.force)
                    if finding.rule == "growth":
                        _print_growth_samples(finding)
                    continue
                if choice in ("h", "hide"):
                    outcome = _hide_from_clean(
                        args.history_file,
                        finding,
                        config,
                        args.proc_root,
                    )
                    if isinstance(outcome, str):
                        print(f"{_escape_unprintable(outcome)}; not hidden")
                        exit_code = 1
                    elif args.skip_hidden and outcome is not None:
                        ignored[finding.ignore_key] = outcome
                    break
                if choice in ("y", "yes"):
                    result = run_approved_stop(
                        stop_finding,
                        finding,
                        config,
                        proc_root=args.proc_root,
                        cgroup_root=args.cgroup_root,
                        force=args.force,
                        on_wait=_print_stop_wait,
                    )
                    print(format_stop_result(result, finding))
                    if result.method.startswith("rule") and result.still_alive:
                        # A stop rule never signals; offer SIGTERM so a rerun need not hit it again.
                        try:
                            # Under --force the follow-up escalates to SIGKILL; the prompt says so.
                            signals = (
                                f"SIGTERM, then SIGKILL after {config.term_timeout} s,"
                                if args.force
                                else "SIGTERM"
                            )
                            follow_up = input(
                                f"Send {signals} to the {len(result.still_alive)} "
                                "still running? [y/N] "
                            )
                        except EOFError:
                            follow_up = ""
                        if follow_up.strip().lower() in ("y", "yes"):
                            if result.errors:
                                # The follow-up only retries the rule's confirmed survivors.
                                exit_code = 1
                            result = run_approved_stop(
                                stop_finding,
                                dataclasses.replace(finding, pids=result.still_alive),
                                config,
                                proc_root=args.proc_root,
                                cgroup_root=args.cgroup_root,
                                force=args.force,
                                use_stop_rules=False,
                                nudge_zombie_parent=False,
                                on_wait=_print_stop_wait,
                            )
                            print(format_stop_result(result, finding))
                    next_step = stop_next_step(result, force=args.force, offers_follow_up=True)
                    if next_step is not None:
                        print(next_step)
                    if result.still_alive or result.errors:
                        exit_code = 1
                break
        if not prompted:
            print("Findings: none")
        if note:
            print(note, file=sys.stderr)
        return exit_code

    return 0
