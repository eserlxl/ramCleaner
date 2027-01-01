# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import pairwise
from pathlib import Path

from ramcleaner.config import Config
from ramcleaner.owner import _escape_unprintable, resolve_owner
from ramcleaner.procscan import Proc, oomd_spared

GROWTH_MIN_RECORDED_SCANS = 4


@dataclass(frozen=True)
class Finding:
    key: str
    rule: str
    owner_label: str
    pids: tuple[int, ...]
    rss_kb: int
    swap_kb: int
    reason: str
    procs: tuple[Proc, ...] = ()
    samples: tuple[tuple[float, int], ...] = ()
    # Hide decisions are stored under this key; empty means the finding key.
    job: str = ""
    zombies: tuple[tuple[int, int], ...] = ()
    # (service name or terminal tab cgroup, pid, comm) for display only.
    unit_peers: tuple[tuple[str, int, str], ...] = ()

    @property
    def ignore_key(self) -> str:
        return self.job or self.key


@dataclass(frozen=True)
class ProcessChange:
    proc: Proc
    owner_label: str
    cgroup: str
    start_kb: int
    current_kb: int
    delta_kb: int
    first_time: float
    scans: int


_PROTECTED_COMMS = frozenset({
    "systemd", "kwin_wayland", "kwin_x11", "Xwayland", "Xorg", "plasmashell", "ksmserver",
    "gnome-shell", "gnome-session-b", "cinnamon", "cinnamon-sessio", "xfwm4",
    "xfce4-session", "marco", "mate-session", "lxqt-session", "sway", "Hyprland",
    "cosmic-comp", "cosmic-session", "gala",
    "dbus-daemon", "dbus-broker", "dbus-broker-lau",
})
_BROWSER_CHILD_TYPES = frozenset({
    "renderer", "gpu-process", "utility", "zygote", "crashpad-handler", "broker", "ppapi",
})


def is_protected(
    proc: Proc,
    config: Config,
    spared: Callable[[str], bool] = lambda _: False,
) -> bool:
    return (
        proc.pid in (1, os.getpid(), os.getppid())
        or proc.innermost_pid == 1
        or proc.comm in _PROTECTED_COMMS
        or proc.comm in config.protected
        or any(proc.cmdline[:len(prefix)] == prefix for prefix in config.protected_commands)
        or spared(proc.cgroup)
    )


def _command(proc: Proc, *, lossless: bool = False) -> tuple[str, ...]:
    argv = proc.cmdline
    if lossless and proc.cmdline_bytes and any("\ufffd" in arg for arg in argv):
        # Tuple repr escapes undecodable bytes in keys and preserves a literal U+FFFD.
        argv = tuple(arg.decode("utf-8", errors="surrogateescape") for arg in proc.cmdline_bytes)
    if argv and argv[0].strip():
        return argv
    return (proc.comm, *argv[1:])


def _may_run_relative_script(command: tuple[str, ...]) -> bool:
    if not any(command[1:]) and any(char.isspace() for char in command[0]):
        command = tuple(command[0].split()) or command  # npm and npx rewrite argv into one string.
    # Different projects' .venv/bin/python links can point to the same interpreter.
    if "/" in command[0] and not os.path.isabs(command[0]):
        return True
    args = iter(command[1:])
    executable = os.path.basename(command[0])
    if re.fullmatch(r"(python|pypy)[0-9.]*t?", executable):
        for arg in args:
            if arg == "--":
                arg = next(args, "-")
            elif arg.startswith("--"):
                if arg == "--check-hash-based-pycs":
                    next(args, None)
                continue
            elif arg.startswith("-") and arg != "-":
                # Short switches can be combined. W and X consume an option value.
                for index, switch in enumerate(arg[1:], start=1):
                    if switch in ("c", "m"):
                        return True  # Both modes can import from the working directory.
                    if switch in ("W", "X"):
                        if index == len(arg) - 1:
                            next(args, None)
                        break
                continue
            return arg != "-" and not os.path.isabs(arg)
        return False

    # With an unknown option grammar, any relative operand could name a script.
    for arg in args:
        if arg == "--":
            return any(operand and not os.path.isabs(operand) for operand in args)
        if arg.startswith("-"):
            # An attached ./ path, as in -r./boot or --config=./app.toml, or perl's -Ilib.
            if re.search(r"(?<![/.])\.{1,2}/", arg) or re.match(r"-I[^/]", arg):
                return True
            if executable not in ("node", "nodejs"):
                continue
            option, sep, value = arg.partition("=")
            if option in ("--import", "--loader", "--experimental-loader"):
                arg = value if sep else next(args, "")
                if arg.startswith("file:///"):
                    continue
            elif option in ("--require", "--eval", "--print") and sep:
                arg = value
            else:
                continue
        if arg and not os.path.isabs(arg):
            return True
    return False


def command_key(proc: Proc) -> tuple[str, str]:
    if not proc.cmdline or not proc.cmdline[0].strip():
        executable = proc.comm
    elif not any(proc.cmdline[1:]) and any(char.isspace() for char in proc.cmdline[0]):
        # Chromium, sshd and others rewrite argv into one space-joined string.
        return proc.comm, ""
    else:
        executable = os.path.basename(proc.cmdline[0])
        if not executable or any(char.isspace() for char in executable):
            return proc.comm, ""
    if any(char.isspace() for char in executable):
        return proc.comm, ""
    argument = next(
        (arg for arg in proc.cmdline[1:] if arg and not arg.startswith("-")),
        "",
    )
    return executable, argument


def job_key(rule: str, proc: Proc) -> str:
    # A restarted job gets a new pid and cgroup scope, but a hide must still cover it.
    command = _command(proc, lossless=True)
    return f"{rule}:{(command[0], command[1:])}"


def command_label(executable: str, argument: str) -> str:
    name = os.path.basename(argument)
    if name and len(name) <= 40 and not any(char.isspace() for char in name):
        return f"{executable} {name}"
    return executable


def format_age(seconds: float) -> str:
    if seconds < 60:
        return "under 1 min"
    if seconds < 3600:
        return f"{int(seconds // 60)} min"
    if seconds < 48 * 3600:
        return f"{int(seconds // 3600)} h"
    return f"{int(seconds // 86400)} d"


def format_size(kb: int) -> str:
    if kb < 1024:
        return f"{kb} KiB"
    if kb < 1024**2:
        return f"{kb // 1024} MiB"
    return f"{kb / 1024**2:.1f} GiB"


def _is_browser_child(proc: Proc) -> bool:
    # Chromium and Electron (--type=) and Firefox (-contentproc) run one content process per
    # background tab or window; they look like clones, but stopping one closes a tab.
    arguments: Sequence[str] = proc.cmdline[1:]
    # Rewritten argv can leave empty NUL-padding arguments after the joined string.
    if proc.cmdline and not any(arguments):
        arguments = proc.cmdline[0].split()[1:]
    return any(
        (arg.startswith("--type=") and arg[7:] in _BROWSER_CHILD_TYPES)
        or arg == "-contentproc"
        for arg in arguments
    )


def same_boot_history(history: list[dict], boot_id: str | None) -> list[dict]:
    # PIDs and start ticks can repeat across boots.
    if boot_id is None:
        return []
    return [entry for entry in history if entry.get("boot_id") == boot_id]


def _command_limit(
    limits: tuple[tuple[tuple[str, ...], int], ...],
    command: tuple[str, ...],
    default: int,
) -> int:
    """Return the limit of the first prefix in limits that command starts with."""
    return next(
        (limit for prefix, limit in limits if command[:len(prefix)] == prefix),
        default,
    )


def remained_idle(previous: Proc, current: Proc) -> bool:
    return (
        previous.cpu_ticks == current.cpu_ticks
        and previous.child_cpu_ticks == current.child_cpu_ticks
        and previous.state in ("S", "I")
        and current.state in ("S", "I")
    )


def is_growing(proc: Proc, samples: Sequence[tuple[float, int]], config: Config) -> bool:
    """Use the process's current RSS + swap as the next size after the supplied samples."""
    if len(samples) < GROWTH_MIN_RECORDED_SCANS:
        return False
    sizes = [size for _, size in samples]
    sizes.append(proc.rss_kb + proc.swap_kb)
    min_growth_mb = _command_limit(config.growth_limits, _command(proc), config.min_growth_mb)
    return (
        # A single fresh sample can be a transient spike.
        min(sizes[-2], sizes[-1]) - sizes[0] >= max(min_growth_mb * 1024, 1)
        and all(after * 100 >= before * 99 for before, after in pairwise(sizes))
        and not _is_browser_child(proc)
    )


def detect(
    first: dict[int, Proc],
    second: dict[int, Proc],
    config: Config,
    uptime_s: float,
    clk_tck: int,
    history: list[dict],
    now: float | None = None,
    boot_id: str | None = None,
    cgroup_root: str | Path = "/sys/fs/cgroup",
    rules: Collection[str] | None = None,
) -> list[Finding]:
    spared_cache: dict[str, bool] = {}

    def spared(cgroup: str) -> bool:
        result = spared_cache.get(cgroup)
        if result is None:
            result = oomd_spared(cgroup_root, cgroup)
            spared_cache[cgroup] = result
        return result

    eligible = {
        pid: proc for pid, proc in second.items()
        if not is_protected(proc, config, spared=spared)
    }
    findings: list[Finding] = []
    if rules is None or "idle-clones" in rules:
        findings.extend(_idle_clone_findings(first, second, eligible, config, uptime_s, clk_tck))
    check_zombies = rules is None or "zombie" in rules
    check_growth = rules is None or "growth" in rules
    if check_zombies or check_growth:
        if now is None:
            now = time.time()
        usable = same_boot_history(history, boot_id)
        if check_zombies:
            findings.extend(_zombie_findings(eligible, usable, now, boot_id))
        if check_growth:
            findings.extend(_growth_findings(eligible, config, usable, now, boot_id))
    findings = _with_unit_peers(findings, second)
    return sorted(findings, key=lambda finding: -(finding.rss_kb + finding.swap_kb))


def _service_cgroups(cgroup: str) -> Iterator[str]:
    """Enclosing services, innermost first, excluding the user manager."""
    while cgroup:
        parent, _, unit = cgroup.rpartition("/")
        if unit.endswith(".service") and not re.fullmatch(r"user@[0-9]+\.service", unit):
            yield cgroup
        cgroup = parent


def unit_peer_lines(finding: Finding, *, compact: bool = False) -> Iterator[str]:
    # A terminal's tabs share one warning, even when each has many subgroups.
    groups: dict[str | None, list[tuple[int, str]]] = {}
    tabs = set()
    for unit, pid, comm in finding.unit_peers:
        is_tab = unit.endswith(".scope")
        if is_tab:
            tabs.add(unit)
        groups.setdefault(None if is_tab else unit, []).append((pid, comm))

    for service, peers in groups.items():
        if service is None:
            _, app = resolve_owner(finding.procs[0].cgroup)
            where = f"{len(tabs)} {'tab' if len(tabs) == 1 else 'tabs'} of {os.path.basename(app)}"
        else:
            where = service
        if compact or len(finding.unit_peers) > 10:
            noun = "process" if len(peers) == 1 else "processes"
            line = f"+{len(peers)} other {noun} in {where}"
        else:
            listed = ", ".join(f"{pid} {comm}" for pid, comm in peers)
            line = f"also in {where}: {listed}"
        if service is None:
            line += " (closing the terminal closes its tabs)"
        elif not compact:
            line += " (if a stopped process is the unit's main process, systemd stops these too)"
        yield _escape_unprintable(line)


def _with_unit_peers(findings: list[Finding], procs: Mapping[int, Proc]) -> list[Finding]:
    if not findings:
        return findings
    by_service: dict[tuple[str, int], list[Proc]] = {}
    by_app: dict[tuple[str, int], list[tuple[str, Proc]]] = {}
    for proc in procs.values():
        if proc.state in ("X", "x") or (proc.state == "Z" and proc.threads <= 1):
            continue
        # A service's cleanup reaches even descendants with their own unit.
        for service in _service_cgroups(proc.cgroup):
            by_service.setdefault((service, proc.uid), []).append(proc)
        # An application or service with its own cgroup can still be inside a terminal tab.
        owner, owner_cg = resolve_owner(proc.cgroup)
        while owner_cg != "/":
            parent, parent_cg = resolve_owner(os.path.dirname(owner_cg))
            if owner.tab is not None:
                by_app.setdefault((parent_cg, proc.uid), []).append((owner_cg, proc))
            owner, owner_cg = parent, parent_cg

    result = []
    for finding in findings:
        services = {
            (service, proc.uid) for proc in finding.procs
            if (service := next(_service_cgroups(proc.cgroup), None))
        }
        peers = {
            peer.pid: (os.path.basename(service), peer.pid, peer.comm)
            for service, uid in sorted(services)
            for peer in by_service.get((service, uid), ())
        }
        # All targets in a finding share an owner. Prefer the tab explanation when
        # a terminal is itself a service, counting each peer only once.
        if finding.procs:
            target = finding.procs[0]
            owner, app = resolve_owner(target.cgroup)
            if owner.app is not None and owner.tab is None:
                for tab, peer in by_app.get((app, target.uid), ()):
                    peers[peer.pid] = (tab, peer.pid, peer.comm)
        for pid in finding.pids:
            peers.pop(pid, None)
        if peers:
            finding = replace(finding, unit_peers=tuple(peers[pid] for pid in sorted(peers)))
        result.append(finding)
    return result


def _idle_clone_findings(
    first: dict[int, Proc],
    second: dict[int, Proc],
    eligible: dict[int, Proc],
    config: Config,
    uptime_s: float,
    clk_tck: int,
) -> Iterator[Finding]:
    def is_dead(proc: Proc) -> bool:
        # A zombie leader can still have other threads doing work.
        return proc.state in ("X", "x") or (proc.state == "Z" and proc.threads <= 1)

    clone_parents = set()
    stable_contexts: dict[int, tuple[str, int]] = {}
    active_pids = set()
    candidates = []
    for proc in second.values():
        if is_dead(proc):
            continue
        _, owner_cgroup = resolve_owner(proc.cgroup)
        previous = first.get(proc.pid)
        if (
            previous is not None
            and not is_dead(previous)
            and previous.start_ticks == proc.start_ticks
            and previous.ppid == proc.ppid
            and previous.tty_nr == proc.tty_nr
            and (
                previous.cgroup == proc.cgroup
                or resolve_owner(previous.cgroup)[1] == owner_cgroup
            )
        ):
            stable_contexts[proc.pid] = owner_cgroup, proc.tty_nr
            if (
                proc.cpu_ticks > previous.cpu_ticks
                or proc.child_cpu_ticks > previous.child_cpu_ticks
                or previous.state == "D"
                or proc.state == "D"
            ):
                active_pids.add(proc.pid)

        if proc.exe_id is None:
            continue
        command = _command(proc, lossless=True)
        cwd_id = None
        if _may_run_relative_script(command):
            cwd_id = proc.cwd_id
            if cwd_id is None:
                continue
        group = owner_cgroup, command, proc.tty_nr
        identity = proc.exe_id, cwd_id
        # Even a busy or newly forked worker identifies its matching parent as a supervisor.
        clone_parents.add((proc.ppid, group, identity))

        if (
            proc.pid in eligible
            and previous is not None
            and previous.start_ticks == proc.start_ticks
            and previous.exe_id == proc.exe_id
            and previous.tty_nr == proc.tty_nr
            and (cwd_id is None or cwd_id == previous.cwd_id)
            and remained_idle(previous, proc)
            and uptime_s - proc.start_ticks / clk_tck > config.min_age_hours * 3600
            and not _is_browser_child(proc)
        ):
            candidates.append((proc, group, identity))

    # A sleeping build driver can pass its compiler's activity up to a waiting helper.
    pending = list(active_pids)
    while pending:
        pid = pending.pop()
        parent_pid = second[pid].ppid
        if (
            parent_pid not in active_pids
            and stable_contexts.get(parent_pid) == stable_contexts[pid]
        ):
            active_pids.add(parent_pid)
            pending.append(parent_pid)

    clones: dict[tuple[str, tuple[str, ...], int], dict[tuple[str, str | None], list[Proc]]] = {}
    for proc, group, identity in candidates:
        if proc.pid in active_pids or (proc.pid, group, identity) in clone_parents:
            continue
        contexts = clones.setdefault(group, {})
        contexts.setdefault(identity, []).append(proc)

    for (owner_cgroup, command, tty_nr), contexts in clones.items():
        for identity, members in contexts.items():
            min_group_mb = _command_limit(
                config.idle_group_limits, _command(members[0]), config.min_group_mb,
            )
            rss = sum(proc.rss_kb for proc in members)
            swap = sum(proc.swap_kb for proc in members)
            if len(members) < config.min_clones or rss + swap < min_group_mb * 1024:
                continue
            owner, _ = resolve_owner(owner_cgroup)
            key = f"idle-clones:{owner_cgroup}:{(command[0], command[1:])}"
            if tty_nr:
                key += f":tty={tty_nr}"
            # Distinguish different executables or working directories on the same terminal.
            if len(contexts) > 1:
                key += f":{identity}"
            ordered = tuple(sorted(members, key=lambda proc: proc.pid))
            # The youngest member has the greatest start_ticks (counted from boot).
            age_s = uptime_s - max(proc.start_ticks for proc in members) / clk_tck
            yield Finding(
                key=key,
                rule="idle-clones",
                owner_label=owner.label,
                pids=tuple(proc.pid for proc in ordered),
                rss_kb=rss,
                swap_kb=swap,
                reason=f"{len(members)} idle copies of "
                       f"{_escape_unprintable(command_label(*command_key(ordered[0])))}, "
                       f"running for {'' if age_s < 60 else 'at least '}{format_age(age_s)}",
                procs=ordered,
                job=job_key("idle-clones", ordered[0]),
            )


def _zombie_findings(
    eligible: dict[int, Proc],
    history: list[dict],
    now: float,
    boot_id: str | None,
) -> Iterator[Finding]:
    # A stamp ahead of now (the clock stepped back) must not hide the latest real scan.
    comparable = [entry for entry in history if entry["time"] <= now]
    latest = max(reversed(comparable), key=lambda entry: entry["time"], default={})
    previous_parents = latest.get("zombie_parents", {})
    previous_exe_ids = latest.get("exe_ids", {})
    zombies: dict[int, list[tuple[int, int]]] = {}
    for proc in eligible.values():
        if proc.state != "Z" or proc.threads > 1:
            continue
        parent = eligible.get(proc.ppid)
        # A stopped or traced parent cannot reap until it is resumed.
        if parent is None or parent.state in ("Z", "X", "x", "T", "t"):
            continue
        child_identity = f"{proc.pid}:{proc.start_ticks}"
        parent_identity = f"{parent.pid}:{parent.start_ticks}"
        if previous_parents.get(child_identity) != parent_identity:
            continue
        previous_exe_id = previous_exe_ids.get(parent_identity)
        # A "00:" ID is a command hash used when the executable file is unreadable.
        if (
            previous_exe_id is not None and parent.exe_id is not None
            and previous_exe_id != parent.exe_id
            and not (previous_exe_id.startswith("00:") or parent.exe_id.startswith("00:"))
        ):
            continue
        zombies.setdefault(parent.pid, []).append((proc.pid, proc.start_ticks))
    for parent_pid, children in zombies.items():
        parent = eligible[parent_pid]
        owner, _ = resolve_owner(parent.cgroup)
        ordered_children = tuple(sorted(children))
        # The key identifies the finding within one run.
        yield Finding(
            key=f"zombie:{boot_id}:{parent.pid}:{parent.start_ticks}",
            rule="zombie",
            owner_label=owner.label,
            pids=(parent.pid,),
            rss_kb=parent.rss_kb,
            swap_kb=parent.swap_kb,
            reason=f"Parent {parent.pid} ({_escape_unprintable(parent.comm)}) "
                   f"does not reap {'zombie' if len(ordered_children) == 1 else 'zombies'} "
                   + ", ".join(str(pid) for pid, _ in ordered_children),
            procs=(parent,),
            job=job_key("zombie", parent),
            zombies=ordered_children,
        )


def _recent_history(history: list[dict], config: Config, now: float) -> list[dict]:
    cutoff = now - config.history_hours * 3600
    return sorted(
        (entry for entry in history if cutoff <= entry["time"] <= now),
        key=lambda entry: entry["time"],
    )


def _recorded_samples(proc: Proc, recent: Sequence[dict]) -> list[tuple[float, int]]:
    if proc.exe_id is None:
        return []
    identity = f"{proc.pid}:{proc.start_ticks}"
    stack_id = proc.stack_id
    recorded: list[tuple[float, int]] = []
    for entry in reversed(recent):
        if identity not in entry["procs"]:
            continue
        if entry.get("exe_ids", {}).get(identity) != proc.exe_id:
            break
        # An exec can reuse the interpreter. Compare the newest known stack across gaps.
        previous_stack = entry.get("stack_ids", {}).get(identity)
        if stack_id is None:
            stack_id = previous_stack
        elif previous_stack is not None and previous_stack != stack_id:
            break
        recorded.append((entry["time"], entry["procs"][identity]))
    recorded.reverse()
    return recorded


def _growth_findings(
    eligible: dict[int, Proc],
    config: Config,
    history: list[dict],
    now: float,
    boot_id: str | None,
) -> Iterator[Finding]:
    recent = _recent_history(history, config, now)
    for proc in eligible.values():
        recorded = _recorded_samples(proc, recent)
        if is_growing(proc, recorded, config):
            live_kb = proc.rss_kb + proc.swap_kb
            owner, _ = resolve_owner(proc.cgroup)
            yield Finding(
                key=f"growth:{boot_id}:{proc.pid}:{proc.start_ticks}",
                rule="growth",
                owner_label=owner.label,
                pids=(proc.pid,),
                rss_kb=proc.rss_kb,
                swap_kb=proc.swap_kb,
                reason=f"RSS + swap grew by {format_size(live_kb - recorded[0][1])} "
                       f"across {len(recorded) + 1} scans in {format_age(now - recorded[0][0])}",
                procs=(proc,),
                samples=(*recorded, (now, live_kb)),
                job=job_key("growth", proc),
            )


def memory_changes(
    procs: Mapping[int, Proc],
    config: Config,
    history: list[dict],
    now: float | None = None,
    boot_id: str | None = None,
) -> list[ProcessChange]:
    if now is None:
        now = time.time()
    recent = _recent_history(same_boot_history(history, boot_id), config, now)
    if not recent:
        return []
    changes: list[ProcessChange] = []
    for proc in procs.values():
        recorded = _recorded_samples(proc, recent)
        if not recorded:
            continue
        start_kb = recorded[0][1]
        current_kb = proc.rss_kb + proc.swap_kb
        delta_kb = current_kb - start_kb
        if delta_kb <= 0:
            continue
        owner, owner_cg = resolve_owner(proc.cgroup)
        changes.append(
            ProcessChange(
                proc=proc,
                owner_label=owner.label,
                cgroup=owner_cg,
                start_kb=start_kb,
                current_kb=current_kb,
                delta_kb=delta_kb,
                first_time=recorded[0][0],
                scans=len(recorded) + 1,
            )
        )
    changes.sort(key=lambda change: (-change.delta_kb, -change.current_kb, change.proc.pid))
    return changes
