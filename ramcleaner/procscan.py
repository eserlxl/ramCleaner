# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import errno
import hashlib
import math
import os
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

_OOMD_SPARED_XATTRS = ("user.oomd_omit", "user.oomd_avoid")
_UNKNOWN_CGROUP = ""


class ScanError(OSError):
    """A required procfs input could not be read or parsed."""


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    state: str
    comm: str
    cmdline: tuple[str, ...]
    uid: int
    rss_kb: int
    swap_kb: int
    cpu_ticks: int
    start_ticks: int
    cgroup: str
    threads: int = 1
    exe_id: str | None = None
    cwd_id: str | None = None
    cmdline_bytes: tuple[bytes, ...] | None = None
    innermost_pid: int | None = None
    tty_nr: int = 0
    child_cpu_ticks: int = 0  # cutime + cstime for reaped children
    stack_id: str | None = None
    rss_is_anon: bool = False


def _parse_stat(text: str) -> tuple[int, str, str, int, int, int, int, int]:
    # Stop and reap checks unpack eight fields with start_ticks last.
    return _parse_stat_with_stack(text)[:-1]


def _parse_stat_with_stack(text: str) -> tuple[int, str, str, int, int, int, int, int, int]:
    # comm may contain spaces or parentheses, so split on first '(' and last ')'.
    lparen = text.index("(")
    rparen = text.rindex(")")
    pid = int(text[:lparen].strip())
    comm = text[lparen + 1 : rparen]
    rest = text[rparen + 1 :].split()
    state = rest[0]
    ppid = int(rest[1])
    tty_nr = int(rest[4])
    cpu_ticks = int(rest[11]) + int(rest[12])
    child_cpu_ticks = int(rest[13]) + int(rest[14])
    start_ticks = int(rest[19])
    try:
        startstack = int(rest[25])  # Field 28 is zero when access is denied.
    except (IndexError, ValueError):
        startstack = 0
    return pid, comm, state, ppid, tty_nr, cpu_ticks, child_cpu_ticks, start_ticks, startstack


def _stack_id(startstack: int) -> str | None:
    # Keep the stack address itself out of history.
    if startstack <= 0:
        return None
    return hashlib.blake2b(str(startstack).encode("ascii"), digest_size=4).hexdigest()


def _parse_status(text: str) -> tuple[int | None, int, int, bool, int | None, int]:
    uid: int | None = None
    vmrss = "0"
    anon_kb = None
    swap_kb = 0
    innermost_pid = None
    threads = 1
    for line in text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                uid = int(parts[1])
        elif line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                vmrss = parts[1]
        elif line.startswith("RssAnon:"):
            anon_kb = int(line.split()[1])
        elif line.startswith("VmSwap:"):
            parts = line.split()
            if len(parts) >= 2:
                swap_kb = int(parts[1])
        elif line.startswith("NSpid:"):
            innermost_pid = int(line.removeprefix("NSpid:").split()[-1])
        elif line.startswith("Threads:"):
            parts = line.split()
            if len(parts) >= 2:
                threads = int(parts[1])
    rss_kb = int(vmrss) if anon_kb is None else anon_kb
    return uid, rss_kb, swap_kb, anon_kb is not None, innermost_pid, threads


def _parse_cmdline(raw: bytes) -> tuple[tuple[str, ...], tuple[bytes, ...]]:
    parts = raw.split(b"\x00")
    if parts[-1] == b"":
        parts.pop()
    return tuple(part.decode("utf-8", errors="replace") for part in parts), tuple(parts)


def _parse_comm(comm: str) -> tuple[str, bytes]:
    raw = comm.encode("utf-8", errors="surrogateescape")
    # Match text-mode stat reads when displaying the name.
    display = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return display.decode("utf-8", errors="replace"), raw


def _fallback_exe_id(comm: bytes, cmdline: tuple[bytes, ...], state: str) -> str | None:
    argv0 = cmdline[0] if cmdline else b""
    # A dead process can retain its comm after releasing its executable and argv.
    if not argv0 and (not comm or state in ("Z", "X", "x")):
        return None
    digest = hashlib.blake2b(comm + b"\0" + argv0, digest_size=16).digest()
    # History accepts two decimal fields. A device number never has leading zeros.
    return f"00:{int.from_bytes(digest, 'big')}"


def _parse_cgroup(raw: bytes) -> str:
    # Only LF terminates a record. Other whitespace can be part of the pathname.
    for line in raw.split(b"\n"):
        if line.startswith(b"0::"):
            return os.fsdecode(line[3:])
    return _UNKNOWN_CGROUP


def _file_id(name: str | Path, *, dir_fd: int | None = None) -> str | None:
    try:
        info = os.stat(name, dir_fd=dir_fd)
    except OSError:
        return None
    return f"{info.st_dev}:{info.st_ino}"


def scan_processes(
    proc_root: str | Path = "/proc",
    uid: int | None = None,
    all_users: bool = False,
) -> dict[int, Proc] | tuple[dict[int, Proc], dict[int, Proc]]:
    target_uid = os.getuid() if uid is None else uid
    root = Path(proc_root)
    procs: dict[int, Proc] = {}
    others: dict[int, Proc] = {}
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        raise ScanError(exc.errno, exc.strerror or str(exc), str(root)) from exc

    for entry in entries:
        if not entry.name.isdigit():
            continue
        # Pin the PID directory across the ownership check and the remaining reads.
        pid_fd = None
        try:
            pid_fd = os.open(entry, os.O_PATH | os.O_DIRECTORY)
            opener = partial(os.open, dir_fd=pid_fd)
            with open("status", encoding="utf-8", errors="replace", opener=opener) as status:
                real_uid, rss_kb, swap_kb, rss_is_anon, innermost_pid, threads = _parse_status(
                    status.read()
                )
            if real_uid is None or (real_uid != target_uid and not all_users):
                continue

            with open("cgroup", "rb", opener=opener) as cgroup:
                cgroup_path = _parse_cgroup(cgroup.read())
            if real_uid != target_uid:
                # Other users are grouped by owner for memory reporting.
                pid = int(entry.name)
                others[pid] = Proc(
                    pid=pid, uid=real_uid, cgroup=cgroup_path, innermost_pid=innermost_pid,
                    rss_kb=rss_kb, swap_kb=swap_kb, rss_is_anon=rss_is_anon,
                    ppid=0, state="", comm="", cmdline=(), cpu_ticks=0, start_ticks=0,
                )
                continue

            exe_id = _file_id("exe", dir_fd=pid_fd)
            cwd_id = _file_id("cwd", dir_fd=pid_fd)
            with open(
                "stat", encoding="utf-8", errors="surrogateescape", newline="", opener=opener,
            ) as stat:
                (
                    pid, comm, state, ppid, tty_nr, cpu_ticks, child_cpu_ticks,
                    start_ticks, startstack,
                ) = _parse_stat_with_stack(stat.read())
            with open("cmdline", "rb", opener=opener) as cmdline_file:
                cmdline, cmdline_bytes = _parse_cmdline(cmdline_file.read())
        except OSError as exc:
            if exc.errno in (errno.EMFILE, errno.ENFILE):
                path = entry if pid_fd is None else entry / (exc.filename or "")
                raise ScanError(exc.errno, exc.strerror or str(exc), str(path)) from exc
            continue
        except (ValueError, IndexError):
            continue
        finally:
            if pid_fd is not None:
                os.close(pid_fd)

        comm, comm_bytes = _parse_comm(comm)
        if exe_id is None:
            exe_id = _fallback_exe_id(comm_bytes, cmdline_bytes, state)
        procs[pid] = Proc(
            pid=pid,
            ppid=ppid,
            tty_nr=tty_nr,
            state=state,
            comm=comm,
            cmdline=cmdline,
            cmdline_bytes=cmdline_bytes,
            uid=real_uid,
            rss_kb=rss_kb,
            swap_kb=swap_kb,
            rss_is_anon=rss_is_anon,
            cpu_ticks=cpu_ticks,
            child_cpu_ticks=child_cpu_ticks,
            start_ticks=start_ticks,
            cgroup=cgroup_path,
            innermost_pid=innermost_pid,
            threads=threads,
            exe_id=exe_id,
            stack_id=_stack_id(startstack),
            cwd_id=cwd_id,
        )
    return (procs, others) if all_users else procs


def _has_parent_component(cgroup_path: str) -> bool:
    return ".." in cgroup_path.split("/")


def read_cgroup_memory(
    cgroup_root: str | Path,
    cgroup_path: str,
) -> tuple[int, int, int] | None:
    rel = cgroup_path.strip("/")
    if not rel or _has_parent_component(rel):
        return None
    cg_dir = Path(cgroup_root) / rel
    try:
        stats = (cg_dir / "memory.stat").read_text(encoding="utf-8").splitlines()
        anon = next(int(line.split()[1]) for line in stats if line.split()[:1] == ["anon"])
        try:
            swap = int((cg_dir / "memory.swap.current").read_text(encoding="utf-8").strip())
        except FileNotFoundError:
            swap = 0
        try:
            zswap = int((cg_dir / "memory.zswap.current").read_text(encoding="utf-8").strip())
        except FileNotFoundError:
            zswap = 0
    except (OSError, ValueError, IndexError, StopIteration):
        return None
    return anon, swap, zswap


def oomd_spared(
    cgroup_root: str | Path,
    cgroup_path: str,
    getxattr: Callable[[str | Path, str], bytes] | None = None,
    *,
    strict: bool = False,
) -> bool:
    """In strict mode, raise if cgroup protection cannot be verified."""
    if strict and cgroup_path == _UNKNOWN_CGROUP:
        raise ValueError("missing cgroup membership")
    if _has_parent_component(cgroup_path):
        if strict:
            raise ValueError("parent component in cgroup path")
        return False
    # Resolved per call so tests can patch os.getxattr.
    getxattr = os.getxattr if getxattr is None else getxattr
    root = Path(cgroup_root)
    rel = cgroup_path.strip("/")
    cg_dir = root / rel if rel else root
    while True:
        for attr in _OOMD_SPARED_XATTRS:
            try:
                if getxattr(cg_dir, attr).rstrip(b"\x00").strip() == b"1":
                    return True
            except OSError as exc:
                if strict and exc.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise
        if cg_dir == root or cg_dir.parent == cg_dir:
            return False
        cg_dir = cg_dir.parent


def read_boot_id(proc_root: str | Path = "/proc") -> str | None:
    path = Path(proc_root) / "sys/kernel/random/boot_id"
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not token:
        return None
    return token


def read_memory_pressure(proc_root: str | Path = "/proc") -> float | None:
    path = Path(proc_root) / "pressure/memory"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] == "some":
            for token in parts[1:]:
                if token.startswith("avg60="):
                    try:
                        value = float(token[6:])
                    except ValueError:
                        return None
                    return value if 0.0 <= value <= 100.0 else None
            return None
    return None


def read_memory_used_percent(proc_root: str | Path = "/proc") -> float | None:
    path = Path(proc_root) / "meminfo"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    mem_total: int | None = None
    mem_available: int | None = None
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("MemTotal:", "MemAvailable:"):
            continue
        if len(parts) not in (2, 3) or (len(parts) == 3 and parts[2] != "kB"):
            return None
        raw_value = parts[1]
        if not (raw_value.isascii() and raw_value.isdigit()):
            return None
        try:
            value = int(raw_value)
        except ValueError:
            return None
        if parts[0] == "MemTotal:":
            mem_total = value
        else:
            mem_available = value
    if mem_total is None or mem_available is None:
        return None
    if mem_total <= 0 or not (0 <= mem_available <= mem_total):
        return None
    return ((mem_total - mem_available) * 1000 // mem_total) / 10


def read_uptime(proc_root: str | Path) -> float:
    path = Path(proc_root) / "uptime"
    try:
        fields = path.read_text(encoding="utf-8").split()
        if not fields:
            raise ValueError("empty file")
        uptime = float(fields[0])
        if not math.isfinite(uptime) or uptime < 0:
            raise ValueError("expected a finite non-negative number")
    except OSError as exc:
        raise ScanError(exc.errno, exc.strerror or str(exc), str(path)) from exc
    except ValueError as exc:
        raise ScanError(errno.EINVAL, f"invalid uptime: {exc}", str(path)) from exc
    return uptime


def clock_ticks() -> int:
    return os.sysconf("SC_CLK_TCK")
