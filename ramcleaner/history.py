# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

from ramcleaner.owner import _escape_unprintable


def default_history_path() -> Path:
    xdg = Path(os.environ.get("XDG_STATE_HOME", ""))
    base = xdg if xdg.is_absolute() else Path.home() / ".local" / "state"
    return base / "ramcleaner" / "history.json"


def _valid_identity(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9]+:[0-9]+", value) is not None


def _valid_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    stamp = entry.get("time")
    procs = entry.get("procs")
    exe_ids = entry.get("exe_ids", {})
    stack_ids = entry.get("stack_ids", {})
    zombies = entry.get("zombies")
    zombie_parents = entry.get("zombie_parents", {})
    boot_id = entry.get("boot_id")
    return (
        type(stamp) in (int, float)
        and math.isfinite(stamp)
        and isinstance(procs, dict)
        and all(
            _valid_identity(key) and type(value) is int and value >= 0
            for key, value in procs.items()
        )
        and isinstance(exe_ids, dict)
        and exe_ids.keys() <= procs.keys()
        and all(_valid_identity(exe_id) for exe_id in exe_ids.values())
        and isinstance(stack_ids, dict)
        and stack_ids.keys() <= procs.keys()
        and all(
            isinstance(value, str) and re.fullmatch(r"[0-9a-f]{8}", value)
            for value in stack_ids.values()
        )
        and isinstance(zombies, list)
        and all(_valid_identity(key) for key in zombies)
        and isinstance(zombie_parents, dict)
        and zombie_parents.keys() <= set(zombies)
        and all(_valid_identity(parent) for parent in zombie_parents.values())
        and (boot_id is None or (isinstance(boot_id, str) and boot_id != ""))
    )


def keep_corrupt_note(path: str | Path, *, protected_paths: set[Path] | None = None) -> str:
    """Move an unparsable state file to <name>.corrupt and describe the outcome.

    An older .corrupt copy is replaced. A failed rename is reported, never raised.
    If supplied, protected_paths records the original path on failure.
    """
    path = Path(path)
    kept = path.with_name(path.name + ".corrupt")
    try:
        os.replace(path, kept)
    except OSError as exc:
        if protected_paths is not None:
            protected_paths.add(path)
        return f"; cannot keep a copy at {kept}: {exc}"
    return f"; kept as {kept}"


class HistorySnapshot(NamedTuple):
    """Validated entries with any I/O error or corruption message from the read."""

    entries: list[dict]
    error: OSError | str | None = None

    def handle_error(
        self, path: str | Path, *, keep_corrupt: bool = False, for_update: bool = False,
        protected_paths: set[Path] | None = None,
    ) -> None:
        error = self.error
        if error is None:
            return
        if isinstance(error, OSError):
            if for_update:
                raise error
        elif keep_corrupt:
            error += keep_corrupt_note(path, protected_paths=protected_paths)
        print(_escape_unprintable(f"Warning: cannot read history {path}: {error}"), file=sys.stderr)


def read_history_snapshot(path: str | Path) -> HistorySnapshot:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list) or not all(_valid_entry(entry) for entry in data):
            raise ValueError("invalid history entries")
        return HistorySnapshot(data)
    except FileNotFoundError as exc:
        try:
            if any(parent.is_symlink() and not parent.exists() for parent in path.parents):
                return HistorySnapshot([], exc)
            path.lstat()  # A dangling link still has a directory entry.
        except FileNotFoundError:
            return HistorySnapshot([])
        except OSError as stat_error:
            return HistorySnapshot([], stat_error)
        return HistorySnapshot([], exc)
    except OSError as exc:
        return HistorySnapshot([], exc)
    except (ValueError, OverflowError, RecursionError) as exc:
        return HistorySnapshot([], str(exc))


def load_history(
    path: str | Path, *, keep_corrupt: bool = False, for_update: bool = False
) -> list[dict]:
    snapshot = read_history_snapshot(path)
    snapshot.handle_error(path, keep_corrupt=keep_corrupt, for_update=for_update)
    return snapshot.entries


def write_json_atomic(
    path: str | Path, data: object, *, protected_paths: set[Path] | None = None,
) -> None:
    path = Path(path)
    if protected_paths is not None and path in protected_paths:
        message = f"leaving {path} in place because the .corrupt rename failed"
        print(_escape_unprintable(f"Warning: {message}"), file=sys.stderr)
        raise OSError(message)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False
        ) as stream:
            temp_path = Path(stream.name)
            json.dump(data, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        temp_path = None
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def append_scan(
    path: str | Path, entry: dict, keep_hours: float, now: float, *,
    snapshot: HistorySnapshot | None = None, protected_paths: set[Path] | None = None,
) -> None:
    """Append using a fresh read or a snapshot taken under the same writer lock."""
    path = Path(path)
    cutoff = now - keep_hours * 3600
    if snapshot is None:
        snapshot = read_history_snapshot(path)
    if protected_paths is None:
        protected_paths = set()
    snapshot.handle_error(path, keep_corrupt=True, for_update=True, protected_paths=protected_paths)
    entries = [item for item in [*snapshot.entries, entry] if cutoff <= item["time"] <= now]
    entries.sort(key=lambda item: item["time"])
    write_json_atomic(path, entries, protected_paths=protected_paths)
