# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import difflib
import os
import re
import shlex
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when the configuration file has an unknown key or wrong value type."""


MAX_DURATION_HOURS = 100 * 365 * 24
MAX_DURATION_SECONDS = MAX_DURATION_HOURS * 3600

_INT_MINIMUMS: dict[str, int] = {
    "min_clones": 2,
    "min_age_hours": 0,
    "min_group_mb": 0,
    "history_hours": 1,
    "min_growth_mb": 0,
    "term_timeout": 0,
    "ignore_for_hours": 0,
    "ask_timeout_minutes": 1,
    "other_users_min_mb": 0,
    "min_memory_pressure": 0,
    "min_memory_used_percent": 0,
}
_INT_MAXIMUMS = {
    "min_age_hours": MAX_DURATION_HOURS,
    "history_hours": MAX_DURATION_HOURS,
    "term_timeout": MAX_DURATION_SECONDS,
    "ignore_for_hours": MAX_DURATION_HOURS,
    # notify-send takes signed 32-bit milliseconds and the popup gets one extra minute.
    "ask_timeout_minutes": (2**31 - 1) // 60_000 - 1,
    "min_memory_pressure": 100,
    "min_memory_used_percent": 100,
}
_INT_KEYS = frozenset(_INT_MINIMUMS)
_BOOL_KEYS = frozenset({"other_users_notify", "defer_when_idle"})
_DIALOG_TOOLS = frozenset({"zenity", "kdialog"})
_ALL_KEYS = _INT_KEYS | _BOOL_KEYS | {
    "dialog", "protected", "protected_commands", "stop_rules", "owner_stop_rules",
    "quiet_hours", "idle_group_limits", "growth_limits",
}
_HHMM = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


@dataclass(frozen=True)
class Config:
    min_clones: int = 4
    min_age_hours: int = 6
    min_group_mb: int = 1024
    history_hours: int = 24
    min_growth_mb: int = 512
    term_timeout: int = 10
    ignore_for_hours: int = 24
    ask_timeout_minutes: int = 10
    dialog: str = "zenity"
    other_users_min_mb: int = 512
    min_memory_pressure: int = 0
    min_memory_used_percent: int = 0
    other_users_notify: bool = True
    defer_when_idle: bool = False
    protected: tuple[str, ...] = ()
    stop_rules: tuple[tuple[str, str], ...] = ()
    owner_stop_rules: tuple[tuple[str, str], ...] = ()
    protected_commands: tuple[tuple[str, ...], ...] = ()
    quiet_hours: tuple[str, ...] = ()
    idle_group_limits: tuple[tuple[tuple[str, ...], int], ...] = ()
    growth_limits: tuple[tuple[tuple[str, ...], int], ...] = ()


def _default_config_path() -> Path:
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    base = xdg if xdg.is_absolute() else Path.home() / ".config"
    return base / "ramcleaner" / "config.toml"


def _validate_stop_command(key: str, command: str) -> None:
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        raise ConfigError(
            f"Invalid command in '{key}': {command!r} ({exc})"
        ) from exc
    if not tokens or not tokens[0]:
        raise ConfigError(f"Empty command in '{key}': {command!r}")
    if any("\x00" in token for token in tokens):
        raise ConfigError(f"NUL byte in '{key}' command: {command!r}")


def _validate_stop_rule(pattern: str, command: str) -> tuple[str, str]:
    try:
        re.compile(pattern)
    except (re.error, OverflowError) as exc:
        raise ConfigError(
            f"Invalid regex pattern {pattern!r} in 'stop_rules': {exc}"
        ) from exc
    _validate_stop_command("stop_rules", command)
    return (pattern, command)


def _validate_owner_stop_rule(owner: str, command: str) -> tuple[str, str]:
    if not owner.strip():
        raise ConfigError(f"Empty owner in 'owner_stop_rules': {owner!r}")
    _validate_stop_command("owner_stop_rules", command)
    return (owner, command)


def _rule_shape_error(key: str, field: str) -> ConfigError:
    return ConfigError(
        f"Expected [\"<{field}>\", \"<command>\"] string pairs, [[{key}]] tables with string "
        f"'{field}' and 'command' keys, or \"<{field}>\" = \"<command>\" under [{key}] "
        f"for key '{key}'"
    )


def _parse_rule_pairs(
    raw: Any, key: str, field: str, validate: Callable[[str, str], tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    if isinstance(raw, dict):
        # `[stop_rules]` written for `[[stop_rules]]` would load "pattern" and "command" as rules.
        if field in raw and "command" in raw:
            raise ConfigError(
                f"Key '{key}' holds '{field}' and 'command' keys under one [{key}] header; "
                f"write [[{key}]] above each rule, or \"<{field}>\" = \"<command>\" under [{key}]"
            )
        if all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
            return tuple(validate(k, v) for k, v in raw.items())
        raise _rule_shape_error(key, field)
    if isinstance(raw, list):
        pairs: list[tuple[str, str]] = []
        for item in raw:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and isinstance(item[0], str)
                and isinstance(item[1], str)
            ):
                pairs.append(validate(item[0], item[1]))
            elif (
                isinstance(item, dict)
                and set(item.keys()) == {field, "command"}
                and isinstance(item[field], str)
                and isinstance(item["command"], str)
            ):
                pairs.append(validate(item[field], item["command"]))
            else:
                raise _rule_shape_error(key, field)
        return tuple(pairs)
    raise _rule_shape_error(key, field)


def _parse_stop_rules(raw: Any) -> tuple[tuple[str, str], ...]:
    return _parse_rule_pairs(raw, "stop_rules", "pattern", _validate_stop_rule)


def _parse_owner_stop_rules(raw: Any) -> tuple[tuple[str, str], ...]:
    return _parse_rule_pairs(raw, "owner_stop_rules", "owner", _validate_owner_stop_rule)


def _parse_match_strings(key: str, values: list[str]) -> tuple[str, ...]:
    if any("\x00" in value for value in values):
        hint = "Use 'protected_commands' for command lines. " if key == "protected" else ""
        raise ConfigError(f"NUL byte in '{key}'. {hint}Put each argument in its own string.")
    return tuple(values)


def _parse_command_limits(
    key: str, val: Any, field: str,
) -> tuple[tuple[tuple[str, ...], int], ...]:
    """Parse a list of {command = [...], <field> = N} per-command threshold entries."""
    if not isinstance(val, list) or not all(
        isinstance(entry, dict)
        and set(entry) == {"command", field}
        and isinstance(entry["command"], list) and entry["command"]
        and all(isinstance(arg, str) for arg in entry["command"])
        and isinstance(entry[field], int)
        and not isinstance(entry[field], bool)
        and entry[field] >= 0
        for entry in val
    ):
        raise ConfigError(
            "Expected list of {command = [non-empty list of strings], "
            f"{field} = integer >= 0}} for key '{key}'"
        )
    return tuple((_parse_match_strings(key, entry["command"]), entry[field]) for entry in val)


# Field names a limit table ([key] or [[key]]) may hold even though they are also top-level keys:
# the limit fields stay with the generic shape message, which names the expected field.
_LIMIT_FIELDS = frozenset({"min_group_mb", "min_growth_mb"})


def _captured_key(key: str, val: Any) -> None:
    """Reject a top-level key that TOML placed inside the [key] or [[key]] table above it."""
    exempt = _LIMIT_FIELDS if key in ("idle_group_limits", "growth_limits") else frozenset()
    if isinstance(val, dict):
        for inner, entry in val.items():
            # A string value is a pattern or owner, except a pasted `dialog = "kdialog"` line:
            # a dialog tool name is never a real stop command.
            if inner in _ALL_KEYS and inner not in exempt and (
                not isinstance(entry, str) or (inner == "dialog" and entry in _DIALOG_TOOLS)
            ):
                header = f"[{key}]"
                break
        else:
            return
    elif isinstance(val, list):
        captured = (
            inner
            for item in val if isinstance(item, dict)
            for inner in item if inner in _ALL_KEYS and inner not in exempt
        )
        inner = next(captured, None)
        if inner is None:
            return
        header = f"[[{key}]]"
    else:
        return
    raise ConfigError(
        f"Key '{inner}' is inside the {header} table (a key written after a table header "
        "belongs to that table); move it above the first [table] or [[table]] header"
    )


def load_config(path: str | Path | None = None) -> Config:
    cfg_path = _default_config_path() if path is None else Path(path)
    try:
        raw_bytes = cfg_path.read_bytes()
    except FileNotFoundError:
        try:
            cfg_path.lstat()  # A dangling symlink still has a directory entry.
        except FileNotFoundError:
            if not any(parent.is_symlink() and not parent.exists() for parent in cfg_path.parents):
                return Config()
        raise

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except ValueError as exc:  # Invalid UTF-8, malformed TOML, or an overlong decimal integer.
        raise ConfigError(f"Invalid TOML in {cfg_path}: {exc}") from exc

    kwargs: dict[str, Any] = {}
    for key, val in data.items():
        if key not in _ALL_KEYS:
            message = f"Unknown configuration key: {key}"
            close = difflib.get_close_matches(key.lower(), sorted(_ALL_KEYS), n=1, cutoff=0.75)
            if close:
                message += f" (did you mean '{close[0]}'?)"
            raise ConfigError(message)
        if key in _INT_KEYS:
            if not isinstance(val, int) or isinstance(val, bool):
                raise ConfigError(f"Expected integer for key '{key}'")
            min_val = _INT_MINIMUMS[key]
            if val < min_val:
                raise ConfigError(f"Expected integer >= {min_val} for key '{key}'")
            max_val = _INT_MAXIMUMS.get(key)
            if max_val is not None and val > max_val:
                raise ConfigError(f"Expected integer <= {max_val} for key '{key}'")
            kwargs[key] = val
        elif key in _BOOL_KEYS:
            if not isinstance(val, bool):
                raise ConfigError(f"Expected boolean for key '{key}'")
            kwargs[key] = val
        elif key == "dialog":
            if not isinstance(val, str) or val not in _DIALOG_TOOLS:
                raise ConfigError('Expected "zenity" or "kdialog" for key \'dialog\'')
            kwargs["dialog"] = val
        elif key == "protected":
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise ConfigError("Expected list of strings for key 'protected'")
            names = _parse_match_strings(key, val)
            for name in names:
                if len(name.encode("utf-8")) > 15:
                    raise ConfigError(
                        f"Protected name {name!r} is longer than 15 bytes; "
                        "/proc truncates comm to 15 bytes"
                    )
            kwargs["protected"] = names
        elif key == "protected_commands":
            if not isinstance(val, list) or not all(
                isinstance(prefix, list) and prefix
                and all(isinstance(arg, str) for arg in prefix)
                for prefix in val
            ):
                raise ConfigError(
                    "Expected list of non-empty lists of strings for key 'protected_commands'"
                )
            kwargs["protected_commands"] = tuple(_parse_match_strings(key, prefix) for prefix in val)
        elif key == "quiet_hours":
            if val != [] and not (
                isinstance(val, list)
                and len(val) == 2
                and all(isinstance(bound, str) and _HHMM.fullmatch(bound) for bound in val)
                and val[0] != val[1]
            ):
                raise ConfigError(
                    "Expected [] or two different \"HH:MM\" strings for key 'quiet_hours'"
                )
            kwargs["quiet_hours"] = tuple(val)
        elif key in ("idle_group_limits", "growth_limits"):
            _captured_key(key, val)
            field = "min_group_mb" if key == "idle_group_limits" else "min_growth_mb"
            kwargs[key] = _parse_command_limits(key, val, field)
        elif key == "stop_rules":
            _captured_key(key, val)
            kwargs["stop_rules"] = _parse_stop_rules(val)
        elif key == "owner_stop_rules":
            _captured_key(key, val)
            kwargs["owner_stop_rules"] = _parse_owner_stop_rules(val)

    return Config(**kwargs)
