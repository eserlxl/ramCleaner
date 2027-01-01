# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_SHELLS: tuple[str, ...] = ("bash",)

_PATH_OPTION_KINDS: dict[str, str] = {
    "--history-file": "file",
    "--proc-root": "dir",
    "--cgroup-root": "dir",
}


@dataclass(frozen=True)
class _OptionSpec:
    option_strings: tuple[str, ...]
    takes_value: bool
    choices: tuple[str, ...]
    path_kind: str | None


@dataclass(frozen=True)
class _PositionalSpec:
    choices: tuple[str, ...]
    multiple: bool


@dataclass(frozen=True)
class _SubcommandSpec:
    name: str
    options: tuple[_OptionSpec, ...]
    positionals: tuple[_PositionalSpec, ...]


@dataclass(frozen=True)
class _CliSpec:
    prog: str
    options: tuple[_OptionSpec, ...]
    subcommands: tuple[_SubcommandSpec, ...]


def _path_kind_for(action: argparse.Action) -> str | None:
    for opt in action.option_strings:
        if opt in _PATH_OPTION_KINDS:
            return _PATH_OPTION_KINDS[opt]
    if action.type is Path:
        return "file"
    return None


def _extract_options(parser: argparse.ArgumentParser) -> tuple[_OptionSpec, ...]:
    options: list[_OptionSpec] = []
    for action in parser._actions:
        if not action.option_strings or action.help == argparse.SUPPRESS:
            continue
        takes_value = action.nargs != 0
        choices = tuple(str(choice) for choice in action.choices) if action.choices is not None else ()
        options.append(
            _OptionSpec(
                option_strings=tuple(action.option_strings),
                takes_value=takes_value,
                choices=choices,
                path_kind=_path_kind_for(action) if takes_value else None,
            )
        )
    return tuple(options)


def _extract_positionals(parser: argparse.ArgumentParser) -> tuple[_PositionalSpec, ...]:
    positionals: list[_PositionalSpec] = []
    for action in parser._actions:
        if action.option_strings or isinstance(action, argparse._SubParsersAction):
            continue
        if action.help == argparse.SUPPRESS:
            continue
        choices = tuple(str(choice) for choice in action.choices) if action.choices is not None else ()
        multiple = action.nargs in ("*", "+", argparse.REMAINDER) or (
            isinstance(action.nargs, int) and action.nargs > 1
        )
        positionals.append(
            _PositionalSpec(
                choices=choices,
                multiple=multiple,
            )
        )
    return tuple(positionals)


def _extract_cli_spec(parser: argparse.ArgumentParser) -> _CliSpec:
    prog = Path(parser.prog).name if parser.prog else "ramcleaner"
    top_options = _extract_options(parser)
    subcommands: list[_SubcommandSpec] = []

    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        help_by_name: dict[str, str | None] = {}
        for choice_action in getattr(action, "_choices_actions", ()):
            help_by_name[choice_action.dest] = choice_action.help
        for name, subparser in (action.choices or {}).items():
            if help_by_name.get(name, "") == argparse.SUPPRESS:
                continue
            subcommands.append(
                _SubcommandSpec(
                    name=name,
                    options=_extract_options(subparser),
                    positionals=_extract_positionals(subparser),
                )
            )

    return _CliSpec(prog=prog, options=top_options, subcommands=tuple(subcommands))


def _ident(prog: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9_]", "_", prog)
    if not ident or ident[0].isdigit():
        return f"_{ident}"
    return ident


def _all_option_strings(options: Sequence[_OptionSpec]) -> tuple[str, ...]:
    result: list[str] = []
    for opt in options:
        result.extend(opt.option_strings)
    return tuple(result)


def _value_option_strings(options: Sequence[_OptionSpec]) -> tuple[str, ...]:
    result: list[str] = []
    for opt in options:
        if opt.takes_value:
            result.extend(opt.option_strings)
    return tuple(result)


def _bash_case_pattern(tokens: Sequence[str]) -> str:
    return "|".join(shlex.quote(token) for token in tokens)


def _bash_wordlist(words: Sequence[str]) -> str:
    return shlex.quote(" ".join(words))


def _bash_value_cases(options: Sequence[_OptionSpec], indent: str) -> list[str]:
    lines: list[str] = []
    dir_opts: list[str] = []
    file_opts: list[str] = []
    choice_opts: list[_OptionSpec] = []
    plain_opts: list[str] = []

    for opt in options:
        if not opt.takes_value:
            continue
        if opt.choices:
            choice_opts.append(opt)
        elif opt.path_kind == "dir":
            dir_opts.extend(opt.option_strings)
        elif opt.path_kind == "file":
            file_opts.extend(opt.option_strings)
        else:
            plain_opts.extend(opt.option_strings)

    if not (dir_opts or file_opts or choice_opts or plain_opts):
        return lines

    lines.append(f'{indent}case "$opt" in')
    if dir_opts:
        lines.append(f"{indent}    {_bash_case_pattern(dir_opts)})")
        lines.append(f'{indent}        mapfile -t COMPREPLY < <(compgen -d -- "$val")')
        lines.append(f'{indent}        if [[ -n $prefix && ${{#COMPREPLY[@]}} -gt 0 ]]; then')
        lines.append(f'{indent}            COMPREPLY=("${{COMPREPLY[@]/#/$prefix}}")')
        lines.append(f"{indent}        fi")
        lines.append(f"{indent}        compopt -o filenames 2>/dev/null || true")
        lines.append(f"{indent}        return 0")
        lines.append(f"{indent}        ;;")
    if file_opts:
        lines.append(f"{indent}    {_bash_case_pattern(file_opts)})")
        lines.append(f'{indent}        mapfile -t COMPREPLY < <(compgen -f -- "$val")')
        lines.append(f'{indent}        if [[ -n $prefix && ${{#COMPREPLY[@]}} -gt 0 ]]; then')
        lines.append(f'{indent}            COMPREPLY=("${{COMPREPLY[@]/#/$prefix}}")')
        lines.append(f"{indent}        fi")
        lines.append(f"{indent}        compopt -o filenames 2>/dev/null || true")
        lines.append(f"{indent}        return 0")
        lines.append(f"{indent}        ;;")
    for opt in choice_opts:
        lines.append(f"{indent}    {_bash_case_pattern(opt.option_strings)})")
        lines.append(
            f'{indent}        mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(opt.choices)} -- "$val")'
        )
        lines.append(f'{indent}        if [[ -n $prefix && ${{#COMPREPLY[@]}} -gt 0 ]]; then')
        lines.append(f'{indent}            COMPREPLY=("${{COMPREPLY[@]/#/$prefix}}")')
        lines.append(f"{indent}        fi")
        lines.append(f"{indent}        return 0")
        lines.append(f"{indent}        ;;")
    if plain_opts:
        lines.append(f"{indent}    {_bash_case_pattern(plain_opts)})")
        lines.append(f"{indent}        return 0")
        lines.append(f"{indent}        ;;")
    lines.append(f"{indent}esac")
    return lines


def _render_bash(spec: _CliSpec) -> str:
    fn = f"_{_ident(spec.prog)}"
    top_opts = _all_option_strings(spec.options)
    top_val_opts = _value_option_strings(spec.options)
    sub_names = tuple(sub.name for sub in spec.subcommands)

    lines = [
        f"# Bash completion for {spec.prog} (generated by `{spec.prog} completion bash`).",
        "",
        f"{fn}() {{",
        '    local cur prev opt val prefix subcmd="" i=1 cword="$COMP_CWORD"',
        "    local pos_count=0 after_dd=0 w",
        '    local -a words=("${COMP_WORDS[@]}")',
        '    cur="${words[cword]:-}"',
        '    prev=""',
        "    if (( cword > 0 )); then",
        '        prev="${words[cword-1]:-}"',
        "    fi",
        "    COMPREPLY=()",
        "",
        "    while (( i < cword )); do",
        '        w="${words[i]:-}"',
        "        if (( after_dd )); then",
        "            (( ++pos_count ))",
        "            (( ++i ))",
        "            continue",
        "        fi",
        "        if [[ -z $subcmd ]]; then",
        '            case "$w" in',
    ]

    if top_val_opts:
        lines.extend(
            [
                f"                {_bash_case_pattern(top_val_opts)})",
                '                    if (( i + 1 < cword )) && [[ ${words[i+1]:-} == "=" ]]; then',
                "                        (( i += 3 ))",
                "                    else",
                "                        (( i += 2 ))",
                "                    fi",
                "                    continue",
                "                    ;;",
            ]
        )

    lines.extend(
        [
            "                -*)",
            "                    (( ++i ))",
            "                    continue",
            "                    ;;",
            "                *)",
            '                    subcmd="$w"',
            "                    (( ++i ))",
            "                    continue",
            "                    ;;",
            "            esac",
            "        else",
            '            if [[ $w == "--" ]]; then',
            "                after_dd=1",
            "                (( ++i ))",
            "                continue",
            "            fi",
        ]
    )

    sub_val_cases = [
        (sub.name, _value_option_strings(sub.options))
        for sub in spec.subcommands
        if _value_option_strings(sub.options)
    ]
    if sub_val_cases:
        lines.append('            case "$subcmd" in')
        for name, val_opts in sub_val_cases:
            lines.extend(
                [
                    f"                {shlex.quote(name)})",
                    '                    case "$w" in',
                    f"                        {_bash_case_pattern(val_opts)})",
                    '                            if (( i + 1 < cword )) && [[ ${words[i+1]:-} == "=" ]]; then',
                    "                                (( i += 3 ))",
                    "                            else",
                    "                                (( i += 2 ))",
                    "                            fi",
                    "                            continue",
                    "                            ;;",
                    "                    esac",
                    "                    ;;",
                ]
            )
        lines.append("            esac")

    lines.extend(
        [
            "            if [[ $w == -* ]]; then",
            "                (( ++i ))",
            "                continue",
            "            fi",
            "            (( ++pos_count ))",
            "            (( ++i ))",
            "        fi",
            "    done",
            "",
            '    opt=""',
            '    val="$cur"',
            '    prefix=""',
            "    if (( ! after_dd )); then",
            "        if [[ $cur == --*=* ]]; then",
            '            opt="${cur%%=*}"',
            '            val="${cur#*=}"',
            '            prefix="${opt}="',
            '        elif [[ $cur == "=" && $prev == --* ]]; then',
            # Readline keeps the word break and inserts the reply after it.
            '            opt="$prev"',
            '            val=""',
            '        elif [[ $prev == "=" && $cword -ge 2 && ${words[cword-2]:-} == --* ]]; then',
            '            opt="${words[cword-2]:-}"',
            "        elif [[ $prev == -* ]]; then",
            '            opt="$prev"',
            "        fi",
            "    fi",
            "",
            "    if [[ -z $subcmd ]]; then",
        ]
    )

    lines.extend(_bash_value_cases(spec.options, "        "))

    if top_opts and sub_names:
        lines.extend(
            [
                "        if [[ $cur == -* ]]; then",
                f'            mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(top_opts)} -- "$cur")',
                "        else",
                f'            mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(sub_names)} -- "$cur")',
                "        fi",
            ]
        )
    elif top_opts:
        lines.append(
            f'        mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(top_opts)} -- "$cur")'
        )
    elif sub_names:
        lines.append(
            f'        mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(sub_names)} -- "$cur")'
        )

    lines.extend(
        [
            "        return 0",
            "    fi",
            "",
        ]
    )

    if spec.subcommands:
        lines.append('    case "$subcmd" in')
        for sub in spec.subcommands:
            lines.append(f"        {shlex.quote(sub.name)})")
            lines.extend(_bash_value_cases(sub.options, "            "))
            sub_opts = _all_option_strings(sub.options)
            pos_choices = [(idx, pos) for idx, pos in enumerate(sub.positionals) if pos.choices]
            if pos_choices:
                if sub_opts:
                    lines.extend(
                        [
                            "            if (( ! after_dd )) && [[ $cur == -* ]]; then",
                            f'                mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(sub_opts)} -- "$cur")',
                            "                return 0",
                            "            fi",
                        ]
                    )
                lines.append('            case "$pos_count" in')
                for idx, pos in pos_choices:
                    pat = "*" if pos.multiple else str(idx)
                    lines.extend(
                        [
                            f"                {pat})",
                            f'                    mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(pos.choices)} -- "$cur")',
                            "                    return 0",
                            "                    ;;",
                        ]
                    )
                lines.append("            esac")
            elif sub_opts:
                lines.extend(
                    [
                        "            if (( ! after_dd )); then",
                        f'                mapfile -t COMPREPLY < <(compgen -W {_bash_wordlist(sub_opts)} -- "$cur")',
                        "            fi",
                    ]
                )
            lines.append("            return 0")
            lines.append("            ;;")
        lines.append("    esac")

    lines.extend(
        [
            "}",
            "",
            f"complete -F {fn} {shlex.quote(spec.prog)}",
        ]
    )
    return "\n".join(lines) + "\n"


def render_completion(parser: argparse.ArgumentParser, shell: str) -> str:
    """Render a self-contained bash completion script introspected from *parser*."""
    if shell not in SUPPORTED_SHELLS:
        raise ValueError(f"unsupported shell: {shell!r}")
    spec = _extract_cli_spec(parser)
    return _render_bash(spec)
