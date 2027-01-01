# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import io
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ramcleaner.cli import _build_parser, main
from ramcleaner.completion import SUPPORTED_SHELLS, render_completion


def _collect_parser_surface(
    parser: argparse.ArgumentParser,
) -> tuple[
    list[str],
    list[str],
    dict[str, list[str]],
    dict[str, list[str]],
    list[tuple[str, ...]],
]:
    top_flags: list[str] = []
    subcommands: list[str] = []
    subcommand_flags: dict[str, list[str]] = {}
    hidden_subcommand_flags: dict[str, list[str]] = {}
    choice_tuples: list[tuple[str, ...]] = []

    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            help_by_name = {
                choice_action.dest: choice_action.help
                for choice_action in getattr(action, "_choices_actions", ())
            }
            for name, subparser in (action.choices or {}).items():
                if help_by_name.get(name) == argparse.SUPPRESS:
                    continue
                subcommands.append(name)
                public: list[str] = []
                hidden: list[str] = []
                for sub_action in subparser._actions:
                    if sub_action.help == argparse.SUPPRESS:
                        hidden.extend(sub_action.option_strings)
                        continue
                    if sub_action.option_strings:
                        public.extend(sub_action.option_strings)
                    if sub_action.choices is not None:
                        choice_tuples.append(tuple(str(c) for c in sub_action.choices))
                subcommand_flags[name] = public
                hidden_subcommand_flags[name] = hidden
            continue

        if action.help == argparse.SUPPRESS:
            continue
        if action.option_strings:
            top_flags.extend(action.option_strings)
        if action.choices is not None:
            choice_tuples.append(tuple(str(c) for c in action.choices))

    return top_flags, subcommands, subcommand_flags, hidden_subcommand_flags, choice_tuples


class CompletionTest(unittest.TestCase):
    def test_completion_scripts_cover_parser_surface(self) -> None:
        parser = _build_parser()
        (
            top_flags,
            subcommands,
            subcommand_flags,
            hidden_subcommand_flags,
            choice_tuples,
        ) = _collect_parser_surface(parser)

        self.assertIn("completion", subcommands)
        self.assertGreater(len(choice_tuples), 0)
        self.assertIn(("total", "ram", "swap", "zswap"), choice_tuples)
        self.assertIn(("idle-clones", "zombie", "growth"), choice_tuples)
        self.assertEqual(SUPPORTED_SHELLS, ("bash",))
        self.assertIn(SUPPORTED_SHELLS, choice_tuples)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {
                "HOME": str(root / "home"),
                "XDG_CONFIG_HOME": str(root / "config"),
                "XDG_STATE_HOME": str(root / "state"),
                "XDG_DATA_HOME": str(root / "data"),
                "XDG_RUNTIME_DIR": str(root / "runtime"),
            }

            with ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, env))
                stack.enter_context(patch("ramcleaner.cli.os.getuid", return_value=0))
                stack.enter_context(patch("ramcleaner.cli.os.geteuid", return_value=0))
                for target in (
                    "ramcleaner.cli.load_config",
                    "ramcleaner.cli.scan_processes",
                    "ramcleaner.cli.read_boot_id",
                    "ramcleaner.cli.read_history_snapshot",
                    "ramcleaner.cli.read_ignored",
                    "ramcleaner.cli.load_ignored",
                    "ramcleaner.cli.default_history_path",
                ):
                    stack.enter_context(
                        patch(target, side_effect=AssertionError(f"unexpected call: {target}"))
                    )

                rendered: dict[str, str] = {}
                for shell in SUPPORTED_SHELLS:
                    with self.subTest(shell=shell):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            rc = main(["completion", shell])
                        self.assertEqual(rc, 0)
                        self.assertEqual(stderr.getvalue(), "")
                        script = stdout.getvalue()
                        self.assertEqual(script, render_completion(parser, shell))
                        self.assertTrue(script.endswith("\n"))
                        self.assertFalse(script.endswith("\n\n"))
                        rendered[shell] = script

                        for subcmd in subcommands:
                            self.assertIn(subcmd, script)

                        all_flags = list(top_flags)
                        for flags in subcommand_flags.values():
                            all_flags.extend(flags)

                        for flag in all_flags:
                            self.assertIn(flag, script)

                        for choices in choice_tuples:
                            self.assertIn(" ".join(choices), script)
                            for choice in choices:
                                self.assertIn(choice, script)

                for bad_shell in ("zsh", "fish", "csh", "tcsh"):
                    with self.subTest(bad_shell=bad_shell):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with (
                            redirect_stdout(stdout),
                            redirect_stderr(stderr),
                            self.assertRaises(SystemExit) as error,
                        ):
                            main(["completion", bad_shell])
                        self.assertEqual(error.exception.code, 2)
                        self.assertEqual(stdout.getvalue(), "")
                        self.assertNotEqual(stderr.getvalue(), "")
                        with self.assertRaises(ValueError):
                            render_completion(parser, bad_shell)

            self.assertEqual(list(root.rglob("*")), [])

        # Verify malformed config.toml is never read when generating completions.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config" / "ramcleaner" / "config.toml"
            cfg.parent.mkdir(parents=True)
            cfg.write_text("invalid = [[[\n", encoding="utf-8")
            with patch.dict(
                os.environ,
                {
                    "HOME": str(root / "home"),
                    "XDG_CONFIG_HOME": str(root / "config"),
                    "XDG_STATE_HOME": str(root / "state"),
                },
            ):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    rc = main(
                        [
                            "--proc-root",
                            str(root / "no-proc"),
                            "--cgroup-root",
                            str(root / "no-cgroup"),
                            "completion",
                            "bash",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(stderr.getvalue(), "")
                self.assertFalse((root / "state").exists())

        # Verify bash builtins, path completion wiring, and skipped SUPPRESS flags.
        bash_script = rendered["bash"]
        self.assertIn("complete -F _ramcleaner ramcleaner", bash_script)
        self.assertIn("compgen -f", bash_script)
        self.assertIn("compgen -d", bash_script)
        self.assertNotIn("_init_completion", bash_script)
        self.assertNotIn("_filedir", bash_script)
        bash_subcmds_block = bash_script.split('\n    case "$subcmd" in\n', 1)[1]
        for subcmd, hidden_flags in hidden_subcommand_flags.items():
            for flag in hidden_flags:
                with self.subTest(shell="bash", subcmd=subcmd, hidden=flag):
                    self.assertNotIn(flag, bash_subcmds_block)

        # Verify an explicit SUPPRESS option on a parser is omitted from the bash script.
        hidden_parser = _build_parser()
        hidden_parser.add_argument("--secret-hidden", help=argparse.SUPPRESS)
        self.assertNotIn("secret-hidden", render_completion(hidden_parser, "bash"))

        # Validate generated bash script syntax and representative completions when bash exists.
        if shutil.which("bash") is not None:
            syntax = subprocess.run(
                ["bash", "--noprofile", "--norc", "-n"],
                input=bash_script,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(syntax.returncode, 0, syntax.stderr)

            cases = (
                (["ramcleaner", ""], 1, subcommands),
                (["ramcleaner", "-"], 1, top_flags),
                (["ramcleaner", "report", "--sort", ""], 3, ["total", "ram", "swap", "zswap"]),
                (["ramcleaner", "report", "--rule", ""], 3, ["idle-clones", "zombie", "growth"]),
                (["ramcleaner", "report", "--proc"], 2, []),
                (["ramcleaner", "completion", ""], 2, list(SUPPORTED_SHELLS)),
                (["ramcleaner", "completion", "bash", ""], 3, []),
            )
            for words, cword, expected in cases:
                with self.subTest(bash_words=words, cword=cword):
                    words_lit = " ".join(shlex.quote(word) for word in words)
                    driver = (
                        f"set -eu\n{bash_script}\n"
                        f"COMP_WORDS=({words_lit})\n"
                        f"COMP_CWORD={cword}\n"
                        "_ramcleaner\n"
                        'if (( ${#COMPREPLY[@]} > 0 )); then printf "%s\\n" "${COMPREPLY[@]}"; fi\n'
                    )
                    res = subprocess.run(
                        ["bash", "--noprofile", "--norc", "-c", driver],
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    got = [line for line in res.stdout.splitlines() if line]
                    self.assertEqual(got, expected)

    def test_bash_completion_splits_option_values_at_equals(self) -> None:
        # bash's default COMP_WORDBREAKS splits `--opt=value` into `--opt`, `=`, `value`.
        if shutil.which("bash") is None:
            self.skipTest("bash is not installed")
        bash_script = render_completion(_build_parser(), "bash")
        cases = (
            (["ramcleaner", "report", "--sort", "=", ""], 4, ["total", "ram", "swap", "zswap"]),
            (["ramcleaner", "report", "--rule", "=", "g"], 4, ["growth"]),
            (
                ["ramcleaner", "report", "--sort", "=", "total", "--rule", ""],
                6,
                ["idle-clones", "zombie", "growth"],
            ),
            (["ramcleaner", "--proc-root", "=", "/x", "report", "--s"], 5, ["--sort"]),
            (["ramcleaner", "report", "--sort", "="], 3, ["total", "ram", "swap", "zswap"]),
            (["ramcleaner", "report", "--rule", "="], 3, ["idle-clones", "zombie", "growth"]),
        )
        for words, cword, expected in cases:
            with self.subTest(bash_words=words, cword=cword):
                words_lit = " ".join(shlex.quote(word) for word in words)
                driver = (
                    f"set -eu\n{bash_script}\n"
                    f"COMP_WORDS=({words_lit})\n"
                    f"COMP_CWORD={cword}\n"
                    "_ramcleaner\n"
                    'if (( ${#COMPREPLY[@]} > 0 )); then printf "%s\\n" "${COMPREPLY[@]}"; fi\n'
                )
                res = subprocess.run(
                    ["bash", "--noprofile", "--norc", "-c", driver],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                got = [line for line in res.stdout.splitlines() if line]
                self.assertEqual(got, expected)

    def test_bash_tab_immediately_after_equals(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not installed")
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            (Path(tmp) / "my history.json").touch()
            master, slave = os.openpty()
            stack.callback(os.close, master)
            stack.callback(os.close, slave)
            # Let Readline edit the lines, then print the arguments Bash actually parsed.
            os.write(master, (
                b'eval "$COMPLETION"\n'
                b'ramcleaner() { printf "%s\\n" "$@"; }\n'
                b"ramcleaner report --sort=\tr\t\n"
                b"ramcleaner report --rule=\tg\t\n"
                b"ramcleaner report --history-file=\t\n"
                b"exit\n"
            ))
            result = subprocess.run(
                [bash, "--noprofile", "--norc", "-i"], cwd=tmp,
                env={"HOME": tmp, "PATH": "", "INPUTRC": "/dev/null", "TERM": "dumb",
                     "COMPLETION": render_completion(_build_parser(), "bash")},
                stdin=slave, stdout=subprocess.PIPE, stderr=slave, text=True,
                start_new_session=True, timeout=5, check=False,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.splitlines(), [
                "report", "--sort=ram", "report", "--rule=growth",
                "report", "--history-file=my history.json",
            ])
