# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from dataclasses import fields
from pathlib import Path
from unittest.mock import patch

from ramcleaner.config import Config, ConfigError, _default_config_path, load_config

_EXAMPLE = Path(__file__).resolve().parents[1] / "config.example.toml"


class ConfigTest(unittest.TestCase):
    def test_default_config_path_without_xdg_config_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / ".config" / "ramcleaner" / "config.toml"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                'protected = ["my-daemon"]\n'
                'stop_rules = [["my-daemon", "stop-my-daemon"]]\n',
                encoding="utf-8",
            )
            for xdg in (None, ""):
                with self.subTest(xdg=xdg), patch.dict(os.environ, {"HOME": tmp}):
                    if xdg is None:
                        os.environ.pop("XDG_CONFIG_HOME", None)
                    else:
                        os.environ["XDG_CONFIG_HOME"] = xdg
                    self.assertEqual(_default_config_path(), cfg_path)
                    cfg = load_config()
                    self.assertEqual(cfg.protected, ("my-daemon",))
                    self.assertEqual(
                        cfg.stop_rules, (("my-daemon", "stop-my-daemon"),)
                    )

    def test_documented_setup_preserves_existing_config(self) -> None:
        guide = (_EXAMPLE.parent / "docs/configuration.md").read_text(encoding="utf-8")
        setup = guide.split("```sh\n", 1)[1].split("\n```", 1)[0]
        example = _EXAMPLE.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            staged_example = Path(tmp) / ".local/share/ramcleaner" / _EXAMPLE.name
            staged_example.parent.mkdir(parents=True)
            staged_example.write_bytes(example)
            xdg = Path(tmp) / "xdg config"
            cfg_path = xdg / "ramcleaner/config.toml"
            with patch.dict(os.environ, {"HOME": tmp, "XDG_CONFIG_HOME": str(xdg)}):
                subprocess.run(["sh", "-ec", setup], cwd=tmp, check=True)
                self.assertEqual(cfg_path.read_bytes(), example)

                custom = b'# Local settings\r\nprotected = ["my-daemon"]\r\n'
                cfg_path.write_bytes(custom)
                subprocess.run(["sh", "-ec", setup], cwd=tmp, check=True)
                self.assertEqual(cfg_path.read_bytes(), custom)
                self.assertEqual(load_config().protected, ("my-daemon",))

    def test_missing_file_returns_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(Path(tmp) / "nonexistent.toml")
            self.assertEqual(cfg, Config())
            self.assertEqual(cfg.min_clones, 4)
            self.assertEqual(cfg.min_age_hours, 6)
            self.assertEqual(cfg.min_group_mb, 1024)
            self.assertEqual(cfg.history_hours, 24)
            self.assertEqual(cfg.min_growth_mb, 512)
            self.assertEqual(cfg.term_timeout, 10)
            self.assertEqual(cfg.ignore_for_hours, 24)
            self.assertEqual(cfg.ask_timeout_minutes, 10)
            self.assertEqual(cfg.dialog, "zenity")
            self.assertEqual(cfg.other_users_min_mb, 512)
            self.assertEqual(cfg.min_memory_pressure, 0)
            self.assertEqual(cfg.min_memory_used_percent, 0)
            self.assertIs(cfg.other_users_notify, True)
            self.assertIs(cfg.defer_when_idle, False)
            self.assertEqual(cfg.protected, ())
            self.assertEqual(cfg.protected_commands, ())
            self.assertEqual(cfg.stop_rules, ())
            self.assertEqual(cfg.quiet_hours, ())
            self.assertEqual(cfg.idle_group_limits, ())
            self.assertEqual(cfg.growth_limits, ())

    def test_unreadable_file_raises_instead_of_using_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            with patch.object(
                Path, "read_bytes", autospec=True, side_effect=PermissionError("denied")
            ) as read_bytes:
                # cli turns the OSError into exit status 2; it must never fall back to defaults.
                with self.assertRaises(PermissionError):
                    load_config(cfg_path)
                read_bytes.assert_called_once_with(cfg_path)

    def test_valid_config_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                'min_clones = 6\n'
                'ask_timeout_minutes = 5\n'
                'protected = ["my-daemon"]\n'
                'stop_rules = [["codex app-server", "codex app-server daemon stop"]]\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.min_clones, 6)
            self.assertEqual(cfg.ask_timeout_minutes, 5)
            self.assertEqual(cfg.protected, ("my-daemon",))
            self.assertEqual(
                cfg.stop_rules,
                (("codex app-server", "codex app-server daemon stop"),),
            )

    def test_protected_commands_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value, expected in (
                ("[]", ()),
                ('[["python3", "/home/u/backup.py"], ["node", "server.js"]]',
                 (("python3", "/home/u/backup.py"), ("node", "server.js"))),
                ('[[""]]', (("",),)),
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"protected_commands = {value}\n", encoding="utf-8")
                    self.assertEqual(load_config(cfg_path).protected_commands, expected)
            for value in (
                '"python3"', "1", "true", "{}", '["python3"]', "[[]]",
                '[["python3"], []]', '[["python3", 1]]', "[[false]]",
                '[[["python3"]]]', '[{command = "python3"}]',
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"protected_commands = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(ConfigError, "protected_commands"):
                        load_config(cfg_path)

    def test_nul_in_protections_and_command_limits(self) -> None:
        cases = {
            "protected": r'["worker", "bun\u0000app"]',
            "protected_commands": r'[["worker"], ["bun", "app\u0000--idle"]]',
            "idle_group_limits": r'[{command = ["bun\u0000app"], min_group_mb = 1}]',
            "growth_limits": r'[{command = ["bun", "app\u0000--idle"], min_growth_mb = 1}]',
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for key, value in cases.items():
                with self.subTest(key=key):
                    cfg_path.write_text(f"{key} = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(
                        ConfigError, rf"NUL.*'{key}'.*each argument in its own string",
                    ):
                        load_config(cfg_path)

    def test_quiet_hours_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value, expected in (
                ("[]", ()),
                ('["09:00", "17:30"]', ("09:00", "17:30")),
                ('["22:00", "07:00"]', ("22:00", "07:00")),
                ('["00:00", "23:59"]', ("00:00", "23:59")),
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"quiet_hours = {value}\n", encoding="utf-8")
                    self.assertEqual(load_config(cfg_path).quiet_hours, expected)
            for value in (
                '["22:00", "22:00"]', '["22:00"]', '["22:00", "07:00", "08:00"]',
                '"22:00"', "1", "{}", '["24:00", "07:00"]', '["22:60", "07:00"]',
                '["9:00", "17:00"]', '["09:00:00", "17:00"]', '["22:00", 7]',
                '["", "07:00"]', '["22:00", "07:00\\n"]',
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"quiet_hours = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(ConfigError, "quiet_hours"):
                        load_config(cfg_path)

    def test_idle_group_limits_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value, expected in (
                ("[]", ()),
                (('[{command = ["/usr/bin/bun", "--silent"], min_group_mb = 4096}, '
                  '{command = ["node"], min_group_mb = 0}]'),
                 ((("/usr/bin/bun", "--silent"), 4096), (("node",), 0))),
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"idle_group_limits = {value}\n", encoding="utf-8")
                    self.assertEqual(load_config(cfg_path).idle_group_limits, expected)
            for value in (
                '"bun"', "1", "{}", '[["bun"]]', '[{command = ["bun"]}]',
                '[{min_group_mb = 1}]', '[{command = [], min_group_mb = 1}]',
                '[{command = "bun", min_group_mb = 1}]',
                '[{command = ["bun", 1], min_group_mb = 1}]',
                '[{command = ["bun"], min_group_mb = -1}]',
                '[{command = ["bun"], min_group_mb = true}]',
                '[{command = ["bun"], min_group_mb = "1"}]',
                '[{command = ["bun"], min_group_mb = 1.5}]',
                '[{command = ["bun"], min_group_mb = 1, extra = 1}]',
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"idle_group_limits = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(ConfigError, "idle_group_limits"):
                        load_config(cfg_path)

    def test_growth_limits_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value, expected in (
                ("[]", ()),
                (('[{command = ["/usr/bin/java", "-jar"], min_growth_mb = 4096}, '
                  '{command = ["postgres"], min_growth_mb = 0}]'),
                 ((("/usr/bin/java", "-jar"), 4096), (("postgres",), 0))),
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"growth_limits = {value}\n", encoding="utf-8")
                    cfg = load_config(cfg_path)
                    self.assertEqual(cfg.growth_limits, expected)
                    self.assertEqual(cfg.idle_group_limits, ())
            for value in (
                '"java"', "1", "{}", '[["java"]]', '[{command = ["java"]}]',
                '[{min_growth_mb = 1}]', '[{command = [], min_growth_mb = 1}]',
                '[{command = "java", min_growth_mb = 1}]',
                '[{command = ["java", 1], min_growth_mb = 1}]',
                '[{command = ["java"], min_growth_mb = -1}]',
                '[{command = ["java"], min_growth_mb = true}]',
                '[{command = ["java"], min_growth_mb = "1"}]',
                '[{command = ["java"], min_growth_mb = 1.5}]',
                '[{command = ["java"], min_growth_mb = 1, extra = 1}]',
                # Each key accepts only its own limit field.
                '[{command = ["java"], min_group_mb = 1}]',
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"growth_limits = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(
                        ConfigError,
                        r"^Expected list of \{command = \[non-empty list of strings\], "
                        r"min_growth_mb = integer >= 0\} for key 'growth_limits'$",
                    ):
                        load_config(cfg_path)
            cfg_path.write_text(
                'idle_group_limits = [{command = ["bun"], min_growth_mb = 1}]\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                ConfigError,
                r"^Expected list of \{command = \[non-empty list of strings\], "
                r"min_group_mb = integer >= 0\} for key 'idle_group_limits'$",
            ):
                load_config(cfg_path)

    def test_unknown_key_raises_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text("bogus_key = 1\n", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("bogus_key", str(ctx.exception))

    def test_unknown_key_suggests_closest_valid_key(self) -> None:
        cases = {
            "protect = []\n": "Unknown configuration key: protect (did you mean 'protected'?)",
            "min_group_MB = 1\n": "Unknown configuration key: min_group_MB (did you mean 'min_group_mb'?)",
            "stop_rule = []\n": "Unknown configuration key: stop_rule (did you mean 'stop_rules'?)",
            "defer_when_idll = true\n": (
                "Unknown configuration key: defer_when_idll (did you mean 'defer_when_idle'?)"
            ),
            "bogus = 1\n": "Unknown configuration key: bogus",
        }
        for text, expected in cases.items():
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(text, encoding="utf-8")
                with self.assertRaises(ConfigError) as ctx:
                    load_config(cfg_path)
                self.assertEqual(str(ctx.exception), expected)

    def test_wrong_type_raises_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text('min_clones = "four"\n', encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("min_clones", str(ctx.exception))

    def test_protected_must_be_a_list_of_strings(self) -> None:
        # A bare string would iterate as characters and silently drop the protection.
        for text in ('protected = "bun"\n', "protected = [1]\n"):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(text, encoding="utf-8")
                with self.assertRaises(ConfigError) as ctx:
                    load_config(cfg_path)
                self.assertIn("'protected'", str(ctx.exception))

    def test_stop_rules_must_have_valid_container_and_item_shapes(self) -> None:
        for value in ('1', '"x"', '{ a = 1 }', '[["only-pattern"]]', '[{ pattern = "a" }]'):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(f"stop_rules = {value}\n", encoding="utf-8")
                with self.assertRaisesRegex(ConfigError, "stop_rules"):
                    load_config(cfg_path)

    def test_rule_shape_error_names_expected_fields(self) -> None:
        # A wrong field name or an array command names the accepted shapes, not "Invalid type".
        cases = (
            (('[[owner_stop_rules]]\npattern = "indexer.service"\n'
              'command = "systemctl --user stop indexer.service"\n'),
             "owner_stop_rules", "owner"),
            ('[[stop_rules]]\npatern = "x"\ncommand = "y"\n', "stop_rules", "pattern"),
            ('[[stop_rules]]\npattern = "x"\ncommand = ["pkill", "x"]\n', "stop_rules", "pattern"),
            ('owner_stop_rules = [{ pattern = "a", command = "stop" }]\n',
             "owner_stop_rules", "owner"),
        )
        for text, key, field in cases:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(text, encoding="utf-8")
                with self.assertRaises(ConfigError) as ctx:
                    load_config(cfg_path)
                self.assertEqual(
                    str(ctx.exception),
                    f'Expected ["<{field}>", "<command>"] string pairs, [[{key}]] tables with '
                    f"string '{field}' and 'command' keys, or \"<{field}>\" = \"<command>\" "
                    f"under [{key}] for key '{key}'",
                )

    def test_key_after_table_header_names_the_table(self) -> None:
        # A pasted protect: or limit: line below a table header belongs to that table in TOML.
        cases = (
            ('[stop_rules]\n"a" = "stop-a"\nprotected_commands = [["/usr/bin/foo"]]\n',
             "protected_commands", r"\[stop_rules\]"),
            (('[[stop_rules]]\npattern = "a"\ncommand = "stop-a"\n'
              'growth_limits = [{command = ["foo"], min_growth_mb = 1}]\n'),
             "growth_limits", r"\[\[stop_rules\]\]"),
            # Limit fields are exempt only inside the limit tables that own them.
            ('[[stop_rules]]\npattern = "a"\ncommand = "stop-a"\nmin_group_mb = 2048\n',
             "min_group_mb", r"\[\[stop_rules\]\]"),
            ('[owner_stop_rules]\n"app.service" = "stop-a"\nprotected = ["foo"]\n',
             "protected", r"\[owner_stop_rules\]"),
            (('[[owner_stop_rules]]\nowner = "app.service"\ncommand = "stop-a"\n'
              'protected = ["foo"]\n'),
             "protected", r"\[\[owner_stop_rules\]\]"),
            (('[[growth_limits]]\ncommand = ["java"]\nmin_growth_mb = 1\n'
              'protected_commands = [["/usr/bin/foo"]]\n'),
             "protected_commands", r"\[\[growth_limits\]\]"),
            (('[[idle_group_limits]]\ncommand = ["bun"]\nmin_group_mb = 1\n'
              'protected = ["foo"]\n'),
             "protected", r"\[\[idle_group_limits\]\]"),
            # check's dialog hint pasted at the end of a file that ends in a rule table.
            ('[stop_rules]\n"a" = "stop-a"\ndialog = "kdialog"\n',
             "dialog", r"\[stop_rules\]"),
            ('[owner_stop_rules]\n"app.service" = "stop-a"\ndialog = "zenity"\n',
             "dialog", r"\[owner_stop_rules\]"),
        )
        for text, inner, table in cases:
            with self.subTest(inner=inner, table=table), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(
                    ConfigError,
                    rf"^Key '{inner}' is inside the {table} table \(a key written after a "
                    r"table header belongs to that table\); move it above the first "
                    r"\[table\] or \[\[table\]\] header$",
                ):
                    load_config(cfg_path)
        # A string value under [stop_rules] is a pattern, even when it spells a key name.
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text('[stop_rules]\n"min_clones" = "stop-x"\n', encoding="utf-8")
            self.assertEqual(load_config(cfg_path).stop_rules, (("min_clones", "stop-x"),))

    def test_single_bracket_limit_table_keeps_shape_message(self) -> None:
        # Moving the limit field to the top level would change a global threshold, not fix
        # the table, so a single-bracket limit table keeps the shape message.
        cases = (
            ('[growth_limits]\ncommand = ["java"]\nmin_growth_mb = 1\n',
             ("Expected list of {command = [non-empty list of strings], "
              "min_growth_mb = integer >= 0} for key 'growth_limits'")),
            ('[idle_group_limits]\ncommand = ["bun"]\nmin_group_mb = 1\n',
             ("Expected list of {command = [non-empty list of strings], "
              "min_group_mb = integer >= 0} for key 'idle_group_limits'")),
        )
        for text, message in cases:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(text, encoding="utf-8")
                with self.assertRaises(ConfigError) as ctx:
                    load_config(cfg_path)
                self.assertEqual(str(ctx.exception), message)
        # Other keys inside a single-bracket limit table are still named with the table.
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text('[growth_limits]\ncommand = ["java"]\nprotected = ["foo"]\n',
                                encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertEqual(
                str(ctx.exception),
                "Key 'protected' is inside the [growth_limits] table (a key written after a "
                "table header belongs to that table); move it above the first [table] or "
                "[[table]] header",
            )

    def test_dialog_named_stop_rule_pattern_stays_a_rule(self) -> None:
        # Only a dialog tool name under a `dialog` key is a pasted hint; a real command stays a rule.
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text('[stop_rules]\n"dialog" = "pkill -x dialog-helper"\n',
                                encoding="utf-8")
            self.assertEqual(load_config(cfg_path).stop_rules,
                             (("dialog", "pkill -x dialog-helper"),))
            cfg_path.write_text(
                '[owner_stop_rules]\n"dialog" = "systemctl --user stop dialog.service"\n',
                encoding="utf-8",
            )
            self.assertEqual(load_config(cfg_path).owner_stop_rules,
                             (("dialog", "systemctl --user stop dialog.service"),))

    def test_rule_table_with_field_keys_names_double_brackets(self) -> None:
        # `[stop_rules]` written for `[[stop_rules]]` must not load "pattern"/"command" as rules.
        cases = (
            (('[stop_rules]\npattern = "\\\\.codex/plugins/cache/context-mode/.*/start\\\\.mjs"\n'
              'command = "codex app-server daemon stop"\n'), "stop_rules", "pattern"),
            (('[owner_stop_rules]\nowner = "indexer.service"\n'
              'command = "systemctl --user stop indexer.service"\n'),
             "owner_stop_rules", "owner"),
            ('stop_rules = {pattern = "a", command = "b"}\n', "stop_rules", "pattern"),
        )
        for text, key, field in cases:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(
                    ConfigError,
                    rf"^Key '{key}' holds '{field}' and 'command' keys under one \[{key}\] "
                    rf"header; write \[\[{key}\]\] above each rule, or "
                    rf"\"<{field}>\" = \"<command>\" under \[{key}\]$",
                ):
                    load_config(cfg_path)
        # Table-form pattern and owner rules that only spell key names still load.
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for text, attr, expected in (
                ('[stop_rules]\n"min_clones" = "stop-x"\n', "stop_rules",
                 (("min_clones", "stop-x"),)),
                ('[stop_rules]\n"dialog" = "pkill -x dialog-helper"\n', "stop_rules",
                 (("dialog", "pkill -x dialog-helper"),)),
                ('[owner_stop_rules]\n"dialog" = "systemctl --user stop dialog.service"\n',
                 "owner_stop_rules", (("dialog", "systemctl --user stop dialog.service"),)),
                ('[stop_rules]\n"command" = "stop-x"\n', "stop_rules", (("command", "stop-x"),)),
            ):
                with self.subTest(text=text):
                    cfg_path.write_text(text, encoding="utf-8")
                    self.assertEqual(getattr(load_config(cfg_path), attr), expected)

    def test_invalid_toml_raises_config_error(self) -> None:
        for raw in (b"min_clones = \n", b"\xff"):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as tmp:
                cfg_path = Path(tmp) / "config.toml"
                cfg_path.write_bytes(raw)
                with self.assertRaises(ConfigError) as ctx:
                    load_config(cfg_path)
                self.assertIn("Invalid TOML", str(ctx.exception))

    def test_boolean_is_not_an_integer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text("term_timeout = true\n", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("Expected integer for key 'term_timeout'", str(ctx.exception))

    def test_integer_keys_below_minimum_raise_config_error(self) -> None:
        cases = (
            ("min_clones", 2),
            ("min_age_hours", 0),
            ("min_group_mb", 0),
            ("history_hours", 1),
            ("min_growth_mb", 0),
            ("term_timeout", 0),
            ("ignore_for_hours", 0),
            ("ask_timeout_minutes", 1),
            ("other_users_min_mb", 0),
            ("min_memory_pressure", 0),
            ("min_memory_used_percent", 0),
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for key, min_val in cases:
                with self.subTest(key=key, case="below_minimum"):
                    cfg_path.write_text(
                        f"{key} = {min_val - 1}\n", encoding="utf-8"
                    )
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(cfg_path)
                    self.assertIn(key, str(ctx.exception))
                    self.assertIn(
                        f"Expected integer >= {min_val} for key '{key}'",
                        str(ctx.exception),
                    )

                with self.subTest(key=key, case="at_minimum"):
                    cfg_path.write_text(
                        f"{key} = {min_val}\n", encoding="utf-8"
                    )
                    cfg = load_config(cfg_path)
                    self.assertEqual(getattr(cfg, key), min_val)

            with self.subTest(key="ask_timeout_minutes", case="wrong_type"):
                cfg_path.write_text(
                    'ask_timeout_minutes = "ten"\n', encoding="utf-8"
                )
                with self.assertRaises(ConfigError) as ctx:
                    load_config(cfg_path)
                self.assertIn("ask_timeout_minutes", str(ctx.exception))

            for key in ("min_memory_pressure", "min_memory_used_percent"):
                for bad in ("2.5", '"10"', "true", "[]"):
                    with self.subTest(key=key, bad=bad):
                        cfg_path.write_text(f"{key} = {bad}\n", encoding="utf-8")
                        with self.assertRaisesRegex(
                            ConfigError,
                            f"Expected integer for key '{key}'",
                        ):
                            load_config(cfg_path)

    def test_pressure_threshold_percentage_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value in (0, 100):
                with self.subTest(value=value):
                    cfg_path.write_text(f"min_memory_pressure = {value}\n", encoding="utf-8")
                    self.assertEqual(load_config(cfg_path).min_memory_pressure, value)

            cfg_path.write_text("min_memory_pressure = 101\n", encoding="utf-8")
            with self.assertRaisesRegex(
                ConfigError, "Expected integer <= 100 for key 'min_memory_pressure'"
            ):
                load_config(cfg_path)

    def test_memory_used_percent_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value in (0, 80, 100):
                with self.subTest(value=value):
                    cfg_path.write_text(
                        f"min_memory_used_percent = {value}\n", encoding="utf-8"
                    )
                    self.assertEqual(load_config(cfg_path).min_memory_used_percent, value)

            cfg_path.write_text("min_memory_used_percent = 101\n", encoding="utf-8")
            with self.assertRaisesRegex(
                ConfigError, "Expected integer <= 100 for key 'min_memory_used_percent'"
            ):
                load_config(cfg_path)

    def test_duration_upper_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for key, maximum in (
                ("min_age_hours", 876_000),
                ("history_hours", 876_000),
                ("term_timeout", 3_153_600_000),
                ("ignore_for_hours", 876_000),
                ("ask_timeout_minutes", 35_790),
            ):
                with self.subTest(key=key):
                    cfg_path.write_text(f"{key} = {maximum}\n", encoding="utf-8")
                    self.assertEqual(getattr(load_config(cfg_path), key), maximum)
                    cfg_path.write_text(f"{key} = {maximum + 1}\n", encoding="utf-8")
                    with self.assertRaisesRegex(ConfigError, key):
                        load_config(cfg_path)

            cfg_path.write_text("term_timeout = " + "9" * 5000 + "\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

    def test_other_users_notify_accepts_bool_and_rejects_int(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text("other_users_notify = true\n", encoding="utf-8")
            self.assertIs(load_config(cfg_path).other_users_notify, True)

            cfg_path.write_text("other_users_notify = false\n", encoding="utf-8")
            self.assertIs(load_config(cfg_path).other_users_notify, False)

            cfg_path.write_text("other_users_notify = 1\n", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("other_users_notify", str(ctx.exception))

    def test_other_users_notify_rejects_quoted_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text('other_users_notify = "false"\n', encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "other_users_notify"):
                load_config(cfg_path)

    def test_defer_when_idle_accepts_bool_and_rejects_int(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text("defer_when_idle = true\n", encoding="utf-8")
            self.assertIs(load_config(cfg_path).defer_when_idle, True)

            cfg_path.write_text("defer_when_idle = false\n", encoding="utf-8")
            self.assertIs(load_config(cfg_path).defer_when_idle, False)

            cfg_path.write_text("defer_when_idle = 1\n", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("defer_when_idle", str(ctx.exception))

    def test_defer_when_idle_rejects_quoted_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text('defer_when_idle = "false"\n', encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "defer_when_idle"):
                load_config(cfg_path)

    def test_dialog_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value in ("zenity", "kdialog"):
                with self.subTest(value=value):
                    cfg_path.write_text(f'dialog = "{value}"\n', encoding="utf-8")
                    self.assertEqual(load_config(cfg_path).dialog, value)
            for value in (
                '""', '"yad"', '"ZENITY"', '"KDialog"', '"kdialog "',
                "1", "true", "false", "[]", '["kdialog"]', "{}",
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"dialog = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(ConfigError, "dialog"):
                        load_config(cfg_path)

    def test_valid_stop_rules_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                '[[stop_rules]]\n'
                'pattern = "app1"\n'
                'command = "stop-app1"\n'
                '[[stop_rules]]\n'
                'pattern = "app2"\n'
                'command = "stop-app2"\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            self.assertEqual(
                cfg.stop_rules,
                (("app1", "stop-app1"), ("app2", "stop-app2")),
            )

            cfg_path.write_text(
                '[stop_rules]\n'
                '"app3" = "stop-app3 \'\'"\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.stop_rules, (("app3", "stop-app3 ''"),))

    def test_invalid_stop_rules_pattern_raises_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for pattern in ("(", "a{9999999999}"):
                with self.subTest(pattern=pattern):
                    cfg_path.write_text(
                        f"stop_rules = [{[pattern, 'true']!r}]\n",
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(cfg_path)
                    self.assertIn(pattern, str(ctx.exception))

    def test_example_uncommented_matches_defaults(self) -> None:
        text = _EXAMPLE.read_text(encoding="utf-8")
        self.assertEqual(load_config(_EXAMPLE), Config())
        assignments: list[str] = []
        for field in fields(Config):
            found = [
                line[2:]
                for line in text.splitlines()
                if line.startswith(f"# {field.name} = ")
            ]
            self.assertEqual(len(found), 1, field.name)
            assignments.append(found[0])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text("\n".join(assignments) + "\n", encoding="utf-8")
            self.assertEqual(load_config(path), Config())

    def test_double_hash_examples_load(self) -> None:
        examples = [
            line[3:]
            for line in _EXAMPLE.read_text(encoding="utf-8").splitlines()
            if line.startswith("## ")
        ]
        self.assertTrue(examples)
        keys = [example.split(" = ", 1)[0] for example in examples]
        defaults = Config()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            for key, example in zip(keys, examples, strict=True):
                with self.subTest(key=key):
                    path.write_text(example + "\n", encoding="utf-8")
                    cfg = load_config(path)
                    self.assertNotEqual(
                        getattr(cfg, key), getattr(defaults, key)
                    )
            path.write_text("\n".join(examples) + "\n", encoding="utf-8")
            cfg = load_config(path)
            for key in keys:
                with self.subTest(combined=key):
                    self.assertNotEqual(
                        getattr(cfg, key), getattr(defaults, key)
                    )
        self.assertEqual(len(keys), len(set(keys)), keys)

    def test_invalid_stop_rules_command_raises_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for cmd in (
                "", "   ", "echo 'unbalanced", "''", "'' arg",
                r"ec\u0000ho", r"echo ok a\u0000b",
            ):
                with self.subTest(cmd=cmd):
                    cfg_path.write_text(
                        f'stop_rules = [["valid-pattern", "{cmd}"]]\n',
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ConfigError, "stop_rules"):
                        load_config(cfg_path)

    def test_valid_owner_stop_rules_shapes(self) -> None:
        expected = (
            ("indexer.service", "systemctl --user stop indexer.service"),
            ("org.example.App", "flatpak kill org.example.App"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for text in (
                (
                    'owner_stop_rules = [\n'
                    '  ["indexer.service", "systemctl --user stop indexer.service"],\n'
                    '  ["org.example.App", "flatpak kill org.example.App"],\n'
                    ']\n'
                ),
                (
                    '[[owner_stop_rules]]\n'
                    'owner = "indexer.service"\n'
                    'command = "systemctl --user stop indexer.service"\n'
                    '[[owner_stop_rules]]\n'
                    'owner = "org.example.App"\n'
                    'command = "flatpak kill org.example.App"\n'
                ),
                (
                    '[owner_stop_rules]\n'
                    '"indexer.service" = "systemctl --user stop indexer.service"\n'
                    '"org.example.App" = "flatpak kill org.example.App"\n'
                ),
            ):
                with self.subTest(text=text):
                    cfg_path.write_text(text, encoding="utf-8")
                    cfg = load_config(cfg_path)
                    self.assertEqual(cfg.owner_stop_rules, expected)
                    self.assertEqual(cfg.stop_rules, ())

    def test_invalid_owner_stop_rules_raise_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            for value in (
                '1', '"x"', '{ a = 1 }', '[["only-owner"]]', '[{ owner = "a" }]',
                '[{ pattern = "a", command = "stop" }]',
                '[["", "stop"]]', '[["   ", "stop"]]', '[["\\t", "stop"]]',
                '[["app", ""]]', '[["app", "   "]]', '[["app", "stop \'unbalanced"]]',
                '[["app", "\'\' arg"]]', '[["app", "ec\\u0000ho"]]',
            ):
                with self.subTest(value=value):
                    cfg_path.write_text(f"owner_stop_rules = {value}\n", encoding="utf-8")
                    with self.assertRaisesRegex(ConfigError, "'owner_stop_rules'"):
                        load_config(cfg_path)

    def test_protected_name_longer_than_comm_raises_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                'protected = ["my-backup-helper"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("my-backup-helper", str(ctx.exception))
            cfg_path.write_text(
                'protected = ["my-backup-helpe"]\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.protected, ("my-backup-helpe",))


if __name__ == "__main__":
    unittest.main()
