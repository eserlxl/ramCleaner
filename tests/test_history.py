# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock, call, patch

from ramcleaner.history import (
    append_scan,
    default_history_path,
    load_history,
    write_json_atomic,
)
from ramcleaner.watch import load_ignored


class HistoryTest(unittest.TestCase):
    def test_atomic_append_and_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "history.json"
            old = {"time": 1000, "procs": {"10:100": 50}, "zombies": []}
            stale = {"time": 6399, "procs": {"10:100": 90}, "zombies": []}
            boundary = {"time": 6400, "procs": {"10:100": 100}, "zombies": ["11:101"]}
            current = {"time": 10000, "procs": {"10:100": 200}, "zombies": ["11:101"],
                       "zombie_parents": {"11:101": "10:100"}, "exe_ids": {"10:100": "8:123"}}
            future = {"time": 10000 + 3 * 3600, "procs": {"12:100": 1}, "zombies": []}
            append_scan(path, old, keep_hours=1, now=1000)
            append_scan(path, stale, keep_hours=24, now=6399)
            append_scan(path, boundary, keep_hours=24, now=6400)
            append_scan(path, future, keep_hours=24, now=future["time"])
            real_replace = os.replace

            def check_replace(source, target):
                self.assertEqual(source.parent, path.parent)
                self.assertEqual(target, path)
                self.assertEqual(load_history(path), [old, stale, boundary, future])
                self.assertEqual(json.loads(source.read_text(encoding="utf-8")),
                                 [boundary, current])
                real_replace(source, target)

            with patch("ramcleaner.history.os.replace", side_effect=check_replace) as replace:
                append_scan(path, current, keep_hours=1, now=10000)
            replace.assert_called_once()
            self.assertEqual(load_history(path), [boundary, current])
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_atomic_write_sync_order_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            calls = Mock()
            calls.replace.side_effect = os.replace
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=tmp, delete=False
            ) as stream:
                source = Path(stream.name)
                calls.flush.side_effect = stream.flush

                def fsync(fd: int) -> None:
                    if os.path.samefile(fd, path.parent):
                        calls.directory_fsync()
                    else:
                        self.assertTrue(os.path.samefile(fd, source))
                        self.assertEqual(json.loads(source.read_text(encoding="utf-8")), "old")
                        calls.file_fsync()

                with (
                    patch("ramcleaner.history.tempfile.NamedTemporaryFile", return_value=stream),
                    patch.object(stream, "flush", calls.flush),
                    patch("ramcleaner.history.os.fsync", fsync),
                    patch("ramcleaner.history.os.replace", calls.replace),
                ):
                    write_json_atomic(path, "old")
            self.assertEqual(calls.mock_calls, [
                call.flush(),
                call.file_fsync(),
                call.replace(source, path),
                call.directory_fsync(),
            ])

            for effects, expected in (
                ([OSError("file fsync failed")], "old"),
                ([None, OSError("directory fsync failed")], "new"),
            ):
                with self.subTest(error=effects[-1]):
                    with (
                        patch("ramcleaner.history.os.fsync", side_effect=effects),
                        self.assertRaises(OSError) as raised,
                    ):
                        write_json_atomic(path, "new")
                    self.assertIs(raised.exception, effects[-1])
                    self.assertEqual(json.loads(path.read_text(encoding="utf-8")), expected)
                    self.assertEqual(list(path.parent.iterdir()), [path])

    def test_failed_replace_preserves_history_and_removes_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            entry = {"time": 1000, "procs": {}, "zombies": []}
            append_scan(path, entry, 24, 1000)
            with (
                patch("ramcleaner.history.os.replace", side_effect=OSError("replace failed")),
                self.assertRaises(OSError),
            ):
                append_scan(path, {**entry, "time": 2000}, 24, 2000)
            self.assertEqual(load_history(path), [entry])
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_unreadable_history_blocks_append(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            original = b'[{"time": 1000, "procs": {"10:100": 50}, "zombies": []}]\n'
            path.write_bytes(original)
            entry = {"time": 2000, "procs": {}, "zombies": []}
            with (
                patch.object(Path, "read_text", side_effect=PermissionError("denied")),
                self.assertRaises(PermissionError),
            ):
                append_scan(path, entry, keep_hours=24, now=2000)
            self.assertEqual(path.read_bytes(), original)

    def test_malformed_history_is_empty_with_one_warning(self) -> None:
        malformed = (
            "{broken", "{}", "[null]", '[{"time": 1}]',
            '[{"time": 1, "procs": {"10:100": "bad"}, "zombies": []}]',
            '[{"time": 1, "procs": {}, "exe_ids": null, "zombies": []}]',
            '[{"time": 1, "procs": {}, "exe_ids": {"10:100": "8:123"}, "zombies": []}]',
            '[{"time": 1, "procs": {"10:100": 1}, "exe_ids": {"10:100": "123"}, "zombies": []}]',
            '[{"time": 1, "procs": {}, "stack_ids": null, "zombies": []}]',
            '[{"time": 1, "procs": {}, "stack_ids": {"10:100": "01234567"}, "zombies": []}]',
            '[{"time": 1, "procs": {"10:100": 1}, "stack_ids": {"10:100": false}, "zombies": []}]',
            '[{"time": 1, "procs": {"10:100": 1}, "stack_ids": {"10:100": "bad"}, "zombies": []}]',
            '[{"time": NaN, "procs": {}, "zombies": []}]',
            '[{"time": 1, "procs": {}, "zombies": [null]}]',
            '[{"time": 1, "procs": {}, "zombies": [], "zombie_parents": null}]',
            '[{"time": 1, "procs": {}, "zombies": [], "zombie_parents": {"1:2": "3:4"}}]',
            '[{"time": 1, "procs": {}, "zombies": ["1:2"], "zombie_parents": {"1:2": "3"}}]',
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            for content in malformed:
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        self.assertEqual(load_history(path), [])
                    self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                    self.assertIn("Warning:", stderr.getvalue())
            entry = {"time": 1000, "procs": {}, "zombies": []}
            with redirect_stderr(io.StringIO()):
                append_scan(path, entry, 24, 1000)
            self.assertEqual(load_history(path), [entry])

    def test_missing_history_is_empty_and_unreadable_history_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(load_history(path), [])
            self.assertEqual(stderr.getvalue(), "")
            with (
                patch.object(Path, "read_text", side_effect=PermissionError("denied")),
                redirect_stderr(stderr),
            ):
                self.assertEqual(load_history(path), [])
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)

    def test_keep_corrupt_moves_only_parse_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            kept = Path(tmp) / "history.json.corrupt"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(load_history(path, keep_corrupt=True), [])
            self.assertEqual(stderr.getvalue(), "")
            self.assertFalse(kept.exists())
            path.write_bytes(b"[]")
            with (
                patch.object(Path, "read_text", side_effect=PermissionError("denied")),
                redirect_stderr(stderr),
            ):
                self.assertEqual(load_history(path, keep_corrupt=True), [])
            self.assertEqual(path.read_bytes(), b"[]")
            self.assertFalse(kept.exists())
            path.write_bytes(b"{broken")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(load_history(path), [])
            self.assertEqual(path.read_bytes(), b"{broken")
            self.assertFalse(kept.exists())
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(load_history(path, keep_corrupt=True), [])
            self.assertFalse(path.exists())
            self.assertEqual(kept.read_bytes(), b"{broken")
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
            self.assertIn(f"kept as {kept}", stderr.getvalue())

    def test_nested_state_uses_corrupt_recovery(self) -> None:
        depth = 100_000
        nested = b"[" * depth + b"]" * depth
        cases = (("history", load_history, []), ("ignored", load_ignored, {}))
        for name, loader, empty in cases:
            for recover in (False, True):
                with self.subTest(name=name, recover=recover), tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / f"{name}.json"
                    kept = path.with_suffix(".json.corrupt")
                    path.write_bytes(nested)
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        result = loader(path, keep_corrupt=recover, for_update=recover)
                    self.assertEqual(result, empty)
                    self.assertIn(f"Warning: cannot read {name} {path}", stderr.getvalue())
                    if recover:
                        self.assertIn(f"kept as {kept}", stderr.getvalue())
                        self.assertEqual(kept.read_bytes(), nested)
                        self.assertFalse(path.exists())
                    else:
                        self.assertEqual(path.read_bytes(), nested)
                        self.assertFalse(kept.exists())

    def test_append_scan_keeps_corrupt_history_before_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            kept = Path(tmp) / "history.json.corrupt"
            original = b'[{"time": 1, "procs": {"10:100": "bad"}, "zombies": []}]'
            path.write_bytes(original)
            entry = {"time": 1000, "procs": {}, "zombies": []}
            with redirect_stderr(io.StringIO()):
                append_scan(path, entry, 24, 1000)
            self.assertEqual(kept.read_bytes(), original)
            self.assertEqual(load_history(path), [entry])

    def test_null_zombies_is_empty_with_one_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            path.write_text(
                '[{"time": 1000, "procs": {}, "zombies": null}]', encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(load_history(path), [])
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
            self.assertIn("Warning:", stderr.getvalue())

    def test_boot_id_nonempty_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            entry = {"time": 1000, "procs": {}, "zombies": [], "boot_id": "boot-a"}
            path.write_text(json.dumps([entry]), encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(load_history(path), [entry])
            self.assertEqual(stderr.getvalue(), "")

    def test_boot_id_omitted_or_null_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            omitted = {"time": 1000, "procs": {}, "zombies": []}
            null = {"time": 2000, "procs": {}, "zombies": [], "boot_id": None}
            path.write_text(json.dumps([omitted, null]), encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(load_history(path), [omitted, null])
            self.assertEqual(stderr.getvalue(), "")

    def test_boot_id_malformed_rejected(self) -> None:
        malformed = (
            '[{"time": 1, "procs": {}, "zombies": [], "boot_id": ""}]',
            '[{"time": 1, "procs": {}, "zombies": [], "boot_id": 1}]',
            '[{"time": 1, "procs": {}, "zombies": [], "boot_id": true}]',
            '[{"time": 1, "procs": {}, "zombies": [], "boot_id": []}]',
            '[{"time": 1, "procs": {}, "zombies": [], "boot_id": {}}]',
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            for content in malformed:
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        self.assertEqual(load_history(path), [])
                    self.assertEqual(len(stderr.getvalue().splitlines()), 1)
                    self.assertIn("Warning:", stderr.getvalue())

    def test_write_json_atomic_mode_0600_despite_umask(self) -> None:
        previous = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                new_path = Path(tmp) / "history.json"
                write_json_atomic(new_path, [])
                self.assertEqual(stat.S_IMODE(new_path.stat().st_mode), 0o600)
                existing = Path(tmp) / "ignored.json"
                existing.write_text("{}", encoding="utf-8")
                existing.chmod(0o644)
                write_json_atomic(existing, {})
                self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o600)
        finally:
            os.umask(previous)

    def test_default_state_path(self) -> None:
        with patch.dict(os.environ, {"XDG_STATE_HOME": "/fixture/state"}):
            self.assertEqual(default_history_path(), Path("/fixture/state/ramcleaner/history.json"))
        with patch.dict(os.environ, {}, clear=True), patch.object(Path, "home", return_value=Path("/fixture")):
            self.assertEqual(default_history_path(), Path("/fixture/.local/state/ramcleaner/history.json"))

    def test_empty_xdg_state_home_uses_home_state_directory(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"HOME": tmp, "XDG_STATE_HOME": ""}, clear=True),
        ):
            self.assertEqual(
                default_history_path(),
                Path(tmp) / ".local/state/ramcleaner/history.json",
            )


if __name__ == "__main__":
    unittest.main()
