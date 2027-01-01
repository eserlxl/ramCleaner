# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import dataclasses
import fcntl
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ramcleaner
import ramcleaner.cli
from ramcleaner.actions import StopResult, run_approved_stop
from ramcleaner.config import _DIALOG_TOOLS, Config, load_config
from ramcleaner.detect import Finding, detect
from ramcleaner.procscan import scan_processes
from tests.fakeproc import build_tree

REPO_ROOT = Path(__file__).resolve().parents[1]
_needs_aur = unittest.skipUnless((REPO_ROOT / "aur").is_dir(), "aurgen release archives leave out aur/")


def _checkout_launcher_mode_ok(mode: int) -> bool:
    """Allow group write access on a readable, executable checkout launcher."""
    owner_rx = stat.S_IRUSR | stat.S_IXUSR
    if mode & owner_rx != owner_rx:
        return False
    if mode & stat.S_IWOTH:
        return False
    # Every execute bit must come with its matching read bit.
    return (mode & 0o111) & ~((mode & 0o444) >> 2) == 0


@unittest.skipIf(shutil.which("make") is None, "make is not installed")
class InstallTest(unittest.TestCase):
    def _clean_env(self) -> dict[str, str]:
        # An outer make can pass install paths through both the environment and its flags.
        excluded = {
            "PYTHONPATH", "XDG_DATA_HOME",
            "DESTDIR", "PREFIX", "BINDIR", "LIBDIR", "USERUNITDIR",
            "MAKEFLAGS", "GNUMAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKEFILES",
        }
        env = {k: v for k, v in os.environ.items() if k not in excluded}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def test_checkout_launcher_help(self) -> None:
        launcher = REPO_ROOT / "bin" / "ramcleaner"
        self.assertTrue(
            _checkout_launcher_mode_ok(stat.S_IMODE(launcher.stat().st_mode)),
            oct(stat.S_IMODE(launcher.stat().st_mode)),
        )
        self.assertTrue(os.access(launcher, os.R_OK | os.X_OK))
        res = subprocess.run(
            [str(launcher), "report", "--help"],
            cwd=REPO_ROOT,
            env=self._clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("usage: ramcleaner report", res.stdout)

    def test_checkout_launcher_mode_rules(self) -> None:
        accepted = (0o700, 0o750, 0o755, 0o775, 0o500)
        rejected = (0o644, 0o600, 0o100, 0o757, 0o711, 0o751)
        for mode in accepted:
            with self.subTest(mode=oct(mode)):
                self.assertTrue(_checkout_launcher_mode_ok(mode))
        for mode in rejected:
            with self.subTest(mode=oct(mode)):
                self.assertFalse(_checkout_launcher_mode_ok(mode))

    def test_make_install_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destdir = Path(tmp) / "stage"
            outside_cwd = Path(tmp) / "work"
            outside_cwd.mkdir()

            install_res = subprocess.run(
                ["make", "install", f"DESTDIR={destdir}", "PREFIX=/usr"],
                cwd=REPO_ROOT,
                env=self._clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(install_res.returncode, 0, install_res.stderr)

            bin_file = destdir / "usr" / "bin" / "ramcleaner"
            self.assertTrue(bin_file.is_file())
            self.assertEqual(stat.S_IMODE(bin_file.stat().st_mode), 0o755)

            pkg_dir = destdir / "usr" / "lib" / "ramcleaner" / "ramcleaner"
            source_py = sorted(p.name for p in (REPO_ROOT / "ramcleaner").glob("*.py"))
            installed_py = sorted(p.name for p in pkg_dir.glob("*.py"))
            self.assertEqual(installed_py, source_py)
            for name in installed_py:
                self.assertEqual(stat.S_IMODE((pkg_dir / name).stat().st_mode), 0o644)

            unit_dir = destdir / "usr" / "lib" / "systemd" / "user"
            service_file = unit_dir / "ramcleaner-watch.service"
            timer_file = unit_dir / "ramcleaner-watch.timer"
            self.assertTrue(service_file.is_file())
            self.assertTrue(timer_file.is_file())
            self.assertEqual(stat.S_IMODE(service_file.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(timer_file.stat().st_mode), 0o644)

            example = destdir / "usr" / "share" / "ramcleaner" / "config.example.toml"
            self.assertTrue(example.is_file())
            self.assertFalse(os.path.lexists(pkg_dir.parent / "config.example.toml"))
            self.assertEqual(stat.S_IMODE(example.stat().st_mode), 0o644)
            self.assertEqual(
                example.read_bytes(),
                (REPO_ROOT / "config.example.toml").read_bytes(),
            )

            service_text = service_file.read_text(encoding="utf-8")
            service_lines = [line.strip() for line in service_text.splitlines()]
            self.assertIn("Type=oneshot", service_lines)
            self.assertIn("Environment=PYTHONUNBUFFERED=1", service_lines)
            self.assertIn("ExecStart=/usr/bin/ramcleaner watch", service_lines)
            self.assertIn("TimeoutStartSec=infinity", service_lines)
            self.assertIn("SuccessExitStatus=143", service_lines)
            self.assertNotIn("[Install]", service_lines)
            self.assertNotIn("@BINDIR@", service_text)

            timer_lines = [
                line.strip()
                for line in timer_file.read_text(encoding="utf-8").splitlines()
            ]
            self.assertIn("OnBootSec=10min", timer_lines)
            self.assertIn("OnUnitActiveSec=15min", timer_lines)
            self.assertIn("WantedBy=timers.target", timer_lines)

            help_res = subprocess.run(
                [str(bin_file), "--help"],
                cwd=outside_cwd,
                env=self._clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(help_res.returncode, 0, help_res.stderr)
            self.assertIn("usage: ramcleaner", help_res.stdout)

            uninstall_res = subprocess.run(
                ["make", "uninstall", f"DESTDIR={destdir}", "PREFIX=/usr"],
                cwd=REPO_ROOT,
                env=self._clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(uninstall_res.returncode, 0, uninstall_res.stderr)
            remaining_files = [p for p in destdir.rglob("*") if p.is_file()]
            self.assertEqual(remaining_files, [])
            self.assertFalse((destdir / "usr" / "lib" / "ramcleaner").exists())

    def test_install_preserves_existing_directory_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "usr"
            root.mkdir()
            root.chmod(0o2750)  # New directories would inherit the setgid bit.
            for existing in (False, True):
                result = subprocess.run(
                    ["make", "install", f"DESTDIR={tmp}", "PREFIX=/usr"],
                    cwd=REPO_ROOT, env=self._clean_env(), umask=0o077,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                for parent in ("lib", "lib/systemd", "share"):
                    self.assertEqual((root / parent).stat().st_mode & 0o777, 0o755, parent)
                for directory, mode in (
                    ("bin", 0o700), ("lib/ramcleaner", 0o2750), ("lib/ramcleaner/ramcleaner", 0o750),
                    ("lib/systemd/user", 0o775), ("share/ramcleaner", 0o770),
                ):
                    with self.subTest(directory=directory, existing=existing):
                        path = root / directory
                        expected = mode if existing else 0o755
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), expected)
                        if not existing:
                            path.chmod(mode)

    def test_launcher_runs_through_linked_bindir(self) -> None:
        home = "/home/someone"
        with tempfile.TemporaryDirectory() as tmp:
            staged_home = Path(f"{tmp}{home}")
            bindir = staged_home / ".local/bin"
            bindir.parent.mkdir(parents=True)
            real_bindir = staged_home / "bin"
            real_bindir.mkdir()
            bindir.symlink_to("../bin", target_is_directory=True)

            result = subprocess.run(
                ["make", "install", f"DESTDIR={tmp}", f"PREFIX={home}/.local"],
                cwd=REPO_ROOT, env={**self._clean_env(), "HOME": home},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            # A file link must reach its checkout even with a lib directory beside bin.
            (staged_home / "lib/ramcleaner").mkdir(parents=True)
            checkout_link = real_bindir / "checkout-ramcleaner"
            checkout_link.symlink_to(REPO_ROOT / "bin/ramcleaner")
            for launcher in (bindir / "ramcleaner", checkout_link):
                with self.subTest(launcher=launcher):
                    result = subprocess.run(
                        [sys.executable, "-ISB", launcher, "--version"],
                        cwd=tmp, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), f"ramcleaner {ramcleaner.__version__}")

    def test_install_preserves_linked_checkout(self) -> None:
        self._check_linked_checkout("install")

    def test_uninstall_preserves_linked_checkout(self) -> None:
        self._check_linked_checkout("uninstall")

    def _check_linked_checkout(self, make_target: str) -> None:
        home = "/home/someone"
        prefix = f"{home}/.local"
        for linked_dir in (".", "ramcleaner"):
            with self.subTest(linked_dir=linked_dir), tempfile.TemporaryDirectory() as tmp:
                # The install source is REPO_ROOT, separate from this edited checkout.
                checkout = Path(tmp) / "checkout"
                originals = {
                    checkout / "ramcleaner/cli.py": b"# uncommitted CLI edit\n",
                    checkout / "ramcleaner/__init__.py": b"# uncommitted package edit\n",
                    checkout / "ramcleaner/__pycache__/sentinel": b"\x00cache\xff",
                    checkout / "config.example.toml": b"# local example\n",
                }
                for path, content in originals.items():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)

                staged_prefix = Path(f"{tmp}{prefix}")
                link = staged_prefix / "lib/ramcleaner" / linked_dir
                link.parent.mkdir(parents=True)
                link.symlink_to(checkout / linked_dir, target_is_directory=True)
                launcher = staged_prefix / "bin/ramcleaner"
                launcher.parent.mkdir()
                launcher_content = b"#!/bin/sh\nexit 42\n"
                launcher.write_bytes(launcher_content)
                launcher.chmod(0o755)

                result = subprocess.run(
                    ["make", make_target, f"DESTDIR={tmp}", f"PREFIX={prefix}",
                     f"LIBDIR={prefix}/lib/ramcleaner/"],
                    cwd=REPO_ROOT, env={**self._clean_env(), "HOME": home},
                    capture_output=True, text=True, check=False,
                )
                if make_target == "install":
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(f"symlink {link}\n", result.stderr)
                    self.assertEqual(link.readlink(), checkout / linked_dir)
                    self.assertEqual(launcher.read_bytes(), launcher_content)
                    self.assertTrue(os.access(launcher, os.X_OK))
                    self.assertFalse((staged_prefix / "share/ramcleaner").exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(os.path.lexists(link), link)
                    self.assertFalse(os.path.lexists(launcher), launcher)
                for path, content in originals.items():
                    self.assertEqual(path.read_bytes(), content, path)

    def test_install_preserves_service_symlink_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destdir = Path(tmp) / "stage"
            service = destdir / "usr/lib/systemd/user/ramcleaner-watch.service"
            service.parent.mkdir(parents=True)
            target = Path(tmp) / "private.service"
            original = b"[Service]\nExecStart=/usr/bin/private-watch\n"
            target.write_bytes(original)
            target.chmod(0o600)
            service.symlink_to(target)

            result = subprocess.run(
                ["make", "install", f"DESTDIR={destdir}", "PREFIX=/usr", "BINDIR=/usr/libexec"],
                cwd=REPO_ROOT, env=self._clean_env(),
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            mode = service.lstat().st_mode
            self.assertTrue(stat.S_ISREG(mode))
            self.assertEqual(stat.S_IMODE(mode), 0o644)
            self.assertIn(
                "ExecStart=/usr/libexec/ramcleaner watch",
                service.read_text(encoding="utf-8").splitlines(),
            )

    def test_timer_install_is_one_static_copy(self) -> None:
        timer_name = "ramcleaner-watch.timer"
        with tempfile.TemporaryDirectory() as destdir:
            result = subprocess.run(
                ["make", "--trace", "install", f"DESTDIR={destdir}",
                 "PREFIX=/usr", "BINDIR=/usr/libexec"],
                cwd=REPO_ROOT, env=self._clean_env(),
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            timer_commands = [line for line in result.stdout.splitlines() if timer_name in line]
            self.assertEqual(
                timer_commands,
                [f'install -m 644 systemd/{timer_name} "$DESTDIR$USERUNITDIR/{timer_name}"'],
            )

            unit_dir = Path(destdir) / "usr/lib/systemd/user"
            timer = unit_dir / timer_name
            self.assertEqual(timer.read_bytes(), (REPO_ROOT / "systemd" / timer_name).read_bytes())
            self.assertEqual(stat.S_IMODE(timer.stat().st_mode), 0o644)
            service = (unit_dir / "ramcleaner-watch.service").read_text(encoding="utf-8")
            self.assertIn("ExecStart=/usr/libexec/ramcleaner watch", service.splitlines())

    def test_documented_timer_override_keeps_first_trigger(self) -> None:
        guide = (REPO_ROOT / "docs" / "installation.md").read_text(encoding="utf-8")
        directives = guide.partition("```ini\n[Timer]\n")[2].partition("\n```")[0]
        self.assertEqual(
            directives.splitlines(),
            ["OnUnitActiveSec=", "OnBootSec=10min", "OnUnitActiveSec=<value>"],
        )

    def test_split_prefix_example_is_discoverable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            root = Path(tmp).resolve() / "root"

            def run_make(target: str, destdir: Path) -> None:
                result = subprocess.run(
                    ["make", target, f"DESTDIR={destdir}", "PREFIX=/usr",
                     "BINDIR=/opt/tools/bin", "LIBDIR=/opt/tools/lib/ramcleaner"],
                    cwd=REPO_ROOT, env=self._clean_env(),
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

            run_make("install", stage)
            stage.rename(root)
            shared = root / "usr/share/ramcleaner/config.example.toml"
            lookup = root / "opt/tools/lib/ramcleaner/config.example.toml"
            launcher = root / "opt/tools/bin/ramcleaner"
            # The example hint is available even with no desktop helpers on PATH.
            result = subprocess.run(
                [sys.executable, "-IB", launcher, "--proc-root", root / "proc", "check"],
                cwd=root,
                env={"PATH": "", "XDG_CONFIG_HOME": str(root), "XDG_STATE_HOME": str(root)},
                capture_output=True, text=True, check=False,
            )
            self.assertIn(f"start from {lookup} ", result.stdout, result.stderr)
            shipped = (REPO_ROOT / "config.example.toml").read_bytes()
            self.assertEqual(shared.read_bytes(), shipped)
            self.assertEqual(lookup.read_bytes(), shipped)

            run_make("uninstall", root)
            self.assertFalse(os.path.lexists(shared))
            self.assertFalse(os.path.lexists(lookup))

    def test_install_uninstall_literal_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destdir = Path(tmp) / 'sta"ge"-$SUFFIX'
            prefix = "/opt/$SUFFIX"
            env = {**self._clean_env(), "SUFFIX": "other"}
            sibling = Path(tmp) / "stage-other"
            guard = sibling / "opt/other/bin/ramcleaner"
            guard.parent.mkdir(parents=True)
            guard.write_bytes(b"keep")
            sibling_paths = set(sibling.rglob("*"))
            # A literal dollar is written as $$ in a Make variable assignment.
            make_vars = [
                arg.replace("$", "$$") for arg in (f"DESTDIR={destdir}", f"PREFIX={prefix}")
            ]

            def run_make(target: str) -> None:
                result = subprocess.run(
                    ["make", target, *make_vars], cwd=REPO_ROOT, env=env,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(set(sibling.rglob("*")), sibling_paths)
                self.assertEqual(guard.read_bytes(), b"keep")

            run_make("install")
            root = Path(f"{destdir}{prefix}")
            self.assertTrue((root / "bin/ramcleaner").is_file())
            self.assertTrue((root / "lib/ramcleaner/ramcleaner/__init__.py").is_file())
            self.assertTrue((root / "share/ramcleaner/config.example.toml").is_file())
            units = root / "lib/systemd/user"
            self.assertTrue((units / "ramcleaner-watch.timer").is_file())
            service = (units / "ramcleaner-watch.service").read_text(encoding="utf-8")
            self.assertIn(f"ExecStart={prefix}/bin/ramcleaner watch", service.splitlines())

            run_make("uninstall")
            self.assertFalse(any(path.is_file() for path in destdir.rglob("*")))
            self.assertFalse((root / "lib/ramcleaner").exists())
            self.assertFalse((root / "share/ramcleaner").exists())

    def test_install_uninstall_dollars_in_paths(self) -> None:
        for source in ("environment", "command line"):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp) / "stage-$S"
                paths = {
                    "DESTDIR": str(stage), "PREFIX": "/opt/$(SUFFIX)",
                    "BINDIR": "/tools/${SUFFIX}/bin", "LIBDIR": "/tools/${SUFFIX}/lib/ramcleaner",
                    "USERUNITDIR": "/units/$S",
                }
                env = {**self._clean_env(), "S": "other", "SUFFIX": "other"}
                args = []
                if source == "environment":
                    env.update(paths)
                else:
                    args = [f"{key}={value}" for key, value in paths.items()]

                wrong = Path(tmp) / "stage-other"
                guard = wrong / "tools/other/bin/ramcleaner"
                guard.parent.mkdir(parents=True)
                guard.write_bytes(b"keep")
                original = set(wrong.rglob("*"))
                for target in ("install", "uninstall"):
                    with self.subTest(target=target):
                        result = subprocess.run(
                            ["make", target, *args], cwd=REPO_ROOT, env=env,
                            capture_output=True, text=True, check=False,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(set(wrong.rglob("*")), original)
                        self.assertEqual(guard.read_bytes(), b"keep")
                        if target == "uninstall":
                            self.assertFalse(any(path.is_file() for path in stage.rglob("*")))
                            continue
                        for name in (
                            "opt/$(SUFFIX)/share/ramcleaner/config.example.toml",
                            "tools/${SUFFIX}/bin/ramcleaner",
                            "tools/${SUFFIX}/lib/ramcleaner/ramcleaner/cli.py",
                        ):
                            self.assertTrue((stage / name).is_file(), name)
                        unit = stage / "units/$S/ramcleaner-watch.service"
                        self.assertIn(
                            "ExecStart=/tools/${SUFFIX}/bin/ramcleaner watch",
                            unit.read_text(encoding="utf-8").splitlines(),
                        )

    def test_install_defaults_keep_literal_environment_prefix(self) -> None:
        home = "/home/$$-$S"
        prefix = f"{home}/.local"
        for xdg in ("", "/data/$S"):
            with self.subTest(xdg=xdg), tempfile.TemporaryDirectory() as tmp:
                env = {**self._clean_env(), "HOME": home, "PREFIX": prefix,
                       "XDG_DATA_HOME": xdg, "S": "other"}
                result = subprocess.run(
                    ["make", "install", f"DESTDIR={tmp}"], cwd=REPO_ROOT, env=env,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                root = Path(f"{tmp}{prefix}")
                data = Path(f"{tmp}{xdg}") if xdg else root / "share"
                self.assertTrue((root / "bin/ramcleaner").is_file())
                self.assertTrue((root / "lib/ramcleaner/ramcleaner/cli.py").is_file())
                self.assertTrue((data / "systemd/user/ramcleaner-watch.service").is_file())

    def test_already_expanded_make_paths_are_rejected_before_changes(self) -> None:
        for target in ("install", "uninstall"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                guard = Path(tmp) / "usr/bin/ramcleaner"
                guard.parent.mkdir(parents=True)
                guard.write_bytes(b"keep")
                before = set(Path(tmp).rglob("*"))
                result = subprocess.run(
                    ["make", target, f"DESTDIR={tmp}", "PREFIX:=/$(BASE)"],
                    cwd=REPO_ROOT, env={**self._clean_env(), "BASE": "usr"},
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("PREFIX", result.stderr)
                self.assertEqual(set(Path(tmp).rglob("*")), before)
                self.assertEqual(guard.read_bytes(), b"keep")

    def test_staging_rejects_relative_destinations(self) -> None:
        directories = {
            "PREFIX": "/usr",
            "BINDIR": "/usr/bin",
            "LIBDIR": "/usr/lib/ramcleaner",
            "USERUNITDIR": "/usr/lib/systemd/user",
        }
        for name, filename in (
            ("PREFIX", "share/ramcleaner/config.example.toml"),
            ("BINDIR", "ramcleaner"),
            ("LIBDIR", "ramcleaner/__init__.py"),
            ("USERUNITDIR", "ramcleaner-watch.service"),
        ):
            with self.subTest(directory=name), tempfile.TemporaryDirectory() as tmp:
                destdir = Path(tmp) / "stage"
                guards = (
                    destdir / "usr/lib/ramcleaner/ramcleaner/__init__.py",
                    Path(tmp) / "stageunits" / filename,
                )
                for guard in guards:
                    guard.parent.mkdir(parents=True)
                    guard.write_bytes(b"keep")
                original_paths = set(Path(tmp).rglob("*"))
                overrides = directories | {name: "units"}
                make_vars = [f"{key}={value}" for key, value in overrides.items()]

                for target in ("install", "uninstall"):
                    with self.subTest(target=target):
                        result = subprocess.run(
                            ["make", target, f"DESTDIR={destdir}", *make_vars],
                            cwd=REPO_ROOT, env=self._clean_env(),
                            capture_output=True, text=True, check=False,
                        )
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn(f"{name} (units) must be an absolute path", result.stderr)
                        self.assertEqual(set(Path(tmp).rglob("*")), original_paths)
                        for guard in guards:
                            self.assertEqual(guard.read_bytes(), b"keep")

    def test_install_substitutes_bindir_with_sed_metacharacters(self) -> None:
        prefix = "/opt/a&b|c"
        with tempfile.TemporaryDirectory() as tmp:
            destdir = Path(tmp) / "stage"
            install_res = subprocess.run(
                ["make", "install", f"DESTDIR={destdir}", f"PREFIX={prefix}"],
                cwd=REPO_ROOT,
                env=self._clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(install_res.returncode, 0, install_res.stderr)

            unit_dir = Path(f"{destdir}{prefix}") / "lib" / "systemd" / "user"
            service_text = (unit_dir / "ramcleaner-watch.service").read_text(encoding="utf-8")
            service_lines = [line.strip() for line in service_text.splitlines()]
            self.assertIn(f"ExecStart={prefix}/bin/ramcleaner watch", service_lines)
            self.assertNotIn("@BINDIR@", service_text)
            timer_text = (unit_dir / "ramcleaner-watch.timer").read_text(encoding="utf-8")
            self.assertNotIn("@BINDIR@", timer_text)

    def test_install_rejects_prefix_systemd_cannot_take_verbatim(self) -> None:
        for prefix in ("/opt/my apps", "/opt/a\\b"):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory() as tmp:
                destdir = Path(tmp) / "stage"
                install_res = subprocess.run(
                    ["make", "install", f"DESTDIR={destdir}", f"PREFIX={prefix}"],
                    cwd=REPO_ROOT,
                    env=self._clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(install_res.returncode, 0, install_res.stdout)
                self.assertIn(
                    f"Error: BINDIR ({prefix}/bin) must not contain whitespace, quotes, "
                    "backslash, % or control characters (systemd ExecStart)",
                    install_res.stderr,
                )
                self.assertFalse(destdir.exists())

        for prefix in ("~/.local", ".local"):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory() as tmp:
                destdir = Path(tmp) / "stage"
                install_res = subprocess.run(
                    ["make", "install", f"DESTDIR={destdir}", f"PREFIX={prefix}"],
                    cwd=REPO_ROOT,
                    env=self._clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(install_res.returncode, 0, install_res.stdout)
                self.assertIn(
                    f"Error: BINDIR ({prefix}/bin) must be an absolute path "
                    "(systemd ExecStart)",
                    install_res.stderr,
                )
                # A relative BINDIR would land beside destdir as "<tmp>/stage~/...".
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_per_user_prefix_installs_units_where_systemd_looks(self) -> None:
        home = "/home/someone"
        for prefix, unit_dir in ((f"{home}/.local", f"{home}/.local/share/systemd/user"),
                                 (f"{home}/.local/", f"{home}/.local/share/systemd/user"),
                                 ("/usr", "/usr/lib/systemd/user")):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory() as tmp:
                env = {**self._clean_env(), "HOME": home}
                result = subprocess.run(
                    ["make", "install", f"PREFIX={prefix}", f"DESTDIR={tmp}"],
                    cwd=REPO_ROOT, env=env,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((Path(f"{tmp}{unit_dir}") / "ramcleaner-watch.timer").is_file())

        self._check_per_user_xdg_install()

    def _check_per_user_xdg_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            install_home = str(Path(tmp) / "home")
            xdg = Path(tmp) / "xdg"
            env = {**self._clean_env(), "HOME": install_home, "XDG_DATA_HOME": str(xdg)}
            result = subprocess.run(
                ["make", "install", f"PREFIX={install_home}/.local", f"DESTDIR={stage}"],
                cwd=REPO_ROOT, env=env,
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            unit_dir = Path(f"{stage}{xdg}") / "systemd" / "user"
            self.assertTrue((unit_dir / "ramcleaner-watch.service").is_file())
            timer = unit_dir / "ramcleaner-watch.timer"
            self.assertEqual(timer.read_bytes(), (REPO_ROOT / "systemd" / timer.name).read_bytes())
            service_lines = [
                line.strip()
                for line in (unit_dir / "ramcleaner-watch.service")
                .read_text(encoding="utf-8").splitlines()
            ]
            self.assertIn(f"ExecStart={install_home}/.local/bin/ramcleaner watch", service_lines)

    def test_per_user_install_fixture_preserves_caller_units(self) -> None:
        with tempfile.TemporaryDirectory() as caller_units:
            originals = {
                Path(caller_units) / "ramcleaner-watch.service": b"[Service]\nExecStart=/bin/true\n",
                Path(caller_units) / "ramcleaner-watch.timer": b"[Timer]\nOnCalendar=daily\n",
            }
            for name, value in (
                ("USERUNITDIR", caller_units),
                ("MAKEFLAGS", f"-- USERUNITDIR={caller_units}"),
            ):
                env = {"PATH": os.environ.get("PATH", os.defpath), name: value}
                with self.subTest(override=name), patch.dict(os.environ, env, clear=True):
                    for path, content in originals.items():
                        path.write_bytes(content)
                    self._check_per_user_xdg_install()
                    for path, content in originals.items():
                        self.assertEqual(path.read_bytes(), content, path)

    def test_make_install_rejects_mismatched_libdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [
                    "make",
                    "install",
                    f"DESTDIR={tmp}",
                    "PREFIX=/usr",
                    "LIBDIR=/usr/share/ramcleaner",
                ],
                cwd=REPO_ROOT,
                env=self._clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("LIBDIR", res.stderr)

    def test_uninstall_rejects_mismatched_libdir_before_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staged_files = [
                Path(tmp) / prefix / name
                for prefix in ("usr", "opt/other")
                for name in (
                    "bin/ramcleaner",
                    "lib/ramcleaner/ramcleaner/__init__.py",
                    "lib/ramcleaner/ramcleaner/cli.py",
                    f"lib/ramcleaner/ramcleaner/__pycache__/__init__.{sys.implementation.cache_tag}.pyc",
                )
            ]
            for path in staged_files:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"keep")

            result = subprocess.run(
                ["make", "uninstall", f"DESTDIR={tmp}", "PREFIX=/usr",
                 "BINDIR=/usr/bin", "LIBDIR=/opt/other/lib/ramcleaner"],
                cwd=REPO_ROOT, env=self._clean_env(),
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(
                "LIBDIR (/opt/other/lib/ramcleaner) must be /usr/lib/ramcleaner "
                "relative to BINDIR (/usr/bin)",
                result.stderr,
            )
            for path in staged_files:
                self.assertEqual(path.read_bytes(), b"keep", path)


class TrialGuideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.guide = (REPO_ROOT / "docs" / "trial.md").read_text(encoding="utf-8")

    def _first_shell_block(self, heading: str) -> str:
        section = self.guide.split(f"\n## {heading}", 1)[1]
        return section.split("```sh\n", 1)[1].split("\n```", 1)[0]

    def test_documented_commands_parse(self) -> None:
        parser = ramcleaner.cli._build_parser()
        commands = [
            line.removeprefix("./bin/ramcleaner ")
            for line in self.guide.splitlines()
            if line.startswith("./bin/ramcleaner ")
        ]
        self.assertGreater(len(commands), 0)
        for command in commands:
            parser.parse_args(command.split())

    def test_foreground_stop_result_location(self) -> None:
        step = self.guide.partition("\n## 4. ")[2].partition("\n## ")[0]
        instruction = step.partition("\n- After **Stop**")[2].partition("\n- ")[0].lower()
        sentences = re.split(r"\.\s+", instruction)
        foreground = " ".join(
            sentence for sentence in sentences if "foreground" in sentence or "trial" in sentence
        )
        self.assertRegex(foreground, r"\b(?:terminal|standard output|stdout)\b")
        for sentence in sentences:
            if "journal" in sentence:
                self.assertIn("service", sentence)

    def test_trial_approved_stop_leaves_account_state_untouched(self) -> None:
        setup = self._first_shell_block("Throwaway directory")
        watch_args = next(
            line.removeprefix("./bin/ramcleaner ") for line in self.guide.splitlines()
            if line.startswith("./bin/ramcleaner watch ")
        )
        script = f'{setup}\nprintenv XDG_STATE_HOME\nprintf "%s\\n" "$T" {watch_args}'
        with tempfile.TemporaryDirectory() as tmp:
            account_state = Path(tmp) / "account-state"
            env = dict(os.environ, HOME=tmp, TMPDIR=tmp, XDG_STATE_HOME=str(account_state),
                       XDG_RUNTIME_DIR="")
            output = subprocess.check_output(["sh", "-ec", script], env=env, text=True)
            state_home, trial, *argv = output.splitlines()
            history = Path(ramcleaner.cli._build_parser().parse_args(argv).history_file)
            lock = Path(state_home) / "ramcleaner" / "watch.lock"
            self.assertFalse(account_state.exists())

            def noop_stop(finding: Finding, _config: Config) -> StopResult:
                with lock.open() as probe, self.assertRaises(BlockingIOError):
                    fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return StopResult(finding.key, "noop", (), (), ())

            finding = Finding("trial", "idle-clones", "trial", (42,), 0, 0, "idle copy")
            with patch.dict(os.environ, env | {"XDG_STATE_HOME": state_home}):
                result = run_approved_stop(noop_stop, finding, Config())

            self.assertEqual(result.method, "noop", result.errors)
            self.assertFalse(account_state.exists(), account_state)
            self.assertTrue(lock.is_file(), lock)
            self.assertTrue(lock.resolve().is_relative_to(trial), lock)
            self.assertEqual(history, lock.with_name("history.json"))

    def test_kdialog_step_config_keeps_setup(self) -> None:
        setup = self._first_shell_block("Throwaway directory")
        settings = setup.split("<<'TOML'\n", 1)[1].split("\nTOML", 1)[0]
        kdialog_step = self._first_shell_block("8. ")
        script = f'{setup}\n{kdialog_step}\nprintf "%s\\n" "$T" "$XDG_CONFIG_HOME"'
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp, TMPDIR=tmp)
            output = subprocess.check_output(["sh", "-ec", script], env=env, text=True)
            trial, config_home = output.splitlines()
            setup_path = Path(trial) / "config" / "ramcleaner" / "config.toml"
            derived = load_config(Path(config_home) / "ramcleaner" / "config.toml")
            original = load_config(setup_path)
            setup_text = setup_path.read_text(encoding="utf-8")

        self.assertEqual(derived.dialog, "kdialog")
        self.assertEqual(derived, dataclasses.replace(original, dialog="kdialog"))
        self.assertEqual(setup_text, settings + "\n")
        self.assertTrue(Path(config_home).is_relative_to(trial), config_home)
        self.assertNotEqual(Path(config_home), setup_path.parent.parent)

    def test_trial_commands_make_two_small_groups(self) -> None:
        setup = self._first_shell_block("Throwaway directory")
        settings = setup.split("<<'TOML'\n", 1)[1].split("\nTOML", 1)[0]
        commands = [
            tuple(shlex.split(line)[1:])
            for line in self._first_shell_block("3. ").splitlines()
            if line.startswith("start_trial_sleepers ")
        ]
        self.assertEqual(len(commands), 2)
        launch = self._first_shell_block("2. ")
        allocation = re.search(r'b"x" \* \((\d+) \* 1024 \* 1024\)', launch)
        self.assertIsNotNone(allocation)
        buffer_mib = int(allocation[1])
        self.assertLess(8 * buffer_mib, 1024)

        first_pid = max(os.getpid(), os.getppid()) + 1
        processes = [
            {"pid": first_pid + 4 * group + member, "comm": "python3", "cmdline": command,
             "rss_kb": buffer_mib * 1024, "cgroup": "/trial.scope"}
            for group, command in enumerate([*commands, ("python3", "-", "unrelated")])
            for member in range(4)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            config_path.write_text(settings, encoding="utf-8")
            config = load_config(config_path)
            self.assertEqual(config.min_group_mb, 1024)
            proc_root, cgroup_root = build_tree(tmp, processes)
            procs = scan_processes(proc_root)
            findings = detect(
                procs, procs, config, uptime_s=10, clk_tck=100, history=[], cgroup_root=cgroup_root,
            )

        self.assertCountEqual(
            [(finding.rule, finding.pids) for finding in findings],
            [("idle-clones", tuple(range(first_pid, first_pid + 4))),
             ("idle-clones", tuple(range(first_pid + 4, first_pid + 8)))],
        )

    def test_trial_cleanup_selects_only_live_trial_jobs(self) -> None:
        script = f"""\
set -eu
python3() {{ exec sleep 60; }}
sleep 60 &
unrelated=$!
trap 'command kill $(jobs -p) 2>/dev/null || :; wait' EXIT
{self._first_shell_block("2. ")}
exited=$!
echo jobs
echo "$unrelated" "$exited"
jobs -p
command kill "$exited"
wait "$exited" 2>/dev/null || :
echo cleanup
# Even a successful existence probe must not select a PID outside the job table.
kill() {{ [ "$1" = -0 ] || printf '%s\\n' "$@"; }}
{self._first_shell_block("Cleanup")}
"""
        result = subprocess.run(
            ["sh", "-c", script], capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        inspection, rest = result.stdout.split("jobs\n")
        jobs, signals = rest.split("cleanup\n")
        unrelated, exited, *pids = jobs.split()
        self.assertIn(unrelated, pids)
        sleepers = set(pids) - {unrelated}
        self.assertEqual(len(sleepers), 4)
        self.assertIn(exited, sleepers)
        self.assertCountEqual([row.split()[0] for row in inspection.splitlines()], sleepers)
        self.assertCountEqual(signals.split(), sleepers - {exited})


class PackageVersionTest(unittest.TestCase):
    def test_changelog_released_headings(self) -> None:
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        headings = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", text, re.MULTILINE)
        self.assertEqual(sorted(headings), sorted(set(headings)))

        def version_key(value: str) -> tuple[int, ...]:
            return tuple(int(part) for part in value.split("."))

        if headings:
            newest = max(headings, key=version_key)
            self.assertLessEqual(version_key(newest), version_key(ramcleaner.__version__))

    @_needs_aur
    def test_aurgen_source_is_a_signed_tag(self) -> None:
        text = (REPO_ROOT / "aur" / "aurgen.install.yaml").read_text(encoding="utf-8")
        package = text.split("\npackage:\n", 1)[1]
        self.assertRegex(package, r"(?m)^  source: 'signed-tag'$")

    @_needs_aur
    def test_aurgen_optdepends_name_every_dialog_tool(self) -> None:
        text = (REPO_ROOT / "aur" / "aurgen.install.yaml").read_text(encoding="utf-8")
        package = text.split("\npackage:\n", 1)[1]
        block = re.search(r"(?m)^  optdepends:\n((?:    - .*\n)+)", package)
        self.assertIsNotNone(block, "missing package optdepends list")
        names = set(re.findall(r"(?m)^    - '([^:']+): ", block[1]))
        self.assertTrue(_DIALOG_TOOLS)
        for tool in sorted(_DIALOG_TOOLS):
            self.assertIn(tool, names)

    @_needs_aur
    def test_package_compiles_all_optimization_levels(self) -> None:
        text = (REPO_ROOT / "aur" / "aurgen.install.yaml").read_text(encoding="utf-8")
        command = re.search(r"(?m)^  post_package:\n    - '(python -m compileall .+)'$", text)
        self.assertIsNotNone(command, "missing post_package compileall command")

        with tempfile.TemporaryDirectory() as pkgdir:
            module = Path(pkgdir) / "usr/lib/ramcleaner/ramcleaner/sample.py"
            module.parent.mkdir(parents=True)
            module.write_text('"""Staged sample."""\n', encoding="utf-8")
            (Path(pkgdir) / "python").symlink_to(sys.executable)
            subprocess.run(
                ["/bin/sh", "-c", command[1]], cwd=pkgdir,
                env={"pkgdir": pkgdir, "PATH": pkgdir}, check=True,
            )

            cache_dir = module.parent / "__pycache__"
            for suffix in ("", ".opt-1", ".opt-2"):
                bytecode = cache_dir / f"sample.{sys.implementation.cache_tag}{suffix}.pyc"
                self.assertTrue(bytecode.is_file(), bytecode)

    @_needs_aur
    def test_install_messages_name_the_watch_timer(self) -> None:
        unit = "ramcleaner-watch.timer"
        self.assertTrue((REPO_ROOT / "systemd" / unit).is_file())
        text = (REPO_ROOT / "aur" / "aurgen.install.yaml").read_text(encoding="utf-8")
        start = text.find("\n  install_messages:\n")
        end = text.find("\n  post_package:\n", start)
        self.assertGreaterEqual(start, 0)
        self.assertGreater(end, start)
        post_install, pre_remove = text[start:end].split("\n    pre_remove:\n", 1)
        self.assertIn(f"systemctl --user enable --now {unit}", post_install)
        disable = f"systemctl --user disable --now {unit}"
        stop = "systemctl --user stop ramcleaner-watch.service"
        self.assertIn(disable, pre_remove)
        self.assertIn(stop, pre_remove.partition(disable)[2])

        guide = (REPO_ROOT / "docs" / "installation.md").read_text(encoding="utf-8")
        uninstall = guide.partition("\n## Uninstall\n")[2]
        self.assertIn(f"\n{disable}\n{stop}\nmake uninstall ", uninstall)


if __name__ == "__main__":
    unittest.main()
