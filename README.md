# ramCleaner

[![License: GPL v3+](https://img.shields.io/badge/License-GPLv3%2B-blue.svg)](LICENSE)
[![AUR](https://img.shields.io/aur/version/ramcleaner)](https://aur.archlinux.org/packages/ramcleaner)

ramCleaner finds processes that hold memory they no longer use (idle helper copies a daemon forgot to close, zombies nobody reaps, processes that only grow), attributes them to the application or systemd unit that really owns them, and stops them only after you approve. It never stops anything on its own.

## Contents

- [Quick start](#quick-start)
- [Install](#install)
- [Workflow](#workflow)
- [Safety](#safety)
- [Documentation](#documentation)
- [Development](#development)
- [License](#license)

## Quick start

```sh
yay -S ramcleaner    # Arch Linux, from the AUR; elsewhere, from a checkout: make install PREFIX="$HOME/.local"
ramcleaner check
ramcleaner report
```

`ramcleaner check` reports the config path (and names the installed example config to copy when missing), the recorded watch history and growth detection shortfall (or that no watch scans are recorded yet), missing `notify-send` or the configured dialog tool (`zenity` by default, or `kdialog` when `dialog = "kdialog"`), a `notify-send` without `--action` support, no notification server on the session bus or one without the `actions` capability (warning), a systemd user session without a display for that dialog tool, a systemd user session whose config or state directory differs from the shell's (a warning that never changes the exit status), a `stop_rules` or `owner_stop_rules` executable, `notify-send` or the configured dialog tool missing from the systemd user session PATH (warning), whether the watch timer is active and whether it is enabled for the next login (warning), and how the last `ramcleaner-watch.service` run ended, without scanning.

## Install

On Arch Linux, install the [`ramcleaner`](https://aur.archlinux.org/packages/ramcleaner) package from the AUR with an AUR helper; updates then arrive with your other packages:

```sh
yay -S ramcleaner    # or: paru -S ramcleaner
```

Requires Linux with cgroup v2, Python 3.11+, and `notify-send` (from `libnotify`) for desktop notifications. `zenity` (default) or `kdialog` (opt in with `dialog = "kdialog"` in `config.toml`) is optional and supplies the Hide duration menu and the Details checklist. On other distributions, install from a checkout into `~/.local` with `make install PREFIX="$HOME/.local"` or system-wide with `sudo make install PREFIX=/usr/local`.

See [docs/installation.md](docs/installation.md) for `make` variables, systemd timer setup, and uninstall steps.

## Workflow

Inspect memory by owning application or unit and review any detected findings:

```sh
ramcleaner report
```

Interactively review and stop findings from a terminal (`--skip-hidden` skips findings watch is currently hiding):

```sh
ramcleaner clean
```

Or run `ramcleaner watch` periodically from the systemd user timer to receive desktop notifications with **Stop**, **Later**, **Hide...**, and **Details...** buttons:

```sh
systemctl --user daemon-reload
systemctl --user enable --now ramcleaner-watch.timer
```

List, add, or clear the jobs watch is hiding; `--hide-key` pre-hides a known noisy job from scripts (hiding only silences notifications, it never stops a process; `--no-wait` exits 1 at once instead of waiting while a watch has notifications open):

```sh
ramcleaner ignored
ramcleaner ignored --hide-key "growth:('/usr/bin/foo', ('--serve',))" --hours 6 --no-wait
```

## Safety

- Nothing is stopped without your approval (`y`/`yes` in `ramcleaner clean`, or clicking **Stop** or confirming ticked rows in **Details...** on a `ramcleaner watch` notification).
- Before sending any signal, a pidfd is opened for each PID and its `/proc/PID` entry is re-checked to confirm its `start_ticks` and `cmdline` still match the scan, its `/proc/PID/status` `Uid:` matches the caller UID, and it is not in the protected list (`PID 1`, `ramcleaner` and its parent process, `systemd`, `kwin_wayland`, `kwin_x11`, `Xwayland`, `Xorg`, `plasmashell`, `ksmserver`, `gnome-shell`, `gnome-session-b`, `cinnamon`, `cinnamon-sessio`, `xfwm4`, `xfce4-session`, `marco`, `mate-session`, `lxqt-session`, `sway`, `Hyprland`, `cosmic-comp`, `cosmic-session`, `gala`, `dbus-daemon`, `dbus-broker`, `dbus-broker-lau`, plus `protected` comm names and `protected_commands` argv prefixes in `config.toml`); signals are sent through that pidfd so a reused PID can never be hit.
- `SIGTERM` is sent by default; `SIGKILL` is never sent unless `--force` is passed to `ramcleaner clean`.
- Configured `stop_rules` run the configured graceful stop command (split with `shlex.split`, without a shell) instead of sending signals directly. Configured `owner_stop_rules` run a command too, matched by the finding's systemd unit or application owner, and that command may stop the whole unit or app, not only the reported processes; see [docs/configuration.md](docs/configuration.md#owner_stop_rules).
- Other users' processes are only reported and are never stopped.
- `clean` and `watch` refuse to run as root; run them as your own user (`report`, `check`, and `ignored` still work).

## Documentation

### User guides

| Document | Description |
| --- | --- |
| [docs/installation.md](docs/installation.md) | Requirements, `make` variables and targets, systemd user timer setup, and uninstall. |
| [docs/trial.md](docs/trial.md) | Desktop trial of report, clean, notification Stop, Later, Hide, and Details, the `check` probe, `check --notify` answers, `watch --record-only`, and the `kdialog` path from a checkout, without the default state directory. |
| [docs/configuration.md](docs/configuration.md) | `config.toml` path, all configuration keys, types, defaults, and `stop_rules` examples. |
| [docs/cli-reference.md](docs/cli-reference.md) | Subcommands, options, state files (`history.json`, `ignored.json`, `watch.lock`), and exit statuses. |

### Maintainer docs

| Path | Description |
| --- | --- |
| [docs/design.md](docs/design.md) | Architecture, `/proc` and cgroup v2 data sources, owner attribution, detection rules, and stopping logic. |
| [docs/packaging.md](docs/packaging.md) | AURGen recipe `aur/aurgen.install.yaml` for the [`ramcleaner`](https://aur.archlinux.org/packages/ramcleaner) AUR package, local test, and the release and publish steps. |
| [CHANGELOG.md](CHANGELOG.md) | Release notes in Keep a Changelog form; the `[Unreleased]` section is renamed when a version is tagged. |
| [Makefile](Makefile) | Install, uninstall, test, check-package, and lint targets. |
| [tests/](tests/) | Unit and fixture tests (`tests/fakeproc.py` builds synthetic `/proc` and cgroup trees). |

## Development

Run the linter and unit test suite, then `make check-package`, the hermetic suite the AUR build runs:

```sh
make lint
make test
make check-package
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
