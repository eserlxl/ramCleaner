# Installation

## Requirements

- Linux >= 5.3 (pidfd) with `/proc` and cgroup v2 mounted at `/sys/fs/cgroup`.
- Python 3.11 or newer. Only the Python standard library is used.
- `notify-send` from `libnotify` (`libnotify-bin` on Debian/Ubuntu, `libnotify` on Fedora/Arch) with `--action` support when running `ramcleaner watch`.
- `zenity` (default) or `kdialog` (optional; set `dialog = "kdialog"` in `config.toml` for KDE Plasma or LXQt) for the **Hide...** duration menu and the **Details...** checklist in `ramcleaner watch`. Without it, **Details...** stops nothing and **Hide...** suppresses the finding for `ignore_for_hours` and prints one `Warning:` line; with `ignore_for_hours = 0` nothing is hidden and the finding is asked again.
- `systemd` user manager when scheduling periodic runs with `ramcleaner-watch.timer`.

## Install with `make`

Install into your home directory (no root privileges required):

```sh
make install PREFIX="$HOME/.local"
```

Ensure `~/.local/bin` is on your `PATH`.

Install system-wide:

```sh
sudo make install PREFIX=/usr/local
```

### Make variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PREFIX` | `/usr/local` | Base installation prefix. Must be an absolute path. |
| `BINDIR` | `$(PREFIX)/bin` | Directory for the `ramcleaner` executable. Must be an absolute path. |
| `LIBDIR` | `$(PREFIX)/lib/ramcleaner` | Directory for the Python package (`ramcleaner/*.py`). Must resolve to `$(BINDIR)/../lib/ramcleaner` so the launcher finds the package relative to its own path. |
| `USERUNITDIR` | `$XDG_DATA_HOME/systemd/user` when `PREFIX` is `~/.local` and `XDG_DATA_HOME` is set, otherwise `~/.local/share/systemd/user`; else `$(PREFIX)/lib/systemd/user` | Directory for `ramcleaner-watch.service` and `ramcleaner-watch.timer`. systemd's user unit search path covers the default only when `PREFIX` is `/usr`, `/usr/local` or `~/.local`; for any other `PREFIX`, set `USERUNITDIR=/usr/local/lib/systemd/user` (system-wide) or `USERUNITDIR="${XDG_DATA_HOME:-$HOME/.local/share}/systemd/user"` (per-user). The per-user default follows the shell's `XDG_DATA_HOME`. |
| `DESTDIR` | *(empty)* | Staging root prepended to every destination path during packaging. |

For all five paths, `make install` and `make uninstall` preserve every `$` from the environment. On the Make command line, use `NAME=value` and quote literal dollars for your shell. For example, `make install 'PREFIX=/opt/$tools'` keeps `$tools` in the directory name. The Make escape `$$` also gives one dollar on the command line.

Avoid immediate assignments for these paths. Both targets reject `NAME:=value` and `NAME::=value`. GNU Make 4.4 also accepts `NAME:::=value`, which can expand the path before the Makefile sees it and leave no way to detect the change.

### Make targets

| Target | Action |
| --- | --- |
| `install` | Copies `ramcleaner/*.py` to `$(DESTDIR)$(LIBDIR)/ramcleaner/` (mode `644`), `bin/ramcleaner` to `$(DESTDIR)$(BINDIR)/ramcleaner` (mode `755`), `config.example.toml` to `$(DESTDIR)$(PREFIX)/share/ramcleaner/config.example.toml` (mode `644`), and the two systemd user units to `$(DESTDIR)$(USERUNITDIR)/` (mode `644`) with `@BINDIR@` replaced by `$(BINDIR)`. |
| `uninstall` | Removes the installed executable, package files, example config, and systemd user units, then removes empty `LIBDIR` and `$(PREFIX)/share/ramcleaner` directories. |
| `test` | Runs `python3 -B -m unittest discover -s tests`. |
| `check-package` | Runs the same suite under `env -i` with only `PATH`, `HOME=/nonexistent`, and `LC_ALL=C`, as the package build's `check()` does. |
| `lint` | Runs `ruff check --target-version py311 ramcleaner tests bin/ramcleaner`, which also rejects syntax newer than Python 3.11. |

`make install` creates missing destination directories with mode `755` regardless of the caller's umask. It leaves the permissions of existing directories unchanged.

If `$(DESTDIR)$(LIBDIR)` or its `ramcleaner` child is a symlink, `make install` reports the link and stops before creating directories or copying files. This protects uncommitted edits in a linked checkout during upgrades.

When `BINDIR` and `LIBDIR` use a different base from `PREFIX`, `make install` also copies the example to `$(DESTDIR)$(LIBDIR)/config.example.toml` so `ramcleaner check` can find it. `make uninstall` removes both copies.

## Arch Linux package

AURGen generates the `ramcleaner` package from `aur/aurgen.install.yaml`. It installs into `/usr` (the user units go to `/usr/lib/systemd/user`). Install it from the AUR with `yay -S ramcleaner` or `paru -S ramcleaner`; from a checkout, `aurgen local` builds and installs a local test package; [packaging.md](packaging.md) covers the recipe, the release tag, `aurgen aur`, and `aurgen aur-deploy`. The package does not enable the timer: each user enables it as shown below.

## Run from a checkout

You can run ramCleaner directly from the repository without installing:

```sh
./bin/ramcleaner report
```

or:

```sh
python3 -m ramcleaner report
```

The desktop trial exercises `report`, `clean`, the notification **Stop**, **Later**, **Hide...**, and **Details...** actions, the `check` probe, every `check --notify` answer, a `watch --record-only` scan, and the `dialog = "kdialog"` path. It sets a temporary `XDG_STATE_HOME` in the trial shell and points `--history-file` into its `ramcleaner` directory so approved stops use the trial's `watch.lock`. See [trial.md](trial.md).

## Enable and disable the systemd user timer

After installing with the default `USERUNITDIR` and a `PREFIX` of `/usr`, `/usr/local` or `~/.local`, systemd finds the units. Any other `PREFIX` (for example `/opt/ramcleaner`) puts them outside systemd's user unit search path, so install with `USERUNITDIR=/usr/local/lib/systemd/user` (system-wide) or `USERUNITDIR="${XDG_DATA_HOME:-$HOME/.local/share}/systemd/user"` (per-user) instead:

```sh
systemctl --user daemon-reload
systemctl --user enable --now ramcleaner-watch.timer
```

Then confirm the setup in one step:

```sh
ramcleaner check
```

It prints the config path and whether it parses (naming the installed example config to copy when missing), whether `notify-send` and the configured `dialog` tool (`zenity` by default, or `kdialog`) are on `PATH` (when the configured tool is missing and the other one is installed, the warning names the `dialog = "<other>"` line to add to `config.toml`), whether `ramcleaner-watch.timer` is active, and how the last `ramcleaner-watch.service` run ended, and exits `1` when a required check fails. It also warns when the systemd user session has no `DISPLAY` or `WAYLAND_DISPLAY`, so timer runs cannot open the dialog tool; fix it with `systemctl --user import-environment DISPLAY WAYLAND_DISPLAY`. When the session's `XDG_CONFIG_HOME` or `XDG_STATE_HOME` differs from the shell's, it prints a `session:` warning, because the timer then uses another config or state directory and `report`/`ignored` show no watch history; this warning never changes the exit status. It also warns when a `stop_rules` or `owner_stop_rules` executable, `notify-send` or the timer config's `dialog` tool is not found on the systemd user session PATH, and when the timer is active but not enabled, so it is not started at next login; neither warning changes the exit status. An inactive timer gets a warning naming `systemctl --user enable --now ramcleaner-watch.timer`; a timer unit systemd cannot find (for example after a custom `PREFIX` without a matching `USERUNITDIR`) gets a `not found` warning naming `USERUNITDIR` and `systemctl --user daemon-reload` instead. These warnings do not change the exit status either. See [cli-reference.md](cli-reference.md#ramcleaner-check).

To see a popup work before the timer relies on it, run:

```sh
ramcleaner check --notify
```

It shows one test notification with the `Stop`, `Later`, `Hide...` and `Details...` buttons, waits up to 60 seconds, and prints which button you used; nothing is stopped or hidden. It exits `1` when `notify-send` fails. The test runs in this shell's desktop session, not the timer's.

`ramcleaner-watch.timer` runs `ramcleaner-watch.service` 10 minutes after boot (`OnBootSec=10min`) and then every 15 minutes (`OnUnitActiveSec=15min`); while a run still waits for a notification answer, the timer starts no second run. `ramcleaner-watch.service` uses `Type=oneshot` and `TimeoutStartSec=infinity` while `ramcleaner watch` bounds its notification wait to `ask_timeout_minutes` (default `10` minutes). Keep `ask_timeout_minutes` below the [15-minute timer interval](#change-the-interval) so unanswered notifications finish before the next scheduled scan and history recording continues on every tick.

For the timer schedule and last service run:

```sh
systemctl --user status ramcleaner-watch.timer
systemctl --user status ramcleaner-watch.service
```

Disable and stop the timer:

```sh
systemctl --user disable --now ramcleaner-watch.timer
```

### Change the interval

To change the timer interval, create a drop-in override:

```sh
systemctl --user edit ramcleaner-watch.timer
```

```ini
[Timer]
OnUnitActiveSec=
OnBootSec=10min
OnUnitActiveSec=<value>
```

The empty `OnUnitActiveSec=` clears both inherited triggers, including the shipped 15-minute interval. `OnBootSec=10min` restores the first scan ten minutes after boot. Replace `<value>` with the interval for subsequent scans. Keep `ask_timeout_minutes` below the new interval so unanswered notifications finish before the next scheduled scan.

## Bash completion

`ramcleaner completion bash` prints a self-contained bash completion script using pure shell builtins (no `bash-completion` dependency). Load it from `~/.bashrc` or save it to your user completion directory.

Press Tab after `--sort=`, `--rule=` or `--history-file=` to complete the value. Bash keeps the equals sign and quotes spaces in file names.

Add to `~/.bashrc`:

```sh
eval "$(ramcleaner completion bash)"
```

Or save to the user bash-completion directory:

```sh
mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
ramcleaner completion bash > "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/ramcleaner"
```

## Uninstall

Before uninstalling, disable the user timer to prevent new runs, then stop the watch service to end any run waiting for approval. Run `make uninstall` with the same `PREFIX` and any `DESTDIR`, `BINDIR`, `LIBDIR`, `USERUNITDIR` or `XDG_DATA_HOME` value used for installation.

```sh
systemctl --user disable --now ramcleaner-watch.timer
systemctl --user stop ramcleaner-watch.service
make uninstall PREFIX="$HOME/.local"
systemctl --user daemon-reload
```

For a custom prefix, replace the `make uninstall` line above with the command for your installation.

```sh
sudo make uninstall PREFIX=/opt/ramcleaner USERUNITDIR=/usr/local/lib/systemd/user
```

`make uninstall` does not delete user configuration (`$XDG_CONFIG_HOME/ramcleaner/config.toml`) or state files (`$XDG_STATE_HOME/ramcleaner/`). Remove those directories manually if you no longer want them.
