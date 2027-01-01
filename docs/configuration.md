# Configuration

## Configuration file path

ramCleaner reads `$XDG_CONFIG_HOME/ramcleaner/config.toml` when `XDG_CONFIG_HOME` is an absolute path. If the variable is unset, empty, or relative, ramCleaner reads `~/.config/ramcleaner/config.toml`.

`make install` places a commented example at `$(PREFIX)/share/ramcleaner/config.example.toml`. After `make install PREFIX="$HOME/.local"`, run the following commands to copy the example only if `config.toml` is missing.

```sh
case "${XDG_CONFIG_HOME:-}" in
    /*) config_dir="$XDG_CONFIG_HOME/ramcleaner" ;;
    *)  config_dir="$HOME/.config/ramcleaner" ;;
esac
mkdir -p "$config_dir"
if [ ! -e "$config_dir/config.toml" ] && [ ! -L "$config_dir/config.toml" ]; then
    cp ~/.local/share/ramcleaner/config.example.toml "$config_dir/config.toml"
fi
```

The file is optional and parsed as UTF-8 TOML with Python's `tomllib`. Every key has a default. Unknown keys, invalid TOML syntax, incorrect types, and out-of-range values make `report`, `clean`, and `watch` exit with status `2` before scanning, and `ignored --hide-key` without `--hours` or `--until-reboot` exit with status `2` before saving. Under `ramcleaner-watch.service` and without `--record-only`, `watch` first shows a desktop notification naming the error and `ramcleaner check`, on every timer run until the file is fixed (see [`ramcleaner watch`](cli-reference.md#ramcleaner-watch)). `ramcleaner check` prints the error as `config: error: <message>` and exits `1`. An unknown key close to a valid one adds a hint, as in `Unknown configuration key: protect (did you mean 'protected'?)`; the key is still rejected. A configuration key written below a `[stop_rules]`, `[owner_stop_rules]`, `[[stop_rules]]`, `[[owner_stop_rules]]`, `[[growth_limits]]` or `[[idle_group_limits]]` header (such as a pasted `protect:` or `limit:` line at the end of the file) is named with its table, as in `Key 'protected_commands' is inside the [stop_rules] table (a key written after a table header belongs to that table); move it above the first [table] or [[table]] header`. A string value under `[stop_rules]` or `[owner_stop_rules]` is still read as a pattern or owner, except `dialog = "zenity"` or `dialog = "kdialog"` (the line `ramcleaner check` suggests), which a dialog tool name marks as a misplaced key rather than a stop rule; and a misplaced `min_group_mb` or `min_growth_mb` inside a `[growth_limits]`, `[[growth_limits]]`, `[idle_group_limits]` or `[[idle_group_limits]]` table keeps the message that names the expected limit field. A `pattern` (or `owner`) key beside a `command` key under one `[stop_rules]` (or `[owner_stop_rules]`) header, or in an inline `stop_rules = {pattern = ..., command = ...}` table, fails with `Key 'stop_rules' holds 'pattern' and 'command' keys under one [stop_rules] header; write [[stop_rules]] above each rule, or "<pattern>" = "<command>" under [stop_rules]`, instead of loading the words `pattern` and `command` as two rules.

The `--interval` option for `report`, `clean`, and `watch` accepts fractional seconds from 0 through 3,153,600,000. On 32-bit Python the maximum is 1,073,741,823 seconds to leave room for uptime in the sleep deadline.

## Configuration keys

For these limits, RAM is `RssAnon` from `/proc/PID/status`, excluding file-backed pages and shared memory. If the kernel omits `RssAnon`, ramCleaner uses `VmRSS` for that process. Swap is `VmSwap`.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `min_clones` | integer (`>= 2`) | `4` | Minimum number of idle processes required for an [idle-clones finding](design.md#detection-rules). They must share the same owner cgroup, controlling terminal, executable, argument list, and working directory. |
| `min_age_hours` | integer (0–876,000) | `6` | Minimum process age in hours (`uptime - start_ticks / clk_tck > min_age_hours * 3600`) required for a sleeping or idle (`S` or `I`) process with zero CPU ticks between samples to count as an idle clone. |
| `min_group_mb` | integer (`>= 0`) | `1024` | Minimum combined RAM + swap in MiB (`rss_kb + swap_kb >= min_group_mb * 1024`) across an idle clone group required to report an `idle-clones` finding. A group matched by `idle_group_limits` uses that entry's limit instead. |
| `idle_group_limits` | array of `{command, min_group_mb}` tables | `[]` | Per-command replacement for `min_group_mb` in the `idle-clones` rule. `command` is a non-empty array of strings matched as an exact argv prefix of the group's executable and arguments, the same way as `protected_commands`; the first matching entry's `min_group_mb` (integer `>= 0`) is used, and unmatched groups keep `min_group_mb`. `min_clones`, `min_age_hours`, and the idle checks are unchanged, and a reported group still needs approval to stop. Any other shape, an unknown table key, or a boolean limit is a configuration error. Example: `idle_group_limits = [{command = ["/usr/bin/bun", "--silent"], min_group_mb = 4096}]`. `ramcleaner report --details` prints a ready-to-paste `limit:` line for each idle-clones finding (see [`protected_commands` matching](#protected_commands-matching)). |
| `history_hours` | integer (1–876,000) | `24` | Retention and lookback window in hours for `history.json` entries and `growth` detection. When the shipped [15-minute timer](installation.md#change-the-interval) runs exactly on schedule, `history_hours = 1` is enough. At 10:00 the one-hour window includes all four prior scans required for growth (09:00, 09:15, 09:30, and 09:45). Use `history_hours = 2` for scheduling slack if scans are delayed or missed. |
| `min_growth_mb` | integer (`>= 0`) | `512` | Minimum RAM + swap increase in MiB for a `growth` finding. A drop of more than 1% resets the baseline to the lower reading. Starting there, the rule needs at least 4 recordings within `history_hours` plus the live sample. Both the last recording and the live sample must reach the limit. No step may contribute over 75% of the total increase, and at least 25% must come in the second half of the samples. With `0`, the threshold is 1 KiB, but the step limit requires at least 2 KiB of net growth in whole KiB readings. A process matched by `growth_limits` uses that entry's limit instead. |
| `growth_limits` | array of `{command, min_growth_mb}` tables | `[]` | Per-command replacement for `min_growth_mb` in the `growth` rule, for programs that grow steadily by design (databases, JVMs, language servers) without raising the threshold for everything else or protecting them outright. `command` is a non-empty array of strings matched as an exact argv prefix of the process's executable and arguments, the same way as `protected_commands`; the first matching entry's `min_growth_mb` (integer `>= 0`) is used, and unmatched processes keep `min_growth_mb`. The same sample count and [growth checks](design.md#detection-rules) apply, and a reported process still needs approval to stop. Any other shape, an unknown table key, or a boolean limit is a configuration error. Example: `growth_limits = [{command = ["/usr/bin/java"], min_growth_mb = 4096}]`. Each growth finding also prints a ready-made entry as a `  limit:` line; see [`protected_commands` matching](#protected_commands-matching). |
| `term_timeout` | integer (0–3,153,600,000) | `10` | Seconds to wait after sending `SIGTERM` or running a stop rule. ramCleaner polls the targets' open pidfds every 0.2 s for whole-process exit before reporting survivors or sending `SIGKILL` under `--force`. `--force` sends `SIGKILL` only to processes that survived `SIGTERM`, never to a stop rule's survivors, except after `y` to `clean`'s SIGTERM follow-up for those survivors, whose prompt then names `SIGKILL`. |
| `ignore_for_hours` | integer (0–876,000) | `24` | Hours to suppress a finding key in `ignored.json` when the popup is closed without clicking a button in `ramcleaner watch`, or when the configured `dialog` tool (`zenity` or `kdialog`) is missing or fails after clicking "Hide...". Later and a cancelled or closed Hide dialog record no suppression. A confirmed Hide applies for the chosen duration unless you later tick that finding in **Details...** during the same run. For a shared job key, the most recent Hide on an unticked finding still applies. An unanswered notification that reaches `ask_timeout_minutes`, or one `notify-send` could not show, is not suppressed and will be asked again on the next run. The same value is the hide length of `h` in `ramcleaner clean` and the default of `ramcleaner ignored --hide-key KEY` without `--hours`. `ignore_for_hours = 0` turns off dismissal hides, makes `h` print `not hidden (ignore_for_hours = 0)` and record nothing, and makes `--hide-key` without `--hours` or `--until-reboot` exit 1. A missing or failed `dialog` tool then hides nothing either: `watch` prints `<owner_label>: hide dialog unavailable, will ask again`. A Hide duration chosen in the dialog, `--hours N` and `--until-reboot` still apply. |
| `ask_timeout_minutes` | integer (1–35,790) | `10` | Maximum minutes `ramcleaner watch` waits for all `notify-send` action notifications in a single pass (the popup's `--expire-time` is one minute longer, so `ramcleaner` ends the wait before the notification server closes it). The upper limit keeps that expiry within signed 32-bit milliseconds. |
| `dialog` | `"zenity"` or `"kdialog"` | `"zenity"` | Dialog tool used by `ramcleaner watch` for **Hide...** and **Details...**. `"zenity"` (the default) uses GTK Zenity; `"kdialog"` uses KDE `kdialog` (`--combobox` for **Hide...**, `--separate-output --checklist` for **Details...**), letting KDE Plasma and LXQt users use native dialogs without installing GTK Zenity. Any other value or non-string is a configuration error. |
| `other_users_min_mb` | integer (`>= 0`) | `512` | Minimum combined RAM + swap in MiB (`rss_kb + swap_kb >= other_users_min_mb * 1024`) for an owner belonging to another user, including a root service, to appear in the `ramcleaner report` section `Other users (information only):` and, when `other_users_notify` is true, to raise an information notification in `ramcleaner watch`. Owners below the threshold are omitted. These processes are never findings and are never stopped. |
| `other_users_notify` | boolean | `true` | When true, `ramcleaner watch` sends an information notification for each other user's owner at or above `other_users_min_mb`. The notification offers only Hide... and has no Stop action. Closing it hides the warning for `ignore_for_hours`; choosing a Hide duration suppresses the key `other-user:<owner_cgroup>` the same way as a finding. Those processes are never stopped. `false` sends none. Only `true` and `false` are accepted; an integer is a configuration error. |
| `defer_when_idle` | boolean | `false` | When true, `ramcleaner watch` checks `loginctl`'s `IdleHint` for the graphical session and, if the session is idle, records the scan in `history.json` and prints its findings, then prints `session idle, will ask again` and exits with the status so far (`0`, or `1` after a failed state read or write) without sending notifications, stopping anything, or changing `ignored.json`. When `false` (the default), watch does not check for idle sessions and asks as normal. Only `true` and `false` are accepted; an integer is a configuration error. |
| `quiet_hours` | `[]` or two `"HH:MM"` strings | `[]` | Daily local-time window `[start, end)` during which `ramcleaner watch` still records each scan in `history.json` but sends no notification, stops nothing, and records no new suppression; it prints `quiet hours, will ask again` and asks on the first timer run after the window. A start later than the end spans midnight (`["22:00", "07:00"]`). `[]` disables the window. Each bound must be a zero-padded 24-hour `"HH:MM"` string and the two bounds must differ; anything else is a configuration error. |
| `min_memory_pressure` | integer (0–100) | `0` | Minimum 60-second kernel memory pressure percentage (`some avg60` from `/proc/pressure/memory`) required before `ramcleaner watch` sends notifications. With a positive threshold and a valid reading below it, `ramcleaner watch` still records the scan in `history.json` and prints its findings, then prints `memory pressure <x>% below <n>%, will ask again` and exits with the status so far (`0`, or `1` after a failed state read or write) without sending notifications, stopping anything, or changing `ignored.json`. With a threshold of `0`, a reading at or above the threshold, or an unavailable reading, `ramcleaner watch` asks as normal. The reading is unavailable if the pressure file is missing (for example, when `CONFIG_PSI` is disabled), unreadable, malformed, or reports `some avg60` outside 0–100%. Non-integer and out-of-range thresholds are configuration errors. |
| `min_memory_used_percent` | integer (0–100) | `0` | Minimum system memory used percentage (`(MemTotal - MemAvailable) / MemTotal`, floored to 0.1%, from `/proc/meminfo`) required before `ramcleaner watch` sends notifications. With a positive threshold and a valid reading below it, `ramcleaner watch` still records the scan in `history.json` and prints its findings, then prints `memory used <x>% below <n>%, will ask again` and exits with the status so far (`0`, or `1` after a failed state read or write) without sending notifications, stopping anything, or changing `ignored.json`. With a threshold of `0`, a reading at or above the threshold, or an unavailable reading, `ramcleaner watch` asks as normal. The reading is unavailable if `/proc/meminfo` is missing, unreadable, malformed, reports `MemTotal <= 0`, or reports `MemAvailable` outside `0` through `MemTotal`. Non-integer and out-of-range thresholds are configuration errors. |
| `protected` | array of strings | `[]` | Additional process `comm` names (from `/proc/PID/stat`) that are never findings and never stopped (they still appear in `report`'s memory rows). Extends the built-in protected set: PID `1`, the current `ramcleaner` process and its parent, processes in a cgroup subtree where any directory up to `cgroup_root` has the `user.oomd_omit` or `user.oomd_avoid` extended attribute set to `1` (`ManagedOOMPreference=omit` or `avoid` for `systemd-oomd`), and `comm` in `systemd`, `kwin_wayland`, `kwin_x11`, `Xwayland`, `Xorg`, `plasmashell`, `ksmserver`, `gnome-shell`, `gnome-session-b`, `cinnamon`, `cinnamon-sessio`, `xfwm4`, `xfce4-session`, `marco`, `mate-session`, `lxqt-session`, `sway`, `Hyprland`, `cosmic-comp`, `cosmic-session`, `gala`, `dbus-daemon`, `dbus-broker`, and `dbus-broker-lau`. A name longer than 15 bytes is a configuration error because `/proc` truncates `comm` to 15 bytes. |
| `protected_commands` | array of non-empty string arrays | `[]` | Exact argv prefixes that are never reported as findings or stopped. Each prefix matches complete arguments from `argv[0]`; additional trailing arguments are allowed. An empty outer array disables this extra protection. |
| `stop_rules` | array of `[pattern, command]` pairs, array of `{pattern, command}` tables, or table | `[]` | Ordered list of `(pattern, command)` pairs checked before sending `SIGTERM`. The first `re.search(pattern, " ".join(cmdline))` match on any target selects the command for approval, so list specific patterns before broad ones. If the command still matches after verification, ramCleaner splits it with `shlex.split` and runs it without a shell (60 s timeout) instead of signaling the PIDs directly. Every pattern must be a valid regular expression compilable by `re.compile`, and every command must be non-empty and parseable by `shlex.split`; invalid regex patterns, empty or whitespace commands, and unsplittable command strings (such as unbalanced quotes) are rejected with a configuration error. A command that exits with a non-zero status is reported as `rule failed: <command> (exit status N)`. |
| `owner_stop_rules` | array of `[owner, command]` pairs, array of `{owner, command}` tables, or table | `[]` | Ordered list of `(owner, command)` pairs tried after every `stop_rules` pattern failed to match. All targets must share one [eligible owner cgroup path](#owner_stop_rules). The first exact match on its label (`indexer`, `org.example.App`) or last path component (`indexer.service`, `app-flatpak-org.example.App-123.scope`) selects the command for approval. Owners must not be empty or whitespace only. Commands follow the same validation and execution rules as `stop_rules`. |

## `protected_commands` matching

ramCleaner rejects NUL (`\u0000`) in `protected` names, `protected_commands` prefixes and the `command` arrays of `idle_group_limits` and `growth_limits`. In `/proc/PID/cmdline`, NUL separates arguments. In TOML, put each argument in its own string.

Use `protected_commands` to protect one script without protecting every process of its interpreter:

```toml
protected_commands = [["python3", "/home/u/backup.py"]]
```

Each prefix must be a non-empty array of strings. Matching is exact, case-sensitive, and starts at `argv[0]`; extra trailing arguments are allowed. This example protects `python3 /home/u/backup.py --daily`, while `python3 /home/u/worker.py` remains eligible. `/usr/bin/python3` is a different first argument from `python3`; use the executable spelling and argument order in the process's `/proc/PID/cmdline`. Paths are not resolved, and no shell, glob, or regex matching is performed. A matching process is excluded from findings and skipped when a stop is approved, including with `--force`.

You do not have to build the prefix by hand: `ramcleaner report --details` and answering `d` in `ramcleaner clean` print a `  protect: protected_commands = [[...]]` line for each finding, made from the first process's exact argv (trailing empty arguments trimmed) and already quoted for TOML. Paste it into `config.toml` to stop that command from being flagged again; when the argv is empty or its first word is blank, the line is `protected = ["<comm>"]` instead. If `config.toml` already sets a non-empty `protected_commands` (or, for the fallback, `protected`), the printed line holds the configured entries in order followed by the new one and ends with the TOML comment `  # replaces the protected_commands line in config.toml` (or `protected`): paste it in place of the existing key, not beside it, because TOML rejects a key defined twice. A key written as an empty array (`[]`) loads the same as no key, so the line has no comment; delete the empty key before pasting. Put it at the top level, above the first `[table]` or `[[table]]` header (such as `[stop_rules]`): a key written after a table header belongs to that table and makes the config fail to load. ramcleaner never writes the file itself.

For a `growth` finding of a program you want to keep watching rather than protect, the same output adds a `  limit: growth_limits = [{command = [...], min_growth_mb = N}]` line after `protect:` (no line when the argv is empty or its first word is blank, and none for zombie findings). The command is the same trimmed argv, and `N` is twice the growth the finding observed (the smaller of the last two samples minus the first, the quantity the rule compares), rounded up to whole MiB and at least `1`. Pasting it hides the finding at its current growth rate, while continued growth of at least `N` MiB within `history_hours` can still be reported. The new entry comes first so it wins over any broader configured prefix, which would otherwise match first; when `config.toml` already sets a non-empty `growth_limits`, the configured entries follow in order (an entry with exactly the same command is dropped), and the line ends with `  # replaces the growth_limits line in config.toml`. The same top-level placement rules apply.

An `idle-clones` finding of a program that keeps a pool of idle workers by design gets the same kind of line: `  limit: idle_group_limits = [{command = [...], min_group_mb = N}]`, where `N` is twice the group's combined RAM + swap (the quantity the rule compares with `min_group_mb`), rounded up to whole MiB and at least `1`. Pasting it hides the group at its current size, while a group that grows to `N` MiB is reported again. Configured `idle_group_limits` entries are merged in the same way, ending with `  # replaces the idle_group_limits line in config.toml`.

## `stop_rules` formats

`stop_rules` accepts three TOML shapes:

1. An array of two-string arrays:
   ```toml
   stop_rules = [
     ["\\.codex/plugins/cache/context-mode/.*/start\\.mjs", "codex app-server daemon stop"],
   ]
   ```
2. An array of tables with `pattern` and `command` keys:
   ```toml
   [[stop_rules]]
   pattern = "\\.codex/plugins/cache/context-mode/.*/start\\.mjs"
   command = "codex app-server daemon stop"
   ```
3. A table mapping regex pattern strings to command strings:
   ```toml
   [stop_rules]
   "\\.codex/plugins/cache/context-mode/.*/start\\.mjs" = "codex app-server daemon stop"
   ```

## `owner_stop_rules`

`owner_stop_rules` binds a graceful stop command to the systemd user unit or app that owns a finding, for services that run a generic interpreter or Flatpak apps whose command lines (`/app/bin/...`) no regex can tell apart. It accepts the same three TOML shapes as `stop_rules`, with `owner` in place of `pattern`:

```toml
owner_stop_rules = [
  ["indexer.service", "systemctl --user stop indexer.service"],
  ["org.example.App", "flatpak kill org.example.App"],
]
```

Stopping a systemd unit through `systemctl --user stop` keeps systemd from restarting a service that a `SIGTERM` would have killed. `stop_rules` are tried first, so a matching pattern wins over an owner rule. Use the owner label from `report` or the last component of the resolved owner cgroup path.

All targets must resolve to a single owner path. A finding that spans two app scopes cannot match an owner rule even if both scopes have the same label. Plain subdirectories of one service share its owner path.

Every component **above** the owner must be a `.slice` or the caller's own `user@UID.service`. For UID 1000, `/user.slice/user-1000.slice/user@1000.service/background.slice/indexer.service` qualifies. An `indexer.service` under another service, a scope, a plain directory or another user's manager does not. A terminal tab nested under the terminal's scope is also ineligible, even if the rule names the tab. With no matching rule, ramCleaner offers the usual signals.

For both kinds of stop rule, ramCleaner verifies the targets after approval and skips the command if a member cannot be verified. Just before running the command, it polls the open pidfds and excludes exited members as `gone`. At least one target must remain and the remaining targets must still select the approved command.

Both kinds of command run with standard input connected to `/dev/null`, so they cannot consume answers typed for `clean`. Choose a command that can run without reading a reply.

## Example: stopping the Codex `app-server` daemon cleanly

When the Codex `app-server` daemon leaves idle `context-mode` MCP helper processes (`bun .../context-mode/.../start.mjs`) running in a terminal tab, stopping the daemon cleanly with its own stop command closes the helpers without sending raw signals to individual child PIDs:

```toml
# ~/.config/ramcleaner/config.toml
min_clones = 4
min_age_hours = 6
min_group_mb = 1024
history_hours = 24
min_growth_mb = 512
term_timeout = 10
ignore_for_hours = 24
ask_timeout_minutes = 10
other_users_min_mb = 512
other_users_notify = true
protected = []

stop_rules = [
  ["\\.codex/plugins/cache/context-mode/.*/start\\.mjs", "codex app-server daemon stop"],
]
```

After approval, if `\.codex/plugins/cache/context-mode/.*/start\.mjs` still matches a verified target's `" ".join(cmdline)`, ramCleaner runs `codex app-server daemon stop` (split with `shlex.split`, timeout 60 s) and then polls the open pidfds for up to `term_timeout` seconds until the target processes exit.

Keep a pattern as narrow as the process it is meant for: Claude Code runs the same context-mode helper from `~/.claude/plugins/cache/`, and a bare `context-mode.*start\.mjs` would stop the Codex daemon when you approve stopping idle Claude helpers. The command runs without a shell, so `codex` must be on the `PATH` of the session that runs ramCleaner.
