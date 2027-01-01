# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2027-01-01

### Fixed

- Before an approval, `clean`, the popup, `Details...` and `report --details` name everything that may close with the target: all processes below its service, including subgroups and nested units, and the other tabs when the target is Konsole or Yakuake itself ("closing the terminal closes its tabs"). Above ten processes they give counts; `unit_peers` in the JSON output keeps every PID.
- idle-clones groups only processes that share one working directory, whatever their command line says, and checks it again before every signal. Before, the language servers or workers of different projects could end up in one approval. Real copies started in different folders are no longer reported together, and a process whose working directory cannot be read is left out.
- A helper whose first thread has ended while its other threads still work is no longer taken for dead, so the parent that waits for it is not reported as idle.
- Every rule compares a target's owner with the scan before a stop rule and before each signal. A growth target or zombie parent that moved to another application is skipped as `owner changed`.
- `clean --force` checks the working directory of an idle copy again before SIGKILL, so a worker that moved to another project after SIGTERM is not killed.
- After a stop rule, the `Send SIGTERM to the N still running?` step of `clean` signals the processes the rule woke or shrank. Before, it skipped them as `no longer an idle clone` or `growth subsided` and exited 0 although they still ran.
- A stop rule runs with its standard input connected to `/dev/null`, so it cannot read the answers typed for `clean`.
- After a partial stop, `clean` and `watch` no longer advise a command that would find nothing; they say when the copies that remain are too few or too small to be found again.
- Popup text and the `zenity` prompts show backslashes literally. Before, `my\x20app` lost its backslash, an octal escape could turn into markup, and some values kept the popup from appearing, so the command shown in an approval could differ from the one that runs.
- Ticking a job in `Details...` takes back a hide chosen for it in the same run; before, it was stopped and stayed hidden. A byte that is not UTF-8 in a dialog's output no longer ends the run.
- `report`, `clean`, `watch` and `ignored` refuse a `--history-file` that is the configuration file, `ignored.json` or `watch.lock`. Before, `watch` could replace `config.toml` with the history.
- `growth` reports only growth that continues: at least a quarter of the increase must fall in the second half of the samples, no single step may account for more than three quarters of it, and a drop of more than 1% starts the count again from the lower reading. A leak that follows a large load at startup is measured from the loaded size. Before, a process that loaded its data once and then stayed flat was offered for stopping, and one small dip hid a real leak for up to a day.
- An approved `growth` stop is skipped only when the process shrank by more than 1% since the scan; one that grew further is still stopped.
- A process that replaced its program through the same interpreter and arguments after the scan is skipped as `pid reused`, not stopped.
- An owner rule whose command uses `systemctl --user` no longer matches a system unit of the same name that runs as your user.
- A stop rule does not run when every approved process has already exited.
- A process that replaces its program through the same interpreter starts a new series for `growth` and `report --changes`; the new script no longer inherits the old one's readings. `history.json` records an 8-character digest per process for this (`stack_ids`); files from 0.4.1 still load.
- A NUL character in `protected`, `protected_commands` or the `command` of `idle_group_limits` and `growth_limits` is an error. Such an entry was accepted before and never matched, so the process it named was not protected.
- `make install` leaves the permissions of existing folders alone; before, it reset them to 755. `make install` and `make uninstall` keep a literal `$` in the five path variables instead of writing to or deleting from another folder.
- Bash completion right after `--sort=`, `--rule=` or `--history-file=` no longer adds a second equals sign.

### Changed

- Process memory is the anonymous part (`RssAnon`) without file-backed and shared pages, which stopping one process may not free and which were counted once per process. Idle groups and growth can therefore show smaller figures. Kernels without `RssAnon` still use `VmRSS`. JSON keys are unchanged; `history.json` records gain `rss_anon`. After the upgrade, `growth` needs four new `watch` recordings and `--changes` one.
- Finding lines, `report --owner` process lines, growth reasons and the stop summary say `RAM` where they said `RSS`.
- Owner rows that use process figures instead of cgroup counters end with `(process sum: mixed-user cgroup)` or `(process sum: cgroup memory unreadable)`; the label was `VmRSS`.
- `owner_stop_rules` match only when all targets have one owner cgroup path and that owner is not nested in another service, scope or container. Before, a rule could stop the host's unit for a process of a same-named unit in a rootless container. Where no rule matches, the normal signals are offered.
- A service nested in an application's cgroup is its own owner, so a rule for the application no longer applies to it.

## [0.4.1] - 2026-12-25

### Fixed

- The AUR package builds from a terminal with Python 3.14 again: `check()` failed there because argparse colors its usage errors when stdout is a terminal, and one test did not expect color codes. The program itself is unchanged.

## [0.4.0] - 2026-12-08

### Added

- Each `ramcleaner clean` finding line ends with the finding's target PIDs (`PIDs: 4100, 4101`), so a direct `y` always names what it stops, even when two terminal panes produce otherwise identical lines. When a configured stop rule matches, `clean` prints `Stop rule: <command>` and `This may stop the whole daemon, affecting processes beyond the selected PIDs.` before the first prompt, and the watch popup and **Details...** row show the same warning first.

- A `growth` finding's reason in `ramcleaner report`, `clean`'s prompt, the watch popup and the **Details...** row leads with the scanned command's label (for example `python3 export.py`), so two growing scripts in one terminal tab no longer look alike.

- The watch **Details...** checklist has a PIDs column, so two findings of the same size and reason under one owner can be told apart.

- A finding whose target shares its systemd `.service` cgroup with other live processes of the same user now names them before approval: `report --details` prints `  also in <unit>: <pid> <comm>, ... (if a stopped process is the unit's main process, systemd stops these too)`, `clean` prints the same line under the finding line before the first prompt (and again after `d`), so a direct `y` never stops processes that were not shown, `report --json` adds a `unit_peers` PID list to each finding, and the watch popup body and **Details...** row end with `+N other processes in <unit>`. Before, approving a growth or zombie finding for a unit's main process showed only that PID, while systemd's default `KillMode=control-group` then stopped the unit's other processes too. Nothing more is signalled, `systemctl` is not called, and scopes, terminal tabs and units without other processes print nothing.

- `ramcleaner check` prints a `notifications:` line when `notify-send` and `busctl` are on `PATH`: it asks the user session bus whether `org.freedesktop.Notifications` is owned or activatable and, when owned, whether the server advertises the `actions` capability (without starting a daemon). It prints `notifications: server running`, `notifications: server activatable on the session bus`, `notifications: no server on the session bus (warning: watch popups fail until a notification daemon runs)`, or a `no actions capability` warning explaining that popups then show no buttons and closing one hides the finding. Before, `check` passed on a session without a notification daemon while every watch run logged `notification unavailable, will ask again`. A failed probe prints no line, and the exit status never changes.

- A click on the body of a `ramcleaner watch` finding popup opens the **Details...** checklist where the notification server supports a default action (`--action=default=Details...`), or counts as **Later** after the ask deadline. Before, a body click closed the popup and was recorded as a dismissal, hiding the job for `ignore_for_hours`. Other-user warnings are unchanged, and `check --notify` reports a body click as a `Details...` answer.

- An `owner_stop_rules` configuration key (default `[]`, the same three TOML shapes as `stop_rules` with `owner` in place of `pattern`) binds a graceful stop command to the systemd user unit or application that owns a finding, such as `systemctl --user stop indexer.service` or `flatpak kill org.example.App`, for services and Flatpak apps whose command lines no regex can tell apart. A rule matches only when every target's owner label or owner cgroup name equals `owner` exactly, so a terminal tab never matches its terminal app; `stop_rules` patterns are tried first. The command is shown as `stop: rule <command>` before approval, runs like a `stop_rules` command, and `check` looks up its executable on the systemd session `PATH`.

- A `dialog` configuration key (`"zenity"` or `"kdialog"`, default `"zenity"`) selects the tool `ramcleaner watch` uses for the **Hide...** duration menu and the **Details...** checklist, so KDE Plasma and LXQt users can use native `kdialog` dialogs without installing zenity; `ramcleaner check` reports the configured tool on the shell and systemd session `PATH`. A `kdialog` that dies from a signal (as it does without a display) is treated as an unavailable dialog, not a Cancel: **Hide...** falls back to the dismissal duration and **Details...** stops nothing. The default zenity behavior is unchanged.

- `ramcleaner completion bash` prints a self-contained bash completion script generated from the CLI parser, covering subcommands, options, the `--rule` and `--sort` choices and file-path options, with no `bash-completion` dependency. Load it with `eval "$(ramcleaner completion bash)"` in `~/.bashrc` or save it to the user completion directory (see `docs/installation.md`). It reads no config, scans nothing and touches no state; any shell other than `bash` exits `2`.

- `ramcleaner clean` accepts a repeatable `--owner PATTERN` option that prompts only for findings whose owner label or resolved owner cgroup path contains a pattern (case-insensitive, any pattern matches). The filter runs before `--skip-hidden` reads `ignored.json`; when nothing matches, `clean` prints `Findings: none` and exits `0`. Empty or whitespace-only patterns exit `2` before scanning, and `clean` without `--owner` is unchanged.

- `ramcleaner report` accepts `--sort {total,ram,swap,zswap}` (default `total`, `RAM + swap`) to rank owner rows by the chosen metric after `--owner` filtering and before `--top`, so the owner holding the most swap, anonymous RAM or zswap is shown even when another owner has a larger total. Ties fall back to the total and then the cgroup path; text and `--json` output follow the same order, and other-user rows, `--changes` and findings are not reordered. The default output is unchanged.

- A `min_memory_used_percent` configuration key (integer `0`–`100`, default `0`) holds `ramcleaner watch` notifications until the memory in use from `/proc/meminfo` (`MemTotal - MemAvailable`, floored to 0.1%) reaches the threshold. Below it, watch still records history and prints findings, then prints `memory used <x>% below <n>%, will ask again` and exits `0` without sending notifications, stopping anything or changing `ignored.json`. `0`, or a missing or malformed `/proc/meminfo`, asks as before. It complements `min_memory_pressure`, which stays at `0` until reclaim stalls begin and is missing without PSI.

- `ramcleaner report --changes` prints a `Changes (last <history_hours> h):` section before `Findings:` listing live user processes whose `RSS + swap` grew since their first same-boot sample in `history.json`, largest increase first, as `+<delta>  <owner>  pid <pid>  <start> -> <current>  <scans> scans in <age>  <command>`. Unlike the `growth` rule it includes protected processes, browser children and increases below `min_growth_mb`. It honors `--owner` and `--top`, adds a `changes` array under `--json`, and is information only: nothing is stopped and it never causes exit status `3`.

- `ramcleaner report --json` prints the report as one JSON object on `stdout`: owners with exact byte totals, cgroup and the holding process, other-user rows, findings with their hide key, active hide expiry, stop preview, `protect` and `limit` lines, processes and growth samples, and history counts, so status bars and scripts no longer scrape the aligned text. `--top`, `--sort`, `--rule`, `--owner`, `--changes` and `--exit-findings` behave as in text mode; the short-history note is left out because the `history` object carries the counts, while state warnings stay on `stderr`. Text output is unchanged.

- `ramcleaner report` accepts a repeatable `--owner PATTERN` option that keeps owners, other-user rows and findings whose label or resolved owner cgroup path contains a pattern (case-insensitive, any pattern matches). Each matched owner row lists its `cgroup:` and its processes by `RSS + swap` (`<pid>  <rss> RSS  <swap> swap  <state>  <command>`). Grouping still runs over every process before the filter and `--top`, so nested cgroup totals stay exact and a matching owner ranked below `--top` is still shown; `--exit-findings` counts only the matching findings. Empty or whitespace-only patterns exit `2`, and `report` without `--owner` is unchanged.

- `ramcleaner watch --record-only` takes one scan of your processes without waiting `--interval`, appends it to `history.json` under `watch.lock` and exits with that write's status. It skips finding detection, other-user scans, `ignored.json`, notifications and stops, so terminal-only `report` and `clean` reviews can collect growth and zombie history without desktop popups.

- A configuration key that TOML placed inside a `[stop_rules]`, `[owner_stop_rules]`, `[[stop_rules]]`, `[[owner_stop_rules]]`, `[[growth_limits]]` or `[[idle_group_limits]]` table, as happens when a `protect:` or `limit:` line is pasted at the end of a `config.toml` that ends in such a section, now fails with `Key '<key>' is inside the [<table>] table (a key written after a table header belongs to that table); move it above the first [table] or [[table]] header`. Before, `ramcleaner check` and the timer's config-error alert said only `Invalid type for key 'stop_rules'` or `Expected list of {command ...} for key 'growth_limits'`, which named neither the pasted key nor the fix. Valid table-form configs load unchanged, and a string value under `[stop_rules]` or `[owner_stop_rules]` is still a pattern or owner even when it spells a key name. The one exception is `dialog = "zenity"` or `dialog = "kdialog"` (a dialog tool is never a stop command): `check`'s dialog hint pasted at the end of such a file used to load silently as a stop rule and lose the setting, and now fails with `Key 'dialog' is inside the [stop_rules] table ...`. A single-bracket `[stop_rules]` or `[owner_stop_rules]` table (or an inline table) holding `pattern` or `owner` beside `command`, written where `[[stop_rules]]` or `[[owner_stop_rules]]` was meant, used to load silently as rules whose regexes or owners were the literal words `pattern`/`owner` and `command`, so the stop command was offered for unrelated findings and never for the intended ones; it now fails with `Key 'stop_rules' holds 'pattern' and 'command' keys under one [stop_rules] header; write [[stop_rules]] above each rule, or "<pattern>" = "<command>" under [stop_rules]`.

- For an `idle-clones` finding, `ramcleaner report --details` and answering `d` in `ramcleaner clean` print `  limit: idle_group_limits = [{command = [...], min_group_mb = N}]` after the `protect:` line, and `report --json` adds it as the `limit` field. `N` is twice the group's `RSS + swap`, rounded up to whole MiB, so a program that keeps a pool of idle workers can stay under watch with one paste and is reported again only when the group doubles. Configured `idle_group_limits` entries follow the new one (an identical command is dropped) and the line ends with `  # replaces the idle_group_limits line in config.toml`. Zombie findings and a blank argv still print no `limit:` line, and nothing is written to `config.toml`.

- For a `growth` finding, `ramcleaner report --details` and answering `d` in `ramcleaner clean` print `  limit: growth_limits = [{command = [...], min_growth_mb = N}]` after the `protect:` line, and `report --json` adds it as the `limit` field (`null` when no line is printed). The command is the first process's trimmed argv and `N` is twice the growth the finding observed, rounded up to whole MiB, so a program that grows by design (a language server, database or JVM) can be kept under watch with one paste instead of being protected outright: the finding stops at its current rate and faster growth is still reported. The new entry comes first so a broader configured prefix cannot shadow it; configured `growth_limits` entries follow (an identical command is dropped) and the line ends with `  # replaces the growth_limits line in config.toml`. No line is printed for a blank argv or a zombie finding, and nothing is written to `config.toml`.

- When `config.toml` already sets `protected_commands` (or `protected`), the `  protect:` line from `ramcleaner report --details` and from answering `d` in `ramcleaner clean`, and the `protect` field of `report --json`, hold the configured entries followed by the new one and end with `  # replaces the protected_commands line in config.toml` (or `protected`). Before, the line held only the new entry, so pasting it as the docs suggested defined the key twice; the config then failed to load, `report`, `clean` and `watch` exited `2`, and the timer showed the config-error alert on every run. Without such a key the line is unchanged, and nothing is written to `config.toml`.

- `ramcleaner ignored --clear`, `--clear-key` and `--hide-key` wait for a busy `watch.lock`, printing `waiting for another ramcleaner run to finish (a watch waits until its notifications are answered or closed; Ctrl-C quits)` once, and then save. Before, `--clear` and `--clear-key` printed `another watch is running`, wrote nothing and exited `1` while a watch popup was open, so the request had to be retyped later. Scripts that must not wait up to `ask_timeout_minutes` behind open popups pass the new `--no-wait`, which keeps that immediate refusal (`another watch is running`, nothing written, exit `1`); `--no-wait` without `--clear`, `--clear-key` or `--hide-key` is a usage error (exit `2`). A free lock prints nothing extra, and `watch` still refuses a busy lock with `another watch is running`.

- When an approved stop in `ramcleaner clean` has to wait for another ramCleaner run's stop lock, it first prints `waiting for another ramcleaner run to finish (a watch waits until its notifications are answered or closed; Ctrl-C quits)`. Before, approving a stop while the timer's watch had popups open left the terminal silent for up to `ask_timeout_minutes` (default 10), which looked like a hang. The wait itself, the lock order and every exit status are unchanged; `watch` prints nothing new, and a free lock prints nothing.

- When an approved stop leaves processes running, the `ramcleaner watch` journal line and follow-up notification body end with the terminal step that can finish it: `Run ramcleaner clean in a terminal; after the rule it offers SIGTERM for the processes still running.` after a stop rule, or `To send SIGKILL, run ramcleaner clean --force in a terminal.` after `SIGTERM`. `ramcleaner clean` prints the `--force` line after a surviving non-rule stop without `--force`. Before, a Stop that could not succeed came back every 15 minutes with no way out from the popup. Nothing new is sent: `SIGKILL` still needs `--force`, the summary sentences and exit statuses are unchanged, and a complete stop prints nothing new.

- When `config.toml` cannot be loaded, `ramcleaner watch` run by `ramcleaner-watch.service` (`JOURNAL_STREAM` matches `stdout`) shows one desktop notification without buttons, `ramCleaner watch cannot run`, with the body `config.toml error: <message>. Fix the file, then run ramcleaner check.`, before exiting `2` as before. A typo or a misplaced `protect` line used to stop every watch popup with no desktop signal, which looked the same as nothing to report. No state is written, so each timer run repeats the alert until the file is fixed. Terminal runs, `--record-only`, `report` and `clean` show the error on `stderr` only.

- When the configured `dialog` tool is missing and the other one (`zenity` or `kdialog`) is on `PATH`, `ramcleaner check` ends the `<dialog>: missing` warning with `; <other> found: set dialog = "<other>" at the top of <config path>, above any [table] header)`, so a KDE Plasma user without zenity learns from the first check that their installed kdialog works with one config line. The plain warning stays when neither tool is installed or `config.toml` failed to load; the exit status is unchanged and no file is written.

- `ramcleaner check` names the next step for a timer that is not active: it reads the timer's `LoadState` and prints `timer: ramcleaner-watch.timer not found (warning: install the units into a systemd user unit directory with USERUNITDIR=..., then run systemctl --user daemon-reload)` when systemd cannot find the unit, and otherwise adds `run systemctl --user enable --now ramcleaner-watch.timer` to the inactive warning, so first-run setup after a package or custom-`PREFIX` install needs no reading of the installation guide. A failed probe keeps the old warning, an active timer makes no extra `systemctl` call, and the exit status is unchanged.

- `ramcleaner check --notify` shows one test notification with the `Stop`, `Later`, `Hide...` and `Details...` buttons in the shell's desktop session, waits up to 60 seconds and prints `notify: test answered <answer> (nothing was stopped or hidden)`, so a new setup can confirm that popups appear and that button clicks, the Hide dialog and the Details checklist reach ramCleaner before the timer relies on them. No answer is acted on: nothing is stopped and `ignored.json` and `history.json` are untouched. No answer in time prints a warning; a failing `notify-send` prints `notify: test notification failed (error)` and exits `1`. Plain `ramcleaner check` is unchanged. A **Details...** click whose checklist could not open (the dialog tool failed to start, died from a signal as kdialog does without a display, reported on stderr that it cannot open the display, or exited with an unexpected status such as zenity's `255` or kdialog's `254`) prints `Details... (<dialog> unavailable)` instead of `Details...: none selected`.

- `ramcleaner clean` accepts `--skip-hidden` to skip findings `watch` is currently hiding in `ignored.json` beside the history file (read-only, without modifying state), printing each skipped finding once followed by `  hidden by watch until <until>; skipped` and omitting it from the prompt loop; when no findings are left, it prints `Findings: none` and the existing note.

- After an approved stop, the `ramcleaner watch` journal line, its follow-up notification body and `ramcleaner clean`'s summary end with `At scan time, readings for stopped processes summed to <RAM> resident memory (RSS) and <swap> swap.`, summing the scan-time RSS and swap of the pids that were actually stopped (still-running and skipped pids are not counted), so checking the freed memory no longer needs `free -m` before and after; nothing is added when no pid was stopped, such as a zombie finding reaped through `SIGCHLD`. Method, survivor and skip text, exit codes and the approval flow are unchanged.

- A `defer_when_idle` configuration key (boolean, default `false`) defers `ramcleaner watch` notifications while logind reports the graphical session is idle (`IdleHint=yes`), recording history and printing findings and `session idle, will ask again` without sending notifications, stopping anything, or changing `ignored.json`, so an unlocked idle session does not hold `watch.lock` until the ask timeout; the next non-idle run asks.

- When a `stop_rules` command in `ramcleaner clean` fails or leaves processes running, `clean` now asks `Send SIGTERM to the N still running? [y/N] `; only `y` or `yes` sends `SIGTERM` to exactly those surviving pids (skipping the rule, re-verified through pidfd, start time, cmdline, caller UID and protection, with `SIGKILL` only under `--force`), prints a second summary line, and exits 0 when nothing is left running and 1 otherwise. Any other answer or `EOF` sends nothing and exits 1 as before, so a stuck rule no longer forces editing `config.toml` or killing the pids by hand. `watch` is unchanged and never falls back from a rule.

- Stopping an approved `zombie` finding without a matching `stop_rules` entry now sends `SIGCHLD` to the parent through its verified pidfd first (after identity, caller-UID and protection checks) and polls the zombie children every 0.2 s for up to 2 s; if every zombie is reaped, the parent is left running with method `SIGCHLD (zombies reaped: <pids>)` and `ramcleaner watch` notifies `<owner>: reaped N zombies`, otherwise stopping continues with `SIGTERM` (`SIGCHLD+SIGTERM`, or `SIGCHLD+SIGTERM+SIGKILL` under `--force`).

- `ramcleaner check` prints the elapsed time of an activating `ramcleaner-watch.service` run (`service: ramcleaner-watch.service running for <age>`), and adds a warning `(warning: runtime is over 10 min past the notification budget set by ask_timeout_minutes. An approved stop may still be running and delaying later timer runs. See journalctl --user -u ramcleaner-watch.service)` once the run exceeds the ask budget plus 10 minutes (`ask_timeout_minutes * 60 + 600` seconds), so a run stuck on a hung read is visible instead of silently blocking later timer runs; a missing or unparsable start timestamp falls back to plain `running`, and the exit status is unchanged.

- `ramcleaner watch` keeps an unparsable `history.json` or `ignored.json` (invalid JSON or an entry that fails validation) as `<name>.corrupt` beside it, replacing an older copy, as soon as it reads it (a fresh file is written on the next run that saves state), and the `Warning: cannot read ...` line names the kept path (`; kept as <path>`), so a corrupt file no longer takes every hide and growth sample with it without a trace; if the rename fails, watch warns and carries on. Missing and unreadable files behave as before, and `report`, `clean`, `check` and `ignored` never move a state file, except that `clean`'s `h` answer, `ignored --hide-key` and `ignored --clear` keep an unparsable `ignored.json` aside before rewriting it.

- Answering `?` or `help` at `ramcleaner clean`'s `Stop it? [y/N/d/h/?] ` prompt prints `y stop it, N skip (default), d show processes, h hide from watch for <ignore_for_hours> h` (or `h hide unavailable (ignore_for_hours = 0)` when `ignore_for_hours` is 0) and re-prompts without stopping or hiding anything.

- `ramcleaner report --details` and answering `d` in `ramcleaner clean` print `  protect: <toml>` after the `key:` line: a ready-to-paste `config.toml` line, `protected_commands = [["<arg>", ...]]` from the first process's argv (trailing empty arguments trimmed, every word a TOML basic string with `\"` and `\\` escaped and characters outside printable ASCII written as `\uXXXX` (`\UXXXXXXXX` above U+FFFF)), or `protected = ["<comm>"]` when the argv is empty or its first word is blank, so a finding for a process you want to keep can be silenced for good without learning the config format; nothing is written to `config.toml` automatically.

- `ramcleaner check` prints a `config:   start from <example> (copy it to <config>)` hint line under `config: <path> (not found, using defaults)` naming the installed example config or source tree example that exists, so the first-config step works on any prefix without hard-coding `~/.local/share`; when the config exists or no example candidate exists, nothing extra is printed and the exit status is unchanged.

- An unknown key in `config.toml` that is close to a valid one now fails with `Unknown configuration key: <key> (did you mean '<valid>'?)` in `check`, `report`, `clean` and `watch`, so typos such as `protect` or `min_group_MB` point at the fix; the key is still rejected, and keys with no close match keep the old message.

- `ramcleaner check` prints a `history:` line after the config block when the configuration loaded: `history: <path> (no usable watch scans from this boot in the last <H> h)` when no scans from the current boot fall within `history_hours`, or `history: N watch scans in the last H h, last at <time>` plus `; growth checks need M more` when fewer than 4 scans are recorded, so recording watch timer runs and growth detection readiness are visible without waiting for a scan; the exit status is unchanged.

- `ramcleaner report --details` and answering `d` in `ramcleaner clean` print `  key: <key>` after the stop method with the finding's hide key (control characters escaped, matching `ignored` listings and accepted by `ignored --clear-key`), so live findings can be addressed or suppressed from scripts and tools without first hiding them.

- `ramcleaner ignored --hide-key KEY` records a suppression from scripts (dotfile setup, login scripts, recovery after `ignored --clear`) without waiting for a popup or `clean`'s `h` answer: `--hours N` hides for N hours counted from the save (default `ignore_for_hours`) and `--until-reboot` hides until the next boot (exit 1 with `no boot id; not hidden` when the boot id is unreadable). It writes under `watch.lock` (if another ramCleaner run holds it, printing the same `waiting for another ramcleaner run to finish ...` notice as `clean` once and waiting, or with `--no-wait` exiting `1` at once with `another watch is running`), prints `hidden from watch until <time|reboot>`, rejects empty keys or keys with control characters with exit 2, and cannot be combined with `--clear` or `--clear-key`. Like every hide, it only stops notifications and never stops a process.

- Processes in a cgroup subtree where any directory up to `cgroup_root` has the `user.oomd_omit` or `user.oomd_avoid` extended attribute set to `1` (`ManagedOOMPreference=omit` or `avoid` for `systemd-oomd`) are treated as protected: they are never reported as findings and are skipped as `protected` if marked before a stop. Missing attributes or filesystems without xattr support behave as before.

- `ramcleaner report` accepts `--exit-findings` to exit with status 3 when at least one finding watch is not actively hiding remains after `--rule`, and 0 when all findings are hidden or none are present, so scripts and status-bar blocks can check for actionable findings without scraping text. Plain `report` continues to exit 0.

- `ramcleaner watch` prefixes its `stdout` lines with syslog priorities when `JOURNAL_STREAM` matches `stdout` (as under `ramcleaner-watch.service`): `<5>` for findings and other-user warnings, `<3>` for a stop that left processes running or whose stop rule failed, and `<6>` for clean stops and "will ask again" lines, so `journalctl --user -u ramcleaner-watch.service -p err` shows only stops that need attention and `-p notice` adds the findings. Terminal runs and `ramcleaner clean` print the same lines as before.

- A `min_memory_pressure` configuration key (integer percentage `0`–`100`, default `0`) holds `ramcleaner watch` notifications until `/proc/pressure/memory` reports `some avg60` at or above the threshold, while still recording history and printing findings and `memory pressure <x>% below <n>%, will ask again` without changing `ignored.json`; `0` or a missing PSI file asks as before.

- `ramcleaner check` prints a `config:   <name> = <value>` line under the `config:` line for each setting the loaded `config.toml` overrides, so a misplaced key or a TOML array under the wrong table shows up before the timer acts on it. Default-only and missing configs print the same output as before, and the exit status is unchanged.

- `ramcleaner report`, `ramcleaner clean` and `ramcleaner watch` accept a repeatable `--rule` option (`idle-clones`, `zombie`, `growth`) to limit findings to the specified rules, leaving history, other-user report rows, and the short-history note unchanged; `watch` still records history for every scan and only notifies about the selected rules.

- `ramcleaner report --details` and answering `d` in `ramcleaner clean` print `  stop: rule <command>` after the process rows when a configured `stop_rules` pattern matches the finding's processes, or `  stop: SIGTERM` (`  stop: SIGTERM, then SIGKILL` under `clean --force`) otherwise, so the stop method an approval would use is visible without stopping the finding.

- A `growth_limits` configuration key sets a per-command `min_growth_mb` for the `growth` rule as a list of `{command = [...], min_growth_mb = N}` entries (first matching argv prefix wins), so programs that grow by design, such as databases, JVMs and language servers, can get a higher threshold while every other process is still flagged at `min_growth_mb`.

- Answering `h` or `hide` at `ramcleaner clean`'s `Stop it? [y/N/d/h/?] ` prompt suppresses the finding's job in `ignored.json` for `ignore_for_hours`, counted from the save, under `watch.lock` (if another ramCleaner run holds it, printing `waiting for another ramcleaner run to finish (a watch waits until its notifications are answered or closed; Ctrl-C quits)` once and waiting, keeping any hide that run saved meanwhile) and prints `hidden from watch until <local time>` (or `not hidden (ignore_for_hours = 0)` when `ignore_for_hours` is 0) without stopping the finding.

- `ramcleaner check` probes `systemctl --user is-enabled ramcleaner-watch.timer` after finding an active timer and prints `timer: ramcleaner-watch.timer active, <state> (warning: not started at next login; run systemctl --user enable ramcleaner-watch.timer)` when it is not enabled, so a timer started without `enable --now` is caught before the next login; the exit status is unchanged.

- `ramcleaner check` prints a `session: <name> not found on the systemd user session PATH (warning: set PATH in ~/.config/environment.d/ or use an absolute path)` warning when a configured stop-rule command or a found notifier is missing from the systemd user manager's PATH, so rules that fail only when run by the timer are caught in advance; the exit status is unchanged.
- `ramcleaner report` prints `  hidden by watch until <local time>` or `  hidden by watch until reboot` after each finding whose job, and each `Other users (information only):` row whose owner cgroup, watch is currently suppressing in `ignored.json`, so a finding watch will not notify about no longer looks like a pending notification; report still writes no state.
- VTE tab scopes (`vte-spawn-<uuid>.scope` directly under `app-<appid>.slice`, used by GNOME Terminal, Console, and Ptyxis) are attributed as "<appid> tab <uuid>".
- `ramcleaner report --details` prints the pid, RSS + swap size and command of each finding's processes, the same lines answering `d` in `ramcleaner clean` shows, without entering `clean` or needing a TTY.
- `ramcleaner check` prints a `session: <name> differs (shell <path>, timer <path>)` warning when the systemd user session resolves `XDG_CONFIG_HOME` or `XDG_STATE_HOME` to a different `ramcleaner` directory than the shell, so a timer that silently reads default config and writes state elsewhere is visible; the exit status is unchanged.
- `ramcleaner check` probes `notify-send --help` for `--action` support, failing with exit status 1 when `--action` is missing and warning when the probe cannot run, so a libnotify release without `--action`, which makes every watch notification fail, is caught before timer runs.

### Changed

- An approved stop re-verifies more before it signals, so `Skipped:` and `Errors:` summaries can carry new reasons (see the reason lists in [docs/cli-reference.md](docs/cli-reference.md#ramcleaner-clean)). New `Skipped:` reasons: `protection unverified`, `no longer an idle clone`, `parent cannot reap`, `no reapable zombie children`, `growth subsided`, `rule skipped for unverified member`, `stop rule changed since preview` and `alternate scan roots`. New `Errors:` reasons, each of which makes `clean` and `watch` exit `1`: `stop lock unavailable: <error>`, `/proc is mounted in an ancestor PID namespace`, `cannot verify /proc PID namespace: <error>`, `cannot verify PID namespace from /proc/self/status` and `proc read failed: <error>`.
- A closed `stdout` (for example `ramcleaner report | head -1`) now makes every subcommand stop quietly and exit `141`, the shell's `SIGPIPE` status, instead of printing a `BrokenPipeError` traceback.
- A relative `XDG_CONFIG_HOME` or `XDG_STATE_HOME` is now ignored, as the XDG Base Directory specification requires: `config.toml` is read from `~/.config/ramcleaner/` and state files are written under `~/.local/state/ramcleaner/`. Before, a relative value was resolved against the current directory, so each working directory had its own config and state.
- `config.toml` integer keys now have upper bounds: `min_age_hours`, `history_hours` and `ignore_for_hours` at most `876000` (100 years), `term_timeout` at most `3153600000` seconds, and `ask_timeout_minutes` at most `35790` (the `notify-send` expiry limit). A larger value, which v0.3.2 loaded (such as `ignore_for_hours = 1000000`), now fails with `Expected integer <= <max> for key '<key>'`: `report`, `clean` and `watch` exit `2`, `check` prints `config: error: ...` and exits `1`, and each `ramcleaner-watch.timer` run shows the `ramCleaner watch cannot run` notification until the value is lowered.

### Fixed

- A watch **Details...** click whose zenity checklist could not reach the display (zenity exits `1` with `cannot open display` on stderr, as in a timer session with a stale `DISPLAY` or `WAYLAND_DISPLAY`) now logs `Warning: zenity cannot open display, Details stopped nothing`. Before, it was treated as a cancelled checklist: nothing opened, no warning was logged and the journal said only `later, will ask again`. A plain cancel (exit `1` with empty stderr) is unchanged.
- A `stop_rules` or `owner_stop_rules` value with the right TOML type but the wrong fields (a `pattern` kept under `[[owner_stop_rules]]`, a misspelled `patern`, or a command written as an array) now fails with `Expected ["<pattern>", "<command>"] string pairs, [[stop_rules]] tables with string 'pattern' and 'command' keys, or "<pattern>" = "<command>" under [stop_rules] for key 'stop_rules'` (with `owner` for `owner_stop_rules`), naming the accepted shapes and fields. Before, it failed with `Invalid type for key 'stop_rules'` (or `'owner_stop_rules'`), although the type was right.
- `ramcleaner report --exit-findings` now exits `1` when a state file it needs is unreadable or malformed (the history file for the `growth`, `zombie` or `--changes` checks, or `ignored.json` while findings exist), printing the path to `stderr`. Before, an unreadable history turned status `3` into `0` with `Findings: none`, and an unreadable `ignored.json` turned a hidden finding's `0` into `3`. Plain `report` output is unchanged.
- The `ramcleaner ignored` listing now exits `1` and prints the path to `stderr` when `ignored.json` is unreadable or malformed, instead of printing `Suppressed findings: none` and exiting `0`; a missing file is still an empty list.
- `watch`, `clean` and `ignored --clear`, `--clear-key` and `--hide-key` exit `2` before touching any state file with `invalid --history-file: '<path>' conflicts with '<path>'` when `--history-file` resolves to, or hard-links, `ignored.json`, `watch.lock` or a `.corrupt` copy beside it. Before, one state file was read and overwritten as another.
- A caller-owned `ramcleaner report` row whose cgroup also holds another user's process (such as a `sudo` command started from a terminal tab) uses the caller's own VmRSS and swap figures and ends with `(VmRSS: mixed-user cgroup)`, instead of counting the other user's memory as the caller's.
- The AUR package lists `kdialog` as an optional dependency beside `zenity`, so a KDE Plasma or LXQt user installing with pacman is told about the native tool behind `dialog = "kdialog"` (the Hide duration menu and Details checklist of `ramcleaner watch`). Before, only `zenity` was offered, and without either tool **Hide...** fell back to the dismissal duration and **Details...** stopped nothing.
- Under `clean --force`, the follow-up prompt after a stop rule left survivors now reads `Send SIGTERM, then SIGKILL after <term_timeout> s, to the N still running? [y/N]`, naming the SIGKILL that answer sends.
- A zombie whose parent is stopped (Ctrl-Z, state `T`) or traced by a debugger (`t`) is no longer reported, since the parent reaps it once resumed.
- `clean`'s `h` answer, `ignored --hide-key` and `ignored --clear` keep an unparsable `ignored.json` as `ignored.json.corrupt` before rewriting it, instead of silently replacing it.
- `ramcleaner clean` now catches `OSError` when saving a hide in `ignored.json` (such as a full disk or an unwritable state directory), prints `cannot save hide: <exc>; not hidden`, and continues prompting for the remaining findings instead of aborting with a traceback; `ramcleaner ignored --hide-key`, `--clear` and `--clear-key` print the error to stderr and exit with status 1.
- `ramcleaner watch` now handles `SIGTERM` by raising `SystemExit(143)` (and restoring the previous handler on return), reaping any open `notify-send` or `zenity` popups, and logging `interrupted while asking, will ask again` (`<5>` under `JOURNAL_STREAM`) when terminated during `ask` or `<owner>: stop interrupted` (`<3>` under `JOURNAL_STREAM`) when terminated during a stop before exiting with status 143. `ramcleaner-watch.service` lists 143 in `SuccessExitStatus=`, so such a stop is recorded as a clean run.
- `ramcleaner watch` now catches `OSError` when writing `history.json` or `ignored.json`, logs `cannot record history: <exc>` or `cannot save hides: <exc>` at error priority (`<3>` under `JOURNAL_STREAM`), continues asking about findings and stopping approved ones, and exits with status 1 instead of aborting before notifications or stops when the state directory is full, read-only, or out of quota.
- `ramcleaner watch` no longer dies with a traceback before asking when the state directory cannot be created or `watch.lock` cannot be opened for appending (a read-only remount or a lost write permission): it takes the same `flock` on an existing `watch.lock` opened read-only, so concurrent runs are still excluded, then scans, notifies and runs approved stops as usual, logging the failed state writes and exiting 1; when `watch.lock` is missing too, it prints `cannot open watch.lock: <exc>` at error priority and exits 1.
- App-scope and app-service owner labels now strip the XDG launcher prefix (such as GNOME Shell's `gnome-` or Flatpak's `flatpak-`), labelling applications with their bare application ID.
- A stop rule command that exits with a non-zero status is now reported as `rule failed: <command> (exit status N)` instead of `rule: <command>`.
- The session D-Bus daemons (`dbus-daemon`, `dbus-broker`, `dbus-broker-lau`) are now protected by default, so they are never findings, never zombie-finding parents, and cannot be stopped.
- The COSMIC compositor (`cosmic-comp`), session leader (`cosmic-session`) and Pantheon's gala (`gala`) are now protected by default, so they are never findings, never zombie-finding parents, and cannot be stopped.
- The Cinnamon, Xfce, MATE, LXQt, Sway and Hyprland session processes (`cinnamon`, `cinnamon-sessio`, `xfwm4`, `xfce4-session`, `marco`, `mate-session`, `lxqt-session`, `sway`, `Hyprland`) are now protected by default, so they are never findings, never zombie-finding parents, and cannot be stopped.
- The GNOME Shell compositor (`gnome-shell`) and session manager (`gnome-session-b`) are now protected by default, so they are never findings, never zombie-finding parents, and cannot be stopped.
- `ramcleaner-watch.service` now sets `Environment=PYTHONUNBUFFERED=1` so journal records survive SIGTERM without waiting for exit flush and stdout/stderr order is preserved.
- `make install` now refuses, before writing any file, a relative `BINDIR` (such as an unexpanded `PREFIX=~/.local`), which systemd rejects in `ExecStart` as non-absolute.
- `ramcleaner ignored --clear-key` now accepts the escaped key printed by the listing when it unambiguously matches one stored suppression.
- `make install` now writes the exact `BINDIR` into the systemd user units when the install prefix contains `&` or `|`, instead of leaving `@BINDIR@` in `ExecStart` or failing.
- `make install` now refuses, before writing any file, a `BINDIR` containing whitespace, quotes, a backslash, `%` or control characters, which systemd would split, expand or unescape in `ExecStart` and leave a unit that runs the wrong path or fails to load.
- Foreign account names in other-user report rows and warning reasons now escape terminal control characters.
- `ramcleaner report` no longer hangs when a `/proc` snapshot observes a cyclic `ppid` chain among processes in one owner cgroup.
- Process labels in `ramcleaner report` and `idle-clones` reasons now fall back to `comm` when `cmdline` is rewritten into a space-joined string containing `/` (such as `sshd: user@pts/0` or Electron `app.asar` titles) and preserve `/` inside `comm` when `cmdline` is empty or blank, without changing hide keys.
- Answering `d` in `ramcleaner clean` now falls back to `comm` when `cmdline` is blanked with NUL bytes or spaces, substitutes `comm` when the first word is blank, and trims trailing NUL-padding spaces.
- Interrupting `ramcleaner watch` while notifications or a Hide/Details dialog are open now kills and reaps spawned `notify-send` and `zenity` subprocesses before exiting.
- Idle-clone grouping, hide keys, and process labels now also treat a whitespace-only first command-line word (`argv` overwritten with spaces) as blank and fall back to `comm`, keeping unrelated space-blanked programs apart; keys for non-blank command lines are unchanged.

## [0.3.2] - 2026-10-27

### Fixed

- Processes with a blank first command-line word now fall back to `comm` for labels, hide keys and idle-clone grouping, keeping unrelated programs with fully blanked argv apart. Keys for non-blank command lines are unchanged.

## [0.3.1] - 2026-10-25

### Fixed

- A Hide or dismissal in `ramcleaner watch` now follows the job (full command line) instead of the process: a growth, zombie or idle-clones finding hidden until reboot or for some hours stays hidden when the same command restarts under a new pid or app scope. Entries stored in the old pid- or cgroup-based form are asked once more.
- When one `ramcleaner watch` run asks about two findings of the same job, closing one popup no longer replaces a Hide chosen on the other, and no longer hides the job when the other was answered Later or its Hide was cancelled. A Stop on the other finding still lets the dismissal record.
- `ramcleaner ignored` no longer crashes on a hide whose expiry is past year 9999 (for example a hand-edited entry); it prints the stored number instead of a date.

## [0.3.0] - 2026-10-25

### Added

- `ramcleaner watch` prints each approved stop result (owner, stopped pids, method, survivors, and skips) so the journal keeps the summary after the notification disappears.
- `ramcleaner watch` skips notifications while logind reports the graphical session is locked, recording history without changing suppressions so the next unlocked run asks again.
- `quiet_hours = ["HH:MM", "HH:MM"]` sets a daily local window, which may span midnight, during which `ramcleaner watch` records history but sends no notification and stops nothing; the first run after the window asks again.
- `idle_group_limits = [{command = [...], min_group_mb = N}]` gives idle-clone groups whose argv starts with `command` their own size threshold in place of `min_group_mb`; the first matching entry wins.
- `protected_commands` protects specific commands by an exact argv prefix without protecting every process of the same interpreter.
- `ramcleaner ignored --clear-key KEY` removes one stored suppression and leaves the other hides in place.
- `ramcleaner report --growth-history` prints the RSS + swap samples behind each growth finding.
- The `d` answer in `ramcleaner clean` shows the samples behind a growth finding.
- `ramcleaner check` reports the config path and parse result, whether `notify-send` (required) and `zenity` are on `PATH`, whether `ramcleaner-watch.timer` is active, and the status of the last `ramcleaner-watch.service` run (finished, failed, or not yet run), and warns when the systemd user session has no DISPLAY or WAYLAND_DISPLAY for zenity, without scanning or touching state files.

### Changed

- Idle clones are grouped by the executable and the whole argument list, so programs that share an option value (`python3 -W ignore a.py` and `b.py`) are no longer one finding. Existing idle-clones hides stop matching and the finding is asked once more.
- Plain child cgroups of a service outside `app.slice`, `session.slice`, and `background.slice` are attributed to that service. Owner rows and `other-user:<owner_cgroup>` suppression keys change, so existing hides for those warnings stop matching and the warning is asked once more.
- Growth reasons end with the time the samples span (for example `across 5 scans in 2 h`).
- `Xwayland`, `kwin_x11` and `Xorg` join the built-in protected names, so the X server and the Plasma X11 compositor are never findings and never stopped.
- Owner rows in `ramcleaner report` name the holding command (for example `python3 server.py`) instead of only its process name, falling back to the process name for empty or space-joined command lines.
- Ctrl-C during `report`, `clean` or `watch` exits with status 130 and no traceback.
- `ramcleaner clean` and `ramcleaner watch` refuse to run as root (real or effective uid 0) and exit with status 2, so a `sudo` run cannot offer system services as findings; `report` and `check` still run as root.

### Fixed

- Chromium children whose argv is rewritten into a single string are excluded from idle-clone and growth findings, so stopping a finding does not close their tabs.
- Hides and dismissals are saved before approved stops run, so a shutdown during a slow stop keeps them.
- Popups, stop summaries, and the zombie reason use the singular noun for one process.
- A target that exited but remains unreaped before the stop is reported as gone.
- `make install` puts user units under `XDG_DATA_HOME` when it is set.
- A protected name longer than 15 bytes is rejected, because `/proc` truncates `comm` to 15 bytes and a longer name would never match.
- A history entry stamped ahead of the current time no longer hides an unreaped zombie, and the next recorded scan drops it.
- User services under `background.slice` are attributed to their service unit, the same way as services under `app.slice` and `session.slice`.
- Flat memory usage no longer produces a growth finding when `min_growth_mb` is zero.
- A `stop_rules` pattern whose repetition count overflows is rejected as invalid configuration instead of crashing the command.
- Hide and dismissal durations start when notifications are answered, so time spent waiting for an answer no longer shortens them.
- Browser-child exclusions match only Chromium's known `--type=` values, so other programs using options such as `--type=batch` are checked for idle clones and growth.
- A Stop click made while a Hide or Details dialog runs to the ask deadline is kept instead of being recorded as a timeout. A Hide click then has no time left for its dialog, so the finding is asked again on the next run.
- A Stop click on a popup that was still open at the last poll, and that exits while a later Hide or Details dialog runs to the ask deadline, is kept instead of being recorded as a timeout.
- A thread-group leader whose main thread exited while its other threads still run is no longer reported as an unreaped zombie, and `ramcleaner watch` no longer records it as one.
- `ramcleaner check` treats an empty `DISPLAY=` or `WAYLAND_DISPLAY=` in the systemd user session as no display.

### Security

- The stop-result notification body is escaped as markup.
- Suppression keys escape terminal control characters in `ramcleaner ignored` output.
- Process names and command lines escape terminal control characters in report, clean, and watch output.

## [0.2.1] - 2026-10-22

### Added

- `make check-package` runs the test suite hermetically (empty environment, no home, `LC_ALL=C`); the AUR package's `check()` runs it on every build.

### Changed

- The libnotify and zenity optional dependencies name the Details checklist they enable.

## [0.2.0] - 2026-10-20

### Added

- `ramcleaner watch` offers Details... on each stoppable finding. The button opens one zenity checklist of every stoppable finding in that run and stops the ticked ones. Other-user warnings are listed in the dialog text only.

### Changed

- Other-user information notifications offer only Hide...; Later is omitted because closing the popup already hides the warning for `ignore_for_hours`.

### Fixed

- A growth finding must already reach `min_growth_mb` in the last recorded scan, so one transient spike in the fresh sample is not enough.

## [0.1.0] - 2026-10-20

### Added

- `ramcleaner report` lists memory by the owning application or systemd unit, then findings for idle clones, unreaped zombies, and growth.
- `ramcleaner clean` stops a finding only after approval in the terminal.
- `ramcleaner watch`, run by the systemd user timer, sends a desktop notification with Stop and Ignore actions for each new finding.
- `ramcleaner ignored` lists findings that watch has suppressed, and can clear that list.
- `stop_rules` run a configured graceful stop command instead of sending a signal.
- Owner attribution follows the cgroup v2 path to the application or unit that owns the process.
- Stopping opens a pidfd and re-checks start time and command line before any signal, so a reused PID is not hit.

### Changed

- AUR packaging files are generated by AURGen; only `aur/aurgen.install.yaml` is tracked.
