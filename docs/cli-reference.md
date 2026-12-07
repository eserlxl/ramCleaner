# CLI Reference

## Synopsis

```text
usage: ramcleaner [-h] [--proc-root PROC_ROOT] [--cgroup-root CGROUP_ROOT]
                  [--version]
                  {report,clean,watch,ignored,check,completion} ...

Report memory usage attributed to owning applications and units.

positional arguments:
  {report,clean,watch,ignored,check,completion}
    report              Print memory usage grouped by owning application or
                        unit.
    clean               Interactively approve and stop reported findings.
    watch               Scan once, record history, and notify about new
                        findings.
    ignored             List, add or clear active watch suppressions.
    check               Check the config, notification tools, and watch timer
                        without scanning.
    completion          Print a bash completion script.

options:
  -h, --help            show this help message and exit
  --proc-root PROC_ROOT
                        Path to /proc root (test aid; default: /proc).
  --cgroup-root CGROUP_ROOT
                        Path to cgroup v2 root (test aid; default:
                        /sys/fs/cgroup).
  --version             show program's version number and exit
```

`ramcleaner --version` prints `ramcleaner <version>` and exits `0` without scanning.

`--proc-root` and `--cgroup-root` are also accepted after `report`, `clean` and `watch` for test fixtures.

Memory sizes and growth amounts use binary units. The display switches from whole KiB to whole MiB at 1,024 KiB and to GiB with one decimal place at 1,024 MiB.

`RAM` on a measured owner row is the anonymous memory charged to its cgroup. On finding lines in `report`, the `clean` approval prompt, and the `watch` journal, `RSS` is the sum of `VmRSS` across the finding's processes. This sum includes file-backed pages and can count shared pages more than once.

In `report` and `clean`, each growth finding names the scanned command (for example, `python3 export.py`) before the RSS + swap increase. `clean` shows the target PID on that same line before asking whether to stop the process.

## Subcommands

### `ramcleaner report`

```text
usage: ramcleaner report [-h] [--interval INTERVAL]
                         [--history-file HISTORY_FILE] [--top TOP]
                         [--sort {total,ram,swap,zswap}] [--owner PATTERN]
                         [--growth-history] [--changes] [--details]
                         [--rule {idle-clones,zombie,growth}]
                         [--exit-findings] [--json]

options:
  -h, --help            show this help message and exit
  --interval INTERVAL   Seconds between CPU samples (default: 2.0).
  --history-file HISTORY_FILE
                        History file to read; ignored.json beside it marks
                        findings watch is hiding (default: XDG state
                        directory).
  --top TOP             Maximum number of owners to display (default: 15).
  --sort {total,ram,swap,zswap}
                        Sort owners by memory metric before applying --top
                        (default: total).
  --owner PATTERN       Limit output to matching owners (case-insensitive
                        substring of label or cgroup; repeatable) and list
                        their processes.
  --growth-history      Print the RSS + swap samples behind each growth
                        finding.
  --changes             Print live user processes whose RSS + swap grew over
                        the history window (information only).
  --details             Print the pid, RSS + swap size and command of each
                        finding's processes, and hide keys for findings and
                        other-user rows.
  --rule {idle-clones,zombie,growth}
                        Limit findings to this rule (repeatable).
  --exit-findings       Exit with status 3 for unsuppressed findings or 1 for
                        unreadable or malformed required state.
  --json                Print the report as JSON, including finding details
                        and growth samples.
```

`report` takes two process samples `--interval` seconds apart when checking for `idle-clones` (included by default). With only `--rule growth`, `--rule zombie`, or both, it takes one sample without waiting.

`report` prints `RAM = anonymous memory, page cache excluded`, followed by up to `--top` owner rows sorted by the metric selected by `--sort` (default `total`: `RAM + swap` descending). It then prints `Other users (information only):` when an owner belonging to another user (grouped by cgroup owner and labeled with the user name, or the uid when the name is unknown) holds `VmRSS + VmSwap` of at least `other_users_min_mb` (default 512 MiB). Those lines are sorted largest first. Owners under the threshold are omitted, and the section is omitted when none qualify. Those processes are not findings and are not stopped. `report` then prints `Findings:` followed by each finding or `Findings: none`. When `ignored.json` beside `--history-file` holds an active suppression for a finding's job, the finding line is followed by `  hidden by watch until <local time>` (`YYYY-MM-DDTHH:MM:SS`) or `  hidden by watch until reboot`, so a finding watch will not notify about is visible. An `Other users (information only):` row whose owner cgroup watch is suppressing (`other-user:<owner cgroup>`) is followed by the same marker. Expired entries and entries from a previous boot print nothing. `--details` prints, after each finding line, the same per-process lines that answering `d` in `clean` prints (`  <pid>  <rss+swap size>  <command>`, one per process the finding would stop), followed by `  stop: rule <command>` when a configured `stop_rules` pattern or `owner_stop_rules` owner matches the finding's processes, `  stop: SIGCHLD, then SIGTERM if zombies remain` for a zombie finding (approval first sends `SIGCHLD` to the parent, which keeps running if its zombies are reaped), or `  stop: SIGTERM` otherwise (with control characters in `<command>` escaped), followed by `  key: <key>` with the finding's hide key (control characters escaped, matching `ignored` listings and accepted by `ignored --clear-key`), followed by `  protect: <toml>` with a ready-to-paste `config.toml` line that stops the finding's command from being flagged again: `protected_commands = [["<arg>", ...]]` built from the first process's argv (trailing empty arguments trimmed, each word a TOML basic string with `\"` and `\\` escaped and characters outside printable ASCII written as `\uXXXX` (`\UXXXXXXXX` above U+FFFF)), or `protected = ["<comm>"]` when the argv is empty or its first word is blank. Paste it at the top level of `config.toml`, above the first `[table]` or `[[table]]` header; after a header it belongs to that table and the config fails to load. Nothing is written to `config.toml`. Without the option those lines are omitted. `--growth-history` prints one indented line after each growth finding for every RSS + swap sample the verdict used, in time order. A recorded sample shows its local time (`YYYY-MM-DDTHH:MM:SS`) and its size. The live sample is last and labeled `now`. Without the option those lines are omitted. `--rule {idle-clones,zombie,growth}` limits the reported findings to those matching the given rule; it may be repeated to include multiple rules. Without the option, findings under all rules are reported.

`--sort {total,ram,swap,zswap}` orders owner rows after `--owner` filtering and before applying `--top` (default: `total`). `total` sorts by `total_bytes` (`RAM + swap`) descending and then raw owner cgroup path ascending. `ram`, `swap`, and `zswap` sort by `ram_bytes`, `swap_bytes`, or `zswap_bytes` descending, breaking ties by `total_bytes` descending and then raw owner cgroup path ascending. Exclusive nested cgroup deductions still run across all processes before sorting and slicing. `--sort` affects only the owner rows (`owners` in `--json`), not `Other users (information only):`, `--changes`, or `Findings:`. Invalid values exit with status `2`.

`--owner PATTERN` limits `report` to owners whose label or resolved owner cgroup path contains `PATTERN` as a case-insensitive substring; it may be repeated to match any of the given patterns (OR). Empty or whitespace-only patterns are rejected with exit status `2`. Owner grouping still runs across all processes before filtering and applying `--top`, so exclusive nested cgroup RAM, swap, and zswap deductions remain exact and matching owners ranked below `--top` are still shown. Under each matched owner row, `report` prints `  cgroup: <cgroup>` (with control characters escaped) followed by one line per process in that owner's bucket, sorted by `VmRSS + VmSwap` descending and then PID ascending: `  <pid>  <rss> RSS  <swap> swap  <state>  <command>` (using the same command formatting as `--details`, with unprintable characters escaped). `Other users (information only):` rows (matched against label or owner cgroup), `--changes` rows (matched against owner label or resolved owner cgroup before slicing to `--top`), and `Findings:` (matched against finding owner label or resolved owner cgroup) are filtered to matching owners before `ignored.json` lookup and `--exit-findings` counting. Without `--owner`, default `report` and `report --details` output is unchanged.

`--changes` prints a `Changes (last <history_hours> h):` section (or `Changes (last <history_hours> h): none`) before `Findings:` listing live user processes whose `VmRSS + VmSwap` increased over same-boot `history.json` entries within `history_hours` up to now, sorted by `(-delta_kb, -current_kb, pid)` and capped at `--top` (after `--owner` filtering; `--top <= 0` shows none). Unlike the `growth` finding rule, `--changes` scans all live user processes—including protected processes, browser children, processes whose usage dipped between scans, single-scan baselines, and increases below `min_growth_mb`—skipping only processes without an `exe_id`. An `exec` or missing `exe_id` in history still resets the process's baseline series. Each line prints `+<delta>  <owner_label>  pid <pid>  <start> -> <current>  <scans> scans in <age>  <command>` (with control characters escaped, where `<scans>` counts matching recorded scans plus the live sample). Changes are information only: they are never stopped and never trigger `--exit-findings` status `3`.

`--exit-findings` makes `report` exit `1` and print the path to `stderr` if a required state file is unreadable or malformed. The status depends on history when `growth`, `zombie`, or `--changes` is selected (`growth` and `zombie` are selected by default). It depends on `ignored.json` only when a stoppable finding needs a suppression decision. Missing files count as empty. With usable state, `report` exits `3` if at least one reported finding is unsuppressed and `0` when all findings are hidden or none are present. Other-user rows and `--changes` rows never count toward status `3`. Without the flag, these state errors produce warnings and `report` exits `0`.

With `--details`, each `Other users (information only):` row shows `  key: other-user:<owner_cgroup>` with control characters escaped. For a printable cgroup path, pass the displayed key to `ramcleaner ignored --hide-key` to silence watch notifications for that owner.

`--json` prints the report as a single indented JSON object to `stdout` using ASCII escaping (`ensure_ascii=True`, matching `ignored.json`), so surrogate-escaped argv bytes in `ignore_key` and non-UTF-8 cgroup paths emit valid ASCII UTF-8 JSON without encoding errors. Finding details and growth samples are always included (`--details` and `--growth-history` are accepted as no-ops). `--top`, `--sort`, `--rule`, `--changes`, and `--exit-findings` (exit statuses `0`, `1`, and `3`) behave identically to text mode. `--owner` filters `owners`, `other_users`, `findings`, and `changes` the same way as in text mode, while each entry in `owners` keeps its usual fields (the per-owner process list is a text-mode addition). The advisory short-history `Note:` is omitted from `stderr` because the `history` object carries those counts, while `Warning:` messages for unreadable or malformed state files still print to `stderr`. Top-level keys:

- `owners`: list of up to `--top` owner objects sorted according to `--sort` (default: `total_bytes` descending, then `cgroup` ascending), each with `label`, `app`, `unit`, `tab`, `cgroup` (raw owner cgroup path), `held_by` (`{pid, comm, command, rss_kb, swap_kb}`), `ram_bytes`, `swap_bytes`, `zswap_bytes`, `total_bytes`, `cgroup_measured`, `mixed_users`, and `ram_is_upper_bound`.
- `other_users`: list of other-user owner groups at or above `other_users_min_mb` sorted by `total_kb` descending, each with `users` (list of user names or numeric UID strings), `uids` (sorted list of UIDs), `label`, `cgroup`, `total_kb`, `pids` (sorted list of PIDs), `key` (`other-user:<cgroup>`), and `hidden_until` (`null`, `"reboot"`, or a float expiry timestamp).
- `findings`: list of findings sorted by `rss_kb + swap_kb` descending, each with `key`, `ignore_key`, `rule`, `owner_label`, `pids`, `rss_kb`, `swap_kb`, `reason`, `hidden_until` (`null`, `"reboot"`, or a float expiry timestamp), `stop` (`{"method": "rule", "command": "..."}`, `{"method": "sigchld_sigterm"}`, or `{"method": "sigterm"}`), `protect` (TOML snippet string or `null`), `procs` (list of `{pid, comm, command, rss_kb, swap_kb}`), and `samples` (list of `{time, kb}` growth samples in chronological order ending with the live sample, empty for non-growth findings).
- `history`: `{"recent_scans": <int>, "required_scans": 4, "history_hours": <int>}`.
- `changes` (present only when `--changes` is passed): list of up to `--top` live user processes whose `VmRSS + VmSwap` increased within `history_hours`, sorted by `(-delta_kb, -current_kb, pid)` and filtered by `--owner` before slicing to `--top`, each with `owner_label`, `cgroup` (raw owner cgroup path), `pid`, `comm`, `command`, `start_kb`, `current_kb`, `delta_kb`, `first_time`, and `scans` (matching recorded scans plus the live sample).

`report` reads `--history-file` if it exists (for `zombie` and `growth` detection) and never creates or modifies state files. In text mode, when fewer than 4 recorded scans from the current boot fall within `history_hours` of now, `report` prints an advisory note to `stderr` after the findings (`Note: <n> of 4 watch scans in the last <h> h; growth checks need 4 and zombie checks need 1, recorded by the ramcleaner-watch timer`).

### `ramcleaner clean`

```text
usage: ramcleaner clean [-h] [--interval INTERVAL]
                        [--history-file HISTORY_FILE] [--force]
                        [--rule {idle-clones,zombie,growth}] [--owner PATTERN]
                        [--skip-hidden]

options:
  -h, --help            show this help message and exit
  --interval INTERVAL   Seconds between CPU samples (default: 2.0).
  --history-file HISTORY_FILE
                        History file to read (default: XDG state directory).
  --force               Send SIGKILL to processes that survive SIGTERM.
  --rule {idle-clones,zombie,growth}
                        Limit findings to this rule (repeatable).
  --owner PATTERN       Limit findings to matching owners (case-insensitive
                        substring of label or cgroup; repeatable).
  --skip-hidden         Skip findings watch is currently hiding; ignored.json
                        beside the history file is only read.
```

Refuses to run as root (real or effective uid 0): prints `clean stops your own processes; run it as your user, not root` to `stderr` and exits `2` without loading the config or scanning. Requires an interactive terminal (`sys.stdin.isatty()`). `clean` takes two samples `--interval` seconds apart when checking for `idle-clones` (included by default). With only `--rule growth`, `--rule zombie`, or both, it takes one sample without waiting. It prints `Findings: none` when nothing is detected. `--rule {idle-clones,zombie,growth}` limits prompted findings to those matching the given rule; it may be repeated to include multiple rules. Without the option, findings under all rules are prompted. `--owner PATTERN` limits prompted findings to owners whose label or resolved owner cgroup path contains `PATTERN` as a case-insensitive substring; it may be repeated to match any of the given patterns (OR). Empty or whitespace-only patterns are rejected with exit status `2` before scanning. Owner filtering runs before `--skip-hidden` reads `ignored.json` and before prompting; when no findings match, `clean` prints `Findings: none` and exits `0`. Without the option, findings for all owners are prompted. `--skip-hidden` loads `ignored.json` beside `--history-file` (read-only, without modifying state), prints each finding `watch` is currently hiding (`  hidden by watch until <local time>; skipped` or `  hidden by watch until reboot; skipped`), and omits it from the prompt loop; when no findings are left, it prints `Findings: none`.

For each finding, `clean` appends all target PIDs to the finding line (for example, `PIDs: 4100, 4101, 4102, 4103`) before prompting `Stop it? [y/N/d/h/?] `. Answering `d` or `details` prints one line per process in the finding (`  <pid>  <rss+swap size>  <command>`, trimming trailing empty arguments and falling back to `comm` when `cmdline` is empty or its first word is blank), followed by `  stop: rule <command>` when a configured `stop_rules` pattern or `owner_stop_rules` owner matches the finding's processes, `  stop: SIGCHLD, then SIGTERM if zombies remain` (`  stop: SIGCHLD, then SIGTERM if zombies remain, then SIGKILL` with `--force`) for a zombie finding, or `  stop: SIGTERM` (`  stop: SIGTERM, then SIGKILL` with `--force`) otherwise (with control characters in `<command>` escaped), followed by `  key: <key>` with the finding's hide key (control characters escaped), followed by the same `  protect: <toml>` line `report --details` prints, and re-prompts. For a growth finding, those lines are followed by the same RSS + swap sample lines `report --growth-history` prints. Answering `h` or `hide` takes a non-blocking exclusive lock on `watch.lock` in the parent directory of `--history-file`, records the finding's `ignore_key` in `ignored.json` until `now + ignore_for_hours * 3600` (pruning expired entries and boot-id entries for another boot), prints `hidden from watch until <local ISO time>`, and skips the finding without stopping it; when `ignore_for_hours` is 0, it prints `not hidden (ignore_for_hours = 0)` and skips without taking the lock or writing state; if `watch.lock` is held, it prints `another watch is running; not hidden` and skips without writing state. Answering `?` or `help` prints `y stop it, N skip (default), d show processes, h hide from watch for <ignore_for_hours> h` (with `h hide unavailable (ignore_for_hours = 0)` when `ignore_for_hours` is 0) and re-prompts. Only `y` or `yes` (case-insensitive) approves stopping; any other input or `EOF` skips the finding. After stopping an approved finding, `clean` prints:

```text
4 processes stopped: 10, 11, 12, 13. Method: SIGTERM. At scan time, readings for stopped processes summed to 2.4 GiB resident memory (RSS) and 1.1 GiB swap.
```

Optional sentences such as `Still running: 14.` and `Skipped: 15 (not permitted).` precede the memory sentence. Only targets that exited contribute their resident set size (RSS) and swap readings from the scan. Shared pages can contribute to several RSS readings, so the amount of RAM freed can differ from the sum. If no target exited, as when a parent reaps zombies after `SIGCHLD` and keeps running, the summary omits the memory sentence.

When the stop used a configured `stop_rules` or `owner_stop_rules` command (`Method: rule: ...` or `Method: rule failed: ...`) and processes are still running, `clean` asks once more: `Send SIGTERM to the N still running? [y/N] `, or under `--force` `Send SIGTERM, then SIGKILL after <term_timeout> s, to the N still running? [y/N] `. Only `y` or `yes` (case-insensitive) sends `SIGTERM` to exactly those surviving pids, skipping the stop rule and re-verifying each pid through its pidfd (start time, cmdline, caller UID and protection) as for any stop; with `--force`, survivors of that `SIGTERM` get `SIGKILL` after the grace period. `clean` prints a second summary line for that follow-up, and its exit status comes from the follow-up: `0` when nothing is left running, `1` otherwise. Any other answer or `EOF` sends nothing, and the exit status is `1` as for any partial stop. `watch` never offers this follow-up.

`clean` reads `--history-file` without modifying it. When fewer than 4 recorded scans from the current boot fall within `history_hours` of now, `clean` prints the same advisory note to `stderr` after the findings.

### `ramcleaner watch`

```text
usage: ramcleaner watch [-h] [--interval INTERVAL]
                        [--history-file HISTORY_FILE]
                        [--rule {idle-clones,zombie,growth}] [--record-only]

options:
  -h, --help            show this help message and exit
  --interval INTERVAL   Seconds between CPU samples (default: 2.0).
  --history-file HISTORY_FILE
                        History file to read and append each scan to (default:
                        XDG state directory).
  --rule {idle-clones,zombie,growth}
                        Limit findings to this rule (repeatable).
  --record-only         Record one scan to history without checking findings
                        or sending notifications.
```

Refuses to run as root (real or effective uid 0): prints `watch stops your own processes; run it as your user, not root` to `stderr` and exits `2` without loading the config or scanning.

`watch` checks all three rules by default. Use `ramcleaner watch --rule idle-clones` to limit finding prompts to groups of idle workers, or repeat `--rule` to include more rules. The scan still records the history used by `ramcleaner report --rule growth`.

With `--record-only`, `watch` validates `--history-file`, acquires `watch.lock`, takes one scan of the invoking user's processes without waiting `--interval` seconds, atomically appends the sample to `history.json` (pruning entries older than `history_hours` or stamped in the future), and returns that write's status (`0` on success or when another `watch` holds `watch.lock`, `1` when `watch.lock` cannot be opened or locked or `history.json` cannot be written, `2` when `--history-file` conflicts with another state file). It skips finding detection (`--rule` has no effect), other-user scanning, `ignored.json` reads and writes, session, pressure, or memory-usage checks, notifications, and stops, so terminal-only `report` and `clean` reviews can collect history without waiting on desktop popups.

A growth finding's popup and `Details...` row show the scanned command (for example, `python3 export.py`) alongside the PID, RSS + swap increase, scan count, and elapsed time. If a stop rule matches, its daemon warning appears first.

Runs a single scan pass intended for `ramcleaner-watch.service`:

1. Opens `watch.lock` in the parent directory of `--history-file` and takes a non-blocking exclusive lock (`fcntl.flock` with `LOCK_EX | LOCK_NB`). If another `watch` process holds the lock, prints `another watch is running` to `stderr` and exits `0`.
2. Loads `history.json` and takes two process samples `--interval` seconds apart when checking for `idle-clones`. With only `growth`, `zombie`, or both selected, it takes one sample without waiting. After detection, `watch` atomically appends the final sample for every scanned process belonging to the invoking user and prunes entries older than `history_hours`. Entries stamped later than the current scan (the clock was set back) are ignored for zombie and growth checks and dropped when `history.json` is saved. When `other_users_notify` is true, the final sample also reads other users' processes for informational notices regardless of `--rule`.
3. Loads `ignored.json` from the same state directory and filters out findings that are still suppressed: a numeric expiry in the future (`until > now`), or `{"boot_id": "<id>"}` equal to the current boot id. When `other_users_notify` is true (the default), `watch` also groups processes of every other uid by owner cgroup and keeps each owner whose `VmRSS + VmSwap` is at least `other_users_min_mb`, unless the key `other-user:<owner_cgroup>` is still suppressed. `other_users_notify = false` keeps none. Those owners are information only and are never stopped.
4. Prints each unsuppressed finding and each other-user warning to `stdout`; with nothing pending it exits here: `0`, or `1` when `history.json` or the pruned `ignored.json` could not be written. Before opening notifications, if logind reports the graphical session is locked, prints `session locked, will ask again` and exits `0` with history recorded and `ignored.json` unchanged; an unavailable logind probe leaves notification behavior unchanged. When `defer_when_idle` is true and logind reports the graphical session idle (checked after the lock check), prints `session idle, will ask again` and exits `0` the same way. Likewise, when the local time of the scan falls inside `quiet_hours`, prints `quiet hours, will ask again` and exits `0` with history recorded and `ignored.json` unchanged. After that, when `min_memory_pressure` is above `0` and the `some avg60` value of `/proc/pressure/memory` is readable and below it, prints `memory pressure <x>% below <n>%, will ask again` and exits `0` the same way. After that, when `min_memory_used_percent` is above `0` and the used memory percentage from `/proc/meminfo` (`MemTotal` and `MemAvailable`, floored to 0.1%) is readable and below it, prints `memory used <x>% below <n>%, will ask again` and exits `0` the same way. Otherwise it starts `notify-send --app-name=ramCleaner --urgency=normal --expire-time=<(ask_timeout_minutes * 60 + 60) * 1000>` concurrently, waiting against a shared `ask_timeout_minutes` deadline (default `10` minutes). `watch` checks the open popups in notification order about every 0.2 s and handles each finished one as it reaches it; an open Hide or Details dialog pauses those checks until it closes. A finding's actions are `--action=stop=Stop --action=later=Later --action=hide=Hide... --action=details=Details... --action=default=Details...`; `default` is the Desktop Notifications key for a click on the popup body, so where the notification server supports a default action, a body click opens `Details...` instead of closing the popup. An other-user warning's actions are `--action=hide=Hide...` and never include Stop, Later, Details, or a default action. Any `notify-send` process still running at the deadline is killed and reaped with outcome `"timeout"`. `Hide...` opens the configured `dialog` tool (bounded by the remaining ask time; a remaining fraction under one second does not open the dialog): with the default `dialog = "zenity"`, it runs `zenity --forms --title=ramCleaner --text="Hide <owner label> (<size>) for:" --add-combo="Hide for" --combo-values="1 hour|6 hours|24 hours|Until reboot"` with `--timeout` set to the whole seconds still remaining; with `dialog = "kdialog"`, it runs `kdialog --title ramCleaner --combobox "<qt>Hide <owner label> (<size>) for:</qt>" -- "1 hour" "6 hours" "24 hours" "Until reboot"` and terminates the process if the remaining ask time runs out. The dialog names the finding and its size. `Details...` opens a checklist under the same remaining ask deadline (skipping the dialog when less than one second remains): with `dialog = "zenity"`, it runs `zenity --list --checklist --title=ramCleaner` with columns Stop, #, Owner, Size, PIDs, and Reason (`--hide-column=2 --print-column=2 --separator=| --width=800 --height=400 --timeout=<seconds>`) and one unchecked row (`FALSE`, hidden 1-based index, owner label, size, comma-separated target PIDs, reason) after `--` per stoppable finding; with `dialog = "kdialog"`, it runs `kdialog --title ramCleaner --separate-output --checklist "<qt>...</qt>" --` with `(<index>, "<owner label> (<size>, PIDs: <pids>) — <single-line reason>", "off")` triples per stoppable finding (joining multi-line reasons with ` — `). The dialog text is `Select processes to stop`, then one line `<owner label> <size> (another user, information only)` for each other-user warning (joined with `<br>` inside `<qt>...</qt>` for `kdialog`). Those warnings are never rows and cannot be stopped from the checklist. Markup escaping applies to that text only; checklist entries stay literal. A popup whose finding was stopped from the checklist stays on screen until closed, and its buttons do nothing.
5. For each finding where the user clicked `Stop`, or ticked that finding in `Details...` (opened by its button or, where the server supports a default action, by a click on a finding popup's body), `watch` stops the finding (without `--force`) and prints `<owner_label>: <stop summary>` to stdout for `journalctl --user -u ramcleaner-watch`. The journal line and follow-up notification body use the same summary as `clean`, including the scan-time memory totals when a target exited. That notification waits at most 10 seconds; after that `notify-send` is killed and a `Warning:` line is printed, without changing the stop result or the exit status. `Later` prints `<owner_label>: later, will ask again` and records nothing, so the next run asks again. A timed-out notification or a Hide dialog that times out (`"timeout"`) prints `<owner_label>: no answer, will ask again` and records nothing. Cancelling or closing the Hide dialog prints `<owner_label>: hide cancelled, will ask again` and records nothing. When `notify-send` is unavailable or fails (`"unavailable"`), prints `<owner_label>: notification unavailable, will ask again` and likewise neither stops nor suppresses the finding, since the user never saw it. A Hide choice of `1 hour`, `6 hours`, or `24 hours` records `now + hours * 3600`. `Until reboot` records `{"boot_id": "<current>"}` when a boot id is readable, and otherwise prints `<owner_label>: no boot id, will ask again` and records nothing. Closing the notification without a button (a body click on a finding popup opens `Details...` instead and records no dismissal) normally records `now + ignore_for_hours * 3600`, even when another finding of the same job was stopped. When findings share a hide key, a timeout, a notification delivery failure, `Later`, or a cancelled Hide prevents a dismissal from hiding the job. An explicit Hide choice for that key takes precedence regardless of answer order. If the configured `dialog` tool (`zenity` or `kdialog`) is missing or exits with a failure status (including a signal death such as `kdialog` aborting without a display), one `Warning:` line says the finding is hidden for the default duration, and that finding is recorded for `ignore_for_hours` as a dismissal is. Confirming `Details...` stops every ticked finding the same way and kills and reaps a still-running `notify-send` for each ticked finding so that popup cannot answer afterwards. The finding whose popup opened the checklist is `Later` when it was not ticked; the ticked rows are still stopped. When the checklist is cancelled, closed, or times out, the opener is `Later` and nothing is stopped by that dialog. Unticked findings keep waiting on their own popups. If the configured `dialog` tool (`zenity` or `kdialog`) is missing or exits with a failure status for that checklist, one `Warning:` line is printed, the opener is `Later`, and nothing is stopped from the checklist. An other-user warning has no Stop action and is never a checklist row. Later is not offered, and `watch` never stops its processes. Hide... on that warning uses the key `other-user:<owner_cgroup>` and the same outcomes as a finding. Closing the notification hides it for `ignore_for_hours`.

Journal priorities: when the `JOURNAL_STREAM` environment variable equals `<st_dev>:<st_ino>` of `stdout` (systemd set it because `stdout` is the journal, as under `ramcleaner-watch.service`), every line `watch` prints to `stdout` starts with a syslog priority prefix, which journald strips and stores as the entry's priority. Findings and other-user warnings get `<5>` (notice). A stop result gets `<3>` (err) when it reports errors, processes are still running, or the stop rule failed (`Method: rule failed: ...`), and `<6>` (info) otherwise; `<owner>: stop interrupted`, `cannot record history: ...`, `cannot save hides: ...` and `cannot open watch.lock: ...` also get `<3>`. `interrupted while asking, will ask again` gets `<5>`. `session locked`, `session idle`, `quiet hours`, `memory pressure ... will ask again`, `memory used ... will ask again`, and the per-finding answer lines get `<6>`. So `journalctl --user -u ramcleaner-watch.service -p err` lists stops and state writes that need attention, and `-p notice` adds the findings. When `JOURNAL_STREAM` is unset or does not match `stdout` (a terminal run, a redirect, or `ramcleaner clean`), no line changes. `stderr` lines are never prefixed. Exit statuses are unaffected.

### `ramcleaner ignored`

```text
usage: ramcleaner ignored [-h] [--history-file HISTORY_FILE] [--clear |
                          --clear-key KEY | --hide-key KEY] [--hours N |
                          --until-reboot]

options:
  -h, --help            show this help message and exit
  --history-file HISTORY_FILE
                        History file whose directory holds ignored.json and
                        watch.lock (default: XDG state directory).
  --clear               Clear all suppressed findings.
  --clear-key KEY       Clear one suppressed finding by its stored key.
  --hide-key KEY        Hide one finding key from watch notifications (never
                        stops a process).
  --hours N             With --hide-key, hide for N hours (default:
                        ignore_for_hours).
  --until-reboot        With --hide-key, hide until the next reboot.
```

Lists, adds or clears findings suppressed by `ramcleaner watch`:

- Without `--clear`, `--clear-key` or `--hide-key`, reads `ignored.json` from the parent directory of `--history-file` and prints one `<key>  until <local ISO time>` line per numeric entry whose expiry is in the future, and one `<key>  until reboot` line per `{"boot_id": "<id>"}` entry whose id equals the current boot id. An expiry past what the local time functions can show (past year 9999) prints as the stored number. Expired numeric entries and boot-id entries for another boot are omitted. If there are no active suppressions or `ignored.json` does not exist, prints `Suppressed findings: none` and exits `0`. If the file cannot be read or validated, the listing reports the escaped path on `stderr` and exits `1` with empty `stdout`. Listing takes no lock and creates no backup.
- With `--clear`, takes a non-blocking exclusive lock on `watch.lock` in the parent directory of `--history-file`. If another `watch` process holds the lock, prints `another watch is running` to `stderr` and exits `1`. Otherwise, keeps an unparsable `ignored.json` as `ignored.json.corrupt` before rewriting it, empties `ignored.json` and exits `0`.
- With `--clear-key KEY`, takes the same lock. If another `watch` process holds it, prints `another watch is running` to `stderr` and exits `1` without rewriting `ignored.json`. Otherwise the key is matched as stored: that one entry is removed and the rest are saved. When an exact match is not found, the escaped key printed by the listing is accepted if it unambiguously matches one stored suppression. A key that is not stored (or an ambiguous escaped key) prints `no such suppression: <key>` to `stderr` and exits `1` without rewriting the file; control characters in the key are escaped the same way as in the listing. `--clear`, `--clear-key` and `--hide-key` cannot be combined.
- With `--hide-key KEY`, records `KEY` in `ignored.json` the same way answering `h` in `clean` does, so a known noisy job can be hidden from dotfile setup, login scripts or after `--clear` without waiting for a popup. Like every hide, it only stops notifications and never stops a process; `report` marks the finding `hidden by watch until ...` as usual. `KEY` is stored exactly as given (copy it from the listing or from `ignored.json`; for example `growth:('/usr/bin/foo', ('--serve',))`); an empty key or one containing control characters prints `invalid key: <key> (empty or contains control characters)` to `stderr` and exits `2`. `--hours N` (a positive integer) records `now + N * 3600`; without it, `ignore_for_hours` from `config.toml` is used, and an `ignore_for_hours` of 0 prints `not hidden (ignore_for_hours = 0); pass --hours N or --until-reboot` to `stderr` and exits `1`. `--until-reboot` records `{"boot_id": "<current id>"}`; when the boot id cannot be read it prints `no boot id; not hidden` to `stderr` and exits `1`. It takes the same lock as `--clear`; if another `watch` process holds it, prints `another watch is running` to `stderr` and exits `1` without writing `ignored.json`. Otherwise it saves the entry (pruning expired entries and boot-id entries for another boot), prints `hidden from watch until <local ISO time>` or `hidden from watch until reboot`, and exits `0`. `--hours` and `--until-reboot` cannot be combined and need `--hide-key` (a usage error, exit `2`, otherwise).

Neither mode touches `history.json`.

### `ramcleaner check`

```text
usage: ramcleaner check [-h]

options:
  -h, --help  show this help message and exit
```

The `config:` and `history:` lines describe the shell's setup. When the systemd user manager resolves a different `config.toml`, `check` uses that file's `stop_rules`, `owner_stop_rules` and `dialog` for executable lookups on the session `PATH` and its `ask_timeout_minutes` for the service runtime budget. A missing timer config supplies the defaults. If the separate timer config is invalid or unreadable, `check` prints a warning and skips the stop-rule lookups and runtime budget comparison.

- `config: <path> (found)` or `config: <path> (not found, using defaults)` for `config.toml`, or `config: error: <message>` with the same message `report`, `clean`, and `watch` would reject the file with. When the file is not found and an example config exists (`$(PREFIX)/share/ramcleaner/config.example.toml` beside the installed package, or `config.example.toml` in a checkout), one `config:   start from <example path> (copy it to <config path>)` line follows. When the file loads, one `config:   <name> = <value>` line follows for each setting whose value differs from the default, in the order the settings are defined, with the parsed value shown as a Python literal (tuples for lists) and non-printable characters escaped. A missing or default-only file prints no value lines, and neither does an invalid one.
- `history: <path> (no usable watch scans from this boot in the last H h)` when no entries from the current boot fall in the last `history_hours` hours. This also covers a missing, unreadable, or empty history file. When entries qualify, the line reads `history: N watch scans in the last H h, last at <local ISO time>` (`YYYY-MM-DDTHH:MM:SS`), plus `; growth checks need M more` when N is fewer than 4 (`GROWTH_MIN_RECORDED_SCANS`). Printed only when the configuration loaded. This line is information only and never changes the exit status.
- `notify-send: <path>` when `notify-send` is on `PATH` and its `--help` probe includes `--action`. If `notify-send` is missing, prints `notify-send: missing (required: watch cannot show notifications)` and exits `1`. When `notify-send` is found but its `--help` probe exits 0 without `--action`, prints `notify-send: <path> (error: no --action support; watch cannot show Stop, Later, Hide... or Details...)` and exits `1`. An OSError, ValueError, or 5-second timeout while running `--help` prints `notify-send: <path> (warning: cannot probe --action support)` without changing the exit status.
- `notifications: ...` when `notify-send` and `busctl` are both on `PATH`. `check` asks the user session bus (`busctl --user`, 5-second timeout per call) whether `org.freedesktop.Notifications` has an owner (`NameHasOwner`), then, when it does not, whether the name is activatable (`ListActivatableNames`), and, when it is owned, which capabilities the server advertises (`GetCapabilities` with `--auto-start=no`, so `check` never starts a daemon). It prints `notifications: server running` when the server is owned and advertises `actions`; `notifications: server activatable on the session bus` when the name is only activatable; `notifications: no server on the session bus (warning: watch popups fail until a notification daemon runs)` when neither; and `notifications: server running (warning: no actions capability; popups show no Stop, Later, Hide... or Details... buttons, and closing one hides the finding for ignore_for_hours)` when `actions` is missing. An OSError, timeout, nonzero exit, or unparsable reply prints no notifications line. This line never changes the exit status.
- `<dialog>: <path>` when the configured `dialog` tool (`zenity` by default, or `kdialog` when `dialog = "kdialog"`, falling back to `zenity` if `config.toml` failed to load) is on `PATH`, else a warning that **Hide...** falls back to the dismissal duration and **Details...** is unavailable.
- `display: none in the systemd user session` with a warning when the configured `dialog` tool and `systemctl` are on `PATH` and `systemctl --user show-environment` succeeds within 5 seconds but lists neither a non-empty `DISPLAY=` nor a non-empty `WAYLAND_DISPLAY=`. **Hide...** falls back to the dismissal duration and **Details...** is unavailable for timer runs; import `DISPLAY` or `WAYLAND_DISPLAY` with `systemctl --user import-environment`. A failed or timed-out probe prints no display line. This warning never changes the exit status.
- `session: <name> differs (shell <path>, timer <path>)` with a warning when `systemctl` is on `PATH` (with or without the configured `dialog` tool), the same `systemctl --user show-environment` probe succeeds, and the `ramcleaner` directory it resolves from `XDG_CONFIG_HOME` or `XDG_STATE_HOME` differs from the one `check`'s own environment resolves. Each side resolves an unset, empty, or relative value to the default under its own `HOME` (`~/.config/ramcleaner` or `~/.local/state/ramcleaner`). If the manager supplies no absolute `HOME`, `check` uses the shell's home for the timer path. Values quoted as `$'...'` are unquoted first. The timer's `watch` reads `config.toml` and writes state files under the timer paths. To share those paths with `report`, `clean` and `ignored` from this shell, set the variable in `~/.config/environment.d/` or run `systemctl --user import-environment <name>`. Paths escape non-printable characters. A failed or timed-out probe prints no session line. This warning never changes the exit status.
- `session: <name> not found on the systemd user session PATH (warning: set PATH in ~/.config/environment.d/ or use an absolute path)` when `systemctl` is on `PATH`, the `systemctl --user show-environment` probe succeeds and contains `PATH=`, and an executable configured in `stop_rules` or `owner_stop_rules` (`shlex.split(command)[0]`, skipping unparsable commands), `notify-send` (when found on the shell `PATH`), or the timer config's `dialog` tool (`zenity` or `kdialog`, checked when found on the shell `PATH` or when the timer config selects a different tool from the shell config) is not found on the session `PATH`. Unprintable characters in names are escaped. This warning never changes the exit status.
- `timer: ramcleaner-watch.timer active` when `systemctl --user is-active ramcleaner-watch.timer` succeeds within 5 seconds and `systemctl --user is-enabled ramcleaner-watch.timer` reports `enabled`. When `is-active` succeeds but `is-enabled` stdout is not `enabled`, prints `timer: ramcleaner-watch.timer active, <state> (warning: not started at next login; run systemctl --user enable ramcleaner-watch.timer)`. A timer that is not active, a missing `systemctl`, or a failed or timed-out `is-active` probe prints a warning instead; a failed or timed-out `is-enabled` probe keeps the plain active line. This warning never changes the exit status.
- When `systemctl` is on `PATH`, the `service: ramcleaner-watch.service ...` line comes from `systemctl --user show ramcleaner-watch.service` (5-second timeout). While the service is activating, `running for <age>` shows total service runtime. A missing or unparsable `ExecMainStartTimestampMonotonic` gives plain `running`. If runtime exceeds the notification budget plus 10 minutes (`ask_timeout_minutes * 60 + 600` seconds), `check` warns that an approved stop may still be running and delaying later timer runs. It points to `journalctl --user -u ramcleaner-watch.service`. For a service in any other state, a `success` result prints `not run yet` if there is no exit timestamp or `last run finished` otherwise. Other results print a warning `last run ended with status <ExecMainStatus> (Result=<Result>)` pointing to the same journal. Exit status `1` from `watch` means a partial stop, a failed state write, or an unhandled error. The journal tells them apart. A failed, timed-out, or unparsable `systemctl show` prints `service: unknown` with a warning. This line never changes the exit status.

Exits `1` when the shell's `config.toml` is invalid or unreadable, `notify-send` is missing, or `notify-send` lacks `--action` support, and `0` otherwise, including when only warnings were printed. `check` never scans processes, sends notifications, or creates state files. It reads `history.json` only when the shell's configuration loaded.

### `ramcleaner completion`

```text
usage: ramcleaner completion [-h] {bash}

positional arguments:
  {bash}      Target shell to generate completions for.

options:
  -h, --help  show this help message and exit
```

Prints a self-contained bash completion script to `stdout` and exits `0`. The script is generated directly from the CLI parser, covering every public subcommand, option, enumerated choice (`--sort`, `--rule`, and the `completion` shell argument), and file-path option (`--history-file`, `--proc-root`, `--cgroup-root`), while omitting hidden test-aid options. It uses pure bash builtins with no `bash-completion` dependency.

`completion` never reads `config.toml`, scans `/proc`, or touches state files, and may be run by any user (including root). An unsupported shell name exits with status `2`.

Quick setup (see [installation.md](installation.md#bash-completion) for saving to the user completion directory):

```sh
# ~/.bashrc
eval "$(ramcleaner completion bash)"
```

## State files

By default, state files live in `$XDG_STATE_HOME/ramcleaner/` when `XDG_STATE_HOME` is an absolute path. If the variable is unset, empty, or relative, state files live in `~/.local/state/ramcleaner/`. Passing `--history-file PATH` places `ignored.json` and the scan lock `watch.lock` in `PATH`'s parent directory. `history.json` and `ignored.json` are written with mode 0600 because `ignored.json` holds command lines.

For an approved stop, `clean` and `watch` first take `watch.lock` in the default state directory even when `--history-file` points elsewhere. The first approval creates the directory and lock file if needed. The file remains after the lock is released. When the history file is in the default state directory, `watch` reuses the lock it already holds.

When the scan and default locks are distinct, `watch` compares them by device number and then inode number. It waits for a later default lock and tries an earlier one without waiting. If the earlier lock is busy, `watch` skips that stop and reports `stop lock unavailable`. This lets two watches finish when each uses the other's default state directory for its history.

When `$XDG_RUNTIME_DIR` names an existing directory by absolute path, it must be private to the current user. Both commands then take an exclusive `flock` on the `$XDG_RUNTIME_DIR/ramcleaner` directory. They hold both locks through target revalidation and execution, so a shell and timer sharing that runtime directory wait for each other even with different state homes. The waiting approval skips targets that have exited. If `$XDG_RUNTIME_DIR` is unset, empty, relative, or points to a missing directory, approvals use the state lock alone. A lock acquisition error skips the stop and reports `stop lock unavailable` for each target.

When `watch` finds `history.json` or `ignored.json` unparsable (invalid JSON or an entry that fails validation), it renames the file to `history.json.corrupt` or `ignored.json.corrupt` in the same directory, replacing an older copy: `ignored.json` when it is first read, `history.json` when the scan is appended, printing one `Warning: cannot read history <path>: <error>` or `Warning: cannot read ignored <path>: <error>` line (no separate first-read warning is printed for a corrupt `history.json`). When the copy is kept, that warning ends with `; kept as <path>.corrupt` and a fresh file is written when state is saved. Copy hides back from `ignored.json.corrupt` by hand if you want them. If the rename fails, the warning ends with `; cannot keep a copy at <path>.corrupt: <error>` and `watch` leaves the original file in place. If `watch` then attempts to write that file, the write fails (printing `Warning: leaving <path> in place because the .corrupt rename failed` to `stderr`), and `watch` logs `cannot record history:` or `cannot save hides:` with that reason, runs any approved stops, and exits `1`. A missing file counts as empty with no warning, and an unreadable file is warned about and left in place. `report`, `clean`, `check` and `ignored` never move a state file, except that `clean`'s `h` answer, `ignored --hide-key` and `ignored --clear` keep an unparsable `ignored.json` aside the same way before they rewrite it.

| File | Written by | Purpose |
| --- | --- | --- |
| `history.json` | `ramcleaner watch` | JSON array of scan records `{"time": <float>, "procs": {"<pid>:<start_ticks>": <rss_kb + swap_kb>}, "exe_ids": {"<pid>:<start_ticks>": "<exe id>"}, "zombies": ["<pid>:<start_ticks>"], "zombie_parents": {"<zombie pid>:<start_ticks>": "<parent pid>:<start_ticks>"}, "boot_id": "<string>"}`; `"exe_ids"` records each scanned process's executable identity when available, `"zombie_parents"` maps recorded zombies whose parent was scanned to their parent's identity, and `"boot_id"` is written when `/proc/sys/kernel/random/boot_id` is readable and omitted otherwise (records without `"exe_ids"`, `"zombie_parents"`, or `"boot_id"` still load). Retained for `history_hours` (default `24` h); entries stamped later than the current scan (the clock was set back) are ignored for zombie and growth checks and dropped when `watch` saves the file. Read by `report`, `clean`, `watch`, and `check`. |
| `ignored.json` | `ramcleaner watch`, `ramcleaner clean`, `ramcleaner ignored --clear`, `ramcleaner ignored --clear-key`, `ramcleaner ignored --hide-key` | JSON object mapping each finding's hide key (the job key for idle-clones, zombie and growth; the finding key for other-user warnings) to either a number (expiry timestamp) or `{"boot_id": "<id>"}`. A number suppresses the finding until that time. `watch` records `now + hours * 3600` for a Hide choice of 1, 6, or 24 hours, and `now + ignore_for_hours * 3600` (default `24` h) when the notification is dismissed or the configured dialog tool (`zenity` or `kdialog`) is missing or fails; answering `h` or `hide` in `clean` records `now + ignore_for_hours * 3600`; `ignored --hide-key` records `now + N * 3600` for `--hours N`, that default otherwise, or the current boot id for `--until-reboot`. A boot-id object suppresses the finding while the current boot id equals `<id>` (Hide until reboot writes the current id), and `ignored` prints it as `until reboot`. Idle-clones, zombie and growth keys are `<rule>:(<executable>, (<arguments>...))`: the full executable path (`cmdline[0]`, or `comm` when `cmdline` is empty or its first word is blank) and the full argument list of the reported process. They include no pid, start time, owner cgroup or boot id, so a hidden job that restarts stays hidden. A process that rewrites an argument gets a new key when its bytes change. For example, `/jobs/` followed by byte `0xfe` or `0xff` displays as `/jobs/�` in both cases. The hide keys in `report --details` contain `/jobs/\udcfe` and `/jobs/\udcff`, respectively. Existing hide keys still match valid UTF-8 jobs. An entry stored in a previous idle-clones form (with the owner cgroup, or only the executable plus the first non-option argument) stops matching, so the finding is asked once more. An other-user warning uses `other-user:<owner_cgroup>` and follows the same numeric and boot-id suppressions. Hide and dismissal record the same values as a finding. `watch` never stops that owner. Entries stored in the previous zombie or growth form stop matching and expire, so the finding is asked once more. Expired numeric entries (`until <= now`) and boot-id entries for another boot are pruned when saved. Files that contain only numeric values load unchanged. Read by `report` and `watch`; read and updated by `clean`; read, added to and cleared by `ignored`. |
| `watch.lock` | `ramcleaner watch`, `ramcleaner clean`, `ramcleaner ignored --clear`, `ramcleaner ignored --clear-key`, `ramcleaner ignored --hide-key` | Advisory `flock` lock file preventing overlapping `ramcleaner watch` runs or `ignored.json` updates. In the default state directory it also serializes approved stops. |

If `history.json` or `ignored.json` is malformed or unreadable, ramCleaner normally prints a `Warning:` line to `stderr` and treats the file as empty. When `clean --skip-hidden` has findings to check and cannot read or validate `ignored.json`, it reports the path on `stderr` and exits `1` before prompting or writing state. A missing `ignored.json` permits the usual prompt.

## Exit statuses

| Exit status | Meaning |
| --- | --- |
| `0` | Success: `report` completed (or had no unsuppressed findings under `--exit-findings`); `check` found a valid config and `notify-send`; `completion` printed a bash completion script; `ignored` listed active suppressions, emptied `ignored.json`, removed one suppression, or recorded one with `--hide-key`; `clean` or `watch` (with its state writes succeeding) had no findings, no finding was approved, another `watch` held `watch.lock`, or every approved stop completed without errors and left no surviving processes (`still_alive` is empty), counting `clean`'s approved `SIGTERM` follow-up after a stop rule. |
| `1` | `report --exit-findings` could not read or validate a state file required for its verdict. An unreadable or malformed `ignored.json` prevented `ignored` from listing suppressions or `clean --skip-hidden` from checking findings. An approved stop in `clean` or `watch` reported an error (including `stop lock unavailable`) or still had surviving target processes (`still_alive` is non-empty) after waiting for exit (in `clean`, after a stop rule: when the `SIGTERM` follow-up was declined or also left processes running); `watch` could not write `history.json` or `ignored.json` (`cannot record history:` / `cannot save hides:`) or open `watch.lock` (`cannot open watch.lock:`), even with nothing found or stopped; `ramcleaner ignored --clear`, `--clear-key` or `--hide-key` found `watch.lock` held by another watch process; `--clear-key` named a key that is not stored; `--hide-key --until-reboot` could not read the boot id, or `--hide-key` without `--hours` met `ignore_for_hours = 0`; `ramcleaner check` found an invalid or unreadable `config.toml`, no `notify-send`, or `notify-send` lacking `--action` support. |
| `2` | Usage or configuration error: invalid CLI arguments (including negative or non-finite `--interval`, or empty or whitespace-only `--owner`), invalid or unreadable `config.toml`, `ramcleaner clean` run when `stdin` is not a TTY, `clean` or `watch` run as root, or a `ramcleaner ignored --hide-key` key that is empty or contains control characters. |
| `3` | Findings present: `ramcleaner report --exit-findings` found at least one finding that watch is not actively hiding in `ignored.json`. |
| `130` | Interrupted: Ctrl-C (`SIGINT`) during any command, such as at the `clean` prompt or between `report --interval` scans; ramCleaner prints a newline to `stderr` instead of a traceback. |
