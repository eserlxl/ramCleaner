# Design

ramCleaner finds processes that hold memory they no longer use, tells the user who really owns
them, and stops them only after the user approves. It never stops anything on its own.

## Why the existing tools miss this case

`earlyoom`, `nohang` and `systemd-oomd` act when memory runs out, and they kill without asking.
The case ramCleaner targets is slower: a daemon keeps one helper process per finished task, the
helpers sit idle, the kernel pushes them to swap, and available memory shrinks over days without
ever reaching an out-of-memory event. Desktop monitors group processes by the cgroup scope they
were started in, so a daemon launched from a terminal tab is shown as that terminal.

Reference incident: a Codex app-server daemon started from a Yakuake tab held 15 idle
context-mode MCP servers (`bun .../start.mjs`, about 0.6 GB each). Plasma System Monitor showed
"Yakuake 5 GB"; the group held 7 GB of RAM and 7 GB of swap.

## Data sources

All input is read from `/proc` and `/sys/fs/cgroup`. The roots are parameters (`proc_root`,
`cgroup_root`) so tests run against fixture trees.

Per process: pid, ppid, state (`/proc/PID/stat`), comm, cmdline, uid, `RssAnon`, `VmSwap`
(`/proc/PID/status`), cumulative CPU ticks for the process (`utime + stime`) and its reaped children
(`cutime + cstime`), start time, a digest of the initial stack address (`startstack`, field 28 of
`/proc/PID/stat`) when readable, and the cgroup path (`/proc/PID/cgroup`, the v2 `0::` line).
Processes that vanish mid-scan are skipped, never an error.

The `RAM` figure of a process (`rss_kb`) uses anonymous resident memory (`RssAnon`), even
when zero. This excludes file-backed pages (`RssFile`) and shared memory (`RssShmem`).
Only a missing `RssAnon` line selects `VmRSS`, which includes both. Swap always uses `VmSwap`.

Per cgroup: the `anon` line of `memory.stat`, `memory.swap.current`, and `memory.zswap.current` (0
when absent on kernels without zswap). RAM means anonymous memory; reclaimable page cache is
excluded, and zswap is the compressed share of swap still held in RAM, reported separately from RAM
and swap. Those counters include every descendant cgroup. Exclusive charges are computed bottom-up,
deepest owner first, so each readable ancestor subtracts the exclusive RAM, swap, and zswap of nested
owners once. When an owner cgroup's `memory.stat` or `memory.swap.current` cannot be read, its row
falls back to the summed RAM and swap of processes in that owner's own bucket. That bucket
excludes deeper owner buckets. The closest readable ancestor deducts only measured nested cgroup
RAM (`cgroup_bytes`). It still subtracts the unreadable owner's swap and the measured RAM, swap
and zswap of any readable descendants once, even across several levels. When a nested owner
charged to a readable ancestor is unreadable, that ancestor's RAM is marked as an
upper bound (`ram_is_upper_bound`, shown in the report as
`(RAM estimate, upper bound includes unmeasured descendants)`). The report appends
`process sum: cgroup memory unreadable` only on the unreadable row, and zswap on that row is 0.
When a process of another uid sits in an owner's cgroup or below it (a root `sudo <cmd>` started
from a terminal tab lands in that tab's scope), the owner's inclusive counters would charge that
process to the user. The scan then skips the cgroup counters of that owner and of every owner above
it (`mixed_users`), falls back to the same RAM and swap sum over the owner's own bucket, and
the report appends `process sum: mixed-user cgroup` on each such row.

The invoking user's processes are grouped, detected, and the only ones that can be stopped. Processes of every other uid, including root services, are information only: `ramcleaner report` groups them by owner and lists each owner at or above `other_users_min_mb` (default 512 MiB of RAM + swap) under `Other users (information only):`. They never become findings and are never stopped. When `other_users_notify` is true (the default), `ramcleaner watch` sends an information notification for each such owner, keyed `other-user:<owner_cgroup>`, with Hide... and no Stop or Later action. `other_users_notify = false` sends none. Watch never stops those processes.

## Owner attribution

The owner of a process is derived from its cgroup path, not its parent:

- `app[-<launcher>]-<appid>-<n>.scope` and `app[-<launcher>]-<appid>@<id>.service` → the application `<appid>`
  (for example `org.kde.yakuake`), dropping any launcher prefix (such as `gnome-` or `flatpak-`) and with
  any `\x2d` escape decoded.
- a `tab(<pid>).scope` (Konsole/Yakuake) below such an application scope or service is its own owner, "`<appid>` tab
  `<pid>`": each tab runs unrelated work, and a daemon started from a tab stays in it.
- a `vte-spawn-<uuid>.scope` (GNOME Terminal, Console, Ptyxis) directly below `app[-<launcher>]-<appid>.slice`
  is its own owner, "`<appid>` tab `<uuid>`", dropping any launcher prefix and with any `\x2d` escape
  decoded.
- `<name>.service` under `app.slice`, `session.slice` or `background.slice`, including a plain
  child cgroup below it (a delegated subtree) → the unit `<name>`, with any `\x2d` escape decoded.
- elsewhere, `<name>.service` and any plain child cgroup below it → that unit, labelled
  `<name>.service`.

Under an ordinary service, a nested `.service`, `.scope` or `.slice` is its own owner. A nested
`.service` also owns its subtree below an application scope, application service or terminal tab.
Plain subdirectories keep their enclosing owner. A terminal's `main.scope` belongs to the application.

Each report row names both the owner and the process that is really responsible (the root of the
heaviest process subtree inside that cgroup, followed down to the child holding most of it), so the
report can say "charged to org.kde.yakuake, held by `codex app-server`".

## Detection rules

Idle-clone detection compares CPU ticks across two samples taken `--interval` seconds apart
(default 2.0). When `--rule` selects only `growth`, `zombie`, or both, `report`, `clean`, and `watch`
take one live sample and compare it with recorded watch history.
Every rule yields findings
with an id, the processes involved, their RAM and swap, and a one-line reason.

1. **Idle clones.** Group processes by owner cgroup, controlling terminal (`tty_nr` in
   `/proc/PID/stat`), full executable path (`cmdline[0]`, or `comm` when `cmdline` is empty
   or its first word is blank), and the full argument list (`cmdline` after the executable).
   The terminal must match in both samples. Qualifying tmux panes get separate approval keys.
   Workers without a controlling terminal share the value `0`.
   Clone counts and popup approvals distinguish the original argv bytes, even when different
   invalid UTF-8 sequences display as the same replacement character (`�`).
   All copies must share one working directory, even when the command line names no
   relative script. ramCleaner compares the directory's device and inode in both samples
   and leaves out workers whose directory changes or cannot be read. Language servers
   such as `rust-analyzer` can receive their project over a pipe, so different projects
   can have identical command lines. The cost is that genuine copies started in different
   folders are no longer reported together.
   A process that directly parents a live worker with the same executable, command and terminal in
   the latest sample is a pool supervisor, even when the child is busy, works in another folder or
   belongs to a nested service. A helper is also excluded when a
   descendant gains CPU ticks between samples (from its own work or reaped children) or is in
   uninterruptible sleep (state `D`) in either sample.
   Each process in the chain must be live in both samples with the same PID, start ticks, and
   parent PID. In each sample, a leader in state `Z` with more than one thread counts as live.
   Its activity can exclude waiting ancestors, but the leader cannot be an idle clone.
   The whole chain must share one controlling terminal and one owner in both samples; a child may
   also belong to a service nested in its parent's owner.
   Only the remaining workers count toward the thresholds and appear as stop targets.
   An idle member must be in state `S` or `I` in both samples, with no change in either its own
   CPU ticks or its reaped children's CPU ticks. A group qualifies when at least `min_clones`
   idle members (default 4) are older than `min_age_hours` (default 6 h) and their combined
   RAM + swap totals at least `min_group_mb` (default 1024). A group whose executable and
   argument list start with the `command` of an `idle_group_limits` entry uses the first such
   entry's `min_group_mb` in place of the global one. Only the idle members are proposed
   for stopping. The reason names a short command: the executable basename plus the basename
   of the first non-empty argument that does not start with `-` when that basename has no
   whitespace and is at most 40 characters (`bun start.mjs` stays; `python3 -c` code becomes
   `python3`), falling back to `comm` when `cmdline` is empty, blank, or rewritten into a
   space-joined string. It then says the youngest member has been
   `running for at least` a whole number of minutes under 1 h, hours under 48 h, otherwise days
   (`running for under 1 min` when it is younger than a minute, possible with `min_age_hours = 0`).
   The finding key keeps the full executable path and the full argument list, so the shorter reason does
   not change `ignored.json`. Chromium and Electron child processes (`--type=` set to `renderer`,
   `gpu-process`, `utility`, `zygote`, `crashpad-handler`, `broker`, or `ppapi`) and
   Firefox content processes (`-contentproc`) are never clones: each is an open tab or window.
2. **Unreaped zombies.** A finding names the live parent when the same child is a zombie in two
   consecutive scans under the same parent PID and start ticks. When both scans have the device
   and inode of the parent's executable, a change to either restarts the two-scan count. Stopped
   or traced parents (states `T`/`t`) and zombies with live threads in their thread group are
   excluded.
3. **Growth.** Within `history_hours` (default 24 h), each drop in RAM + swap of more than 1 %
   of the previous size resets the baseline to the lower reading. From the latest baseline,
   at least 4 recorded scans plus the live sample are required. Both the last recording and the
   live reading must have gained at least `min_growth_mb` (default 512 MiB) over the baseline.
   No step may account for more than 75 % of the net increase from baseline to live. At least
   25 % must come after the sample at zero-based index `n // 2`, where `n` includes the live sample.
   When the latest baseline fails these checks, each later recording is tried in its place, so a
   leak that follows a large load at startup is measured from the loaded size.
   The finding carries only these samples, and its reason gives their increase, count and span
   (`across 5 scans in 2 h`). Chromium and Electron child processes (a
   `--type=` argument set to `renderer`, `gpu-process`, `utility`, `zygote`, `crashpad-handler`,
   `broker`, or `ppapi`) and Firefox content processes (`-contentproc`) are excluded. History lives in
   `$XDG_STATE_HOME/ramcleaner/history.json` (default `~/.local/state/ramcleaner/`), pruned to the
   window; entries stamped later than the current scan (the clock was set back) are ignored for
   zombie and growth checks and dropped when `watch` saves `history.json`. Growth and zombie
   persistence use only history entries whose boot ID matches the one read from
   `/proc/sys/kernel/random/boot_id`. If that ID is unavailable, only the idle-clones rule can
   produce findings.
   Growth and `--changes` walk back through readings for the same PID and start ticks. A missing
   or changed executable identity ends the series. So does a stack digest that differs from the
   newest known one. This can detect an `exec` through the same interpreter even when the executable
   file stays the same. Rewriting the process title leaves the stack digest unchanged. A zero or
   unreadable `startstack` and older records without a digest count as unknown. Those readings
   stay in the series without hiding a difference between known digests.
   A switch between `VmRSS` and `RssAnon` also ends the series. Each watch entry records
   in `rss_anon` whether the scan measured `RssAnon`. Entries without it, including those from
   0.4.1, remain usable for `VmRSS` comparisons. Old scans still count toward the history
   totals and zombie checks. On upgrade, a process using `RssAnon` needs one new recording for
   `--changes` and four for growth, plus the live reading.
   Hide decisions follow the job, not the process: idle-clones, zombie and growth
   suppression keys are `<rule>:(<executable>, (<arguments>...))`, built from the full executable
   path (`cmdline[0]`, or `comm` when `cmdline` is empty or its first word is blank) and the full
   argument list of the reported process (the zombie's parent, the growing process, or the first
   idle copy). They name no pid, start time, owner cgroup or boot, so a job that restarts under a
   new pid or app scope stays hidden, while the same program with other arguments is asked about
   separately. Valid UTF-8 jobs keep their existing hide keys. A job whose old key lost bytes
   during decoding can prompt again. When a process rewrites an argument, the key follows the
   new bytes. Other-user warnings use the owner cgroup as their key.
   An `ignored.json` entry in a previous form (pid-based zombie or growth keys, idle-clones keys
   that name the owner cgroup or only the first non-option argument) stops matching and expires,
   so the finding is asked once more.
   Each `ignored.json` value is either a number (an expiry timestamp) or an object
   `{"boot_id": "<id>"}`. A number hides the finding until that time. A boot-id object hides it
   while the current boot id equals `<id>`, and is dropped on the next save after the boot id
   changes. A file that stores only numbers loads unchanged.

ramCleaner protects PID 1 in every PID namespace. During scanning and stop revalidation, it checks
both the scan-visible PID and the last `NSpid` value in the target's `/proc/PID/status`.
Other protected processes include the user's systemd manager, the
compositor, shell and session manager of KDE, GNOME, Cinnamon, Xfce, MATE, LXQt, Sway,
Hyprland, COSMIC and Pantheon (`kwin_wayland`, `kwin_x11`, `Xwayland`, `Xorg`, `plasmashell`,
`ksmserver`, `gnome-shell`, `gnome-session-b`, `cinnamon`, `cinnamon-sessio`, `xfwm4`,
`xfce4-session`, `marco`, `mate-session`, `lxqt-session`, `sway`, `Hyprland`, `cosmic-comp`,
`cosmic-session`, `gala`), the session message bus (`dbus-daemon`, `dbus-broker`,
`dbus-broker-lau`), ramCleaner itself,
and ramCleaner's parent process, as well as any process in a cgroup subtree where a directory up to
`cgroup_root` has the `user.oomd_omit` or `user.oomd_avoid` extended attribute set to `1` (set by
systemd for `ManagedOOMPreference=omit` or `avoid`; missing attributes or filesystems that do not
support xattrs are treated as unmarked). The config extends the list by `comm` name (`protected`)
and by exact argv prefix (`protected_commands`).

## Stopping

Stopping is per finding and only after approval.

Before approval, ramCleaner shows other processes that may close with a target. It uses the
latest scan and excludes the finding's own PIDs, other users, dead processes (`X` or `x`) and
zombies with no live threads. A leader in state `Z` with `Threads` greater than one still counts.

- For each target, the innermost enclosing `.service` covers its entire cgroup subtree, including
  delegated subgroups, nested units and tab scopes. The user manager `user@<UID>.service` is
  excluded. With the default `KillMode=control-group`, systemd stops the remaining processes
  when the unit's main process stops. The scan does not identify the main PID or query `systemctl`,
  so the warning is conditional.
- If `resolve_owner` identifies an application outside a tab, ramCleaner also looks for processes
  in tab scopes under that same application cgroup, including applications launched inside a tab.
  Closing the terminal closes its tabs. GNOME Terminal, Console and Ptyxis keep their tabs outside
  the application's own cgroup, so their tabs are not listed.
  A target in a tab gets no terminal warning. When a PID matches both rules, the terminal
  explanation covers it once.

These peers are for display only. They never become additional signal targets.

- A **stop rule** in the config maps a regex pattern (matched with `re.search` against
  `" ".join(cmdline)`) to a graceful command, for example the Codex daemon's
  `codex app-server daemon stop`. Both kinds of rule run first (split with `shlex.split`, never a
  shell, 60 s timeout) with standard input connected to `/dev/null`. At this step ramCleaner
  sends no signals, even under `--force`. In `clean` only, when a successful or failed rule
  leaves PIDs running, one extra prompt `Send SIGTERM to the N still running? [y/N] `
  (under `--force`, `Send SIGTERM, then SIGKILL after <term_timeout> s, to the N still running? [y/N] `)
  offers the SIGTERM path below for exactly those survivors. `clean` calls
  `stop_finding(..., use_stop_rules=False)` with the surviving `pids`, repeats pidfd verification
  and sends `SIGKILL` only under `--force`. Anything but `y`/`yes` sends nothing. `watch` never
  falls back from a rule.
- An **owner stop rule** (`owner_stop_rules`) maps an owner name to a graceful command such as
  `systemctl --user stop indexer.service` or `flatpak kill org.example.App`. Owner rules are
  tried after regex rules. All targets must share one resolved owner cgroup path. Every component
  above the owner must be a `.slice` or the caller's `user@UID.service`. A command with `--user`
  needs that user manager among them, because a system unit can have the same name. The name must match the
  owner label or the last component of that path exactly. A tab nested under a terminal scope
  cannot match an owner rule, even by its own name, and a rule naming the terminal app does not
  match a target inside a tab. `match_stop_rule` applies the same checks
  in `report --details`, `report --json`, `clean` and `watch` for preview and execution.
- Just before running either kind of stop rule, ramCleaner polls the verified targets' open
  pidfds. It skips exited members as `gone`. If none remain or the remaining members no longer
  select the previewed command, ramCleaner runs no command and sends no signals.
- For a `zombie` finding without a stop rule, ramCleaner sends `SIGCHLD` to the parent through
  its pidfd. It checks each child every 0.2 s for up to 2 s. Reaping is confirmed when the
  child's `/proc/PID` directory disappears or its `stat` shows the same PID with a different
  `start_ticks`. An unreadable or malformed `stat` leaves the child pending until the next check
  or the deadline. If every zombie is reaped, the parent is left running with method
  `SIGCHLD (zombies reaped: <pids>)` (and `watch`'s follow-up notification summary says
  `reaped N zombies`). If the parent still has a verified reapable child, stopping proceeds to
  `SIGTERM` with method `SIGCHLD+SIGTERM` (`SIGCHLD+SIGTERM+SIGKILL` under `--force`).
- For other findings without a stop rule, ramCleaner sends `SIGTERM` to the verified targets.
  After a stop rule or `SIGTERM`, ramCleaner polls each target's open pidfd every 0.2 s for up to
  `term_timeout` (default 10 s). The pidfd becomes readable when the last thread exits. A target
  with a nonready pidfd counts as still alive even if its leader is a zombie or its `/proc/PID`
  data becomes unreadable. With `--force`, ramCleaner rechecks each `SIGTERM` survivor after the
  grace period, sends `SIGKILL` only to those that pass the checks below and polls up to 2 s more.
  `PermissionError` on SIGCHLD, SIGTERM or SIGKILL skips that
  pid as not permitted and continues with the remaining pids; that pid is neither stopped nor still
  alive.
- For every finding, ramCleaner compares each target's resolved owner cgroup path with the scan
  before a stop rule and before each signal. Moving between plain subdirectories of one owner
  is allowed. A move to another owner, even one with the same label, skips the target as
  `owner changed` for growth and zombie findings or `no longer an idle clone` for idle clones.
- Before sending any signal, a pidfd is opened for each pid and its `/proc/PID` entry is
  re-checked: same start time (`start_ticks`) and same cmdline as in the scan, caller UID match
  from `/proc/PID/status`, and not protected. Signals (`SIGCHLD`, `SIGTERM` and `--force` `SIGKILL`)
  are sent through that pidfd. The same identity, caller UID, and protection are read again after
  the 2 s `SIGCHLD` wait before `SIGTERM`, and again after the grace period before `SIGKILL`; a
  `start_ticks` or cmdline mismatch is skipped as pid reuse, a UID mismatch or unreadable/missing
  `Uid:` line in `/proc/PID/status` is skipped as not permitted, and a protected process is skipped
  as protected. If the process details cannot be read and the pidfd is still nonready, the
  target is skipped as `protection unverified`. A task can still exec, move or exit between the
  last check and the action. A pid that vanished, was reused, is owned by another UID
  (or has an unverified `Uid:`), or is protected before the first signal has its pidfd closed and is
  skipped.
- For idle clones, ramCleaner checks the controlling terminal and command before a stop rule
  and before `SIGTERM`. The working directory's device and inode must match the scan before a
  rule and before each signal. A failed clone check skips the worker as `no longer an idle clone`.
- Only the first step of an approved stop requires an idle clone to remain asleep with unchanged
  CPU counters, or a growth target not to have shrunk by more than 1 % since the scan. A growth
  target that grew further is still stopped. A rule can wake workers or
  release memory. The approved `SIGTERM` follow-up and any `SIGKILL` escalation still check
  identity, UID, protection, owner and, for idle clones, the working directory.
- The stop summary (`watch`'s journal line and follow-up notification body, and `clean`'s output)
  sums RAM (`rss_kb`) and swap (`swap_kb`) recorded at scan time for pids in
  `StopResult.stopped`. Actual memory freed can differ from the scan-time sum. When no target exited, including a reap-only `SIGCHLD` result, the
  summary omits the memory sentence.
- After a partial idle-clone stop, `clean` and `watch` compare the survivors' count and scan-time
  RAM + swap with `min_clones` and the command's effective `min_group_mb`. Below either limit
  they list the surviving PIDs and explain that the copies are too few or too small for another `clean` scan
  to find them. These limits never restrict `clean`'s follow-up within the same approval.

## Interfaces

`report`, `clean`, `watch` and `ignored` validate the history path before opening the config or
any state file. The active `config.toml`, history, `ignored.json`, `watch.lock` and the two
`.corrupt` backup paths must be distinct. The check compares resolved paths (even for missing
files) and device and inode pairs for existing files. A conflict names both paths and exits 2.

- `ramcleaner report [--top N] [--sort {total,ram,swap,zswap}] [--owner PATTERN] [--growth-history] [--changes] [--details] [--rule {idle-clones,zombie,growth}] [--exit-findings] [--json]` — memory by owner, then the findings. Reads history
  without writing it; `--history-file` overrides the default state path. It also reads `ignored.json`
  beside `--history-file` without writing it and prints `hidden by watch until <local time>` or
  `hidden by watch until reboot` after each finding watch is currently suppressing; `Other users (information only):`
  rows show `hidden by watch until ...` when watch is suppressing them. `--sort {total,ram,swap,zswap}`
  orders owner rows in `cli.py` (leaving `group_by_owner()`'s default `(-total_bytes, cgroup)` order
  unchanged for direct callers) after `--owner` filtering and before slicing `--top`: `total` (default)
  sorts by `(-total_bytes, cgroup)` while `ram`, `swap`, and `zswap` sort by
  `(-<metric>_bytes, -total_bytes, cgroup)` in both text and `--json` output. `--owner PATTERN` (repeatable,
  rejecting blank patterns with exit 2) filters owners, other-user rows, `--changes` rows, and findings by case-insensitive
  substring match against owner label or resolved owner cgroup path (OR across repeated flags). Owner
  grouping still runs across all processes before filtering and slicing `--top`, preserving exclusive
  nested cgroup deductions and finding owners ranked below `--top`. Under each matched owner row, `report`
  prints `  cgroup: <escaped cgroup>` and each process in that owner's bucket sorted by RAM + swap
  descending then PID ascending (`  <pid>  <rss> RAM  <swap> swap  <state>  <escaped command>`).
  `--growth-history` prints the RAM + swap samples used by each growth finding. `--changes` scans all live
  user processes (including protected processes and browser children, skipping only processes with no `exe_id`)
  against the first comparable same-boot reading within `history_hours`, even across drops or plateaus.
  It keeps every process with at least one matched recorded sample
  and `delta_kb > 0` (tolerating dips, single-scan baselines, and sub-`min_growth_mb` increases), sorts by
  `(-delta_kb, -current_kb, pid)`, filters by `--owner` before slicing to `--top`, and prints a
  `Changes (last <history_hours> h):` section (or `...: none`) before `Findings:` in text mode. Changes are
  information only: they are never stopped and never trigger `--exit-findings` status 3, though unreadable
  or malformed history counts as a state error (exit 1) under `--exit-findings` when `--changes` is set.
  `--details` prints the pid, RAM + swap size and command of each finding's processes. The
  `also in` lines list service and terminal tab peers by PID and name. Above ten peers per
  finding, counts replace the lists, including the number of distinct tabs for a terminal.
  Next come the `stop:`, `key:` and `protect:`
  lines and, for a growth or idle-clones finding, the `limit:` line. `--exit-findings` exits with status 3 when at least one finding watch is not actively hiding remains
  after `--rule` and `--owner`, else 0. `--json` emits a single ASCII-escaped (`ensure_ascii=True`,
  matching `ignored.json`) JSON object to `stdout` with `owners` (exact byte counters, raw cgroup path,
  measurement flags, and `held_by`), `other_users` (`users`, `uids`, `label`, `cgroup`, `total_kb`, `pids`,
  `key`, and `hidden_until`), `findings` (always including `ignore_key`, `unit_peers` with every peer PID
  in ascending order, `hidden_until`, structured `stop`
  preview, `protect` snippet, `limit` snippet, `procs`, and `samples`; `--details` and `--growth-history` are no-ops),
  `history` (`recent_scans`, `required_scans`, `history_hours`), and—only when `--changes` is passed—`changes`
  (`owner_label`, `cgroup`, `pid`, `comm`, `command`, `start_kb`, `current_kb`, `delta_kb`, `first_time`, and
  `scans`); it honors `--top`, `--sort`, `--rule`, `--changes`, and `--exit-findings` identically to text
  mode and omits the short-history `Note:` on `stderr` while keeping state `Warning:` messages on `stderr`.
  Under `--json`, `--owner` filters `owners`, `other_users`, `findings`, and `changes` the same way as in
  text mode, while each entry in `owners` keeps its usual fields (the per-owner process list is a text-mode
  addition). In text mode, while fewer than 4 watch scans from the
  current boot are recorded within `history_hours`, a note on `stderr` says growth checks need 4 and zombie
  checks need 1.
- `ramcleaner clean [--force] [--rule {idle-clones,zombie,growth}] [--owner PATTERN] [--skip-hidden]` — the findings, asking `Stop it? [y/N/d/h/?] ` for each one in turn,
  after printing the finding line and the same service and terminal tab lists or counts as `report --details`
  and, when a `stop_rules` pattern or `owner_stop_rules` owner matches, `Stop rule: <command>` and
  `This may stop the whole daemon, affecting processes beyond the selected PIDs.`
  (`?` explains the choices and asks again; `d` lists the finding's processes, the same peer information again, a growth finding's
  samples, and the `stop:`, `key:`, `protect:` and (growth or idle-clones) `limit:` lines, and asks again; `h` hides the finding's job from
  `watch` in `ignored.json` for `ignore_for_hours` under `watch.lock` and prints `hidden from watch until <local time>`,
  first printing the `waiting for another ramcleaner run to finish ...` notice once and waiting if the lock is
  held, or `cannot save hide: <exc>; not hidden` on OSError, without stopping the finding) and stopping each approved finding before moving to the next.
  `--owner PATTERN` (repeatable, rejecting blank patterns with exit 2 before scanning) filters findings by
  case-insensitive substring match against owner label or resolved owner cgroup path (OR across repeated
  flags) before `--skip-hidden` reads `ignored.json` and before prompting, printing `Findings: none` and
  exiting 0 when none match.
  `--skip-hidden` reads `ignored.json` beside `--history-file` without modifying it, prints each finding
  `watch` is currently suppressing (`hidden by watch until <local time>; skipped` or `hidden by watch until reboot; skipped`),
  and omits it from the prompt loop; when no findings are left, it prints `Findings: none`.
  Refuses with exit 2 if run as root (real or effective uid 0), if stdin is not a tty, if `--history-file`
  conflicts with the config or another state file, or if `config.toml` is invalid or unreadable.
  Exits 1 if the process scan fails (`cannot scan processes:`),
  if `--skip-hidden` has findings to check and cannot read or validate `ignored.json`, if any approved
  stop leaves a survivor or reports an error, or if an `h` answer cannot save its hide, and 0 otherwise.
  Prints the same short-history note
  as `report`.
- `ramcleaner ignored [--clear | --clear-key KEY | --hide-key KEY [--hours N | --until-reboot]] [--no-wait]` — lists the findings `watch` has suppressed in
  `ignored.json` (`until <time>` for a numeric expiry, `until reboot` for a boot-id entry), or with
  `--clear` empties the file under `watch.lock` so the next run asks again. `--clear-key KEY`
  clears only the suppression with that stored key, also under `watch.lock`, and accepts the escaped
  key from the listing when it matches exactly one stored suppression. `--hide-key KEY` records a
  suppression for `KEY` in `ignored.json` under `watch.lock` (for `N` hours with `--hours N`, until the
  next reboot with `--until-reboot`, or for `ignore_for_hours` by default) without stopping a process.
  These writers wait for a busy `watch.lock`; with `--no-wait` they print `another watch is running`
  and exit 1 at once, writing nothing, so a script never stalls behind open watch popups.
- `ramcleaner check [--notify]` — first-run setup, one line each: the config path, or the config error when
  it does not load (printing a `config:   start from <example> (copy it to <config>)` hint when
  not found and an example exists, and `config:   <name> = <value>` lines for non-default settings);
  `notify-send` and the configured `dialog` tool (`zenity` or `kdialog`) on `PATH`; whether `ramcleaner-watch.timer` is active; and, when
  `systemctl` is on `PATH`, the last `ramcleaner-watch.service` run. For an activating service,
  `running for <age>` gives total runtime. When that runtime exceeds the `ask_timeout_minutes`
  notification budget by more than 10 minutes, `check` warns that an approved stop may still be running. When the configured `dialog` tool
  is found and the systemd user session has neither `DISPLAY` nor `WAYLAND_DISPLAY` set to a
  non-empty value, it prints a `display:` warning. When the systemd user session's `XDG_CONFIG_HOME`
  or `XDG_STATE_HOME` gives the timer a different config or state directory than the shell, it
  prints a `session:` warning naming both paths (why `report` and `ignored` can show no watch
  history); this warning never changes the exit status. When `notify-send` and `busctl` are on `PATH`, a
  `notifications:` line says whether a notification server owns or can be activated for the session
  bus name and whether it advertises the `actions` capability, without starting a daemon; this line
  never changes the exit status. With `--notify`, it shows one test popup with a finding's buttons in
  the shell's session, waits at most 60 seconds, and prints the button used; nothing is stopped or
  hidden, and a test popup that cannot be shown exits 1. It also prints a `session:` warning when
  a `stop_rules` or `owner_stop_rules` executable, `notify-send` or the configured `dialog` tool is not found on the systemd user session
  `PATH`, and a `timer:` warning when the timer is active but `is-enabled` is not `enabled`, so it
  is not started at next login; neither warning changes the exit status. Exits 1 when `config.toml` is invalid or
  unreadable, `notify-send` is missing or lacks `--action` support, the systemd user session `PATH`
  resolves a different `notify-send` that lacks `--action` support (printed as a
  `session: notify-send:` line), or the `--notify` test
  notification fails, else 0, including when
  only warnings were printed.
  Never scans processes or creates state files; sends a notification only with `--notify`. When the configuration
  loaded it reads `history.json` for one `history:` line. If no usable watch scans from the current
  boot fall in the last `history_hours` hours, the line names the history path and window. Otherwise
  it gives the scan count, the last scan time, and how many more scans growth checks need, if any.
- `ramcleaner watch [--rule {idle-clones,zombie,growth}] [--record-only]` runs once for the systemd
  user timer (`ramcleaner-watch.timer` and `ramcleaner-watch.service`, `Type=oneshot` with
  `TimeoutStartSec=infinity`). Under `watch.lock`, it records history for every scanned process
  belonging to the invoking user. With `watch --record-only`, watch validates `--history-file`,
  acquires `watch.lock`, takes one scan without waiting `--interval` seconds, atomically appends
  the sample to `history.json` (pruning entries older than `history_hours` or stamped in the
  future), and returns that write's status (`0` on success or when another ramCleaner run holds
  `watch.lock` (another `watch`, a `clean` stop or hide, or an `ignored` update), recording no
  scan, `1` when `watch.lock` cannot be opened or locked or `history.json` cannot be
  written, `2` when `--history-file` conflicts with the config or another state file). It skips
  finding detection (`--rule` has no effect), other-user scanning, `ignored.json` reads and writes, session,
  pressure, or memory-usage checks, notifications, and stops so terminal-only `report` and `clean`
  reviews can collect history without waiting on desktop popups. Otherwise it checks all three
  rules by default; pass `--rule` once for each rule to check.
  When `config.toml` cannot be loaded, a service run without `--record-only` shows one desktop alert
  without buttons (`ramCleaner watch cannot run`, naming the error) before exiting 2 without scanning.
  Watch turns each new finding into a desktop notification with "Stop",
  "Later", "Hide...", and "Details..." actions (`notify-send --expire-time --action`), waiting against
  a shared `ask_timeout_minutes` deadline (default 10 min). When the session is locked, history is
  still recorded, no notification is sent, and nothing is suppressed. When `defer_when_idle` is true
  and logind reports the graphical session is idle, history is still recorded and findings are
  printed, no notification is sent, nothing is stopped, and nothing is suppressed; watch prints
  `session idle, will ask again` and the next non-idle run asks. Inside `quiet_hours`, history
  is still recorded, but no notification is sent, nothing is stopped, and nothing is suppressed.
  When `min_memory_pressure` is above 0 and `/proc/pressure/memory` reports `some avg60` below that
  percentage, history is still recorded and the findings are printed, then `watch` prints
  `memory pressure <x>% below <n>%, will ask again` and exits with the status so far (`0`, or `1` after a failed
  state read or write) without sending a notification,
  stopping anything, or changing `ignored.json`; at or above the threshold, with
  `min_memory_pressure = 0`, or when `/proc/pressure/memory` is missing, unreadable, or malformed,
  `watch` asks as usual.
  Similarly, when `min_memory_used_percent` is above 0 and `/proc/meminfo` reports memory usage
  (`(MemTotal - MemAvailable) / MemTotal`, floored to 0.1%) below that percentage, history is still
  recorded and the findings are printed, then `watch` prints
  `memory used <x>% below <n>%, will ask again` and exits with the status so far (`0`, or `1` after a failed
  state read or write) without sending a notification,
  stopping anything, or changing `ignored.json`; at or above the threshold, with
  `min_memory_used_percent = 0`, or when `/proc/meminfo` is missing, unreadable, or malformed,
  `watch` asks as usual.
  "Later" records nothing, so
  the next run asks again. "Hide..." opens a `zenity --forms` combo (or, with `dialog = "kdialog"`,
  a `kdialog --combobox`) of 1 hour, 6 hours, 24 hours, and until reboot,
  with the wait bounded by the ask time still remaining; the choice becomes a numeric expiry or
  a boot-id entry. Cancelling or closing that dialog records nothing. "Details..." opens one
  `zenity --list --checklist` (or `kdialog --separate-output --checklist`) of every stoppable finding in the run. Other-user warnings appear in
  the dialog text only and are never rows. Ticked rows are stopped the same way as "Stop".
  After escaping markup, ramCleaner doubles backslashes in `notify-send` bodies and `zenity`
  `--text` values because GLib's `g_strcompress` decodes them. Notification titles, checklist
  cells and `kdialog` arguments keep their original backslashes. Both dialog tools' stdout and
  stderr are decoded as UTF-8 with invalid bytes replaced by `�`.
  The popup body and its checklist row always use counts for peers, even for ten or fewer.
  Service peers appear as `+N other processes in <unit>`. Terminal peers appear as
  `+N other processes in M tabs of <application cgroup> (closing the terminal closes its tabs)`.
  Cancelling, closing, or timing out the checklist stops nothing. A popup whose finding was stopped
  from the checklist can stay on screen until closed; its buttons do nothing. Timed-out
  notifications are killed, and like unavailable notifications (`notify-send` could not show them)
  they neither stop
  nor suppress the finding (it is asked again on the next run). Dismissing the notification
  suppresses that finding's key in `ignored.json` for `ignore_for_hours` (default 24 h). Without
  the configured dialog tool, "Hide..." does the same and prints one `Warning:` line. When `other_users_notify` is
  true (the default), each other user's owner at or above `other_users_min_mb` also becomes an
  information notification regardless of `--rule`, keyed `other-user:<owner_cgroup>`, with only
  "Hide..." and no "Stop", "Later", or "Details...". `other_users_notify = false` sends none.
  Those processes are never stopped.
  Hide and dismissal suppressions apply; closing the popup hides it for `ignore_for_hours`.
  Watch saves each confirmed Hide immediately, even while other popups are open. Ticking that
  finding in "Details..." later in the run withdraws its Hide. For a shared job key, the last
  confirmed Hide on an unticked finding keeps its original expiry or boot ID. If none remains,
  watch restores the entry from before the run, if any, subject to normal expiry and dismissal
  rules. Watch saves these changes and dismissals to `ignored.json` before any approved stop,
  so a shutdown mid-stop keeps the final choices. Stop approvals are never saved.
  If writing `history.json` or `ignored.json` raises `OSError` (for example on a full, read-only,
  or over-quota home directory)
  after `watch.lock` is taken, watch prints `cannot record history: <exc>` or
  `cannot save hides: <exc>`, continues with detection, notifications, and approved stops, and
  exits 1; under `watch --record-only`, a failed `history.json` write prints
  `cannot record history: <exc>` and exits 1 directly without running detection, touching
  `ignored.json`, notifying, or stopping anything. When the state directory cannot be created or
  `watch.lock` cannot be opened for
  appending (for example after the home filesystem is remounted read-only, or the directory lost
  write permission), watch opens an existing `watch.lock` read-only and takes the same `flock` on
  it, so concurrent runs are still excluded and the run goes on as above. If `watch.lock` does not
  exist either, watch prints `cannot open watch.lock: <exc>` (the append error, `<3>` under the
  journal) and exits 1 without scanning.
  When `history.json` or `ignored.json` holds invalid JSON or an entry that fails validation,
  watch renames it to `<name>.corrupt` beside it (replacing an older copy): `ignored.json` when it is
  first read, `history.json` when the scan is appended, printing one warning (no separate first-read
  warning is printed for a corrupt `history.json`). When the copy is kept, that warning ends with
  `; kept as <path>.corrupt` and a fresh file is written when state is saved. If the rename fails,
  the warning ends with `; cannot keep a copy at <path>.corrupt: <exc>` and watch leaves the
  original file in place; attempting to write that file prints
  `Warning: leaving <path> in place because the .corrupt rename failed`, fails the write
  (`cannot record history:` or `cannot save hides:`), and makes watch exit 1.
  A missing file loads as empty without a warning; an unreadable file (`OSError`) is never moved.
  For watch, an unreadable `ignored.json` prints `cannot save hides: <exc>` (no `Warning:` line;
  `<3>` under the journal), shows every hidden finding again, records no Hide or dismissal for that
  run, and makes watch exit 1. An explicit Hide choice that is not persisted (that file unreadable,
  or every write of it during the run failing) prints `<owner>: hide not saved, will ask again`
  (`<3>` under the journal) per finding, and watch sends one desktop notice per run,
  `ramCleaner could not save a hide`, naming those owners. Dismissals, saved hides and hides
  withdrawn in "Details..." send no such notice or per-finding error.
  An unreadable `history.json` is warned about, then fails the append
  with `cannot record history:` and exit 1. `report`, `clean`, `check` and `ignored` never move a state file, except that `clean`'s `h` answer,
  `ignored --hide-key` and `ignored --clear` keep an unparsable `ignored.json` aside before they rewrite it.
  When `JOURNAL_STREAM` names the device and inode of stdout (systemd connected stdout to the
  journal), each line watch prints to stdout starts with a syslog priority prefix that journald
  strips (`SyslogLevelPrefix=yes`, the default): `<5>` (notice) for findings, other-user
  warnings, and `interrupted while asking, will ask again` when SIGTERM ends the ask phase, `<3>`
  (err) for a stop that left processes running, whose stop rule failed, that was cut short by
  SIGTERM (`<owner>: stop interrupted`), or a state file write that failed (`cannot record
  history:` / `cannot save hides:`), and
  `<6>` (info) for clean stops and "will ask again" lines. A terminal run, or one whose
  `JOURNAL_STREAM` does not match stdout, prints the same lines without a prefix. Watch installs
  a SIGTERM handler that raises `SystemExit(143)`, so `notify-send` and dialog (`zenity` or `kdialog`) children are
  reaped and the interrupted ask or stop is logged before watch exits 143; the unit lists 143 in
  `SuccessExitStatus=`, so a deliberate stop still counts as a clean run.
- `ramcleaner completion bash` prints a bash completion script generated from the CLI parser, without
  reading `config.toml`, scanning processes or touching state files.

`bin/ramcleaner` locates the package in `../lib/ramcleaner` when installed via `Makefile` or in the
repository root when run from a checkout.

Configuration: `$XDG_CONFIG_HOME/ramcleaner/config.toml`, read with `tomllib`. Every key has a
default, so the file is optional.

## Constraints

- Python 3.11+ standard library only.
- Tests run with `python3 -B -m unittest discover -s tests` against fixture `/proc` and cgroup
  trees; no test reads the live system or sends a real signal.
