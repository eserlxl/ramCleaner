# Desktop trial

This guide runs ramCleaner from a git checkout and exercises the notification **Stop**, **Later**, **Hide...**, and **Details...** actions on purpose-built idle processes. It does not use a real workload and does not enable `ramcleaner-watch.timer`.

The trial shell sets `XDG_STATE_HOME` to `$T/state`. Every ramCleaner command below passes `--history-file "$XDG_STATE_HOME/ramcleaner/history.json"`, with `ignored.json` and the scan's `watch.lock` beside it. An approved **Stop** takes `$XDG_STATE_HOME/ramcleaner/watch.lock` even with a custom history file, so `watch` reuses the trial lock and leaves your usual state directory untouched.

`ramcleaner watch` needs a running notification daemon and `notify-send` with `--action` support. **Hide...** uses the configured `dialog` tool (`zenity` by default, or `kdialog`) for the duration menu; without that tool the button hides the finding for `ignore_for_hours` and prints one `Warning:` line. **Details...** uses the same tool for one checklist of the stoppable findings in that run. Requirements are listed in [installation.md](installation.md).

## Throwaway directory

From the repository root, start a dedicated shell with `sh`. Run every step through cleanup in that shell.

```sh
T=$(realpath -- "$(mktemp -d)") || exit 1
mkdir -p "$T"/config/ramcleaner
cat > "$T"/config/ramcleaner/config.toml <<'TOML'
min_age_hours = 0
idle_group_limits = [
    { command = ["python3", "-", "ramcleaner-trial-a"], min_group_mb = 32 },
    { command = ["python3", "-", "ramcleaner-trial-b"], min_group_mb = 32 },
]
TOML
export XDG_CONFIG_HOME="$T"/config
export XDG_STATE_HOME="$T"/state
```

The throwaway file sets `min_age_hours = 0` so new sleepers meet the age check as soon as their age is positive. The default is 6 hours. Each tagged trial command gets a 32 MiB group threshold. Other commands use the default `min_group_mb` of 1024 MiB. The default `min_clones` is 4. The real configuration (`~/.config/ramcleaner/config.toml`, or a `XDG_CONFIG_HOME` value already set in the shell) is not modified.

## 1. Report and clean

At each `Stop it? [y/N/d/h/?] ` prompt, answer `n` so `clean` skips the finding.

```sh
./bin/ramcleaner report --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
./bin/ramcleaner clean --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

`report` and `clean` do not create or modify the history file. `Findings: none` means `clean` does not prompt.

## 2. Idle clones, Hide, then Stop

Use the checkout shell for the sleepers as well. Idle-clones groups processes that share an owner cgroup, an executable, and the same argument list. The last argument in `python3 - ramcleaner-trial-a` names this group.

Start four copies of the command. Each reads the Python program from standard input, fills an 8 MiB buffer, and sleeps. The four buffers alone meet the group's 32 MiB threshold.

```sh
trial_pids=
for_trial_jobs() {
    for trial_pid in $(jobs -p); do
        case " $trial_pids " in
            *" $trial_pid "*)
                kill -0 "$trial_pid" 2>/dev/null || continue
                "$@" "$trial_pid"
                ;;
        esac
    done
}
start_trial_sleepers() {
    for _ in 1 2 3 4; do
        "$@" <<'PY' &
import time
buffer = b"x" * (8 * 1024 * 1024)
time.sleep(10**9)
PY
        trial_pids="$trial_pids $!"
    done
    for_trial_jobs ps -o pid=,stat=,rss= -p
}
start_trial_sleepers python3 - ramcleaner-trial-a
```

The shell saves each sleeper's PID (`$!`) at launch. `for_trial_jobs` runs its command for each saved PID that still belongs to a live job in this shell. Repeat `for_trial_jobs ps -o pid=,stat=,rss= -p` until all four rows show state `S` and an RSS of at least 8192 KiB each. Then run the scan.

```sh
./bin/ramcleaner watch --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

Click **Hide...** on the notification whose PIDs are the four sleepers, then choose **24 hours**. The dialog is titled ramCleaner, names that finding and its size, and lists **1 hour**, **6 hours**, **24 hours**, and **Until reboot**. Click **Later** on any other finding notification from this run, and leave any other-user warning (it offers only **Hide...**) open until it times out. **Later** records nothing, so a later timer run asks again. Cancelling the Hide dialog or closing it also records nothing. **Stop** sends `SIGTERM` to the PIDs named on that notification; the trial uses **Stop** only on the next scan, and only for those four PIDs. `watch` holds `watch.lock` until every notification in the run is answered, including the Hide dialog, or until `ask_timeout_minutes` (default 10) elapses. The dialog's timeout is the time still left in that wait.

After that `watch` exits, list the suppression and clear it:

```sh
./bin/ramcleaner ignored --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
./bin/ramcleaner ignored --clear --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

`ignored` prints one `idle-clones:` key and an expiry time. **Until reboot** prints `until reboot` instead of a clock time. `--clear` empties the throwaway `ignored.json`. Clearing while `watch` still holds `watch.lock` prints `waiting for another ramcleaner run to finish ...` and clears once that `watch` exits.

Run `watch` again. Click **Stop** on the trial notification only. Click **Later** on any other finding notification and leave any other-user warning open until it times out.

```sh
./bin/ramcleaner watch --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

**Stop** does not pass `--force`. The four sleepers should exit. A follow-up notification reports how many processes stopped. Confirm that `for_trial_jobs ps -o pid=,stat=,rss= -p` shows no remaining sleepers.

## 3. Two findings, then Details

After Step 2 stops the first four sleepers, start both groups in the same shell. The distinct final arguments give each group its own finding even when all eight sleepers share one owner cgroup.

```sh
start_trial_sleepers python3 - ramcleaner-trial-a
start_trial_sleepers python3 - ramcleaner-trial-b
```

The eight buffers total 64 MiB, plus memory for the Python interpreters. Wait until `for_trial_jobs ps -o pid=,stat=,rss= -p` shows eight rows in state `S` with at least 8192 KiB RSS each, then run the next scan.

```sh
./bin/ramcleaner watch --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

**Details...** on either notification, or a click on its body where the notification server supports a default action, opens one checklist titled ramCleaner listing both findings. Ticking both and confirming stops both, the same way **Stop** does for a single notification. Cancelling the checklist, closing it, or letting it time out stops nothing from it. An other-user warning, when one is pending, appears in the dialog text only and is not a row. A notification whose finding was stopped from the checklist can stay on screen until closed; its buttons do nothing. **Later** on any other finding notification from this run records nothing; an other-user warning has no **Later**.

## 4. What to record when the result differs

When a step does not match this guide, record:

- The finding line printed by `watch`, or the fact that it printed nothing before exiting.
- Whether a notification appeared, which action was clicked, the Hide duration if any, any `Warning:` line (`notify-send` unavailable or failed, the configured `dialog` tool (`zenity` by default, or `kdialog`) unavailable or failed), and any `another watch is running` line.
- The `ignored` listing before `--clear`.
- After **Stop**, record the follow-up text (`<n> processes stopped: <pids>.`, `Method: <method>.`, and any `Still running: <pids>.` or `Skipped: ...` sentence, followed by `To send SIGKILL, run ramcleaner clean --force in a terminal.` when processes survived) and whether the four PIDs were still alive. If the notification has closed, read the foreground `watch` output in the trial terminal. For a service run, look in the journal.
- For a missing idle-clones finding, record the arguments, state, RSS, and cgroup of its four PIDs and whether `watch` used the throwaway config with the matching `idle_group_limits` entry.

## Cleanup

Run this in the shell that launched the sleepers to terminate any remaining trial jobs.

```sh
for_trial_jobs kill
```

Remove the throwaway directory and exit the trial shell. The parent shell keeps its original `XDG_CONFIG_HOME` and `XDG_STATE_HOME` settings.

```sh
rm -rf "$T"
exit
```
