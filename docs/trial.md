# Desktop trial

This guide runs ramCleaner from a git checkout and exercises the notification **Stop**, **Later**, **Hide...**, and **Details...** actions on purpose-built idle processes. It then runs the `check` probe, every `check --notify` test answer, a `watch --record-only` scan, and the Hide and Details steps again with `dialog = "kdialog"`. It does not use a real workload and does not enable `ramcleaner-watch.timer`.

The trial shell sets `XDG_STATE_HOME` to `$T/state`. Every `report`, `clean`, `watch` and `ignored` command below passes `--history-file "$XDG_STATE_HOME/ramcleaner/history.json"`, with `ignored.json` and the scan's `watch.lock` beside it. An approved **Stop** takes `$XDG_STATE_HOME/ramcleaner/watch.lock` even with a custom history file, so `watch` reuses the trial lock and leaves your usual state directory untouched. `check` takes no `--history-file`: it reads the trial history through the shell's `XDG_STATE_HOME` and writes nothing.

`ramcleaner watch` needs a running notification daemon and `notify-send` with `--action` support. **Hide...** uses the configured `dialog` tool (`zenity` by default, or `kdialog`) for the duration menu; without that tool the button hides the finding for `ignore_for_hours` (nothing when it is 0) and prints one `Warning:` line. **Details...** uses the same tool for one checklist of the stoppable findings in that run. Requirements are listed in [installation.md](installation.md).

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

Use the checkout shell and stay in the repository root. The `idle-clones` rule groups processes by owner cgroup, controlling terminal, executable, argument list, and working directory. The last argument in `python3 - ramcleaner-trial-a` names this group.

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
- After **Stop**, record the follow-up text (`<n> processes stopped: <pids>.`, `Method: <method>.`, and any `Still running: <pids>.` or `Skipped: ...` sentence, followed by `To send SIGKILL, run ramcleaner clean --force in a terminal.` when processes survived, or by a note that the copies that remain are too few or too small to be found again) and whether the four PIDs were still alive. If the notification has closed, read the foreground `watch` output in the trial terminal. For a service run, look in the journal.
- For a missing idle-clones finding, record the arguments, state, RSS, cgroup, controlling terminal, and working directory of its four PIDs and whether `watch` used the throwaway config with the matching `idle_group_limits` entry.
- The `notifications:` line printed by `check` in Step 5, verbatim, or the fact that it printed none.
- Each `notify:` line printed by `check --notify` in Steps 6 and 8, verbatim, next to the answer you gave.
- The dialog tool used (`zenity` or `kdialog`) and whether its Hide menu and Details checklist opened.
- The notification server name and version, for example from `busctl --user call org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications GetServerInformation`.
- The tested commit, from `git rev-parse --short HEAD` in the checkout.

## 5. Check probe

`check` reports what a timer run would find without starting a scan. Run it in the trial shell:

```sh
./bin/ramcleaner check
```

The `config:` line names `$T/config/ramcleaner/config.toml`, and the `history:` line counts the watch scans the trial recorded (`history: N watch scans in the last H h, last at <local ISO time>`), or names the trial `history.json` when it holds none from this boot. When `notify-send` and `busctl` are both on `PATH`, one `notifications:` line describes the notification server on the session bus:

- `notifications: server running`: a server owns the bus name and advertises actions, so the trial popups can show their buttons.
- `notifications: server activatable on the session bus`: no server runs yet, but the bus can start one; the first popup starts it.
- `notifications: no server on the session bus (warning: watch popups fail until a notification daemon runs)`: Steps 2, 3 and 6 cannot run on this desktop until a notification daemon runs.
- `notifications: server running (warning: no actions capability; popups show no Stop, Later, Hide... or Details... buttons, and closing one hides the finding for ignore_for_hours)`: the popups show no buttons, so the button steps of this guide do not apply to this server; record the line.

The trial shell overrides `XDG_CONFIG_HOME` and `XDG_STATE_HOME`, while the systemd user manager keeps your usual values, so `session: XDG_CONFIG_HOME differs` and `session: XDG_STATE_HOME differs` warnings are expected here. Do not run `systemctl --user import-environment` during the trial: it would point the timer's `watch` at the throwaway directory. `check` never scans processes or creates state files.

## 6. Test notification answers

`check --notify` shows one `ramCleaner test notification` popup with the same **Stop**, **Later**, **Hide...** and **Details...** buttons a finding gets, and waits at most 60 seconds for an answer. No answer is acted on: nothing is stopped or hidden, and neither `ignored.json` nor `history.json` is written. Run the command once for each answer below:

```sh
./bin/ramcleaner check --notify
```

1. Click **Stop**. Expected: `notify: test answered Stop (nothing was stopped or hidden)`.
2. Click **Later**. Expected: `notify: test answered Later (nothing was stopped or hidden)`.
3. Click **Hide...** and choose a duration, for example **6 hours**. Expected: `notify: test answered Hide... (<duration>) (nothing was stopped or hidden)`, with the chosen duration, for example `notify: test answered Hide... (6 hours) (nothing was stopped or hidden)`.
4. Click **Hide...** and cancel the dialog. Expected: `notify: test answered Hide... (cancelled) (nothing was stopped or hidden)`.
5. Click **Details...**, tick the test row and confirm. Expected: `notify: test answered Details...: selected (nothing was stopped or hidden)`.
6. Click **Details...** and confirm with no tick. Expected: `notify: test answered Details...: none selected (nothing was stopped or hidden)`.
7. Click the popup body, not a button, then answer the checklist. Where the server supports a default action, the body click opens **Details...** and the line is one of the two `Details...` forms above. A body click that prints no `Details...` result on a server without a default action is a divergence to record.
8. Close the popup without clicking a button. Expected: `notify: test closed without a button (nothing was stopped or hidden)`.

Other forms you may see:

- `notify: no answer within 60 s (warning)`: the popup got no answer in time.
- `notify: test answered Hide... (<dialog> unavailable) (nothing was stopped or hidden)`: the duration menu could not open, for example `Hide... (zenity unavailable)`.
- `notify: test answered Details... (<dialog> unavailable) (nothing was stopped or hidden)`: the checklist never opened, because the dialog tool failed to start, died from a signal, reported on stderr that it cannot open the display, or exited with an unexpected status.
- `notify: test notification failed (error)`: `notify-send` could not start or failed, and `check` exits `1`.

## 7. Record-only scan

`watch --record-only` appends one scan to `history.json` and shows no notification. Note the `history:` line of `check`, run the record-only scan, then run `check` again:

```sh
./bin/ramcleaner check
./bin/ramcleaner watch --record-only --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
./bin/ramcleaner check
```

No popup appears and `watch` prints no finding line, even while trial sleepers are running. The second `history:` line counts one more watch scan than the first (`history: N watch scans in the last H h, last at <local ISO time>`), with a newer `last at` time, and any `; growth checks need M more` suffix asks for one scan fewer.

## 8. The kdialog path

This step repeats the dialog steps with `dialog = "kdialog"`. Its config lives in its own throwaway directory, derived from the setup file, so sections 2 and 3 and your real configuration stay unchanged. The setup file holds only top-level keys, so an appended top-level `dialog` line stays valid.

```sh
mkdir -p "$T"/kdialog-config/ramcleaner
cp "$T"/config/ramcleaner/config.toml "$T"/kdialog-config/ramcleaner/config.toml
printf '%s\n' 'dialog = "kdialog"' >> "$T"/kdialog-config/ramcleaner/config.toml
export XDG_CONFIG_HOME="$T"/kdialog-config
```

Repeat the probe and the test notification answers of Step 6 with `kdialog`:

```sh
./bin/ramcleaner check
./bin/ramcleaner check --notify
```

`check` now prints a `config:   dialog = 'kdialog'` value line and a `kdialog: <path>` line. When `kdialog` is not installed, `check` prints a `kdialog: missing (warning: ...)` line instead; record this step as "environment unavailable" and skip to the restore command below.

Then repeat the two-group flow of Steps 2 and 3. If Step 3 stopped both groups, start them again with `start_trial_sleepers python3 - ramcleaner-trial-a` and `start_trial_sleepers python3 - ramcleaner-trial-b`, and wait until `for_trial_jobs ps -o pid=,stat=,rss= -p` shows eight rows in state `S`.

```sh
./bin/ramcleaner watch --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

Click **Hide...** on one trial notification and choose a duration from the `kdialog` menu, and click **Later** on the other. List and clear the suppression as in Step 2:

```sh
./bin/ramcleaner ignored --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
./bin/ramcleaner ignored --clear --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
./bin/ramcleaner watch --history-file "$XDG_STATE_HOME/ramcleaner/history.json"
```

On the last scan, click **Details...** on either trial notification; the `kdialog` checklist lists both findings. Tick both and confirm, then check that `for_trial_jobs ps -o pid=,stat=,rss= -p` shows no remaining sleepers. Finally, restore the setup config:

```sh
export XDG_CONFIG_HOME="$T"/config
```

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
