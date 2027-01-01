# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import html
import os
import select
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import replace

from ramcleaner.actions import stop_rule_preview
from ramcleaner.config import Config
from ramcleaner.detect import (
    Finding,
    command_key,
    command_label,
    format_size,
    unit_peer_lines,
)
from ramcleaner.owner import _escape_unprintable

_BASE_ARGV = ("notify-send", "--app-name=ramCleaner", "--urgency=normal")
_INFORM_TIMEOUT_S = 10.0
_POPUP_DRAIN_GRACE_S = 0.01
_UNTIL_REBOOT = "Until reboot"
_HIDE_HOURS = {"1 hour": 1, "6 hours": 6, "24 hours": 24}
_HIDE_CHOICES = (*_HIDE_HOURS, _UNTIL_REBOOT)
_ZENITY_DISPLAY_ERRORS = ("cannot open display", "failed to open display")
_KDIALOG_DISPLAY_ERRORS = (
    "could not connect to display",
    "cannot connect to x server",
    "failed to create wl_display",
)


def _collect_popup_stdout(proc: subprocess.Popen[str], deadline: float) -> str:
    start = time.monotonic()
    # Allow a short drain for a click that arrived at the deadline.
    timeout = max(_POPUP_DRAIN_GRACE_S, deadline - start)
    if proc.returncode is not None:
        stdout, _ = proc.communicate(timeout=timeout)
        return stdout

    # A just-killed popup can close stdout before its exit status is ready.
    # Bound the pipe reads, then reap at EOF without a timed waitpid loop.
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    output = bytearray()
    drain_deadline = start + timeout
    remaining = timeout
    while remaining > 0 and poller.poll(remaining * 1000):
        chunk = os.read(fd, 32768)
        if not chunk:
            proc.stdout.close()
            proc.wait()
            return output.decode(proc.stdout.encoding, proc.stdout.errors)
        output.extend(chunk)
        remaining = drain_deadline - time.monotonic()
    raise subprocess.TimeoutExpired(proc.args, timeout, output=bytes(output))


def _reap_process(
    proc: subprocess.Popen[str],
    *,
    force_kill: bool = False,
) -> subprocess.TimeoutExpired | OSError | None:
    if force_kill or proc.poll() is None:
        proc.kill()
    try:
        proc.communicate(timeout=_INFORM_TIMEOUT_S)
        return None
    except (subprocess.TimeoutExpired, OSError):
        for stream in (proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        try:
            proc.wait(timeout=_INFORM_TIMEOUT_S)
            return None
        except (subprocess.TimeoutExpired, OSError) as exc:
            return exc


def _spawn_dialog(argv: Sequence[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
    if not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
        raise OSError("no display")
    # GTK reports display startup failures on stderr with the same exit status as Cancel.
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace"
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except BaseException:
        _reap_process(proc, force_kill=True)
        raise
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _glib_markup(text: str) -> str:
    # notify-send bodies and zenity --text pass through g_strcompress before rendering.
    return html.escape(text, quote=False).replace("\\", "\\\\")


def run_hide_dialog(
    finding: Finding,
    remaining_s: float,
    runner: Callable[[Sequence[str], float], subprocess.CompletedProcess[str]] | None = None,
    dialog: str = "zenity",
) -> tuple[str, str | None]:
    seconds = int(remaining_s)
    # zenity treats --timeout=0 as no timeout and would outlive the ask deadline.
    if seconds < 1:
        return "timeout", None
    plain = (
        f"Hide {finding.owner_label} "
        f"({format_size(finding.rss_kb + finding.swap_kb)}) for:"
    )
    if dialog == "kdialog":
        # Wrap in <qt> so Qt parses the escaped text consistently and keeps labels literal.
        escaped = html.escape(plain, quote=False)
        argv = [
            "kdialog",
            "--title",
            "ramCleaner",
            "--combobox",
            f"<qt>{escaped}</qt>",
            "--",
            *_HIDE_CHOICES,
        ]
    else:
        # zenity renders --text as Pango markup; a cgroup label must stay literal.
        argv = [
            "zenity",
            "--forms",
            "--title=ramCleaner",
            f"--text={_glib_markup(plain)}",
            "--add-combo=Hide for",
            "--combo-values=" + "|".join(_HIDE_CHOICES),
            f"--timeout={seconds}",
        ]
    try:
        completed = (runner if runner is not None else _spawn_dialog)(argv, remaining_s)
    except subprocess.TimeoutExpired:
        return "timeout", None
    except OSError as exc:
        return (
            "fallback",
            f"Warning: {dialog} unavailable, treating Hide... as closing the popup: {exc}",
        )
    if completed.returncode == 0:
        choice = (completed.stdout or "").strip()
        if choice in _HIDE_CHOICES:
            return choice, None
        return "cancel", None
    if dialog == "kdialog":
        diagnostic = (completed.stderr or "").lower()
        if any(marker in diagnostic for marker in _KDIALOG_DISPLAY_ERRORS):
            return (
                "fallback",
                "Warning: kdialog cannot open display, treating Hide... as closing the popup",
            )
        if completed.returncode == 1:
            return "cancel", None
        # Without a reachable display kdialog may abort with SIGABRT (-6) and empty stderr.
        warning = (
            f"Warning: kdialog exited with status {completed.returncode}, "
            "treating Hide... as closing the popup"
        )
        return "fallback", warning
    if completed.returncode == 1:
        diagnostic = (completed.stderr or "").lower()
        if any(marker in diagnostic for marker in _ZENITY_DISPLAY_ERRORS):
            return (
                "fallback",
                "Warning: zenity cannot open display, treating Hide... as closing the popup",
            )
        return "cancel", None
    if completed.returncode == 5:
        return "timeout", None
    warning = (
        f"Warning: zenity exited with status {completed.returncode}, "
        "treating Hide... as closing the popup"
    )
    return "fallback", warning


def findings_for_approval(findings: Sequence[Finding], config: Config) -> list[Finding]:
    # The popup and checklist share the reason from this display copy.
    displayed = []
    for finding in findings:
        if finding.rule == "growth" and finding.procs:
            label = command_label(*command_key(finding.procs[0]))
            finding = replace(finding, reason=f"{_escape_unprintable(label)} — {finding.reason}")
        preview = stop_rule_preview(finding, config)
        if preview:
            finding = replace(finding, reason=f"{preview}\n{finding.reason}")
        note = _unit_peer_note(finding)
        if note:
            finding = replace(finding, reason=f"{finding.reason}\n{note}")
        displayed.append(finding)
    return displayed


def _unit_peer_note(finding: Finding) -> str:
    return "; ".join(unit_peer_lines(finding, compact=True))


def run_details_dialog(
    findings: Sequence[Finding],
    remaining_s: float,
    runner: Callable[[Sequence[str], float], subprocess.CompletedProcess[str]] | None = None,
    dialog: str = "zenity",
) -> tuple[set[str] | None, str | None]:
    seconds = int(remaining_s)
    # zenity treats --timeout=0 as no timeout and would outlive the ask deadline.
    if seconds < 1:
        return None, None
    # Only the prompt text is markup. Checklist entries are plain, so escape the text
    # and leave owner labels and reasons literal.
    lines = ["Select processes to stop"]
    stoppable: list[Finding] = []
    for finding in findings:
        if finding.rule == "other-user":
            lines.append(
                f"{finding.owner_label} {format_size(finding.rss_kb + finding.swap_kb)} "
                "(another user, information only)"
            )
        else:
            stoppable.append(finding)
    joined_lines = "\n".join(lines)
    if dialog == "kdialog":
        escaped = html.escape(joined_lines, quote=False).replace("\n", "<br>")
        argv = [
            "kdialog",
            "--title",
            "ramCleaner",
            "--separate-output",
            "--checklist",
            f"<qt>{escaped}</qt>",
            "--",
        ]
        for index, finding in enumerate(stoppable, start=1):
            reason = " — ".join(part for part in finding.reason.splitlines() if part)
            pids = ", ".join(str(pid) for pid in finding.pids)
            size = format_size(finding.rss_kb + finding.swap_kb)
            label = f"{finding.owner_label} ({size}, PIDs: {pids})"
            if reason:
                label = f"{label} — {reason}"
            argv.extend([str(index), label, "off"])
    else:
        argv = [
            "zenity",
            "--list",
            "--checklist",
            "--title=ramCleaner",
            f"--text={_glib_markup(joined_lines)}",
            "--column=Stop",
            "--column=#",
            "--column=Owner",
            "--column=Size",
            "--column=PIDs",
            "--column=Reason",
            "--hide-column=2",
            "--print-column=2",
            "--separator=|",
            "--width=800",
            "--height=400",
            f"--timeout={seconds}",
            "--",
        ]
        for index, finding in enumerate(stoppable, start=1):
            argv.extend(
                [
                    "FALSE",
                    str(index),
                    finding.owner_label,
                    format_size(finding.rss_kb + finding.swap_kb),
                    ", ".join(str(pid) for pid in finding.pids),
                    finding.reason,
                ]
            )
    try:
        completed = (runner if runner is not None else _spawn_dialog)(argv, remaining_s)
    except subprocess.TimeoutExpired:
        return None, None
    except OSError as exc:
        return None, f"Warning: {dialog} unavailable, Details stopped nothing: {exc}"
    if completed.returncode == 0:
        parts = (
            (completed.stdout or "").splitlines()
            if dialog == "kdialog"
            else (completed.stdout or "").split("|")
        )
        selected: set[str] = set()
        for part in parts:
            token = part.strip()
            if not token:
                continue
            try:
                index = int(token)
            except ValueError:
                continue
            if index < 1 or index > len(stoppable):
                continue
            selected.add(stoppable[index - 1].key)
        return selected, None
    if dialog == "kdialog":
        diagnostic = (completed.stderr or "").lower()
        if any(marker in diagnostic for marker in _KDIALOG_DISPLAY_ERRORS):
            return (
                None,
                "Warning: kdialog cannot open display, Details stopped nothing",
            )
        if completed.returncode == 1:
            return None, None
        warning = (
            f"Warning: kdialog exited with status {completed.returncode}, "
            "Details stopped nothing"
        )
        return None, warning
    if completed.returncode == 1:
        diagnostic = (completed.stderr or "").lower()
        if any(marker in diagnostic for marker in _ZENITY_DISPLAY_ERRORS):
            return None, "Warning: zenity cannot open display, Details stopped nothing"
    if completed.returncode in (1, 5):
        return None, None
    warning = (
        f"Warning: zenity exited with status {completed.returncode}, "
        "Details stopped nothing"
    )
    return None, warning


def _format_notification(finding: Finding) -> tuple[str, str]:
    count = len(finding.pids)
    noun = "process" if count == 1 else "processes"
    summary = (
        f"{finding.owner_label}: {format_size(finding.rss_kb + finding.swap_kb)} "
        f"in {count} {noun}"
    )
    pids = ", ".join(str(pid) for pid in finding.pids)
    # Keep the target PIDs next to the reason, before the unit-peer note, so they never
    # read as the other processes' PIDs.
    reason = finding.reason
    note = _unit_peer_note(finding)
    if note and reason.endswith(f"\n{note}"):
        reason = reason[: -len(note) - 1]
    text = f"{reason} (PIDs: {pids})"
    if note:
        text = f"{text}\n{note}"
    # Summary is plain text; Plasma renders the body as markup.
    return summary, _glib_markup(text)


class NotifySend:
    def __init__(
        self,
        dialog_runner: (
            Callable[[Sequence[str], float], subprocess.CompletedProcess[str]] | None
        ) = None,
        dialog: str = "zenity",
    ) -> None:
        self._dialog_runner = dialog_runner
        self._dialog = dialog

    def ask(
        self,
        findings: Sequence[Finding],
        timeout_s: int,
        *,
        on_hide: Callable[[Finding, str], None] | None = None,
    ) -> dict[str, str]:
        """Collect popup answers, calling on_hide as each Hide dialog confirms a choice."""
        running: list[tuple[Finding, subprocess.Popen[str]]] = []
        reaped: set[int] = set()
        answers: dict[str, str] = {}
        warning: str | None = None
        dialog_warning: str | None = None
        # The popup must outlive our deadline: if the server closed it first, notify-send would
        # print nothing, which reads as a dismissal and would suppress the finding.
        expire_ms = int((timeout_s + 60) * 1000)

        def collect(proc: subprocess.Popen[str]) -> str:
            try:
                stdout = _collect_popup_stdout(proc, deadline)
            except subprocess.TimeoutExpired as exc:
                # A descendant can keep stdout open after the popup exits.
                proc.kill()
                if proc.stdout is not None:
                    proc.stdout.close()
                stdout = exc.output or "timeout"
                if isinstance(stdout, bytes):
                    stdout = stdout.decode(errors="replace")
                try:
                    proc.wait(timeout=_POPUP_DRAIN_GRACE_S)
                except subprocess.TimeoutExpired:
                    # A killed popup may still be exiting. Leave it eligible for cleanup.
                    return stdout
            reaped.add(id(proc))
            return stdout or ""

        try:
            for finding in findings:
                summary, body = _format_notification(finding)
                # Other-user warnings are information only: Hide... only. Closing
                # the popup already suppresses them for ignore_for_hours.
                if finding.rule == "other-user":
                    actions = ["--action=hide=Hide..."]
                else:
                    actions = [
                        "--action=stop=Stop",
                        "--action=later=Later",
                        "--action=hide=Hide...",
                        "--action=details=Details...",
                        # A body click is the spec's "default" action; without one the server
                        # closes the popup silently, which would record a dismissal.
                        "--action=default=Details...",
                    ]
                argv = [
                    *_BASE_ARGV,
                    f"--expire-time={expire_ms}",
                    *actions,
                    # Labels can come from another user's cgroup names; never parse them as options.
                    "--",
                    summary,
                    body,
                ]
                try:
                    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
                except OSError as exc:
                    answers[finding.key] = "unavailable"
                    if warning is None:
                        warning = f"Warning: notify-send unavailable: {exc}"
                else:
                    running.append((finding, proc))

            deadline = time.monotonic() + timeout_s
            # A later notify-send can exit while an earlier one is still open;
            # reading in spawn order would delay that finding's Hide dialog.
            pending = running
            # A finding stopped from Details must not apply its own popup answer later.
            skip: set[str] = set()
            while pending:
                still: list[tuple[Finding, subprocess.Popen[str]]] = []
                for index, (finding, proc) in enumerate(pending):
                    if finding.key in skip:
                        continue
                    if proc.poll() is None:
                        still.append((finding, proc))
                        continue
                    key = finding.key
                    stdout = collect(proc)
                    if proc.returncode != 0:
                        answers[key] = "unavailable"
                        if warning is None:
                            warning = f"Warning: notify-send exited with status {proc.returncode}"
                    else:
                        answer = stdout.strip()
                        if answer == "hide":
                            token, hide_warning = run_hide_dialog(
                                finding,
                                max(0.0, deadline - time.monotonic()),
                                self._dialog_runner,
                                dialog=self._dialog,
                            )
                            answers[key] = token
                            if on_hide is not None and token in _HIDE_CHOICES:
                                on_hide(finding, token)
                            if hide_warning is not None and dialog_warning is None:
                                dialog_warning = hide_warning
                        elif answer in ("details", "default"):
                            selected, details_warning = run_details_dialog(
                                findings,
                                max(0.0, deadline - time.monotonic()),
                                self._dialog_runner,
                                dialog=self._dialog,
                            )
                            if details_warning is not None and dialog_warning is None:
                                dialog_warning = details_warning
                            chosen = selected if selected is not None else set()
                            for chosen_key in chosen:
                                answers[chosen_key] = "stop"
                            if key not in chosen:
                                answers[key] = "later"
                            for other, other_proc in (*still, *pending[index + 1 :]):
                                if other.key not in chosen or other.key in skip:
                                    continue
                                # Reap the popup so its button cannot replace this stop.
                                if other_proc.poll() is None:
                                    other_proc.kill()
                                collect(other_proc)
                                skip.add(other.key)
                            still = [item for item in still if item[0].key not in skip]
                        else:
                            answers[key] = answer
                pending = still
                if not pending:
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.2)
            # A popup already copied to `still` is not polled again after the deadline
            # break, so an answer that arrived during a dialog would be discarded.
            for finding, proc in pending:
                key = finding.key
                if proc.poll() is None:
                    proc.kill()
                    collect(proc)
                    answers[key] = "timeout"
                    continue
                stdout = collect(proc)
                if proc.returncode != 0:
                    answers[key] = "unavailable"
                    if warning is None:
                        warning = f"Warning: notify-send exited with status {proc.returncode}"
                else:
                    answer = stdout.strip()
                    # No ask time remains for another Hide or Details dialog.
                    if answer == "hide":
                        answers[key] = "timeout"
                    elif answer in ("details", "default"):
                        answers[key] = "later"
                    else:
                        answers[key] = answer
        except BaseException:
            for _, proc in running:
                if id(proc) not in reaped:
                    _reap_process(proc)
            raise

        if warning is not None:
            print(_escape_unprintable(warning), file=sys.stderr)
        if dialog_warning is not None:
            print(_escape_unprintable(dialog_warning), file=sys.stderr)
        return answers

    def inform(self, summary: str, body: str = "") -> None:
        argv = [*_BASE_ARGV, "--", summary, _glib_markup(body)]
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
        except OSError as exc:
            print(f"Warning: notify-send unavailable: {_escape_unprintable(str(exc))}", file=sys.stderr)
            return
        try:
            proc.communicate(timeout=_INFORM_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            try:
                exc = _reap_process(proc, force_kill=True)
            except BaseException:
                _reap_process(proc, force_kill=True)
                raise
            if exc is not None:
                print(
                    f"Warning: failed to reap notify-send: {_escape_unprintable(str(exc))}",
                    file=sys.stderr,
                )
                return
        except OSError as exc:
            _reap_process(proc, force_kill=True)
            print(f"Warning: notify-send unavailable: {_escape_unprintable(str(exc))}", file=sys.stderr)
            return
        except BaseException:
            _reap_process(proc, force_kill=True)
            raise
        if proc.returncode != 0:
            print(
                f"Warning: notify-send exited with status {proc.returncode}",
                file=sys.stderr,
            )
