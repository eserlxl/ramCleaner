# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that relative links and heading anchors in the Markdown docs resolve.

Only repository files are read; links with a URL scheme are skipped, so no
network access ever happens.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[1]

# An opening or closing code fence: three or more backticks or tildes.
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
# An ATX heading: one to six '#' characters, then a space or the end of line.
_HEADING_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$")
# An inline link [text](target "optional title"); the text may hold one level
# of nested brackets.
_LINK_RE = re.compile(
    r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]"
    r"\(\s*(<[^>]*>|[^\s)]+)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)"
)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HEADING_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")


def doc_files() -> list[Path]:
    """Return the Markdown files whose links are checked."""
    files = [REPO_ROOT / "README.md", REPO_ROOT / "CHANGELOG.md"]
    files.extend(sorted((REPO_ROOT / "docs").glob("*.md")))
    return files


def strip_fences(text: str) -> list[tuple[int, str]]:
    """Return (line number, line) pairs outside fenced code blocks."""
    kept: list[tuple[int, str]] = []
    fence: str | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        match = _FENCE_RE.match(line)
        if fence is None:
            if match:
                fence = match.group(1)
                continue
            kept.append((number, line))
        elif (
            match
            and match.group(1)[0] == fence[0]
            and len(match.group(1)) >= len(fence)
            and not line.strip()[len(match.group(1)) :].strip()
        ):
            fence = None
    return kept


def slugify(heading: str) -> str:
    """Slug a heading's text with GitHub's anchor rule (without the suffix)."""
    text = _HEADING_LINK_RE.sub(r"\1", heading).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def heading_slugs(text: str) -> set[str]:
    """Return every anchor slug of the headings outside code fences."""
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    for _number, line in strip_fences(text):
        match = _HEADING_RE.match(line)
        if not match:
            continue
        title = re.sub(r"(?:^|[ \t]+)#+$", "", match.group(2) or "")
        base = slugify(title)
        seen = counts.get(base, 0)
        counts[base] = seen + 1
        slugs.add(base if seen == 0 else f"{base}-{seen}")
    return slugs


def extract_links(text: str) -> list[tuple[int, str, str]]:
    """Return (line number, link text, target) for inline links outside fences."""
    links: list[tuple[int, str, str]] = []
    for number, line in strip_fences(text):
        for match in _LINK_RE.finditer(line):
            target = match.group(2)
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            links.append((number, match.group(1), target))
    return links


class SlugTest(unittest.TestCase):
    def test_backticked_heading_keeps_underscores(self) -> None:
        self.assertEqual(slugify("`owner_stop_rules`"), "owner_stop_rules")

    def test_punctuation_is_dropped_and_spaces_become_hyphens(self) -> None:
        self.assertEqual(slugify("`ramcleaner check`"), "ramcleaner-check")
        self.assertEqual(slugify("[0.3.2] - 2026-10-27"), "032---2026-10-27")
        self.assertEqual(
            slugify("2. Idle clones, Hide, then Stop"), "2-idle-clones-hide-then-stop"
        )

    def test_duplicate_headings_get_numbered_suffixes(self) -> None:
        text = "# Usage\n\n## Usage\n\n### Usage\n"
        self.assertEqual(heading_slugs(text), {"usage", "usage-1", "usage-2"})

    def test_closing_hashes_are_not_part_of_the_heading(self) -> None:
        self.assertEqual(heading_slugs("## Install ##\n"), {"install"})

    def test_fenced_hash_line_is_not_a_heading(self) -> None:
        text = (
            "# Real\n\n```toml\n# ~/.config/ramcleaner/config.toml\n```\n\n"
            "~~~sh\n# ~/.bashrc\n~~~\n"
        )
        self.assertEqual(heading_slugs(text), {"real"})

    def test_fenced_link_is_not_extracted(self) -> None:
        text = "[a](a.md)\n```\n[b](b.md)\n```\n"
        self.assertEqual(extract_links(text), [(1, "a", "a.md")])


class DocLinkTest(unittest.TestCase):
    def test_relative_links_and_anchors_resolve(self) -> None:
        slug_cache: dict[Path, set[str]] = {}

        def slugs_of(path: Path) -> set[str]:
            if path not in slug_cache:
                slug_cache[path] = heading_slugs(path.read_text(encoding="utf-8"))
            return slug_cache[path]

        checked = 0
        for doc in doc_files():
            self.assertTrue(doc.is_file(), f"missing doc file {doc}")
            rel_doc = doc.relative_to(REPO_ROOT)
            for number, label, target in extract_links(doc.read_text(encoding="utf-8")):
                if _SCHEME_RE.match(target):
                    continue
                checked += 1
                where = f"{rel_doc}:{number} link [{label}]({target})"
                with self.subTest(link=where):
                    path_part, _, fragment = target.partition("#")
                    if path_part:
                        resolved = (doc.parent / unquote(path_part)).resolve()
                        self.assertTrue(
                            resolved.is_relative_to(REPO_ROOT),
                            f"{where}: target {path_part} is outside the repository",
                        )
                        self.assertTrue(
                            resolved.exists(),
                            f"{where}: missing path {path_part}",
                        )
                    else:
                        resolved = doc
                    if not fragment or resolved.suffix != ".md":
                        continue
                    anchor = unquote(fragment)
                    self.assertIn(
                        anchor,
                        slugs_of(resolved),
                        f"{where}: missing anchor #{anchor} in "
                        f"{resolved.relative_to(REPO_ROOT)}",
                    )
        self.assertGreater(checked, 0, "no relative links found in the docs")


class ExitStatusDocsTest(unittest.TestCase):
    def test_exit_table_names_every_status_path(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("\n## Exit statuses\n")
        end = reference.find("\n## ", start + 1)
        table = reference[start:] if end == -1 else reference[start:end]
        for phrase in (
            "| `141` |",
            "cannot scan processes",
            "invalid --history-file",
            "cannot update ignored.json",
            "cannot save hide",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, table)

        design = " ".join((REPO_ROOT / "docs" / "design.md").read_text(encoding="utf-8").split())
        self.assertNotIn(
            "exits 0 when nothing is approved or every approved stop leaves no survivors, "
            "and 1 if any survivor remains",
            design,
        )

    def test_exit_table_names_check_and_watch_signal_paths(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("\n## Exit statuses\n")
        end = reference.find("\n## ", start + 1)
        table = reference[start:] if end == -1 else reference[start:end]
        for phrase in (
            "| `143` |",
            "test notification failed",
            "cannot open watch.lock",
            "cannot lock watch.lock",
            "rule failed",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, table)

    def test_design_clean_entry_names_exit_two_causes(self) -> None:
        design = (REPO_ROOT / "docs" / "design.md").read_text(encoding="utf-8")
        start = design.index("\n- `ramcleaner clean ")
        end = design.find("\n- `ramcleaner ", start + 1)
        entry = " ".join((design[start:] if end == -1 else design[start:end]).split())
        for phrase in ("root", "conflicts"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, entry)
        self.assertIn("and 0 otherwise", entry)


class ReportDocsTest(unittest.TestCase):
    def test_row_annotations_are_documented(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        # Every suffix _format_row can append to an owner row.
        for suffix in (
            "`<n> in zswap`",
            "`(VmRSS: cgroup memory unreadable)`",
            "`(VmRSS: mixed-user cgroup)`",
            "`(RAM estimate, upper bound includes unmeasured descendants)`",
        ):
            with self.subTest(suffix=suffix):
                self.assertIn(suffix, reference)


class StopSummaryDocsTest(unittest.TestCase):
    def test_every_skip_reason_is_documented(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        # Every reason stop_finding can put into a summary's Skipped: sentence.
        for reason in (
            "gone",
            "not permitted",
            "pid reused",
            "protected",
            "protection unverified",
            "no longer an idle clone",
            "parent cannot reap",
            "no reapable zombie children",
            "growth subsided",
            "rule skipped for unverified member",
            "stop rule changed since preview",
            "alternate scan roots",
            "not in scan",
        ):
            with self.subTest(reason=reason):
                self.assertIn(f"- `{reason}`: ", reference)

    def test_every_error_reason_is_documented(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        self.assertIn("`Errors:`", reference)
        self.assertIn("Any `Errors:` sentence makes `clean` and `watch` exit `1`.", reference)
        # Every reason stop_finding or run_approved_stop can put into an Errors: sentence.
        for reason in (
            "stop lock unavailable: ",
            "/proc is mounted in an ancestor PID namespace",
            "cannot verify /proc PID namespace: ",
            "cannot verify PID namespace from /proc/self/status",
            "pidfd unavailable: ",
            "proc read failed: ",
        ):
            with self.subTest(reason=reason):
                self.assertIn(f"- `{reason}", reference)


class StateDocsTest(unittest.TestCase):
    def test_unreadable_watch_state_outcome_is_documented(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("\n## State files\n")
        end = reference.find("\n## ", start + 1)
        section = reference[start:] if end == -1 else reference[start:end]
        self.assertIn("records no Hide or dismissal", section)

    def test_ignored_state_errors_are_not_warnings(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        start = reference.index("\n## State files\n")
        end = reference.find("\n## ", start + 1)
        section = reference[start:] if end == -1 else reference[start:end]
        self.assertNotRegex(section, r"`ignored` normally print a `Warning:`")
        self.assertIn(
            "The `ignored` listing prints `cannot read ignored <path>: <error>` to `stderr` "
            "and exits `1`",
            section,
        )


class ConfigDocsTest(unittest.TestCase):
    def test_ignore_for_hours_row_names_every_user(self) -> None:
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        rows = [
            line for line in guide.splitlines() if line.startswith("| `ignore_for_hours`")
        ]
        self.assertEqual(len(rows), 1, "expected one ignore_for_hours table row")
        for phrase in ("`h`", "--hide-key", "ignore_for_hours = 0"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, rows[0])

    def test_watch_gates_report_the_status_so_far(self) -> None:
        # watch.py returns exit_code at each gate, which a failed state read or write set to 1.
        status = "exits with the status so far (`0`, or `1` after a failed state read or write)"
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        for key in ("defer_when_idle", "min_memory_pressure", "min_memory_used_percent"):
            with self.subTest(key=key):
                rows = [line for line in guide.splitlines() if line.startswith(f"| `{key}`")]
                self.assertEqual(len(rows), 1, f"expected one {key} table row")
                self.assertNotIn("exits `0`", rows[0])
                self.assertIn(status, rows[0])
        design = " ".join((REPO_ROOT / "docs" / "design.md").read_text(encoding="utf-8").split())
        for message in ("memory pressure", "memory used"):
            with self.subTest(design=message):
                lead = f"`{message} <x>% below <n>%, will ask again` and "
                self.assertNotIn(lead + "exits 0", design)
                self.assertIn(lead + status, design)


class IgnoredDocsTest(unittest.TestCase):
    def test_hide_key_limits_are_documented(self) -> None:
        # cli.py caps --hours at MAX_HIDE_HOURS and calls parser.error on a bad config.toml.
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        bullets = [
            line for line in reference.splitlines() if line.startswith("- With `--hide-key KEY`")
        ]
        self.assertEqual(len(bullets), 1, "expected one --hide-key bullet")
        self.assertIn("at most 876000", bullets[0])
        self.assertIn("an invalid or unreadable `config.toml` is a usage error, exit `2`", bullets[0])
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        paragraphs = [
            line for line in guide.splitlines() if line.startswith("The file is optional")
        ]
        self.assertEqual(len(paragraphs), 1, "expected one config error paragraph")
        self.assertIn("`ignored --hide-key` without `--hours`", paragraphs[0])


class IdleCloneDocsTest(unittest.TestCase):
    def test_grouping_conditions_are_documented(self) -> None:
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        rows = [line for line in guide.splitlines() if line.startswith("| `min_clones`")]
        self.assertEqual(len(rows), 1, "expected one min_clones table row")
        # detect.py keys idle clones on tty_nr and, for a relative script, cwd_id.
        for phrase in ("terminal", "working directory"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, rows[0])
        design = (REPO_ROOT / "docs" / "design.md").read_text(encoding="utf-8")
        self.assertIn("relative script", design)


if __name__ == "__main__":
    unittest.main()
