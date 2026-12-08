# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that relative links and heading anchors in the Markdown docs resolve.

Only repository files are read; links with a URL scheme are skipped, so no
network access ever happens.
"""
from __future__ import annotations

import argparse
import ast
import re
import tempfile
import textwrap
import unittest
from dataclasses import fields
from pathlib import Path
from urllib.parse import unquote

from ramcleaner import config, detect
from ramcleaner.cli import _build_parser
from ramcleaner.config import Config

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
            "(`cannot save hide: ...; not hidden`)",
            "could not save the entry (`cannot save hide:`)",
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

    def test_documented_reasons_match_actions_source(self) -> None:
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        source = (REPO_ROOT / "ramcleaner" / "actions.py").read_text(encoding="utf-8")
        skip_reasons, error_reasons = _stop_reasons_in_source(ast.parse(source))
        self.assertEqual(
            _documented_reasons(reference, "Each pid in `Skipped:`"), skip_reasons
        )
        self.assertEqual(
            _documented_reasons(reference, "Each pid in `Errors:`"), error_reasons
        )
        self.assertEqual((len(skip_reasons), len(error_reasons)), (13, 6))

    def test_extractor_rejects_unreadable_reason(self) -> None:
        # The constant lets the walk finish, so an extractor that skips the
        # reason returns normally instead of failing on a missing name.
        header = "_PROTECTION_UNVERIFIED = 'protection unverified'\n"
        for body in (
            "def f():\n    skipped.append((1, f'{x} state'))\n",
            "def f():\n    why = 'moved'\n    skipped.append((1, why))\n",
            "def check_target():\n    return f'{x} moved', ()\n",
            "def f():\n    reason = describe(x)\n",
            "def f():\n    skipped.extend([(p, why) for p in ps])\n",
        ):
            with self.subTest(body=body), self.assertRaises(AssertionError):
                _stop_reasons_in_source(ast.parse(header + body))


def _documented_reasons(reference: str, intro: str) -> set[str]:
    """Return the `- `<reason>`: ` bullets of the list that follows intro."""
    reasons: set[str] = set()
    for line in reference[reference.index(intro):].splitlines()[1:]:
        if not line.strip():
            if reasons:
                break
            continue
        if not line.startswith("- "):
            break
        match = re.match(r"- `([^`]+)`: ", line)
        # A malformed bullet stays whole so the comparison shows it.
        reasons.add(match.group(1) if match else line)
    return reasons


def _stop_reasons_in_source(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Collect the Skipped: and Errors: reason texts actions.py can produce.

    An f-string reason becomes its leading text followed by `<error>`, the
    placeholder the reference uses for the formatted part.
    """
    constants = {
        node.targets[0].id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }

    def texts(node: ast.expr | None) -> set[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {node.value}
        if isinstance(node, ast.Name) and node.id in constants:
            return {constants[node.id]}
        if isinstance(node, ast.IfExp):
            return texts(node.body) | texts(node.orelse)
        if isinstance(node, ast.JoinedStr) and node.values:
            head = node.values[0]
            if isinstance(head, ast.Constant) and isinstance(head.value, str):
                return {f"{head.value}<error>"}
        return set()

    # Names whose values are collected elsewhere: the reason/skip_reason
    # assignments below and the _pid_namespace_error returns.
    collected_names = {"reason", "skip_reason", "namespace_error"}

    def unreadable(node: ast.expr | None) -> AssertionError:
        shown = "<missing>" if node is None else ast.unparse(node)
        return AssertionError(f"cannot read stop reason: {shown}")

    def reason_texts(node: ast.expr | None, *, allow_none: bool = False) -> set[str]:
        """Return the texts of one reason, failing on any it cannot read."""
        if isinstance(node, ast.Name) and node.id in collected_names:
            return set()
        if allow_none and isinstance(node, ast.Constant) and node.value is None:
            return set()
        if isinstance(node, ast.IfExp):
            return reason_texts(node.body, allow_none=allow_none) | reason_texts(
                node.orelse, allow_none=allow_none
            )
        found_texts = texts(node)
        if not found_texts:
            raise unreadable(node)
        return found_texts

    def pair_reason(node: ast.expr) -> set[str]:
        if isinstance(node, ast.Tuple) and len(node.elts) == 2:
            return reason_texts(node.elts[1])
        raise unreadable(node)

    def generated_pairs(node: ast.expr) -> set[str]:
        if isinstance(node, ast.Name) and node.id in found:
            return set()
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ("tuple", "list")
            and len(node.args) == 1
            and not node.keywords
        ):
            return generated_pairs(node.args[0])
        if isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
            return pair_reason(node.elt)
        if isinstance(node, (ast.List, ast.Tuple)):
            return set().union(*(pair_reason(element) for element in node.elts))
        raise unreadable(node)

    # StopResult's positional fields 4 and 5 are skipped and errors.
    positional_fields = {4: "skipped", 5: "errors"}
    found: dict[str, set[str]] = {"skipped": set(), "errors": set()}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in found
                and node.args
            ):
                if func.attr == "append":
                    found[func.value.id] |= pair_reason(node.args[0])
                elif func.attr == "extend":
                    found[func.value.id] |= generated_pairs(node.args[0])
            if isinstance(func, ast.Name) and func.id == "StopResult":
                for index, arg in enumerate(node.args):
                    if index in positional_fields:
                        found[positional_fields[index]] |= generated_pairs(arg)
                for keyword in node.keywords:
                    if keyword.arg in found:
                        found[keyword.arg] |= generated_pairs(keyword.value)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if node.value is not None and any(
                isinstance(target, ast.Name) and target.id in ("reason", "skip_reason")
                for target in targets
            ):
                found["skipped"] |= reason_texts(node.value, allow_none=True)
        elif isinstance(node, ast.FunctionDef) and node.name == "check_target":
            for inner in ast.walk(node):
                if isinstance(inner, ast.Return):
                    if not (isinstance(inner.value, ast.Tuple) and inner.value.elts):
                        raise unreadable(inner.value)
                    found["skipped"] |= reason_texts(inner.value.elts[0], allow_none=True)
        elif isinstance(node, ast.FunctionDef) and node.name == "_pid_namespace_error":
            for inner in ast.walk(node):
                if isinstance(inner, ast.Return):
                    found["errors"] |= texts(inner.value)
    found["skipped"].add(constants["_PROTECTION_UNVERIFIED"])
    return found["skipped"], found["errors"]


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

    def test_key_table_matches_config(self) -> None:
        # The key table is the settings reference: pin its keys, defaults and bounds to Config.
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        section = guide.split("\n## Configuration keys\n", 1)[1].split("\n## ", 1)[0]
        row_re = re.compile(r"^\| `(\w+)` \| ([^|]+) \| ([^|]+) \|")
        rows: dict[str, tuple[str, str]] = {}
        for line in section.splitlines():
            match = row_re.match(line)
            if match:
                self.assertNotIn(match[1], rows, f"duplicate row for {match[1]}")
                rows[match[1]] = (match[2].strip(), match[3].strip())
        defaults = {f.name: f.default for f in fields(Config)}
        self.assertEqual(set(rows), set(defaults))
        for key, value in defaults.items():
            if isinstance(value, bool):
                expected = "`true`" if value else "`false`"
            elif isinstance(value, int):
                expected = f"`{value}`"
            elif isinstance(value, str):
                expected = f'`"{value}"`'
            else:
                self.assertEqual(value, (), f"unexpected default type for {key}")
                expected = "`[]`"
            with self.subTest(key=key):
                self.assertEqual(rows[key][1], expected)
        for key, lo in config._INT_MINIMUMS.items():
            hi = config._INT_MAXIMUMS.get(key)
            bound = f"({lo}\N{EN DASH}{hi:,})" if hi is not None else f"(`>= {lo}`)"
            with self.subTest(bound=key):
                self.assertIn(bound, rows[key][0])

    def test_toml_examples_load(self) -> None:
        # Users paste these examples into config.toml; a broken one makes every command exit 2.
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        blocks: list[tuple[str, str]] = []
        section = ""
        fence: str | None = None
        body: list[str] | None = None
        for line in guide.splitlines():
            match = _FENCE_RE.match(line)
            if fence is None:
                if match:
                    fence = match.group(1)
                    info = line.strip()[len(fence) :].strip()
                    body = [] if info == "toml" else None
                elif line.startswith("## "):
                    section = line[3:].strip()
            elif (
                match
                and match.group(1)[0] == fence[0]
                and len(match.group(1)) >= len(fence)
                and not line.strip()[len(match.group(1)) :].strip()
            ):
                if body is not None:
                    blocks.append((section, textwrap.dedent("\n".join(body)) + "\n"))
                fence = None
            elif body is not None:
                body.append(line)
        self.assertEqual(len(blocks), 6, "expected six ```toml blocks")
        loaded: list[tuple[str, Config]] = []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            for index, (heading, text) in enumerate(blocks):
                path.write_text(text, encoding="utf-8")
                with self.subTest(block=index, section=heading):
                    loaded.append((heading, config.load_config(path)))
        self.assertEqual(len(loaded), 6, "every ```toml block must load")
        formats = [cfg.stop_rules for heading, cfg in loaded if heading == "`stop_rules` formats"]
        self.assertEqual(len(formats), 3, "expected three stop_rules format blocks")
        self.assertTrue(formats[0], "the stop_rules format examples must define a rule")
        for rules in formats[1:]:
            self.assertEqual(rules, formats[0])
        codex = [cfg for heading, cfg in loaded if heading.startswith("Example: stopping the Codex")]
        self.assertEqual(len(codex), 1, "expected one Codex example block")
        self.assertEqual(codex[0].stop_rules, formats[0])
        ((pattern, _command),) = codex[0].stop_rules
        self.assertRegex("bun /home/u/.codex/plugins/cache/context-mode/1.0/start.mjs", pattern)
        self.assertNotRegex("bun /home/u/.claude/plugins/cache/context-mode/1.0/start.mjs", pattern)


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

    def test_no_wait_is_documented_for_every_writer(self) -> None:
        # cli.py passes on_wait=None with --no-wait, so a busy lock raises WatchLockBusy.
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        refusal = "`another watch is running` to `stderr` and exits `1` at once"
        for lead in ("- With `--clear`,", "- With `--clear-key KEY`,", "- With `--hide-key KEY`,"):
            with self.subTest(lead=lead):
                bullets = [line for line in reference.splitlines() if line.startswith(lead)]
                self.assertEqual(len(bullets), 1, f"expected one {lead!r} bullet")
                self.assertIn("`--no-wait`", bullets[0])
                self.assertIn(refusal, bullets[0])
        self.assertIn("--until-reboot] [--no-wait]", reference)
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("--hours 6 --no-wait", readme)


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


class ProtectedDocsTest(unittest.TestCase):
    def test_protected_comm_lists_match_detect(self) -> None:
        # Each doc restates detect._PROTECTED_COMMS by hand; pin every copy to the code.
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        guide = (REPO_ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
        design = (REPO_ROOT / "docs" / "design.md").read_text(encoding="utf-8")
        design_paragraphs = [
            " ".join(block.split())
            for block in re.split(r"\n\s*\n", design)
            if "`dbus-broker-lau`)" in block
        ]
        sources = {
            "README.md": (
                [line for line in readme.splitlines() if line.startswith("- Before sending any signal")],
                "systemd",
            ),
            "docs/configuration.md": (
                [line for line in guide.splitlines() if line.startswith("| `protected` |")],
                "systemd",
            ),
            # design.md names the systemd manager in prose and backticks the list from kwin_wayland.
            "docs/design.md": (design_paragraphs, "kwin_wayland"),
        }
        for name, (blocks, first) in sources.items():
            with self.subTest(file=name):
                self.assertEqual(len(blocks), 1, f"expected one protected list in {name}")
                tokens = re.findall(r"`([^`]+)`", blocks[0])
                self.assertIn(first, tokens)
                self.assertIn("dbus-broker-lau", tokens)
                listed = tokens[tokens.index(first) : tokens.index("dbus-broker-lau") + 1]
                self.assertEqual(len(listed), len(set(listed)), f"duplicate comm in {name}")
                comms = set(listed)
                if first != "systemd":
                    self.assertIn("the user's systemd manager", blocks[0])
                    comms.add("systemd")
                self.assertEqual(comms, set(detect._PROTECTED_COMMS))


class HelpDocsTest(unittest.TestCase):
    def test_help_blocks_list_every_option(self) -> None:
        # Compare option sets rather than argparse's wrapped text, so help wrapping and
        # colour that differ across Python versions do not matter.
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        blocks = re.findall(r"^```text\n(.*?)^```$", reference, re.MULTILINE | re.DOTALL)
        parser = _build_parser()
        parsers = {"": parser}
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                parsers.update(action.choices)
        self.assertGreater(len(parsers), 1, "expected subcommands in the parser")
        for name, subparser in parsers.items():
            with self.subTest(command=name or "(top level)"):
                options = {
                    option
                    for action in subparser._actions
                    if action.help is not argparse.SUPPRESS
                    for option in action.option_strings
                }
                lead = f"usage: ramcleaner {name} " if name else "usage: ramcleaner ["
                matches = [block for block in blocks if block.startswith(lead)]
                self.assertEqual(len(matches), 1, f"expected one help block starting {lead!r}")
                block = matches[0]
                for option in sorted(options):
                    self.assertRegex(
                        block,
                        rf"(?<![\w-]){re.escape(option)}(?![\w-])",
                        f"{option} missing from the {lead!r} block",
                    )
                usage = block.split("\n\n", 1)[0]
                documented = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", usage))
                self.assertLessEqual(
                    documented, options, f"unknown options in the {lead!r} usage lines"
                )

    def test_help_blocks_list_every_choice_and_option_line(self) -> None:
        # Option names alone also appear in the usage lines, so check each choice set and
        # each option's own line in the section below the usage.
        reference = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        blocks = re.findall(r"^```text\n(.*?)^```$", reference, re.MULTILINE | re.DOTALL)
        parser = _build_parser()
        parsers = {"": parser}
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                parsers.update(action.choices)
        self.assertGreater(len(parsers), 1, "expected subcommands in the parser")
        choice_sets = 0
        for name, subparser in parsers.items():
            with self.subTest(command=name or "(top level)"):
                lead = f"usage: ramcleaner {name} " if name else "usage: ramcleaner ["
                matches = [block for block in blocks if block.startswith(lead)]
                self.assertEqual(len(matches), 1, f"expected one help block starting {lead!r}")
                block = matches[0]
                self.assertIn("\n\n", block, f"no options section in the {lead!r} block")
                body = block.split("\n\n", 1)[1]
                visible = [
                    action for action in subparser._actions if action.help is not argparse.SUPPRESS
                ]
                for action in visible:
                    if action.choices:
                        choice_sets += 1
                        listed = "{" + ",".join(action.choices) + "}"
                        self.assertIn(listed, block, f"{listed} missing from the {lead!r} block")
                    for option in action.option_strings:
                        self.assertRegex(
                            body,
                            re.compile(
                                rf"^  (?:-\w, )?{re.escape(option)}(?![\w-])", re.MULTILINE
                            ),
                            f"no {option} line in the {lead!r} options section",
                        )
        # --sort, --rule in report/clean/watch, the subcommand list and completion's shell.
        self.assertEqual(choice_sets, 6, "expected six choice sets in the parser")


class ChangelogDocsTest(unittest.TestCase):
    def test_unreleased_quotes_current_messages(self) -> None:
        # The [Unreleased] section becomes the release notes, so its quotes must match
        # what the code prints today (watch.py stop summary, cli.py check output).
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("## [Unreleased]")
        end = text.find("\n## [", start + 1)
        section = text[start:] if end == -1 else text[start:end]
        for current in (
            "At scan time, readings for stopped processes summed to",
            "runtime is over 10 min past the notification budget set by ask_timeout_minutes",
            "no usable watch scans from this boot in the last",
        ):
            with self.subTest(current=current):
                self.assertIn(current, section)
        for superseded in (
            "Released about",
            "longer than ask_timeout_minutes allows",
            "no watch scans recorded yet",
        ):
            with self.subTest(superseded=superseded):
                self.assertNotIn(superseded, section)

    def test_unreleased_names_reasons_and_statuses_added_since_v0_3_2(self) -> None:
        # Upgraders meet these reasons and statuses first in the release notes.
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("## [Unreleased]")
        end = text.find("\n## [", start + 1)
        section = text[start:] if end == -1 else text[start:end]
        source = (REPO_ROOT / "ramcleaner" / "actions.py").read_text(encoding="utf-8")
        skip_reasons, error_reasons = _stop_reasons_in_source(ast.parse(source))
        # The reasons v0.3.2's actions.py could already produce.
        released = {
            "gone",
            "not permitted",
            "pid reused",
            "protected",
            "not in scan",
            "pidfd unavailable: <error>",
        }
        added = (skip_reasons | error_reasons) - released
        self.assertTrue(added)
        for reason in sorted(added):
            with self.subTest(reason=reason):
                self.assertIn(f"`{reason}`", section)
        for current in (
            "PIDs: ",
            "(VmRSS: mixed-user cgroup)",
            "invalid --history-file",
        ):
            with self.subTest(current=current):
                self.assertIn(current, section)
        self.assertIn("report --exit-findings` now exits `1`", section)

    def test_unreleased_names_cli_and_config_changes_since_v0_3_2(self) -> None:
        # Upgraders need the new watch option, exit status, XDG fallback and config bounds.
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("## [Unreleased]")
        end = text.find("\n## [", start + 1)
        section = text[start:] if end == -1 else text[start:end]
        self.assertIn("`141`", section)
        self.assertRegex(section, r"[Rr]elative `XDG_CONFIG_HOME` or `XDG_STATE_HOME`")
        for key, maximum in config._INT_MAXIMUMS.items():
            with self.subTest(key=key):
                forms = "|".join(re.escape(form) for form in (str(maximum), f"{maximum:,}"))
                self.assertRegex(section, rf"`(?:{forms})`", f"no upper bound for {key}")
        self.assertRegex(section, r"`ramcleaner watch`[^\n]*`--rule`")

    def test_unreleased_unit_peer_entry_names_the_first_prompt(self) -> None:
        # clean prints the `also in` line before its first prompt (cli.py), so a direct
        # `y` never stops unshown processes; the release notes must say so.
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("## [Unreleased]")
        end = text.find("\n## [", start + 1)
        section = text[start:] if end == -1 else text[start:end]
        entries = [entry for entry in section.split("\n\n") if "also in <unit>" in entry]
        self.assertEqual(len(entries), 1, "expected one unit-peer entry in [Unreleased]")
        self.assertIn("before the first prompt", entries[0])

    def test_unreleased_names_details_display_warning_and_rule_shapes(self) -> None:
        # notify.py warns on a zenity display error, cli.py reports it and an unexpected
        # status as unavailable, and config.py names the accepted stop-rule shapes.
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("## [Unreleased]")
        end = text.find("\n## [", start + 1)
        section = text[start:] if end == -1 else text[start:end]
        for phrase in ("Details stopped nothing", "cannot open the display", "string pairs"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section)
        notify_lines = [
            line for line in section.splitlines() if "Details... (<dialog> unavailable)" in line
        ]
        self.assertEqual(len(notify_lines), 1, "expected one check --notify Details entry")
        for cause in ("cannot open the display", "unexpected status"):
            with self.subTest(cause=cause):
                self.assertIn(cause, notify_lines[0])

    def test_trial_details_unavailable_names_every_cause(self) -> None:
        # check --notify marks Details unavailable for each cause cli.py detects.
        text = (REPO_ROOT / "docs" / "trial.md").read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if "Details... (<dialog> unavailable)" in line]
        self.assertEqual(len(lines), 1, "expected one Details-unavailable line in the trial guide")
        for cause in (
            "failed to start",
            "died from a signal",
            "cannot open the display",
            "unexpected status",
        ):
            with self.subTest(cause=cause):
                self.assertIn(cause, lines[0])


if __name__ == "__main__":
    unittest.main()
