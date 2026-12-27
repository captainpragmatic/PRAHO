"""The read-only /etc drift explainer shipped to nodes with each run (#777, ADR-0077).

These run the shipped program against a real git repository in a temporary directory that stands in for /etc. It
never writes there and never takes git's index lock; it reports file names and commit subjects only.
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

from django.conf import settings
from django.test import SimpleTestCase

PROGRAM = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-etckeeper-explain.py"
GIT = shutil.which("git") or "git"


def _run(argv: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
    """A fixed test command: git or the shipped program, never input from outside the test."""
    return subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30, **options)  # noqa: S603


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _report(drift: list[str] | None = None, failing: tuple[str, ...] = ()) -> dict[str, Any]:
    controls = dict.fromkeys(
        ("templates", "shell", "gecos", "cgi", "htaccess", "php_pool", "files", "logs", "suid", "kernel"), "pass"
    )
    controls.update(dict.fromkeys(("update_safety", "dispatcher"), "pass"))
    controls.update(dict.fromkeys(failing, "fail"))
    return {
        "schema": 1,
        "controls": controls,
        "accounts": {"checked": 3, "drift": drift or [], "dirty": 0, "failed": 0},
    }


class Node:
    """A temporary /etc repository and the PRAHO etckeeper journal."""

    def __init__(self, root: Path) -> None:
        self.etc = root / "etc"
        self.etc.mkdir()
        self.journal = root / "journal"
        self.git("init", "-q")
        self.git("config", "user.email", "root@node.test")
        self.git("config", "user.name", "root")
        self.write("hostname", "node\n")
        self.commit("Initial commit")
        self.env = {
            **os.environ,
            "PRAHO_EXPLAIN_ETC": str(self.etc),
            "PRAHO_EXPLAIN_JOURNAL": str(self.journal),
        }

    def git(self, *arguments: str) -> str:
        result = _run([GIT, "-C", str(self.etc), *arguments])
        assert result.returncode == 0, result.stderr
        return result.stdout

    def write(self, path: str, content: str) -> None:
        target = self.etc / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def commit(self, subject: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", subject)
        return self.head()

    def head(self) -> str:
        return self.git("rev-parse", "HEAD").strip()

    def journal_lines(self, *lines: str) -> None:
        self.journal.write_text("".join(f"{line}\n" for line in lines))

    def explain(self, *arguments: str, tenant: str | None = None) -> subprocess.CompletedProcess[str]:
        argv = [sys.executable, str(PROGRAM), "explain", *arguments]
        if tenant is not None:
            argv += ["--tenant-b64", _b64(tenant)]
        return _run(argv, env=self.env)

    def result(self, *arguments: str, tenant: str | None = None) -> dict[str, Any]:
        completed = self.explain(*arguments, tenant=tenant)
        assert completed.returncode == 0, completed.stderr
        return json.loads(completed.stdout)


def _paths(result: dict[str, Any]) -> list[str]:
    return [entry["path"] for entry in result["files"]]


def _subjects(result: dict[str, Any], path: str) -> list[str]:
    entry = next(entry for entry in result["files"] if entry["path"] == path)
    return [commit["subject"] for commit in entry["commits"]]


class ExplainerTests(SimpleTestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.node = Node(self.root)

    # Boundaries

    def test_a_clean_review_head_that_is_an_ancestor_is_the_boundary(self) -> None:
        self.node.write("before.conf", "1\n")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("after.conf", "1\n")
        self.node.commit("daily autocommit")
        result = self.node.result("--since-head", clean)
        self.assertEqual(result["boundary"]["kind"], "review")
        self.assertEqual(result["boundary"]["head"], clean)
        self.assertFalse(result["boundary"]["approximate"])
        self.assertEqual(_paths(result), ["after.conf"])

    def test_a_review_head_that_is_not_an_ancestor_falls_back_to_the_journal(self) -> None:
        harden = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.journal_lines(f"2026-12-20T10:00:00Z after virtualmin_harden.yml run1 head={harden} result=committed")
        self.node.write("later.conf", "1\n")
        self.node.commit("daily autocommit")
        result = self.node.result("--since-head", "0" * 40, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["kind"], "journal")
        self.assertEqual(result["boundary"]["head"], harden)
        self.assertTrue(result["boundary"]["approximate"])
        self.assertEqual(_paths(result), ["later.conf"])

    def test_the_journal_boundary_is_the_last_completed_run_and_a_deferred_run_ends_where_it_was_closed(self) -> None:
        first = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("a.conf", "1\n")
        closed = self.node.commit("daily autocommit")
        self.node.write("b.conf", "1\n")
        self.node.commit("daily autocommit")
        self.node.journal_lines(
            f"2026-12-20T10:00:00Z after virtualmin_harden.yml run1 head={first} result=committed",
            f"2026-12-21T10:00:00Z after virtualmin_harden.yml run2 head={first} result=deferred",
            f"2026-12-21T10:05:00Z closed virtualmin_harden.yml run2 head={closed} result=deferred-closed",
            # An error and another playbook's run are not this playbook's completed runs.
            f"2026-12-22T10:00:00Z after virtualmin_harden.yml run3 head={self.node.head()} result=error",
            f"2026-12-22T11:00:00Z after virtualmin_quota.yml run4 head={self.node.head()} result=committed",
        )
        result = self.node.result("--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["head"], closed)
        self.assertEqual(_paths(result), ["b.conf"])

    def test_a_journal_line_whose_time_is_not_the_helpers_format_is_never_a_boundary(self) -> None:
        harden = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.journal_lines(f"{'9' * 1024} after virtualmin_harden.yml run1 head={harden} result=committed")
        result = self.node.result("--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["kind"], "none")
        line = self.node.explain("--journal-playbook", "virtualmin_harden.yml", "--format", "text").stdout.strip()
        self.assertLessEqual(len(line), 1024)

    def test_a_subject_carrying_the_record_separator_keeps_its_commits_files(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("split.conf", "1\n")
        self.node.commit("before\x1eafter")
        self.node.write("next.conf", "1\n")
        self.node.commit("daily autocommit")
        result = self.node.result("--since-head", clean)
        self.assertEqual(_subjects(result, "split.conf"), ["before?after"])
        self.assertEqual(sorted(_paths(result)), ["next.conf", "split.conf"])

    def test_a_subject_carrying_a_whole_record_header_keeps_its_commit_and_files(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("split.conf", "1\n")
        crafted = self.node.commit("before\x1e" + "0" * 40 + "\x1f1700000000\x1fforged")
        result = self.node.result("--since-head", clean)
        (entry,) = result["files"]
        self.assertEqual(entry["path"], "split.conf")
        self.assertEqual([commit["sha"] for commit in entry["commits"]], [crafted[:12]])

    def test_a_file_name_shaped_like_a_record_header_never_takes_the_next_files_from_their_commit(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        # Two control-character names sort first, so the header-shaped one follows a NUL in git's name list.
        self.node.write("\x1e", "x\n")
        self.node.write("\x1e" + "0" * 40 + "\x1f1700000000\x1fforged", "x\n")
        self.node.write("zz.conf", "1\n")
        real = self.node.commit("daily autocommit")
        result = self.node.result("--since-head", clean)
        self.assertEqual(_paths(result), ["zz.conf"])
        self.assertEqual([commit["sha"] for commit in result["files"][0]["commits"]], [real[:12]])
        self.assertEqual(result["omitted"], 2)

    def _hardening_run(self, run: str, managed: str) -> tuple[str, str]:
        """A hardening run as the recording helper journals it: its before-commit, then its own changes."""
        before = self.node.commit(f"praho: before virtualmin_harden.yml {run}")
        self.node.write(managed, f"{run}\n")
        after = self.node.commit(f"praho: virtualmin_harden.yml {run}")
        return before, after

    def test_a_later_hardening_runs_own_commits_are_left_out_but_the_edit_it_captured_is_not(self) -> None:
        self._accounts_123()
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        # A hand edit after the clean observation, captured by the next run's before-step and left alone by the run.
        self.node.write("php/8.2/fpm/pool.d/123.conf", "[123]\nhand edit\n")
        before, after = self._hardening_run("run2", "apache2/conf-available/praho-home-symlinks.conf")
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={before} result=committed",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        tenant = json.dumps(_report(["123:php_pool"], ("php_pool",)))
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml", tenant=tenant)
        self.assertEqual(result["boundary"]["kind"], "review")
        self.assertEqual(result["boundary"]["head"], clean)
        self.assertEqual(result["files"][0]["path"], "php/8.2/fpm/pool.d/123.conf")
        self.assertEqual(_subjects(result, "php/8.2/fpm/pool.d/123.conf"), ["praho: before virtualmin_harden.yml run2"])
        # The run's own change is not drift.
        self.assertNotIn("apache2/conf-available/praho-home-symlinks.conf", _paths(result))

    def test_a_later_hardening_run_that_changed_nothing_never_brings_back_an_earlier_runs_own_changes(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("managed.conf", "run2\n")
        run2 = self.node.commit("praho: virtualmin_harden.yml run2")
        self.node.write("later.conf", "hand edit\n")
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={run2} result=committed",
            # A repeat run with nothing to change: both its steps are clean, so it has no commit of its own.
            f"2026-12-25T11:59:00Z before virtualmin_harden.yml run3 head={run2} result=clean",
            f"2026-12-25T12:00:00Z after virtualmin_harden.yml run3 head={run2} result=clean",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["kind"], "review")
        self.assertEqual(_paths(result), ["later.conf"])

    def test_every_hardening_run_after_the_clean_observation_has_its_own_commit_left_out(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("first.conf", "run2\n")
        run2 = self.node.commit("praho: virtualmin_harden.yml run2")
        self.node.write("hand.conf", "edited\n")
        before3 = self.node.commit("praho: before virtualmin_harden.yml run3")
        self.node.write("second.conf", "run3\n")
        run3 = self.node.commit("praho: virtualmin_harden.yml run3")
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={run2} result=committed",
            f"2026-12-25T11:59:00Z before virtualmin_harden.yml run3 head={before3} result=committed",
            f"2026-12-25T12:00:00Z after virtualmin_harden.yml run3 head={run3} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        # Both runs' own changes are left out; the hand edit run3's before-step captured stays.
        self.assertEqual(_paths(result), ["hand.conf"])
        self.assertEqual(_subjects(result, "hand.conf"), ["praho: before virtualmin_harden.yml run3"])

    def test_a_run_rolled_back_before_a_later_clean_run_leaves_nothing_behind(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("managed.conf", "run2\n")
        run2 = self.node.commit("praho: virtualmin_harden.yml run2")
        # The operator rolled the history back to the clean observation; the next run found nothing to change.
        self.node.git("reset", "-q", "--hard", clean)
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={run2} result=committed",
            f"2026-12-25T11:59:00Z before virtualmin_harden.yml run3 head={clean} result=clean",
            f"2026-12-25T12:00:00Z after virtualmin_harden.yml run3 head={clean} result=clean",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["kind"], "review")
        self.assertEqual(_paths(result), [])

    def test_an_earlier_run_whose_span_overlaps_a_later_runs_span_keeps_its_own_commit_listed(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("first.conf", "run2\n")
        run2 = self.node.commit("praho: virtualmin_harden.yml run2")
        self.node.write("second.conf", "run3\n")
        run3 = self.node.commit("praho: virtualmin_harden.yml run3")
        # run3 opened before run2 closed: its span holds run2's, so only run3's own commit can be left out.
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T09:59:30Z before virtualmin_harden.yml run3 head={clean} result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={run2} result=committed",
            f"2026-12-25T10:01:00Z after virtualmin_harden.yml run3 head={run3} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(_paths(result), ["first.conf"])
        self.assertEqual(_subjects(result, "first.conf"), ["praho: virtualmin_harden.yml run2"])

    def test_a_commit_inside_a_later_runs_span_that_is_not_the_runs_own_stays_listed(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        # While the run worked, the daily autocommit captured a hand edit.
        self.node.write("hand.conf", "edited\n")
        self.node.commit("daily autocommit")
        self.node.write("managed.conf", "run2\n")
        after = self.node.commit("praho: virtualmin_harden.yml run2")
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertIn("hand.conf", _paths(result))
        self.assertEqual(_subjects(result, "hand.conf"), ["daily autocommit"])
        # Only the run's own commit is left out.
        self.assertNotIn("managed.conf", _paths(result))

    def test_a_run_whose_after_step_raced_hides_nothing(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        # Another writer committed the run's change, and a hand edit, before the run's after-step could.
        self.node.write("managed.conf", "run2\n")
        self.node.write("hand.conf", "edited\n")
        raced = self.node.commit('committing changes in /etc made by "apt-get install curl"')
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={raced} result=raced",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertIn("hand.conf", _paths(result))
        self.assertEqual(_subjects(result, "hand.conf"), ['committing changes in /etc made by "..."'])
        self.assertIn("managed.conf", _paths(result))

    def test_a_run_committed_after_its_before_commit_was_rolled_back_lists_no_rolled_back_file(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("early.conf", "1\n")
        before = self.node.commit("praho: before virtualmin_harden.yml run2")
        # /etc was rolled back past the run's before-commit while it worked; then the run committed its own change.
        self.node.git("reset", "-q", "--hard", clean)
        self.node.write("managed.conf", "run2\n")
        after = self.node.commit("praho: virtualmin_harden.yml run2")
        self.node.journal_lines(
            f"2026-12-25T09:00:00Z before virtualmin_harden.yml run2 head={before} result=committed",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertNotIn("early.conf", _paths(result))
        # No window: nothing is left out, the run's own commit included.
        self.assertEqual(_subjects(result, "managed.conf"), ["praho: virtualmin_harden.yml run2"])

    def test_a_retried_run_whose_last_before_step_was_deferred_hides_nothing(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        # The first attempt's before-step found nothing to commit, and the attempt stopped there.
        self.node.write("hand.conf", "edited\n")
        captured = self.node.commit("daily autocommit")
        # The retry, with the same run id, deferred its before-step to a busy writer, then completed.
        self.node.write("managed.conf", "run2\n")
        after = self.node.commit("praho: virtualmin_harden.yml run2")
        self.node.journal_lines(
            f"2026-12-25T09:00:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={captured} result=deferred",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(_subjects(result, "hand.conf"), ["daily autocommit"])
        self.assertIn("managed.conf", _paths(result))

    def test_a_retried_run_whose_last_before_step_journalled_no_head_hides_nothing(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("hand.conf", "edited\n")
        self.node.commit("daily autocommit")
        self.node.write("managed.conf", "run2\n")
        after = self.node.commit("praho: virtualmin_harden.yml run2")
        # The helper journals head=none when it cannot read HEAD: that step captured nothing anyone can name.
        self.node.journal_lines(
            f"2026-12-25T09:00:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            "2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head=none result=clean",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertIn("hand.conf", _paths(result))
        self.assertEqual(_subjects(result, "hand.conf"), ["daily autocommit"])
        self.assertIn("managed.conf", _paths(result))

    def test_a_run_the_roles_bootstrap_opened_hides_nothing(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("hand.conf", "edited\n")
        self.node.commit("daily autocommit")
        self.node.write("managed.conf", "run2\n")
        bootstrap = self.node.commit("praho: virtualmin_harden.yml run2 (before etckeeper existed)")
        self.node.write("later.conf", "run2\n")
        after = self.node.commit("praho: virtualmin_harden.yml run2")
        # A first attempt journalled a captured before-step; the retry was opened by the role's bootstrap instead.
        # Its commit holds whatever /etc held when etckeeper arrived, so it is no before-step's capture either.
        self.node.journal_lines(
            f"2026-12-25T09:00:00Z before virtualmin_harden.yml run2 head={clean} result=clean",
            f"2026-12-25T09:59:00Z bootstrap virtualmin_harden.yml run2 head={bootstrap} result=committed",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertIn("hand.conf", _paths(result))
        self.assertEqual(_subjects(result, "hand.conf"), ["daily autocommit"])
        self.assertIn("later.conf", _paths(result))
        self.assertEqual(_subjects(result, "later.conf"), ["praho: virtualmin_harden.yml run2"])

    def test_a_run_closed_after_its_before_commit_was_rolled_back_hides_nothing(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("early.conf", "1\n")
        before = self.node.commit("praho: before virtualmin_harden.yml run2")
        # The run deferred its after-step, then /etc was rolled back past its before-commit. A hand edit made after
        # that is captured by another run's before-step, whose commit closes the deferred run.
        self.node.git("reset", "-q", "--hard", clean)
        self.node.write("hand.conf", "edited\n")
        closer = self.node.commit("praho: before virtualmin.yml run3")
        self.node.journal_lines(
            f"2026-12-25T09:00:00Z before virtualmin_harden.yml run2 head={before} result=committed",
            f"2026-12-25T09:01:00Z after virtualmin_harden.yml run2 head={before} result=deferred",
            f"2026-12-25T10:00:00Z closed virtualmin_harden.yml run2 head={closer} result=deferred-closed",
            f"2026-12-25T10:00:00Z before virtualmin.yml run3 head={closer} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["head"], clean)
        self.assertIn("hand.conf", _paths(result))
        self.assertEqual(_subjects(result, "hand.conf"), ["praho: before virtualmin.yml run3"])
        # The rolled-back before-commit is no longer in /etc's history.
        self.assertNotIn("early.conf", _paths(result))

    def test_a_merge_after_a_later_run_still_shows_the_file_it_removed(self) -> None:
        base = self.node.commit("praho: virtualmin_harden.yml run0")
        self.node.git("checkout", "-q", "-b", "side")
        self.node.write("added.conf", "1\n")
        clean = self.node.commit("added on the side")
        before, after = self._hardening_run("run2", "added.conf")
        self.node.journal_lines(
            f"2026-12-25T09:59:00Z before virtualmin_harden.yml run2 head={before} result=committed",
            f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed",
        )
        self.node.git("checkout", "-q", "-")
        self.node.git("merge", "-q", "--no-ff", "--no-commit", "side")
        self.node.git("rm", "-q", "-f", "added.conf")
        self.node.git("commit", "-q", "-m", "merge side without it")
        self.assertEqual(self.node.git("diff", "--name-only", base, "HEAD"), "")
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertIn("added.conf", _paths(result))

    def test_a_run_whose_before_step_is_not_journalled_hides_nothing(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        _before, after = self._hardening_run("run2", "managed.conf")
        self.node.journal_lines(f"2026-12-25T10:00:00Z after virtualmin_harden.yml run2 head={after} result=committed")
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["kind"], "review")
        self.assertEqual(_subjects(result, "managed.conf"), ["praho: virtualmin_harden.yml run2"])

    def test_a_run_older_than_the_clean_observation_changes_nothing(self) -> None:
        before, after = self._hardening_run("run0", "managed.conf")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("later.conf", "1\n")
        self.node.journal_lines(
            f"2026-12-20T09:59:00Z before virtualmin_harden.yml run0 head={before} result=committed",
            f"2026-12-20T10:00:00Z after virtualmin_harden.yml run0 head={after} result=committed",
        )
        result = self.node.result("--since-head", clean, "--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["head"], clean)
        self.assertEqual(_paths(result), ["later.conf"])

    def test_only_the_last_five_completed_journal_runs_are_tried_as_the_boundary(self) -> None:
        oldest = self.node.commit("praho: virtualmin_harden.yml run0")
        self.node.write("a.conf", "1\n")
        self.node.commit("daily autocommit")
        # A re-initialised history leaves the journal naming commits that are no longer there.
        stale = [f"2026-12-2{index}T10:00:00Z after virtualmin_harden.yml run{index + 1} head={index:040x} result=committed"
                 for index in range(5)]
        self.node.journal_lines(
            f"2026-12-19T10:00:00Z after virtualmin_harden.yml run0 head={oldest} result=committed", *stale
        )
        result = self.node.result("--journal-playbook", "virtualmin_harden.yml")
        self.assertEqual(result["boundary"]["kind"], "none")
        self.node.journal_lines(*stale[:4], f"2026-12-25T10:00:00Z after virtualmin_harden.yml run9 head={oldest} result=committed")
        self.assertEqual(self.node.result("--journal-playbook", "virtualmin_harden.yml")["boundary"]["head"], oldest)

    def test_without_any_boundary_the_last_twenty_commits_are_read(self) -> None:
        for index in range(25):
            self.node.write(f"f{index:02d}.conf", "1\n")
            self.node.commit(f"daily autocommit {index}")
        result = self.node.result()
        self.assertEqual(result["boundary"]["kind"], "none")
        self.assertIsNone(result["boundary"]["head"])
        self.assertEqual(result["touched_total"], 20)

    # What is listed

    def test_a_file_changed_and_changed_back_is_listed_with_both_commits(self) -> None:
        self.node.write("apache2/conf-available/praho-home-symlinks.conf", "guard\n")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("apache2/conf-available/praho-home-symlinks.conf", "guard\n# local edit\n")
        self.node.commit("praho: before virtualmin_harden.yml run2")
        self.node.write("apache2/conf-available/praho-home-symlinks.conf", "guard\n")
        self.node.commit("praho: virtualmin_harden.yml run2")
        result = self.node.result("--since-head", clean)
        self.assertEqual(
            _subjects(result, "apache2/conf-available/praho-home-symlinks.conf"),
            ["praho: virtualmin_harden.yml run2", "praho: before virtualmin_harden.yml run2"],
        )

    def test_uncommitted_and_untracked_files_are_listed_individually(self) -> None:
        self.node.write("tracked.conf", "1\n")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("tracked.conf", "2\n")
        self.node.write("newdir/one.conf", "1\n")
        self.node.write("newdir/two.conf", "1\n")
        result = self.node.result("--since-head", clean)
        self.assertEqual(sorted(_paths(result)), ["newdir/one.conf", "newdir/two.conf", "tracked.conf"])
        self.assertTrue(all(entry["uncommitted"] and entry["commits"] == [] for entry in result["files"]))

    def test_the_etckeeper_metadata_file_is_never_listed(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write(".etckeeper", "maybe chmod 0600 './shadow'\n")
        self.node.commit("daily autocommit")
        self.node.write(".etckeeper", "maybe chmod 0640 './shadow'\n")
        self.assertEqual(_paths(self.node.result("--since-head", clean)), [])

    def test_at_most_three_commits_are_listed_per_file_newest_first(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        for index in range(5):
            self.node.write("busy.conf", f"{index}\n")
            self.node.commit(f"change {index}")
        self.assertEqual(
            _subjects(self.node.result("--since-head", clean), "busy.conf"), ["change 4", "change 3", "change 2"]
        )

    def test_at_most_ten_files_are_listed_and_the_rest_are_counted(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        for index in range(14):
            self.node.write(f"f{index:02d}.conf", "1\n")
        self.node.commit("daily autocommit")
        result = self.node.result("--since-head", clean)
        self.assertEqual(len(result["files"]), 10)
        self.assertEqual(result["omitted"], 4)
        self.assertEqual(result["touched_total"], 14)

    # Ranking

    def _accounts_123(self) -> None:
        self.node.write("webmin/virtual-server/domains/123", "id=123\ndom=drifted.example\n")

    def _accounts(self) -> None:
        self.node.write("webmin/virtual-server/domains/12", "id=12\ndom=owner.example\nuser=owner\n")
        self.node.write("webmin/virtual-server/domains/13", "id=13\ndom=sub.example\nparent=12\n")
        self.node.write("webmin/virtual-server/domains/77", "id=77\ndom=other.example\n")

    def test_a_drifted_accounts_files_rank_first_including_its_sub_server(self) -> None:
        self._accounts()
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("php/8.2/fpm/pool.d/13.conf", "[13]\nhand edit\n")
        self.node.write("apache2/sites-available/sub.example.conf", "<VirtualHost>\n")
        self.node.commit("daily autocommit")
        for index in range(15):
            self.node.write(f"noise/n{index:02d}.conf", "1\n")
        self.node.write("php/8.2/fpm/pool.d/77.conf", "[77]\n")
        result = self.node.result("--since-head", clean, tenant=json.dumps(_report(["12:php_pool"], ("php_pool",))))
        first = result["files"][:2]
        self.assertEqual(
            sorted(entry["path"] for entry in first),
            ["apache2/sites-available/sub.example.conf", "php/8.2/fpm/pool.d/13.conf"],
        )
        self.assertTrue(all(entry["account"] == "12" for entry in first))
        self.assertNotIn("php/8.2/fpm/pool.d/77.conf", [entry["path"] for entry in first])

    def test_shell_drift_ranks_the_user_database_first(self) -> None:
        self.node.write("passwd", "root:x:0:0::/root:/bin/bash\n")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("passwd", "root:x:0:0::/root:/bin/bash\nowner:x:1000:1000::/home/owner:/bin/bash\n")
        self.node.commit("daily autocommit")
        for index in range(12):
            self.node.write(f"noise/n{index:02d}.conf", "1\n")
        result = self.node.result("--since-head", clean, tenant=json.dumps(_report(["12:shell"], ("shell",))))
        self.assertEqual(result["files"][0]["path"], "passwd")

    # Inputs

    def test_the_tenant_report_is_read_from_raw_json_a_report_row_or_a_whole_inspection(self) -> None:
        self._accounts()
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("php/8.2/fpm/pool.d/12.conf", "[12]\n")
        for index in range(12):
            self.node.write(f"noise/n{index:02d}.conf", "1\n")
        report = json.dumps(_report(["12:php_pool"], ("php_pool",)))
        row = f"PRAHO_TENANT_V1 {report}"
        inspection = json.dumps({"schema": 1, "services": ["sshd active", row]})
        for tenant in (report, row, inspection):
            with self.subTest(tenant=tenant[:20]):
                result = self.node.result("--since-head", clean, tenant=tenant)
                self.assertEqual(result["files"][0]["path"], "php/8.2/fpm/pool.d/12.conf")

    def test_absent_or_malformed_input_is_no_report_and_never_a_failure(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("x.conf", "1\n")
        for raw in ("", "not json", "[1, 2]", '{"services": "nope"}', "PRAHO_TENANT_V1 {broken"):
            with self.subTest(raw=raw):
                self.assertEqual(_paths(self.node.result("--since-head", clean, tenant=raw)), ["x.conf"])
        completed = _run(
            [sys.executable, str(PROGRAM), "explain", "--since-head", clean, "--tenant-b64", "%%%not-base64%%%"],
            env=self.node.env,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(_paths(json.loads(completed.stdout)), ["x.conf"])

    # Bounds and redaction

    def test_subjects_are_bounded_printable_and_never_carry_the_apt_command_line(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("a.conf", "1\n")
        self.node.commit('committing changes in /etc made by "apt-get -o Acquire::http::Proxy=http://u:secret@p install x"')
        self.node.write("a.conf", "2\n")
        self.node.commit("x" * 300)
        self.node.write("a.conf", "3\n")
        self.node.commit("tab\there and a bell\a")
        subjects = _subjects(self.node.result("--since-head", clean), "a.conf")
        self.assertEqual(subjects[2], 'committing changes in /etc made by "..."')
        self.assertEqual(len(subjects[1]), 100)
        self.assertTrue(all(32 <= ord(character) < 127 for character in subjects[0]))
        self.assertNotIn("secret", json.dumps(subjects))

    def test_a_path_that_is_not_printable_ascii_is_counted_but_never_listed(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("caf\u00e9.conf", "1\n")
        self.node.write("plain.conf", "1\n")
        self.node.commit("daily autocommit")
        result = self.node.result("--since-head", clean)
        self.assertEqual(_paths(result), ["plain.conf"])
        self.assertEqual(result["omitted"], 1)

    def test_a_file_name_starting_with_a_newline_is_counted_once_and_never_listed_as_another_name(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        # git separates a commit's subject from its file list with one newline; the name keeps its own.
        self.node.write("\npasswd", "1\n")
        self.node.write("plain.conf", "1\n")
        self.node.commit("daily autocommit")
        result = self.node.result("--since-head", clean)
        self.assertEqual(_paths(result), ["plain.conf"])
        self.assertEqual(result["omitted"], 1)

    def test_the_output_never_exceeds_its_bound(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        for index in range(40):
            name = f"{'d' * 60}/{index:02d}{'f' * 80}.conf"
            self.node.write(name, "1\n")
            self.node.commit("s" * 99 + str(index))
        completed = self.node.explain("--since-head", clean)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertLessEqual(len(completed.stdout.encode()), 8192)

    # The observation's stability (P1-10)

    def test_stable_is_true_only_when_the_head_has_not_moved_since_the_observation_started(self) -> None:
        start = self.node.commit("praho: virtualmin_harden.yml run1")
        self.assertTrue(self.node.result("--expect-head", start)["stable"])
        self.node.write("late.conf", "1\n")
        self.node.commit("daily autocommit")
        moved = self.node.result("--expect-head", start)
        self.assertFalse(moved["stable"])
        self.assertEqual(moved["head_start"], start)
        self.assertEqual(moved["head_end"], self.node.head())
        self.assertFalse(self.node.result("--expect-head", "not-a-sha")["stable"])

    def test_head_mode_prints_the_current_head(self) -> None:
        completed = _run([sys.executable, str(PROGRAM), "head"], env=self.node.env)
        self.assertEqual((completed.returncode, completed.stdout.strip()), (0, self.node.head()))

    # Read-only, bounded and safe without a repository

    def test_explaining_writes_nothing_and_never_takes_the_index_lock(self) -> None:
        self.node.write("tracked.conf", "1\n")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("tracked.conf", "2\n")
        index = self.node.etc / ".git/index"
        before = (index.stat().st_mtime_ns, index.read_bytes())
        time.sleep(0.02)
        (self.node.etc / ".git/index.lock").write_text("held by another git\n")
        try:
            result = self.node.result("--since-head", clean)
        finally:
            (self.node.etc / ".git/index.lock").unlink()
        self.assertEqual(_paths(result), ["tracked.conf"])
        self.assertEqual((index.stat().st_mtime_ns, index.read_bytes()), before)

    def test_a_host_without_an_etc_repository_reports_absent(self) -> None:
        shutil.rmtree(self.node.etc / ".git")
        for mode in (["explain"], ["head"]):
            with self.subTest(mode=mode):
                completed = _run([sys.executable, str(PROGRAM), *mode], env=self.node.env)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertIn("absent", completed.stdout)

    def test_the_text_format_is_one_bounded_line_naming_the_files(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        for index in range(12):
            self.node.write(f"{'p' * 90}{index:02d}.conf", "1\n")
        self.node.commit("daily autocommit")
        completed = self.node.explain("--since-head", clean, "--format", "text")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        line = completed.stdout.rstrip("\n")
        self.assertNotIn("\n", line)
        self.assertLessEqual(len(line), 1024)
        self.assertIn("daily autocommit", line)
        self.assertTrue(line.startswith("since the last clean observation"))


class IncompleteHistoryTests(SimpleTestCase):
    """A history that cannot be read in full is reported as unreadable, never as no change; merges are read too."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.node = Node(self.root)

    def test_a_missing_commit_after_the_boundary_is_unreadable_not_empty(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("lost.conf", "1\n")
        lost = self.node.commit("daily autocommit")
        self.node.write("kept.conf", "1\n")
        self.node.commit("daily autocommit")
        (self.node.etc / ".git/objects" / lost[:2] / lost[2:]).unlink()
        self.assertEqual(
            self.node.result("--since-head", clean), {"schema": 1, "absent": False, "error": "unreadable"}
        )

    def test_a_corrupt_index_is_unreadable_not_empty(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("changed.conf", "1\n")
        (self.node.etc / ".git/index").write_bytes(b"garbage")
        self.assertEqual(
            self.node.result("--since-head", clean), {"schema": 1, "absent": False, "error": "unreadable"}
        )
        completed = self.node.explain("--since-head", clean, "--format", "text")
        self.assertEqual(completed.stdout.strip(), "/etc history unavailable (unreadable)")

    def test_a_file_changed_only_by_a_merge_resolution_is_listed_under_the_merge(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.git("checkout", "-q", "-b", "side")
        self.node.write("side.conf", "1\n")
        self.node.commit("side change")
        self.node.git("checkout", "-q", "-")
        self.node.write("main.conf", "1\n")
        self.node.commit("main change")
        self.node.git("merge", "-q", "--no-commit", "side")
        self.node.write("resolution.conf", "1\n")
        self.node.commit("merge side")
        result = self.node.result("--since-head", clean)
        self.assertEqual(_subjects(result, "resolution.conf"), ["merge side"])
        self.assertEqual(_subjects(result, "side.conf"), ["merge side", "side change"])

    def test_a_file_a_merge_removes_since_a_boundary_on_its_second_parent_is_still_listed(self) -> None:
        base = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.git("checkout", "-q", "-b", "side")
        self.node.write("added.conf", "1\n")
        clean = self.node.commit("added on the side")
        self.node.git("checkout", "-q", "-")
        # A true merge (base, clean), never a fast-forward, whose tree is the first parent's again.
        self.node.git("merge", "-q", "--no-ff", "--no-commit", "side")
        self.node.git("rm", "-q", "-f", "added.conf")
        self.node.git("commit", "-q", "-m", "merge side without it")
        self.assertEqual(self.node.git("log", "-1", "--format=%P").split(), [base, clean])
        self.assertEqual(self.node.git("diff", "--name-only", base, "HEAD"), "")
        result = self.node.result("--since-head", clean)
        self.assertEqual(result["boundary"]["kind"], "review")
        self.assertIn("added.conf", _paths(result))
        self.assertEqual(result["touched_total"], len(result["files"]) + result["omitted"])

    def test_the_cut_short_warning_and_the_omitted_count_survive_the_text_bound(self) -> None:
        spec = importlib.util.spec_from_file_location("praho_etckeeper_explain_bound", PROGRAM)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        commits = [{"sha": "a" * 12, "at": "2026-12-20T10:00:00Z", "subject": "s" * 100}] * 3
        files = [{"path": f"{'p' * 150}{index}", "uncommitted": False, "commits": commits} for index in range(10)]
        boundary = {"kind": "review", "head": "a" * 40, "at": "2026-12-20T10:00:00Z"}
        result = {"boundary": boundary, "files": files, "omitted": 7, "touched_total": 17, "truncated": True}
        line = module.text(result, None)
        self.assertLessEqual(len(line), 1024)
        self.assertTrue(line.endswith("history scan stopped early, after 2000 commits"), line[-80:])
        # Only whole entries are shown, and every file left out, by the listing or the text bound, is counted.
        visible = sum(1 for index in range(10) if f"{'p' * 150}{index} (" in line)
        more = re.search(r"; \+(\d+) more", line)
        assert more is not None, line
        remainder = int(more.group(1))
        self.assertGreater(visible, 0)
        self.assertEqual(visible + remainder, 17)
        self.assertNotIn("...", line)

    def test_the_text_never_says_no_change_when_files_were_only_omitted_or_the_scan_was_cut_short(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("caf\u00e9.conf", "1\n")
        self.node.commit("daily autocommit")
        line = self.node.explain("--since-head", clean, "--format", "text").stdout.strip()
        self.assertNotIn("no /etc changes", line)
        self.assertIn("no listable file names; +1 more", line)
        spec = importlib.util.spec_from_file_location("praho_etckeeper_explain_text", PROGRAM)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        boundary = {"kind": "review", "head": "a" * 40, "at": "2026-12-20T10:00:00Z"}
        empty = {"boundary": boundary, "files": [], "omitted": 0, "touched_total": 0, "truncated": False}
        self.assertIn("no /etc changes", module.text(empty, None))
        self.assertIn("history scan stopped early", module.text({**empty, "truncated": True}, None))
        self.assertNotIn("no /etc changes", module.text({**empty, "truncated": True}, None))


class ObservationStabilityTests(SimpleTestCase):
    """P1-10: one head for the whole explanation, and "stable" judged after the explainer's last read."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.node = Node(self.root)
        spec = importlib.util.spec_from_file_location("praho_etckeeper_explain", PROGRAM)
        assert spec is not None and spec.loader is not None
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.module.ETC = self.node.etc
        self.module.JOURNAL = self.node.journal
        self.module._deadline = time.monotonic() + 30

    def _explain(self, since: str, start: str) -> dict[str, Any]:
        arguments = argparse.Namespace(
            expect_head=start, since_head=since, journal_playbook=None, tenant_b64=None, format="json"
        )
        return self.module.explain(arguments)

    def _late_commit(self) -> None:
        self.node.write("late.conf", "1\n")
        self.node.commit("daily autocommit")

    def test_a_commit_after_the_head_is_read_is_neither_listed_nor_judged_stable(self) -> None:
        self.node.write("early.conf", "1\n")
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        self.node.write("early.conf", "2\n")
        start = self.node.commit("praho: virtualmin_harden.yml run2")
        original = self.module.boundary

        def boundary_then_commit(*arguments: Any) -> dict[str, object]:
            edge = original(*arguments)
            self._late_commit()
            return edge

        with patch.object(self.module, "boundary", boundary_then_commit):
            result = self._explain(clean, start)
        self.assertEqual([entry["path"] for entry in result["files"]], ["early.conf"])
        self.assertEqual(result["head_start"], start)
        self.assertEqual(result["head_end"], self.node.head())
        self.assertFalse(result["stable"])

    def test_a_commit_during_the_last_read_is_caught_by_the_closing_head(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        start = self.node.head()
        original = self.module.uncommitted

        def commit_then_status() -> set[bytes]:
            self._late_commit()
            return original()

        with patch.object(self.module, "uncommitted", commit_then_status):
            result = self._explain(clean, start)
        self.assertNotEqual(result["head_end"], start)
        self.assertFalse(result["stable"])

    def test_an_undisturbed_explanation_is_stable(self) -> None:
        clean = self.node.commit("praho: virtualmin_harden.yml run1")
        result = self._explain(clean, self.node.head())
        self.assertTrue(result["stable"])
        self.assertEqual(result["head_end"], result["head_start"])
