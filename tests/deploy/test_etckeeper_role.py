"""The etckeeper role, its recording helper, its checks and its private-key guard (#777, ADR-0077).

These run the shipped shell scripts against real git repositories in a temporary directory. A fake `etckeeper` stands
in for the package (refresh metadata, stage everything, commit; exit 1 on a clean tree, as the real one does). The real
package runs in test_etckeeper_role_docker.py.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "deploy/ansible/roles/etckeeper"
HELPER = ROLE / "files/praho-etckeeper-commit"
EXPLAINER = ROOT / "services/platform/infrastructure/ansible/playbooks/files/praho-etckeeper-explain.py"
CHECK = ROLE / "files/praho-etckeeper-check"
GUARD = ROLE / "files/40praho-private-key-guard"
SECTION = Path(__file__).with_name("etckeeper_1_18_23_gitignore_section.txt")
RUN = "0123456789abcdef0123456789abcdef"
GIT = shutil.which("git") or "git"
SH = shutil.which("sh") or "/bin/sh"
PEM = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"

FAKE_ETCKEEPER = """#!/bin/sh
set -eu
command=$1
shift
[ "$1" = -d ] || exit 64
directory=$2
case "$command" in
pre-commit) exit 0 ;;
commit)
	[ -z "${FAKE_ETCKEEPER_REFUSE:-}" ] || exit 1
	cd "$directory"
	git add -A
	git diff --cached --quiet && exit 1
	git commit -q -m "$3"
	# Another writer got there first: the changes are committed, this commit found nothing left.
	[ -z "${FAKE_ETCKEEPER_RACE:-}" ] || exit 1
	;;
*) exit 64 ;;
esac
"""


def defaults() -> dict[str, Any]:
    return yaml.safe_load((ROLE / "defaults/main.yml").read_text())


def execute(argv: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
    """Run a fixed test command: the shipped scripts, git, or sh, never input from outside the test."""
    return subprocess.run(argv, capture_output=True, text=True, check=False, **options)  # noqa: S603 -- fixed test argv


def git(directory: Path, *arguments: str) -> str:
    result = execute([GIT, "-C", str(directory), *arguments])
    assert result.returncode == 0, result.stderr
    return result.stdout


def new_repository(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")
    git(path, "config", "user.email", "root@node.test")
    git(path, "config", "user.name", "root")
    (path / "hostname").write_text("node\n")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "Initial commit")
    return path


class Node:
    """A temporary /etc repository, PRAHO state directory and fake etckeeper on PATH."""

    def __init__(self, tmp_path: Path) -> None:
        self.etc = new_repository(tmp_path / "etc")
        self.state = tmp_path / "state"
        self.state.mkdir()
        (self.state / "installed").write_text("installed\n")
        self.pkglock = tmp_path / "packagelist.pre-install"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "etckeeper"
        fake.write_text(FAKE_ETCKEEPER)
        fake.chmod(0o755)
        # `systemctl show -p ActiveState --value etckeeper.service`: the daily autocommit's state.
        systemctl = bin_dir / "systemctl"
        systemctl.write_text('#!/bin/sh\necho "${FAKE_DAILY_STATE:-inactive}"\n')
        systemctl.chmod(0o755)
        # mktemp that fails on request, as it does with a full or unwritable /tmp (TMPDIR alone is not enough on macOS).
        mktemp = bin_dir / "mktemp"
        mktemp.write_text('#!/bin/sh\n[ -z "${FAKE_MKTEMP_FAIL:-}" ] || exit 1\nexec /usr/bin/mktemp "$@"\n')
        mktemp.chmod(0o755)
        self.env = {
            **os.environ,
            # The helper fixes its own PATH (system directories first), so the fakes go through its test-only seam;
            # otherwise a real etckeeper or systemctl on an Ubuntu runner would win.
            "PRAHO_ETCKEEPER_BIN_DIR": str(bin_dir),
            "PRAHO_ETCKEEPER_ETC": str(self.etc),
            "PRAHO_ETCKEEPER_STATE": str(self.state),
            "PRAHO_ETCKEEPER_PKGLOCK": str(self.pkglock),
            "GIT_AUTHOR_NAME": "root",
            "GIT_AUTHOR_EMAIL": "root@node.test",
            "GIT_COMMITTER_NAME": "root",
            "GIT_COMMITTER_EMAIL": "root@node.test",
        }

    def record(self, mode: str, playbook: str = "virtualmin_quota.yml", run: str = RUN, **env: str):
        return execute([SH, str(HELPER), mode, playbook, run], env={**self.env, **env})

    def subjects(self) -> list[str]:
        return git(self.etc, "log", "--format=%s").splitlines()

    def journal(self) -> list[str]:
        return (self.state / "journal").read_text().splitlines()

    def panel_journal(self) -> list[str]:
        return (self.state / "panel-journal").read_text().splitlines()


@pytest.fixture
def node(tmp_path: Path) -> Node:
    return Node(tmp_path)


def test_a_host_without_etckeeper_records_nothing(tmp_path: Path) -> None:
    host = Node(tmp_path)
    (tmp_path / "state" / "installed").unlink()
    shutil.rmtree(host.etc / ".git")
    result = host.record("before")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "praho-etckeeper: absent\n"
    assert not (host.state / "runs").exists()


def test_a_lost_repository_is_an_error_not_absent(node: Node) -> None:
    shutil.rmtree(node.etc / ".git")
    result = node.record("before")
    assert result.returncode != 0
    assert "installed and is now missing" in result.stderr


def test_a_run_brackets_its_changes_and_journals_both_boundaries(node: Node) -> None:
    (node.etc / "manual.conf").write_text("edited by hand\n")
    before = node.record("before")
    assert before.returncode == 0, before.stderr
    assert before.stdout.startswith("praho-etckeeper: committed before virtualmin_quota.yml " + RUN)
    (node.etc / "quota.conf").write_text("written by the playbook\n")
    after = node.record("after")
    assert after.returncode == 0, after.stderr
    assert after.stdout.startswith("praho-etckeeper: committed after virtualmin_quota.yml " + RUN)
    assert node.subjects()[:2] == [f"praho: virtualmin_quota.yml {RUN}", f"praho: before virtualmin_quota.yml {RUN}"]
    assert git(node.etc, "show", "--name-only", "--format=", "HEAD").split() == ["quota.conf"]
    assert git(node.etc, "show", "--name-only", "--format=", "HEAD~1").split() == ["manual.conf"]
    journal = node.journal()
    assert [line.split()[1] for line in journal] == ["before", "after"]
    assert journal[1].endswith("result=committed")
    assert f"head={git(node.etc, 'rev-parse', 'HEAD').strip()}" in journal[1]
    assert list((node.state / "runs").iterdir()) == []


def test_a_clean_run_commits_nothing_but_still_journals_its_boundaries(node: Node) -> None:
    assert node.record("before").stdout.startswith("praho-etckeeper: clean before")
    assert node.record("after").stdout.startswith("praho-etckeeper: clean after")
    assert node.subjects() == ["Initial commit"]
    assert [line.rsplit(" ", 1)[1] for line in node.journal()] == ["result=clean", "result=clean"]


def test_after_without_its_own_record_never_fails_the_play_and_commits_nothing(node: Node) -> None:
    """The operation the after-step closes has already happened: failing the task would undo nothing and, in
    native.yml, re-hold a deployed site. The error is journalled and printed, and the call exits 0."""
    (node.etc / "x.conf").write_text("x\n")
    result = node.record("after")
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith(f"praho-etckeeper: error after virtualmin_quota.yml {RUN}")
    assert "no open record" in result.stdout
    assert "--start-at-task" in result.stdout
    assert "-e praho_run_id=" in result.stdout
    assert node.journal()[-1].endswith("result=error")
    assert node.subjects() == ["Initial commit"]
    other = node.record("before", playbook="virtualmin_harden.yml")
    assert other.returncode == 0
    mismatched = node.record("after")
    assert mismatched.returncode == 0
    assert mismatched.stdout.startswith("praho-etckeeper: error after")
    assert node.subjects() == [f"praho: before virtualmin_harden.yml {RUN}", "Initial commit"]


def test_a_held_index_lock_never_fails_the_after_step(node: Node) -> None:
    assert node.record("before").returncode == 0
    (node.etc / "x.conf").write_text("x\n")
    (node.etc / ".git/index.lock").write_text("")
    after = node.record("after", PRAHO_ETCKEEPER_INDEX_WAIT="1")
    assert after.returncode == 0, after.stderr
    assert after.stdout.startswith(f"praho-etckeeper: error after virtualmin_quota.yml {RUN}")
    assert "index.lock has been held for" in after.stdout
    assert node.journal()[-1].endswith("result=error")
    assert (node.state / "runs" / f"{RUN}--virtualmin_quota.yml").exists(), "the run stays named for later commits"


def test_a_held_index_lock_is_waited_out_then_reported_by_age_before_the_run(node: Node) -> None:
    (node.etc / "x.conf").write_text("x\n")
    lock = node.etc / ".git/index.lock"
    lock.write_text("")
    old = time.time() - 3600
    os.utime(lock, (old, old))
    before = node.record("before", PRAHO_ETCKEEPER_INDEX_WAIT="1")
    assert before.returncode != 0
    assert "index.lock has been held for 3" in before.stderr
    lock.unlink()
    assert node.record("before").stdout.startswith("praho-etckeeper: committed before")


def test_a_record_left_by_a_failed_run_with_the_same_id_is_superseded_and_named(node: Node) -> None:
    assert node.record("before", run="cli").returncode == 0
    (node.etc / "left-by-the-failed-run.conf").write_text("x\n")
    again = node.record("before", run="cli")
    assert again.returncode == 0, again.stderr
    body = git(node.etc, "log", "-1", "--format=%B")
    assert body.startswith("praho: before virtualmin_quota.yml cli")
    assert "cli virtualmin_quota.yml since " in body
    assert "(failed or interrupted; superseded by this run)" in body
    assert any(line.split()[1] == "superseded" for line in node.journal())
    assert sorted(path.name for path in (node.state / "runs").iterdir()) == ["cli--virtualmin_quota.yml"]
    assert node.record("after", run="cli").stdout.startswith("praho-etckeeper: clean after")


def test_other_open_runs_are_named_as_uncertain_in_the_commit(node: Node) -> None:
    assert node.record("before", playbook="virtualmin_harden.yml", run="feedc0de").returncode == 0
    assert node.record("before").returncode == 0
    (node.etc / "shared.conf").write_text("written while both runs were open\n")
    assert node.record("after").returncode == 0
    body = git(node.etc, "log", "-1", "--format=%B")
    assert body.startswith(f"praho: virtualmin_quota.yml {RUN}\n")
    assert "Open PRAHO runs, whose changes may be in this commit:" in body
    assert "feedc0de virtualmin_harden.yml since " in body


def test_a_package_run_in_progress_defers_without_waiting_and_keeps_the_run_named(node: Node) -> None:
    node.pkglock.write_text("")
    (node.etc / "x.conf").write_text("x\n")
    before = node.record("before")
    assert before.returncode == 0
    assert before.stdout.startswith("praho-etckeeper: deferred before")
    assert node.subjects() == ["Initial commit"]
    record = node.state / "runs" / f"{RUN}--virtualmin_quota.yml"
    assert record.exists()
    started = time.monotonic()
    assert node.record("after").stdout.startswith("praho-etckeeper: deferred after")
    assert time.monotonic() - started < 10, "a deferred after-commit must not stretch the caller's deadline"
    assert node.journal()[-1].endswith("result=deferred")
    assert record.exists(), "a deferred run stays named until a later commit covers it"

    node.pkglock.unlink()
    assert node.record("before", playbook="virtualmin_harden.yml", run="feedc0de").returncode == 0
    body = git(node.etc, "log", "-1", "--format=%B")
    assert body.startswith("praho: before virtualmin_harden.yml feedc0de")
    assert f"{RUN} virtualmin_quota.yml since " in body
    assert "(its after-commit was deferred)" in body
    assert not record.exists()
    closed = [line for line in node.journal() if line.split()[1] == "closed"]
    assert len(closed) == 1
    assert closed[0].split()[2:4] == ["virtualmin_quota.yml", RUN]
    assert closed[0].endswith(f"head={git(node.etc, 'rev-parse', 'HEAD').strip()} result=deferred-closed")


@pytest.mark.parametrize("state", ["activating", "active"])
def test_a_running_daily_autocommit_defers_the_commit(node: Node, state: str) -> None:
    """etckeeper.service is a oneshot: while the daily autocommit runs it is "activating", not "active"."""
    (node.etc / "x.conf").write_text("x\n")
    result = node.record("before", FAKE_DAILY_STATE=state)
    assert result.stdout.startswith("praho-etckeeper: deferred before")
    assert node.subjects() == ["Initial commit"]


def test_a_commit_another_writer_made_first_is_not_a_failure(node: Node) -> None:
    assert node.record("before").returncode == 0
    (node.etc / "x.conf").write_text("x\n")
    after = node.record("after", FAKE_ETCKEEPER_RACE="1")
    assert after.returncode == 0, after.stderr
    assert after.stdout.startswith("praho-etckeeper: raced after")
    assert node.journal()[-1].endswith("result=raced")


def test_bootstrap_opens_the_installing_run_once(node: Node) -> None:
    (node.etc / "timezone").write_text("Europe/Bucharest\n")
    first = node.record("bootstrap", playbook="common_base.yml")
    assert first.stdout.startswith("praho-etckeeper: committed bootstrap common_base.yml")
    assert node.subjects()[0] == f"praho: common_base.yml {RUN} (before etckeeper existed)"
    second = node.record("bootstrap", playbook="common_base.yml")
    assert second.stdout.startswith("praho-etckeeper: open bootstrap")
    assert node.record("after", playbook="common_base.yml").returncode == 0


def test_baseline_commits_without_a_record(node: Node) -> None:
    (node.etc / ".gitignore").write_text("*.key\n")
    result = node.record("baseline", playbook="etckeeper-role")
    assert result.stdout.startswith("praho-etckeeper: committed baseline etckeeper-role")
    assert not list((node.state / "runs").iterdir())


@pytest.mark.parametrize(
    ("mode", "playbook", "run"),
    [
        ("commit", "virtualmin_quota.yml", RUN),
        ("before", "../quota.yml", RUN),
        ("before", "quota.yml; reboot", RUN),
        ("before", ".hidden", RUN),
        ("before", "virtualmin_quota.yml", "x$(id)"),
        ("before", "virtualmin_quota.yml", ""),
        ("before", "virtualmin_quota.yml", "a" * 65),
    ],
)
def test_arguments_are_validated_before_anything_runs(node: Node, mode: str, playbook: str, run: str) -> None:
    result = node.record(mode, playbook=playbook, run=run)
    assert result.returncode != 0
    assert not (node.state / "journal").exists()


def test_keys_the_guard_kept_out_are_reported_on_every_call(node: Node) -> None:
    (node.state / "refused-keys").write_text("2026-12-18T10:00:00Z unlisted.pem\n")
    result = node.record("before")
    assert result.stdout.rstrip().endswith("refused-keys=1")
    assert node.journal()[-1].endswith("result=clean refused-keys=1")


def test_a_git_failure_is_an_error_never_clean(node: Node) -> None:
    (node.etc / ".git" / "index").write_bytes(b"not an index")
    result = node.record("before")
    assert result.returncode != 0
    assert "git status failed" in result.stderr


def test_a_refused_commit_fails_the_task(node: Node) -> None:
    (node.etc / "x.conf").write_text("x\n")
    result = node.record("before", FAKE_ETCKEEPER_REFUSE="1")
    assert result.returncode != 0
    assert "etckeeper refused the commit" in result.stderr


# --- the Virtualmin panel commit ------------------------------------------------------------------------------------

EVENT = "1798300000-4242"


def panel(node: Node, action: str = "CREATE_DOMAIN", domain: str = "example.com", event: str = EVENT,
          epoch: str | None = None, **env: str) -> subprocess.CompletedProcess[str]:
    """One recording of a panel change, as the runner makes it: the hook's raw values, its event id and time."""
    when = str(int(time.time())) if epoch is None else epoch
    return execute([SH, str(HELPER), "panel", action, domain, event, when], env={**node.env, **env})


def event_trailer(node: Node, revision: str = "HEAD") -> str:
    return git(node.etc, "log", "-1", "--format=%(trailers:key=PRAHO-Panel-Event,valueonly)", revision).strip()


def head_minute_utc(node: Node) -> str:
    stamp = int(git(node.etc, "log", "-1", "--format=%ct").strip())
    return time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(stamp))


def test_panel_events_never_push_a_hardening_run_out_of_the_run_journal(node: Node) -> None:
    """A busy panel must never cost the drift explainer its boundary: panel events keep their own journal."""
    cap = {"PRAHO_ETCKEEPER_JOURNAL_LINES": "20"}
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1", **cap).returncode == 0
    (node.etc / "managed.conf").write_text("hardened\n")
    assert node.record("after", playbook="virtualmin_harden.yml", run="h1", **cap).returncode == 0
    after_head = git(node.etc, "rev-parse", "HEAD").strip()
    run_lines = node.journal()
    # More panel events than either journal keeps.
    for number in range(25):
        assert panel(node, event=f"1798300000-{number}", **cap).returncode == 0
    assert node.journal() == run_lines
    assert len(node.panel_journal()) == 20
    assert node.panel_journal()[-1].split()[1:4] == ["panel", "virtualmin", "1798300000-24"]
    explained = execute(
        [sys.executable, str(EXPLAINER), "explain", "--journal-playbook", "virtualmin_harden.yml"],
        env={**os.environ, "PRAHO_EXPLAIN_ETC": str(node.etc), "PRAHO_EXPLAIN_JOURNAL": str(node.state / "journal")},
    )
    boundary = json.loads(explained.stdout)["boundary"]
    assert (boundary["kind"], boundary["head"]) == ("journal", after_head)


def test_a_panel_recording_that_closes_a_deferred_run_keeps_the_run_journal_within_its_cap(node: Node) -> None:
    cap = {"PRAHO_ETCKEEPER_JOURNAL_LINES": "2"}
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1", **cap).returncode == 0
    (node.etc / "managed.conf").write_text("hardened\n")
    deferred = node.record("after", playbook="virtualmin_harden.yml", run="h1", FAKE_DAILY_STATE="active", **cap)
    assert deferred.stdout.startswith("praho-etckeeper: deferred after"), deferred.stdout
    git(node.etc, "add", "-A")
    git(node.etc, "commit", "-q", "-m", "daily autocommit")
    # The tree is clean, so the panel recording closes the deferred run in the run journal.
    assert panel(node, **cap).stdout.startswith("praho-etckeeper: clean panel")
    lines = node.journal()
    assert len(lines) == 2
    assert lines[-1].split()[1:4] == ["closed", "virtualmin_harden.yml", "h1"]
    assert lines[-1].endswith("result=deferred-closed")


def test_a_panel_change_is_committed_with_its_action_domain_and_the_time_of_the_previous_commit(node: Node) -> None:
    since = head_minute_utc(node)
    after_head = str(int(git(node.etc, "log", "-1", "--format=%ct").strip()) + 1)
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    result = panel(node, epoch=after_head)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith(f"praho-etckeeper: committed panel virtualmin {EVENT} head=")
    assert node.subjects()[0] == f"virtualmin: after create-domain example.com (every /etc change since {since})"
    body = git(node.etc, "log", "-1", "--format=%B")
    assert "Virtualmin's post-change hook ran for create-domain example.com at " in body
    assert f"every /etc change since {since}, not only Virtualmin's." in body
    assert "Work Virtualmin did after its hook lands in a later commit." in body
    assert "may already hold" not in body
    assert f"PRAHO-Panel-Event: {EVENT}" in body
    line = node.panel_journal()[-1]
    assert line.split()[1:4] == ["panel", "virtualmin", EVENT]
    assert line.endswith(f"head={git(node.etc, 'rev-parse', 'HEAD').strip()} result=committed")
    assert (node.state / "panel" / "done" / EVENT).read_text().split()[1] == "committed"


def test_a_panel_recording_waits_while_a_praho_run_is_in_progress(node: Node) -> None:
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1").returncode == 0
    (node.etc / "managed.conf").write_text("half applied by the run\n")
    commits = len(node.subjects())
    deferred = panel(node)
    # The run's half-applied changes are never committed under Virtualmin's name.
    assert deferred.stdout.startswith("praho-etckeeper: deferred panel"), deferred.stdout
    assert len(node.subjects()) == commits
    assert not (node.state / "panel" / "done" / EVENT).exists()
    assert node.record("after", playbook="virtualmin_harden.yml", run="h1").stdout.startswith(
        "praho-etckeeper: committed after"
    )
    # Once the run has closed, the retry commits only the change made after it.
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    retried = panel(node)
    assert retried.stdout.startswith("praho-etckeeper: committed panel"), retried.stdout
    assert git(node.etc, "show", "--name-only", "--format=", "HEAD").split() == ["apache2.conf"]


def test_a_run_record_whose_age_cannot_be_read_holds_the_panel_recording_back(node: Node) -> None:
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1").returncode == 0
    failing_find = node.state.parent / "bin" / "find"
    failing_find.write_text("#!/bin/sh\nexit 1\n")
    failing_find.chmod(0o755)
    (node.etc / "managed.conf").write_text("half applied by the run\n")
    assert panel(node).stdout.startswith("praho-etckeeper: deferred panel")


def test_a_record_an_interrupted_retry_left_superseded_holds_no_panel_recording_back(node: Node) -> None:
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1").returncode == 0
    # The same id again, interrupted by a held index lock after it set the old record aside.
    lock = node.etc / ".git" / "index.lock"
    lock.write_text("")
    (node.etc / "managed.conf").write_text("x\n")
    failed = node.record("before", playbook="virtualmin_harden.yml", run="h1", PRAHO_ETCKEEPER_INDEX_WAIT="1")
    assert failed.returncode != 0
    lock.unlink()
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1").returncode == 0
    assert node.record("after", playbook="virtualmin_harden.yml", run="h1").returncode == 0
    assert [path.name for path in (node.state / "runs").iterdir()] == ["h1--virtualmin_harden.yml.superseded"]
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node).stdout.startswith("praho-etckeeper: committed panel")


def test_a_run_open_for_more_than_six_hours_died_and_holds_no_panel_recording_back(node: Node) -> None:
    assert node.record("before", playbook="virtualmin_harden.yml", run="h1").returncode == 0
    old = time.time() - 7 * 3600
    os.utime(node.state / "runs" / "h1--virtualmin_harden.yml", (old, old))
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node).stdout.startswith("praho-etckeeper: committed panel")
    assert "h1 virtualmin_harden.yml since " in git(node.etc, "log", "-1", "--format=%B")


def test_a_panel_commit_names_open_runs_and_closes_deferred_ones(node: Node) -> None:
    assert node.record("before", playbook="virtualmin_harden.yml", run="feedc0de").returncode == 0
    # A run that died hours ago: still open and named, but it no longer holds panel recordings back.
    old = time.time() - 7 * 3600
    os.utime(node.state / "runs" / "feedc0de--virtualmin_harden.yml", (old, old))
    node.pkglock.write_text("")
    assert node.record("before").stdout.startswith("praho-etckeeper: deferred before")
    assert node.record("after").stdout.startswith("praho-etckeeper: deferred after")
    node.pkglock.unlink()
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node).stdout.startswith("praho-etckeeper: committed panel")
    body = git(node.etc, "log", "-1", "--format=%B")
    assert "Open PRAHO runs, whose changes may be in this commit:" in body
    assert "feedc0de virtualmin_harden.yml since " in body
    assert f"{RUN} virtualmin_quota.yml since " in body
    assert not (node.state / "runs" / f"{RUN}--virtualmin_quota.yml").exists(), "the deferred run ends at this commit"
    assert (node.state / "runs" / "feedc0de--virtualmin_harden.yml").exists(), "an open run stays open"
    # The event is the message's last paragraph, a real trailer, after the open runs.
    assert event_trailer(node) == EVENT
    (node.etc / "unrelated.conf").write_text("a later hand edit\n")
    (node.state / "panel" / "done" / EVENT).unlink()
    assert panel(node).stdout.startswith("praho-etckeeper: captured panel")


def test_an_event_line_in_ordinary_message_text_is_not_a_recorded_event(node: Node) -> None:
    (node.etc / "hand.conf").write_text("edited by hand\n")
    git(node.etc, "add", "-A")
    git(node.etc, "commit", "-q", "-m", f"hand edit\n\nPRAHO-Panel-Event: {EVENT}\n\nwritten in prose afterwards")
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node).stdout.startswith("praho-etckeeper: committed panel")


def test_a_continued_trailer_is_read_whole_and_only_an_exact_event_counts(node: Node) -> None:
    (node.etc / "hand.conf").write_text("edited by hand\n")
    git(node.etc, "add", "-A")
    git(node.etc, "commit", "-q", "-m", f"hand edit\n\nPRAHO-Panel-Event: {EVENT}\n additional context")
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node).stdout.startswith("praho-etckeeper: committed panel")


def test_a_head_that_cannot_be_read_is_an_error_never_an_empty_history(node: Node) -> None:
    # Only HEAD's own lookup fails; every other git call works, so nothing else would stop a mislabelled commit.
    wrapper = Path(node.env["PRAHO_ETCKEEPER_BIN_DIR"]) / "git"
    wrapper.write_text(f'#!/bin/sh\n[ "$3 $4 $5 $6" = "rev-parse --verify -q HEAD" ] && exit 1\nexec {GIT} "$@"\n')
    wrapper.chmod(0o755)
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    result = panel(node)
    assert result.returncode != 0
    assert "HEAD cannot be read" in result.stderr
    assert node.subjects() == ["Initial commit"]
    assert not (node.state / "panel" / "done" / EVENT).exists()


def test_only_the_last_50_commits_are_searched_for_a_recorded_event(node: Node) -> None:
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node).stdout.startswith("praho-etckeeper: committed panel")
    for index in range(50):
        git(node.etc, "commit", "-q", "--allow-empty", "-m", f"later commit {index}")
    (node.state / "panel" / "done" / EVENT).unlink()
    assert not panel(node).stdout.startswith("praho-etckeeper: captured panel")


def test_a_history_that_cannot_be_read_is_an_error_never_a_new_event(node: Node) -> None:
    (node.etc / "a.conf").write_text("1\n")
    git(node.etc, "add", "-A")
    git(node.etc, "commit", "-q", "-m", "a")
    parent = git(node.etc, "rev-parse", "HEAD~1").strip()
    (node.etc / ".git" / "objects" / parent[:2] / parent[2:]).unlink()
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    result = panel(node)
    assert result.returncode != 0
    assert "git log failed" in result.stderr
    assert not (node.state / "panel" / "done" / EVENT).exists()


def test_a_history_without_commits_keeps_the_subject_within_100_characters(node: Node) -> None:
    shutil.rmtree(node.etc / ".git")
    git(node.etc, "init", "-q")
    git(node.etc, "config", "user.email", "root@node.test")
    git(node.etc, "config", "user.name", "root")
    domain = ".".join(["a" * 60] * 4) + ".example"
    assert panel(node, action="A" * 32, domain=domain).stdout.startswith("praho-etckeeper: committed panel")
    subject = node.subjects()[0]
    assert len(subject) <= 100, subject
    assert subject.endswith("... (every /etc change so far)")


def test_a_commit_made_after_the_hook_never_retires_it_and_the_label_says_what_is_known(node: Node) -> None:
    # A bracket staged before the hook and committed after it: its later timestamp proves nothing about the hook's
    # change, which is still uncommitted here. The panel commit records it, and says another commit may hold more.
    when = int(time.time()) - 30
    (node.etc / "bracket.conf").write_text("staged by a bracket\n")
    git(node.etc, "add", "-A")
    stamp = f"@{when + 5} +0000"
    execute([GIT, "-C", str(node.etc), "commit", "-q", "-m", "praho: before virtualmin_harden.yml feedc0de"],
            env={**node.env, "GIT_COMMITTER_DATE": stamp, "GIT_AUTHOR_DATE": stamp})
    (node.etc / "domain.conf").write_text("written by Virtualmin before its hook\n")
    result = panel(node, epoch=str(when))
    assert result.stdout.startswith("praho-etckeeper: committed panel"), result.stdout
    assert git(node.etc, "show", "--name-only", "--format=", "HEAD").split() == ["domain.conf"]
    assert "A commit made after the hook may already hold its change." in git(node.etc, "log", "-1", "--format=%B")


def test_a_same_second_commit_is_named_as_possibly_holding_the_change(node: Node) -> None:
    head_time = int(git(node.etc, "log", "-1", "--format=%ct").strip())
    (node.etc / "unrelated.conf").write_text("a later hand edit\n")
    assert panel(node, epoch=str(head_time)).stdout.startswith("praho-etckeeper: committed panel")
    assert "may already hold its change" in git(node.etc, "log", "-1", "--format=%B")


def test_a_panel_event_replayed_after_its_own_commit_is_captured(node: Node) -> None:
    when = str(int(time.time()))
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node, epoch=when).stdout.startswith("praho-etckeeper: committed panel")
    (node.etc / "unrelated.conf").write_text("a later hand edit\n")
    # The runner died after the commit, before it retired its claim: even its completion record is gone.
    (node.state / "panel" / "done" / EVENT).unlink()
    replay = panel(node, epoch=when)
    assert replay.stdout.startswith("praho-etckeeper: captured panel"), replay.stdout
    assert len(node.subjects()) == 2
    assert node.panel_journal()[-1].endswith("result=captured")
    assert (node.state / "panel" / "done" / EVENT).read_text().split()[1] == "captured"


def test_a_busy_writer_defers_a_panel_commit_without_waiting(node: Node) -> None:
    node.pkglock.write_text("")
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    started = time.monotonic()
    result = panel(node)
    assert time.monotonic() - started < 10
    assert result.stdout.startswith("praho-etckeeper: deferred panel")
    assert node.subjects() == ["Initial commit"]
    assert not (node.state / "panel" / "done" / EVENT).exists(), "a deferred event is not done"


def test_a_clean_tree_makes_no_panel_commit_and_is_done(node: Node) -> None:
    result = panel(node, action="BACKUP_DOMAIN")
    assert result.stdout.startswith("praho-etckeeper: clean panel")
    assert node.subjects() == ["Initial commit"]
    assert (node.state / "panel" / "done" / EVENT).read_text().split()[1] == "clean"


def test_a_panel_change_another_writer_committed_first_is_done(node: Node) -> None:
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    result = panel(node, FAKE_ETCKEEPER_RACE="1")
    assert result.stdout.startswith("praho-etckeeper: raced panel")
    assert (node.state / "panel" / "done" / EVENT).read_text().split()[1] == "raced"


# Every line the helper journals, whatever its mode, and the run journal's lines as the drift explainer reads them.
HELPER_LINE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z [a-z]+ \S+ \S+ head=(?:[0-9a-f]{40}|none) result=\S+"
)
CUT_SHORT = "2026-12-26T10:00:00Z before virtualmin_harden.yml deadbeef head="


def explainer_journal_line() -> re.Pattern[str]:
    spec = importlib.util.spec_from_file_location("praho_etckeeper_explain_under_test", EXPLAINER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.JOURNAL_LINE


def defer_a_run(node: Node) -> None:
    node.pkglock.write_text("")
    assert node.record("before").stdout.startswith("praho-etckeeper: deferred before")
    assert node.record("after").stdout.startswith("praho-etckeeper: deferred after")
    node.pkglock.unlink()


def set_up_writer(node: Node, writer: str) -> tuple[str, Any]:
    """The journal the writer appends to, and the call that makes it write; any earlier lines are written here."""
    if writer in {"closed", "closed in panel mode"}:
        defer_a_run(node)
    if writer in {"journal", "closed in panel mode", "panel"}:
        (node.etc / "apache2.conf").write_text("written\n")
    if writer == "superseded":
        assert node.record("before", run="cli").returncode == 0
    calls = {
        "journal": lambda: node.record("before"),
        "closed": lambda: node.record("before", run="feedc0de"),
        "closed in panel mode": lambda: panel(node),
        "superseded": lambda: node.record("before", run="cli"),
        "after error": lambda: node.record("after", run="feedc0de"),
        "no run id": lambda: node.record("after", run=""),
        "panel": lambda: panel(node),
    }
    return ("panel-journal" if writer == "panel" else "journal"), calls[writer]


@pytest.mark.parametrize(
    ("writer", "written"),
    [
        ("journal", "before"),
        ("closed", "closed"),
        ("closed in panel mode", "closed"),
        ("superseded", "superseded"),
        ("after error", "after"),
        ("no run id", "after"),
        ("panel", "panel"),
    ],
)
def test_every_journal_writer_ends_a_line_cut_short_before_its_own(node: Node, writer: str, written: str) -> None:
    # A full disk cut an earlier append short. Every writer's line still stands whole, as the explainer reads it.
    name, write = set_up_writer(node, writer)
    path = node.state / name
    earlier = path.read_text() if path.exists() else ""
    path.write_text(earlier + CUT_SHORT)
    result = write()
    assert result.returncode == 0, result.stderr
    lines = path.read_text().splitlines()
    after = lines[lines.index(CUT_SHORT) + 1 :]
    assert after, "nothing was journalled"
    assert all(HELPER_LINE.fullmatch(line) for line in after), after
    assert written in [line.split()[1] for line in after]
    explained = explainer_journal_line()
    assert all(explained.fullmatch(line) for line in after if line.split()[1] in {"before", "after", "closed"})


def test_a_journal_whose_end_cannot_be_read_is_never_appended_to(node: Node, tmp_path: Path) -> None:
    # Unsure whether the last line is whole, the helper stops; the record stays unjournalled for the retry.
    tail = Path(node.env["PRAHO_ETCKEEPER_BIN_DIR"]) / "tail"
    tail.write_text('#!/bin/sh\n[ "$1" != -c ] || exit 1\nexec /usr/bin/tail "$@"\n')
    tail.chmod(0o755)
    (node.state / "panel" / "done").mkdir(parents=True)
    (node.state / "panel" / "done" / EVENT).write_text("2026-12-26T10:00:00Z committed unjournalled\n")
    (node.state / "panel-journal").write_text(CUT_SHORT)
    result = panel(node)
    assert result.returncode != 0
    assert "could not append" in result.stderr
    assert (node.state / "panel-journal").read_text() == CUT_SHORT
    assert (node.state / "panel" / "done" / EVENT).read_text().endswith(" unjournalled\n"), "the retry journals it"


def fail_reading_the_run_journals_end(node: Node) -> None:
    """tail -c fails on the run journal only; the panel journal and trimming still work."""
    tail = Path(node.env["PRAHO_ETCKEEPER_BIN_DIR"]) / "tail"
    tail.write_text('#!/bin/sh\ncase "$1 $3" in "-c "*/journal) exit 1 ;; esac\nexec /usr/bin/tail "$@"\n')
    tail.chmod(0o755)


@pytest.mark.parametrize("raced", [False, True])
def test_a_panel_event_keeps_its_outcome_when_a_deferred_runs_line_cannot_be_written(node: Node, raced: bool) -> None:
    # A clean or raced event has no trailer: had it failed here, its retry would label a later edit with this event.
    defer_a_run(node)
    fail_reading_the_run_journals_end(node)
    if raced:
        # Another writer commits the change between the dirty check and the commit.
        etckeeper = Path(node.env["PRAHO_ETCKEEPER_BIN_DIR"]) / "etckeeper"
        etckeeper.write_text(
            f'#!/bin/sh\n[ "$1" = commit ] || exit 0\n'
            f'/usr/bin/git -C "{node.etc}" add -A && /usr/bin/git -C "{node.etc}" commit -q -m apt\nexit 1\n'
        )
        etckeeper.chmod(0o755)
        (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    head = git(node.etc, "rev-parse", "HEAD")
    result = panel(node)
    assert result.returncode == 0, result.stderr
    expected = "raced" if raced else "clean"
    assert result.stdout.startswith(f"praho-etckeeper: {expected} panel")
    assert f"could not journal the end of deferred run {RUN}--virtualmin_quota.yml; it stays open" in result.stderr
    assert (node.state / "panel" / "done" / EVENT).read_text().endswith(f" {expected}\n")
    assert (node.state / "runs" / f"{RUN}--virtualmin_quota.yml").exists(), "the deferred run stays open"
    assert node.subjects()[0] == "apt" if raced else git(node.etc, "rev-parse", "HEAD") == head


def test_an_after_record_stays_open_until_its_journal_line_is_written(node: Node) -> None:
    assert node.record("before").returncode == 0
    fail_reading_the_run_journals_end(node)
    result = node.record("after")
    assert result.returncode == 0
    assert result.stdout.startswith("praho-etckeeper: error after virtualmin_quota.yml")
    assert "its record stays open" in result.stdout
    assert (node.state / "runs" / f"{RUN}--virtualmin_quota.yml").exists(), "the run is still named by later commits"


def test_a_failed_panel_recording_is_an_error_and_not_done(node: Node) -> None:
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    result = panel(node, FAKE_ETCKEEPER_REFUSE="1")
    assert result.returncode != 0
    assert "etckeeper refused the commit" in result.stderr
    assert not (node.state / "panel" / "done" / EVENT).exists()


@pytest.mark.parametrize(
    ("action", "domain", "label"),
    [
        ("MODIFY_DOMAIN", "example.com", "modify-domain example.com"),
        ("SSL_DOMAIN", "shop.example.co.uk", "ssl-domain shop.example.co.uk"),
        ("DBPASS_DOMAIN", "xn--bcher-kva.example", "dbpass-domain xn--bcher-kva.example"),
        ("", "", "unknown unknown"),
        ("modify_domain", "example.com", "unknown example.com"),
        ("MODIFY_DOMAIN; reboot", "Example.COM", "unknown unknown"),
        ("A" * 33, "-bad.example", "unknown unknown"),
        ("CREATE_DOMAIN", "a..b", "create-domain unknown"),
    ],
)
def test_native_action_values_are_mapped_and_anything_else_is_unknown(
    node: Node, action: str, domain: str, label: str
) -> None:
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node, action=action, domain=domain).returncode == 0
    assert node.subjects()[0].startswith(f"virtualmin: after {label} (every /etc change since ")


def test_a_long_domain_is_shortened_so_the_qualifier_stays_within_100_characters(node: Node) -> None:
    domain = ".".join(["a" * 60] * 4) + ".example"
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    assert panel(node, action="CREATE_DOMAIN", domain=domain).returncode == 0
    subject = node.subjects()[0]
    assert len(subject) <= 100, subject
    assert subject.startswith("virtualmin: after create-domain aaaa")
    assert "... (every /etc change since " in subject
    assert domain in git(node.etc, "log", "-1", "--format=%B")


@pytest.mark.parametrize(
    "arguments",
    [
        ["panel", "CREATE_DOMAIN", "example.com", "x$(id)", "1798300000"],
        ["panel", "CREATE_DOMAIN", "example.com", "a" * 65, "1798300000"],
        ["panel", "CREATE_DOMAIN", "example.com", EVENT, "soon"],
        ["panel", "CREATE_DOMAIN", "example.com", EVENT, "1" * 13],
        ["panel", "CREATE_DOMAIN", "example.com", EVENT],
        ["panel", "CREATE_DOMAIN", "example.com", EVENT, "1798300000", "extra"],
    ],
)
def test_panel_arguments_are_validated_before_anything_runs(node: Node, arguments: list[str]) -> None:
    result = execute([SH, str(HELPER), *arguments], env=node.env)
    assert result.returncode != 0
    assert not (node.state / "journal").exists()


# --- the checks ---------------------------------------------------------------------------------------------------


def assembled_gitignore(tmp_path: Path) -> Path:
    """The file as the role leaves it: head block, etckeeper's generated section, tail block."""
    values = defaults()
    head = [*values["etckeeper_secret_patterns"], *values["etckeeper_churn_patterns"]]
    tail = ["!*.dpkg-old", "!*.dpkg-dist", *values["etckeeper_churn_patterns"], *values["etckeeper_secret_patterns"]]
    text = "\n".join(
        [
            "# BEGIN PRAHO secret ignores (head)",
            *head,
            "# END PRAHO secret ignores (head)",
            SECTION.read_text().rstrip("\n"),
            "# BEGIN PRAHO ignores (tail)",
            *tail,
            "# END PRAHO ignores (tail)",
        ]
    )
    path = tmp_path / "gitignore"
    path.write_text(text + "\n")
    return path


def samples(tmp_path: Path, name: str, lines: list[str]) -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n")
    return path


def check(*arguments: str | Path, etc: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **({"PRAHO_ETCKEEPER_ETC": str(etc)} if etc else {})}
    return execute([SH, str(CHECK), *map(str, arguments)], env=env)


def test_the_assembled_ignore_rules_hide_every_key_and_keep_dpkg_backups(tmp_path: Path) -> None:
    values = defaults()
    result = check(
        "ignored",
        assembled_gitignore(tmp_path),
        samples(
            tmp_path,
            "ignore",
            values["etckeeper_must_ignore_samples"] + values["etckeeper_must_ignore_churn_samples"],
        ),
        samples(tmp_path, "keep", values["etckeeper_must_keep_samples"]),
    )
    assert result.returncode == 0, result.stderr


def role_rendered(task_name: str, module: str, key: str) -> str:
    """A role task's argument as Ansible renders it with the role defaults."""
    from ansible.parsing.dataloader import DataLoader  # noqa: PLC0415 -- only these tests need Ansible's templating
    from ansible.template import Templar, trust_as_template  # noqa: PLC0415

    task = next(task for task in role_tasks() if task["name"] == task_name)
    return str(Templar(loader=DataLoader(), variables=defaults()).template(trust_as_template(task[module][key])))


HEAD_TASK = "Keep private keys and Webmin churn out of /etc history before the first commit"


def test_the_head_block_alone_hides_every_key_and_churn_file_before_the_first_commit(tmp_path: Path) -> None:
    """The package's postinst commits whatever /etc holds; an existing Virtualmin node already has lock files."""
    values = defaults()
    head = tmp_path / "head"
    head.write_text(role_rendered(HEAD_TASK, "ansible.builtin.blockinfile", "block") + "\n")
    ignore = values["etckeeper_must_ignore_samples"] + values["etckeeper_must_ignore_churn_samples"]
    result = check("ignored", head, samples(tmp_path, "ignore", ignore), samples(tmp_path, "keep", []))
    assert result.returncode == 0, result.stderr


def test_an_inline_comment_breaks_a_pattern_and_the_check_says_so(tmp_path: Path) -> None:
    broken = samples(tmp_path, "broken", ["ssl/virtualmin/*/ssl.everything  # embeds the key"])
    result = check(
        "ignored", broken, samples(tmp_path, "ignore", ["ssl/virtualmin/1/ssl.everything"]), samples(tmp_path, "keep", [])
    )
    assert result.returncode != 0
    assert "not ignored: ssl/virtualmin/1/ssl.everything" in result.stderr


def test_a_kept_path_that_is_ignored_fails_the_check(tmp_path: Path) -> None:
    rules = samples(tmp_path, "rules", ["*.key", "*.dpkg-*"])
    result = check(
        "ignored", rules, samples(tmp_path, "ignore", ["a.key"]), samples(tmp_path, "keep", ["x.dpkg-old"])
    )
    assert result.returncode != 0
    assert "must stay tracked: x.dpkg-old" in result.stderr


def test_the_patterns_are_one_per_line_without_comments() -> None:
    values = defaults()
    for pattern in [*values["etckeeper_secret_patterns"], *values["etckeeper_churn_patterns"]]:
        assert pattern == pattern.strip()
        assert "#" not in pattern
        assert not pattern.startswith("!")


def patterns_file(tmp_path: Path) -> Path:
    return samples(tmp_path, "patterns", defaults()["etckeeper_secret_patterns"])


def test_a_clean_history_passes(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    result = check("history", patterns_file(tmp_path), etc=etc)
    assert result.returncode == 0, result.stderr


def test_a_key_only_in_a_merge_commit_is_found(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    git(etc, "checkout", "-q", "-b", "side")
    (etc / "side.conf").write_text("side\n")
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "side")
    git(etc, "checkout", "-q", "-")
    (etc / "main.conf").write_text("main\n")
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "main")
    git(etc, "merge", "-q", "--no-commit", "--no-ff", "side")
    (etc / "ssl/private").mkdir(parents=True)
    (etc / "ssl/private/node.key").write_text(PEM)
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "merge")
    # The key leaves in a second merge too, so no ordinary commit's diff ever names it.
    git(etc, "checkout", "-q", "-b", "side2")
    (etc / "side2.conf").write_text("side2\n")
    git(etc, "add", "side2.conf")
    git(etc, "commit", "-q", "-m", "side2")
    git(etc, "checkout", "-q", "-")
    (etc / "main2.conf").write_text("main2\n")
    git(etc, "add", "main2.conf")
    git(etc, "commit", "-q", "-m", "main2")
    git(etc, "merge", "-q", "--no-commit", "--no-ff", "side2")
    git(etc, "rm", "-q", "--cached", "ssl/private/node.key")
    git(etc, "commit", "-q", "-m", "merge without the key")
    result = check("history", patterns_file(tmp_path), etc=etc)
    assert result.returncode == 1
    assert "ssl/private/node.key" in result.stderr


def test_a_staged_key_in_the_index_is_found(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / "ssh").mkdir()
    (etc / "ssh/ssh_host_ed25519_key").write_text(PEM)
    git(etc, "add", "-f", "ssh/ssh_host_ed25519_key")
    result = check("history", patterns_file(tmp_path), etc=etc)
    assert result.returncode == 1
    assert "ssh/ssh_host_ed25519_key" in result.stderr


def test_a_key_once_committed_under_any_name_is_found_by_content(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / "service").mkdir()
    (etc / "service/server.pem").write_text("certificate\n" + PEM)
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "a key under a name no pattern lists")
    git(etc, "rm", "-q", "service/server.pem")
    git(etc, "commit", "-q", "-m", "and removed again")
    result = check("history", patterns_file(tmp_path), etc=etc)
    assert result.returncode == 1
    assert "private keys are in the" in result.stderr
    assert "service/server.pem" in result.stderr


def test_adoption_stops_tracking_files_the_rules_now_ignore(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    domains = etc / "webmin/virtual-server/domains"
    domains.mkdir(parents=True)
    (domains / "1").write_text("dom=example.test\n")
    (domains / "1.lock").write_text("12345\n")
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "an older etckeeper install tracked the lock")
    (etc / ".gitignore").write_text("\n".join(defaults()["etckeeper_churn_patterns"]) + "\n")
    result = check("untrack-ignored", etc=etc)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "praho-etckeeper-check: untracked 1\n"
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "baseline")
    tracked = git(etc, "ls-files").split()
    assert "webmin/virtual-server/domains/1" in tracked
    assert "webmin/virtual-server/domains/1.lock" not in tracked
    assert (domains / "1.lock").exists()
    assert check("untrack-ignored", etc=etc).stdout == "praho-etckeeper-check: untracked 0\n"


def test_a_key_staged_but_never_committed_is_named_by_its_path(tmp_path: Path) -> None:
    """After `etckeeper init` the index holds /etc without a commit; the refusal must say which file."""
    etc = new_repository(tmp_path / "etc")
    (etc / "service").mkdir()
    (etc / "service/fresh.pem").write_text(PEM)
    git(etc, "add", "-A")
    result = check("history", patterns_file(tmp_path), etc=etc)
    assert result.returncode == 1
    assert "(index) service/fresh.pem" in result.stderr


def test_adoption_untracks_an_ignored_file_whose_name_looks_like_pathspec_magic(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / ":colon.old").write_text("x\n")
    (etc / "kept.conf").write_text("y\n")
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "tracked before the rules")
    (etc / ".gitignore").write_text("*.old\n")
    result = check("untrack-ignored", etc=etc)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "praho-etckeeper-check: untracked 1\n"
    tracked = git(etc, "ls-files").split()
    assert ":colon.old" not in tracked
    assert "kept.conf" in tracked


def test_the_history_check_reads_names_that_look_like_pathspec_magic(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / ":colon.key").write_text("not even a key\n")
    git(etc, "add", "-f", ":(literal):colon.key")
    git(etc, "commit", "-q", "-m", "an odd name")
    result = check("history", patterns_file(tmp_path), etc=etc)
    assert result.returncode == 1, result.stderr
    assert ":colon.key" in result.stderr


def test_an_unreadable_history_fails_closed(tmp_path: Path) -> None:
    result = check("history", patterns_file(tmp_path), etc=tmp_path / "not-a-repository")
    assert result.returncode == 2


# --- the private-key guard ----------------------------------------------------------------------------------------


def test_the_guard_keeps_a_private_key_out_and_lets_the_rest_commit(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / "foo.pem").write_text("certificate first\n" + PEM.replace("PRIVATE KEY", "EC PRIVATE KEY"))
    (etc / "odd [name]*.pem").write_text(PEM)
    (etc / "bar.conf").write_text("bar\n")
    git(etc, "add", "-A")
    result = execute([SH, str(GUARD)], cwd=etc)
    assert result.returncode == 0, result.stderr
    assert "kept foo.pem out of /etc history" in result.stderr
    assert git(etc, "diff", "--cached", "--name-only").split() == ["bar.conf"]
    exclude = (etc / ".git/info/exclude").read_text().splitlines()
    assert "/foo.pem" in exclude
    # Excluded from then on, exactly that file: a later add -A leaves both keys out and nothing else.
    (etc / "foo.pem.conf").write_text("not a key\n")
    git(etc, "add", "-A")
    assert sorted(git(etc, "diff", "--cached", "--name-only").splitlines()) == ["bar.conf", "foo.pem.conf"]
    again = execute([SH, str(GUARD)], cwd=etc)
    assert again.returncode == 0
    assert again.stderr == ""
    assert exclude.count("/foo.pem") == 1


def test_a_tracked_file_that_gains_a_key_leaves_the_index_and_its_history_stays_key_free(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    bundle = etc / "ssl/bundle.pem"
    bundle.parent.mkdir()
    bundle.write_text("-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n")
    git(etc, "add", "-A")
    git(etc, "commit", "-q", "-m", "certificate bundle")
    bundle.write_text(bundle.read_text() + PEM)
    git(etc, "add", "-A")
    result = execute([SH, str(GUARD)], cwd=etc)
    assert result.returncode == 0, result.stderr
    assert "kept ssl/bundle.pem out of /etc history" in result.stderr
    git(etc, "commit", "-q", "-m", "the bundle leaves the history")
    assert "ssl/bundle.pem" not in git(etc, "ls-files")
    assert bundle.read_text().endswith(PEM), "the working copy is untouched"
    # The next round stages nothing: the file is untracked and excluded, so the tree stays clean.
    git(etc, "add", "-A")
    assert git(etc, "status", "--porcelain") == ""
    assert "-----BEGIN PRIVATE KEY-----" not in git(etc, "log", "--all", "-p")


@pytest.mark.parametrize(
    ("name", "key"),
    [
        (":colon.pem", PEM),
        ("trailing space.pem ", PEM),
        ("*glob[1].pem", PEM),
        ("signing.asc", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQ\n-----END PGP PRIVATE KEY BLOCK-----\n"),
        ("legacy.key2", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nAAAA\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n"),
    ],
)
def test_the_guard_keeps_awkwardly_named_and_other_format_keys_out(tmp_path: Path, name: str, key: str) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / name).write_text(key)
    (etc / "bar.conf").write_text("bar\n")
    git(etc, "add", "-A")
    result = execute([SH, str(GUARD)], cwd=etc)
    assert result.returncode == 0, result.stderr
    assert f"kept {name} out of /etc history" in result.stderr
    assert "does not match it" not in result.stderr
    assert git(etc, "diff", "--cached", "--name-only", "-z").split("\0")[:-1] == ["bar.conf"]
    git(etc, "add", "-A")
    assert git(etc, "diff", "--cached", "--name-only", "-z").split("\0")[:-1] == ["bar.conf"], "excluded from then on"


def test_the_guard_and_the_check_never_mistake_themselves_for_keys(tmp_path: Path) -> None:
    """The role installs the guard into /etc/etckeeper/{commit.d,pre-commit.d}; its own key pattern must not match."""
    etc = new_repository(tmp_path / "etc")
    for directory in ("commit.d", "pre-commit.d"):
        (etc / "etckeeper" / directory).mkdir(parents=True)
        (etc / "etckeeper" / directory / GUARD.name).write_bytes(GUARD.read_bytes())
    (etc / "copied-check").write_bytes(CHECK.read_bytes())
    (etc / "copied-helper").write_bytes(HELPER.read_bytes())
    git(etc, "add", "-A")
    result = execute([SH, str(GUARD)], cwd=etc)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    staged = git(etc, "diff", "--cached", "--name-only").split()
    assert f"etckeeper/commit.d/{GUARD.name}" in staged
    assert f"etckeeper/pre-commit.d/{GUARD.name}" in staged
    assert not (etc / ".git/info/exclude").exists() or GUARD.name not in (etc / ".git/info/exclude").read_text()
    git(etc, "commit", "-q", "-m", "the role's own scripts")
    history = check("history", patterns_file(tmp_path), etc=etc)
    assert history.returncode == 0, history.stderr


def test_the_guard_reads_a_key_in_a_binary_file(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / "bundle.bin").write_bytes(b"\x00\x01binary prefix\n" + PEM.encode())
    git(etc, "add", "-A")
    result = execute([SH, str(GUARD)], cwd=etc)
    assert result.returncode == 0
    assert "kept bundle.bin out of /etc history" in result.stderr
    assert git(etc, "diff", "--cached", "--name-only").split() == []


def test_the_guard_passes_a_commit_without_keys(tmp_path: Path) -> None:
    etc = new_repository(tmp_path / "etc")
    (etc / "public.pem").write_text("-----BEGIN PUBLIC KEY-----\nMII\n-----END PUBLIC KEY-----\n")
    git(etc, "add", "-A")
    result = execute([SH, str(GUARD)], cwd=etc)
    assert result.returncode == 0, result.stderr


# --- the role's task order ----------------------------------------------------------------------------------------


def role_tasks() -> list[dict[str, Any]]:
    return yaml.safe_load((ROLE / "tasks/main.yml").read_text())


def index(name: str) -> int:
    names = [task["name"] for task in role_tasks()]
    return names.index(name)


def test_ignore_rules_and_guard_are_proven_before_the_package_makes_its_first_commit() -> None:
    install = index("Install etckeeper")
    for name in (
        "Refuse an existing /etc history or index that holds a secret path",
        HEAD_TASK,
        "Prove the ignore rules before the package's first commit",
        "Refuse private keys in every etckeeper commit",
    ):
        assert index(name) < install, name
    assert index("Track dpkg's kept conffiles and keep secrets ignored after etckeeper's own section") > install
    assert index("Record the role's configuration changes") == len(role_tasks()) - 1


def test_ignore_rules_live_only_in_the_root_gitignore() -> None:
    """A nested .gitignore in /etc/webmin/virtual-server/domains breaks the component inventory (#886)."""
    for task in role_tasks():
        for module in ("ansible.builtin.blockinfile", "ansible.builtin.copy", "ansible.builtin.lineinfile"):
            spec = task.get(module) or {}
            destination = str(spec.get("path") or spec.get("dest") or "")
            if destination.endswith(".gitignore"):
                assert destination == "/etc/.gitignore", task["name"]
    for path in ROLE.rglob("*"):
        assert path.name != ".gitignore"


# --- Platform and Portal hosts --------------------------------------------------------------------------------------

NATIVE = ROOT / "deploy/ansible/playbooks/native.yml"
COMMON = ROOT / "deploy/ansible/roles/common/tasks/main.yml"


def test_native_operations_are_bracketed_after_the_lock_and_closed_before_customers_return() -> None:
    plays = yaml.safe_load(NATIVE.read_text())
    names = [play["name"] for play in plays]
    before = names.index("Record configuration changes made before this native operation")
    assert before > names.index("Serialize native operations across independent controllers")
    assert before > names.index("Distinguish incomplete bootstrap from protected application state")
    assert before < names.index("Prepare verified SSH access independently on both hosts")
    # Closed before the customer gate opens: nothing after the reopen may fail, or native_env's recovery would hold a
    # site that deployed successfully (the after-step never fails, and this keeps it out of that path anyway).
    after = names.index("Record this native operation's configuration changes")
    assert after == names.index("Reopen customer traffic last") - 1
    assert after > names.index("Restore provider ingress, workers and backup scheduling")
    for play, mode in ((plays[before], "before"), (plays[after], "after")):
        assert play["hosts"] == "praho"
        assert play["any_errors_fatal"] is True
        (task,) = play["tasks"]
        command = task["ansible.builtin.command"]
        assert command["argv"] == [
            "/usr/local/sbin/praho-etckeeper-commit",
            mode,
            "native.yml",
            "{{ native_operation_token }}",
        ]
        assert command["removes"] == "/usr/local/sbin/praho-etckeeper-commit"
        assert not {"failed_when", "ignore_errors", "when"} & set(task)


def test_platform_and_portal_hosts_install_etckeeper_inside_the_native_bracket() -> None:
    tasks = yaml.safe_load(COMMON.read_text())
    names = [task.get("name") for task in tasks]
    include = tasks[names.index("Keep /etc under version control")]
    assert names.index("Keep /etc under version control") > names.index("Install common packages")
    assert include["ansible.builtin.include_role"]["name"] == "etckeeper"
    assert include["vars"] == {
        "etckeeper_bracket_playbook": "{{ 'native.yml' if native_operation_token is defined else '' }}",
        "praho_run_id": "{{ native_operation_token | default('cli') }}",
    }


def run_id_trace(tmp_path: Path, *extra: str) -> list[str]:
    """Run the node playbooks' own id task, then read the fact twice, as the before and after steps do."""
    playbook = yaml.safe_load((ROOT / "services/platform/infrastructure/ansible/playbooks/virtualmin_quota.yml").read_text())
    (choose,) = [task for task in playbook[0]["tasks"] if task.get("name") == "Choose this run's etckeeper id"]
    reads = [{"ansible.builtin.debug": {"msg": "ID={{ praho_etckeeper_run_id }}"}} for _ in range(2)]
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [choose, *reads]}]
    path = tmp_path / f"trace-{len(list(tmp_path.glob('trace-*')))}.yml"
    path.write_text(yaml.safe_dump(play))
    controller = Path(sys.executable).with_name("ansible-playbook")
    result = execute(
        [str(controller), "-i", "localhost,", str(path), *extra],
        env={**os.environ, "ANSIBLE_STDOUT_CALLBACK": "json", "ANSIBLE_LOCALHOST_WARNING": "False"},
    )
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-2000:]
    tasks = json.loads(result.stdout)["plays"][0]["tasks"]
    return [task["hosts"]["localhost"]["msg"].removeprefix("ID=") for task in tasks[1:]]


def test_a_generated_run_id_is_fixed_for_the_run_and_unique_across_runs(tmp_path: Path) -> None:
    first = run_id_trace(tmp_path)
    second = run_id_trace(tmp_path)
    assert first[0] == first[1], "the before and after steps must see the same id"
    assert second[0] == second[1]
    assert first[0] != second[0], "two runs without praho_run_id must not share a record"
    for run_id in (first[0], second[0]):
        assert len(run_id) == len("cli-") + 16
        assert run_id.startswith("cli-") and run_id[4:].isalnum() and run_id[4:] == run_id[4:].lower()


def test_an_explicit_run_id_is_used_as_given(tmp_path: Path) -> None:
    assert run_id_trace(tmp_path, "-e", "praho_run_id=0123abcd") == ["0123abcd", "0123abcd"]


def resumed_run(tmp_path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    """A run resumed past the id chooser (--start-at-task): the hooks must still render."""
    playbook = yaml.safe_load((ROOT / "services/platform/infrastructure/ansible/playbooks/virtualmin_quota.yml").read_text())
    names = ("Choose this run's etckeeper id", "Record configuration changes made before this run", "Record this run's configuration changes")
    hooks = [task for task in playbook[0]["tasks"] if task.get("name") in names]
    assert [task["name"] for task in hooks] == list(names)
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": hooks}]
    path = tmp_path / "resumed.yml"
    path.write_text(yaml.safe_dump(play))
    controller = Path(sys.executable).with_name("ansible-playbook")
    return execute(
        [str(controller), "-i", "localhost,", str(path), "--start-at-task", names[2], *extra],
        env={**os.environ, "ANSIBLE_LOCALHOST_WARNING": "False"},
    )


@pytest.mark.parametrize("extra", [(), ("-e", "praho_run_id=0123abcd")])
def test_a_run_resumed_past_the_id_chooser_still_renders_its_hooks(tmp_path: Path, extra: tuple[str, ...]) -> None:
    result = resumed_run(tmp_path, *extra)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-2000:]


def test_an_after_step_without_a_run_id_warns_and_exits_0(node: Node) -> None:
    result = execute([SH, str(HELPER), "after", "virtualmin_quota.yml", ""], env=node.env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("praho-etckeeper: error after virtualmin_quota.yml (no run id")
    assert node.journal()[-1].endswith("result=error")


def test_a_before_step_without_a_run_id_refuses(node: Node) -> None:
    result = execute([SH, str(HELPER), "before", "virtualmin_quota.yml", ""], env=node.env)
    assert result.returncode != 0
    assert "no run id" in result.stderr
    assert not (node.state / "runs").exists() or not list((node.state / "runs").iterdir())


def test_an_explicit_cli_looking_id_supersedes_an_interrupted_run(node: Node) -> None:
    assert node.record("before", run="cli-manual").returncode == 0
    again = node.record("before", run="cli-manual")
    assert again.returncode == 0, again.stderr
    assert any(line.split()[1] == "superseded" for line in node.journal())


def test_a_generated_id_clash_is_refused_by_provenance(node: Node) -> None:
    generated = [SH, str(HELPER), "--generated", "before", "virtualmin_quota.yml", "x7"]
    assert execute(generated, env=node.env).returncode == 0
    clash = execute(generated, env=node.env)
    assert clash.returncode != 0
    assert "generated ids are never superseded" in clash.stderr


def test_an_unknown_leading_flag_is_ignored_with_a_notice(node: Node) -> None:
    """The hook argv contract is append-only: a newer playbook's flag must not abort an older helper."""
    (node.etc / "x.conf").write_text("x\n")
    before = execute([SH, str(HELPER), "--future-x", "--generated", "before", "virtualmin_quota.yml", RUN], env=node.env)
    assert before.returncode == 0, before.stderr
    assert "ignoring unknown option --future-x" in before.stderr
    assert before.stdout.startswith(f"praho-etckeeper: committed before virtualmin_quota.yml {RUN}")
    after = execute([SH, str(HELPER), "--future-y=1", "after", "virtualmin_quota.yml", RUN], env=node.env)
    assert after.returncode == 0, after.stderr
    assert "ignoring unknown option --future-y=1" in after.stderr
    assert after.stdout.startswith("praho-etckeeper: clean after")


def test_an_after_step_without_a_writable_tmpdir_still_records_and_never_fails(node: Node, tmp_path: Path) -> None:
    """A full or unwritable /tmp must not abort native.yml before customers return (PR #910)."""
    unwritable = tmp_path / "no-tmp"
    unwritable.mkdir(mode=0o500)
    assert node.record("before").returncode == 0
    (node.etc / "x.conf").write_text("x\n")
    after = node.record("after", TMPDIR=str(unwritable), FAKE_MKTEMP_FAIL="1")
    assert after.returncode == 0, after.stderr
    assert after.stdout.startswith(f"praho-etckeeper: committed after virtualmin_quota.yml {RUN}")

    assert node.record("before", run="feedc0de").returncode == 0
    (node.etc / ".git/index.lock").write_text("")
    failed = node.record(
        "after", run="feedc0de", TMPDIR=str(unwritable), FAKE_MKTEMP_FAIL="1", PRAHO_ETCKEEPER_INDEX_WAIT="1"
    )
    assert failed.returncode == 0, failed.stderr
    assert failed.stdout.startswith("praho-etckeeper: error after virtualmin_quota.yml feedc0de")
    assert node.journal()[-1].endswith("result=error")


def _etc_writes(tasks: list[dict[str, Any]], playbooks: Path) -> set[str]:
    """/etc paths a task list creates, changes or removes, following include_tasks into native/."""
    written: set[str] = set()
    for task in tasks:
        for section in ("block", "rescue", "always"):
            written |= _etc_writes(task.get(section, []), playbooks)
        for module in ("include_tasks", "ansible.builtin.include_tasks", "import_tasks", "ansible.builtin.import_tasks"):
            if module in task:
                included = task[module] if isinstance(task[module], str) else task[module]["file"]
                written |= _etc_writes(yaml.safe_load((playbooks / included).read_text()) or [], playbooks)
        for module in ("file", "copy", "template", "lineinfile", "blockinfile"):
            for name in (module, f"ansible.builtin.{module}"):
                spec = task.get(name)
                if isinstance(spec, dict):
                    path = str(spec.get("path") or spec.get("dest") or "")
                    if path.startswith("/etc/"):
                        written.add(path)
    return written


def test_nothing_native_yml_changes_after_its_after_commit_is_left_unattributed(tmp_path: Path) -> None:
    """The closing commit runs before customers return; what the last plays touch must be ignored churn (PR #910)."""
    playbooks = NATIVE.parent
    plays = yaml.safe_load(NATIVE.read_text())
    after = [play["name"] for play in plays].index("Record this native operation's configuration changes")
    written: set[str] = set()
    for play in plays[after + 1 :]:
        if "import_playbook" in play:
            for imported in yaml.safe_load((playbooks / play["import_playbook"]).read_text()):
                written |= _etc_writes(imported.get("tasks", []), playbooks)
        else:
            written |= _etc_writes(play.get("tasks", []), playbooks)
    assert written == {"/etc/praho-native/hold-portal"}
    values = defaults()
    rules = samples(tmp_path, "rules", values["etckeeper_churn_patterns"])
    result = check(
        "ignored",
        rules,
        samples(tmp_path, "ignore", [path.removeprefix("/etc/") for path in sorted(written)]),
        samples(tmp_path, "keep", []),
    )
    assert result.returncode == 0, result.stderr
    assert "praho-native/hold-portal" in values["etckeeper_must_ignore_churn_samples"]
