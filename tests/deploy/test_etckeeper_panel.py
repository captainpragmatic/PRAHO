"""The Virtualmin panel runner: one /etc commit per post-change hook, recorded after the hook returned (#777).

The runner drains the markers the dispatcher drops, one at a time, through the shipped recording helper, here with
the fake etckeeper of test_etckeeper_role.py. The real package and systemd run in test_etckeeper_role_docker.py.
"""

from __future__ import annotations

import ast
import fcntl
import importlib.util
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.deploy.test_etckeeper_role import HELPER, ROLE, ROOT, SH, Node, execute, git

RUNNER = ROLE / "files/praho-etckeeper-panel.py"


class Panel:
    """A node with the panel queue the role installs."""

    def __init__(self, tmp_path: Path) -> None:
        self.node = Node(tmp_path)
        self.queue = self.node.state / "panel"
        for name in ("pending", "processing", "deferred", "failed", "done"):
            (self.queue / name).mkdir(parents=True)
        self.env = {
            **self.node.env,
            "PRAHO_ETCKEEPER_PANEL_STATE": str(self.node.state),
            "PRAHO_ETCKEEPER_PANEL_HELPER": str(HELPER),
        }

    def drop(self, action: str = "CREATE_DOMAIN", domain: str = "example.com", epoch: int | None = None,
             pid: int = 4242, directory: str = "pending") -> str:
        """A marker as the dispatcher writes it: <epoch>-<pid>, holding the hook's action and domain."""
        name = f"{int(time.time()) if epoch is None else epoch}-{pid}"
        (self.queue / directory / name).write_text(f"{action}\n{domain}\n")
        return name

    def run(self, **env: str):
        result = execute([sys.executable, str(RUNNER)], env={**self.env, **env})
        assert result.returncode == 0, result.stderr
        return result

    def entries(self, directory: str) -> list[str]:
        return sorted(os.listdir(self.queue / directory))

    def subjects(self) -> list[str]:
        return self.node.subjects()


@pytest.fixture
def panel(tmp_path: Path) -> Panel:
    return Panel(tmp_path)


def test_a_marker_becomes_one_commit_and_its_claim_is_retired(panel: Panel) -> None:
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = panel.drop(epoch=int(time.time()) + 1)
    result = panel.run()
    assert f"{name} committed" in result.stdout
    assert panel.subjects()[0].startswith("virtualmin: after create-domain example.com (every /etc change since ")
    assert all(panel.entries(directory) == [] for directory in ("pending", "processing", "deferred", "done"))


def test_markers_are_recorded_one_at_a_time_oldest_first(panel: Panel) -> None:
    now = int(time.time()) + 1
    (panel.node.etc / "first.conf").write_text("1\n")
    second = panel.drop("MODIFY_DOMAIN", "second.example", epoch=now, pid=2)
    first = panel.drop("CREATE_DOMAIN", "first.example", epoch=now, pid=1)
    result = panel.run()
    # The first commit holds the tree as it is; the second event finds nothing left and is done without a commit.
    assert result.stdout.index(f"{first} committed") < result.stdout.index(f"{second} clean")
    assert [subject.split(" (")[0] for subject in panel.subjects()[:1]] == ["virtualmin: after create-domain first.example"]
    assert len(panel.subjects()) == 2
    assert panel.entries("pending") == panel.entries("processing") == []


def test_a_busy_writer_defers_a_claim_out_of_the_watched_queue_and_a_later_run_records_it(panel: Panel) -> None:
    panel.node.pkglock.write_text("")
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = panel.drop(epoch=int(time.time()) + 1)
    assert f"{name} deferred" in panel.run().stdout
    assert panel.entries("deferred") == [name]
    assert panel.entries("pending") == panel.entries("processing") == []
    panel.node.pkglock.unlink()
    # Within five minutes nothing is queued again.
    panel.run()
    assert panel.entries("deferred") == [name]
    old = time.time() - 301
    os.utime(panel.queue / "deferred" / name, (old, old))
    assert f"{name} committed" in panel.run().stdout
    assert panel.entries("deferred") == []
    assert panel.subjects()[0].startswith("virtualmin: after create-domain example.com")


def test_a_helper_error_defers_the_claim_and_never_loses_it(panel: Panel) -> None:
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = panel.drop()
    result = panel.run(FAKE_ETCKEEPER_REFUSE="1")
    assert f"{name} error" in result.stdout
    assert panel.entries("deferred") == [name]
    assert panel.entries("done") == []


def unwritable_panel_journal(panel: Panel) -> Path:
    """A panel journal no append can reach, root included: a directory where the file goes."""
    journal = panel.node.state / "panel-journal"
    journal.mkdir()
    return journal


def record_words(panel: Panel, event: str) -> list[str]:
    return (panel.queue / "done" / event).read_text().split()


def test_a_recording_whose_journal_line_fails_is_not_done_and_its_retry_journals_it_without_a_second_commit(
    panel: Panel,
) -> None:
    node = panel.node
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    event, when = f"{int(time.time())}-4242", str(int(time.time()))
    journal = unwritable_panel_journal(panel)
    argv = [SH, str(HELPER), "panel", "CREATE_DOMAIN", "example.com", event, when]
    failed = execute(argv, env=node.env)
    assert failed.returncode != 0
    # The commit landed, but without its journal line the event is not done: the record says so, and the runner
    # keeps the claim.
    assert record_words(panel, event)[1:] == ["committed", "unjournalled"]
    assert "could not append to the panel journal" in failed.stderr
    commits = node.subjects()
    assert commits[0].startswith("virtualmin: after create-domain example.com")
    journal.rmdir()
    retried = execute(argv, env=node.env)
    assert retried.stdout.startswith("praho-etckeeper: captured panel"), retried.stdout + retried.stderr
    assert node.subjects() == commits, "the retry finds the event's trailer and never commits it twice"
    lines = node.panel_journal()
    assert len(lines) == 1
    assert lines[0].split()[1:4] == ["panel", "virtualmin", event]
    assert lines[0].endswith("result=captured")
    assert (panel.queue / "done" / event).read_text().split()[1] == "captured"


def test_a_claim_whose_journal_line_failed_is_kept_and_a_later_run_journals_it_once(panel: Panel) -> None:
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = panel.drop(epoch=int(time.time()) + 1)
    journal = unwritable_panel_journal(panel)
    assert f"{name} error" in panel.run().stdout
    assert panel.entries("deferred") == [name]
    assert record_words(panel, name)[-1] == "unjournalled", "a recording never journalled must not retire its claim"
    head = git(panel.node.etc, "rev-parse", "HEAD")
    journal.rmdir()
    old = time.time() - 301
    os.utime(panel.queue / "deferred" / name, (old, old))
    assert f"{name} captured" in panel.run().stdout
    assert git(panel.node.etc, "rev-parse", "HEAD") == head
    lines = panel.node.panel_journal()
    assert [line.split()[3] for line in lines] == [name]
    assert lines[0].endswith("result=captured")
    assert all(panel.entries(directory) == [] for directory in ("pending", "processing", "deferred", "failed", "done"))


@pytest.mark.parametrize(
    "content",
    [
        # Records that are not whole: never taken as journalled, whatever left them.
        "",
        "garbage\n",
        "garbage clean\n",
        "2026-12-26T10:00:00Z\n",
        "2026-12-26T10:00:00Z committed extra\n",
        # "<time> clean unjournalled\n", cut short right after its result.
        "2026-12-26T10:00:00Z clean ",
        "2026-12-26T10:00:00Z clean",
    ],
)
def test_a_completion_record_that_does_not_read_as_journalled_is_journalled_on_retry(panel: Panel, content: str) -> None:
    name = panel.drop(directory="processing")
    (panel.queue / "done" / name).write_text(content)
    head = git(panel.node.etc, "rev-parse", "HEAD")
    (panel.node.etc / "unrelated.conf").write_text("a later hand edit\n")
    assert f"{name} captured" in panel.run().stdout
    assert git(panel.node.etc, "rev-parse", "HEAD") == head, "the record says it was recorded: no commit for it"
    lines = panel.node.panel_journal()
    assert [line.split()[3] for line in lines] == [name]
    assert lines[0].endswith("result=captured")
    assert panel.entries("processing") == panel.entries("done") == []


@pytest.mark.parametrize("kind", ["directory", "symlink"])
def test_a_completion_record_that_is_not_a_regular_file_is_moved_aside_and_work_continues(panel: Panel, kind: str) -> None:
    now = int(time.time()) + 1
    stuck = panel.drop(epoch=now, pid=1, directory="processing")
    entry = panel.queue / "done" / stuck
    if kind == "directory":
        entry.mkdir()
    else:
        # Never followed: what it points at reads as journalled, and must not retire the claim.
        target = panel.node.state / "elsewhere"
        target.write_text("2026-12-26T10:00:00Z committed\n")
        entry.symlink_to(target)
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    later = panel.drop(epoch=now, pid=2)
    result = panel.run()
    assert f"{stuck} committed" in result.stdout
    assert f"{later} clean" in result.stdout
    assert not os.path.lexists(entry)
    assert [name.startswith("invalid-") for name in panel.entries("failed")] == [True]
    assert panel.entries("processing") == panel.entries("pending") == panel.entries("deferred") == []


def test_a_completion_record_that_cannot_be_written_stops_the_helper_before_its_journal_line(panel: Panel) -> None:
    # Each step that writes the record stops the helper with its reason, before any journal line.
    node = panel.node
    (node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    event, when = f"{int(time.time())}-4242", str(int(time.time()))
    (panel.queue / "done" / f"{event}.tmp").mkdir()
    result = execute([SH, str(HELPER), "panel", "CREATE_DOMAIN", "example.com", event, when], env=node.env)
    assert result.returncode != 0
    assert "could not write the completion record" in result.stderr
    assert not (panel.queue / "done" / event).exists()
    assert not (node.state / "panel-journal").exists()


def test_a_clean_recording_whose_journal_line_failed_never_commits_a_later_edit_on_its_retry(panel: Panel) -> None:
    # Nothing to commit, so no trailer: only the stored outcome stops the retry from labelling a later edit with
    # this hook.
    name = panel.drop(epoch=int(time.time()) + 1)
    journal = unwritable_panel_journal(panel)
    assert f"{name} error" in panel.run().stdout
    assert record_words(panel, name)[1:] == ["clean", "unjournalled"]
    journal.rmdir()
    (panel.node.etc / "unrelated.conf").write_text("a later hand edit\n")
    old = time.time() - 301
    os.utime(panel.queue / "deferred" / name, (old, old))
    assert f"{name} captured" in panel.run().stdout
    assert panel.subjects() == ["Initial commit"]
    assert panel.node.panel_journal()[0].endswith("result=captured")


def test_a_journal_trim_that_fails_after_the_line_was_written_never_journals_the_event_twice(panel: Panel) -> None:
    (panel.node.state / "panel-journal").write_text("".join(f"2026-12-26T10:00:0{n}Z earlier line\n" for n in range(3)))
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = panel.drop(epoch=int(time.time()) + 1)
    trim = panel.node.state / "panel-journal.tmp"
    trim.mkdir()
    assert f"{name} error" in panel.run(PRAHO_ETCKEEPER_JOURNAL_LINES="2").stdout
    trim.rmdir()
    old = time.time() - 301
    os.utime(panel.queue / "deferred" / name, (old, old))
    assert f"{name} was already recorded" in panel.run(PRAHO_ETCKEEPER_JOURNAL_LINES="2").stdout
    lines = [line for line in panel.node.panel_journal() if f" {name} " in line]
    assert len(lines) == 1
    assert lines[0].endswith("result=committed")
    assert panel.entries("deferred") == panel.entries("done") == []


@pytest.mark.parametrize("directory", ["processing", "deferred"])
def test_a_claim_a_day_old_whose_commit_is_found_by_its_trailer_is_retired_without_the_helper(
    panel: Panel, tmp_path: Path, directory: str
) -> None:
    # No completion record (the helper stopped after its commit): an old claim never calls the helper.
    called = tmp_path / "helper-called"
    refusing = tmp_path / "refusing-helper"
    refusing.write_text(f"#!/bin/sh\ntouch {called}\nexit 1\n")
    refusing.chmod(0o755)
    name = panel.drop(epoch=int(time.time()) - 86401, directory=directory)
    (panel.node.etc / "virtualmin.conf").write_text("recorded\n")
    git(panel.node.etc, "add", "-A")
    git(panel.node.etc, "commit", "-q", "-m", "virtualmin: after create-domain example.com", "-m", f"PRAHO-Panel-Event: {name}")
    head = git(panel.node.etc, "rev-parse", "HEAD")
    (panel.node.etc / "apache2.conf").write_text("written today\n")
    assert f"{name} captured" in panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(refusing)).stdout
    assert not called.exists(), "a claim a day old without a record never calls the helper"
    assert not (panel.node.state / "panel-journal").exists()
    assert panel.entries("failed") == panel.entries(directory) == panel.entries("done") == []
    assert git(panel.node.etc, "rev-parse", "HEAD") == head


@pytest.mark.parametrize("directory", ["processing", "deferred"])
def test_a_claim_a_day_old_with_an_unjournalled_record_is_still_journalled_once(panel: Panel, directory: str) -> None:
    # Its journal append failed just before the claim turned a day old. The helper journals it from the record and
    # reads no tree, so today's edit is never committed under the old hook.
    name = panel.drop(epoch=int(time.time()) - 86401, directory=directory)
    (panel.queue / "done" / name).write_text("2026-12-26T10:00:00Z committed unjournalled\n")
    if directory == "deferred":
        old = time.time() - 301
        os.utime(panel.queue / "deferred" / name, (old, old))
    head = git(panel.node.etc, "rev-parse", "HEAD")
    (panel.node.etc / "apache2.conf").write_text("written today\n")
    assert f"{name} captured" in panel.run().stdout
    lines = panel.node.panel_journal()
    assert [line.split()[3] for line in lines] == [name]
    assert lines[0].endswith("result=captured")
    assert git(panel.node.etc, "rev-parse", "HEAD") == head
    assert panel.entries("failed") == panel.entries(directory) == panel.entries("done") == panel.entries("pending") == []


def test_a_journal_line_cut_short_by_a_full_disk_never_swallows_the_retry(panel: Panel) -> None:
    # The failed append wrote part of its line; the retry's line must still stand on its own.
    name = panel.drop(directory="processing")
    (panel.queue / "done" / name).write_text("2026-12-26T10:00:00Z committed unjournalled\n")
    cut = f"2026-12-26T10:00:00Z panel virtualmin {name} head="
    (panel.node.state / "panel-journal").write_text(cut)
    head = git(panel.node.etc, "rev-parse", "HEAD")
    assert f"{name} captured" in panel.run().stdout
    lines = panel.node.panel_journal()
    assert lines[0] == cut
    assert len(lines) == 2 and lines[1].split()[3] == name and lines[1].endswith("result=captured")
    assert git(panel.node.etc, "rev-parse", "HEAD") == head
    assert panel.entries("processing") == panel.entries("done") == []


@pytest.mark.parametrize("count", [1, 3, 7])
def test_notices_beside_a_result_are_logged_one_line_each_and_the_result_stands(
    panel: Panel, tmp_path: Path, count: int
) -> None:
    # Deferred runs left open, say: the event is still retired, and the operator sees which runs stay open.
    notices = [f"praho-etckeeper: could not journal the end of deferred run r{index}--p.yml; it stays open"
               for index in range(count)]
    stub = tmp_path / "noticing-helper"
    stub.write_text(
        '#!/bin/sh\necho "praho-etckeeper: clean panel virtualmin $5 head=x"\n'
        + "".join(f'echo "{notice}" >&2\n' for notice in notices)
    )
    stub.chmod(0o755)
    name = panel.drop()
    log = panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(stub)).stdout
    for notice in notices[:5]:
        assert f"{name} notice: {notice}" in log
    assert all(notice not in log for notice in notices[5:])
    assert (f"{name} notice: {count - 5} more not shown" in log) is (count > 5)
    assert f"{name} clean" in log
    assert panel.entries("pending") == panel.entries("processing") == panel.entries("deferred") == []


def test_a_journal_only_call_never_commits_even_when_its_record_is_gone(panel: Panel) -> None:
    # The runner saw an unjournalled record; if the helper then cannot find it, it fails for a retry, never commits.
    (panel.node.etc / "apache2.conf").write_text("written today\n")
    event, when = f"{int(time.time()) - 86401}-4242", str(int(time.time()) - 86401)
    result = execute([SH, str(HELPER), "--recorded", "panel", "CREATE_DOMAIN", "example.com", event, when], env=panel.node.env)
    assert result.returncode != 0
    assert "no completion record" in result.stderr
    assert panel.subjects() == ["Initial commit"]
    assert not (panel.node.state / "panel-journal").exists()


@pytest.mark.parametrize("age", [0, 86401])
def test_the_runner_asks_only_for_a_journal_line_when_the_record_is_unjournalled(
    panel: Panel, tmp_path: Path, age: int
) -> None:
    seen = tmp_path / "argv"
    stub = tmp_path / "recording-helper"
    stub.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {seen}\necho "praho-etckeeper: captured panel virtualmin $5 head=x"\n')
    stub.chmod(0o755)
    # A day-old claim too: only the flag keeps a failed record check in the helper from reaching the tree.
    name = panel.drop(epoch=int(time.time()) - age, directory="processing")
    (panel.queue / "done" / name).write_text("2026-12-26T10:00:00Z clean unjournalled\n")
    assert f"{name} captured" in panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(stub)).stdout
    assert seen.read_text().split("\n")[:2] == ["--recorded", "panel"]
    # A claim without a record is recorded as usual.
    fresh = panel.drop(pid=7)
    panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(stub))
    assert seen.read_text().split("\n")[:2] == ["panel", "CREATE_DOMAIN"]
    assert fresh not in panel.entries("pending")


def test_the_expiry_decision_reads_no_record_of_its_own(panel: Panel, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = load_runner(panel, monkeypatch)
    expired_claim = panel.drop(epoch=int(time.time()) - 86401, pid=1, directory="processing")
    healthy = panel.drop(pid=2)
    looked_up: list[str] = []

    def once(name: str) -> None:
        if name in looked_up:
            pytest.fail(f"the record of {name} was read twice")
        looked_up.append(name)

    monkeypatch.setattr(runner, "recorded", once)
    monkeypatch.setattr(runner, "committed_events", frozenset)
    monkeypatch.setattr(runner, "record", lambda _name, **_options: "committed")
    assert runner.main() == 0
    assert panel.entries("failed") == [expired_claim]
    assert healthy not in panel.entries("pending") + panel.entries("processing")


def test_a_day_old_deferred_claim_with_a_journalled_record_is_retired_by_the_sweep_alone(
    panel: Panel, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Its journal line is in (a trim failed after it). One read of the record retires it: a second read that failed
    # would have sent it to the helper, and journalled it again.
    runner = load_runner(panel, monkeypatch)
    name = panel.drop(epoch=int(time.time()) - 86401, directory="deferred")
    (panel.queue / "done" / name).write_text("2026-12-26T10:00:00Z committed\n")
    old = time.time() - 301
    os.utime(panel.queue / "deferred" / name, (old, old))
    real, reads = runner.recorded, []

    def read_once(claim: str) -> bool | None:
        if claim in reads:
            pytest.fail(f"the record of {claim} was read twice")
        reads.append(claim)
        return real(claim)

    monkeypatch.setattr(runner, "recorded", read_once)
    monkeypatch.setattr(runner, "record", lambda _name, **_options: pytest.fail("the helper ran for a journalled record"))
    assert runner.main() == 0
    assert panel.entries("deferred") == panel.entries("pending") == panel.entries("done") == panel.entries("failed") == []


def test_a_sweep_keeps_a_deferred_claim_whose_record_cannot_be_checked_and_goes_on(
    panel: Panel, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = load_runner(panel, monkeypatch)
    epoch = int(time.time()) - 86401
    stuck = panel.drop(epoch=epoch, pid=1, directory="deferred")
    unrecorded = panel.drop(epoch=epoch, pid=2, directory="deferred")
    real_lstat = os.lstat

    def failing_lstat(path, *arguments, **options):
        if Path(path) == runner.DONE / stuck:
            raise OSError(5, "Input/output error")
        return real_lstat(path, *arguments, **options)

    monkeypatch.setattr(runner.os, "lstat", failing_lstat)
    monkeypatch.setattr(runner, "committed_events", frozenset)
    runner.requeue_deferred(time.time())
    assert panel.entries("deferred") == [stuck]
    assert panel.entries("failed") == [unrecorded]


@pytest.mark.parametrize("directory", ["pending", "processing", "deferred"])
def test_a_claim_a_day_old_moves_to_failed_from_any_queue_state_without_being_recorded(
    panel: Panel, directory: str
) -> None:
    # After the units were stopped, or the host was off, for more than a day.
    name = panel.drop(epoch=int(time.time()) - 86401, directory=directory)
    old = time.time() - 301
    os.utime(panel.queue / directory / name, (old, old))
    # A change made today: an old hook must never label it.
    (panel.node.etc / "apache2.conf").write_text("written today\n")
    assert f"{name} was not recorded within a day" in panel.run().stdout
    assert panel.entries("failed") == [name]
    assert panel.entries("pending") == panel.entries("processing") == panel.entries("deferred") == []
    assert git(panel.node.etc, "log", "-1", "--format=%s").strip() == "Initial commit"


def test_an_old_claim_whose_commit_landed_before_its_record_is_retired_not_failed(panel: Panel) -> None:
    # The helper committed, then the host stopped before the completion record, for more than a day.
    name = panel.drop(epoch=int(time.time()) - 86401, directory="processing")
    (panel.node.etc / "virtualmin.conf").write_text("recorded\n")
    git(panel.node.etc, "add", "-A")
    git(panel.node.etc, "commit", "-q", "-m", "virtualmin: after create-domain example.com", "-m", f"PRAHO-Panel-Event: {name}")
    head = git(panel.node.etc, "rev-parse", "HEAD")
    (panel.node.etc / "apache2.conf").write_text("written today\n")
    assert f"{name} captured" in panel.run().stdout
    assert panel.entries("failed") == panel.entries("processing") == []
    assert git(panel.node.etc, "rev-parse", "HEAD") == head


def test_an_old_claim_already_recorded_is_retired_not_failed(panel: Panel) -> None:
    name = panel.drop(epoch=int(time.time()) - 86401, directory="processing")
    (panel.queue / "done" / name).write_text("2026-12-26T10:00:00Z committed\n")
    assert f"{name} was already recorded" in panel.run().stdout
    assert panel.entries("failed") == panel.entries("processing") == panel.entries("done") == []


def test_a_claim_left_by_a_killed_run_is_retired_by_its_completion_record(panel: Panel) -> None:
    name = panel.drop(directory="processing")
    (panel.queue / "done" / name).write_text("2026-12-26T10:00:00Z committed\n")
    (panel.node.etc / "unrelated.conf").write_text("a later hand edit\n")
    result = panel.run()
    assert f"{name} was already recorded" in result.stdout
    assert panel.subjects() == ["Initial commit"], "a recorded event never labels a later change"
    assert panel.entries("processing") == panel.entries("done") == []


def test_a_claim_left_after_its_commit_but_before_its_record_is_captured(panel: Panel) -> None:
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = panel.drop(epoch=int(time.time()) + 1)
    panel.run()
    # Put the claim back and lose its completion record, as a run killed between the two would.
    (panel.queue / "processing" / name).write_text("CREATE_DOMAIN\nexample.com\n")
    (panel.node.etc / "unrelated.conf").write_text("a later hand edit\n")
    assert f"{name} captured" in panel.run().stdout
    assert len(panel.subjects()) == 2


def test_anything_but_a_marker_in_the_queue_is_moved_aside_never_looped_on(panel: Panel) -> None:
    (panel.queue / "pending" / "notes.txt").write_text("x\n")
    (panel.queue / "processing" / "17983-x").write_text("x\n")
    panel.run()
    assert panel.entries("pending") == panel.entries("processing") == []
    assert len(panel.entries("failed")) == 2


def test_an_oversized_or_malformed_marker_is_read_bounded_and_still_recorded(panel: Panel) -> None:
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    name = f"{int(time.time()) + 1}-7"
    (panel.queue / "pending" / name).write_bytes(b"CREATE_DOMAIN\n" + b"a" * 5000 + b"\n\xff\xfe")
    assert f"{name} committed" in panel.run().stdout
    assert panel.subjects()[0].startswith("virtualmin: after create-domain unknown (every /etc change since ")


def test_a_nul_in_a_marker_is_recorded_as_unknown_and_later_work_still_runs(panel: Panel) -> None:
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    now = int(time.time()) + 1
    (panel.queue / "pending" / f"{now}-1").write_bytes(b"CREATE_\x00DOMAIN\nexam\x00ple.com\n")
    later = panel.drop("MODIFY_DOMAIN", "later.example", epoch=now, pid=2)
    result = panel.run()
    assert f"{now}-1 committed" in result.stdout
    assert f"{later} clean" in result.stdout
    assert panel.subjects()[0].startswith("virtualmin: after unknown unknown (every /etc change since ")
    assert panel.entries("processing") == panel.entries("pending") == []


def test_a_queue_entry_that_is_not_a_regular_file_is_moved_aside_and_work_continues(panel: Panel) -> None:
    now = int(time.time()) + 1
    os.mkfifo(panel.queue / "pending" / f"{now}-1")
    (panel.queue / "processing" / f"{now}-2").symlink_to(panel.queue / "nowhere")
    (panel.node.etc / "apache2.conf").write_text("written by Virtualmin\n")
    valid = panel.drop(epoch=now, pid=3)
    started = time.monotonic()
    result = panel.run()
    assert time.monotonic() - started < 30, "a FIFO must never block the runner"
    assert f"{valid} committed" in result.stdout
    assert panel.entries("pending") == panel.entries("processing") == []
    assert len(panel.entries("failed")) == 2


def test_a_stalled_helper_is_stopped_before_the_units_timeout_and_its_claim_is_kept(panel: Panel, tmp_path: Path) -> None:
    stalled = tmp_path / "stalled-helper"
    stalled.write_text("#!/bin/sh\nsleep 60\n")
    stalled.chmod(0o755)
    name = panel.drop()
    second = panel.drop(pid=4343, directory="processing")
    started = time.monotonic()
    result = panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(stalled), PRAHO_ETCKEEPER_PANEL_STOP_AFTER="3")
    assert time.monotonic() - started < 20
    assert "error" in result.stdout
    # Whatever was claimed is kept for a later run; nothing is lost and nothing loops.
    assert sorted(panel.entries("deferred") + panel.entries("processing") + panel.entries("pending")) == sorted(
        [name, second]
    )


def test_a_descendant_holding_the_helpers_output_never_keeps_the_runner_waiting(panel: Panel, tmp_path: Path) -> None:
    # A commit hook that started its own session and kept stderr open survives both signals to the helper's group.
    escaping = tmp_path / "escaping-helper"
    escaping.write_text(
        f"#!{sys.executable}\nimport signal, subprocess, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "subprocess.Popen(['sleep', '45'], start_new_session=True)\ntime.sleep(60)\n"
    )
    escaping.chmod(0o755)
    name = panel.drop()
    started = time.monotonic()
    panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(escaping), PRAHO_ETCKEEPER_PANEL_STOP_AFTER="2")
    assert time.monotonic() - started < 30
    assert panel.entries("deferred") == [name]


def test_a_child_that_ignores_sigterm_is_killed_even_after_the_helper_itself_stopped(
    panel: Panel, tmp_path: Path
) -> None:
    lock = tmp_path / "child.lock"
    started_file = tmp_path / "child.started"
    stubborn = tmp_path / "stubborn-child"
    # It holds a lock while it lives: a dead process holds none, even before its new parent reaps it.
    stubborn.write_text(
        f"#!{sys.executable}\nimport fcntl, signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"held = open({str(lock)!r}, 'w')\nfcntl.flock(held, fcntl.LOCK_EX)\n"
        f"open({str(started_file)!r}, 'w').close()\ntime.sleep(45)\n"
    )
    stubborn.chmod(0o755)
    helper = tmp_path / "helper-with-stubborn-hook"
    helper.write_text(f"#!/bin/sh\n{stubborn} &\nsleep 60\n")
    helper.chmod(0o755)
    panel.drop()
    started = time.monotonic()
    panel.run(PRAHO_ETCKEEPER_PANEL_HELPER=str(helper), PRAHO_ETCKEEPER_PANEL_STOP_AFTER="2")
    assert time.monotonic() - started < 30
    assert started_file.exists()
    with lock.open("w") as probe:
        for _ in range(50):
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.1)
        else:
            pytest.fail("the child that ignores SIGTERM is still alive")


def load_runner(panel: Panel, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("PRAHO_ETCKEEPER_PANEL_STATE", str(panel.node.state))
    spec = importlib.util.spec_from_file_location("praho_etckeeper_panel_under_test", RUNNER)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return runner


def test_no_pending_claim_starts_once_a_slow_scan_has_used_up_the_start_window(
    panel: Panel, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = load_runner(panel, monkeypatch)
    name = panel.drop()
    scan = runner.markers

    def slow_scan(directory: Path) -> list[str]:
        names = scan(directory)
        if directory == runner.PENDING:
            runner.STARTED = time.monotonic() - runner.LAST_START - 1
        return names

    monkeypatch.setattr(runner, "markers", slow_scan)
    monkeypatch.setattr(runner, "record", lambda _name, **_options: pytest.fail("a claim started after the start window"))
    assert runner.main() == 0
    assert panel.entries("pending") == [name]


def test_the_retry_time_is_stamped_before_a_claim_leaves_the_watched_queue(panel: Panel, monkeypatch) -> None:
    # A run killed right after moving a claim to deferred must not leave the old time on it: the next run would queue
    # it again at once.
    runner = load_runner(panel, monkeypatch)
    name = panel.drop(directory="processing")
    old = time.time() - 3600
    os.utime(panel.queue / "processing" / name, (old, old))
    real = os.replace

    def killed_after_the_move(source, target):
        real(source, target)
        raise SystemExit("killed")

    monkeypatch.setattr(runner.os, "replace", killed_after_the_move)
    monkeypatch.setattr(runner, "record", lambda _name, **_options: "deferred")
    with pytest.raises(SystemExit):
        runner.handle(name)
    assert time.time() - (panel.queue / "deferred" / name).stat().st_mtime < 60


def test_a_sweep_of_expired_deferred_claims_reads_the_history_once(panel: Panel, monkeypatch) -> None:
    # The sweep runs before the start window is checked: one slow history read per claim could use up the unit's
    # timeout before any live claim starts.
    runner = load_runner(panel, monkeypatch)
    names = [panel.drop(epoch=int(time.time()) - 86401, pid=pid, directory="deferred") for pid in (1, 2, 3)]
    reads = []
    monkeypatch.setattr(runner, "committed_events", lambda: reads.append(1) or frozenset({names[1]}))
    runner.requeue_deferred(time.time())
    assert reads == [1]
    assert panel.entries("failed") == sorted([names[0], names[2]])
    assert panel.entries("deferred") == []


@pytest.mark.parametrize("directory", ["pending", "deferred"])
def test_a_stale_completion_record_is_kept_while_its_claim_still_waits(
    panel: Panel, monkeypatch, directory: str
) -> None:
    runner = load_runner(panel, monkeypatch)
    name = panel.drop(directory=directory)
    record = panel.queue / "done" / name
    record.write_text("2026-12-26T10:00:00Z clean unjournalled\n")
    old = time.time() - 86401
    os.utime(record, (old, old))
    runner.clean_done(time.time())
    assert record.exists(), "the record is what retires the claim once it is a day old"


def test_a_completion_record_that_cannot_be_read_or_moved_aside_never_stops_the_queue(
    panel: Panel, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = load_runner(panel, monkeypatch)
    unreadable = panel.drop(pid=1, directory="processing")
    (panel.queue / "done" / unreadable).write_text("2026-12-26T10:00:00Z committed\n")
    stuck = panel.drop(pid=2, directory="processing")
    (panel.queue / "done" / stuck).mkdir()
    real_open, real_replace = os.open, os.replace

    def failing_open(path, *arguments, **options):
        if Path(path) == runner.DONE / unreadable:
            raise OSError(5, "Input/output error")
        return real_open(path, *arguments, **options)

    def failing_replace(source, target):
        if Path(source) == runner.DONE / stuck:
            raise OSError(5, "Input/output error")
        return real_replace(source, target)

    monkeypatch.setattr(runner.os, "open", failing_open)
    monkeypatch.setattr(runner.os, "replace", failing_replace)
    # A record that cannot be read is never taken as journalled: the helper journals it from the record.
    assert runner.recorded(unreadable) is False
    # One that cannot be moved aside keeps only its own claim waiting.
    monkeypatch.setattr(runner, "record", lambda _name, **_options: pytest.fail("the helper ran for an unchecked record"))
    runner.handle(stuck)
    assert panel.entries("deferred") == [stuck]


@pytest.mark.parametrize("age", [0, 86401])
def test_a_completion_record_whose_metadata_cannot_be_read_never_fails_the_run(
    panel: Panel, monkeypatch: pytest.MonkeyPatch, age: int
) -> None:
    runner = load_runner(panel, monkeypatch)
    # A day old too: the expiry decision reads no record of its own.
    stuck = panel.drop(epoch=int(time.time()) - age, pid=1, directory="processing")
    (panel.queue / "done" / stuck).write_text("2026-12-26T10:00:00Z committed\n")
    healthy = panel.drop(pid=2)
    real_lstat = os.lstat

    def failing_lstat(path, *arguments, **options):
        if Path(path) == runner.DONE / stuck:
            raise OSError(5, "Input/output error")
        return real_lstat(path, *arguments, **options)

    monkeypatch.setattr(runner.os, "lstat", failing_lstat)
    monkeypatch.setattr(runner, "record", lambda _name, **_options: "committed")
    # The record is checked by the claim, then again by the cleanup at the end of the run: neither stops it.
    assert runner.main() == 0
    assert panel.entries("deferred") == [stuck]
    assert healthy not in panel.entries("pending") + panel.entries("processing")
    assert (panel.queue / "done" / stuck).exists()


def test_a_host_without_the_queue_does_nothing(tmp_path: Path) -> None:
    node = Node(tmp_path)
    result = execute(
        [sys.executable, str(RUNNER)],
        env={**node.env, "PRAHO_ETCKEEPER_PANEL_STATE": str(node.state), "PRAHO_ETCKEEPER_PANEL_HELPER": str(HELPER)},
    )
    assert result.returncode == 0
    assert result.stdout == ""
    assert not (node.state / "panel").exists()


def test_stale_completion_records_are_cleaned(panel: Panel) -> None:
    stale = panel.drop(directory="done")
    old = time.time() - 86401
    os.utime(panel.queue / "done" / stale, (old, old))
    fresh = panel.drop(pid=5, directory="done")
    panel.run()
    assert panel.entries("done") == [fresh]


def test_the_runner_parses_under_python_3_10() -> None:
    ast.parse(RUNNER.read_text(), feature_version=(3, 10))


def test_the_helper_is_called_with_the_event_and_its_time(panel: Panel) -> None:
    epoch = int(time.time()) - 60
    name = panel.drop(epoch=epoch, pid=9)
    panel.run()
    line = panel.node.panel_journal()[-1]
    assert line.split()[1:4] == ["panel", "virtualmin", name]
    assert git(panel.node.etc, "log", "-1", "--format=%s").strip() == "Initial commit"


# --- what installs it ---------------------------------------------------------------------------------------------

PANEL_TASKS = ROLE / "tasks/panel.yml"
HARDEN = ROOT / "services/platform/infrastructure/ansible/playbooks/virtualmin_harden.yml"


def tasks_named(tasks: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {task["name"]: task for task in tasks}


def test_the_role_installs_the_runner_its_queue_and_its_units() -> None:
    tasks = tasks_named(yaml.safe_load(PANEL_TASKS.read_text()))
    runner = tasks["Install the panel recording runner"]["ansible.builtin.copy"]
    # Beside the role's other helpers: /usr/local/sbin exists on every Ubuntu host, so even a check-mode run on a
    # fresh Platform or Portal host (no /usr/local/libexec) can plan the copy.
    assert (runner["dest"], runner["mode"]) == ("/usr/local/sbin/praho-etckeeper-panel", "0700")
    assert "/usr/local/libexec" not in yaml.safe_dump(yaml.safe_load(PANEL_TASKS.read_text()))
    queue = tasks["Create the panel recording queue"]
    assert queue["ansible.builtin.file"]["mode"] == "0700"
    assert set(queue["loop"]) == {"", "/pending", "/processing", "/deferred", "/failed", "/done"}
    service = tasks["Install the panel recording service"]["ansible.builtin.copy"]["content"]
    assert "StartLimitIntervalSec=0" in service
    assert "ExecStart=/usr/bin/python3 /usr/local/sbin/praho-etckeeper-panel" in service
    trigger = tasks["Install the panel recording trigger"]["ansible.builtin.copy"]["content"]
    assert "DirectoryNotEmpty=/var/lib/praho-etckeeper/panel/pending" in trigger
    assert "DirectoryNotEmpty=/var/lib/praho-etckeeper/panel/processing" in trigger
    assert "deferred" not in trigger, "a deferred claim must never re-trigger the runner"
    assert "OnUnitActiveSec=5min" in tasks["Install the panel recording timer"]["ansible.builtin.copy"]["content"]
    started = tasks["Run the panel recording trigger and timer"]
    assert started["loop"] == ["praho-etckeeper-panel.path", "praho-etckeeper-panel.timer"]
    assert started["when"] == "not ansible_check_mode"
    main = tasks_named(yaml.safe_load((ROLE / "tasks/main.yml").read_text()))
    assert main["Record Virtualmin post-change hooks"]["ansible.builtin.import_tasks"] == "panel.yml"


def test_the_runner_stops_its_helper_itself_before_the_units_timeout() -> None:
    source = RUNNER.read_text()
    stop = int(re.search(r'"PRAHO_ETCKEEPER_PANEL_STOP_AFTER", "([0-9]+)"', source).group(1))
    grace = int(re.search(r"^STOP_GRACE = ([0-9]+)$", source, re.MULTILINE).group(1))
    assert re.search(r"^LAST_START = STOP_AFTER \* 2 // 3$", source, re.MULTILINE)
    starts = stop - stop * 2 // 3
    helper = HELPER.read_text()
    lock = int(re.search(r"flock -w ([0-9]+) 9", helper).group(1))
    index = int(re.search(r"INDEX_WAIT=\$\{PRAHO_ETCKEEPER_INDEX_WAIT:-([0-9]+)\}", helper).group(1))
    service = tasks_named(yaml.safe_load(PANEL_TASKS.read_text()))["Install the panel recording service"]
    timeout = int(re.search(r"TimeoutStartSec=([0-9]+)", service["ansible.builtin.copy"]["content"]).group(1))
    # The runner, not systemd, ends a slow helper, with SIGTERM first (git removes its lock files on it).
    assert stop + grace < timeout
    # A claim started at the last moment still has room for the helper's own lock and index waits.
    assert starts > lock + 2 * index


def test_hardening_ships_the_recording_only_where_the_role_keeps_history() -> None:
    tasks = yaml.safe_load(HARDEN.read_text())[0]["tasks"]
    names = [task["name"] for task in tasks]
    probe = tasks_named(tasks)["Read whether this node keeps /etc history"]
    assert probe["ansible.builtin.stat"]["path"] == "/var/lib/praho-etckeeper/installed"
    assert probe["check_mode"] is False
    install = tasks_named(tasks)["Install the Virtualmin post-change recording"]
    assert install["ansible.builtin.import_role"] == {"name": "etckeeper", "tasks_from": "panel"}
    assert install["when"] == "etckeeper_installed.stat.exists"
    assert names.index("Install the Virtualmin post-change recording") < names.index(
        "Record this run's configuration changes"
    ), "the run's after-commit records the units it installed"


def test_the_panel_tasks_never_touch_the_dispatcher_or_the_hook_configuration() -> None:
    # A base-profile node keeps its old dispatcher through a re-harden and makes no panel commits (ADR-0077).
    text = yaml.safe_dump(yaml.safe_load(PANEL_TASKS.read_text()))
    for forbidden in ("praho-usage-hook", "post_command", "virtual-server/config", "praho-tenant-policy"):
        assert forbidden not in text
