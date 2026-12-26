"""The Virtualmin panel runner: one /etc commit per post-change hook, recorded after the hook returned (#777).

The runner drains the markers the dispatcher drops, one at a time, through the shipped recording helper, here with
the fake etckeeper of test_etckeeper_role.py. The real package and systemd run in test_etckeeper_role_docker.py.
"""

from __future__ import annotations

import ast
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.deploy.test_etckeeper_role import HELPER, ROLE, ROOT, Node, execute, git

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


def test_a_claim_a_day_old_moves_to_failed(panel: Panel) -> None:
    name = panel.drop(epoch=int(time.time()) - 86401, directory="deferred")
    old = time.time() - 301
    os.utime(panel.queue / "deferred" / name, (old, old))
    assert f"{name} was not recorded within a day" in panel.run().stdout
    assert panel.entries("failed") == [name]
    assert panel.entries("pending") == panel.entries("deferred") == []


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
    name = panel.drop(epoch=1798300000, pid=9)
    panel.run()
    line = panel.node.journal()[-1]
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
    assert (runner["dest"], runner["mode"]) == ("/usr/local/libexec/praho-etckeeper-panel", "0700")
    queue = tasks["Create the panel recording queue"]
    assert queue["ansible.builtin.file"]["mode"] == "0700"
    assert set(queue["loop"]) == {"", "/pending", "/processing", "/deferred", "/failed", "/done"}
    service = tasks["Install the panel recording service"]["ansible.builtin.copy"]["content"]
    assert "StartLimitIntervalSec=0" in service
    assert "ExecStart=/usr/bin/python3 /usr/local/libexec/praho-etckeeper-panel" in service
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


def test_the_last_helper_call_finishes_inside_the_units_timeout() -> None:
    source = RUNNER.read_text()
    deadline = int(re.search(r"^DEADLINE = ([0-9]+)$", source, re.MULTILINE).group(1))
    helper = HELPER.read_text()
    lock = int(re.search(r"flock -w ([0-9]+) 9", helper).group(1))
    index = int(re.search(r"INDEX_WAIT=\$\{PRAHO_ETCKEEPER_INDEX_WAIT:-([0-9]+)\}", helper).group(1))
    service = tasks_named(yaml.safe_load(PANEL_TASKS.read_text()))["Install the panel recording service"]
    timeout = int(re.search(r"TimeoutStartSec=([0-9]+)", service["ansible.builtin.copy"]["content"]).group(1))
    # A margin for the commit itself: systemd must never stop a commit half way and leave git's index lock behind.
    assert deadline + lock + index + 30 <= timeout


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
