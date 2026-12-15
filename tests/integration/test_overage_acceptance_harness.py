"""The database-overage acceptance harness decides its next phase only from what it observed (#776).

The harness itself runs against an owned native VM for a day or more; this checks its decisions, guards and
evidence without one.
"""

from __future__ import annotations

import importlib.util
import json
import stat
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "overage_logic_under_test", ROOT / "tests/virtualmin_lab/native/overage_logic.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # Dataclasses resolve their annotations through the module registry.
    spec.loader.exec_module(module)
    return module


logic = _load()
MIB = 1024 * 1024


def observed(**fields: object):
    return replace(logic.Observation(), **fields)


# A run that has reached each point, in order.
READY = {"settings_ready": True, "account_ready": True, "grown": True}
OPENED = {**READY, "episode_state": "grace", "opened_after_fill": True}
NOTIFIED = {**OPENED, "day0_accepted": True, "day0_ticket": True, "day0_sink": True}
HELD = {**NOTIFIED, "episode_state": "held", "held_verified": True}
CHECKED = {**HELD, "tenant_checked": True}
HOLD_DONE = {**CHECKED, "day14_accepted": True, "day14_sink": True}


@pytest.mark.parametrize(
    ("fields", "kind", "name"),
    [
        ({}, "act", "setup"),
        ({"settings_ready": True}, "act", "account"),
        ({"settings_ready": True, "account_ready": True}, "act", "grow"),
        (READY, "wait", "reading"),
        ({**READY, "episode_state": "grace"}, "wait", "reading"),  # An episode from before the fill proves nothing.
        (OPENED, "wait", "day0"),
        ({**OPENED, "day0_accepted": True}, "wait", "day0"),  # Accepted, but no ticket yet.
        ({**OPENED, "day0_accepted": True, "day0_ticket": True}, "act", "verify-day0"),
        (NOTIFIED, "wait", "hold"),
        ({**NOTIFIED, "episode_state": "holding"}, "wait", "hold"),
        ({**NOTIFIED, "episode_state": "held"}, "wait", "hold"),  # Held, but not yet verified with no sessions.
        (HELD, "act", "tenant-checks"),
        (CHECKED, "wait", "day14"),
        ({**CHECKED, "day14_accepted": True}, "act", "verify-day14"),
        (HOLD_DONE, "done", "hold"),
    ],
)
def test_the_hold_run_moves_one_observed_step_at_a_time(fields, kind, name):
    step = logic.next_step(observed(**fields), "hold")
    assert (step.kind, step.name) == (kind, name)


@pytest.mark.parametrize(
    ("fields", "kind", "name"),
    [
        (HOLD_DONE, "act", "shrink"),
        ({**HOLD_DONE, "shrunk": True}, "wait", "close"),
        ({**HOLD_DONE, "shrunk": True, "episode_state": "releasing"}, "wait", "close"),
        ({**HOLD_DONE, "shrunk": True, "episode_state": "closed", "close_reason": "under_allowance"}, "act", "insert-check"),
        (
            {
                **HOLD_DONE,
                "shrunk": True,
                "episode_state": "closed",
                "close_reason": "under_allowance",
                "insert_after_close": True,
            },
            "done",
            "close",
        ),
    ],
)
def test_the_close_run_continues_past_the_hold(fields, kind, name):
    step = logic.next_step(observed(**fields), "close")
    assert (step.kind, step.name) == (kind, name)


def test_a_waiting_step_says_what_it_waits_for():
    step = logic.next_step(observed(**NOTIFIED, deadline_at="2026-11-21T10:00:00+00:00"), "hold")
    assert step.kind == "wait" and "2026-11-21T10:00:00+00:00" in step.reason
    step = logic.next_step(observed(**HOLD_DONE, shrunk=True, below_since="2026-11-22T08:00:00+00:00"), "close")
    assert step.kind == "wait" and "2026-11-22T08:00:00+00:00" in step.reason


@pytest.mark.parametrize(
    ("fields", "mode"),
    [
        ({**OPENED, "episode_state": "closed", "close_reason": "waived"}, "hold"),
        ({**NOTIFIED, "episode_state": "closed", "close_reason": "under_allowance"}, "hold"),
        ({**HOLD_DONE, "episode_state": "closed", "close_reason": "under_allowance"}, "close"),  # Closed before the drop.
        ({**HOLD_DONE, "shrunk": True, "episode_state": "closed", "close_reason": "waived"}, "close"),
    ],
)
def test_an_episode_that_closes_out_of_turn_fails_the_run(fields, mode):
    assert logic.next_step(observed(**fields), mode).kind == "fail"


def test_an_unknown_mode_refuses():
    with pytest.raises(ValueError, match="mode"):
        logic.next_step(observed(), "fast")


def test_the_fill_covers_the_allowance_beyond_the_files_with_a_margin():
    allowance = 1024 * MIB
    # Files of 100 MiB already count toward the allowance; the margin is the larger of 64 MiB and 5%.
    assert logic.fill_target_bytes(allowance, 150 * MIB, 50 * MIB) == allowance - 100 * MIB + 64 * MIB
    assert logic.fill_target_bytes(4096 * MIB, None, None) == 4096 * MIB + 4096 * MIB // 20
    assert logic.fill_target_bytes(allowance, 10 * MIB, 20 * MIB) == allowance + 64 * MIB  # Files never negative.
    with pytest.raises(ValueError, match="allowance"):
        logic.fill_target_bytes(0, None, None)  # Unlimited: nothing can go over it.


@pytest.mark.parametrize(
    ("returncode", "stderr", "refused"),
    [
        (1, "ERROR 1142 (42000) at line 1: INSERT command denied to user 'x'@'localhost' for table `d`.`t`", True),
        (1, "ERROR 1044 (42000): Access denied for user 'x'@'localhost' to database 'd'", True),
        (0, "", False),
        (1, "ERROR 2002 (HY000): Can't connect to local server through socket", False),  # Not a refusal: unknown.
    ],
)
def test_only_a_privilege_refusal_counts_as_a_held_insert(returncode, stderr, refused):
    assert logic.insert_refused(returncode, stderr) is refused


def test_the_vm_must_outlive_the_whole_mode():
    now = datetime(2026, 11, 20, 12, tzinfo=UTC)
    assert logic.lifetime_enough(now + timedelta(hours=30), now, "hold")
    assert not logic.lifetime_enough(now + timedelta(hours=27), now, "hold")
    assert not logic.lifetime_enough(now + timedelta(hours=30), now, "close")
    assert logic.lifetime_enough(now + timedelta(hours=54), now, "close")


def test_only_the_isolated_native_platform_may_run_the_harness(tmp_path):
    manifest = tmp_path / "vm.json"
    good = {
        "settings_module": "config.settings.native",
        "vendor": "postgresql",
        "database": "praho_native_overage",
        "configured_manifest": str(manifest),
        "manifest": manifest,
    }
    logic.require_native_canary(**good)
    for change in (
        {"settings_module": "config.settings.prod"},
        {"vendor": "sqlite"},
        {"database": "praho"},
        {"database": "praho_staging"},
        {"configured_manifest": None},
        {"configured_manifest": str(tmp_path / "other.json")},
    ):
        with pytest.raises(ValueError, match="canary"):
            logic.require_native_canary(**{**good, **change})


def test_evidence_is_private_cumulative_and_numbered_like_the_qualification_runs(tmp_path):
    log = logic.EvidenceLog(tmp_path / "run")
    log.record("setup", {"grace_days": 1})
    log.record("grow", {"fill_bytes": 5})
    log.record("grow", {"fill_bytes": 7})  # A resumed phase appends to its own log and keeps the newest result.
    evidence = json.loads((tmp_path / "run/evidence/overage-acceptance.json").read_text())
    assert evidence["phases"]["setup"]["result"] == {"grace_days": 1}
    assert evidence["phases"]["grow"]["result"] == {"fill_bytes": 7}
    assert [path.name for path in sorted((tmp_path / "run/logs").iterdir())] == [
        "overage-01-setup.log",
        "overage-02-grow.log",
    ]
    assert (tmp_path / "run/logs/overage-02-grow.log").read_text().count("\n") == 2
    for path in (tmp_path / "run", tmp_path / "run/evidence", tmp_path / "run/logs"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    for path in [*(tmp_path / "run/evidence").iterdir(), *(tmp_path / "run/logs").iterdir()]:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert log.result("grow") == {"fill_bytes": 7}
    assert log.result("tenant-checks") is None


def _harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "overage_acceptance_under_test", ROOT / "tests/virtualmin_lab/native/overage_acceptance.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class StubRun:
    """The run's observations in order, and the acts it was asked to do."""

    def __init__(self, tmp_path: Path, observations: list[object], *, waiting_act: bool = False) -> None:
        harness = _harness()
        self.waiting = harness.Waiting
        self.module = harness
        self.observations, self.acts, self.waiting_act = list(observations), [], waiting_act
        self.mode = "hold"
        self.evidence = harness.logic.EvidenceLog(tmp_path / "run")
        self.authority = type("Authority", (), {"manifest": {"run": "run-id"}})()

    def observe(self):
        return self.observations.pop(0) if len(self.observations) > 1 else self.observations[0]

    def act(self, name: str) -> None:
        self.acts.append(name)
        if self.waiting_act:
            raise self.waiting("the allowance is not verified yet")


def test_advance_acts_then_moves_on_and_finishes_with_a_proof(tmp_path):
    run = StubRun(tmp_path, [observed(**{**CHECKED, "day14_accepted": True}), observed(**HOLD_DONE)])
    assert run.module.advance(run, wait_minutes=0, poll_seconds=1) == 0
    assert run.acts == ["verify-day14"]
    proof = json.loads((tmp_path / "run/evidence/overage-acceptance-proof.json").read_text())
    assert (proof["mode"], proof["outcome"], proof["run"]) == ("hold", "hold", "run-id")


def test_advance_exits_waiting_when_real_time_must_pass(tmp_path, capsys):
    run = StubRun(tmp_path, [observed(**NOTIFIED, deadline_at="2026-11-21T10:00:00+00:00")])
    assert run.module.advance(run, wait_minutes=0, poll_seconds=1) == logic.WAITING_EXIT
    assert "2026-11-21T10:00:00+00:00" in capsys.readouterr().out
    assert not (tmp_path / "run/evidence/overage-acceptance-proof.json").exists()


def test_an_act_that_must_wait_is_a_wait_not_a_failure(tmp_path, capsys):
    run = StubRun(tmp_path, [observed(settings_ready=True)], waiting_act=True)
    assert run.module.advance(run, wait_minutes=0, poll_seconds=1) == logic.WAITING_EXIT
    assert "not verified yet" in capsys.readouterr().out


def test_a_failed_run_records_why_and_exits_one(tmp_path):
    run = StubRun(tmp_path, [observed(**{**OPENED, "episode_state": "closed", "close_reason": "waived"})])
    assert run.module.advance(run, wait_minutes=0, poll_seconds=1) == 1
    assert run.evidence.result("failure")["reason"] == "the episode closed out of turn (waived)"


@pytest.mark.parametrize(
    ("fields", "mode", "reason"),
    [
        ({**OPENED, "grace_hours": 0.5}, "hold", "grace"),  # A clock that moved, or a grace setting that didn't take.
        ({**HELD, "hold_after_deadline": False}, "hold", "deadline"),  # Held before the deadline.
        ({**HELD, "insert_failed": True}, "hold", "INSERT"),  # A held INSERT that worked stays a failure on resume.
        (
            {**HOLD_DONE, "shrunk": True, "episode_state": "closed", "close_reason": "under_allowance", "close_span_hours": 2},
            "close",
            "24",
        ),
    ],
)
def test_the_time_boundaries_and_a_failed_insert_fail_the_run(fields, mode, reason):
    step = logic.next_step(observed(**fields), mode)
    assert step.kind == "fail" and reason in step.reason


def test_the_boundaries_pass_when_real_time_was_respected():
    assert logic.next_step(observed(**HELD, grace_hours=24.0, hold_after_deadline=True), "hold").name == "tenant-checks"
    closed = {**HOLD_DONE, "shrunk": True, "episode_state": "closed", "close_reason": "under_allowance"}
    assert logic.next_step(observed(**closed, close_span_hours=24.5), "close").name == "insert-check"
