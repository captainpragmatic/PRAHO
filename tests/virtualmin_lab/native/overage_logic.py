"""Decisions of the database-overage acceptance (#776), free of Django, SSH and the clock.

The harness (overage_acceptance.py) observes the canary Platform and node, builds an Observation and asks
next_step() what to do. Facts that can't be seen again later (the hold verified, the tenant checks, each notice
reaching the owned sink) come from the run's recorded evidence; everything else is observed live each time.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

MODES = ("hold", "close")
WAITING_EXIT = 75  # EX_TEMPFAIL: nothing is wrong, the run needs real time to pass; run advance again later.
MIB = 1024 * 1024
# Real time each mode needs from setup: a reading (up to an hour), one grace day and the sweep, then for close
# 24 observed hours under the allowance and the release; with room for a late reading.
REQUIRED_HOURS = {"hold": 28, "close": 54}
DENIED = re.compile(r"\b(command denied|access denied)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Observation:
    settings_ready: bool = False
    account_ready: bool = False
    grown: bool = False
    episode_state: str | None = None  # The newest episode of the run's account, or None.
    opened_after_fill: bool = False  # Opened by a reading taken after the fill was written.
    close_reason: str = ""
    day0_accepted: bool = False
    day0_ticket: bool = False
    day0_sink: bool = False  # Evidence: the owned SMTP capture accepted the day-0 email.
    held_verified: bool = False  # Evidence or live: held, verified by the node, no sessions remaining.
    tenant_checked: bool = False  # Evidence: SELECT, DELETE and DROP worked and INSERT was refused.
    day14_accepted: bool = False
    day14_sink: bool = False
    shrunk: bool = False  # Evidence: the fill table was dropped.
    insert_after_close: bool = False
    insert_failed: bool = False  # Evidence: an INSERT worked while held; a resume never forgets it.
    grace_hours: float | None = None  # The episode's deadline minus its opening.
    hold_after_deadline: bool | None = None  # The hold was first verified at or after the deadline.
    close_span_hours: float | None = None  # From the drop to the close, in real time.
    deadline_at: str | None = None
    below_since: str | None = None


@dataclass(frozen=True)
class Step:
    kind: str  # act, wait, done or fail
    name: str
    reason: str = ""


def next_step(obs: Observation, mode: str) -> Step:  # noqa: C901, PLR0911, PLR0912 -- one ordered answer per phase
    if mode not in MODES:
        raise ValueError(f"Unknown mode {mode!r}; use one of {', '.join(MODES)}")
    for ready, name in ((obs.settings_ready, "setup"), (obs.account_ready, "account"), (obs.grown, "grow")):
        if not ready:
            return Step("act", name)
    if obs.episode_state is None or not obs.opened_after_fill:
        return Step("wait", "reading", "waiting for a collector reading over the allowance to open an episode")
    if obs.grace_hours is not None and obs.grace_hours < 24:
        return Step("fail", "grace", f"the grace was {obs.grace_hours:.1f} h, not at least one real day")
    if obs.insert_failed:
        return Step("fail", "tenant-checks", "an INSERT worked while the account was held")
    hold_complete = obs.held_verified and obs.tenant_checked and obs.day14_accepted and obs.day14_sink
    if obs.episode_state == "closed" and not (mode == "close" and obs.shrunk and hold_complete):
        if mode == "hold" and hold_complete:
            return Step("done", "hold")
        return Step("fail", "closed", f"the episode closed out of turn ({obs.close_reason or 'no reason'})")
    if not (obs.day0_accepted and obs.day0_ticket):
        return Step("wait", "day0", "waiting for the day-0 notice to be accepted and its ticket")
    if not obs.day0_sink:
        return Step("act", "verify-day0")
    if not obs.held_verified:
        return Step("wait", "hold", f"waiting for the hold after the deadline {obs.deadline_at or '(unknown)'}")
    if obs.hold_after_deadline is False:
        return Step("fail", "hold", f"the hold was verified before its deadline {obs.deadline_at}")
    if not obs.tenant_checked:
        return Step("act", "tenant-checks")
    if not obs.day14_accepted:
        return Step("wait", "day14", "waiting for the day-14 notice to be accepted")
    if not obs.day14_sink:
        return Step("act", "verify-day14")
    if mode == "hold":
        return Step("done", "hold")
    if not obs.shrunk:
        return Step("act", "shrink")
    if obs.episode_state != "closed":
        return Step(
            "wait", "close", f"waiting for 24 observed hours under the allowance (under since {obs.below_since})"
        )
    if obs.close_reason != "under_allowance":
        return Step("fail", "closed", f"the episode closed for {obs.close_reason}, not under_allowance")
    if obs.close_span_hours is not None and obs.close_span_hours < 24:
        return Step("fail", "closed", f"it closed {obs.close_span_hours:.1f} h after the drop, not after 24 observed hours")
    if not obs.insert_after_close:
        return Step("act", "insert-check")
    return Step("done", "close")


def fill_target_bytes(allowance: int, reading_total: int | None, reading_db: int | None) -> int:
    """Database bytes that put the account over its allowance, beyond the files it already has, with a margin."""
    if allowance <= 0:
        raise ValueError("An unlimited or unknown allowance can't be exceeded")
    files = max(0, reading_total - reading_db) if reading_total is not None and reading_db is not None else 0
    return max(0, allowance - files) + max(64 * MIB, allowance // 20)


def insert_refused(returncode: int, stderr: str) -> bool:
    """Only a privilege refusal proves the hold; any other failure (a lost connection) proves nothing."""
    return returncode != 0 and DENIED.search(stderr) is not None


def lifetime_enough(expires_at: datetime, now: datetime, mode: str) -> bool:
    return expires_at - now >= timedelta(hours=REQUIRED_HOURS[mode])


def require_native_canary(
    *, settings_module: str, vendor: str, database: str, configured_manifest: str | None, manifest: Path
) -> None:
    """The flag and the 1-day grace are written only into a disposable canary Platform, bound to this run's VM."""
    if (
        settings_module != "config.settings.native"
        or vendor != "postgresql"
        or not database.startswith("praho_native_")
        or configured_manifest is None
        or Path(configured_manifest).absolute() != manifest.absolute()
    ):
        raise ValueError("Use only the isolated native canary Platform (praho_native_ database) bound to this manifest")


class EvidenceLog:
    """Private run evidence like the qualification runs: logs/overage-NN-<phase>.log and one evidence JSON."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir
        self.logs, self.evidence_dir = run_dir / "logs", run_dir / "evidence"
        for directory in (run_dir, self.logs, self.evidence_dir):
            directory.mkdir(mode=0o700, exist_ok=True)
            directory.chmod(0o700)
        self.path = self.evidence_dir / "overage-acceptance.json"

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"phases": {}}
        return json.loads(self.path.read_text())

    def result(self, phase: str) -> Any:
        entry = self.load()["phases"].get(phase)
        return None if entry is None else entry["result"]

    def record(self, phase: str, result: Any) -> None:
        evidence = self.load()
        phases = evidence["phases"]
        at = datetime.now(UTC).isoformat()
        number = phases[phase]["number"] if phase in phases else len(phases) + 1
        phases[phase] = {"number": number, "at": at, "result": result}
        self._write(self.path, json.dumps(evidence, indent=2, sort_keys=True) + "\n")
        log = self.logs / f"overage-{number:02d}-{phase}.log"
        line = json.dumps({"at": at, "result": result}, sort_keys=True) + "\n"
        self._write(log, (log.read_text() if log.exists() else "") + line)

    def proof(self, name: str, value: dict[str, Any]) -> Path:
        path = self.evidence_dir / name
        self._write(path, json.dumps(value, indent=2, sort_keys=True) + "\n")
        return path

    @staticmethod
    def _write(path: Path, text: str) -> None:
        temporary = path.with_name(path.name + ".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        path.chmod(0o600)
