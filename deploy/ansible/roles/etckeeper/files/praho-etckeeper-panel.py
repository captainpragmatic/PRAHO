#!/usr/bin/python3
"""Record each Virtualmin post-change hook as one /etc commit, after the hook has returned (#777, ADR-0077).

Virtualmin waits for its post-change command, so the dispatcher (praho-usage-hook) only drops a marker,
panel/pending/<epoch>-<pid>, holding the hook's action and domain, and returns. This runner, started as root by
praho-etckeeper-panel.path (and every five minutes by its timer), records the markers one at a time, oldest first,
through `praho-etckeeper-commit panel`, which takes the PRAHO recording lock. It takes no Virtualmin lock and holds
nothing while it waits.

  committed, clean, captured, raced   the claim is retired
  deferred, an error, no answer       the claim moves to panel/deferred/, outside the watched directories; a run at
                                      least five minutes later queues it again, and a claim a day old moves to
                                      panel/failed/

A claim a killed run left in panel/processing/ is redone first: its completion record (panel/done/<event>, written by
the helper under the lock) or its commit trailer stops it from being recorded twice.

PRAHO_ETCKEEPER_PANEL_STATE and _HELPER exist for the tests; the unit runs with systemd's clean environment.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

STATE = Path(os.environ.get("PRAHO_ETCKEEPER_PANEL_STATE", "/var/lib/praho-etckeeper"))
HELPER = os.environ.get("PRAHO_ETCKEEPER_PANEL_HELPER", "/usr/local/sbin/praho-etckeeper-commit")
PANEL = STATE / "panel"
PENDING, PROCESSING, DEFERRED, FAILED, DONE = (
    PANEL / name for name in ("pending", "processing", "deferred", "failed", "done")
)
# <epoch>-<pid>, as the dispatcher names a marker; the event id the helper records.
MARKER = re.compile(r"([0-9]{1,12})-([0-9]{1,10})")
ANSWER = re.compile(r"praho-etckeeper: ([a-z]+) panel ")
TERMINAL = frozenset({"committed", "clean", "captured", "raced"})
MAX_MARKER_BYTES = 1024
RETRY_AFTER = 300
GIVE_UP_AFTER = 86400
STALE_DONE_AFTER = 86400
# No claim starts after this many seconds: the last helper call (its lock and index waits are 60 and 10 seconds) still
# finishes inside the unit's 300-second TimeoutStartSec, so systemd never stops a commit half way.
DEADLINE = 180


def epoch_of(name: str) -> str:
    return name.partition("-")[0]


def log(message: str) -> None:
    print(f"praho-etckeeper-panel: {message}", flush=True)


def markers(directory: Path) -> list[str]:
    """The directory's markers, oldest first. Anything else in a watched directory is moved aside, never looped on."""
    names = []
    for entry in sorted(os.listdir(directory)):
        if MARKER.fullmatch(entry):
            names.append(entry)
        elif directory in (PENDING, PROCESSING):
            log(f"moved aside an entry that is not a marker: {entry[:64]!r}")
            os.replace(directory / entry, FAILED / f"invalid-{time.time_ns()}")
    return sorted(names, key=lambda name: tuple(int(part) for part in name.split("-")))


def read_marker(path: Path) -> tuple[str, str]:
    """The hook's raw action and domain, bounded. The helper checks both; anything malformed becomes "unknown"."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(descriptor, MAX_MARKER_BYTES)
    finally:
        os.close(descriptor)
    lines = raw.decode("utf-8", "replace").split("\n")
    return (lines[0] if lines else ""), (lines[1] if len(lines) > 1 else "")


def record(name: str) -> str:
    """One helper call for one claimed event; its result word, or "error"."""
    action, domain = read_marker(PROCESSING / name)
    completed = subprocess.run(  # noqa: S603 -- the fixed root-owned helper, validated arguments by position
        [HELPER, "panel", action, domain, name, epoch_of(name)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    answer = ANSWER.match(completed.stdout)
    if completed.returncode != 0 or answer is None:
        log(f"{name} error: {(completed.stderr.strip() or completed.stdout.strip())[:300]}")
        return "error"
    return answer.group(1)


def retire(name: str) -> None:
    (PROCESSING / name).unlink(missing_ok=True)
    (DONE / name).unlink(missing_ok=True)


def handle(name: str) -> None:
    if (DONE / name).exists():
        log(f"{name} was already recorded; claim retired")
        retire(name)
        return
    try:
        result = record(name)
    except OSError as error:
        log(f"{name} error: {error}")
        result = "error"
    if result in TERMINAL:
        log(f"{name} {result}")
        retire(name)
        return
    log(f"{name} {result}; queued again in {RETRY_AFTER // 60} minutes")
    os.replace(PROCESSING / name, DEFERRED / name)
    os.utime(DEFERRED / name)


def requeue_deferred(now: float) -> None:
    for name in markers(DEFERRED):
        path = DEFERRED / name
        if now - int(epoch_of(name)) > GIVE_UP_AFTER:
            log(f"{name} was not recorded within a day; moved to failed")
            os.replace(path, FAILED / name)
        elif now - path.stat().st_mtime >= RETRY_AFTER:
            os.replace(path, PENDING / name)


def clean_done(now: float) -> None:
    for name in markers(DONE):
        path = DONE / name
        if now - path.stat().st_mtime > STALE_DONE_AFTER and not (PROCESSING / name).exists():
            path.unlink(missing_ok=True)


def main() -> int:
    if not PENDING.is_dir():
        return 0
    for directory in (PROCESSING, DEFERRED, FAILED, DONE):
        directory.mkdir(mode=0o700, exist_ok=True)
    started = time.monotonic()
    requeue_deferred(time.time())
    for name in markers(PROCESSING):
        handle(name)
    while time.monotonic() - started < DEADLINE:
        waiting = markers(PENDING)
        if not waiting:
            break
        try:
            os.replace(PENDING / waiting[0], PROCESSING / waiting[0])
        except FileNotFoundError:
            continue
        handle(waiting[0])
    clean_done(time.time())
    return 0


if __name__ == "__main__":
    sys.exit(main())
