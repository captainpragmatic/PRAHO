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
                                      panel/failed/, unless its completion record or its trailer says it was recorded

A claim a killed run left in panel/processing/ is redone first: its completion record (panel/done/<event>, written by
the helper under the lock) or its commit trailer among the last 50 commits stops it from being recorded twice.
processing/ is watched, so that recovery starts at once. The helper marks the record "unjournalled" until the event's
journal line is written. Only a journalled record retires a claim here; for an unjournalled one the helper is called
again, and it journals the stored outcome as "captured" without reading the tree again.

The runner stops a slow helper itself, SIGTERM first (git removes its lock files on it), well before the unit's
timeout, and keeps the claim for a later run.

PRAHO_ETCKEEPER_PANEL_STATE, _HELPER and _STOP_AFTER, and the helper's PRAHO_ETCKEEPER_ETC, exist for the tests; the
unit runs with systemd's clean environment.
"""

from __future__ import annotations

import os
import re
import signal
import stat
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

STATE = Path(os.environ.get("PRAHO_ETCKEEPER_PANEL_STATE", "/var/lib/praho-etckeeper"))
HELPER = os.environ.get("PRAHO_ETCKEEPER_PANEL_HELPER", "/usr/local/sbin/praho-etckeeper-commit")
ETC = Path(os.environ.get("PRAHO_ETCKEEPER_ETC", "/etc"))
GIT = "/usr/bin/git"
PANEL = STATE / "panel"
PENDING, PROCESSING, DEFERRED, FAILED, DONE = (
    PANEL / name for name in ("pending", "processing", "deferred", "failed", "done")
)
# <epoch>-<pid>, as the dispatcher names a marker; the event id the helper records.
MARKER = re.compile(r"([0-9]{1,12})-([0-9]{1,10})")
ANSWER = re.compile(r"praho-etckeeper: ([a-z]+) panel ")
TERMINAL = frozenset({"committed", "clean", "captured", "raced"})
# A journalled completion record, as the helper writes it. Until the journal line is in, it ends " unjournalled".
JOURNALLED = re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z (?:committed|clean|captured|raced)\n")
MAX_MARKER_BYTES = 1024
RETRY_AFTER = 300
GIVE_UP_AFTER = 86400
STALE_DONE_AFTER = 86400
# The runner ends any helper call this many seconds after it started, inside the unit's 300-second TimeoutStartSec, so
# systemd never stops a commit half way. After SIGTERM the helper gets STOP_GRACE seconds before SIGKILL.
STOP_AFTER = int(os.environ.get("PRAHO_ETCKEEPER_PANEL_STOP_AFTER", "270"))
STOP_GRACE = 10
# A helper's notices beside its result, logged one line each.
MAX_NOTICES = 5
# No claim starts in the last third: the helper's own lock and index waits (60 and 10 seconds) fit in it.
LAST_START = STOP_AFTER * 2 // 3
STARTED = time.monotonic()


def epoch_of(name: str) -> str:
    return name.partition("-")[0]


def log(message: str) -> None:
    print(f"praho-etckeeper-panel: {message}", flush=True)


def regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except FileNotFoundError:
        return False


def is_marker(directory: Path, entry: str) -> bool:
    """Whether the entry is a marker. Anything else in a queue directory is moved aside, never looped on. An entry that
    cannot be checked is left where it is for a later run: one entry never stops the queue."""
    try:
        if MARKER.fullmatch(entry) and regular(directory / entry):
            return True
        if directory != DONE:
            os.replace(directory / entry, FAILED / f"invalid-{time.time_ns()}")
            log(f"moved aside an entry that is not a marker: {entry[:64]!r}")
    except OSError as error:
        log(f"skipped an entry that could not be checked: {entry[:64]!r}: {error}")
    return False


def markers(directory: Path) -> list[str]:
    """The directory's markers, oldest first."""
    names = [entry for entry in sorted(os.listdir(directory)) if is_marker(directory, entry)]
    return sorted(names, key=lambda name: tuple(int(part) for part in name.split("-")))


def read_marker(path: Path) -> tuple[str, str]:
    """The hook's raw action and domain, bounded. The helper checks both; anything malformed becomes "unknown"."""
    # Never blocks on a FIFO, never follows a link, reads only a regular file.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("not a regular file")
        raw = os.read(descriptor, MAX_MARKER_BYTES)
    finally:
        os.close(descriptor)
    # A NUL cannot be an argument: it becomes a character the helper refuses, so the field reads "unknown".
    lines = raw.replace(b"\x00", b"?").decode("utf-8", "replace").split("\n")
    return (lines[0] if lines else ""), (lines[1] if len(lines) > 1 else "")


def group_alive(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def stop(process: subprocess.Popen[str]) -> None:
    """SIGTERM to the helper's own process group, then SIGKILL to whatever of the group is left after the grace.

    The whole group is watched, not only the helper: a commit hook that ignores SIGTERM can outlive it. The helper is
    reaped as it goes, so its own exit never counts as the group still running. No pipe is ever drained.
    """
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    deadline = time.monotonic() + STOP_GRACE
    while group_alive(process.pid) and time.monotonic() < deadline:
        process.poll()
        time.sleep(0.1)
    if group_alive(process.pid):
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    with suppress(subprocess.TimeoutExpired):
        process.wait(timeout=STOP_GRACE)
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            pipe.close()


def record(name: str, *, journal_only: bool = False) -> str:
    """One helper call for one claimed event; its result word, or "error". With journal_only (an unjournalled record
    exists) the helper only journals the event: it never reads the tree or commits."""
    action, domain = read_marker(PROCESSING / name)
    process = subprocess.Popen(  # noqa: S603 -- the fixed root-owned helper, validated arguments by position
        [HELPER, *(["--recorded"] if journal_only else []), "panel", action, domain, name, epoch_of(name)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=max(1.0, STOP_AFTER - (time.monotonic() - STARTED)))
    except subprocess.TimeoutExpired:
        # Its own process group: the helper and the git it runs stop together, SIGTERM first.
        stop(process)
        log(f"{name} error: the helper was stopped after {STOP_AFTER} seconds")
        return "error"
    answer = ANSWER.match(stdout)
    if process.returncode != 0 or answer is None:
        log(f"{name} error: {(stderr.strip() or stdout.strip())[:300]}")
        return "error"
    # Notices beside a result, such as a deferred run left open: each logged with the event, and the result stands.
    notices = [line.strip() for line in stderr.splitlines() if line.strip()]
    for line in notices[:MAX_NOTICES]:
        log(f"{name} notice: {line[:300]}")
    if len(notices) > MAX_NOTICES:
        log(f"{name} notice: {len(notices) - MAX_NOTICES} more not shown")
    return answer.group(1)


def retire(name: str, queue: Path = PROCESSING) -> None:
    (queue / name).unlink(missing_ok=True)
    (DONE / name).unlink(missing_ok=True)


def recorded(name: str) -> bool | None:
    """The helper's completion record: True once journalled, False while its journal line is missing, None without one.

    Only a whole journalled record, exactly as the helper writes it ("<UTC time> <result>" and a newline, with a result
    that retires a claim), is True. Anything else there (empty, cut short, unjournalled, unreadable) is False: the
    helper is called again, and journals it from the record. An entry that is not a regular file is never followed or
    read: it is moved aside, as anything in the queue that is not a marker is, and the claim has no record.
    """
    path = DONE / name
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        os.replace(path, FAILED / f"invalid-{time.time_ns()}")
        log(f"moved aside a completion record that is not a regular file: {name}")
        return None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            content = os.read(descriptor, MAX_MARKER_BYTES)
        finally:
            os.close(descriptor)
    except OSError:
        return False
    return JOURNALLED.fullmatch(content) is not None


def expired(name: str, now: float) -> bool:
    """A claim a day old without a completion record never calls the helper: it would label today's changes with an
    old hook. One with an unjournalled record still does: the helper only journals it from the record."""
    return now - int(epoch_of(name)) > GIVE_UP_AFTER


def committed_events() -> frozenset[str]:
    """The events whose own commit is among the last 50, by their exact trailers, as the helper checks them.

    Read-only: no git lock is taken. A history that cannot be read holds no event.
    """
    try:
        completed = subprocess.run(  # noqa: S603 -- fixed git binary, fixed arguments
            [GIT, "-C", str(ETC), "log", "-n", "50", "--format=%(trailers:key=PRAHO-Panel-Event,valueonly,unfold)"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    return frozenset(completed.stdout.split("\n")) if completed.returncode == 0 else frozenset()


def retire_expired(name: str, queue: Path, events: frozenset[str] | None = None) -> None:
    """A claim a day old without a completion record (checked by the caller) never calls the helper. Its trailer (a
    helper stopped after its commit, before its record) says whether it was recorded. A sweep of many such claims
    passes the trailers it read once."""
    if name in (committed_events() if events is None else events):
        log(f"{name} captured")
        retire(name, queue)
    else:
        log(f"{name} was not recorded within a day; moved to failed")
        os.replace(queue / name, FAILED / name)


def defer(name: str) -> None:
    log(f"{name} queued again in {RETRY_AFTER // 60} minutes")
    # Stamped before the move: a run killed between the two never leaves an old time on a deferred claim.
    os.utime(PROCESSING / name)
    os.replace(PROCESSING / name, DEFERRED / name)


def handle(name: str) -> None:
    try:
        done = recorded(name)
    except OSError as error:
        # Never a stop for the queue: this claim waits, and the next one is handled.
        log(f"{name} error: its completion record could not be checked: {error}")
        defer(name)
        return
    if done:
        log(f"{name} was already recorded; claim retired")
        retire(name)
        return
    # Pending and processing claims too: the units may have been stopped, or the host off, for more than a day. With an
    # unjournalled record the helper is called whatever the age: it journals the event from the record, reads no tree
    # and commits nothing.
    if done is None and expired(name, time.time()):
        retire_expired(name, PROCESSING)
        return
    try:
        result = record(name, journal_only=done is False)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        log(f"{name} error: {error}")
        result = "error"
    if result in TERMINAL:
        log(f"{name} {result}")
        retire(name)
        return
    log(f"{name} {result}")
    defer(name)


def requeue_deferred(now: float) -> None:
    # Read once per sweep, and only when a claim has expired: this runs before the start window is checked.
    events: frozenset[str] | None = None
    for name in markers(DEFERRED):
        path = DEFERRED / name
        try:
            # A claim a day old is settled here by its record, read once: journalled, it is retired; without one, its
            # trailer decides. With an unjournalled record it waits for its retry like any other claim.
            done = recorded(name) if expired(name, now) else False
            if done:
                log(f"{name} was already recorded; claim retired")
                retire(name, DEFERRED)
            elif done is None:
                if events is None:
                    events = committed_events()
                retire_expired(name, DEFERRED, events)
            elif now - path.stat().st_mtime >= RETRY_AFTER:
                os.replace(path, PENDING / name)
        except OSError as error:
            # Its completion record could not be checked: the claim stays deferred, and the sweep goes on.
            log(f"{name} error: {error}")


def clean_done(now: float) -> None:
    for name in markers(DONE):
        path = DONE / name
        try:
            waiting = any((queue / name).exists() for queue in (PENDING, PROCESSING, DEFERRED))
            if now - path.stat().st_mtime > STALE_DONE_AFTER and not waiting:
                path.unlink(missing_ok=True)
        except OSError as error:
            log(f"kept a completion record that could not be checked: {name}: {error}")


def main() -> int:
    if not PENDING.is_dir():
        return 0
    for directory in (PROCESSING, DEFERRED, FAILED, DONE):
        directory.mkdir(mode=0o700, exist_ok=True)
    requeue_deferred(time.time())
    for name in markers(PROCESSING):
        if time.monotonic() - STARTED >= LAST_START:
            return 0
        handle(name)
    while time.monotonic() - STARTED < LAST_START:
        waiting = markers(PENDING)
        # The scan itself takes time: the window is checked again before a claim starts.
        if not waiting or time.monotonic() - STARTED >= LAST_START:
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
