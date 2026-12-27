#!/usr/bin/env python3
"""Which /etc files changed since the last clean observation, and which etckeeper commits touched them (#777).

    praho-etckeeper-explain.py head
    praho-etckeeper-explain.py explain [--expect-head SHA] [--since-head SHA] [--journal-playbook NAME]
                                       [--tenant-b64 BASE64] [--format json|text]

Shipped with each run (ansible.builtin.script), like the security inspector, so Platform never executes a copy left
on the node. Read-only: it reads the history and the working tree's status, never takes the PRAHO recording lock or
git's index lock (GIT_OPTIONAL_LOCKS=0), and writes nothing. Only file names and commit subjects leave the node,
bounded, never a diff or a file's contents: /etc holds secrets (ADR-0077).

The boundary is, in order: --since-head (the head Platform recorded at the start of the last clean observation) when
it is an ancestor of HEAD; else the journal's last completed run of --journal-playbook (approximate: a completed run
is not proof the node was clean); else the last 20 commits. --tenant-b64 carries the tenant baseline report, as raw
JSON, as its PRAHO_TENANT_V1 row, or inside a whole inspection; the drifted accounts' files are listed first.
--expect-head is the head read when the observation started. The explainer resolves HEAD once, reads only up to
that commit, and reads HEAD again after its last read: "stable" means all three are the same commit.

PRAHO_EXPLAIN_ETC and PRAHO_EXPLAIN_JOURNAL exist for the tests.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ETC = Path(os.environ.get("PRAHO_EXPLAIN_ETC", "/etc"))
GIT = "/usr/bin/git"
JOURNAL = Path(os.environ.get("PRAHO_EXPLAIN_JOURNAL", "/var/lib/praho-etckeeper/journal"))
BUDGET_SECONDS = 10
MAX_FILES = 10
MAX_COMMITS = 3
MAX_SUBJECT = 100
MAX_PATH = 160
MAX_OUTPUT = 8192
MAX_TEXT = 1024
NO_BOUNDARY_COMMITS = 20
MAX_LOG_COMMITS = 2000
MAX_DOMAIN_FILES = 5000
MAX_DOMAIN_BYTES = 65536
MAX_INPUT = 65536
MAX_JOURNAL_BYTES = 2 * 1024 * 1024
FIRST_PRINTABLE = 32
LAST_PRINTABLE = 126
LOG_FIELDS = 3  # sha, commit time, subject
STATUS_PREFIX = 3  # porcelain "XY " before the path
TENANT_ROW = "PRAHO_TENANT_V1 "
SHA = re.compile(r"[0-9a-f]{40}")
PLAYBOOK = re.compile(r"[a-z0-9_.-]{1,64}")
# The recording helper writes `date -u +%Y-%m-%dT%H:%M:%SZ`; any other time is not a journal line it wrote. It writes
# head=none when it cannot read HEAD: such a line is still read, so it can stand as a run's nearest opening line.
JOURNAL_LINE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) (before|bootstrap|after|closed) (\S+) (\S+)"
    r" head=([0-9a-f]{40}|none) result=(\S+)"
)
# Each record is printed as NUL, separator, full commit id. It starts the output or follows the NUL that ends the
# previous record, so its start is an empty NUL-terminated token: a file name is never empty, and git refuses a NUL
# in a commit message, so neither a subject nor a file name can look like the start of a record.
LOG_RECORD = re.compile(rb"(?:\A|(?<=\x00))\x00\x1e(?=[0-9a-f]{40}\x1f)")
# After a re-initialised history the journal names commits that no longer exist: try only the newest few.
MAX_JOURNAL_CANDIDATES = 5
# A review boundary leaves out the own commits of every hardening run completed after it, up to the newest few. An
# older run's own commit is listed: shown, never hidden.
MAX_LEFT_OUT_RUNS = 20
COMPLETED = {"after": frozenset({"committed", "clean", "raced"}), "closed": frozenset({"deferred-closed"})}
# A before-step that committed (or found nothing to commit) left every earlier change below its head.
CAPTURED = frozenset({"committed", "clean"})
# The lines that open a run's record. Only a before-step can have captured the changes made before the run.
OPENING = frozenset({"before", "bootstrap"})
# Only an after-step that made the run's own commit leaves anything out. A raced or deferred run's changes went into
# another writer's commit, which stays listed.
OWN_COMMIT = "committed"
DRIFT_ENTRY = re.compile(r"([0-9]{1,20}):([a-z_]{1,32})")
DOMAIN_ID = re.compile(r"[0-9]{1,20}")
DOMAIN_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
# etckeeper's post-install subject quotes the command line the operator ran: arbitrary input, so it is never shown.
APT_COMMAND = re.compile(r'^(committing changes in /etc made by )".*', re.DOTALL)
USER_DATABASE = frozenset({"passwd", "shadow", "group", "gshadow"})
USER_CONTROLS = frozenset({"shell", "gecos"})
METADATA = ".etckeeper"

_deadline = time.monotonic() + BUDGET_SECONDS


class HistoryUnavailableError(Exception):
    """The history could not be read within the budget."""


def git(*arguments: str, required: bool = False) -> bytes | None:
    """Run one read-only git command in /etc; None when git says no (a non-ancestor, an unborn HEAD).

    A required read that fails (a missing object, a corrupt index) makes the whole answer unreadable: a partial read
    must never look like no change.
    """
    remaining = _deadline - time.monotonic()
    if remaining <= 0:
        raise HistoryUnavailableError("timeout")
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update({"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    try:
        completed = subprocess.run(  # noqa: S603 -- fixed git argv; refs are validated before they get here
            [GIT, "-C", str(ETC), "-c", "core.quotepath=off", *arguments],
            capture_output=True,
            timeout=remaining,
            check=False,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        raise HistoryUnavailableError("timeout") from None
    except OSError:
        raise HistoryUnavailableError("git unavailable") from None
    if completed.returncode == 0:
        return completed.stdout
    if required:
        raise HistoryUnavailableError("unreadable")
    return None


def head() -> str | None:
    value = git("rev-parse", "--verify", "-q", "HEAD")
    text = value.decode("ascii", "replace").strip() if value else ""
    return text if SHA.fullmatch(text) else None


def is_ancestor(sha: str, tip: str) -> bool:
    return git("merge-base", "--is-ancestor", sha, tip) is not None


def commit_time(sha: str) -> str | None:
    value = git("show", "-s", "--format=%ct", sha)
    return iso(int(value)) if value and value.strip().isdigit() else None


def iso(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def printable(text: str, limit: int) -> str:
    cleaned = "".join(
        character if FIRST_PRINTABLE <= ord(character) <= LAST_PRINTABLE else " " if character in "\t\n\r" else "?"
        for character in text
    )
    return cleaned[:limit]


def subject_of(raw: bytes) -> str:
    return printable(APT_COMMAND.sub(r'\1"..."', raw.decode("utf-8", "replace")), MAX_SUBJECT)


def path_of(raw: bytes) -> str | None:
    """A listable path: printable ASCII and bounded. Anything else is counted, never shown."""
    if not raw or len(raw) > MAX_PATH or any(byte < FIRST_PRINTABLE or byte > LAST_PRINTABLE for byte in raw):
        return None
    return raw.decode("ascii")


Span = tuple[str, str, str]


def own_span(parsed: list[tuple[str, ...]], index: int) -> Span | None:
    """The span of a completed run's own commit, if it made one: (the head its before-step captured, its after head,
    its own commit's subject).

    The run's nearest opening line only: a retry with the same id may have deferred, read no HEAD or been opened by the
    role's bootstrap, and an earlier attempt's captured head would then leave out changes made in between. Its head
    must also lead to the run's end: after a rollback it may not.
    """
    _, mode, playbook, run, sha, result = parsed[index]
    nearest = next(
        (entry for entry in reversed(parsed[:index]) if entry[1] in OPENING and entry[2:4] == (playbook, run)),
        None,
    )
    if (
        mode == "after"
        and result == OWN_COMMIT
        and nearest is not None
        and nearest[1] == "before"
        and SHA.fullmatch(nearest[4])
        and nearest[5] in CAPTURED
        and is_ancestor(nearest[4], sha)
    ):
        return nearest[4], sha, f"praho: {playbook} {run}"
    return None


def journal_boundary(playbook: str, tip: str, review: str | None = None) -> tuple[str, str, list[Span]] | None:
    """The head and time of the playbook's last completed run, and, given a review head, the spans of the own commits
    of the completed runs after it, newest first.

    A run that changed nothing has no commit of its own, but the runs before it may: every completed run after the
    review is read, not only the last one, so a repeat run never brings back an earlier run's changes as drift.
    """
    if not PLAYBOOK.fullmatch(playbook):
        return None
    try:
        with JOURNAL.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - MAX_JOURNAL_BYTES))
            lines = stream.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    parsed = [match.groups() for line in lines if (match := JOURNAL_LINE.match(line))]
    found: tuple[str, str] | None = None
    spans: list[Span] = []
    tried = read = 0
    for index in range(len(parsed) - 1, -1, -1):
        at, mode, name, _, sha, result = parsed[index]
        if name != playbook or result not in COMPLETED.get(mode, frozenset()) or not SHA.fullmatch(sha):
            continue
        in_history = is_ancestor(sha, tip)
        if found is None:
            if not in_history:
                tried += 1
                if tried >= MAX_JOURNAL_CANDIDATES:
                    break
                continue
            found = (sha, at)
        # Runs ending at or before the review were observed by it: stop there.
        if review is None or read >= MAX_LEFT_OUT_RUNS or (in_history and not is_ancestor(review, sha)):
            break
        read += 1
        # A run rolled back since (its after head is no longer in the history) has no commit left to leave out, and
        # its span would bring back the files the rollback discarded.
        if not in_history:
            continue
        span = own_span(parsed, index)
        if span is not None:
            spans.append(span)
    return (found[0], found[1], spans) if found is not None else None


def boundary(since: str | None, playbook: str | None, tip: str | None) -> tuple[dict[str, object], list[Span]]:
    """The boundary, and the spans of later hardening runs' own commits to leave out, oldest first: (before head,
    after head, subject).

    A hardening run completed after the clean observation changed /etc itself, so its own commit is not drift. Only
    that commit is left out: its before-step's commit, which captured any change made before the run, and any other
    writer's commit inside the run's span (a daily autocommit, a hand commit) stay listed. A run whose nearest opening
    line is not a captured before-step, whose before head does not lead to its end, or whose after-step made no commit
    of its own (raced, deferred, or nothing to change) hides nothing. The spans follow each other in history: one that
    overlaps a newer run's span is dropped, and its commits stay listed.
    """
    review = since if tip is not None and since and SHA.fullmatch(since) and is_ancestor(since, tip) else None
    found = journal_boundary(playbook, tip, review) if playbook and tip is not None else None
    if review is not None:
        windows: list[Span] = []
        for span in found[2] if found is not None else []:
            if span[0] == span[1] or not is_ancestor(review, span[0]):
                continue
            if windows and not is_ancestor(span[1], windows[-1][0]):
                continue
            windows.append(span)
        return {"kind": "review", "head": review, "at": commit_time(review), "approximate": False}, windows[::-1]
    if found is not None:
        return {"kind": "journal", "head": found[0], "at": found[1], "approximate": True}, []
    return {"kind": "none", "head": None, "at": None, "approximate": True}, []


def run_commits(windows: list[Span]) -> set[bytes]:
    """The full ids of the left-out hardening runs' own commits: inside each span, under the subject it commits with."""
    commits: set[bytes] = set()
    for before, after, subject in windows:
        output = git("log", f"-n{MAX_LOG_COMMITS}", "--format=%H %s", f"{before}..{after}", required=True)
        own = b" " + subject.encode()
        # One line per commit: its full id, one space, its subject (never a newline).
        commits |= {
            line[:40]
            for line in (output or b"").split(b"\n")
            if SHA.fullmatch(line[:40].decode("ascii", "replace")) and line[40:] == own
        }
    return commits


def touched_by_commits(
    since: str | None, current: str | None, skipped: frozenset[bytes] = frozenset()
) -> tuple[dict[bytes, list[dict[str, str]]], bool]:
    """Every path any commit after the boundary touched, with its commits newest first."""
    touched: dict[bytes, list[dict[str, str]]] = {}
    if current is None:
        return touched, False
    limit = MAX_LOG_COMMITS if since else NO_BOUNDARY_COMMITS
    revision = f"{since}..{current}" if since else current
    output = git(
        "log",
        "--no-renames",
        # A merge lists what it changed against its first parent, so a resolution-only change is never missed.
        "--diff-merges=first-parent",
        f"-n{limit + 1}",
        "--format=%x00%x1e%H%x1f%ct%x1f%s",
        "--name-only",
        "-z",
        revision,
        required=True,
    )
    leading, *records = LOG_RECORD.split(output or b"")
    if leading:
        raise HistoryUnavailableError("unreadable")
    truncated = len(records) > limit
    for record in records[:limit]:
        header, _, names = record.partition(b"\0")
        fields = header.split(b"\x1f", 2)
        if len(fields) != LOG_FIELDS or not fields[1].isdigit():
            # A record that cannot be read would silently drop its files: the whole answer is unreadable instead.
            raise HistoryUnavailableError("unreadable")
        if fields[0] in skipped:
            continue
        commit = {
            "sha": fields[0].decode("ascii", "replace")[:12],
            "at": iso(int(fields[1])),
            "subject": subject_of(fields[2]),
            "_time": fields[1].decode("ascii"),
        }
        # git ends the subject with NUL, then writes exactly one newline before a commit's file list (none for an
        # empty commit). A name may itself start with a newline, so only that one separator is removed.
        for name in names.removeprefix(b"\n").split(b"\0"):
            if name and name != METADATA.encode():
                touched.setdefault(name, []).append(commit)
    return touched, truncated


def net_changes(since: str | None, current: str | None) -> set[bytes]:
    """Every path that differs between the boundary and the resolved head.

    The commit walk can miss one: a merge diffed against its first parent shows nothing when the boundary sits on its
    second parent and the merge undid a change made after it.
    """
    if since is None or current is None:
        return set()
    output = git("diff", "--name-only", "-z", "--no-renames", since, current, required=True)
    names = {name for name in (output or b"").split(b"\0") if name}
    names.discard(METADATA.encode())
    return names


def uncommitted() -> set[bytes]:
    output = git("status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", required=True)
    paths = {entry[STATUS_PREFIX:] for entry in (output or b"").split(b"\0") if len(entry) > STATUS_PREFIX}
    paths.discard(METADATA.encode())
    return paths


def _json(text: str) -> object:
    try:
        return json.loads(text)
    except ValueError:
        return None


def tenant_report(encoded: str | None) -> dict[str, object] | None:
    """The tenant baseline report from raw JSON, its PRAHO_TENANT_V1 row or a whole inspection; None otherwise."""
    value: object = None
    if encoded and len(encoded) <= MAX_INPUT * 2:
        try:
            text = base64.b64decode(encoded, validate=True).decode("utf-8").strip()
        except (binascii.Error, ValueError):
            text = ""
        value = _json(text.removeprefix(TENANT_ROW))
    if isinstance(value, dict) and isinstance(value.get("services"), list):
        rows = [row for row in value["services"] if isinstance(row, str) and row.startswith(TENANT_ROW)]
        value = _json(rows[0].removeprefix(TENANT_ROW)) if len(rows) == 1 else None
    if isinstance(value, dict) and isinstance(value.get("accounts"), dict) and isinstance(value.get("controls"), dict):
        return value
    return None


def drifted(report: dict[str, object] | None) -> tuple[set[str], bool]:
    """The drifted top-level accounts, and whether an account's shell or description drifted."""
    if report is None:
        return set(), False
    accounts, controls = report["accounts"], report["controls"]
    assert isinstance(accounts, dict) and isinstance(controls, dict)
    listed = accounts.get("drift")
    entries: list[object] = listed if isinstance(listed, list) else []
    matches = [DRIFT_ENTRY.fullmatch(entry) for entry in entries if isinstance(entry, str)]
    identities = {match.group(1) for match in matches if match}
    user = any(match and match.group(2) in USER_CONTROLS for match in matches)
    user = user or any(controls.get(name) == "fail" for name in USER_CONTROLS)
    return identities, user


def account_paths(identities: set[str]) -> list[tuple[re.Pattern[str], str]]:
    """Path patterns for each drifted account's sites (its own and its sub-servers'), tagged with the account."""
    if not identities:
        return []
    domains: dict[str, dict[str, str]] = {}
    directory = ETC / "webmin/virtual-server/domains"
    try:
        names = sorted(os.listdir(directory))[:MAX_DOMAIN_FILES]
    except OSError:
        names = []
    for name in names:
        if not DOMAIN_ID.fullmatch(name):
            continue
        try:
            with (directory / name).open("rb") as stream:
                content = stream.read(MAX_DOMAIN_BYTES).decode("utf-8", "replace")
        except OSError:
            continue
        # Only the identity keys are read; nothing from a domain file ever leaves this function but a path pattern.
        pairs = (line.split("=", 1) for line in content.splitlines() if "=" in line)
        fields = {key: value for key, value in pairs if key in ("dom", "parent")}
        domains[name] = fields
    patterns: list[tuple[re.Pattern[str], str]] = []
    for site, fields in domains.items():
        owner = site if site in identities else fields.get("parent") if fields.get("parent") in identities else None
        if owner is None:
            continue
        patterns.append((re.compile(rf"webmin/virtual-server/domains/{site}"), owner))
        patterns.append((re.compile(rf"php/[^/]+/fpm/pool\.d/{site}\.conf"), owner))
        dom = fields.get("dom", "")
        if DOMAIN_NAME.fullmatch(dom):
            patterns.append((re.compile(rf"apache2/sites-(?:available|enabled)/{re.escape(dom)}\.conf"), owner))
    # An account whose domain file is gone still has its record's path.
    patterns.extend(
        (re.compile(rf"webmin/virtual-server/domains/{identity}"), identity) for identity in identities - set(domains)
    )
    return patterns


def explain(arguments: argparse.Namespace) -> dict[str, object]:
    # One resolved head for every read below: a commit landing meanwhile is never listed, and the closing read of
    # HEAD reports it as an unstable observation.
    current = head()
    expected = arguments.expect_head if arguments.expect_head and SHA.fullmatch(arguments.expect_head) else None
    edge, windows = boundary(arguments.since_head, arguments.journal_playbook, current)
    since = edge["head"] if isinstance(edge["head"], str) else None
    touched, truncated = touched_by_commits(since, current, frozenset(run_commits(windows)))
    # Net changes outside the left-out runs' spans: from the boundary to the first span's before head, between one
    # span's after head and the next one's before head, and from the last after head. Inside a span, the commit walk
    # lists every commit but the run's own.
    edges = [since, *(point for before, after, _ in windows for point in (before, after)), current]
    nets: set[bytes] = set()
    for start, end in zip(edges[::2], edges[1::2], strict=True):
        nets |= net_changes(start, end)
    for name in nets:
        touched.setdefault(name, [])
    pending = uncommitted()
    identities, user = drifted(tenant_report(arguments.tenant_b64))
    patterns = account_paths(identities)
    everything = set(touched) | pending
    entries = []
    unlisted = 0
    for raw in everything:
        path = path_of(raw)
        if path is None:
            unlisted += 1
            continue
        account = next((owner for pattern, owner in patterns if pattern.fullmatch(path)), None)
        rank = 0 if account else 1 if user and path in USER_DATABASE else 2
        commits = touched.get(raw, [])
        recency = time.time() if raw in pending else int(commits[0]["_time"]) if commits else 0
        entries.append((rank, -recency, path, account, raw in pending, commits))
    entries.sort(key=lambda entry: entry[:3])
    files = [
        {
            "path": path,
            "account": account,
            "uncommitted": is_pending,
            "commits": [{key: commit[key] for key in ("sha", "at", "subject")} for commit in commits[:MAX_COMMITS]],
        }
        for _rank, _recency, path, account, is_pending, commits in entries[:MAX_FILES]
    ]
    closing = head()
    result: dict[str, object] = {
        "schema": 1,
        "absent": False,
        "head_start": expected,
        "head_end": closing,
        "stable": expected is not None and expected == current == closing,
        "boundary": edge,
        "files": files,
        "omitted": unlisted + max(0, len(entries) - MAX_FILES),
        "touched_total": len(everything),
        "truncated": truncated,
    }
    # The whole answer stays within its bound: the least relevant files go first.
    while len(json.dumps(result, separators=(",", ":")).encode()) > MAX_OUTPUT and files:
        files.pop()
        result["omitted"] = int(str(result["omitted"])) + 1
    return result


def _details(entry: dict[str, object]) -> list[str]:
    commits = entry["commits"]
    assert isinstance(commits, list)
    details = (["uncommitted"] if entry["uncommitted"] else []) + [
        f"{commit['at'][:16]} {commit['subject']}" for commit in commits
    ]
    return details or ["changed since the boundary"]


def text(result: dict[str, object], playbook: str | None) -> str:
    if result.get("absent"):
        return "no /etc history on this host (absent)"
    if "error" in result:
        return f"/etc history unavailable ({result['error']})"
    edge = result["boundary"]
    assert isinstance(edge, dict)
    if edge["kind"] == "review":
        lead = f"since the last clean observation {str(edge['head'])[:12]} ({edge['at']})"
    elif edge["kind"] == "journal":
        lead = f"since the last completed {playbook} run {str(edge['head'])[:12]} ({edge['at']}), approximate"
    else:
        lead = f"in the last {NO_BOUNDARY_COMMITS} commits (no clean boundary)"
    files = result["files"]
    assert isinstance(files, list)
    parts = [f"{entry['path']} ({', '.join(_details(entry))})" for entry in files]
    # "No change" only for a complete read; a cut-short scan past a boundary may miss older changes.
    cut_short = bool(result.get("truncated")) and edge["kind"] != "none"
    omitted = int(str(result["omitted"]))
    warning = f"; history scan stopped early, after {MAX_LOG_COMMITS} commits" if cut_short else ""

    def suffix(hidden: int) -> str:
        return (f"; +{hidden} more" if hidden else "") + warning

    # Whole entries only, as many as fit; every entry left out is added to the count, so the line never
    # understates what it does not show. The count and the warning always fit.
    shown: list[str] = []
    for part in parts:
        hidden = omitted + len(parts) - len(shown) - 1
        if len(f"{lead}: {'; '.join([*shown, part])}{suffix(hidden)}") > MAX_TEXT:
            break
        shown.append(part)
    if shown:
        body = "; ".join(shown)
    elif parts or omitted:
        body = "no listable file names"
    elif cut_short:
        body = "no file in the commits read"
    else:
        body = "no /etc changes"
    line = f"{lead}: {body}{suffix(omitted + len(parts) - len(shown))}"
    return line if len(line) <= MAX_TEXT else line[: MAX_TEXT - 3] + "..."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("head")
    explaining = modes.add_parser("explain")
    explaining.add_argument("--expect-head")
    explaining.add_argument("--since-head")
    explaining.add_argument("--journal-playbook")
    explaining.add_argument("--tenant-b64")
    explaining.add_argument("--format", choices=("json", "text"), default="json")
    arguments = parser.parse_args()
    absent = not (ETC / ".git").is_dir()
    if arguments.mode == "head":
        try:
            print("absent" if absent else head() or "none")
        except HistoryUnavailableError as error:
            print(f"unavailable {error}")
        return 0
    result: dict[str, object]
    try:
        result = {"schema": 1, "absent": True} if absent else explain(arguments)
    except HistoryUnavailableError as error:
        result = {"schema": 1, "absent": False, "error": str(error)}
    print(
        text(result, arguments.journal_playbook)
        if arguments.format == "text"
        else json.dumps(result, separators=(",", ":"))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
