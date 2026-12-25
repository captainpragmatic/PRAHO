"""Which /etc commits touched files since the last clean observation of a node (#777, ADR-0077).

The inspection play returns the node explainer's answer as one PRAHO_ETC_ATTRIBUTION marker. Platform re-checks every
bound the node promised and drops the answer whole on any deviation: it is a display aid stored beside a review,
outside the evidence and its digest, and never decides anything. Only file names and commit subjects are kept.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
from collections.abc import Callable
from typing import cast

from django.core.exceptions import ValidationError
from django.db import transaction

from .node_security_profiles import has_tenant_baseline
from .virtualmin_models import VirtualminServer
from .virtualmin_security_models import NodeSecurityReview

logger = logging.getLogger(__name__)

MARKER = re.compile(r"PRAHO_ETC_ATTRIBUTION=([A-Za-z0-9+/=]*)")
MAX_MARKER = 16384  # base64 of the node's 8 KiB answer, with room to spare
MAX_ANSWER_BYTES = 8192  # the node's own bound on its answer, checked again once decoded
MAX_FILES = 10
MAX_COMMITS = 3
MAX_PATH = 160
MAX_SUBJECT = 100
MAX_ACCOUNT_DIGITS = 20
SCHEMA = 1
SHA = re.compile(r"[0-9a-f]{40}")
SHORT_SHA = re.compile(r"[0-9a-f]{7,40}")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
ERRORS = frozenset({"timeout", "git unavailable", "unreadable"})
METADATA = ".etckeeper"
# etckeeper's apt subject quotes the operator's command line; the node replaces it with "...".
APT_SUBJECT = 'committing changes in /etc made by "'
REDACTED_APT_SUBJECT = APT_SUBJECT + '..."'
BOUNDARY_KINDS = frozenset({"review", "journal", "none"})
FULL_KEYS = frozenset(
    {
        "schema",
        "absent",
        "head_start",
        "head_end",
        "stable",
        "boundary",
        "files",
        "omitted",
        "touched_total",
        "truncated",
    }
)


class _InvalidAnswerError(Exception):
    """The answer broke one of the node's promised bounds."""


def _require(condition: bool) -> None:
    if not condition:
        raise _InvalidAnswerError


def _printable(value: object, limit: int, *, minimum: int = 1) -> str:
    _require(isinstance(value, str) and minimum <= len(value) <= limit)
    text = cast("str", value)
    _require(all(" " <= character <= "~" for character in text))
    return text


def _sha_or_none(value: object) -> str | None:
    _require(value is None or (isinstance(value, str) and SHA.fullmatch(value) is not None))
    return cast("str | None", value)


def _count(value: object) -> int:
    # A bool is an int to isinstance; the exact type keeps True out.
    if type(value) is not int or value < 0:
        raise _InvalidAnswerError
    return value


def _flag(value: object) -> bool:
    if not isinstance(value, bool):
        raise _InvalidAnswerError
    return value


def _keys(value: object, expected: frozenset[str]) -> dict[str, object]:
    _require(isinstance(value, dict) and set(cast("dict[str, object]", value)) == expected)
    return cast("dict[str, object]", value)


def _boundary(value: object) -> dict[str, object]:
    boundary = _keys(value, frozenset({"kind", "head", "at", "approximate"}))
    kind = boundary["kind"]
    _require(isinstance(kind, str) and kind in BOUNDARY_KINDS)
    at = boundary["at"]
    _require(at is None or (isinstance(at, str) and TIME.fullmatch(at) is not None))
    return {
        "kind": boundary["kind"],
        "head": _sha_or_none(boundary["head"]),
        "at": at,
        "approximate": _flag(boundary["approximate"]),
    }


def _commit(value: object) -> dict[str, object]:
    commit = _keys(value, frozenset({"sha", "at", "subject"}))
    sha, at = commit["sha"], commit["at"]
    _require(isinstance(sha, str) and SHORT_SHA.fullmatch(sha) is not None)
    _require(isinstance(at, str) and TIME.fullmatch(at) is not None)
    # git allows an empty subject; a path is never empty.
    subject = _printable(commit["subject"], MAX_SUBJECT, minimum=0)
    _require(not subject.startswith(APT_SUBJECT) or subject == REDACTED_APT_SUBJECT)
    return {"sha": sha, "at": at, "subject": subject}


def _file(value: object) -> dict[str, object]:
    entry = _keys(value, frozenset({"path", "account", "uncommitted", "commits"}))
    path = _printable(entry["path"], MAX_PATH)
    _require(not path.startswith("/") and path != METADATA)
    account = entry["account"]
    _require(account is None or (isinstance(account, str) and account.isdigit() and len(account) <= MAX_ACCOUNT_DIGITS))
    commits = entry["commits"]
    _require(isinstance(commits, list) and len(cast("list[object]", commits)) <= MAX_COMMITS)
    return {
        "path": path,
        "account": account,
        "uncommitted": _flag(entry["uncommitted"]),
        "commits": [_commit(commit) for commit in cast("list[object]", commits)],
    }


def _answer(value: object) -> dict[str, object]:
    _require(isinstance(value, dict))
    answer = cast("dict[str, object]", value)
    _require(type(answer.get("schema")) is int and answer["schema"] == SCHEMA)
    if answer.get("absent") is True:
        _keys(answer, frozenset({"schema", "absent"}))
        return {"schema": SCHEMA, "absent": True}
    if "error" in answer:
        _keys(answer, frozenset({"schema", "absent", "error"}))
        error = answer["error"]
        _require(answer["absent"] is False and isinstance(error, str) and error in ERRORS)
        return {"schema": SCHEMA, "absent": False, "error": answer["error"]}
    answer = _keys(answer, FULL_KEYS)
    _require(answer["absent"] is False)
    head_start, head_end = _sha_or_none(answer["head_start"]), _sha_or_none(answer["head_end"])
    stable = _flag(answer["stable"])
    # The node says stable only when the observation's head held to its last read.
    _require(not stable or (head_start is not None and head_start == head_end))
    files = answer["files"]
    _require(isinstance(files, list) and len(cast("list[object]", files)) <= MAX_FILES)
    omitted, touched = _count(answer["omitted"]), _count(answer["touched_total"])
    # Every touched path is either listed or counted as omitted: otherwise "no change" could be shown wrongly.
    _require(touched == len(cast("list[object]", files)) + omitted)
    return {
        "schema": SCHEMA,
        "absent": False,
        "head_start": head_start,
        "head_end": head_end,
        "stable": stable,
        "boundary": _boundary(answer["boundary"]),
        "files": [_file(entry) for entry in cast("list[object]", files)],
        "omitted": omitted,
        "touched_total": touched,
        "truncated": _flag(answer["truncated"]),
    }


def parse_attribution(stdout: str) -> dict[str, object]:
    """The one marker in the play's output, re-validated; {} for anything else. Never raises."""
    matches = MARKER.findall(stdout)
    if len(matches) != 1 or not matches[0] or len(matches[0]) > MAX_MARKER:
        return {}
    try:
        decoded = base64.b64decode(matches[0], validate=True)
        _require(len(decoded) <= MAX_ANSWER_BYTES)
        return _answer(json.loads(decoded))
    except (_InvalidAnswerError, binascii.Error, ValueError, TypeError, RecursionError):
        # TypeError: an unhashable JSON value where a name was expected. Nothing malformed may fail an inspection.
        return {}


def policy_clean(server: VirtualminServer, evidence: dict[str, object], policy_version: str) -> bool:
    """Whether this observation would pass the node's full policy verification: no hardening or tenant drift.

    The same check that verifies a hardening run (verify_evidence), against the expectations Platform holds now. A
    profile without the tenant baseline has no tenant report to prove the accounts clean, so it never qualifies.
    Never raises: it runs while the inspection is being recorded.
    """
    if not has_tenant_baseline(policy_version):
        return False
    from apps.infrastructure.ansible_service import (  # noqa: PLC0415 -- native transport boundary
        AnsibleService,
        node_admin_allowed_cidrs,
    )

    # Both import virtualmin_security, which imports this module.
    from .virtualmin_security_execution import operator_key_fingerprints  # noqa: PLC0415 -- import cycle
    from .virtualmin_security_policy import verify_evidence  # noqa: PLC0415 -- import cycle

    try:
        # A savepoint: the check runs inside record_inspection's transaction and reads settings, so a database error
        # here must roll back only to this point, never the review being recorded.
        with transaction.atomic():
            fingerprints = [
                line.removeprefix("Approved operator SSH key: ")
                for line in operator_key_fingerprints(AnsibleService.operator_public_keys())
            ]
            verify_evidence(
                evidence,
                server.api_username,
                sorted(node_admin_allowed_cidrs()),
                expected_operator_fingerprints=fingerprints,
                policy_version=policy_version,
                expected_configuration_digest=server.security_configuration_digest,
            )
    except (ValidationError, OSError, ValueError, KeyError, TypeError):
        # Any drift, or expectations Platform cannot read: nothing proves the observation clean.
        return False
    except Exception:
        # The boundary is display-only: an unexpected failure loses it, never the inspection.
        logger.exception(
            "🔥 [Security] Could not judge whether the inspection of %s is clean; it is not a drift boundary",
            server.hostname,
        )
        return False
    return True


def clean_head(attribution: dict[str, object], is_clean: Callable[[], bool]) -> str:
    """The head a later observation may be measured from: a stable observation that would verify; '' otherwise.

    Decided once, when the review is recorded, so the boundary never depends on how many reviews came after.
    """
    head = attribution.get("head_start")
    if attribution.get("stable") is not True or not isinstance(head, str) or not SHA.fullmatch(head):
        return ""
    return head if is_clean() else ""


def clean_boundary(server: VirtualminServer) -> str:
    """The head read at the start of the node's newest clean observation under its current profile, or ''.

    An observation proved clean under another profile proves nothing about this one, and a profile without the
    tenant baseline has no boundary at all. A hardening run completed after the observation is handled on the node:
    the explainer then measures from that run.
    """
    profile = server.security_policy_version
    if not has_tenant_baseline(profile):
        return ""
    head = (
        NodeSecurityReview.objects.filter(server=server, policy_version=profile)
        .exclude(etc_clean_head="")
        .order_by("-created_at")
        .values_list("etc_clean_head", flat=True)
        .first()
    )
    return head if isinstance(head, str) and SHA.fullmatch(head) else ""
