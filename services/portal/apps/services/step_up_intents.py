"""What the File access section was doing when Platform asked for the password again (#787, plan D-1).

Showing the SFTP password, or allowing an address, needs an identity check made on the confirm page. When Platform
refuses for that reason, the view stores one intent in the session (the customer, the service, what was asked for,
and a random attempt id that also travels in the confirm page's `next`) and names the page to come back to.

The intent is armed only by the matching successful confirm: the same attempt, for the same customer. An abandoned
confirm, or a confirm for another action, never arms it, and switching company forgets it. Once armed it is used once:
the section takes it before acting, so a reload, a link, a hash or `?section=` alone never reveals or adds anything.
It lasts as long as the identity check's window. Two simultaneous returns could both read an armed intent (the
session store merges writes but does not consume atomically): that is two audited, budgeted reveals of the same
secret, to the same person, for the service they asked about, inside their own window (accepted, plan D-1).
"""

from __future__ import annotations

import re
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from django.http import HttpRequest
from django.urls import reverse

SESSION_KEY = "files_step_up_intent"
WINDOW_SECONDS = 300  # Platform's identity-check window (ADR-0017 section 6)
KINDS = frozenset({"reveal", "allow"})
SECTION = "file-access"
MAX_ADDRESSES = 2
_ATTEMPT = re.compile(r"^[A-Za-z0-9_-]{16,64}$")  # what token_urlsafe(16) makes; anything else is a mismatch


def _same_attempt(stored: object, given: object) -> bool:
    if not isinstance(stored, str) or not isinstance(given, str) or not _ATTEMPT.match(given):
        return False
    return secrets.compare_digest(stored, given)


def _customer_id(request: HttpRequest) -> str:
    """The company the request acts for, as the services views read it (the middleware's, else the session's)."""
    current = getattr(request, "customer_id", None) or request.session.get("customer_id")
    return str(current or "")


def return_path(service_id: int, attempt: str) -> str:
    """The service page with the File access section open, carrying the attempt for the confirm page to arm."""
    query = urlencode({"section": SECTION, **({"attempt": attempt} if attempt else {})})
    return f"{reverse('services:detail', kwargs={'service_id': service_id})}?{query}"


def remember(  # noqa: PLR0913 -- the intent's whole content
    request: HttpRequest,
    service_id: int,
    kind: str,
    addresses: list[str] | None = None,
    *,
    client_addresses: list[str] | None = None,
    typed: str = "",
    label: str = "",
) -> str:
    """Store the intent, unarmed, and return the page the identity check should come back to.

    For "allow": the suggestions the customer ticked, what they typed and its label (all shown again, never added on
    return), and the addresses the browser was detected at.
    """
    if kind not in KINDS:
        raise ValueError(f"Unknown intent kind: {kind}")
    attempt = secrets.token_urlsafe(16)
    request.session[SESSION_KEY] = {
        "customer_id": _customer_id(request),
        "service_id": int(service_id),
        "kind": kind,
        "attempt": attempt,
        "addresses": [str(item) for item in (addresses or [])][:MAX_ADDRESSES],
        "client_addresses": [str(item) for item in (client_addresses or [])][:MAX_ADDRESSES],
        "typed": str(typed)[:64],
        "label": str(label)[:100],
        "armed_at": None,
    }
    return return_path(service_id, attempt)


def arm_from_next(request: HttpRequest, next_url: str) -> None:
    """Called by a successful confirm: arm the stored intent if `next` carries its attempt, for this customer."""
    intent = request.session.get(SESSION_KEY)
    if not isinstance(intent, dict):
        return
    attempts = parse_qs(urlsplit(next_url).query).get("attempt") or []
    if (
        len(attempts) == 1
        and _same_attempt(intent.get("attempt"), attempts[0])
        and intent.get("customer_id") == _customer_id(request)
        and intent.get("armed_at") is None
    ):
        request.session[SESSION_KEY] = {**intent, "armed_at": time.time()}
    else:
        # A confirm for something else: the old intent can never be armed by a later one.
        request.session.pop(SESSION_KEY, None)


def armed(request: HttpRequest, service_id: int, kind: str) -> dict[str, Any] | None:
    """The armed intent for this service and kind, without taking it; None once expired or for anything else."""
    intent = request.session.get(SESSION_KEY)
    if not isinstance(intent, dict) or intent.get("armed_at") is None:
        return None
    if time.time() - float(intent["armed_at"]) > WINDOW_SECONDS:
        request.session.pop(SESSION_KEY, None)
        return None
    if (
        intent.get("kind") != kind
        or intent.get("service_id") != int(service_id)
        or intent.get("customer_id") != _customer_id(request)
    ):
        return None
    return intent


def take(request: HttpRequest, service_id: int, kind: str, attempt: str) -> dict[str, Any] | None:
    """Remove and return the armed intent, before acting on it, if it is this one."""
    intent = armed(request, service_id, kind)
    if intent is None or not _same_attempt(intent.get("attempt"), attempt):
        return None
    request.session.pop(SESSION_KEY, None)
    return intent


def forget(request: HttpRequest) -> None:
    """Switching company, or leaving: no intent survives it."""
    request.session.pop(SESSION_KEY, None)
