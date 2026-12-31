"""The portal session the current request calls Platform for (ADR-0017 section 5).

``PortalAuthenticationMiddleware`` binds it for the whole request, public routes included, and the
API client adds it to every signed body that names a user. Platform refuses an ended session with
``"active": false``; the client records that here, and the middleware ends the browser session
once the view returns, even when the view caught the error. Platform asks for the password again
before a sensitive action with ``reauth_required``; the middleware then sends the browser to the
confirm page (ADR-0017 section 6).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_session_id: ContextVar[str | None] = ContextVar("portal_session_id", default=None)
_user_id: ContextVar[object] = ContextVar("portal_session_user_id", default=None)
_interactive: ContextVar[bool] = ContextVar("portal_session_interactive", default=True)
# The 300 s window Platform gave this browser (ADR-0017 section 7), echoed so only it can act in it.
_step_up_at: ContextVar[str | None] = ContextVar("portal_session_step_up_at", default=None)
_rejected: ContextVar[bool] = ContextVar("portal_session_rejected", default=False)
# "", or where Platform asked for a fresh identity check: "call" (a page or form) or "download".
_step_up: ContextVar[str] = ContextVar("portal_session_step_up", default="")
# Inside a request scope opened by bound(); bind() outside one would outlive the request.
_scoped: ContextVar[bool] = ContextVar("portal_session_scoped", default=False)
# Where the confirm page sends the browser back to, when the view names it (#787): otherwise the page the action
# was made from. Always a path on this site; the middleware checks it again.
_step_up_return: ContextVar[str] = ContextVar("portal_step_up_return", default="")


@contextmanager
def bound(session_id: object, user_id: object = None, step_up_at: object = None) -> Iterator[None]:
    """Bind one request's session, its user and its window; everything is restored when the request ends."""
    live_id = session_id if isinstance(session_id, str) and session_id and user_id is not None else None
    tokens = (
        _session_id.set(live_id),
        _user_id.set(user_id if live_id is not None else None),
        _interactive.set(True),
        _rejected.set(False),
        _scoped.set(True),
        _step_up.set(""),
        _step_up_at.set(step_up_at if live_id is not None and isinstance(step_up_at, str) and step_up_at else None),
        _step_up_return.set(""),
    )
    try:
        yield
    finally:
        _step_up_return.reset(tokens[7])
        _step_up_at.reset(tokens[6])
        _step_up.reset(tokens[5])
        _scoped.reset(tokens[4])
        _rejected.reset(tokens[3])
        _interactive.reset(tokens[2])
        _user_id.reset(tokens[1])
        _session_id.reset(tokens[0])


def bind(session_id: str, user_id: object, step_up_at: str | None = None) -> None:
    """Use a session opened during this request (login), for the rest of it; outside one, nothing."""
    if _scoped.get():
        _session_id.set(session_id)
        _user_id.set(user_id)
        _step_up_at.set(step_up_at or None)


@contextmanager
def background() -> Iterator[None]:
    """Calls the customer did not make (revalidation): they never extend the idle deadline."""
    token = _interactive.set(False)
    try:
        yield
    finally:
        _interactive.reset(token)


def signed_fields() -> dict[str, object]:
    """What every signed body made inside a signed-in request carries; empty when no session is bound.

    The user too: a call that names only a customer is bound like one that names the user, so no
    Platform endpoint is reached outside the session check.
    """
    session_id = _session_id.get()
    if session_id is None:
        return {}
    fields = {"user_id": _user_id.get(), "session_id": session_id, "interactive": _interactive.get()}
    if (step_up_at := _step_up_at.get()) is not None:
        fields["step_up_at"] = step_up_at
    return fields


def mark_rejected() -> None:
    if _session_id.get() is not None:
        _rejected.set(True)


def rejected() -> bool:
    return _rejected.get()


def mark_step_up_required(*, download: bool = False) -> None:
    if _session_id.get() is not None:
        _step_up.set("download" if download else "call")


def step_up_required() -> bool:
    return bool(_step_up.get())


def step_up_from_download() -> bool:
    return _step_up.get() == "download"


def set_step_up_return(path: str) -> None:
    """The page to come back to after the identity check, chosen by the view (a path on this site)."""
    if _scoped.get():
        _step_up_return.set(path)


def step_up_return() -> str:
    return _step_up_return.get()


def forget_rejection() -> None:
    """For logout: a session Platform already ended is the outcome logout wanted."""
    _rejected.set(False)
