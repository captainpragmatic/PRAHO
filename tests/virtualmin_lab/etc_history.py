"""A git history of /etc that a lab test owns, for the /etc drift attribution tests (#777).

Every Virtualmin node already has one: virtualmin-core depends on etckeeper, whose package commits /etc as
"Initial commit". A test that needs no history, or one of its own, moves the node's history aside and always puts it
back. Nothing here deletes the node's history: every step that could is checked first, with explicit exceptions that
hold under `python -O` too, and the harness's own exec check is never relied on.
"""

from __future__ import annotations

import shlex
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Protocol

IDENTITY = "-c user.name=lab -c user.email=lab@praho.test"
# Beside the history it replaces: a rename inside /etc, and a test history's allowlist ignores it.
SAVED = ".git.praho-lab-saved"


class Node(Protocol):
    def exec(self, *argv: str) -> str: ...


class HistoryAsideError(RuntimeError):
    """The node's /etc history is not where the fixture expects it; nothing was removed."""


def _state(node: Node, etc: str) -> set[str]:
    """Which of the history and its saved copy exist. An answer without its closing word is no answer."""
    history = shlex.quote(f"{etc}/.git")
    saved = shlex.quote(f"{etc}/{SAVED}")
    words = node.exec("sh", "-c", f"test -e {saved} && echo saved; test -e {history} && echo present; echo read").split()
    if not words or words[-1] != "read":
        raise HistoryAsideError(f"could not read whether {etc}/.git and {etc}/{SAVED} exist; nothing was removed")
    return set(words[:-1])


@contextmanager
def without_etc_history(node: Node, *, etc: str = "/etc") -> Iterator[None]:
    """/etc with no git history for the test's duration. The node's own history is moved aside and put back."""
    before = _state(node, etc)
    if "saved" in before and "present" in before:
        raise HistoryAsideError(
            f"{etc}/.git and {etc}/{SAVED} both exist, left by an interrupted run. One may be the node's own history"
            " and the other a test's history or a partial copy. Keep both and check which is which before removing"
            " either."
        )
    if "saved" in before:
        raise HistoryAsideError(
            f"{etc}/{SAVED} holds the node's /etc history, left aside by an interrupted run: move it back to"
            f" {etc}/.git before running this test"
        )
    moved = "present" in before
    if moved:
        node.exec("mv", f"{etc}/.git", f"{etc}/{SAVED}")
        if _state(node, etc) != {"saved"}:
            raise HistoryAsideError(
                f"moving {etc}/.git aside did not complete; nothing was removed. Check {etc}/.git and {etc}/{SAVED}"
            )
    try:
        yield
    finally:
        if moved:
            if "saved" not in _state(node, etc):
                raise HistoryAsideError(f"{etc}/{SAVED} disappeared during the test; nothing was removed")
            # The node's history is the saved one, so whatever is at .git now is the test's own.
            node.exec("rm", "-rf", f"{etc}/.git")
            # A .git left in place would take the saved history inside it.
            if _state(node, etc) != {"saved"}:
                raise HistoryAsideError(
                    f"removing the test's history at {etc}/.git did not complete; the node's history is still at"
                    f" {etc}/{SAVED}"
                )
            node.exec("mv", f"{etc}/{SAVED}", f"{etc}/.git")
            if _state(node, etc) != {"present"}:
                raise HistoryAsideError(
                    f"putting the node's history back did not complete. Check {etc}/{SAVED} and {etc}/.git"
                )
        else:
            node.exec("rm", "-rf", f"{etc}/.git")


@contextmanager
def owned_etc_history(node: Node, allowlist: str, *, etc: str = "/etc") -> Iterator[None]:
    """A root-only git history of /etc, limited by the allowlist, in place of the node's own for the test's duration."""
    git = f"git -C {shlex.quote(etc)} {IDENTITY}"
    with without_etc_history(node, etc=etc):
        node.exec(
            "sh",
            "-c",
            f"{git} init -q && chmod 0700 {shlex.quote(etc)}/.git"
            f" && printf '%s' {shlex.quote(allowlist)} > {shlex.quote(etc)}/.git/info/exclude",
        )
        node.exec("sh", "-c", f"{git} add -A && {git} commit -q -m 'Initial commit'")
        yield
