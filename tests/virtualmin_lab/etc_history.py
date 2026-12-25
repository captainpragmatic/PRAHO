"""A git history of /etc that a lab test owns, for the /etc drift attribution tests (#777).

Every Virtualmin node already has one: virtualmin-core depends on etckeeper, whose package commits /etc as
"Initial commit". A test that needs no history, or one of its own, moves the node's history aside and always puts it
back. Nothing here deletes the node's history.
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


@contextmanager
def without_etc_history(node: Node, *, etc: str = "/etc") -> Iterator[None]:
    """/etc with no git history for the test's duration. The node's own history is moved aside and put back."""
    history = shlex.quote(f"{etc}/.git")
    saved = shlex.quote(f"{etc}/{SAVED}")
    state = node.exec("sh", "-c", f"test -e {saved} && echo saved; test -e {history} && echo present; true").split()
    assert "saved" not in state, (
        f"{etc}/{SAVED} holds the node's /etc history, left aside by an interrupted run: move it back to"
        f" {etc}/.git by hand (after removing any test history there) before running this test"
    )
    if "present" in state:
        node.exec("mv", f"{etc}/.git", f"{etc}/{SAVED}")
    try:
        yield
    finally:
        # Whatever is at .git now is the test's own: the node's history is the saved one.
        node.exec("rm", "-rf", f"{etc}/.git")
        if "present" in state:
            node.exec("mv", f"{etc}/{SAVED}", f"{etc}/.git")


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
