"""A drift-attribution lab test owns its /etc history; the node's own history is moved aside and always put back.

Every Virtualmin node ships an /etc history: virtualmin-core depends on etckeeper, whose package commits /etc as
"Initial commit". These tests run the lab fixture's commands on this machine, against a directory standing in for /etc.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests.virtualmin_lab import etc_history

pytestmark = pytest.mark.integration

ALLOWLIST = "/*\n!/tracked.conf\n"
IDENTITY = ("-c", "user.name=root", "-c", "user.email=root@node.test")


class LocalNode:
    """Runs the fixture's node commands here, and fails the way the lab harness's exec does."""

    def exec(self, *argv: str) -> str:
        completed = subprocess.run(list(argv), capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
        assert completed.returncode == 0, f"{' '.join(argv)}: {completed.stderr.strip() or completed.stdout.strip()}"
        return completed.stdout


def _git(directory: Path, *arguments: str) -> str:
    completed = subprocess.run(  # noqa: S603
        ["git", "-C", str(directory), *IDENTITY, *arguments],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


@pytest.fixture
def etc(tmp_path: Path) -> Path:
    directory = tmp_path / "etc"
    directory.mkdir()
    (directory / "tracked.conf").write_text("1\n")
    (directory / "shadow").write_text("secret\n")
    return directory


def node_history(etc: Path) -> str:
    """The history a Virtualmin node ships with, as etckeeper's package makes it; its head."""
    _git(etc, "init", "-q")
    _git(etc, "add", "-A")
    _git(etc, "commit", "-q", "-m", "Initial commit")
    return _git(etc, "rev-parse", "HEAD")


def test_a_node_that_already_keeps_an_etc_history_gets_it_back_unchanged(etc: Path) -> None:
    original = node_history(etc)
    with etc_history.owned_etc_history(LocalNode(), ALLOWLIST, etc=str(etc)):
        assert _git(etc, "ls-files").split() == ["tracked.conf"]
        assert _git(etc, "log", "--format=%s") == "Initial commit"
        assert _git(etc, "rev-parse", "HEAD") != original
    assert _git(etc, "rev-parse", "HEAD") == original
    assert sorted(_git(etc, "ls-files").split()) == ["shadow", "tracked.conf"]
    assert not (etc / ".git.praho-lab-saved").exists()


def test_the_nodes_history_comes_back_when_the_test_fails(etc: Path) -> None:
    original = node_history(etc)
    with pytest.raises(RuntimeError, match="the test failed"), etc_history.owned_etc_history(
        LocalNode(), ALLOWLIST, etc=str(etc)
    ):
        raise RuntimeError("the test failed")
    assert _git(etc, "rev-parse", "HEAD") == original


def test_no_history_hides_the_nodes_own_and_puts_it_back(etc: Path) -> None:
    original = node_history(etc)
    with etc_history.without_etc_history(LocalNode(), etc=str(etc)):
        assert not (etc / ".git").exists()
    assert _git(etc, "rev-parse", "HEAD") == original


def test_a_history_left_aside_by_an_interrupted_run_is_never_moved_or_deleted(etc: Path) -> None:
    original = node_history(etc)
    saved = etc / ".git.praho-lab-saved"
    (etc / ".git").rename(saved)
    _git(etc, "init", "-q")  # the test's own history, left behind by the interrupted run
    with pytest.raises(AssertionError, match="interrupted run"), etc_history.owned_etc_history(
        LocalNode(), ALLOWLIST, etc=str(etc)
    ):
        pass
    assert (etc / ".git").is_dir()
    assert subprocess.run(  # noqa: S603
        ["git", "--git-dir", str(saved), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip() == original


def test_a_node_without_any_history_is_left_without_one(etc: Path) -> None:
    with etc_history.owned_etc_history(LocalNode(), ALLOWLIST, etc=str(etc)):
        assert (etc / ".git").is_dir()
    assert not (etc / ".git").exists()
    assert not (etc / ".git.praho-lab-saved").exists()
