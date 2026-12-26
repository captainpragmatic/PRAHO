"""A drift-attribution lab test owns its /etc history; the node's own history is moved aside and always put back.

Every Virtualmin node ships an /etc history: virtualmin-core depends on etckeeper, whose package commits /etc as
"Initial commit". These tests run the lab fixture's commands on this machine, against a directory standing in for /etc.
"""

from __future__ import annotations

import os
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


class SilentlyFailingMove(LocalNode):
    """A move that fails without raising, as the harness's exec does when Python runs with its asserts removed."""

    def exec(self, *argv: str) -> str:
        return "" if argv[0] == "mv" else super().exec(*argv)


class SilentlyFailingRemove(LocalNode):
    """A removal that fails without raising."""

    def exec(self, *argv: str) -> str:
        return "" if argv[0] == "rm" else super().exec(*argv)


class SilentlyFailingFirstProbe(LocalNode):
    """The first look at /etc fails without raising and prints nothing; every later command works."""

    def __init__(self) -> None:
        self.probed = False

    def exec(self, *argv: str) -> str:
        if argv[0] == "sh" and "test -e" in argv[-1] and not self.probed:
            self.probed = True
            return ""
        return super().exec(*argv)


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch: pytest.MonkeyPatch) -> None:
    # Synthetic commits never use this machine's signing, hooks or identity settings.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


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


def _head_of(git_dir: Path) -> str:
    completed = subprocess.run(  # noqa: S603
        ["git", "--git-dir", str(git_dir), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def test_a_history_left_aside_by_an_interrupted_run_is_never_moved_or_deleted(etc: Path) -> None:
    original = node_history(etc)
    saved = etc / ".git.praho-lab-saved"
    (etc / ".git").rename(saved)
    _git(etc, "init", "-q")  # the test's own history, left behind by the interrupted run
    with pytest.raises(etc_history.HistoryAsideError, match="both exist"), etc_history.owned_etc_history(
        LocalNode(), ALLOWLIST, etc=str(etc)
    ):
        pass
    assert (etc / ".git").is_dir()
    assert _head_of(saved) == original


def test_a_partial_copy_beside_the_intact_history_is_never_called_the_nodes_history(etc: Path) -> None:
    # A move that fell back to copying and was interrupted: the original is intact, the copy is partial.
    original = node_history(etc)
    (etc / ".git.praho-lab-saved").mkdir()
    with pytest.raises(etc_history.HistoryAsideError, match="Keep both") as refused, etc_history.without_etc_history(
        LocalNode(), etc=str(etc)
    ):
        pass
    assert "move it back" not in str(refused.value)
    assert _git(etc, "rev-parse", "HEAD") == original


def test_a_history_only_left_aside_is_named_for_restoring(etc: Path) -> None:
    node_history(etc)
    (etc / ".git").rename(etc / ".git.praho-lab-saved")
    with pytest.raises(etc_history.HistoryAsideError, match="move it back"), etc_history.without_etc_history(
        LocalNode(), etc=str(etc)
    ):
        pass
    assert (etc / ".git.praho-lab-saved").is_dir()


def test_a_move_that_did_not_happen_removes_nothing(etc: Path) -> None:
    original = node_history(etc)
    with pytest.raises(etc_history.HistoryAsideError, match="did not complete"), etc_history.without_etc_history(
        SilentlyFailingMove(), etc=str(etc)
    ):
        pass
    assert _git(etc, "rev-parse", "HEAD") == original


def test_a_look_at_etc_that_printed_nothing_moves_and_removes_nothing(etc: Path) -> None:
    original = node_history(etc)
    with pytest.raises(etc_history.HistoryAsideError, match="could not read"), etc_history.without_etc_history(
        SilentlyFailingFirstProbe(), etc=str(etc)
    ):
        pass
    assert _git(etc, "rev-parse", "HEAD") == original


def test_a_test_history_that_was_not_removed_never_swallows_the_nodes_history(etc: Path) -> None:
    original = node_history(etc)
    with pytest.raises(etc_history.HistoryAsideError, match="still at"), etc_history.owned_etc_history(
        SilentlyFailingRemove(), ALLOWLIST, etc=str(etc)
    ):
        pass
    # The node's history stays where the message says, never inside the test's history.
    assert _head_of(etc / ".git.praho-lab-saved") == original
    assert not (etc / ".git" / ".git.praho-lab-saved").exists()


def test_a_node_without_any_history_is_left_without_one(etc: Path) -> None:
    with etc_history.owned_etc_history(LocalNode(), ALLOWLIST, etc=str(etc)):
        assert (etc / ".git").is_dir()
    assert not (etc / ".git").exists()
    assert not (etc / ".git.praho-lab-saved").exists()
