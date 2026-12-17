"""promote_staging.sh finds the approving release-candidate run among all completed runs.

A release candidate that reuses merge-queue evidence skips its test jobs and still concludes "success", but GitHub's
runs listing leaves it out of status=success (seen 2026-12-16: run 49872246307 for 28c9cde47). The script asks for
status=completed and keeps its own conclusion == "success" filter. The gh stub here serves the listing the way GitHub
did, and applies the script's --jq expression with jq.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GIT = shutil.which("git") or "git"
BASH = shutil.which("bash") or "bash"
SCRIPT = REPO / "scripts/promote_staging.sh"

GH_STUB = r"""#!/usr/bin/env bash
# gh api --paginate <url> --jq <expr>: the runs GitHub lists for the url's status filter.
set -euo pipefail
url="$3"; expr="$5"
echo "$url" >> "$GH_CALLS"
case "$url" in
  *status=completed*) runs="$RUNS_COMPLETED" ;;
  *) runs='{"workflow_runs": []}' ;;
esac
printf '%s' "$runs" | jq -r "$expr"
"""


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run([GIT, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()  # noqa: S603


@pytest.fixture
def clone(tmp_path: Path) -> Path:
    if shutil.which("jq") is None:
        pytest.fail("this test needs jq to apply the script's --jq expression")
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    _git(tmp_path, "init", "--quiet", "--bare", str(origin))
    _git(tmp_path, "init", "--quiet", "-b", "master", str(work))
    _git(work, "config", "user.email", "test@example.com")
    _git(work, "config", "user.name", "Test")
    (work / "scripts").mkdir()
    shutil.copy(SCRIPT, work / "scripts/promote_staging.sh")
    _git(work, "add", ".")
    _git(work, "commit", "--quiet", "-m", "release")
    _git(work, "remote", "add", "origin", str(origin))
    _git(work, "push", "--quiet", "origin", "master", "master:staging")
    venv = work / f".venv-{os.uname().sysname.lower()}/bin"
    venv.mkdir(parents=True)
    # The deploy's env parser runs after the approval; failing there ends the run without touching anything.
    (venv / "python").write_text("#!/bin/sh\nexit 3\n")
    (venv / "python").chmod(0o755)
    (work / ".env.staging").write_text("DEPLOY_METHOD=git\n")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/gh").write_text(GH_STUB)
    (tmp_path / "bin/gh").chmod(0o755)
    return work


def _promote(clone: Path, runs: list[dict[str, str]]) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    calls = clone.parent / "gh-calls"
    env = {
        **os.environ,
        "PATH": f"{clone.parent / 'bin'}:{os.environ['PATH']}",
        "RUNS_COMPLETED": json.dumps({"workflow_runs": runs}),
        "GH_CALLS": str(calls),
    }
    sha = _git(clone, "rev-parse", "HEAD")
    result = subprocess.run(  # noqa: S603
        [BASH, "scripts/promote_staging.sh", "--dry-run", sha],
        cwd=clone,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return result, calls.read_text().splitlines() if calls.exists() else []


def _run(clone: Path, run_id: str, conclusion: str) -> dict[str, str]:
    sha = _git(clone, "rev-parse", "HEAD")
    return {
        "id": run_id,
        "head_sha": sha,
        "display_title": f"Release candidate {sha}",
        "path": ".github/workflows/release-candidate.yml",
        "status": "completed",
        "conclusion": conclusion,
    }


def test_a_reuse_style_successful_run_approves_the_release(clone: Path) -> None:
    result, calls = _promote(clone, [_run(clone, "49872246307", "success")])
    assert "Release candidate run 49872246307 passed" in result.stdout, result.stdout + result.stderr
    assert all("status=completed" in call and "status=success" not in call for call in calls), calls
    # It stops later, at the stubbed deploy parser, never at the approval.
    assert "Could not read" in result.stderr


def test_a_completed_run_that_failed_approves_nothing(clone: Path) -> None:
    result, _calls = _promote(clone, [_run(clone, "49872246308", "failure")])
    assert result.returncode != 0
    assert "No successful release-candidate run from master" in result.stderr
    assert "passed" not in result.stdout
