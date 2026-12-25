"""A cycled lab starts from a fresh lab database: `lab.sh down` removes it with the containers."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration
REPO = Path(__file__).resolve().parents[2]
LAB_DATABASES = ("db-virtualmin-lab.sqlite3", "db-virtualmin-lab-e2e.sqlite3")


def _checkout(root: Path) -> tuple[Path, Path, dict[str, str]]:
    lab = root / "checkout/deploy/virtualmin-lab"
    (lab / ".state").mkdir(parents=True)
    shutil.copyfile(REPO / "deploy/virtualmin-lab/lab.sh", lab / "lab.sh")
    (lab / "compose.yml").write_text("services: {}\n")
    platform = root / "checkout/services/platform"
    platform.mkdir(parents=True)
    stub = root / "bin/docker"
    stub.parent.mkdir()
    stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$LAB_DOWN_CALLS"\n')
    stub.chmod(0o700)
    env = {**os.environ, "PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}", "LAB_DOWN_CALLS": str(root / "calls")}
    return lab, platform, env


def _down(lab: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- the copied lab driver with a stubbed docker
        ["/bin/bash", str(lab / "lab.sh"), "down"], capture_output=True, text=True, env=env, check=False
    )


def test_down_removes_the_lab_database_and_keeps_the_dev_database(tmp_path: Path) -> None:
    lab, platform, env = _checkout(tmp_path)
    (lab / ".state/lab.env").write_text("VIRTUALMIN_TAG=8.3.0\n")
    for name in LAB_DATABASES:
        for suffix in ("", "-journal", "-wal", "-shm"):
            (platform / f"{name}{suffix}").write_text("stale servers")
    (platform / "db.sqlite3").write_text("the developer's own database")

    result = _down(lab, env)

    assert result.returncode == 0, result.stderr
    assert "down --volumes --remove-orphans" in (tmp_path / "calls").read_text()
    assert sorted(path.name for path in platform.iterdir()) == ["db.sqlite3"]


def test_down_with_no_running_lab_still_resets_the_database(tmp_path: Path) -> None:
    # A stale database outlives its lab when the containers are already gone: the next up must not inherit it.
    lab, platform, env = _checkout(tmp_path)
    (platform / "db-virtualmin-lab.sqlite3").write_text("stale servers")

    result = _down(lab, env)

    assert result.returncode == 0, result.stderr
    assert not (platform / "db-virtualmin-lab.sqlite3").exists()
    assert not (tmp_path / "calls").exists()
