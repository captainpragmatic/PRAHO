"""The Platform deploy refuses a CrowdSec gateway key that anyone but root and Platform could read or replace."""

from __future__ import annotations

import grp
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "deploy/ansible/roles/praho-native/files/crowdsec_key_guard.py"
OWNER = os.getuid()
GROUP = grp.getgrgid(os.getgid()).gr_name
NOT_A_USER = "praho-no-such-portal-user"


def guard(key: Path, *, stop_at: Path, portal_user: str = NOT_A_USER) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- repository guard against a disposable tree
        [sys.executable, str(GUARD), str(key), GROUP, portal_user, "--owner-uid", str(OWNER), "--stop-at", str(stop_at)],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def layout(tmp_path: Path) -> Path:
    """/etc/praho (0755) / keys (0750) / crowdsec (0640), owned by the test user standing in for root."""
    keys = tmp_path / "etc/praho/keys"
    keys.mkdir(parents=True)
    for directory in (tmp_path / "etc", tmp_path / "etc/praho"):
        directory.chmod(0o755)
    keys.chmod(0o750)
    key = keys / "crowdsec"
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    os.chown(key, -1, os.getgid())  # BSD gives new files the directory's group
    key.chmod(0o640)
    return key


def test_the_documented_layout_is_accepted(layout: Path, tmp_path: Path) -> None:
    result = guard(layout, stop_at=tmp_path)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda key: key.chmod(0o644), "0640"),
        (lambda key: key.chmod(0o660), "0640"),
        (lambda key: key.parent.chmod(0o770), "writable"),
        (lambda key: key.parent.parent.chmod(0o777), "writable"),
    ],
    ids=["world-readable-key", "group-writable-key", "group-writable-keys-dir", "world-writable-parent"],
)
def test_a_readable_or_replaceable_key_is_refused(layout: Path, tmp_path: Path, change, reason: str) -> None:
    change(layout)
    result = guard(layout, stop_at=tmp_path)
    assert result.returncode != 0
    assert reason in result.stderr


def test_a_symlinked_or_missing_key_is_refused(layout: Path, tmp_path: Path) -> None:
    link = layout.parent / "linked"
    link.symlink_to(layout)
    assert guard(link, stop_at=tmp_path).returncode != 0
    assert guard(layout.parent / "absent", stop_at=tmp_path).returncode != 0


def test_a_portal_user_in_the_platform_group_is_refused(layout: Path, tmp_path: Path) -> None:
    """The Platform group is the only boundary between the Portal and the key."""
    member = pwd.getpwuid(os.getuid()).pw_name
    result = guard(layout, stop_at=tmp_path, portal_user=member)
    assert result.returncode != 0
    assert "Portal user" in result.stderr


def test_platform_deploys_run_the_guard_whenever_a_key_path_is_configured() -> None:
    tasks = yaml.safe_load((ROOT / "deploy/ansible/roles/praho-native/tasks/platform.yml").read_text())
    names = [task.get("name", "") for task in tasks]
    index = names.index("Refuse a CrowdSec gateway key that others could read or replace")
    task = tasks[index]
    assert task["ansible.builtin.script"]["cmd"].startswith("crowdsec_key_guard.py ")
    assert "PRAHO_CROWDSEC_SSH_PRIVATE_KEY_PATH" in task["when"]
    assert index < names.index("Run database migrations")
