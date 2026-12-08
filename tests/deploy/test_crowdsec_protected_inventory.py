"""The never-ban list each host kind derives from inventory, under real Ansible precedence."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "deploy/ansible/roles/crowdsec"
OPERATOR = ["192.0.2.10/32", "2001:db8::10/128"]
PLATFORM = ["198.51.100.20/32", "2001:db8:1::20/128"]
MONITORING = ["203.0.113.30/32"]


def _ansible_playbook() -> str:
    beside = Path(sys.executable).with_name("ansible-playbook")
    return str(beside) if beside.exists() else shutil.which("ansible-playbook") or "ansible-playbook"


NORMALIZE = "Normalize protected inventory before changing the host"


def _install_tasks() -> list[dict[str, object]]:
    return yaml.safe_load((ROLE / "tasks/install.yml").read_text())


def _protection_guards() -> list[str]:
    """The role's own protected-inventory assertions, so the probe checks what install.yml checks."""
    first = _install_tasks()[0]
    return [
        condition
        for condition in first["ansible.builtin.assert"]["that"]
        if "crowdsec_platform_cidrs" in condition
        or "crowdsec_monitoring_cidrs" in condition
        or "crowdsec_protected_cidrs" in condition
    ]


def _resolve(tmp_path: Path, host_vars: dict[str, object]) -> tuple[list[str] | None, bool]:
    """Return the resolved protected list and whether the role's guards accepted it."""
    probe = tmp_path / "roles/probe"
    (probe / "defaults").mkdir(parents=True)
    (probe / "tasks").mkdir()
    shutil.copy(ROLE / "defaults/main.yml", probe / "defaults/main.yml")
    tasks = [
        {"name": "Report", "ansible.builtin.debug": {"msg": "{{ {'protected': crowdsec_protected_cidrs} }}"}},
        {"name": "Guard", "ansible.builtin.assert": {"that": _protection_guards()}},
        # The role's own canonical normalization, which also proves Platform's addresses are covered.
        next(task for task in _install_tasks() if task.get("name") == NORMALIZE),
    ]
    (probe / "tasks/main.yml").write_text(yaml.safe_dump(tasks))
    inventory = {"all": {"hosts": {"target": {"ansible_connection": "local", **host_vars}}}}
    (tmp_path / "inventory.yml").write_text(yaml.safe_dump(inventory))
    play = [{"hosts": "target", "gather_facts": False, "roles": ["probe"]}]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    result = subprocess.run(  # noqa: S603 -- repository Ansible against a local temporary inventory
        [_ansible_playbook(), "-i", "inventory.yml", "play.yml"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        env={
            **os.environ,
            "ANSIBLE_STDOUT_CALLBACK": "json",
            "ANSIBLE_LOCAL_TEMP": str(tmp_path / "local"),
            "ANSIBLE_ROLES_PATH": str(tmp_path / "roles"),
            "ANSIBLE_PYTHON_INTERPRETER": sys.executable,
        },
        timeout=120,
    )
    output = json.loads(result.stdout)
    tasks_by_name = {
        task["task"]["name"].rpartition(" : ")[2]: task["hosts"]["target"] for task in output["plays"][0]["tasks"]
    }
    report = tasks_by_name["Report"]
    assert not report.get("failed"), result.stdout[-4000:] + result.stderr[-2000:]
    accepted = all(not tasks_by_name.get(name, {"failed": True}).get("failed", False) for name in ("Guard", NORMALIZE))
    return report["msg"]["protected"], accepted


def test_portal_composes_operator_platform_and_monitoring_sources_without_duplicates(tmp_path: Path) -> None:
    protected, accepted = _resolve(
        tmp_path,
        {
            "crowdsec_host_kind": "portal",
            "ssh_allowed_cidrs": OPERATOR,
            "crowdsec_platform_cidrs": [*PLATFORM, OPERATOR[0]],
            "crowdsec_monitoring_cidrs": MONITORING,
            "node_admin_allowed_cidrs": ["10.9.9.9/32"],
        },
    )
    assert protected == [*OPERATOR, *PLATFORM, *MONITORING]
    assert accepted


def test_portal_monitoring_sources_are_optional(tmp_path: Path) -> None:
    protected, accepted = _resolve(
        tmp_path, {"crowdsec_host_kind": "portal", "ssh_allowed_cidrs": OPERATOR, "crowdsec_platform_cidrs": PLATFORM}
    )
    assert protected == [*OPERATOR, *PLATFORM]
    assert accepted


def test_explicit_protected_list_wins_but_must_still_cover_platform_and_operators(tmp_path: Path) -> None:
    explicit = ["192.0.2.0/24", "2001:db8::/64", *PLATFORM]
    protected, accepted = _resolve(
        tmp_path,
        {
            "crowdsec_host_kind": "portal",
            "ssh_allowed_cidrs": OPERATOR,
            "crowdsec_platform_cidrs": PLATFORM,
            "crowdsec_protected_cidrs": explicit,
        },
    )
    assert protected == explicit
    assert accepted
    _, accepted = _resolve(
        tmp_path / "uncovered",
        {
            "crowdsec_host_kind": "portal",
            "crowdsec_platform_cidrs": PLATFORM,
            "crowdsec_protected_cidrs": ["192.0.2.99/32"],
        },
    )
    assert not accepted
    _, accepted = _resolve(
        tmp_path / "operators-left-out",
        {
            "crowdsec_host_kind": "portal",
            "ssh_allowed_cidrs": OPERATOR,
            "crowdsec_platform_cidrs": PLATFORM,
            "crowdsec_protected_cidrs": PLATFORM,
        },
    )
    assert not accepted


def test_node_inheriting_portal_platform_addresses_keeps_its_own_inventory(tmp_path: Path) -> None:
    protected, accepted = _resolve(
        tmp_path,
        {
            "node_admin_allowed_cidrs": ["10.9.9.9/32"],
            "ssh_allowed_cidrs": OPERATOR,
            "crowdsec_platform_cidrs": PLATFORM,
        },
    )
    assert protected == ["10.9.9.9/32"]
    assert accepted


def test_platform_coverage_compares_networks_not_spellings(tmp_path: Path) -> None:
    explicit = ["198.51.100.0/24", "2001:DB8:1::/64"]
    protected, accepted = _resolve(
        tmp_path,
        {
            "crowdsec_host_kind": "portal",
            "crowdsec_platform_cidrs": ["198.51.100.20", "2001:db8:1::20/128"],
            "crowdsec_protected_cidrs": explicit,
        },
    )
    assert protected == explicit
    assert accepted


@pytest.mark.parametrize(
    "host_vars",
    [
        {"crowdsec_host_kind": "portal", "ssh_allowed_cidrs": OPERATOR},
        {"crowdsec_host_kind": "portal"},
    ],
    ids=["without-platform", "empty"],
)
def test_portal_refuses_a_list_without_platform_sources(tmp_path: Path, host_vars: dict[str, object]) -> None:
    _, accepted = _resolve(tmp_path, host_vars)
    assert not accepted


def test_node_keeps_its_admin_inventory(tmp_path: Path) -> None:
    protected, accepted = _resolve(
        tmp_path, {"node_admin_allowed_cidrs": ["10.9.9.9/32"], "ssh_allowed_cidrs": OPERATOR}
    )
    assert protected == ["10.9.9.9/32"]
    assert accepted
    protected, accepted = _resolve(tmp_path / "bare", {})
    assert protected == []
    assert not accepted
