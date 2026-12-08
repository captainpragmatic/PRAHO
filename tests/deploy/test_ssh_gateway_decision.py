"""Deploys keep the CrowdSec gateway's SSH restriction on a host that has adopted it.

The decision runs under real Ansible precedence: Platform passes the gateway flag as an extra
variable, which outranks set_fact, so the template must read a value no input can override.
"""

from __future__ import annotations

import itertools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "deploy/ansible/roles/ssh-hardening"
GATEWAY_COMMAND = "sudo -n /usr/local/libexec/praho-crowdsec-gateway"
ADOPTED = {"ssh_crowdsec_gateway_adopted": True, "ssh_crowdsec_gateway_keys_present": True}
FRESH = {"ssh_crowdsec_gateway_adopted": False, "ssh_crowdsec_gateway_keys_present": False}


def _ansible_playbook() -> str:
    beside = Path(sys.executable).with_name("ansible-playbook")
    return str(beside) if beside.exists() else shutil.which("ansible-playbook") or "ansible-playbook"


def _decide(
    tmp_path: Path, host_vars: dict[str, object], extra_vars: dict[str, object] | None = None, raw_extra: str = ""
) -> bool | None:
    """Run the role's own decision tasks; None means the run refused."""
    probe = tmp_path / "roles/probe"
    (probe / "defaults").mkdir(parents=True)
    (probe / "tasks").mkdir()
    shutil.copy(ROLE / "defaults/main.yml", probe / "defaults/main.yml")
    shutil.copy(ROLE / "tasks/gateway_decision.yml", probe / "tasks/gateway_decision.yml")
    tasks = [
        {"name": "Decide", "ansible.builtin.include_tasks": "gateway_decision.yml"},
        {"name": "Report", "ansible.builtin.debug": {"msg": "{{ {'effective': ssh_crowdsec_gateway_effective} }}"}},
    ]
    (probe / "tasks/main.yml").write_text(yaml.safe_dump(tasks))
    inventory = {"all": {"hosts": {"target": {"ansible_connection": "local", **host_vars}}}}
    (tmp_path / "inventory.yml").write_text(yaml.safe_dump(inventory))
    (tmp_path / "play.yml").write_text(yaml.safe_dump([{"hosts": "target", "gather_facts": False, "roles": ["probe"]}]))
    command = [_ansible_playbook(), "-i", "inventory.yml", "play.yml"]
    if extra_vars is not None:
        (tmp_path / "extra.json").write_text(json.dumps(extra_vars))
        command += ["-e", "@extra.json"]
    if raw_extra:
        command += ["-e", raw_extra]
    result = subprocess.run(  # noqa: S603 -- repository Ansible against a local temporary inventory
        command,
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
    reports = [
        task["hosts"]["target"]
        for task in output["plays"][0]["tasks"]
        if task["task"]["name"].rpartition(" : ")[2] == "Report"
    ]
    if result.returncode != 0 or not reports:
        return None
    effective = reports[0]["msg"]["effective"]
    assert isinstance(effective, bool), effective
    return effective


@pytest.mark.parametrize(
    ("host_vars", "extra_vars", "expected"),
    [
        ({**FRESH}, {"ssh_crowdsec_gateway_enabled": True}, True),
        ({**ADOPTED}, None, True),
        ({**FRESH}, None, False),
        ({**FRESH}, {"ssh_crowdsec_gateway_enabled": False}, False),
        ({**ADOPTED}, {"ssh_crowdsec_gateway_enabled": True}, True),
    ],
    ids=["adoption", "deploy-keeps-adopted", "deploy-base", "node-base", "crowdsec-profile"],
)
def test_gateway_restriction_follows_the_input_and_the_host(
    tmp_path: Path, host_vars: dict[str, object], extra_vars: dict[str, object] | None, expected: bool
) -> None:
    assert _decide(tmp_path, host_vars, extra_vars) is expected


def test_a_native_deploy_on_an_adopted_host_keeps_the_restriction(tmp_path: Path) -> None:
    """native/deploy.yml includes the role with no gateway variable at all."""
    adopted_without_key = {"ssh_crowdsec_gateway_adopted": True, "ssh_crowdsec_gateway_keys_present": False}
    assert _decide(tmp_path, adopted_without_key) is True


def test_platform_base_profile_extra_var_is_refused_on_an_adopted_host(tmp_path: Path) -> None:
    """ansible_service passes the profile-derived flag through -e @vars_file (the H-3 window)."""
    assert _decide(tmp_path, {**ADOPTED}, {"ssh_crowdsec_gateway_enabled": False}) is None


@pytest.mark.parametrize(
    ("host_vars", "extra_vars", "expected"),
    [
        ({**ADOPTED}, {"ssh_crowdsec_gateway_enabled": False, "ssh_crowdsec_gateway_withdraw": True}, None),
        (
            {"ssh_crowdsec_gateway_adopted": True, "ssh_crowdsec_gateway_keys_present": False},
            {"ssh_crowdsec_gateway_enabled": False, "ssh_crowdsec_gateway_withdraw": True},
            False,
        ),
        ({**FRESH}, {"ssh_crowdsec_gateway_withdraw": True}, None),
    ],
    ids=["keys-still-present", "explicit-withdrawal", "withdraw-without-false"],
)
def test_withdrawal_is_explicit_and_only_after_every_key_is_gone(
    tmp_path: Path, host_vars: dict[str, object], extra_vars: dict[str, object], expected: bool | None
) -> None:
    assert _decide(tmp_path, host_vars, extra_vars) is expected


@pytest.mark.parametrize(
    "raw_extra",
    ["ssh_crowdsec_gateway_enabled=false", "ssh_crowdsec_gateway_effective=false", '{"ssh_crowdsec_gateway_effective": false}'],
    ids=["string-flag", "override-effective", "override-effective-json"],
)
def test_the_decision_cannot_be_overridden_or_given_a_string(tmp_path: Path, raw_extra: str) -> None:
    assert _decide(tmp_path, {**ADOPTED}, raw_extra=raw_extra) is None


@pytest.mark.parametrize("effective", [True, False])
def test_sshd_template_reads_only_the_effective_decision(effective: bool) -> None:
    source = (ROLE / "templates/sshd_config.j2").read_text()
    assert "ssh_crowdsec_gateway_enabled" not in source
    rendered = (
        Environment(autoescape=True)
        .from_string(source)
        .render(
            ssh_phase_ports=[9876],
            ssh_authorized_keys_files=[".ssh/authorized_keys"],
            ssh_crowdsec_gateway_effective=effective,
            ssh_crowdsec_gateway_enabled=not effective,
        )
    )
    assert ("Match User praho-crowdsec\n    ForceCommand " + GATEWAY_COMMAND + "\n" in rendered) is effective


def _task_names(path: Path) -> list[str]:
    return [task.get("name", "") for task in yaml.safe_load(path.read_text())]


def test_every_phase_proves_the_gateway_context_before_it_commits() -> None:
    names = _task_names(ROLE / "tasks/phase.yml")
    proof = names.index("Prove the CrowdSec gateway context before committing this phase")
    assert proof < names.index("Commit only if rollback has not won the phase lock")
    task = yaml.safe_load((ROLE / "tasks/phase.yml").read_text())[proof]
    assert task["ansible.builtin.include_tasks"] == "gateway_proof.yml"


def test_gateway_proof_requires_the_full_restriction_or_exactly_none() -> None:
    tasks = yaml.safe_load((ROLE / "tasks/gateway_proof.yml").read_text())
    query = next(task for task in tasks if "ansible.builtin.command" in task)
    assert query["ansible.builtin.command"]["argv"] == [
        "/usr/sbin/sshd",
        "-T",
        "-C",
        "user=praho-crowdsec,host=localhost,addr=127.0.0.1",
    ]
    conditions = "\n".join(next(task for task in tasks if "ansible.builtin.assert" in task)["ansible.builtin.assert"]["that"])
    for line in (
        "forcecommand " + GATEWAY_COMMAND,
        "disableforwarding yes",
        "permittty no",
        "allowtcpforwarding no",
        "allowstreamlocalforwarding no",
        "allowagentforwarding no",
    ):
        assert f"'{line}' in" in conditions, line
    assert "'forcecommand none' in" in conditions


def test_crowdsec_adoption_uses_the_same_gateway_proof() -> None:
    install = yaml.safe_load((ROOT / "deploy/ansible/roles/crowdsec/tasks/install.yml").read_text())
    proof = next(task for task in install if task.get("name") == "Refuse a gateway key before effective SSH restrictions exist")
    assert proof["ansible.builtin.include_role"] == {"name": "ssh-hardening", "tasks_from": "gateway_proof.yml"}
    assert proof["vars"] == {"ssh_crowdsec_gateway_effective": True}


def test_detection_inspects_every_effective_authorized_keys_path() -> None:
    tasks = yaml.safe_load((ROLE / "tasks/gateway_state.yml").read_text())
    keys = next(task for task in tasks if task.get("name") == "Inspect CrowdSec gateway key files without following links")
    environment = Environment()  # noqa: S701 -- path list, not HTML
    environment.filters["product"] = lambda left, right: list(itertools.product(left, right))  # Ansible's filter
    loop = environment.from_string(keys["loop"]).render(
        ssh_authorized_keys_files=[".ssh/authorized_keys", ".ssh/authorized_keys2"],
        ssh_crowdsec_gateway_homes=["/home/praho-crowdsec"],
    )
    assert "/home/praho-crowdsec/.ssh/authorized_keys" in loop
    assert "/home/praho-crowdsec/.ssh/authorized_keys2" in loop


def test_gateway_evidence_is_read_under_the_transition_lock() -> None:
    """A deploy that read 'not adopted' before a concurrent adoption could otherwise drop the block."""
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    names = [task.get("name", "") for task in tasks]
    lock = names.index("Refuse concurrent SSH transitions")
    block = next(index for index, task in enumerate(tasks) if "block" in task)
    assert lock < block
    inside = [task.get("name", "") for task in tasks[block]["block"]]
    detection = "Decide the CrowdSec gateway restriction from the input and the host, before any change"
    assert detection in inside
    assert inside.index(detection) < inside.index("Prepare keys and firewall with exclusive transition ownership")
    assert all("gateway_state.yml" not in str(task) for task in tasks[:block])


def test_withdrawal_is_persisted_and_cleared_only_by_readoption() -> None:
    state = (ROLE / "tasks/gateway_state.yml").read_text()
    assert "ssh_crowdsec_gateway_withdrawn_marker" in state
    block = next(task for task in yaml.safe_load((ROLE / "tasks/main.yml").read_text()) if "block" in task)["block"]
    record = next(task for task in block if task.get("name") == "Record an explicit CrowdSec gateway withdrawal")
    clear = next(task for task in block if task.get("name") == "Clear an earlier withdrawal once the gateway is adopted again")
    assert record["when"] == "ssh_crowdsec_gateway_withdraw | bool"
    assert clear["when"] == "ssh_crowdsec_gateway_enabled is sameas true"
    names = [task.get("name", "") for task in block]
    assert names.index("Record an explicit CrowdSec gateway withdrawal") > names.index("Require the final listener and authentication policy")
