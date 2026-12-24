"""Customer SFTP on a real Virtualmin node (#787, ADR-0073): the node parts of the first change.

The node is hardened with `virtualmin-web-only-v4+lab-v1`. The listener stays installed disabled outside the one
test that starts it, which turns it off again whatever happens (the migration fence turns it on for good). Clients
are the other lab node and the node itself; every claim about who may log in is a real password login.
"""

from __future__ import annotations

import base64
import importlib.machinery
import json
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from apps.infrastructure.ansible_service import AnsibleService
from apps.provisioning.node_security_profiles import SFTP_LAB_PROFILE
from apps.provisioning.sftp_policy import verify_sftp_network, verify_sftp_node
from tests.virtualmin_lab.contract.harness import Lab

HELPER = "/usr/local/sbin/praho-sftp-allow"
POLICY = "/etc/praho-sftp/policy.json"
CLIENT = "vmlab-a"
INSPECTOR = (
    Path(__file__).resolve().parents[3]
    / "services/platform/infrastructure/ansible/playbooks/files/praho-node-security-inspect.py"
)


@pytest.fixture(autouse=True, scope="module")
def back_to_the_tenant_profile(lab: Lab) -> Iterator[None]:
    """The rest of the suite inspects this node as v3, which may show no SFTP artefact: take them all away after."""
    yield
    lab.exec(
        "sh", "-c",
        "systemctl disable --now sshd-sftp.service praho-sftp-check.timer praho-sftp-firewall.service 2>/dev/null;"
        " nft delete table inet praho_sftp 2>/dev/null;"
        " rm -rf /var/lib/praho/sftp /etc/praho-sftp /usr/local/lib/praho/sftp /etc/ssh/sshd_config_sftp"
        " /usr/local/sbin/praho-sftp-allow /etc/systemd/system/sshd-sftp.service"
        " /etc/systemd/system/praho-sftp-firewall.service /etc/systemd/system/praho-sftp-check.service"
        " /etc/systemd/system/praho-sftp-check.timer; systemctl daemon-reload; true",
    )


def harden_v4(lab: Lab) -> None:
    result = AnsibleService().run_playbook(
        lab.server.node_deployment,
        "virtualmin_harden.yml",
        {
            "security_hardening_approved": True,
            "praho_api_user": lab.server.api_username,
            "security_policy_version": SFTP_LAB_PROFILE,
        },
        timeout_seconds=1200,
    )
    assert result.is_ok(), "hardening transport failed"
    assert result.unwrap().success, "native v4 hardening did not complete"


def address(container: str) -> str:
    completed = subprocess.run(  # noqa: S603 -- fixed argv against a local lab container
        ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container],  # noqa: S607
        capture_output=True, text=True, check=True, timeout=30,
    )
    return completed.stdout.split()[0]


def owner(lab: Lab, domain: str) -> dict[str, Any]:
    identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
    fields = dict(
        line.split("=", 1) for line in lab.exec("cat", f"/etc/webmin/virtual-server/domains/{identity}").splitlines() if "=" in line
    )
    user = fields["user"]
    uid = int(lab.exec("id", "-u", user).strip())
    return {"domain_id": identity, "user": user, "uid": uid, "home": fields["home"]}


def apply(lab: Lab, generation: int, *accounts: dict[str, Any]) -> dict[str, Any]:
    payload = json.dumps({"mode": "apply", "schema": 1, "generation": generation, "accounts": list(accounts)})
    completed = subprocess.run(  # noqa: S603 -- the helper on the lab node, stdin JSON as Platform sends it
        ["docker", "exec", "-i", lab.node.container, HELPER],  # noqa: S607
        input=payload, capture_output=True, text=True, timeout=120, check=False,
    )
    lines = [line for line in completed.stdout.splitlines() if line.startswith("SFTP_ALLOW_RESULT=")]
    assert completed.returncode == 0 and len(lines) == 1, completed.stdout + completed.stderr
    return json.loads(base64.b64decode(lines[0].split("=", 1)[1]))


def networks(*cidrs: str, expires_at: int = 4_000_000_000) -> list[dict[str, object]]:
    return [{"cidr": cidr, "expires_at": expires_at} for cidr in cidrs]


def login(
    lab: Lab, who: tuple[str, str], host: str, *, client: str = CLIENT, commands: str = "pwd\n"
) -> subprocess.CompletedProcess[str]:
    """A real password login as `who` (user, password) from `client`, answered by a throwaway askpass there."""
    user, password = who
    askpass = f"/tmp/praho-askpass-{user}"  # noqa: S108 -- inside a disposable lab container
    lab.exec_on(client, "sh", "-c", f"printf '#!/bin/sh\\necho %s\\n' '{password}' > {askpass}; chmod 700 {askpass}")
    return subprocess.run(  # noqa: S603 -- fixed argv against a local lab container
        [  # noqa: S607 -- docker from PATH, dev-only
            "docker", "exec", "-i", "-e", f"SSH_ASKPASS={askpass}", "-e", "SSH_ASKPASS_REQUIRE=force",
            "-e", "DISPLAY=none", client, "setsid", "-w", "sftp", "-F", "/dev/null", "-P", "2222",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=5",
            f"{user}@{host}",
        ],
        input=commands, capture_output=True, text=True, timeout=60, check=False,
    )


@contextmanager
def listener_on(lab: Lab) -> Iterator[None]:
    """The listener for one test only: the policy turns it on, and both go back off afterwards."""
    saved = lab.exec("cat", POLICY)
    lab.exec("sh", "-c", f"""printf '%s\\n' '{json.dumps({"allow_private": True, "listener": True})}' > {POLICY}""")
    try:
        yield
    finally:
        lab.exec("sh", "-c", f"printf '%s' '{saved}' > {POLICY}")
        lab.exec("systemctl", "stop", "sshd-sftp.service")


def test_v4_hardening_installs_the_listener_disabled_behind_a_rejecting_table(lab: Lab) -> None:
    harden_v4(lab)
    assert lab.exec("systemctl", "is-enabled", "sshd-sftp.service").strip() == "disabled"
    assert not lab.exec("ss", "-Htln", "sport", "=", ":2222").strip()
    assert lab.exec("systemctl", "is-active", "praho-sftp-firewall.service").strip() == "active"
    assert lab.exec("systemctl", "is-active", "praho-sftp-check.timer").strip() == "active"
    lab.exec(HELPER, "check", "--table")  # exits 0 only for the exact reviewed table and the applied members
    assert json.loads(lab.exec("cat", POLICY)) == {"allow_private": True, "listener": False}
    # A repeat hardening changes nothing it owns.
    digest = lab.exec("sha256sum", "/etc/ssh/sshd_config_sftp", "/usr/local/lib/praho/sftp/table.nft")
    harden_v4(lab)
    assert lab.exec("sha256sum", "/etc/ssh/sshd_config_sftp", "/usr/local/lib/praho/sftp/table.nft") == digest


def test_only_real_top_level_owners_are_written_and_a_bad_member_rejects_its_account(lab: Lab) -> None:
    harden_v4(lab)
    with lab.domain("contract-sftp-a.praho.test", "contractsa") as domain:
        account = owner(lab, domain)
        # A real system account under the owner's domain id is never an owner.
        system = {"domain_id": account["domain_id"], "user": "www-data", "uid": 33, "home": "/var/www"}
        receipt = apply(
            lab, 1, {**account, "networks": networks("198.51.100.0/24")}, {**system, "networks": networks("198.51.100.9/32")}
        )
        assert receipt["omitted"] == [{"user": "www-data", "reason": "identity_reserved"}]
        assert lab.exec("cat", "/var/lib/praho/sftp/allow-users.conf") == f"AllowUsers {account['user']}@198.51.100.0/24\n"
        receipt = apply(lab, 2, {**account, "networks": networks("198.51.100.0/24", "224.0.0.0/24")})
        assert receipt["omitted"] == [{"user": account["user"], "reason": "network_class"}]
        assert lab.exec("cat", "/var/lib/praho/sftp/allow-users.conf") == ""
    apply(lab, 3)  # leave the node's list empty for the next test


def test_an_owner_logs_in_only_from_its_own_network_and_a_deleted_owner_loses_access(lab: Lab) -> None:
    harden_v4(lab)
    node, client = address(lab.node.container), address(CLIENT)
    with listener_on(lab), lab.domain("contract-sftp-b.praho.test", "contractsb") as domain:
        account = owner(lab, domain)
        receipt = apply(lab, 10, {**account, "networks": networks(f"{client}/32")})
        assert receipt["listener"] == "active", receipt
        allowed = login(lab, (account["user"], lab.password), node, commands="pwd\nls /\n")
        assert allowed.returncode == 0, allowed.stderr
        assert f"Remote working directory: /{account['user']}" in allowed.stdout
        # From the node itself the source is not listed: rejected before sshd.
        assert login(lab, (account["user"], lab.password), "127.0.0.1", client=lab.node.container).returncode != 0
        # Root and the API identity never log in.
        assert login(lab, ("root", lab.password), node).returncode != 0
        assert login(lab, (lab.server.api_username, lab.password), node).returncode != 0
        lab.remove_domain(domain)
        lab.exec(HELPER, "check")
        assert lab.exec("cat", "/var/lib/praho/sftp/allow-users.conf") == ""
        assert login(lab, (account["user"], lab.password), node).returncode != 0
    assert lab.exec("systemctl", "is-active", "sshd-sftp.service").strip() != "active"


def test_the_inspector_evidence_passes_the_judge_and_carries_no_allowlist_entry(lab: Lab) -> None:
    harden_v4(lab)
    with lab.domain("contract-sftp-c.praho.test", "contractsc") as domain:
        account = owner(lab, domain)
        apply(lab, 20, {**account, "networks": networks("203.0.113.0/24")})
        subprocess.run(  # noqa: S603 -- copy the shipped inspector onto the lab node
            ["docker", "cp", str(INSPECTOR), f"{lab.node.container}:/root/praho-inspect.py"],  # noqa: S607
            check=True, timeout=60,
        )
        script = (
            "import importlib.machinery,json,sys;"
            "m=importlib.machinery.SourceFileLoader('i','/root/praho-inspect.py').load_module();"
            "print(json.dumps({'services': m.inspect_sftp(), 'firewall': m.inspect_firewall(sys.argv[1])}))"
        )
        evidence = json.loads(lab.exec("python3", "-I", "-c", script, SFTP_LAB_PROFILE))
        verify_sftp_node(evidence["services"], SFTP_LAB_PROFILE, required=True)
        verify_sftp_network(evidence["firewall"], SFTP_LAB_PROFILE, required=True)
        text = json.dumps(evidence)
        assert "203.0.113.0" not in text and account["user"] not in text
    apply(lab, 21)


def test_the_helper_module_contract_matches_the_judge() -> None:
    """The helper the node runs and the judge Platform runs hold one table contract."""
    helper = importlib.machinery.SourceFileLoader(
        "praho_sftp_allow_contract", str(INSPECTOR.with_name("praho-sftp-allow.py"))
    ).load_module()
    from apps.provisioning.sftp_policy import TABLE_CONTRACT  # noqa: PLC0415

    assert helper.TABLE_CONTRACT == TABLE_CONTRACT
