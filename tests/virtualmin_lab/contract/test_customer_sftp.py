"""Customer SFTP on a real Virtualmin node (#787, ADR-0073): the node parts of the first change.

The node is hardened with `virtualmin-web-only-v4+lab-v1`, which leaves the listener enabled (the migration fence
guards it); the helper starts it at the first clean apply, behind a table that rejects every unlisted source. Clients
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
from apps.provisioning.virtualmin_models import VirtualminServer
from tests.virtualmin_lab.contract.harness import Lab
from tests.virtualmin_lab.contract.test_web_only_security import harden_webmin

HELPER = "/usr/local/sbin/praho-sftp-allow"
POLICY = "/etc/praho-sftp/policy.json"
CLIENT = "vmlab-a"
INSPECTOR = (
    Path(__file__).resolve().parents[3]
    / "services/platform/infrastructure/ansible/playbooks/files/praho-node-security-inspect.py"
)


ARTEFACTS = (
    "/var/lib/praho/sftp",
    "/etc/praho-sftp",
    "/usr/local/lib/praho/sftp",
    "/etc/ssh/sshd_config_sftp",
    "/usr/local/sbin/praho-sftp-allow",
    "/etc/systemd/system/sshd-sftp.service",
    "/etc/systemd/system/praho-sftp-firewall.service",
    "/etc/systemd/system/praho-sftp-check.service",
    "/etc/systemd/system/praho-sftp-check.timer",
)
UNITS = ("sshd-sftp.service", "praho-sftp-check.timer", "praho-sftp-check.service", "praho-sftp-firewall.service")


def unit_state(lab: Lab, unit: str) -> tuple[str, str]:
    shown = lab.exec("systemctl", "show", "--property=UnitFileState,ActiveState", unit)
    properties = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    return properties.get("UnitFileState", ""), properties.get("ActiveState", "")


def sftp_table_loaded(lab: Lab) -> bool:
    """From a successful listing only: an unreadable ruleset fails the test rather than reading as absent."""
    listed = json.loads(lab.exec("nft", "-j", "list", "tables"))
    return any(
        entry.get("table", {}).get("family") == "inet" and entry["table"].get("name") == "praho_sftp"
        for entry in listed["nftables"]
    )


def listening_on_2222(lab: Lab) -> bool:
    return bool(lab.exec("ss", "-Htln", "sport", "=", ":2222").strip())


@pytest.fixture(autouse=True, scope="module")
def v4_for_this_module(lab: Lab) -> Iterator[None]:
    """Hardening reads the registered profile, so the node is v4 for this module only.

    Afterwards the registered profile goes back, every SFTP artefact is removed, and a v3 hardening closes 2222 in
    the host firewall again, so the rest of the suite inspects the v3 node it expects.
    """
    original = lab.server.security_policy_version
    VirtualminServer.objects.filter(pk=lab.server.pk).update(security_policy_version=SFTP_LAB_PROFILE)
    lab.server.refresh_from_db()
    try:
        yield
    finally:
        VirtualminServer.objects.filter(pk=lab.server.pk).update(security_policy_version=original)
        lab.server.refresh_from_db()
        # The listener first; the rejecting table stays until a v3 hardening has closed 2222 in the host firewall.
        lab.exec("sh", "-c", "systemctl disable --now sshd-sftp.service praho-sftp-check.timer 2>/dev/null || true")
        assert not listening_on_2222(lab)
        harden_webmin(lab)
        assert "2222" not in lab.exec("ufw", "status")
        lab.exec("sh", "-c", "systemctl disable --now praho-sftp-firewall.service 2>/dev/null || true")
        if sftp_table_loaded(lab):
            lab.exec("nft", "delete", "table", "inet", "praho_sftp")
        lab.exec("rm", "-rf", *ARTEFACTS)
        lab.exec("systemctl", "daemon-reload")
        assert not sftp_table_loaded(lab)
        for unit in UNITS:
            assert unit_state(lab, unit)[1] in {"inactive", ""}, unit


def harden_v4(lab: Lab) -> None:
    assert lab.server.security_policy_version == SFTP_LAB_PROFILE
    result = AnsibleService().run_playbook(
        lab.server.node_deployment,
        "virtualmin_harden.yml",
        {"security_hardening_approved": True, "praho_api_user": lab.server.api_username},
        timeout_seconds=1200,
    )
    assert result.is_ok(), "hardening transport failed"
    assert result.unwrap().success, "native v4 hardening did not complete"
    # The v4 tasks really ran: virtualmin_customer_sftp_table.yml installs the helper and loads the table before UFW,
    # then virtualmin_customer_sftp.yml installs the listener and the minute check (the helper key only on a reviewed
    # hardening, which supplies its record; the tier checks that one).
    assert lab.exec("test", "-x", HELPER) == ""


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


def apply(lab: Lab, generation: int, *accounts: dict[str, Any], accepted: bool = True) -> dict[str, Any]:
    payload = json.dumps({"mode": "apply", "schema": 1, "generation": generation, "accounts": list(accounts)})
    completed = subprocess.run(  # noqa: S603 -- the helper on the lab node, stdin JSON as Platform sends it
        ["docker", "exec", "-i", lab.node.container, HELPER],  # noqa: S607
        input=payload, capture_output=True, text=True, timeout=120, check=False,
    )
    lines = [line for line in completed.stdout.splitlines() if line.startswith("SFTP_ALLOW_RESULT=")]
    assert completed.returncode == 0 and len(lines) == 1, completed.stdout + completed.stderr
    receipt = json.loads(base64.b64decode(lines[0].split("=", 1)[1]))
    if accepted:
        assert (receipt.get("status"), receipt.get("applied_generation")) == ("ok", generation), receipt
    return receipt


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
    """The listener as hardening leaves it: on. A test checks that and leaves the policy alone."""
    assert json.loads(lab.exec("cat", POLICY)) == {"allow_private": True, "listener": True}
    yield


def test_v4_hardening_enables_the_listener_behind_a_rejecting_table(lab: Lab) -> None:
    harden_v4(lab)
    # Enabled; started by the helper at the first clean apply, so inactive until then.
    enabled, active = unit_state(lab, "sshd-sftp.service")
    assert (enabled, active in {"active", "inactive"}) == ("enabled", True)
    assert active == "active" or not listening_on_2222(lab)
    assert unit_state(lab, "praho-sftp-firewall.service") == ("enabled", "active")
    assert unit_state(lab, "praho-sftp-check.timer") == ("enabled", "active")
    lab.exec(HELPER, "check", "--table")  # exits 0 only for the exact reviewed table and the applied members
    assert json.loads(lab.exec("cat", POLICY)) == {"allow_private": True, "listener": True}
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
    with (
        listener_on(lab),
        lab.domain("contract-sftp-b.praho.test", "contractsb") as first,
        lab.domain("contract-sftp-d.praho.test", "contractsd") as second,
    ):
        a, b = owner(lab, first), owner(lab, second)
        root = {"domain_id": a["domain_id"], "user": "root", "uid": 0, "home": "/root"}
        receipt = apply(
            lab, 10, {**a, "networks": networks(f"{client}/32")}, {**b, "networks": networks("198.51.100.0/24")},
            {**root, "networks": networks(f"{client}/32")},
        )
        assert receipt["listener"] == "active", receipt
        assert receipt["omitted"] == [{"user": "root", "reason": "identity_reserved"}]
        allowed = login(lab, (a["user"], lab.password), node, commands="pwd\nls /\n")
        assert allowed.returncode == 0, allowed.stderr
        assert f"Remote working directory: /{a['user']}" in allowed.stdout
        # B has the right password and the firewall admits this source (A listed it), but B listed another network:
        # sshd itself refuses B at authentication.
        refused = login(lab, (b["user"], lab.password), node)
        assert refused.returncode != 0 and "Permission denied" in refused.stderr, refused.stderr
        # Positive control: with this source on B's own list, the same credentials log in.
        apply(lab, 11, {**a, "networks": networks(f"{client}/32")}, {**b, "networks": networks(f"{client}/32")})
        assert login(lab, (b["user"], lab.password), node).returncode == 0
        apply(lab, 12, {**a, "networks": networks(f"{client}/32")}, {**b, "networks": networks("198.51.100.0/24")})
        # A source nobody listed is reset by the table before sshd sees it.
        unlisted = login(lab, (a["user"], lab.password), "127.0.0.1", client=lab.node.container)
        assert unlisted.returncode != 0 and "Connection refused" in unlisted.stderr, unlisted.stderr
        lab.remove_domain(first)
        lab.exec(HELPER, "check")
        assert lab.exec("cat", "/var/lib/praho/sftp/allow-users.conf") == f"AllowUsers {b['user']}@198.51.100.0/24\n"
        assert login(lab, (a["user"], lab.password), node).returncode != 0
    assert unit_state(lab, "sshd-sftp.service") == ("enabled", "active")  # still on after the revocation


def test_the_inspector_evidence_passes_the_judge_and_carries_no_allowlist_entry(lab: Lab) -> None:
    harden_v4(lab)
    with lab.domain("contract-sftp-c.praho.test", "contractsc") as domain:
        account = owner(lab, domain)
        receipt = apply(lab, 20, {**account, "networks": networks("203.0.113.0/24")})
        assert receipt["omitted"] == [] and receipt["users"] == {account["user"]: ["203.0.113.0/24"]}, receipt
        assert "203.0.113.0/24" in lab.exec("cat", "/var/lib/praho/sftp/allow-users.conf")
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
