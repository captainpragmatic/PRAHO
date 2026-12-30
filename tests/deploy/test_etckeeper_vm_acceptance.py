"""The /etc history acceptance 3 check for a real node (#777): its probe, verdict and order, without a VM.

The probe and verdict run against a temporary /etc repository with the shipped recording helper and the shipped drift
explainer (the fake etckeeper of test_etckeeper_role.py). The VM run itself is opt-in: `make test-virtualmin-etc-history`.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.deploy.test_etckeeper_role import EXPLAINER, HELPER, ROOT, Node, execute, git

NATIVE = ROOT / "tests/virtualmin_lab/native"
GUARD_TEXT = "<Directory /home>\n  Options SymLinksIfOwnerMatch\n</Directory>\n"
API_USER = "praho-api-0123456789"
# As ufw writes a rule's tuple, with the host netmask left out.
UFW_RULES = (
    "### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n"
    "### tuple ### allow tcp 9876 0.0.0.0/0 any 198.51.100.7 in\n"
    "-A ufw-user-input -p tcp --dport 9876 -s 198.51.100.7 -j ACCEPT\n"
    "### tuple ### allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in\n"
)


ACTIVE_UFW = (
    "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
    "New profiles: skip\n"
)


def load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", NATIVE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def acceptance() -> Any:
    return load("etc_history_acceptance")


class Hardened:
    """A node whose /etc holds the guard and the hardening marker, and whose journal has a completed hardening run."""

    def __init__(self, tmp_path: Path, acceptance: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        self.node = Node(tmp_path)
        self.acceptance = acceptance
        self.guard = self.node.etc / acceptance.GUARD
        self.guard.parent.mkdir(parents=True)
        self.guard.write_text(GUARD_TEXT)
        (self.node.etc / "praho-security-hardening").write_text("PRAHO_HARDENED=true\n")
        (self.node.etc / "webmin").mkdir()
        # As acl-lib.pl writes them: name, password hash, sync, certificate, "allow <networks>" (IPv6 ":" as ";").
        (self.node.etc / "webmin/miniserv.users").write_text(
            "root:$6$root-hash-never-read:0::allow 127.0.0.1/32\n"
            "praho-admin:$6$admin-hash-never-read:0::allow 127.0.0.1/32\n"
            # Not loopback-only: the API login is then ambiguous, whichever of the two is named.
            "praho-shadow:$6$shadow-hash-never-read:0::allow 198.51.100.7/32 2001;db8;;/48\n"
            f"{API_USER}:$6$hash-never-read:0::allow 198.51.100.7/32 2001;db8;;/48:\n"
        )
        (self.node.etc / "ufw").mkdir()
        (self.node.etc / "ufw/user.rules").write_text(UFW_RULES)
        (self.node.etc / "ufw/user6.rules").write_text(
            "### tuple ### allow tcp 9876 ::/0 any 2001:db8::/48 in\n### tuple ### allow tcp 10000 ::/0 any 2001:db8::/48 in\n"
        )
        git(self.node.etc, "add", "-A")
        git(self.node.etc, "commit", "-q", "-m", "praho: virtualmin.yml d1")
        assert self.helper("before", "h0").returncode == 0
        assert self.helper("after", "h0").returncode == 0
        monkeypatch.setattr(acceptance, "ETC", self.node.etc)
        monkeypatch.setattr(acceptance, "STATE", self.node.state)
        monkeypatch.setattr(acceptance, "HELPER", HELPER)
        # `ufw status verbose` as an enabled, hardened firewall answers it.
        self.ufw = tmp_path / "ufw"
        self.ufw_answers(ACTIVE_UFW)
        monkeypatch.setattr(acceptance, "UFW", self.ufw, raising=False)

    def ufw_answers(self, output: str, status: int = 0) -> None:
        self.ufw.write_text(f"#!/bin/sh\n[ \"$*\" = \"status verbose\" ] || exit 64\nprintf '%s' '{output}'\nexit {status}\n")
        self.ufw.chmod(0o755)

    def unshadow(self) -> None:
        """Hardened properly: only the dedicated API login may sign in from the administrative networks."""
        users = self.node.etc / "webmin/miniserv.users"
        users.write_text("".join(line + "\n" for line in users.read_text().splitlines() if not line.startswith("praho-shadow:")))
        git(self.node.etc, "commit", "-q", "-am", "praho: virtualmin_harden.yml h0b")

    def helper(self, mode: str, run: str, **env: str):
        return execute(
            ["/bin/sh", str(HELPER), "--explicit", mode, "virtualmin_harden.yml", run], env={**self.node.env, **env}
        )

    def harden(self, run: str, *, revert: bool = True, guard: str = GUARD_TEXT, **env: str) -> None:
        """What virtualmin_harden.yml does to /etc here: its before-step, its copy of the guard, its after-step."""
        assert self.helper("before", run, **env).returncode == 0
        if revert:
            self.guard.write_text(guard)
        (self.node.etc / "apache2/.praho-web-root-guard-loaded").write_text(f"{run}\n")
        assert self.helper("after", run, **env).returncode == 0

    def explain(self, pre: str, *, journal: bool = True) -> dict[str, Any]:
        playbook = ["--journal-playbook", "virtualmin_harden.yml"] if journal else []
        result = execute(
            [sys.executable, str(EXPLAINER), "explain", f"--since-head={pre}", *playbook],
            env={**os.environ, "PRAHO_EXPLAIN_ETC": str(self.node.etc), "PRAHO_EXPLAIN_JOURNAL": str(self.node.state / "journal")},
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def judge(self, pre: str, run: str) -> dict[str, Any]:
        return self.acceptance.verdict(run, pre, self.acceptance.chain(pre, run), self.explain(pre))


@pytest.fixture
def hardened(tmp_path: Path, acceptance: Any, monkeypatch: pytest.MonkeyPatch) -> Hardened:
    return Hardened(tmp_path, acceptance, monkeypatch)


def test_a_hand_edit_then_a_hardening_run_is_recorded_reverted_and_attributed(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    hardened.unshadow()
    checked = acceptance.precheck()
    assert acceptance.precheck_refusal(checked) is None, checked
    assert acceptance.policy_refusal(OWN_VALUES, checked, 9876) is None, checked
    assert "hash-never-read" not in json.dumps(checked)
    assert checked["webmin_logins"][API_USER] == ["198.51.100.7/32", "2001:db8::/48"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    result = hardened.judge(checked["head"], run)
    assert result["verdict"] == "pass", result
    assert result["before"]["subject"] == f"praho: before virtualmin_harden.yml {run}"
    assert result["before"]["files"] == [acceptance.GUARD]
    assert result["after"]["subject"] == f"praho: virtualmin_harden.yml {run}"
    assert acceptance.GUARD in result["after"]["files"]
    assert result["explainer"] == [f"praho: before virtualmin_harden.yml {run}"]
    # Only names and subjects leave the node, never the edit itself.
    assert "hand edit that hardening must revert" not in json.dumps(result)


def test_without_the_explicit_boundary_the_explainer_would_name_nothing(hardened: Hardened) -> None:
    """Why the check passes the pre-edit head: after a clean hardening the default boundary is its closing head."""
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    result = execute(
        [sys.executable, str(EXPLAINER), "explain", "--journal-playbook", "virtualmin_harden.yml"],
        env={**os.environ, "PRAHO_EXPLAIN_ETC": str(hardened.node.etc), "PRAHO_EXPLAIN_JOURNAL": str(hardened.node.state / "journal")},
    )
    explained = json.loads(result.stdout)
    assert explained["boundary"]["kind"] == "journal"
    assert explained["files"] == []
    assert acceptance.verdict(run, pre, acceptance.chain(pre, run), explained)["verdict"] == "fail"


def test_a_hardening_run_that_left_the_edit_in_place_fails(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run, revert=False)
    result = hardened.judge(pre, run)
    assert result["verdict"] == "fail"
    assert "after-step's commit" in result["reason"]


def test_a_journal_that_names_refused_keys_still_shows_the_run(hardened: Hardened) -> None:
    # While the private-key guard keeps a key out, every journal line ends with " refused-keys=N".
    acceptance = hardened.acceptance
    (hardened.node.state / "refused-keys").write_text("ssl/private/stray.key\n")
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    assert hardened.node.journal()[-1].endswith("refused-keys=1")
    assert acceptance.precheck()["hardened"] is True
    assert hardened.judge(pre, run)["verdict"] == "pass"


def test_blob_ids_that_cannot_all_be_read_are_a_failure(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    facts = acceptance.chain(pre, run)
    facts["blobs"]["before"] = None
    result = acceptance.verdict(run, pre, facts, hardened.explain(pre))
    assert result["verdict"] == "fail"
    assert "could not all be read" in result["reason"]


@pytest.mark.parametrize(
    ("values", "refusal"),
    [
        ({"praho_api_user": "praho-api-stale00000"}, "is not a Webmin login"),
        # Another existing login would be granted the networks, and the real API login cut to loopback.
        ({"praho_api_user": "praho-admin"}, "is not the node's dedicated API login"),
        ({"praho_api_user": "praho-shadow"}, "More than one Webmin login may sign in from these networks"),
        ({"node_admin_allowed_cidrs": ["198.51.100.7/32"]}, "may sign in from 198.51.100.7/32, 2001:db8::/48"),
        ({"node_admin_allowed_cidrs": ["198.51.100.8/32", "2001:db8::/48"]}, "may sign in from"),
    ],
)
def test_values_the_dry_run_cannot_check_are_compared_with_the_nodes_access_policy(
    hardened: Hardened, values: dict[str, Any], refusal: str
) -> None:
    """The firewall activation and the Webmin login update are commands, which --check skips."""
    acceptance = hardened.acceptance
    if "More than one" not in refusal:
        hardened.unshadow()
    assert refusal in acceptance.policy_refusal({**OWN_VALUES, **values}, acceptance.precheck(), 9876)


def test_a_firewall_that_lets_other_networks_reach_webmin_refuses_the_values(hardened: Hardened) -> None:
    hardened.unshadow()
    rules = hardened.node.etc / "ufw/user.rules"
    rules.write_text(rules.read_text() + "### tuple ### allow tcp 10000 0.0.0.0/0 any 203.0.113.9 in\n")
    refusal = hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876)
    assert "reach Webmin (port 10000): 198.51.100.7/32, 2001:db8::/48, 203.0.113.9/32" in refusal


@pytest.mark.parametrize(
    ("rules", "port", "anyone"),
    [("user.rules", "9876", "0.0.0.0/0"), ("user6.rules", "9876", "::/0"), ("user.rules", "10000", "0.0.0.0/0"),
     ("user6.rules", "10000", "::/0")],
)
def test_an_administrative_port_open_to_anyone_refuses_the_values(
    hardened: Hardened, rules: str, port: str, anyone: str
) -> None:
    # Beside the allowlisted rules: the real run's firewall activation would remove it, and --check cannot tell.
    hardened.unshadow()
    path = hardened.node.etc / "ufw" / rules
    path.write_text(path.read_text() + f"### tuple ### allow tcp {port} {anyone} any {anyone} in\n")
    refusal = hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876)
    assert refusal is not None and "lets anyone reach" in refusal and port in refusal


def open_customer_sftp(hardened: Hardened, files: tuple[str, ...]) -> None:
    """`ufw allow 2222/tcp`, as hardening writes it, in the given rules files."""
    for name, anywhere in (("user.rules", "0.0.0.0/0"), ("user6.rules", "::/0")):
        if name in files:
            path = hardened.node.etc / "ufw" / name
            path.write_text(path.read_text() + f"### tuple ### allow tcp 2222 {anywhere} any {anywhere} in\n")


@pytest.mark.parametrize(
    ("profile", "sftp_open", "refused"),
    [
        # Stale v3 values on a v4 node: the real run would close the customer SFTP port, the dry run cannot tell.
        ("virtualmin-web-only-v3", True, True),
        ("virtualmin-web-only-v4", False, True),
        ("virtualmin-web-only-v4", True, False),
        ("virtualmin-web-only-v3", False, False),
    ],
)
def test_the_profile_must_match_whether_the_node_offers_customer_sftp(
    hardened: Hardened, profile: str, sftp_open: bool, refused: bool
) -> None:
    hardened.unshadow()
    if sftp_open:
        open_customer_sftp(hardened, ("user.rules", "user6.rules"))
    refusal = hardened.acceptance.policy_refusal(
        {**OWN_VALUES, "security_policy_version": profile}, hardened.acceptance.precheck(), 9876
    )
    if refused:
        assert refusal is not None and "customer SFTP" in refusal
    else:
        assert refusal is None


@pytest.mark.parametrize(
    "rule",
    [
        "limit tcp 9876 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow any 9876 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 9876 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in",
        "allow tcp 9800,9876 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 9000:9999 ::/0 any ::/0 in",
        "allow_log-all tcp 10000 0.0.0.0/0 any 0.0.0.0/0 in_eth0 comment=7765626d696e",
        "allow any any 0.0.0.0/0 any 0.0.0.0/0 in",
        # Hardening removes a public UDP rule on these ports too.
        "allow udp 9876 0.0.0.0/0 any 0.0.0.0/0 in",
    ],
)
def test_every_form_of_a_public_rule_on_ssh_or_webmin_refuses_the_values(hardened: Hardened, rule: str) -> None:
    hardened.unshadow()
    path = hardened.node.etc / "ufw/user.rules"
    path.write_text(path.read_text() + f"### tuple ### {rule}\n")
    refusal = hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876)
    assert refusal is not None and ("lets anyone reach" in refusal or "hardening never writes" in refusal), refusal


@pytest.mark.parametrize(
    "rule",
    [
        "deny tcp 9876 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 9876 0.0.0.0/0 any 0.0.0.0/0 out",
        "route:allow tcp 9876 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 8000:8100 0.0.0.0/0 any 0.0.0.0/0 in",
    ],
)
def test_a_rule_that_admits_no_one_to_ssh_or_webmin_is_not_a_refusal(hardened: Hardened, rule: str) -> None:
    hardened.unshadow()
    path = hardened.node.etc / "ufw/user.rules"
    path.write_text(path.read_text() + f"### tuple ### {rule}\n")
    assert hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876) is None


def test_firewall_rules_that_cannot_be_read_stop_the_precheck(hardened: Hardened) -> None:
    # A directory where the rules file belongs fails the read even for root.
    hardened.unshadow()
    rules = hardened.node.etc / "ufw/user.rules"
    rules.unlink()
    rules.mkdir()
    with pytest.raises(OSError):
        hardened.acceptance.precheck()


def test_a_node_without_ipv6_rules_is_read_from_its_ipv4_rules_alone(hardened: Hardened) -> None:
    hardened.unshadow()
    (hardened.node.etc / "ufw/user6.rules").unlink()
    answer = hardened.acceptance.precheck()
    assert answer["firewall_networks"] == {"10000": ["198.51.100.7/32"], "9876": ["198.51.100.7/32"]}


@pytest.mark.parametrize(
    ("replace", "by", "refusal"),
    [
        # Only UDP reaches Webmin from the administrative network: no evidence of the TCP grant hardening keeps.
        ("allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in", "allow udp 10000 0.0.0.0/0 any 198.51.100.7 in", "Webmin (port 10000)"),
        # A grant to a list, a range or any port also reaches SSH or Webmin, and hardening would remove it.
        (None, "allow tcp 9876,10000 0.0.0.0/0 any 192.0.2.44 in", "through ports 9876,10000"),
        (None, "allow tcp 9000:10000 0.0.0.0/0 any 192.0.2.44 in", "through ports 9000:10000"),
        (None, "allow any any 0.0.0.0/0 any 192.0.2.44 in", "through ports any"),
        # Narrowed to a source port or an interface, the grant is not the one hardening keeps.
        ("allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in", "allow tcp 10000 0.0.0.0/0 1234 198.51.100.7 in", "Webmin (port 10000)"),
        ("allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in", "allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in_lo", "Webmin (port 10000)"),
        (None, "allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in_lo", "Webmin (port 10000)"),
        # To one destination, or rate limited: not the grant hardening writes, which would replace it.
        ("allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in", "allow tcp 10000 10.0.0.5 any 198.51.100.7 in", "Webmin (port 10000)"),
        ("allow tcp 10000 0.0.0.0/0 any 198.51.100.7 in", "limit tcp 10000 0.0.0.0/0 any 198.51.100.7 in", "Webmin (port 10000)"),
        (None, "limit tcp 9876 0.0.0.0/0 any 198.51.100.7 in", "SSH (port 9876)"),
    ],
)
def test_administrative_grants_are_read_as_tcp_and_by_every_port_they_cover(
    hardened: Hardened, replace: str | None, by: str, refusal: str
) -> None:
    hardened.unshadow()
    path = hardened.node.etc / "ufw/user.rules"
    text = path.read_text()
    text = text.replace(f"### tuple ### {replace}\n", f"### tuple ### {by}\n") if replace else text + f"### tuple ### {by}\n"
    path.write_text(text)
    found = hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876)
    assert found is not None and refusal in found, found


@pytest.mark.parametrize(
    "rule",
    [
        "allow tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in_lo",
        "allow tcp 2222 0.0.0.0/0 1234 0.0.0.0/0 in",
        "allow tcp 2222 10.0.0.5 any 0.0.0.0/0 in",
        "allow tcp 2000:3000 0.0.0.0/0 any 0.0.0.0/0 in",
    ],
)
def test_a_customer_sftp_rule_hardening_would_replace_refuses_the_values(hardened: Hardened, rule: str) -> None:
    # Only `ufw allow 2222/tcp` is customer SFTP as hardening opens it; anything narrower or wider would be replaced.
    hardened.unshadow()
    rules = hardened.node.etc / "ufw/user.rules"
    rules.write_text(rules.read_text() + f"### tuple ### {rule}\n")
    for profile in ("virtualmin-web-only-v4", "virtualmin-web-only-v3"):
        refusal = hardened.acceptance.policy_refusal(
            {**OWN_VALUES, "security_policy_version": profile}, hardened.acceptance.precheck(), 9876
        )
        assert refusal is not None and "customer SFTP (port 2222)" in refusal, refusal


@pytest.mark.parametrize(
    ("families", "rule"),
    [
        # Open in one address family only: hardening opens it in both, or closes it in both.
        (("user.rules",), None),
        (("user6.rules",), None),
        # From some networks only, alone or beside the public grant: hardening removes it.
        ((), "allow tcp 2222 0.0.0.0/0 any 192.0.2.44 in"),
        ((), "allow tcp 2200:2250 0.0.0.0/0 any 192.0.2.44 in"),
        (("user.rules", "user6.rules"), "allow tcp 2222 0.0.0.0/0 any 192.0.2.44 in"),
    ],
)
def test_customer_sftp_open_partly_refuses_either_profile(
    hardened: Hardened, families: tuple[str, ...], rule: str | None
) -> None:
    hardened.unshadow()
    open_customer_sftp(hardened, families)
    if rule:
        rules = hardened.node.etc / "ufw/user.rules"
        rules.write_text(rules.read_text() + f"### tuple ### {rule}\n")
    for profile in ("virtualmin-web-only-v4", "virtualmin-web-only-v3"):
        refusal = hardened.acceptance.policy_refusal(
            {**OWN_VALUES, "security_policy_version": profile}, hardened.acceptance.precheck(), 9876
        )
        assert refusal is not None and "customer SFTP (port 2222)" in refusal, refusal


@pytest.mark.parametrize(
    ("closed", "verdict"),
    [((), "pass"), (("user.rules", "user6.rules"), "fail"), (("user6.rules",), "fail"), (("user.rules",), "fail")],
)
def test_the_firewall_a_successful_run_left_is_read_before_a_pass(
    hardened: Hardened, closed: tuple[str, ...], verdict: str
) -> None:
    """The firewall activation drops the customer SFTP grant from the rules it saves when its helper cannot confirm
    the SFTP table, and the playbook still succeeds: the /etc chain alone would pass."""
    acceptance = hardened.acceptance
    hardened.unshadow()
    open_customer_sftp(hardened, ("user.rules", "user6.rules"))
    values = {**OWN_VALUES, "security_policy_version": "virtualmin-web-only-v4"}
    checked = acceptance.precheck()
    assert acceptance.policy_refusal(values, checked, 9876) is None, checked
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    result = hardened.judge(checked["head"], run)
    assert result["verdict"] == "pass", result
    for name in closed:
        rules = hardened.node.etc / "ufw" / name
        rules.write_text("".join(line + "\n" for line in rules.read_text().splitlines() if " 2222 " not in line))
    judged = acceptance.with_firewall_after(result, values, acceptance.precheck(), 9876)
    assert judged["verdict"] == verdict, judged
    assert judged["firewall_after"]["sftp_families"] == sorted({"user.rules": "4", "user6.rules": "6"}[name] for name in ("user.rules", "user6.rules") if name not in closed)
    if verdict == "fail":
        assert judged["reason"].startswith("after the hardening run, the firewall no longer holds the node's policy: ")


def test_a_public_udp_rule_on_the_sftp_port_is_no_customer_sftp(hardened: Hardened) -> None:
    hardened.unshadow()
    rules = hardened.node.etc / "ufw/user.rules"
    rules.write_text(rules.read_text() + "### tuple ### allow udp 2222 0.0.0.0/0 any 0.0.0.0/0 in\n")
    refusal = hardened.acceptance.policy_refusal(
        {**OWN_VALUES, "security_policy_version": "virtualmin-web-only-v4"}, hardened.acceptance.precheck(), 9876
    )
    assert refusal is not None and "customer SFTP" in refusal


def test_an_ssh_rule_the_values_would_remove_refuses_them(hardened: Hardened) -> None:
    # An SSH-only exception: the real activation would delete it, the dry run skips that command.
    hardened.unshadow()
    rules = hardened.node.etc / "ufw/user.rules"
    rules.write_text(rules.read_text() + "### tuple ### allow tcp 9876 0.0.0.0/0 any 192.0.2.44 in\n")
    refusal = hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876)
    assert "reach SSH (port 9876): 192.0.2.44/32, 198.51.100.7/32, 2001:db8::/48" in refusal


@pytest.mark.parametrize(
    ("line", "refusal"),
    [
        # Hardening would cut it to loopback.
        ("praho-ops:$6$h:0::allow 198.51.100.7/32\n", "Other Webmin logins may sign in from outside the node: praho-ops"),
        ("Operator:$6$h:0::allow 127.0.0.1/32\n", "could not be listed"),
    ],
)
def test_webmin_logins_hardening_would_change_refuse_the_values(hardened: Hardened, line: str, refusal: str) -> None:
    hardened.unshadow()
    users = hardened.node.etc / "webmin/miniserv.users"
    users.write_text(users.read_text() + line)
    assert refusal in hardened.acceptance.policy_refusal(OWN_VALUES, hardened.acceptance.precheck(), 9876)


def test_an_executable_firewall_hook_the_values_do_not_approve_refuses_them(hardened: Hardened) -> None:
    # The firewall activation would refuse it only after the hand edit: the dry run skips that command.
    hardened.unshadow()
    hook = hardened.node.etc / "ufw/before.init"
    hook.write_text("#!/bin/sh\nexit 0\n")
    hook.chmod(0o755)
    acceptance = hardened.acceptance
    checked = acceptance.precheck()
    assert "does not approve the executable hooks /etc/ufw/before.init" in acceptance.policy_refusal(OWN_VALUES, checked, 9876)
    approved = {"/etc/ufw/before.init": checked["firewall_hooks"]["/etc/ufw/before.init"]}
    assert acceptance.policy_refusal({**OWN_VALUES, "security_reviewed_firewall_hooks": approved}, checked, 9876) is None


def test_the_before_steps_own_commit_with_another_subject_is_a_failure_not_another_writer(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    facts = acceptance.chain(pre, run)
    own = next(entry for entry in facts["commits"] if entry["sha"] == facts["journal"][0]["head"])
    own["subject"] = "praho: before virtualmin_harden.yml mislabelled"
    result = acceptance.verdict(run, pre, facts, hardened.explain(pre))
    assert result["verdict"] == "fail"
    assert "before-step's commit" in result["reason"]


def test_a_hardening_run_that_wrote_another_version_of_the_file_is_not_a_revert(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run, guard=GUARD_TEXT + "# a newer reviewed guard\n")
    result = hardened.judge(pre, run)
    assert result["verdict"] == "fail"
    assert "put the file back" in result["reason"]


def test_an_explainer_that_lists_the_hardening_commit_too_is_a_failure(hardened: Hardened) -> None:
    """Without the hardening journal the explainer cannot leave the run's own commit out, and names it as a cause."""
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    explained = hardened.explain(pre, journal=False)
    result = acceptance.verdict(run, pre, acceptance.chain(pre, run), explained)
    assert result["verdict"] == "fail"
    assert result["explainer"] == [f"praho: virtualmin_harden.yml {run}", f"praho: before virtualmin_harden.yml {run}"]


def test_another_writer_committing_the_edit_first_is_inconclusive_not_a_failure(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    # The daily autocommit, say, between the edit and the before-step.
    git(hardened.node.etc, "add", "-A")
    git(hardened.node.etc, "commit", "-q", "-m", "daily autocommit")
    hardened.harden(run)
    result = hardened.judge(pre, run)
    assert result["verdict"] == "inconclusive", result
    assert "daily autocommit" in result["reason"]


def test_a_deferred_before_step_is_inconclusive(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.node.pkglock.write_text("")
    assert hardened.helper("before", run).stdout.startswith("praho-etckeeper: deferred before")
    hardened.node.pkglock.unlink()
    hardened.guard.write_text(GUARD_TEXT)
    assert hardened.helper("after", run).returncode == 0
    assert hardened.judge(pre, run)["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    ("change", "refusal"),
    [
        ("uncommitted", "Uncommitted /etc changes"),
        ("open run", "A PRAHO run is open"),
        ("never hardened", "Harden the node first"),
        ("no helper", "keeps no PRAHO /etc history"),
        # The real run enables the firewall and sets its defaults, which --check skips: only a running, hardened
        # firewall stands for the saved rules.
        ("ufw inactive", "The firewall is inactive"),
        ("ufw unreadable", "The firewall is unreadable (ERROR: You need to be root to run this script)"),
        ("ufw missing", "The firewall is unreadable (FileNotFoundError)"),
        ("ufw garbled", "The firewall is unreadable"),
        ("ufw allows incoming", "The firewall is active with other defaults (allow allow)"),
        ("ufw denies outgoing", "The firewall is active with other defaults (deny deny)"),
        ("ufw fails with a valid answer", "The firewall is unreadable"),
    ],
)
def test_the_precheck_refuses_a_node_the_check_cannot_judge(
    hardened: Hardened, monkeypatch: pytest.MonkeyPatch, change: str, refusal: str
) -> None:
    acceptance = hardened.acceptance
    if change == "uncommitted":
        (hardened.node.etc / "manual.conf").write_text("not committed\n")
    elif change == "open run":
        assert hardened.helper("before", "still-running").returncode == 0
    elif change == "never hardened":
        (hardened.node.etc / "praho-security-hardening").unlink()
        git(hardened.node.etc, "commit", "-q", "-am", "unhardened")
    elif change == "ufw inactive":
        hardened.ufw_answers("Status: inactive\n")
    elif change == "ufw unreadable":
        hardened.ufw_answers("ERROR: You need to be root to run this script\n", status=1)
    elif change == "ufw missing":
        hardened.ufw.unlink()
    elif change == "ufw garbled":
        hardened.ufw_answers("Statut : actif\n")
    elif change == "ufw allows incoming":
        hardened.ufw_answers(ACTIVE_UFW.replace("deny (incoming)", "allow (incoming)"))
    elif change == "ufw denies outgoing":
        hardened.ufw_answers(ACTIVE_UFW.replace("allow (outgoing)", "deny (outgoing)"))
    elif change == "ufw fails with a valid answer":
        hardened.ufw_answers(ACTIVE_UFW, status=1)
    else:
        monkeypatch.setattr(acceptance, "HELPER", hardened.node.etc / "missing-helper")
    assert refusal in acceptance.precheck_refusal(acceptance.precheck())


VIRTUALMIN_CONFIG = "webmin/virtual-server/config"


def virtualmin_rewrites_its_config(hardened: Hardened) -> None:
    """What Virtualmin 8.3.0 does to /etc every 5 minutes: collectinfo.pl saves last_letsencrypt_mass_renewal."""
    config = hardened.node.etc / VIRTUALMIN_CONFIG
    if not config.exists():
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("home_base=/home\nlast_letsencrypt_mass_renewal=1798657503\n")
        git(hardened.node.etc, "add", "-A")
        git(hardened.node.etc, "commit", "-q", "-m", "praho: virtualmin.yml d2")
    config.write_text("home_base=/home\nlast_letsencrypt_mass_renewal=1798657803\n")


def test_virtualmins_periodic_config_write_alone_does_not_stop_the_check(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    hardened.unshadow()
    virtualmin_rewrites_its_config(hardened)
    checked = acceptance.precheck()
    assert checked["uncommitted"] == [VIRTUALMIN_CONFIG]
    assert acceptance.precheck_refusal(checked) is None


@pytest.mark.parametrize(
    ("other", "named"),
    [
        ("manual.conf", "manual.conf"),
        ("webmin/virtual-server/config.bak", "webmin/virtual-server/config.bak"),
        # The same file name in another module is another file.
        ("webmin/config", "webmin/config"),
        ("guard", "apache2/conf-available/praho-home-symlinks.conf"),
        # More than the precheck lists: the list it keeps names some of them, and that is enough to stop.
        ("many", "manual-00.conf"),
    ],
)
def test_any_other_uncommitted_path_beside_it_still_stops_the_check(hardened: Hardened, other: str, named: str) -> None:
    acceptance = hardened.acceptance
    hardened.unshadow()
    virtualmin_rewrites_its_config(hardened)
    if other == "guard":
        hardened.guard.write_text(GUARD_TEXT + "# by hand\n")
    elif other == "many":
        for index in range(acceptance.MAX_NAMES + 5):
            (hardened.node.etc / f"manual-{index:02d}.conf").write_text("not committed\n")
    else:
        (hardened.node.etc / other).write_text("not committed\n")
    refusal = acceptance.precheck_refusal(acceptance.precheck())
    assert refusal is not None and refusal.startswith("Uncommitted /etc changes would join the hand edit: "), refusal
    assert named in refusal and VIRTUALMIN_CONFIG in refusal


def test_the_nodes_git_configuration_never_hides_an_untracked_file_beside_it(hardened: Hardened) -> None:
    """A node whose /etc repository hides untracked files from `git status` still shows them to the check."""
    hardened.unshadow()
    git(hardened.node.etc, "config", "status.showUntrackedFiles", "no")
    virtualmin_rewrites_its_config(hardened)
    (hardened.node.etc / "manual.conf").write_text("not committed\n")
    refusal = hardened.acceptance.precheck_refusal(hardened.acceptance.precheck())
    assert refusal is not None and "manual.conf" in refusal, refusal


def test_a_staged_rename_onto_the_exempt_path_stops_the_check(hardened: Hardened) -> None:
    """Rename records carry a second, unprefixed path: read as names, they must not both become the exempt one."""
    hardened.unshadow()
    source = hardened.node.etc / "bk" / VIRTUALMIN_CONFIG
    source.parent.mkdir(parents=True)
    source.write_text("home_base=/home\n")
    git(hardened.node.etc, "add", "-A")
    git(hardened.node.etc, "commit", "-q", "-m", "a copy kept by hand")
    (hardened.node.etc / VIRTUALMIN_CONFIG).parent.mkdir(parents=True, exist_ok=True)
    git(hardened.node.etc, "mv", f"bk/{VIRTUALMIN_CONFIG}", VIRTUALMIN_CONFIG)
    refusal = hardened.acceptance.precheck_refusal(hardened.acceptance.precheck())
    assert refusal is not None and f"bk/{VIRTUALMIN_CONFIG}" in refusal, refusal


def test_an_uncommitted_guard_alone_stops_the_check(hardened: Hardened) -> None:
    hardened.unshadow()
    hardened.guard.write_text(GUARD_TEXT + "# by hand\n")
    refusal = hardened.acceptance.precheck_refusal(hardened.acceptance.precheck())
    assert refusal == f"Uncommitted /etc changes would join the hand edit: {hardened.acceptance.GUARD}"


def test_virtualmins_write_joins_the_before_commit_and_the_chain_still_passes(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    hardened.unshadow()
    virtualmin_rewrites_its_config(hardened)
    checked = acceptance.precheck()
    assert acceptance.precheck_refusal(checked) is None
    run = acceptance.new_run_id()
    acceptance.edit(run)
    hardened.harden(run)
    result = hardened.judge(checked["head"], run)
    assert result["verdict"] == "pass", result
    assert result["before"]["files"] == sorted([acceptance.GUARD, VIRTUALMIN_CONFIG])
    assert result["explainer"] == [f"praho: before virtualmin_harden.yml {run}"]


def test_the_before_commit_inventory_lists_every_file_name(hardened: Hardened) -> None:
    for number in range(45):
        (hardened.node.etc / f"stray-{number:02}.conf").write_text("x\n")
    hardened.harden("h1")
    (entry,) = hardened.acceptance.before_commits()["commits"]
    assert len(entry["files"]) == 45
    assert entry["unlisted"] == 0


def test_before_commits_are_read_by_subject_and_file_names_only(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    (hardened.node.etc / "unknown-writer.conf").write_text("secret=hunter2\n")
    (hardened.node.etc / "bad\tname.conf").write_text("x\n")
    hardened.harden("h1")
    answer = acceptance.before_commits()
    assert [entry["subject"] for entry in answer["commits"]] == ["praho: before virtualmin_harden.yml h1"]
    assert answer["commits"][0]["files"] == ["unknown-writer.conf"]
    assert answer["commits"][0]["unlisted"] == 1
    assert len(answer["commits"][0]["sha"]) == 12
    assert "hunter2" not in json.dumps(answer)
    assert answer["truncated"] is False


def test_an_apt_command_line_never_leaves_the_node(hardened: Hardened) -> None:
    acceptance = hardened.acceptance
    pre = acceptance.precheck()["head"]
    (hardened.node.etc / "pkg.conf").write_text("x\n")
    git(hardened.node.etc, "add", "-A")
    git(hardened.node.etc, "commit", "-q", "-m", 'committing changes in /etc made by "apt-get install --token=s3cr3t x"')
    subjects = [entry["subject"] for entry in acceptance.commits(f"{pre}..HEAD")]
    assert subjects == ['committing changes in /etc made by "..."']


# --- the operator's values for the direct run -----------------------------------------------------------------------

VALUES = {
    "praho_api_user": API_USER,
    "security_policy_version": "virtualmin-web-only-v3",
    "node_admin_allowed_cidrs": ["198.51.100.7/32"],
}
# The node fixture's own policy: both networks its firewall lets reach Webmin.
OWN_VALUES = {**VALUES, "node_admin_allowed_cidrs": ["198.51.100.7/32", "2001:db8::/48"]}


def private(tmp_path: Path, values: dict[str, Any], mode: int = 0o600) -> Path:
    path = tmp_path / "harden-values.json"
    path.write_text(json.dumps(values))
    path.chmod(mode)
    return path


def test_the_nodes_own_hardening_values_are_read_and_the_check_approves_its_own_run(acceptance: Any, tmp_path: Path) -> None:
    assert acceptance.harden_values(private(tmp_path, VALUES)) == {**VALUES, "security_hardening_approved": True}


@pytest.mark.parametrize(
    ("values", "mode", "message"),
    [
        (VALUES, 0o644, "must be a private"),
        ({**VALUES, "praho_api_user": "root"}, 0o600, "dedicated API login"),
        ({key: value for key, value in VALUES.items() if key != "security_policy_version"}, 0o600, "selected profile"),
        ({**VALUES, "node_admin_allowed_cidrs": []}, 0o600, "Platform's list"),
        ({**VALUES, "node_admin_allowed_cidrs": ["198.51.100.7/24"]}, 0o600, "host bits"),
        ({**VALUES, "node_admin_allowed_cidrs": ["0.0.0.0/0"]}, 0o600, "canonical, bounded"),
        ({**VALUES, "node_admin_allowed_cidrs": ["2001:DB8::/48"]}, 0o600, "canonical, bounded"),
        ({**VALUES, "security_policy_version": "virtualmin-web-only-v9"}, 0o600, "one hardening converges"),
        ({**VALUES, "ansible_port": 22}, 0o600, "must not set ansible_port"),
        ({**VALUES, "praho_run_id": "x"}, 0o600, "must not set praho_run_id"),
        ({**VALUES, "praho_etckeeper_run_id": "stale"}, 0o600, "must not set praho_etckeeper_run_id"),
        ({**VALUES, "praho_etckeeper_run_generated": False}, 0o600, "must not set praho_etckeeper_run_generated"),
        ({**VALUES, "ssh_probe_known_hosts_file": "elsewhere"}, 0o600, "must not set ssh_probe_known_hosts_file"),
        ({**VALUES, "security_policy_version": "virtualmin-web-only-v3+crowdsec-v1"}, 0o600, "CrowdSec profile"),
    ],
)
def test_values_that_could_converge_another_policy_are_refused(
    acceptance: Any, tmp_path: Path, values: dict[str, Any], mode: int, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        acceptance.harden_values(private(tmp_path, values, mode))


def test_the_profiles_are_the_ones_platform_selects(acceptance: Any) -> None:
    from apps.provisioning.node_security_profiles import PROFILES  # noqa: PLC0415 -- Platform's own list

    assert acceptance.PROFILES == PROFILES


def test_the_dry_runs_recap_and_changed_task_names_are_read(acceptance: Any) -> None:
    output = (
        "TASK [Keep customer web roots from linking outside their owner] ***\nchanged: [quota-lab]\n"
        "TASK [Validate the Apache configuration] ***\nok: [quota-lab]\n"
        "PLAY RECAP ***\nquota-lab                  : ok=120  changed=1    unreachable=0    failed=0\n"
    )
    assert acceptance.recap_changed(output) == 1
    assert acceptance.changed_tasks(output) == ["Keep customer web roots from linking outside their owner"]
    assert acceptance.recap_changed("no recap") is None


# --- the order on the VM ----------------------------------------------------------------------------------------------


class Harness:
    """provider_vm with every remote step recorded instead of run."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, dry_changed: int = 0) -> None:
        self.vm = load("provider_vm")
        self.calls: list[tuple[Any, ...]] = []
        self.written: list[dict[str, Any]] = []
        manifest = {"run": "r1", "phase": "verified", "ipv4": "192.0.2.13", "ssh_port": 9876}
        head = "a" * 40
        monkeypatch.setenv(self.vm.ETC_HISTORY_VARS, str(private(tmp_path, VALUES)))
        monkeypatch.setattr(self.vm, "owned_server", lambda _path: (dict(manifest), object()))
        # Each file reads back what was last written to it, as on disk.
        stored: dict[str, dict[str, Any]] = {}
        monkeypatch.setattr(self.vm, "read_manifest", lambda path: dict(stored.get(str(path), manifest)))

        def write_manifest(path: Path, data: dict[str, Any]) -> None:
            self.calls.append(("write", Path(path).name))
            self.written.append(data)
            stored[str(path)] = dict(data)

        monkeypatch.setattr(self.vm, "write_manifest", write_manifest)
        clean = {"installed": True, "helper": True, "hardened": True, "guard_tracked": True, "uncommitted": [], "firewall_state": "active",
                 "open_runs": [], "head": head, "webmin_logins": {API_USER: ["198.51.100.7/32"], "root": ["127.0.0.1/32"]},
                 "firewall_networks": {"9876": ["198.51.100.7/32"], "10000": ["198.51.100.7/32"]}}
        # What the second precheck, after the dry run and the apt wait, sees, and what the one after the real run sees.
        self.clean = clean
        self.later: dict[str, Any] = dict(clean)
        self.after: dict[str, Any] = dict(clean)
        self.prechecks = 0

        def probe(_path: Path, *arguments: str, **_options: Any) -> dict[str, Any]:
            self.calls.append(("probe", arguments[0]))
            if arguments[0] == "precheck":
                self.prechecks += 1
                return {1: clean, 2: self.later}.get(self.prechecks, self.after)
            return {"before-commits": {"commits": [], "truncated": False}}.get(arguments[0], {})

        def run_playbook(_path: Path, _manifest: dict[str, Any], playbook: str, values: dict[str, Any], *, check: bool = False) -> str:
            self.calls.append(("playbook", playbook, check, values["praho_run_id"]))
            return f"PLAY RECAP\nquota-lab : ok=9 changed={dry_changed if check else 2} failed=0\n"

        def remote(_path: Path, command: str, *, payload: str = "", **_options: Any) -> str:
            self.calls.append(("remote", command, "apt-daily.service" in payload))
            return ""

        def node_python(_path: Path, script: Path, *arguments: str, **_options: Any) -> dict[str, Any]:
            self.calls.append(("node_python", script.name, arguments[0]))
            return {"boundary": {}, "files": []}

        monkeypatch.setattr(self.vm, "probe", probe)
        monkeypatch.setattr(self.vm, "node_python", node_python)
        monkeypatch.setattr(self.vm, "run_playbook", run_playbook)
        monkeypatch.setattr(self.vm, "remote", remote)


def test_the_check_refuses_without_its_opt_in_before_touching_the_node(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.delenv(harness.vm.ETC_HISTORY_FLAG, raising=False)
    with pytest.raises(ValueError, match="PRAHO_NATIVE_ETC_HISTORY=1"):
        harness.vm.etc_history(Path("vm.json"))
    assert harness.calls == []


def test_values_that_would_change_the_node_stop_the_check_before_the_edit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harness = Harness(monkeypatch, tmp_path, dry_changed=3)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    with pytest.raises(AssertionError, match="nothing was edited"):
        harness.vm.etc_history(Path("vm.json"))
    assert ("probe", "edit") not in harness.calls
    assert [call for call in harness.calls if call[0] == "playbook"] == [
        ("playbook", "virtualmin_harden.yml", True, harness.calls[1][3])
    ]


def test_values_the_node_does_not_show_stop_the_check_before_the_dry_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_VARS, str(private(tmp_path, {**VALUES, "praho_api_user": "praho-api-other00000"})))
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    with pytest.raises(ValueError, match="is not a Webmin login"):
        harness.vm.etc_history(Path("vm.json"))
    assert harness.calls == [("probe", "precheck")]


@pytest.mark.parametrize(
    ("later", "refusal"),
    [
        ({"head": "b" * 40}, "changed during the dry run"),
        ({"firewall_networks": {"9876": ["198.51.100.7/32", "203.0.113.9/32"], "10000": ["198.51.100.7/32"]}}, "reach SSH"),
        ({"firewall_state": "inactive"}, "The firewall is inactive"),
        # Virtualmin's own periodic write never hides a head that moved.
        ({"head": "b" * 40, "uncommitted": ["webmin/virtual-server/config"]}, "changed during the dry run"),
        ({"uncommitted": ["webmin/virtual-server/config", "manual.conf"]}, "Uncommitted /etc changes"),
    ],
)
def test_a_node_that_changed_during_the_dry_run_and_the_wait_is_never_edited(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, later: dict[str, Any], refusal: str
) -> None:
    harness = Harness(monkeypatch, tmp_path)
    harness.later.update(later)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    with pytest.raises(ValueError, match=refusal):
        harness.vm.etc_history(Path("vm.json"))
    assert ("probe", "edit") not in harness.calls


def test_virtualmins_periodic_config_write_during_the_dry_run_does_not_stop_the_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """collectinfo.pl rewrites it every 5 minutes, and the dry run and the apt wait take longer: on a real node the
    second precheck always sees it."""
    harness = Harness(monkeypatch, tmp_path)
    harness.later["uncommitted"] = ["webmin/virtual-server/config"]
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    with pytest.raises(AssertionError, match="acceptance fail"):
        harness.vm.etc_history(Path("vm.json"))
    assert ("probe", "edit") in harness.calls


def test_a_manifest_that_names_another_run_than_the_locked_one_is_refused_before_any_step(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    with pytest.raises(harness.vm.RunChangedError):
        harness.vm.etc_history(Path("vm.json"), "another-run")
    assert harness.calls == []


def test_the_dispatch_binds_the_check_to_the_run_read_before_its_lock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    vm = load("provider_vm")
    seen: list[Any] = []
    # The run is read before the lock: a read inside it would see the replacement.
    monkeypatch.setattr(vm, "read_manifest", lambda _path: {"run": "r2" if ("locked", True) in seen else "r1"})

    def locked(path: Path, action: Any, *, authority: bool) -> None:
        seen.append(("locked", authority))
        action(path)

    monkeypatch.setattr(vm, "locked_action", locked)
    monkeypatch.setattr(vm, "etc_history", lambda _path, run=None: seen.append(("check", run)))
    monkeypatch.setattr(vm.sys, "argv", ["provider_vm.py", "etc-history", "--manifest", str(tmp_path / "vm.json")])
    vm.main()
    assert seen == [("locked", True), ("check", "r1")]


def test_the_check_dry_runs_waits_for_apt_edits_hardens_then_reads(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    with pytest.raises(AssertionError, match="acceptance fail"):
        harness.vm.etc_history(Path("vm.json"))
    steps = [call[:3] if call[0] == "playbook" else call for call in harness.calls if call[0] != "write"]
    assert steps == [
        ("probe", "precheck"),
        ("playbook", "virtualmin_harden.yml", True),
        ("remote", "/bin/sh -s", True),
        ("probe", "precheck"),
        ("probe", "edit"),
        ("playbook", "virtualmin_harden.yml", False),
        ("probe", "chain"),
        ("node_python", "praho-etckeeper-explain.py", "explain"),
        # The firewall the real run left, which --check never saw.
        ("probe", "precheck"),
        ("probe", "before-commits"),
    ]
    run = harness.calls[5][3]
    assert harness.vm.etc_history_module().RUN.fullmatch(run)
    # The verdict is kept in the manifest even when it fails; its evidence goes to its own files.
    kept = harness.written[-1]["etc_history_acceptance"]
    assert (kept["run"], kept["verdict"], kept["evidence"]) == (run, "fail", f"r1-{run}-acceptance.json")
    assert kept["before_commits"] == f"r1-{run}-before-commits.json"
    # The verdict is in the manifest before the inventory is asked for.
    assert harness.calls.index(("write", "vm.json")) < harness.calls.index(("probe", "before-commits"))


V4_VALUES = {**VALUES, "security_policy_version": "virtualmin-web-only-v4"}


def acceptance_evidence(harness: Harness) -> dict[str, Any]:
    """The run's own evidence file, as last written: the full verdict the manifest names."""
    names = [call[1] for call in harness.calls if call[0] == "write"]
    return harness.written[max(index for index, name in enumerate(names) if name.endswith("-acceptance.json"))]


def offering_sftp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Harness:
    """A v4 node whose firewall opens customer SFTP in both families, and whose /etc chain is judged a pass: only the
    firewall the real run leaves is left to judge."""
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_VARS, str(private(tmp_path, V4_VALUES)))
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    for answer in (harness.clean, harness.later, harness.after):
        answer.update({"sftp_families": ["4", "6"], "public_tcp_ports": ["2222", "443", "80"]})
    # etc_history_module() loads the file afresh on every call: one instance, its chain verdict a pass, for both.
    module = harness.vm.etc_history_module()
    monkeypatch.setattr(
        module,
        "verdict",
        lambda run, pre, _facts, _explained: {
            "run": run,
            "pre": pre[:12],
            "edited": module.GUARD,
            "verdict": "pass",
            "reason": "the before-step recorded the hand edit and the hardening commit reverted it",
        },
    )
    monkeypatch.setattr(harness.vm, "etc_history_module", lambda: module)
    return harness


def test_a_hardening_run_that_leaves_the_nodes_firewall_as_it_was_passes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harness = offering_sftp(monkeypatch, tmp_path)
    harness.vm.etc_history(Path("vm.json"))
    kept = harness.written[-1]["etc_history_acceptance"]
    assert kept["verdict"] == "pass", kept
    assert harness.prechecks == 3
    assert acceptance_evidence(harness)["firewall_after"]["sftp_families"] == ["4", "6"]


@pytest.mark.parametrize(
    ("after", "reason"),
    [
        # The firewall activation drops the SFTP grant when its helper cannot confirm the table, and still succeeds.
        ({"sftp_families": []}, "keeps closed port 2222"),
        ({"sftp_families": ["4"]}, "open on IPv4 only"),
        ({"sftp_families": ["6"]}, "open on IPv6 only"),
        ({"firewall_state": "inactive"}, "the firewall is inactive"),
        ({"firewall_networks": {"9876": ["198.51.100.7/32"]}}, "reach Webmin (port 10000): none"),
    ],
)
def test_a_successful_hardening_run_that_closes_customer_sftp_is_not_a_pass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, after: dict[str, Any], reason: str
) -> None:
    harness = offering_sftp(monkeypatch, tmp_path)
    harness.after.update(after)
    with pytest.raises(AssertionError, match="acceptance fail"):
        harness.vm.etc_history(Path("vm.json"))
    kept = harness.written[-1]["etc_history_acceptance"]
    assert kept["verdict"] == "fail"
    assert "after the hardening run, the firewall no longer holds the node's policy" in kept["reason"]
    assert reason in kept["reason"], kept["reason"]


def test_a_chain_that_already_failed_keeps_its_own_reason(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    harness.after["firewall_state"] = "inactive"
    with pytest.raises(AssertionError, match="acceptance fail"):
        harness.vm.etc_history(Path("vm.json"))
    kept = harness.written[-1]["etc_history_acceptance"]
    assert kept["reason"] == "the run's before or after journal line is missing"
    assert acceptance_evidence(harness)["firewall_after"]["firewall_state"] == "inactive"


def test_a_before_commit_inventory_that_fails_keeps_the_verdict_and_says_why(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    real = harness.vm.probe

    def probe(path: Path, *arguments: str, **options: Any) -> dict[str, Any]:
        if arguments[0] == "before-commits":
            raise ValueError("The node's answer is larger than the bound")
        return real(path, *arguments, **options)

    monkeypatch.setattr(harness.vm, "probe", probe)
    with pytest.raises(AssertionError, match="acceptance fail"):
        harness.vm.etc_history(Path("vm.json"))
    kept = harness.written[-1]["etc_history_acceptance"]
    assert kept["verdict"] == "fail" and kept["evidence"].endswith("-acceptance.json")
    assert kept["before_commits_error"] == "ValueError: The node's answer is larger than the bound"
    assert "before_commits" not in kept


@pytest.mark.parametrize(
    ("step", "error"),
    [
        ("edit", OSError),
        ("harden", RuntimeError),
        ("chain", OSError),
        ("explain", ValueError),
        ("after", OSError),
        ("harden", KeyboardInterrupt),
    ],
)
def test_a_failure_after_the_edit_records_a_fail_naming_what_the_node_may_hold(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, step: str, error: type[BaseException]
) -> None:
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(harness.vm.ETC_HISTORY_FLAG, "1")
    probe, playbook, python = harness.vm.probe, harness.vm.run_playbook, harness.vm.node_python

    def failing_probe(path: Path, *arguments: str, **options: Any) -> dict[str, Any]:
        # "after" is the firewall read once the real run is over: the precheck asked after the chain.
        if arguments[0] == step or (step == "after" and arguments[0] == "precheck" and ("probe", "chain") in harness.calls):
            raise error("the connection dropped")
        return probe(path, *arguments, **options)

    def failing_playbook(path: Path, manifest: dict[str, Any], name: str, values: dict[str, Any], *, check: bool = False) -> str:
        if step == "harden" and not check:
            raise error("the connection dropped")
        return playbook(path, manifest, name, values, check=check)

    def failing_python(path: Path, script: Path, *arguments: str, **options: Any) -> dict[str, Any]:
        if step == "explain":
            raise error("the connection dropped")
        return python(path, script, *arguments, **options)

    monkeypatch.setattr(harness.vm, "probe", failing_probe)
    monkeypatch.setattr(harness.vm, "run_playbook", failing_playbook)
    monkeypatch.setattr(harness.vm, "node_python", failing_python)
    with pytest.raises(error, match="the connection dropped"):
        harness.vm.etc_history(Path("vm.json"))
    kept = harness.written[-1]["etc_history_acceptance"]
    run = next(call[3] for call in harness.calls if call[0] == "playbook")[: -len("-check")]
    assert (kept["run"], kept["verdict"]) == (run, "fail")
    assert kept["reason"].startswith(f"{error.__name__}: the connection dropped")
    assert "uncommitted edit to /etc/apache2/conf-available/praho-home-symlinks.conf" in kept["reason"]
    assert f"open virtualmin_harden.yml run {run}" in kept["reason"]
    assert harness.written[-2]["verdict"] == "fail", "its evidence file is written too"
    assert ("probe", "before-commits") not in harness.calls


def test_a_direct_run_gets_the_pinned_trust_and_key_for_the_firewalls_connection_proof(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    vm = load("provider_vm")
    seen = tmp_path / "seen.json"
    fake = tmp_path / "ansible-playbook"
    fake.write_text(
        f"#!{sys.executable}\nimport json, shutil, sys\n"
        "files = [argument[1:] for argument in sys.argv if argument.startswith('@')]\n"
        "import os, shlex\n"
        "values = json.load(open(files[-1]))\n"
        f"json.dump({{'values': values, 'argv': sys.argv[1:], 'ssh': os.environ['ANSIBLE_SSH_ARGS'].split(), "
        "'trust': open(values['ssh_probe_known_hosts_file']).read(), "
        "'tags': [os.environ.get(name) for name in "
        "('ANSIBLE_RUN_TAGS', 'ANSIBLE_SKIP_TAGS', 'ANSIBLE_CONFIG', 'ANSIBLE_SSH_COMMON_ARGS')]}, "
        f"open({str(seen)!r}, 'w'))\n"
        "print('PLAY RECAP\\nquota-lab : ok=1 changed=0 failed=0')\n"
    )
    fake.chmod(0o755)
    monkeypatch.setattr(vm.shutil, "which", lambda _name: str(fake))
    for name in ("ANSIBLE_RUN_TAGS", "ANSIBLE_SKIP_TAGS", "ANSIBLE_CONFIG", "ANSIBLE_SSH_COMMON_ARGS"):
        monkeypatch.setenv(name, "inherited")
    manifest = {"run": "r1", "ipv4": "192.0.2.13", "ssh_port": 9876}
    private_directory = tmp_path / "private runs"
    private_directory.mkdir()
    path = private_directory / "vm.json"
    (private_directory / "r1.known_hosts").write_text("owned trust\n")
    (private_directory / "r1.key").write_text("owned key\n")
    for check in (True, False):
        vm.run_playbook(path, manifest, "virtualmin_harden.yml", {**VALUES, "praho_run_id": "etchist-x"}, check=check)
        recorded = json.loads(seen.read_text())
        trust, key = Path(recorded["values"]["ssh_probe_known_hosts_file"]), Path(recorded["values"]["ssh_probe_identity_file"])
        # Private copies of the owned trust and key, at a path OpenSSH never splits.
        assert (trust.name, key.name) == ("known_hosts", "key")
        assert not any(character.isspace() for character in str(trust.parent))
        assert recorded["trust"] == "owned trust\n"
        assert recorded["values"]["praho_api_user"] == API_USER
        assert ("--check" in recorded["argv"]) is check
        assert f"UserKnownHostsFile={trust}" in recorded["ssh"]
        assert {"ControlMaster=no", "ControlPath=none"} <= set(recorded["ssh"])
        assert recorded["tags"] == [None, None, None, ""]
    assert (private_directory / "r1-etc-history-virtualmin_harden.yml.log").stat().st_mode & 0o777 == 0o600
