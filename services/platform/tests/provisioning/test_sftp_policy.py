"""The customer SFTP evidence judge (#787, ADR-0073): exact on v4, absent everywhere else."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.test import SimpleTestCase

from apps.provisioning import node_security_profiles as profiles
from apps.provisioning import sftp_keys, sftp_policy
from apps.provisioning import virtualmin_security_policy as policy

HELPER = Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-sftp-allow.py"
KEY = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"H" * 32).decode()
OTHER = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"O" * 32).decode()
LINE = sftp_keys.helper_key_line(KEY, ["198.51.100.7/32"])
V4 = profiles.SFTP_PROFILE


def network_rows(entries: list[dict[str, Any]] | None = None) -> list[str]:
    listed = copy.deepcopy(entries if entries is not None else sftp_policy.TABLE_CONTRACT)
    # nft 1.1 lists the chain before the sets; the judge must not care.
    listed = [listed[0], listed[3], listed[1], listed[2], *listed[4:]] if entries is None else listed
    return [sftp_policy.NFT_TAG + " " + json.dumps(entry) for entry in listed] + [sftp_policy.INPUT_HOOK]


def pinned_key(line: str = LINE) -> dict[str, Any]:
    options, _, key = line.partition(" ")
    return {"fingerprint": sftp_keys.fingerprint(key), "helper": True, "options_sha256": hashlib.sha256(options.encode()).hexdigest()}


def node_rows(**changes: Any) -> list[str]:
    facts = {
        sftp_policy.FILES_TAG: dict(sftp_policy.shipped_digests()),
        sftp_policy.UNITS_TAG: copy.deepcopy(sftp_policy.UNIT_STATES),
        sftp_policy.LOADED_TAG: copy.deepcopy(sftp_policy.loaded_units()),
        sftp_policy.LISTENER_TAG: copy.deepcopy(sftp_policy.STATIC_LISTENER),
        sftp_policy.STATE_TAG: dict(sftp_policy.REQUIRED_STATE),
    }
    keys = changes.pop("keys", [pinned_key(), {"fingerprint": sftp_keys.fingerprint(OTHER), "helper": False, "options_sha256": ""}])
    facts.update(changes)
    return [
        sftp_policy.NODE_TAG,
        *(f"{tag} {json.dumps(value)}" for tag, value in facts.items() if value is not None),
        *(f"{sftp_policy.KEY_TAG} {json.dumps(record)}" for record in keys),
    ]


class TableContractTests(SimpleTestCase):
    def test_the_judge_and_the_node_helper_share_one_table_contract(self) -> None:
        spec = importlib.util.spec_from_file_location("praho_sftp_allow_contract", HELPER)
        assert spec is not None and spec.loader is not None
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        self.assertEqual(sftp_policy.TABLE_CONTRACT, helper.TABLE_CONTRACT)


class NetworkTests(SimpleTestCase):
    def test_v4_accepts_the_exact_table_in_any_kind_order(self) -> None:
        sftp_policy.verify_sftp_network(network_rows(), V4, required=True)

    def test_preflight_accepts_a_clean_absence_and_final_verification_does_not(self) -> None:
        sftp_policy.verify_sftp_network([], V4, required=False)
        with self.assertRaisesMessage(ValidationError, "missing"):
            sftp_policy.verify_sftp_network([], V4, required=True)

    def test_a_widened_rule_or_an_extra_set_is_refused(self) -> None:
        widened = copy.deepcopy(sftp_policy.TABLE_CONTRACT)
        widened[6]["rule"]["expr"][1] = {"accept": None}
        extra = [*copy.deepcopy(sftp_policy.TABLE_CONTRACT), {"set": {"family": "inet", "table": "praho_sftp", "name": "more", "type": "ipv4_addr"}}]
        for entries in (widened, extra, sftp_policy.TABLE_CONTRACT[:-1]):
            with self.subTest(entries=len(entries)), self.assertRaisesMessage(ValidationError, "differs"):
                sftp_policy.verify_sftp_network(network_rows(entries), V4, required=False)

    def test_a_profile_without_customer_sftp_may_show_no_table(self) -> None:
        for version in (profiles.TENANT_PROFILE, profiles.BASE_PROFILE):
            with self.subTest(version=version):
                sftp_policy.verify_sftp_network([], version, required=True)
                with self.assertRaisesMessage(ValidationError, "without customer SFTP"):
                    sftp_policy.verify_sftp_network(network_rows(), version, required=False)
                with self.assertRaisesMessage(ValidationError, "without customer SFTP"):
                    sftp_policy.verify_sftp_network([sftp_policy.INPUT_HOOK], version, required=False)


class NodeTests(SimpleTestCase):
    def test_v4_accepts_the_complete_state_with_the_reviewed_key_pinned_once(self) -> None:
        sftp_policy.verify_sftp_node(node_rows(), V4, required=True, expected_helper_line=LINE)

    def test_preflight_accepts_absence_and_final_verification_requires_it(self) -> None:
        sftp_policy.verify_sftp_node([], V4, required=False)
        with self.assertRaisesMessage(ValidationError, "missing"):
            sftp_policy.verify_sftp_node([], V4, required=True)

    def test_each_part_of_the_state_is_checked(self) -> None:
        files = dict(sftp_policy.shipped_digests(), **{"/etc/ssh/sshd_config_sftp": "0" * 64})
        units = dict(sftp_policy.UNIT_STATES, **{"sshd-sftp.service": ["disabled", "inactive"]})
        listener = dict(sftp_policy.STATIC_LISTENER, usepam=["yes"])
        other = {"fingerprint": sftp_keys.fingerprint(OTHER), "helper": False, "options_sha256": ""}
        cases: list[tuple[str, dict[str, Any], str]] = [
            ("file", {sftp_policy.FILES_TAG: files}, "differs from the shipped one"),
            ("units", {sftp_policy.UNITS_TAG: units}, "reviewed states"),
            ("listener", {sftp_policy.LISTENER_TAG: listener}, "usepam=['yes']"),
            ("projection refused", {sftp_policy.LISTENER_TAG: {"status": "unreviewed"}}, "static settings"),
            ("listener missing", {sftp_policy.LISTENER_TAG: None}, "missing or repeated"),
            ("no key", {"keys": [other]}, "exactly once"),
            ("two helper records", {"keys": [pinned_key(), pinned_key()]}, "exactly once"),
            ("same key without the helper", {"keys": [pinned_key(), {**pinned_key(), "helper": False, "options_sha256": ""}]}, "exactly once"),
            ("another helper key", {"keys": [pinned_key(), {**pinned_key(), "fingerprint": sftp_keys.fingerprint(OTHER)}]}, "exactly once"),
            ("other egress", {"keys": [pinned_key(sftp_keys.helper_key_line(KEY, ["198.51.100.8/32"]))]}, "exactly once"),
            ("unparsable", {"keys": [pinned_key(), {"fingerprint": "unparsable", "helper": False, "options_sha256": ""}]}, "cannot be parsed"),
        ]
        cases += [
            (name, {sftp_policy.STATE_TAG: {**sftp_policy.REQUIRED_STATE, name: not wanted}}, f"({name})")
            for name, wanted in sftp_policy.REQUIRED_STATE.items()
        ]
        for label, changes, message in cases:
            with self.subTest(label), self.assertRaisesMessage(ValidationError, message):
                sftp_policy.verify_sftp_node(node_rows(**changes), V4, required=True, expected_helper_line=LINE)

    def test_systemd_must_run_each_shipped_unit_alone(self) -> None:
        # A drop-in changes no shipped file's digest and no unit's state, yet changes what runs: KillMode=process lets
        # a drift stop leave the sessions alive.
        def loaded(unit: str, **changes: Any) -> dict[str, Any]:
            units = copy.deepcopy(sftp_policy.loaded_units())
            units[unit].update(changes)
            return {sftp_policy.LOADED_TAG: units}

        commands = copy.deepcopy(sftp_policy.listener_commands())
        commands["ExecStartPre"] = commands["ExecStartPre"][1:]
        unreported = {
            sftp_policy.LOADED_TAG: {
                unit: facts for unit, facts in sftp_policy.loaded_units().items() if unit != "praho-sftp-firewall.service"
            }
        }
        override = "/etc/systemd/system/sshd-sftp.service.d/override.conf"
        cases: list[tuple[str, dict[str, Any], str]] = [
            ("listener drop-in", loaded("sshd-sftp.service", dropins=sftp_policy.fact_digest(override)), "sshd-sftp.service (dropins)"),
            ("listener kill mode", loaded("sshd-sftp.service", kill="process"), "sshd-sftp.service (kill)"),
            ("an edit awaiting a reload", loaded("sshd-sftp.service", reload="yes"), "sshd-sftp.service (reload)"),
            ("a drop-in on disk, not yet loaded", loaded("sshd-sftp.service", dropin_files=1), "sshd-sftp.service (dropin_files)"),
            ("a firewall unit drop-in on disk", loaded("praho-sftp-firewall.service", dropin_files=2), "praho-sftp-firewall.service (dropin_files)"),
            ("another fragment", loaded("sshd-sftp.service", fragment=sftp_policy.fact_digest("/run/systemd/transient/sshd-sftp.service")), "(fragment)"),
            ("a command dropped", loaded("sshd-sftp.service", exec=sftp_policy.fact_digest(commands)), "sshd-sftp.service (exec)"),
            ("check service drop-in", loaded("praho-sftp-check.service", dropins=sftp_policy.fact_digest("/run/x.conf")), "praho-sftp-check.service (dropins)"),
            ("timer drop-in", loaded("praho-sftp-check.timer", dropins=sftp_policy.fact_digest("/etc/x.conf")), "praho-sftp-check.timer (dropins)"),
            ("a unit unreported", unreported, "praho-sftp-firewall.service"),
            ("missing", {sftp_policy.LOADED_TAG: None}, "missing or repeated"),
        ]
        for label, changes, message in cases:
            with self.subTest(label), self.assertRaisesMessage(ValidationError, message):
                sftp_policy.verify_sftp_node(node_rows(**changes), V4, required=True, expected_helper_line=LINE)

    def test_the_listener_is_judged_against_its_shipped_unit(self) -> None:
        units = sftp_policy.loaded_units()
        self.assertEqual(
            set(units),
            {"sshd-sftp.service", "praho-sftp-firewall.service", "praho-sftp-check.service", "praho-sftp-check.timer"},
        )
        listener = units["sshd-sftp.service"]
        digest = sftp_policy.fact_digest
        self.assertEqual(
            (listener["fragment"], listener["dropins"], listener["reload"]),
            (digest("/etc/systemd/system/sshd-sftp.service"), digest(""), "no"),
        )
        self.assertEqual({facts["dropin_files"] for facts in units.values()}, {0})
        self.assertEqual(listener["kill"], "control-group")
        self.assertIn("\nKillMode=control-group\n", (HELPER.parent / "sshd-sftp.service").read_text())
        check = "path=/usr/local/sbin/praho-sftp-allow ; argv[]=/usr/local/sbin/praho-sftp-allow check --include ; ignore_errors=no"
        test = "path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t -f /etc/ssh/sshd_config_sftp ; ignore_errors=no"
        self.assertEqual(
            sftp_policy.listener_commands(),
            {
                "ExecStartPre": [check, test],
                "ExecStart": ["path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D -f /etc/ssh/sshd_config_sftp ; ignore_errors=no"],
                "ExecReload": [check, test, "path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ; ignore_errors=no"],
            },
        )
        self.assertEqual(listener["exec"], digest(sftp_policy.listener_commands()))

    def test_preflight_judges_whatever_a_node_already_reports(self) -> None:
        with self.assertRaisesMessage(ValidationError, "(drift)"):
            sftp_policy.verify_sftp_node(
                node_rows(**{sftp_policy.STATE_TAG: {**sftp_policy.REQUIRED_STATE, "drift": True}}), V4, required=False
            )
        with self.assertRaisesMessage(ValidationError, "more than one root key record"):
            sftp_policy.verify_sftp_node(node_rows(keys=[pinned_key(), pinned_key()]), V4, required=False)
        conflict = [pinned_key(), {**pinned_key(), "helper": False, "options_sha256": ""}]
        with self.assertRaisesMessage(ValidationError, "also another root key record"):
            sftp_policy.verify_sftp_node(node_rows(keys=conflict), V4, required=False)

    def test_an_inspection_error_or_a_partial_state_is_refused(self) -> None:
        with self.assertRaisesMessage(ValidationError, "could not report"):
            sftp_policy.verify_sftp_node([sftp_policy.ERROR_TAG + ' {"status":"unreviewed"}'], V4, required=False)
        with self.assertRaisesMessage(ValidationError, "incomplete"):
            sftp_policy.verify_sftp_node(node_rows()[1:], V4, required=False)

    def test_a_profile_without_customer_sftp_may_show_no_state(self) -> None:
        with self.assertRaisesMessage(ValidationError, "without customer SFTP"):
            sftp_policy.verify_sftp_node(node_rows(), profiles.TENANT_PROFILE, required=False)


class FirewallGateTests(SimpleTestCase):
    def test_2222_from_anywhere_is_a_grant_only_on_customer_sftp(self) -> None:
        rule = ["-p", "tcp", "--dport", "2222"]
        self.assertEqual(policy._accept(rule, set(), False, sftp=True), ("2222", "any"))
        with self.assertRaises(ValidationError):
            policy._accept(rule, set(), False)

    def test_verification_requires_the_2222_grant_on_customer_sftp(self) -> None:
        saved = "\n".join(
            [
                ":INPUT DROP [0:0]",
                ":ufw-user-input - [0:0]",
                "-A INPUT -j ufw-user-input",
                "-A ufw-user-input -p tcp --dport 80 -j ACCEPT",
                "-A ufw-user-input -p tcp --dport 443 -j ACCEPT",
                "-A ufw-user-input -s 192.0.2.1/32 -p tcp --dport 9876 -j ACCEPT",
                "-A ufw-user-input -s 192.0.2.1/32 -p tcp --dport 10000 -j ACCEPT",
            ]
        )
        policy.verify_filter(saved, ["192.0.2.1/32"], ipv6=False)
        with self.assertRaisesMessage(ValidationError, "2222 from any"):
            policy.verify_filter(saved, ["192.0.2.1/32"], ipv6=False, sftp=True)
        with_sftp = saved + "\n-A ufw-user-input -p tcp --dport 2222 -j ACCEPT"
        policy.verify_filter(with_sftp, ["192.0.2.1/32"], ipv6=False, sftp=True)
        with self.assertRaises(ValidationError):  # an unreviewed ACCEPT off customer SFTP
            policy.verify_filter(with_sftp, ["192.0.2.1/32"], ipv6=False)

    def test_a_2222_listener_and_the_table_hook_are_reviewed_only_on_customer_sftp(self) -> None:
        listener = "tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*"
        with self.assertRaisesMessage(ValidationError, "unreviewed listener"):
            policy._verify_listeners([listener], profiles.TENANT_PROFILE)
        # On v4 the listener is allowed (the other required listeners are missing here).
        with self.assertRaisesMessage(ValidationError, "missing TCP listeners"):
            policy._verify_listeners([listener], V4)
        firewall = ["Status: active", "PRAHO_NFT_INPUT_INSPECTED", sftp_policy.INPUT_HOOK]
        with self.assertRaisesMessage(ValidationError, "unreviewed input hook"):
            policy._verify_firewall(firewall, ["192.0.2.1/32"], profiles.TENANT_PROFILE)
        with self.assertRaisesMessage(ValidationError, "IPV4 filter section"):
            policy._verify_firewall(firewall, ["192.0.2.1/32"], V4)

    def test_final_verification_requires_both_sftp_judges_with_the_reviewed_key(self) -> None:
        evidence = {"services": [], "firewall": []}
        with (
            patch.object(policy, "_evidence_digest"),
            patch.object(policy, "verify_network_ingress"),
            patch.object(policy, "_verify_principals"),
            patch.object(policy, "_verify_services"),
            patch.object(policy, "_verify_listeners"),
            patch.object(policy, "_verify_firewall"),
            patch.object(policy, "verify_tenant_baseline"),
            patch.object(policy, "verify_ssh_policy"),
            patch.object(policy, "_expected_helper_line", return_value=LINE),
            patch.object(policy, "verify_sftp_network") as network,
            patch.object(policy, "verify_sftp_node") as node,
        ):
            policy.verify_evidence(
                {**evidence, "versions": {"webmin": "2.691", "virtualmin": "8.3.0"}, "principals": [], "listeners": []},
                "praho-api",
                ["192.0.2.1/32"],
                policy_version=V4,
            )
        network.assert_called_once_with([], V4, required=True)
        node.assert_called_once_with([], V4, required=True, expected_helper_line=LINE)


class ListenerOnTests(SimpleTestCase):
    """Commit 4 turns the listener on: v4 nodes must report it enabled (#787, plan 4.3)."""

    def test_the_listener_is_enabled_active_after_a_push_or_inactive_before_the_first(self) -> None:
        for state in (["enabled", "active"], ["enabled", "inactive"]):
            with self.subTest(state=state):
                units = dict(sftp_policy.UNIT_STATES, **{"sshd-sftp.service": state})
                sftp_policy.verify_sftp_node(node_rows(**{sftp_policy.UNITS_TAG: units}), V4, required=False)
        for state in (["disabled", "inactive"], ["disabled", "active"], ["enabled", "failed"]):
            with self.subTest(state=state):
                units = dict(sftp_policy.UNIT_STATES, **{"sshd-sftp.service": state})
                with self.assertRaisesMessage(ValidationError, "reviewed states"):
                    sftp_policy.verify_sftp_node(node_rows(**{sftp_policy.UNITS_TAG: units}), V4, required=False)
