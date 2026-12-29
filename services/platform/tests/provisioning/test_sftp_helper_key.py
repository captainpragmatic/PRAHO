"""The SFTP allowlist helper's pinned root key (#787, ADR-0073).

Uniqueness is judged per key record by fingerprint, never by counting command= lines, and the
playbook refuses a key that is already some other record before it writes anything, then commits
only after a fresh controller connection has been proved.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import yaml
from django.core.exceptions import ValidationError
from django.test import SimpleTestCase, TestCase, override_settings

from apps.provisioning import sftp_keys

PLAYBOOKS = Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks"
CHECKER = PLAYBOOKS / "files/praho-sftp-keys.py"
KEY = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"H" * 32).decode()
CONTROLLER = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"C" * 32).decode()
PREVIOUS = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"P" * 32).decode()
EGRESS = ["198.51.100.7/32"]


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("praho_sftp_keys_under_test", CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class KeyCheckerTests(SimpleTestCase):
    def setUp(self) -> None:
        self.checker = _module()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.primary = Path(self.dir.name) / "authorized_keys"
        self.secondary = Path(self.dir.name) / "authorized_keys2"
        self.expected = sftp_keys.helper_key_line(KEY, EGRESS)
        self.fingerprint = sftp_keys.fingerprint(KEY)

    def run_checker(self, *argv: str) -> dict[str, object]:
        result = subprocess.run(  # noqa: S603 -- the checker under test
            [sys.executable, str(CHECKER), *argv, self.fingerprint, self.expected, str(self.primary), str(self.secondary)],
            capture_output=True, text=True, check=True,
        )
        return json.loads(result.stdout)

    def test_the_fingerprint_matches_openssh_for_the_pinned_record(self) -> None:
        self.assertEqual(self.checker.fingerprint_of(self.expected), self.fingerprint)
        self.assertEqual(self.checker.fingerprint_of(KEY + " a comment"), self.fingerprint)

    def test_exactly_one_exact_record_passes(self) -> None:
        self.primary.write_text(CONTROLLER + "\n" + self.expected + "\n")
        report = self.run_checker("inspect")
        self.assertEqual((report["exact"], report["stale"], report["conflict"]), (1, 0, 0))

    def test_the_same_key_with_other_options_in_the_second_file_is_a_conflict(self) -> None:
        self.primary.write_text(self.expected + "\n")
        self.secondary.write_text('restrict,port-forwarding,permitopen="127.0.0.1:10000" ' + KEY + "\n")
        report = self.run_checker("inspect")
        self.assertEqual((report["exact"], report["conflict"]), (1, 1))
        self.assertEqual(report["occurrences"][1], {"file": str(self.secondary), "kind": "conflict"})

    def test_a_reused_controller_key_is_a_conflict_before_anything_is_written(self) -> None:
        self.primary.write_text(KEY + " controller\n")
        before = self.primary.read_text()
        self.assertEqual(self.run_checker("inspect")["conflict"], 1)
        self.run_checker("remove-stale")
        self.assertEqual(self.primary.read_text(), before)

    def test_an_earlier_pinned_record_is_stale_and_removed_and_other_keys_stay_byte_for_byte(self) -> None:
        old = sftp_keys.helper_key_line(KEY, ["203.0.113.0/24"])
        self.primary.write_text(CONTROLLER + " ops\n" + old + "\n")
        self.secondary.write_text(old + "\n")
        self.assertEqual(self.run_checker("inspect")["stale"], 2)
        self.assertTrue(self.run_checker("remove-stale")["changed"])
        self.assertEqual(self.primary.read_text(), CONTROLLER + " ops\n")
        self.assertEqual(self.secondary.read_text(), "")

    def test_a_rotated_key_leaves_no_record_of_the_previous_one(self) -> None:
        previous = sftp_keys.helper_key_line(PREVIOUS, EGRESS)
        self.assertNotEqual(self.checker.fingerprint_of(previous), self.fingerprint)
        self.primary.write_text(CONTROLLER + " ops\n" + previous + "\n")
        self.secondary.write_text(previous.replace("restrict,", "", 1) + "\n")
        report = self.run_checker("inspect")
        self.assertEqual((report["exact"], report["stale"], report["conflict"]), (0, 2, 0))
        self.assertTrue(self.run_checker("remove-stale")["changed"])
        self.primary.write_text(self.primary.read_text() + self.expected + "\n")
        report = self.run_checker("inspect")
        self.assertEqual((report["exact"], report["stale"], report["conflict"]), (1, 0, 0))
        self.assertEqual(self.primary.read_text(), CONTROLLER + " ops\n" + self.expected + "\n")
        self.assertEqual(self.secondary.read_text(), "")

    def test_a_quoted_option_with_spaces_does_not_hide_a_helper_record(self) -> None:
        self.primary.write_text(f'from="198.51.100.7/32, 203.0.113.9",command="/usr/local/sbin/praho-sftp-allow" {PREVIOUS}\n')
        self.assertEqual(self.run_checker("inspect")["stale"], 1)

    def test_an_unparsable_record_is_reported(self) -> None:
        self.primary.write_text('restrict,command="unterminated ' + KEY + "\n")
        self.assertEqual(self.run_checker("inspect")["unparsable"], 1)


class HelperKeyPlaybookTests(SimpleTestCase):
    def setUp(self) -> None:
        self.tasks = yaml.safe_load((PLAYBOOKS / "virtualmin_customer_sftp.yml").read_text())
        (self.block,) = [task for task in self.tasks if task.get("name") == "Pin the SFTP allowlist helper key"]
        self.steps = self.block["block"]
        (self.change,) = [task for task in self.steps if task.get("name") == "Change root's key files only with a timed restore armed"]

    def test_the_conflict_check_runs_before_any_key_file_changes(self) -> None:
        names = [task["name"] for task in self.steps]
        self.assertLess(names.index("Refuse a helper key that is already some other record"), names.index(self.change["name"]))
        (refuse,) = [task for task in self.steps if task["name"] == "Refuse a helper key that is already some other record"]
        self.assertIn(".conflict != 0", refuse["failed_when"])
        self.assertIn(".unparsable != 0", refuse["failed_when"])

    def test_the_restore_is_armed_before_the_write_and_the_proof_comes_before_disarming(self) -> None:
        names = [task["name"] for task in self.change["block"]]
        self.assertEqual(
            names,
            [
                "Keep a copy of root's key files",
                "Arm the timed restore of root's key files",
                "Remove every stale helper record, a rotated key's included",
                "Install the pinned helper record",
                "Require exactly one exact record of the helper key",
                "Prove a fresh controller connection after the key change",
            ],
        )
        install = self.change["block"][3]["ansible.posix.authorized_key"]
        self.assertIs(install["exclusive"], False)
        self.assertEqual(self.change["rescue"][0]["name"], "Restore root's key files now")
        self.assertEqual(self.change["rescue"][-1]["ansible.builtin.fail"]["msg"][:24], "The SFTP helper key chan")
        self.assertIn("Disarm the timed restore once the outcome is settled", [task["name"] for task in self.change["always"]])

    def test_hardening_imports_customer_sftp_only_for_its_profiles_after_the_tenant_baseline(self) -> None:
        tasks = yaml.safe_load((PLAYBOOKS / "virtualmin_harden.yml").read_text())[0]["tasks"]
        imports = [task.get("ansible.builtin.import_tasks") for task in tasks]
        sftp = imports.index("virtualmin_customer_sftp.yml")
        self.assertLess(imports.index("virtualmin_tenant_baseline.yml"), sftp)
        self.assertEqual(tasks[sftp]["when"], "security_policy_version | default(praho_profile_tenant) in praho_profiles_customer_sftp")

    def test_the_table_loads_before_the_host_firewall_opens_2222(self) -> None:
        tasks = yaml.safe_load((PLAYBOOKS / "virtualmin_harden.yml").read_text())[0]["tasks"]
        names = [task.get("name") for task in tasks]
        table = names.index("Load the customer SFTP allowlist table")
        self.assertLess(table, names.index("Converge the reviewed host firewall"))
        self.assertIn("praho_profiles_customer_sftp", tasks[table]["when"])

    def test_the_tunnel_identity_home_is_closed_before_the_listener_can_start(self) -> None:
        role = yaml.safe_load((PLAYBOOKS / "virtualmin_customer_sftp.yml").read_text())
        names = [task.get("name") for task in role]
        closing = names.index("Close the Webmin tunnel identity's home to the owners sharing the /home chroot")
        task = role[closing]["ansible.builtin.file"]
        self.assertEqual((task["path"], task["group"], task["mode"]), ("/home/praho-webmin-tunnel", "praho-webmin-tunnel", "0750"))
        self.assertLess(closing, names.index("Enable the listener"))

    def test_the_listener_is_on_by_default_now_that_the_barrier_fences_it(self) -> None:
        table = yaml.safe_load((PLAYBOOKS / "virtualmin_customer_sftp_table.yml").read_text())
        (policy,) = [task for task in table if task.get("name") == "Write the SFTP allowlist policy"]
        self.assertIn("praho_sftp_listener_enabled | default(true)", policy["ansible.builtin.copy"]["content"])
        role = yaml.safe_load((PLAYBOOKS / "virtualmin_customer_sftp.yml").read_text())
        (unit,) = [task for task in role if task.get("name") == "Enable the listener"]
        self.assertIn("default(true)", unit["ansible.builtin.systemd_service"]["enabled"])


@override_settings(PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH="")
class SftpKeysPlatformTests(TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.public = Path(self.dir.name) / "sftp.pub"
        self.public.write_text(KEY + " praho-sftp\n")

    def test_the_pinned_record_names_the_egress_and_the_fixed_command(self) -> None:
        self.assertEqual(
            sftp_keys.helper_key_line(KEY, ["198.51.100.7/32", "2001:db8::/64"]),
            f'restrict,from="198.51.100.7/32,2001:db8::/64",command="/usr/local/sbin/praho-sftp-allow" {KEY}',
        )
        with self.assertRaises(ValidationError):
            sftp_keys.helper_key_line(KEY, [])

    def test_a_missing_key_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            sftp_keys.sftp_allow_public_key()

    def test_a_helper_key_that_is_an_operator_or_the_deployment_key_is_refused(self) -> None:
        with override_settings(PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH=str(self.public)):
            with patch("apps.infrastructure.ansible_service.AnsibleService.operator_public_keys", return_value=(KEY,)):
                self.assertIsNotNone(sftp_keys.key_collision_refusal())
            with patch("apps.infrastructure.ansible_service.AnsibleService.operator_public_keys", return_value=(CONTROLLER,)):
                self.assertIsNone(sftp_keys.key_collision_refusal())
                self.assertIsNotNone(sftp_keys.key_collision_refusal(KEY + " deploy"))

    def test_the_reviewed_policy_holds_the_apply_to_the_preview(self) -> None:
        from apps.settings.services import SettingsService  # noqa: PLC0415

        SettingsService.update_setting("infrastructure.node_admin_allowed_cidrs", ["198.51.100.0/24"]).unwrap()
        SettingsService.update_setting("infrastructure.platform_egress_cidrs", EGRESS).unwrap()
        with (
            override_settings(PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH=str(self.public)),
            patch("apps.infrastructure.ansible_service.AnsibleService.operator_public_keys", return_value=(CONTROLLER,)),
        ):
            preview = [
                sftp_keys.EGRESS_PROPOSAL + "198.51.100.7/32",
                sftp_keys.KEY_PROPOSAL + sftp_keys.fingerprint(KEY),
            ]
            policy = sftp_keys.reviewed_sftp_policy(preview)
            self.assertEqual(policy["sftp_allow_key_line"], sftp_keys.helper_key_line(KEY, EGRESS))
            SettingsService.update_setting("infrastructure.platform_egress_cidrs", ["198.51.100.8/32"]).unwrap()
            with self.assertRaisesMessage(ValidationError, "differ from the reviewed preview"):
                sftp_keys.reviewed_sftp_policy(preview)
