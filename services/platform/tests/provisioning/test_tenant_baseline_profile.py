"""Tenant isolation baseline profiles: capabilities, evidence verification and lab-only qualification."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.core.exceptions import ValidationError
from django.test import SimpleTestCase as UnitTestCase
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.common.types import Err
from apps.provisioning import node_security_profiles as profiles
from apps.provisioning import virtualmin_security as security
from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS, tenant_findings, verify_tenant_baseline
from apps.provisioning.virtualmin_models import VirtualminServer
from apps.provisioning.virtualmin_security_policy import verify_evidence
from apps.users.models import User
from tests.provisioning.test_node_security_policy import ADMIN_NETWORKS, OPERATOR_FINGERPRINT, node_policy_evidence

INSPECTOR = Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-node-security-inspect.py"


def tenant_report(accounts: dict[str, object] | None = None, **controls: str) -> dict[str, object]:
    verdicts = dict.fromkeys(TENANT_CONTROLS, "pass")
    verdicts.update(controls)
    summary: dict[str, object] = {"checked": 2, "drift": [], "dirty": 0, "failed": 0}
    summary.update(accounts or {})
    return {"schema": 1, "controls": verdicts, "accounts": summary}


def without_control(name: str) -> dict[str, object]:
    report = tenant_report()
    report["controls"] = {key: value for key, value in dict.fromkeys(TENANT_CONTROLS, "pass").items() if key != name}
    return report


def tenant_row(report: dict[str, object] | None = None) -> str:
    return "PRAHO_TENANT_V1 " + json.dumps(report or tenant_report(), sort_keys=True)


def tenant_evidence(report: dict[str, object] | None = None) -> dict[str, object]:
    evidence = node_policy_evidence(tenant=False)
    evidence["services"] = [*evidence["services"], tenant_row(report)]
    return evidence


class ProfileCapabilityTests(UnitTestCase):
    def test_each_profile_selects_exactly_its_capabilities(self) -> None:
        # (CrowdSec, tenant baseline, lab, customer SFTP)
        expected = {
            profiles.BASE_PROFILE: (False, False, False, False),
            profiles.CROWDSEC_PROFILE: (True, False, False, False),
            profiles.TENANT_PROFILE: (False, True, False, False),
            profiles.TENANT_CROWDSEC_PROFILE: (True, True, False, False),
            profiles.LAB_PROFILE: (False, True, True, False),
            profiles.SFTP_PROFILE: (False, True, False, True),
            profiles.SFTP_CROWDSEC_PROFILE: (True, True, False, True),
            profiles.SFTP_LAB_PROFILE: (False, True, True, True),
        }
        self.assertEqual(set(expected), profiles.PROFILES)
        for profile, capabilities in expected.items():
            with self.subTest(profile=profile):
                self.assertEqual(
                    (
                        profiles.has_crowdsec(profile),
                        profiles.has_tenant_baseline(profile),
                        profiles.is_lab_profile(profile),
                        profiles.has_customer_sftp(profile),
                    ),
                    capabilities,
                )
        for unknown in (
            "",
            "virtualmin-web-only-v3+crowdsec-v2",
            "virtualmin-web-only-v3+lab-v1 ",
            "virtualmin-web-only-v4+crowdsec-v2",
            "virtualmin-web-only-v4 ",
        ):
            with self.subTest(unknown=unknown):
                self.assertFalse(
                    profiles.has_crowdsec(unknown)
                    or profiles.has_tenant_baseline(unknown)
                    or profiles.has_customer_sftp(unknown)
                )

    def test_every_profile_fits_the_stored_field(self) -> None:
        width = VirtualminServer._meta.get_field("security_policy_version").max_length
        self.assertTrue(all(len(profile) <= width for profile in profiles.PROFILES))


class TenantEvidenceTests(UnitTestCase):
    def verify(self, evidence: dict[str, object], profile: str = profiles.TENANT_PROFILE) -> None:
        verify_evidence(
            evidence,
            "praho-api",
            ADMIN_NETWORKS,
            expected_operator_fingerprints=[OPERATOR_FINGERPRINT],
            policy_version=profile,
        )

    def test_complete_tenant_report_qualifies_the_tenant_profile(self) -> None:
        self.verify(tenant_evidence())

    def test_the_tenant_profile_requires_exactly_one_tenant_report(self) -> None:
        with self.assertRaisesMessage(ValidationError, "missing tenant report"):
            self.verify(node_policy_evidence(tenant=False))
        evidence = tenant_evidence()
        evidence["services"].append(tenant_row())
        with self.assertRaisesMessage(ValidationError, "duplicate tenant reports"):
            self.verify(evidence)

    def test_the_base_profile_neither_requires_nor_reads_a_tenant_report(self) -> None:
        self.verify(node_policy_evidence(), profiles.BASE_PROFILE)
        self.verify(tenant_evidence(tenant_report(gecos="fail")), profiles.BASE_PROFILE)

    def test_each_failing_control_prevents_qualification_and_is_named(self) -> None:
        for control in sorted(TENANT_CONTROLS):
            with self.subTest(control=control), self.assertRaisesMessage(ValidationError, f"{control}: fail"):
                self.verify(tenant_evidence(tenant_report(**{control: "fail"})))

    def test_a_skipped_kernel_tier_qualifies_only_the_lab_profile(self) -> None:
        report = tenant_report(kernel="skipped")
        for profile in (profiles.TENANT_PROFILE, profiles.TENANT_CROWDSEC_PROFILE):
            with self.subTest(profile=profile):
                self.assertEqual(tenant_findings([tenant_row(report)], profile), ["kernel: skipped"])
        verify_tenant_baseline([tenant_row(report)], profiles.LAB_PROFILE)
        self.verify(tenant_evidence(report), profiles.LAB_PROFILE)

    def test_no_control_but_the_kernel_tier_may_be_skipped_even_in_the_lab(self) -> None:
        for control in sorted(TENANT_CONTROLS - {"kernel"}):
            with self.subTest(control=control), self.assertRaisesMessage(ValidationError, f"{control}: skipped"):
                verify_tenant_baseline([tenant_row(tenant_report(**{control: "skipped"}))], profiles.LAB_PROFILE)

    def test_drifted_dirty_or_failed_accounts_prevent_qualification(self) -> None:
        for key, value, named in (
            ("drift", ["17976803977346:shell"], "drifted accounts: '17976803977346:shell'"),
            ("dirty", 1, "accounts awaiting repair: 1"),
            ("failed", 2, "accounts whose repair failed: 2"),
        ):
            report = tenant_report({key: value})
            with self.subTest(key=key), self.assertRaisesMessage(ValidationError, named):
                self.verify(tenant_evidence(report))

    def test_the_account_findings_are_shown_in_the_operators_language(self) -> None:
        from django.utils import translation  # noqa: PLC0415

        report = tenant_report({"dirty": 1, "failed": 2})
        with translation.override("ro"):
            findings = tenant_findings([tenant_row(report)], profiles.TENANT_PROFILE)
        self.assertEqual(findings, ["conturi care așteaptă reparare: 1", "conturi a căror reparare a eșuat: 2"])
        self.assertTrue(all(type(finding) is str for finding in findings))

    def test_unreviewed_report_shapes_are_refused(self) -> None:
        missing = without_control("dispatcher")
        extra = tenant_report(ssh="pass")
        verdict = tenant_report(gecos="ok")
        schema = {**tenant_report(), "schema": 2}
        boolean_schema = {**tenant_report(), "schema": True}
        unknown_key = {**tenant_report(), "note": "x"}
        negative = tenant_report({"dirty": -1})
        oversized = tenant_report({"drift": [f"{index}:shell" for index in range(17)]})
        for name, report in (
            ("missing control", missing),
            ("extra control", extra),
            ("unknown verdict", verdict),
            ("schema", schema),
            ("boolean schema", boolean_schema),
            ("unknown key", unknown_key),
            ("negative count", negative),
            ("oversized drift", oversized),
        ):
            with self.subTest(name=name), self.assertRaises(ValidationError):
                self.verify(tenant_evidence(report))
        with self.assertRaisesMessage(ValidationError, "malformed tenant report"):
            verify_tenant_baseline(["PRAHO_TENANT_V1 {not json"], profiles.TENANT_PROFILE)

    def test_repeated_keys_cannot_hide_a_failing_verdict_or_a_dirty_account(self) -> None:
        canonical = json.dumps(tenant_report(), sort_keys=True)
        for name, raw in (
            ("control", canonical.replace('"cgi": "pass"', '"cgi": "fail", "cgi": "pass"')),
            ("account field", canonical.replace('"dirty": 0', '"dirty": 1, "dirty": 0')),
            ("section", canonical.replace('"schema": 1', '"schema": 2, "schema": 1')),
        ):
            self.assertNotEqual(raw, canonical, name)
            with self.subTest(name=name), self.assertRaisesMessage(ValidationError, "malformed tenant report"):
                verify_tenant_baseline(["PRAHO_TENANT_V1 " + raw], profiles.TENANT_PROFILE)

    def test_non_string_verdicts_are_a_validation_error_not_a_crash(self) -> None:
        for verdict in ([], {}, None, 1):
            report = tenant_report()
            report["controls"] = {**dict.fromkeys(TENANT_CONTROLS, "pass"), "cgi": verdict}
            with self.subTest(verdict=verdict), self.assertRaisesMessage(ValidationError, "verdict"):
                verify_tenant_baseline([tenant_row(report)], profiles.TENANT_PROFILE)

    def test_a_fully_drifted_report_still_fits_one_bounded_services_row(self) -> None:
        report = tenant_report(
            {"drift": [f"{10**15 + index}:update_safety" for index in range(16)]},
            **dict.fromkeys(TENANT_CONTROLS, "fail"),
        )
        self.assertLessEqual(len(tenant_row(report)), security.MAX_DESCRIPTION_LENGTH)


@override_settings(DISABLE_AUDIT_SIGNALS=True)
class TenantProfileSelectionTests(TestCase):
    def setUp(self) -> None:
        # An existing node still on the base profile, moving up to the tenant one.
        self.server = VirtualminServer.objects.create(
            hostname="tenant.example.test",
            api_username="praho-api",
            last_health_check=timezone.now(),
            security_policy_version=profiles.BASE_PROFILE,
        )
        self.admin = User.objects.create_superuser(email="tenant-admin@example.test", password=None)

    def test_a_new_node_defaults_to_the_tenant_profile(self) -> None:
        fresh = VirtualminServer.objects.create(hostname="fresh.example.test")
        self.assertEqual(security.selected_profile(fresh), profiles.TENANT_PROFILE)

    def select(self, profile: str, digest: str = "") -> None:
        security.select_security_profile(self.server, profile, self.admin, configuration_digest=digest)
        self.server.refresh_from_db()

    def test_the_tenant_profile_is_selectable_and_binds_into_the_connection_identity(self) -> None:
        base_identity = security.connection_identity(self.server)
        self.select(profiles.TENANT_PROFILE)
        self.assertEqual(security.selected_profile(self.server), profiles.TENANT_PROFILE)
        self.assertNotEqual(security.connection_identity(self.server), base_identity)

    def test_crowdsec_moves_to_the_tenant_crowdsec_profile_but_never_back_to_a_profile_without_it(self) -> None:
        self.select(profiles.CROWDSEC_PROFILE, "a" * 64)
        self.select(profiles.TENANT_CROWDSEC_PROFILE, "a" * 64)
        self.assertEqual(security.selected_profile(self.server), profiles.TENANT_CROWDSEC_PROFILE)
        for profile in (profiles.TENANT_PROFILE, profiles.BASE_PROFILE):
            with self.subTest(profile=profile), self.assertRaises(ValidationError):
                self.select(profile)

    def test_the_tenant_baseline_is_never_dropped_automatically(self) -> None:
        self.select(profiles.TENANT_PROFILE)
        with self.assertRaises(ValidationError):
            self.select(profiles.BASE_PROFILE)

    def test_crowdsec_digests_follow_the_crowdsec_capability(self) -> None:
        with self.assertRaises(ValidationError):
            self.select(profiles.TENANT_CROWDSEC_PROFILE)
        with self.assertRaises(ValidationError):
            self.select(profiles.TENANT_PROFILE, "a" * 64)

    def test_the_lab_profile_is_refused_outside_lab_settings(self) -> None:
        with self.assertRaisesMessage(ValidationError, "unsupported"):
            self.select(profiles.LAB_PROFILE)
        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version=profiles.LAB_PROFILE)
        self.server.refresh_from_db()
        with self.assertRaisesMessage(ValidationError, "unsupported"):
            security.selected_profile(self.server)

    @override_settings(VIRTUALMIN_LAB_QUALIFICATION=True)
    def test_lab_settings_accept_the_lab_profile(self) -> None:
        self.select(profiles.LAB_PROFILE)
        self.assertEqual(security.selected_profile(self.server), profiles.LAB_PROFILE)

    @override_settings(VIRTUALMIN_LAB_QUALIFICATION="true")
    def test_only_a_literal_true_setting_enables_lab_qualification(self) -> None:
        self.assertFalse(profiles.lab_qualification_enabled())


class LabQualificationSettingsTests(UnitTestCase):
    def test_only_the_lab_settings_module_enables_lab_qualification(self) -> None:
        settings_dir = Path(__file__).resolve().parents[2] / "config/settings"
        enabling = sorted(
            path.name for path in settings_dir.glob("*.py") if "VIRTUALMIN_LAB_QUALIFICATION" in path.read_text()
        )
        self.assertEqual(enabling, ["lab.py"])


class InspectorTenantRowTests(UnitTestCase):
    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location("tenant_node_inspector", INSPECTOR)
        assert spec is not None and spec.loader is not None
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_inspector_profiles_match_platform_profiles(self) -> None:
        self.assertEqual(self.module.PROFILES, profiles.PROFILES)
        for profile in profiles.PROFILES:
            with self.subTest(profile=profile):
                self.assertEqual(profile in self.module.CROWDSEC_PROFILES, profiles.has_crowdsec(profile))
                self.assertEqual(profile in self.module.TENANT_PROFILES, profiles.has_tenant_baseline(profile))

    def test_tenant_report_is_one_canonical_row_from_the_node_checker(self) -> None:
        report = tenant_report()
        with (
            patch.object(self.module, "_qualified_checker", return_value=True),
            patch.object(self.module, "command", return_value=json.dumps(report) + "\n") as command,
        ):
            rows = self.module.inspect_tenant()
        command.assert_called_once_with([self.module.TENANT_POLICY, "check"], timeout=self.module.TENANT_CHECK_TIMEOUT)
        self.assertEqual(rows, [tenant_row(report).replace(": ", ":").replace(", ", ",")])
        verify_tenant_baseline(rows, profiles.TENANT_PROFILE)

    def test_a_report_with_a_repeated_key_yields_no_row(self) -> None:
        raw = json.dumps(tenant_report(), sort_keys=True).replace('"kernel": "pass"', '"kernel": "fail", "kernel": "pass"')
        with (
            patch.object(self.module, "_qualified_checker", return_value=True),
            patch.object(self.module, "command", return_value=raw),
        ):
            self.assertEqual(self.module.inspect_tenant(), [])

    def test_the_checker_deadline_leaves_room_inside_the_inspection_play(self) -> None:
        from apps.provisioning.virtualmin_security_tasks import INSPECTION_TIMEOUT_SECONDS  # noqa: PLC0415

        self.assertLessEqual(self.module.TENANT_CHECK_TIMEOUT * 2, INSPECTION_TIMEOUT_SECONDS)

    def test_a_missing_failing_or_hung_checker_yields_no_row(self) -> None:
        with patch.object(self.module, "_qualified_checker", return_value=False):
            self.assertEqual(self.module.inspect_tenant(), [])
        for failure in (ValueError("Inspection command failed"), subprocess.TimeoutExpired("check", 1)):
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(self.module, "_qualified_checker", return_value=True),
                patch.object(self.module, "command", side_effect=failure),
            ):
                self.assertEqual(self.module.inspect_tenant(), [])
        with (
            patch.object(self.module, "_qualified_checker", return_value=True),
            patch.object(self.module, "command", return_value="not json"),
        ):
            self.assertEqual(self.module.inspect_tenant(), [])

    def test_only_the_reviewed_checker_in_root_only_ancestors_is_run(self) -> None:
        program = (Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-tenant-policy.pl").read_bytes()
        reviewed = hashlib.sha256(program).hexdigest()
        for environment, root_file, qualified in (
            ({"PRAHO_TENANT_POLICY_SHA256": reviewed}, program, True),
            ({"PRAHO_TENANT_POLICY_SHA256": reviewed}, program + b"# changed\n", False),
            ({}, program, False),
            ({"PRAHO_TENANT_POLICY_SHA256": reviewed}, ValueError("Unreviewed file ownership"), False),
            ({"PRAHO_TENANT_POLICY_SHA256": reviewed}, OSError("ELOOP"), False),
        ):
            with (
                self.subTest(environment=bool(environment), root_file=type(root_file).__name__),
                patch.dict(self.module.os.environ, environment, clear=True),
                patch.object(
                    self.module, "_root_file", **({"side_effect": root_file} if isinstance(root_file, Exception) else {"return_value": root_file})
                ),
            ):
                self.assertIs(self.module._qualified_checker(), qualified)
        # An unqualified checker is never executed.
        with (
            patch.object(self.module, "_qualified_checker", return_value=False),
            patch.object(self.module, "command") as command,
        ):
            self.assertEqual(self.module.inspect_tenant(), [])
        command.assert_not_called()

    def test_a_qualified_checker_that_cannot_run_yields_no_row(self) -> None:
        for failure in (PermissionError("not executable"), FileNotFoundError("gone")):
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(self.module, "_qualified_checker", return_value=True),
                patch.object(self.module, "command", side_effect=failure),
            ):
                self.assertEqual(self.module.inspect_tenant(), [])

    def test_the_inspection_passes_the_shipped_checker_digest(self) -> None:
        from apps.provisioning import virtualmin_security_tasks as tasks  # noqa: PLC0415

        shipped = hashlib.sha256(
            (Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-tenant-policy.pl").read_bytes()
        ).hexdigest()
        server = MagicMock()
        with (
            patch.object(tasks, "connection_identity", return_value="i" * 64),
            patch.object(tasks, "selected_profile", return_value="virtualmin-web-only-v3"),
            patch.object(tasks.AnsibleService, "run_server_playbook", return_value=Err("stop here")) as run,
            self.assertRaises(ValidationError),
        ):
            tasks.collect_inspection(server)
        variables = run.call_args.args[2]
        self.assertEqual(variables["security_tenant_policy_sha256"], shipped)
        self.assertEqual(run.call_args.kwargs["timeout_seconds"], tasks.INSPECTION_TIMEOUT_SECONDS)
        read = (Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/virtualmin_security_read.yml").read_text()
        self.assertIn('PRAHO_TENANT_POLICY_SHA256: "{{ security_tenant_policy_sha256', read)

    def test_only_tenant_profiles_run_the_checker(self) -> None:
        # The firewall reload hooks are the host's own /etc/ufw files, root-only on an Ubuntu runner: absent here.
        # So are the customer SFTP files (#787) a v4 profile looks for: a fresh node, nothing installed.
        hooks: dict[str, MagicMock] = {}

        def absent(name: object) -> MagicMock:
            path = hooks.setdefault(str(name), MagicMock(spec=Path))
            path.exists.return_value = False
            path.__truediv__ = lambda own, other: absent(f"{own}/{other}")
            path.__str__ = lambda own, name=str(name): name
            return path

        for profile in sorted(profiles.PROFILES):
            with (
                self.subTest(profile=profile),
                patch.object(self.module, "Path", side_effect=absent),
                patch.object(self.module, "inspect_tenant", return_value=["PRAHO_TENANT_V1 {}"]) as tenant,
                patch.object(self.module, "inspect_crowdsec", return_value=[]),
                patch.object(self.module, "inspect_ssh", return_value=[]),
                patch.object(self.module, "inspect_firewall", return_value=[]),
                patch.object(self.module, "versions", return_value={}),
                patch.object(self.module, "command", side_effect=self._command),
            ):
                result = self.module.inspect("a" * 64, profile, "b" * 64, "c" * 64)
                self.assertEqual(tenant.called, profiles.has_tenant_baseline(profile))
                self.assertEqual("PRAHO_TENANT_V1 {}" in result["services"], profiles.has_tenant_baseline(profile))

    @staticmethod
    def _command(argv: list[str], timeout: int = 20) -> str:
        del timeout
        if argv[0] == "perl":
            return "[]"
        if argv[:2] == ["virtualmin", "list-features"]:
            return json.dumps({"data": []})
        return ""


class ReadPlaybookTests(UnitTestCase):
    def test_every_crowdsec_profile_passes_the_crowdsec_inspection_arguments(self) -> None:
        playbooks = Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks"
        for name in ("virtualmin_security_read.yml", "virtualmin_harden.yml"):
            text = (playbooks / name).read_text()
            with self.subTest(name=name):
                # The playbooks branch on the shared capability list, never on one profile string.
                self.assertIn("in praho_profiles_crowdsec", text)
                self.assertIn("vars/node_security_profiles.yml", text)
                self.assertNotIn("== 'virtualmin-web-only-", text)


class CrowdSecTransportTests(TestCase):
    def test_the_tenant_crowdsec_profile_takes_the_crowdsec_transport_branch(self) -> None:
        from apps.security import transport  # noqa: PLC0415 -- module under test

        server = VirtualminServer.objects.create(
            hostname="tenant-crowdsec.example.test",
            api_username="praho-api",
            security_policy_version=profiles.TENANT_CROWDSEC_PROFILE,
            security_configuration_digest="d" * 64,
        )
        source = type(
            "Source", (), {"kind": "node", "virtualmin_server_id": server.pk, "virtualmin_server": server}
        )()
        source.configuration_digest = "d" * 64
        self.assertEqual(transport._node_identity(source), security.connection_identity(server))
        server.security_policy_version = profiles.TENANT_PROFILE
        server.security_configuration_digest = ""
        server.save()
        with self.assertRaisesMessage(ValidationError, "matching CrowdSec qualification profile"):
            transport._node_identity(source)
