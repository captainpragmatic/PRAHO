"""The customer SFTP profiles (#787, ADR-0073): never dropped, and only on managed nodes in PR 1."""

from __future__ import annotations

import base64
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.provisioning import node_security_profiles as profiles
from apps.provisioning import sftp_keys
from apps.provisioning import virtualmin_security as security
from apps.provisioning import virtualmin_security_execution as execution_module
from apps.provisioning.virtualmin_models import VirtualminServer
from apps.provisioning.virtualmin_node_capability import new_destination_refusal
from apps.provisioning.virtualmin_security_models import (
    NodeSecurityDecision,
    NodeSecurityExecution,
    NodeSecurityReview,
)
from apps.users.models import User
from tests.infrastructure.test_server_lifetimes import make_deployment

HELPER_KEY = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"H" * 32).decode()
OTHER_KEY = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"R" * 32).decode()


class ReachedEvidenceError(Exception):
    """Verification got past the input checks to the evidence check."""


class SftpProfileSelectionTests(TestCase):
    def setUp(self) -> None:
        self.admin = User.objects.create_superuser(email="sftp-admin@example.test", password=None)
        self.managed = VirtualminServer.objects.create(
            hostname="managed.example.test",
            api_username="praho-api",
            last_health_check=timezone.now(),
            security_policy_version=profiles.TENANT_PROFILE,
        )
        make_deployment(virtualmin_server=self.managed)
        self.imported = VirtualminServer.objects.create(
            hostname="imported.example.test",
            api_username="praho-api",
            last_health_check=timezone.now(),
            security_policy_version=profiles.TENANT_PROFILE,
        )

    def select(self, server: VirtualminServer, profile: str, digest: str = "") -> None:
        security.select_security_profile(server, profile, self.admin, configuration_digest=digest)
        server.refresh_from_db()

    def test_a_managed_tenant_node_moves_to_the_sftp_profile(self) -> None:
        self.select(self.managed, profiles.SFTP_PROFILE)
        self.assertEqual(security.selected_profile(self.managed), profiles.SFTP_PROFILE)

    def test_customer_sftp_is_never_dropped_automatically(self) -> None:
        self.select(self.managed, profiles.SFTP_PROFILE)
        for profile in (profiles.TENANT_PROFILE, profiles.BASE_PROFILE):
            with self.subTest(profile=profile), self.assertRaisesMessage(ValidationError, "SFTP"):
                self.select(self.managed, profile)
        self.assertEqual(security.selected_profile(self.managed), profiles.SFTP_PROFILE)

    def test_the_sftp_crowdsec_profile_keeps_both_capabilities(self) -> None:
        self.select(self.managed, profiles.SFTP_PROFILE)
        self.select(self.managed, profiles.SFTP_CROWDSEC_PROFILE, "a" * 64)
        for profile, digest in ((profiles.SFTP_PROFILE, ""), (profiles.TENANT_CROWDSEC_PROFILE, "a" * 64)):
            with self.subTest(profile=profile), self.assertRaises(ValidationError):
                self.select(self.managed, profile, digest)

    def test_an_imported_node_cannot_select_an_sftp_profile(self) -> None:
        with self.assertRaisesMessage(ValidationError, "managed"):
            self.select(self.imported, profiles.SFTP_PROFILE)
        self.imported.refresh_from_db()
        self.assertEqual(self.imported.security_policy_version, profiles.TENANT_PROFILE)

    def test_an_imported_node_with_an_sftp_selection_is_never_a_destination(self) -> None:
        VirtualminServer.objects.filter(pk=self.imported.pk).update(security_policy_version=profiles.SFTP_PROFILE)
        refusal = new_destination_refusal(self.imported)
        self.assertIsNotNone(refusal)
        self.assertIn("managed", str(refusal))


class SftpHardeningVerificationTests(TestCase):
    """Final verification re-checks the SFTP inputs the hardening froze, before any authority is released."""

    def setUp(self) -> None:
        from apps.settings.services import SettingsService  # noqa: PLC0415

        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.public = Path(self.dir.name) / "sftp.pub"
        self.public.write_text(HELPER_KEY + " praho-sftp\n")
        SettingsService.update_setting("infrastructure.node_admin_allowed_cidrs", ["198.51.100.0/24"]).unwrap()
        SettingsService.update_setting("infrastructure.platform_egress_cidrs", ["198.51.100.7/32"]).unwrap()
        self.actor = User.objects.create_superuser(email="sftp-verify@example.test", password=None)
        self.server = VirtualminServer.objects.create(
            hostname="verify.example.test",
            api_username="praho-api",
            last_health_check=timezone.now(),
            security_policy_version=profiles.SFTP_PROFILE,
        )
        proposals = [
            "Administrative networks: 198.51.100.0/24",
            sftp_keys.EGRESS_PROPOSAL + "198.51.100.7/32",
            sftp_keys.KEY_PROPOSAL + sftp_keys.fingerprint(HELPER_KEY),
        ]
        review = NodeSecurityReview.objects.create(
            server=self.server,
            server_uuid=self.server.pk,
            policy_version=profiles.SFTP_PROFILE,
            identity="i" * 64,
            digest="d" * 64,
            evidence={"proposed_changes": proposals},
        )
        decision = NodeSecurityDecision.objects.create(
            review=review, actor=self.actor, action="apply_hardening", reason="Evacuated"
        )
        self.execution = NodeSecurityExecution.objects.create(
            server=self.server, server_uuid=self.server.pk, decision=decision, expected_identity="i" * 64
        )
        self.server.security_operation = self.execution.pk
        self.server.save(update_fields=["security_operation"])

    def verify(self) -> None:
        with (
            override_settings(PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH=str(self.public)),
            patch("apps.infrastructure.ansible_service.AnsibleService.operator_public_keys", return_value=()),
            patch.object(execution_module, "verify_evidence", side_effect=ReachedEvidenceError),
        ):
            execution_module.complete_hardening(self.execution.pk, {})

    def test_unchanged_inputs_reach_the_evidence_check(self) -> None:
        with self.assertRaises(ReachedEvidenceError):
            self.verify()

    def test_a_changed_egress_or_helper_key_is_refused_before_the_evidence_check(self) -> None:
        from apps.settings.services import SettingsService  # noqa: PLC0415

        SettingsService.update_setting("infrastructure.platform_egress_cidrs", ["198.51.100.8/32"]).unwrap()
        with self.assertRaisesMessage(ValidationError, "differ from the reviewed preview"):
            self.verify()
        SettingsService.update_setting("infrastructure.platform_egress_cidrs", ["198.51.100.7/32"]).unwrap()
        self.public.write_text(OTHER_KEY + " rotated\n")
        with self.assertRaisesMessage(ValidationError, "differ from the reviewed preview"):
            self.verify()
        self.server.refresh_from_db()
        self.assertEqual(self.server.security_operation, self.execution.pk)
