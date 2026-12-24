"""The customer SFTP profiles (#787, ADR-0073): never dropped, and only on managed nodes in PR 1."""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.test import TestCase
from django.utils import timezone

from apps.provisioning import node_security_profiles as profiles
from apps.provisioning import virtualmin_security as security
from apps.provisioning.virtualmin_models import VirtualminServer
from apps.provisioning.virtualmin_node_capability import new_destination_refusal
from apps.users.models import User
from tests.infrastructure.test_server_lifetimes import make_deployment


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
