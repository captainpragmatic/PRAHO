"""Security admission is independent of health and has an explicit legacy rollout."""

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.provisioning.virtualmin_models import VirtualminServer
from apps.provisioning.virtualmin_node_capability import destination_refusal
from apps.settings.catalog import CATALOG
from tests.factories.node_security_factories import attest_verified_destination
from tests.provisioning.test_node_security_policy import node_policy_evidence


@override_settings(DISABLE_AUDIT_SIGNALS=True)
class NodeCapabilityTests(TestCase):
    def tearDown(self):
        cache.clear()

    def setUp(self):
        self.server = VirtualminServer.objects.create(
            hostname="target.example.test", api_username="praho-api", last_health_check=timezone.now()
        )

    def attest(self):
        return attest_verified_destination(self.server, node_policy_evidence())

    def test_new_healthy_import_is_not_a_destination_until_verified(self):
        self.assertTrue(self.server.can_host_domain())
        self.assertIsNotNone(destination_refusal(self.server))

    def test_no_legacy_authority_remains_for_an_unreviewed_node(self):
        # The rollout grant and its setting are gone (ADR-0078): nothing but a verified review admits a node.
        self.assertFalse(hasattr(self.server, "legacy_security_admission"))
        self.assertNotIn("provisioning.enforce_verified_web_nodes", {definition.key for definition in CATALOG})
        for state in ("unreviewed", "acknowledged_source_only"):
            with self.subTest(state=state):
                VirtualminServer.objects.filter(pk=self.server.pk).update(security_state=state)
                self.server.refresh_from_db()
                self.assertIsNotNone(destination_refusal(self.server))
        self.assertTrue(self.server.can_host_domain(), "security refusal must not falsify health/capacity")

    def test_verified_label_without_bound_evidence_is_not_enough(self):
        self.server.security_state = "verified_web"
        self.server.save(update_fields=["security_state"])
        self.assertIsNotNone(destination_refusal(self.server))

    def test_current_evidence_admits_and_credential_drift_withdraws_admission(self):
        self.attest()
        self.assertIsNone(destination_refusal(self.server))
        self.server.set_api_password("rotated-after-attestation")
        self.server.save(update_fields=["encrypted_api_password"])
        self.assertIsNotNone(destination_refusal(self.server))

    def test_verification_does_not_override_independent_health(self):
        self.attest()
        self.server.last_health_check = timezone.now() - timezone.timedelta(days=1)
        self.server.save(update_fields=["last_health_check"])
        self.assertFalse(self.server.can_host_domain())
        self.assertIsNone(destination_refusal(self.server))
