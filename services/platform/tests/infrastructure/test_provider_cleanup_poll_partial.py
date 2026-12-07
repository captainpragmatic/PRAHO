"""The deployment page's provider-cleanup poll refreshes from a partial, not a whole page (#206).

While a teardown runs, `#provider-cleanup` polls the deployment detail page every 10 s with
`hx-select`. htmx parses a full-document response with DOMParser, and the page's style elements carry
that other response's nonce, so every poll reported a style-src-elem violation under the strict CSP.
The poll's request (`HX-Target: provider-cleanup`) now gets only the section.
"""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.infrastructure.cloud_destroy_models import NodeDestroyPlan
from tests.infrastructure.test_deployment_service_pipeline import _create_deployment

User = get_user_model()


class ProviderCleanupPollTests(TestCase):
    def setUp(self) -> None:
        actor = User.objects.create_superuser(email="cleanup-poll@test.com", password="testpass123")
        self.client.force_login(actor)
        deployment = _create_deployment("destroying")
        NodeDestroyPlan.objects.create(
            deployment=deployment,
            deployment_correlation_id=deployment.correlation_id,
            provider=deployment.provider,
            provider_type=deployment.provider.provider_type,
            actor=actor,
            hostname=deployment.hostname,
            token_fingerprint="a" * 64,
            digest="b" * 64,
            restore_point_policy="keep",
            server_ids=["vm"],
            inventory=[],
            decisions=[],
            reason="Cleanup poll",
        )
        self.url = reverse("infrastructure:deployment_detail", args=[deployment.pk])

    def test_the_cleanup_poll_gets_only_the_section(self) -> None:
        response = self.client.get(self.url, HTTP_HX_REQUEST="true", HTTP_HX_TARGET="provider-cleanup")

        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertEqual(html.count('id="provider-cleanup"'), 1)
        self.assertNotIn("<html", html)
        self.assertNotIn("<style", html)
        # The refreshed section keeps polling while the teardown runs.
        self.assertIn('hx-trigger="every 10s"', html)
        self.assertIn('hx-select="#provider-cleanup"', html)

    def test_the_page_itself_still_carries_the_section(self) -> None:
        response = self.client.get(self.url)

        self.assertContains(response, 'id="provider-cleanup"', count=1)
        self.assertContains(response, "<html")
