"""The staff SFTP access page (#787, plan 3.8)."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.common.types import Ok

from apps.audit.models import AuditEvent
from apps.provisioning import sftp_allowlist, sftp_push
from apps.provisioning.sftp_allowlist_models import SftpAllowedNetwork, SftpNodeState
from apps.users.models import User
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_sftp_push import CONNECTION, bind


class SftpAccessViewTests(TestCase):
    def setUp(self) -> None:
        patcher = patch("apps.provisioning.virtualmin_security.connection_identity", return_value=CONNECTION)
        patcher.start()
        self.addCleanup(patcher.stop)
        enqueue = patch.object(sftp_push, "_enqueue")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        self.server = make_server()
        self.account = bind(make_account(self.server))
        self.entry = sftp_allowlist.add_network(self.account.pk, "8.8.8.8", label="office").unwrap()
        self.staff = User.objects.create_user(
            email="sftp-staff@example.test", password="x-Password-123!", is_staff=True
        )
        self.customer = User.objects.create_user(email="sftp-customer@example.test", password="x-Password-123!")
        self.page = reverse("provisioning:sftp_access", args=[self.account.pk])
        self.remove = reverse("provisioning:sftp_access_remove", args=[self.account.pk, self.entry.pk])

    def test_non_staff_is_refused(self) -> None:
        self.client.force_login(self.customer)
        self.assertEqual(self.client.get(self.page).status_code, 403)
        self.assertEqual(self.client.post(self.remove).status_code, 403)
        self.assertTrue(SftpAllowedNetwork.objects.filter(pk=self.entry.pk).exists())

    def test_the_page_lists_entries_reads_nothing_and_shows_no_node_address(self) -> None:
        type(self.server).objects.filter(pk=self.server.pk).update(
            ipv4_address="203.0.113.7", ipv6_address="2001:db8::7"
        )
        SftpNodeState.objects.update_or_create(server=self.server, defaults={"last_error": "push refused"})
        self.client.force_login(self.staff)
        audits = AuditEvent.objects.count()
        response = self.client.get(self.page)
        self.assertContains(response, "8.8.8.8/32")
        self.assertContains(response, "office")
        self.assertEqual(AuditEvent.objects.count(), audits)
        self.assertContains(response, "push refused")
        self.assertNotContains(response, "203.0.113.")
        self.assertNotContains(response, "2001:db8::7")
        self.assertNotContains(response, self.server.hostname)
        self.assertEqual(self.client.post(self.page).status_code, 405)

    def test_remove_deletes_audits_and_requests_a_push(self) -> None:
        self.client.force_login(self.staff)
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(self.remove)
        self.assertRedirects(response, self.page, fetch_redirect_response=False)
        self.assertFalse(SftpAllowedNetwork.objects.filter(pk=self.entry.pk).exists())
        event = AuditEvent.objects.get(action="sftp_network_removed")
        self.assertEqual(event.user, self.staff)
        self.assertIsNotNone(SftpNodeState.objects.get(server=self.server).revoke_requested_at)
        self.assertEqual(self.client.get(self.remove).status_code, 405)

    def test_a_node_without_sftp_shows_the_entries_inactive(self) -> None:
        v3 = make_server("virtualmin-web-only-v3")
        type(self.account).objects.filter(pk=self.account.pk).update(server=v3)
        self.client.force_login(self.staff)
        response = self.client.get(self.page)
        self.assertContains(response, "SFTP unavailable on this node")
        self.assertContains(response, "Inactive")

    def test_an_unacknowledged_revocation_older_than_5_minutes_is_a_failure(self) -> None:
        self.client.force_login(self.staff)
        state, _created = SftpNodeState.objects.get_or_create(server=self.server)
        SftpNodeState.objects.filter(pk=state.pk).update(
            desired_revision=5, acked_revision=4, revoke_requested_at=timezone.now() - timedelta(minutes=4)
        )
        self.assertNotContains(self.client.get(self.page), "A revocation is not confirmed")
        SftpNodeState.objects.filter(pk=state.pk).update(revoke_requested_at=timezone.now() - timedelta(minutes=6))
        self.assertContains(self.client.get(self.page), "A revocation is not confirmed")

    def test_an_account_the_node_left_out_is_shown_until_a_push_includes_it(self) -> None:
        from tests.provisioning.test_sftp_push import receipt  # noqa: PLC0415

        self.client.force_login(self.staff)
        user = self.account.virtualmin_username
        omitted = [{"user": user, "reason": "identity_mismatch"}]
        with patch.object(
            sftp_push,
            "_send",
            side_effect=lambda _s, plan: Ok(receipt(plan.accounts, plan.generation, omitted=omitted)),
        ):
            sftp_push.push_node(self.server).unwrap()
        response = self.client.get(self.page)
        self.assertContains(response, "The node left this account out of its list")
        self.assertContains(response, "identity_mismatch")
        with patch.object(sftp_push, "_send", side_effect=lambda _s, plan: Ok(receipt(plan.accounts, plan.generation))):
            sftp_push.push_node(self.server).unwrap()
        self.assertNotContains(self.client.get(self.page), "The node left this account out of its list")
