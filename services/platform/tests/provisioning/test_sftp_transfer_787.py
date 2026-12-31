"""Customer writes to the allowlist, and revoking file access before an ownership transfer (#787, plan D-3, D-6)."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.urls import reverse

from apps.audit.models import AuditEvent
from apps.common.types import Err, Ok
from apps.customers.models import Customer
from apps.provisioning import sftp_allowlist, sftp_push, sftp_transfer
from apps.provisioning.service_models import Service
from apps.provisioning.virtualmin_models import VirtualminAccount
from apps.users.models import User
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_sftp_push import SftpCase, bind


def _version(account: VirtualminAccount) -> int:
    return int(VirtualminAccount.objects.values_list("sftp_grant_version", flat=True).get(pk=account.pk))


class CustomerAllowlistWriteTests(SftpCase):
    def setUp(self) -> None:
        super().setUp()
        self.customer_id = int(Service.objects.values_list("customer_id", flat=True).get(pk=self.account.service_id))

    def test_every_add_extension_and_removal_advances_the_grant_version(self) -> None:
        start = _version(self.account)
        entry = sftp_allowlist.add_network(self.account.pk, "9.9.9.9", customer_id=self.customer_id).unwrap()
        self.assertEqual(_version(self.account), start + 1)
        sftp_allowlist.extend_network(self.account.pk, entry.pk, customer_id=self.customer_id).unwrap()
        self.assertEqual(_version(self.account), start + 2)
        sftp_allowlist.remove_network(self.account.pk, entry.pk, customer_id=self.customer_id).unwrap()
        self.assertEqual(_version(self.account), start + 3)

    def test_another_customer_is_refused_under_the_lock(self) -> None:
        other = Customer.objects.create(name="other", customer_type="individual", primary_email="o@example.test")
        entry = self.account.sftp_networks.get()
        self.assertTrue(sftp_allowlist.add_network(self.account.pk, "9.9.9.9", customer_id=other.pk).is_err())
        self.assertTrue(sftp_allowlist.extend_network(self.account.pk, entry.pk, customer_id=other.pk).is_err())
        self.assertTrue(sftp_allowlist.remove_network(self.account.pk, entry.pk, customer_id=other.pk).is_err())
        self.assertEqual(self.account.sftp_networks.count(), 1)

    def test_an_ineligible_account_may_narrow_its_access_but_not_widen_it(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        entry = self.account.sftp_networks.get()
        refused = sftp_allowlist.add_network(self.account.pk, "9.9.9.9", customer_id=self.customer_id)
        self.assertIn("Try again", refused.unwrap_err())
        self.assertTrue(sftp_allowlist.extend_network(self.account.pk, entry.pk, customer_id=self.customer_id).is_err())
        self.assertTrue(sftp_allowlist.remove_network(self.account.pk, entry.pk, customer_id=self.customer_id).is_ok())

    def test_an_unbound_account_is_checked_when_it_adds_its_first_address(self) -> None:
        account = make_account(self.server)  # eligible, no native owner yet
        customer_id = int(Service.objects.values_list("customer_id", flat=True).get(pk=account.service_id))
        with patch.object(sftp_push, "_enqueue_bind") as queued, self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.add_network(account.pk, "9.9.9.9", customer_id=customer_id).unwrap()
        queued.assert_called_once_with(str(account.pk))
        with patch.object(sftp_push, "_enqueue_bind") as queued, self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.add_network(self.account.pk, "9.9.9.10", customer_id=self.customer_id).unwrap()
        queued.assert_not_called()  # already bound


class TransferFenceTests(SftpCase):
    def setUp(self) -> None:
        super().setUp()
        self.new_owner = Customer.objects.create(name="new", customer_type="individual", primary_email="n@example.test")
        self.staff = User.objects.create_user(email="transfer-staff@example.test", is_staff=True)

    def transfer(self) -> None:
        Service.objects.filter(pk=self.account.service_id).update(customer=self.new_owner)

    def clear(self) -> None:
        for entry in list(self.account.sftp_networks.all()):
            sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()

    def revoke(self, fenced: Any = None) -> Any:
        with patch.object(sftp_transfer, "fence_account_sftp", side_effect=fenced or (lambda *_: Ok(None))):
            return sftp_transfer.revoke_for_transfer(self.account.pk, user=self.staff)

    def owner(self) -> int:
        return int(Service.objects.values_list("customer_id", flat=True).get(pk=self.account.service_id))

    def test_a_transfer_with_networks_or_straight_after_a_removal_is_refused(self) -> None:
        before = self.owner()
        with self.assertRaises(ValidationError):
            self.transfer()
        self.clear()
        with self.assertRaisesMessage(ValidationError, "Revoke file access for transfer first"):
            self.transfer()
        self.assertEqual(self.owner(), before)

    def test_a_confirmed_revocation_admits_the_transfer_and_a_failed_one_does_not(self) -> None:
        self.clear()
        self.assertTrue(self.revoke(lambda *_: Err("node unreachable")).is_err())
        with self.assertRaises(ValidationError):
            self.transfer()
        self.assertTrue(self.revoke().is_ok())
        self.assertTrue(AuditEvent.objects.filter(action="sftp_revoked_for_transfer").exists())
        self.transfer()
        self.assertEqual(self.owner(), self.new_owner.pk)

    def test_a_network_added_after_the_revocation_cancels_it(self) -> None:
        self.clear()
        self.revoke().unwrap()
        entry = sftp_allowlist.add_network(self.account.pk, "9.9.9.9").unwrap()
        sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()
        with self.assertRaisesMessage(ValidationError, "Revoke file access for transfer first"):
            self.transfer()

    def test_a_grant_change_while_the_node_is_fenced_publishes_no_marker(self) -> None:
        self.clear()

        def interleaved(*_: Any) -> Any:
            entry = sftp_allowlist.add_network(self.account.pk, "9.9.9.9").unwrap()
            sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()
            return Ok(None)

        self.assertIn("Try again", self.revoke(interleaved).unwrap_err())
        self.assertEqual(VirtualminAccount.objects.get(pk=self.account.pk).sftp_transfer_fence, {})
        with self.assertRaises(ValidationError):
            self.transfer()

    def test_a_move_or_another_machine_behind_the_row_cancels_it(self) -> None:
        self.clear()
        self.revoke().unwrap()
        self.server.hostname = "rebuilt.example.test"
        self.server.save()
        with self.assertRaises(ValidationError):
            self.transfer()
        self.revoke().unwrap()
        VirtualminAccount.objects.filter(pk=self.account.pk).update(server=make_server())
        with self.assertRaises(ValidationError):
            self.transfer()

    def test_a_stale_full_save_never_brings_a_cancelled_marker_back(self) -> None:
        self.clear()
        self.revoke().unwrap()
        stale = VirtualminAccount.objects.get(pk=self.account.pk)  # holds the marker and its grant version
        entry = sftp_allowlist.add_network(self.account.pk, "9.9.9.9").unwrap()
        sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()
        sftp_push.sftp_account_changed(VirtualminAccount.objects.get(pk=self.account.pk), identity_changed=True)
        current = VirtualminAccount.objects.get(pk=self.account.pk)
        stale.status_message = "an unrelated edit"
        stale.save()
        saved = VirtualminAccount.objects.get(pk=self.account.pk)
        self.assertEqual(saved.status_message, "an unrelated edit")
        self.assertEqual(
            (saved.sftp_grant_version, saved.sftp_identity_generation, saved.sftp_native_identity),
            (current.sftp_grant_version, current.sftp_identity_generation, {}),
        )
        with self.assertRaisesMessage(ValidationError, "Revoke file access for transfer first"):
            self.transfer()

    def test_a_rebound_owner_cancels_it(self) -> None:
        self.clear()
        self.revoke().unwrap()
        sftp_push.sftp_account_changed(VirtualminAccount.objects.get(pk=self.account.pk), identity_changed=True)
        with self.assertRaises(ValidationError):
            self.transfer()

    def test_a_node_without_customer_sftp_needs_no_revocation(self) -> None:
        v3 = make_account(make_server("virtualmin-web-only-v3"))
        Service.objects.filter(pk=v3.service_id).update(customer=self.new_owner)
        self.assertEqual(Service.objects.get(pk=v3.service_id).customer_id, self.new_owner.pk)

    def test_rewriting_the_same_owner_is_not_a_transfer(self) -> None:
        Service.objects.filter(pk=self.account.service_id).update(customer_id=self.owner())

    def test_moving_the_account_to_another_customers_service_is_refused(self) -> None:
        other_service = make_account(make_server("virtualmin-web-only-v3")).service
        with self.assertRaises(ValidationError):
            VirtualminAccount.objects.filter(pk=self.account.pk).update(service=other_service)


class StaffRevokeViewTests(SftpCase):
    def setUp(self) -> None:
        super().setUp()
        self.staff = User.objects.create_user(
            email="revoke-staff@example.test", password="x-Password-123!", is_staff=True
        )
        self.url = reverse("provisioning:sftp_access_revoke_for_transfer", args=[self.account.pk])

    def test_staff_revoke_from_the_page_once_every_network_is_gone(self) -> None:
        self.client.force_login(self.staff)
        with patch.object(sftp_transfer, "fence_account_sftp", return_value=Ok(None)):
            self.client.post(self.url)
        self.assertEqual(VirtualminAccount.objects.get(pk=self.account.pk).sftp_transfer_fence, {})
        for entry in list(self.account.sftp_networks.all()):
            sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()
        with patch.object(sftp_transfer, "fence_account_sftp", return_value=Ok(None)):
            self.client.post(self.url)
        page = self.client.get(reverse("provisioning:sftp_access", args=[self.account.pk]))
        self.assertContains(page, 'data-testid="sftp-revoked-for-transfer"')

    def test_a_customer_cannot_revoke(self) -> None:
        customer = User.objects.create_user(email="revoke-customer@example.test", password="x-Password-123!")
        self.client.force_login(customer)
        with patch.object(sftp_transfer, "fence_account_sftp") as fenced:
            self.client.post(self.url)
        fenced.assert_not_called()


class BoundAccountFixtureTests(SftpCase):
    def test_the_fixture_account_is_bound_and_listed(self) -> None:
        self.assertEqual(
            [entry["user"] for entry in sftp_push.sftp_access_for(self.server)],
            [bind(self.account).virtualmin_username],
        )
