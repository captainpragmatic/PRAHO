"""Lifecycle writes that change SFTP access request a push, and clear the recorded owner when it may change (#787)."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase

from apps.common.types import Ok
from apps.provisioning import sftp_allowlist, sftp_push
from apps.provisioning.migration_enabled_state import EnabledPolicy, _record_account_policy
from apps.provisioning.sftp_allowlist_models import SftpNodeState
from apps.provisioning.tenant_verification import set_tenant_hold
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob, VirtualminServer
from apps.provisioning.virtualmin_pair_restore import hold_half_restored, release_restore_hold
from apps.provisioning.virtualmin_tasks import _restore_changed_sftp
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_cov_provisioning_services_creation import VirtualminServiceCoverageCase
from tests.provisioning.test_sftp_push import CONNECTION, bind


class SiteCase(TestCase):
    def setUp(self) -> None:
        for target in ("apps.provisioning.virtualmin_security.connection_identity",):
            patcher = patch(target, return_value=CONNECTION)
            patcher.start()
            self.addCleanup(patcher.stop)
        enqueue = patch.object(sftp_push, "_enqueue")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        self.server = make_server()
        self.account = bind(make_account(self.server))
        sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()

    def revision(self) -> int:
        return SftpNodeState.objects.get(server=self.server).desired_revision

    def listed(self) -> bool:
        return bool(sftp_push.sftp_access_for(self.server))


class AccessSiteTests(SiteCase):
    def test_a_tenant_hold_requests_a_push_and_leaves_the_account_off(self) -> None:
        before = self.revision()
        set_tenant_hold(self.account.pk, "drift")
        self.assertEqual(self.revision(), before + 1)
        self.assertFalse(self.listed())

    def test_a_restore_hold_and_its_release_each_request_a_push(self) -> None:
        before = self.revision()
        hold_half_restored(self.account, {"safety_backup_id": "b1"})
        self.assertEqual(self.revision(), before + 1)
        self.assertFalse(self.listed())
        self.assertTrue(release_restore_hold(self.account.pk, how="test", actor="staff"))
        self.assertEqual(self.revision(), before + 2)
        self.assertTrue(self.listed())

    def test_the_reconciled_hosting_policy_requests_a_push(self) -> None:
        before = self.revision()
        self.assertTrue(_record_account_policy(self.account, EnabledPolicy(False, "suspended", None, "billing")))
        self.assertEqual(self.revision(), before + 1)
        self.assertFalse(self.listed())

    def test_a_restore_job_entering_the_active_set_clears_the_owner_and_leaving_it_requests_a_push(self) -> None:
        job = VirtualminProvisioningJob.objects.create(
            operation="restore_domain", server=self.server, account=self.account, status="running"
        )
        before = self.revision()
        _restore_changed_sftp(job, identity_changed=True)
        self.account.refresh_from_db()
        self.assertEqual(self.account.sftp_native_identity, {})
        _restore_changed_sftp(job)
        self.assertEqual(self.revision(), before + 2)


class IdentityClearingTests(SiteCase):
    def test_a_cleared_owner_survives_a_later_full_save_of_the_same_instance(self) -> None:
        sftp_push.sftp_account_changed(self.account, identity_changed=True)
        self.account.save()
        self.account.refresh_from_db()
        self.assertEqual(self.account.sftp_native_identity, {})
        self.assertFalse(self.listed())

    def test_a_move_requests_both_nodes_and_clears_the_owner(self) -> None:
        target = make_server()
        before = self.revision()
        VirtualminAccount.objects.filter(pk=self.account.pk).update(server=target)
        self.account.refresh_from_db()
        sftp_push.sftp_account_changed(self.account, previous_server_id=self.server.pk, identity_changed=True)
        self.assertEqual(self.revision(), before + 1)
        self.assertEqual(SftpNodeState.objects.get(server=target).desired_revision, 1)
        self.assertEqual(sftp_push.sftp_access_for(target), [])

    def test_the_owner_check_records_the_owner_again_and_requests_a_push(self) -> None:
        sftp_push.sftp_account_changed(self.account, identity_changed=True)
        self.assertEqual(sftp_push.accounts_needing_identity(self.server), [self.account.pk])

        def passing(server: VirtualminServer, domain: str, operation: str, **kwargs: object) -> Ok[dict[str, object]]:
            self.assertEqual(kwargs, {"converge": False})
            self.assertTrue(operation.startswith("sftp-identity-"))
            bind(self.account)
            return Ok({"verified": True})

        with patch("apps.provisioning.tenant_verification.verify_account_tenancy", side_effect=passing):
            sftp_push.bind_identity_task(str(self.account.pk))
        self.assertEqual(sftp_push.accounts_needing_identity(self.server), [])
        self.assertTrue(self.listed())

    def test_reconcile_queues_an_owner_check_for_unbound_accounts_only(self) -> None:
        other = bind(make_account(self.server))
        sftp_allowlist.add_network(other.pk, "8.8.4.4").unwrap()
        sftp_push.sftp_account_changed(self.account, identity_changed=True)
        with (
            patch.object(sftp_push, "_enqueue_bind") as queued,
            patch.object(sftp_push, "push_node", return_value=Ok({})),
        ):
            sftp_push.reconcile([self.server])
        queued.assert_called_once_with(str(self.account.pk))


class LifecycleServiceSiteTests(VirtualminServiceCoverageCase):
    """The provisioning service's own writers, through its real entry points."""

    def setUp(self) -> None:
        super().setUp()
        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version="virtualmin-web-only-v4")
        enqueue = patch.object(sftp_push, "_enqueue")
        enqueue.start()
        self.addCleanup(enqueue.stop)

    def revision(self) -> int:
        state = SftpNodeState.objects.filter(server=self.server).first()
        return state.desired_revision if state else 0

    def test_suspend_and_unsuspend_each_request_a_push(self) -> None:
        account = self._account()
        self.provisioning.suspend_account(account, "billing hold").unwrap()
        self.assertEqual(self.revision(), 1)
        self.provisioning.unsuspend_account(account).unwrap()
        self.assertEqual(self.revision(), 2)

    def test_a_delete_requests_a_push_and_clears_the_recorded_owner(self) -> None:
        account = self._account("error")
        VirtualminAccount.objects.filter(pk=account.pk).update(sftp_native_identity={"user": "x"})
        self.provisioning.delete_account(account).unwrap()
        account.refresh_from_db()
        self.assertEqual(account.sftp_native_identity, {})
        self.assertGreaterEqual(self.revision(), 1)
