"""Lifecycle writes that change SFTP access request a push, and clear the recorded owner when it may change (#787)."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from django.db.models import F
from django.test import TestCase

from apps.common.types import Ok
from apps.provisioning import sftp_allowlist, sftp_push
from apps.provisioning.migration_enabled_state import EnabledPolicy, _record_account_policy
from apps.provisioning.models import Service
from apps.provisioning.relationship_models import ServiceDomain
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
        self.enqueued = enqueue.start()
        self.addCleanup(enqueue.stop)
        self.server = make_server()
        self.account = bind(make_account(self.server))
        with self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()

    def revision(self) -> int:
        return SftpNodeState.objects.get(server=self.server).desired_revision

    def listed(self) -> bool:
        return bool(sftp_push.sftp_access_for(self.server))


class AccessSiteTests(SiteCase):
    def test_a_tenant_hold_requests_a_push_and_leaves_the_account_off(self) -> None:
        before = self.revision()
        with self.captureOnCommitCallbacks(execute=True):
            set_tenant_hold(self.account.pk, "drift")
        self.assertEqual(self.revision(), before + 1)
        self.assertFalse(self.listed())

    def test_a_restore_hold_and_its_release_each_request_a_push(self) -> None:
        before = self.revision()
        with self.captureOnCommitCallbacks(execute=True):
            hold_half_restored(self.account, {"safety_backup_id": "b1"})
        self.assertEqual(self.revision(), before + 1)
        self.assertFalse(self.listed())
        with self.captureOnCommitCallbacks(execute=True):
            self.assertTrue(release_restore_hold(self.account.pk, how="test", actor="staff"))
        self.assertEqual(self.revision(), before + 2)
        self.assertTrue(self.listed())

    def test_the_reconciled_hosting_policy_requests_a_push(self) -> None:
        before = self.revision()
        with self.captureOnCommitCallbacks(execute=True):
            self.assertTrue(_record_account_policy(self.account, EnabledPolicy(False, "suspended", None, "billing")))
        self.assertEqual(self.revision(), before + 1)
        self.assertFalse(self.listed())

    def test_a_restore_job_entering_the_active_set_clears_the_owner_and_leaving_it_requests_a_push(self) -> None:
        job = VirtualminProvisioningJob.objects.create(
            operation="restore_domain", server=self.server, account=self.account, status="running"
        )
        before = self.revision()
        with self.captureOnCommitCallbacks(execute=True):
            _restore_changed_sftp(job, identity_changed=True)
        self.account.refresh_from_db()
        self.assertEqual(self.account.sftp_native_identity, {})
        with self.captureOnCommitCallbacks(execute=True):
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
        with self.captureOnCommitCallbacks(execute=True):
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
        with self.captureOnCommitCallbacks(execute=True):
            self.provisioning.suspend_account(account, "billing hold").unwrap()
        self.assertEqual(self.revision(), 1)
        with self.captureOnCommitCallbacks(execute=True):
            self.provisioning.unsuspend_account(account).unwrap()
        # The status write requests one; the gated enable's passing tenant check, which records the owner, another.
        self.assertEqual(self.revision(), 3)
        account.refresh_from_db()
        self.assertTrue(account.sftp_native_identity)

    def test_a_delete_requests_a_push_and_clears_the_recorded_owner(self) -> None:
        account = self._account("error")
        VirtualminAccount.objects.filter(pk=account.pk).update(sftp_native_identity={"user": "x"})
        with self.captureOnCommitCallbacks(execute=True):
            self.provisioning.delete_account(account).unwrap()
        account.refresh_from_db()
        self.assertEqual(account.sftp_native_identity, {})
        self.assertGreaterEqual(self.revision(), 1)


class PolicyReceiverTests(SiteCase):
    """Only a write that can change who logs in asks for a push, a removal flags a revocation, and the pushes a node
    is asked for coalesce until one is built (#787 final review)."""

    def settled(self) -> SftpNodeState:
        """The node as after a built and acknowledged push: nothing requested, nothing to revoke."""
        SftpNodeState.objects.filter(server=self.server).update(
            push_requested_at=None, revoke_requested_at=None, acked_revision=F("desired_revision")
        )
        self.enqueued.reset_mock()
        return SftpNodeState.objects.get(server=self.server)

    def bound_domain(self, status: str = "active", name: str = "") -> Any:
        from apps.domains.models import TLD, Domain, Registrar  # noqa: PLC0415

        tld, _created = TLD.objects.get_or_create(
            extension="test",
            defaults={
                "description": ".test",
                "registration_price_cents": 5000,
                "renewal_price_cents": 5000,
                "transfer_price_cents": 5000,
                "min_registration_period": 1,
                "max_registration_period": 10,
                "is_active": True,
            },
        )
        registrar, _created = Registrar.objects.get_or_create(
            name="sftp-registrar", defaults={"display_name": "SFTP", "website_url": "https://x.test", "status": "active"}
        )
        return Domain.objects.create(
            name=name or self.account.domain,
            tld=tld,
            registrar=registrar,
            customer=self.account.service.customer,
            status=status,
        )

    def test_saves_that_change_no_access_request_nothing(self) -> None:
        domain = self.bound_domain()
        binding = ServiceDomain.objects.create(service=self.account.service, domain=domain)
        before = self.settled()
        service = Service.objects.get(pk=self.account.service_id)
        with self.captureOnCommitCallbacks(execute=True):
            for _ in range(500):  # a billing pass touching every service
                service.save()
            service.save(update_fields=["service_name"])
            domain.save()
            binding.save()
        after = SftpNodeState.objects.get(server=self.server)
        self.assertEqual((after.desired_revision, after.revoke_requested_at), (before.desired_revision, None))
        self.enqueued.assert_not_called()

    def test_real_changes_queue_one_push_until_it_is_built(self) -> None:
        before = self.settled()
        service = Service.objects.get(pk=self.account.service_id)
        with self.captureOnCommitCallbacks(execute=True):
            for _ in range(10):
                service.suspend()
                service.save()
                service.activate()
                service.save()
        self.assertEqual(self.revision(), before.desired_revision + 20)
        self.assertEqual(self.enqueued.call_count, 1)
        sftp_push.build_push(self.server)  # the queued push is built: the next change queues another
        with self.captureOnCommitCallbacks(execute=True):
            service.suspend()
            service.save()
        self.assertEqual(self.enqueued.call_count, 2)

    def test_a_removal_flags_a_revocation_and_a_grant_does_not(self) -> None:
        service = Service.objects.get(pk=self.account.service_id)
        before = self.settled()
        with self.captureOnCommitCallbacks(execute=True):
            service.suspend()
            service.save()
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual(state.desired_revision, before.desired_revision + 1)
        self.assertIsNotNone(state.revoke_requested_at)
        before = self.settled()
        with self.captureOnCommitCallbacks(execute=True):
            service.activate()
            service.save()
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual((state.desired_revision, state.revoke_requested_at), (before.desired_revision + 1, None))

    def test_a_bound_domain_or_binding_asks_only_when_it_holds_hosting_off(self) -> None:
        domain = self.bound_domain()
        before = self.settled()
        with self.captureOnCommitCallbacks(execute=True):
            binding = ServiceDomain.objects.create(service=self.account.service, domain=domain)
        self.assertEqual(self.revision(), before.desired_revision)  # an active domain holds nothing off
        with self.captureOnCommitCallbacks(execute=True):
            domain.suspend()
            domain.save()
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual(state.desired_revision, before.desired_revision + 1)
        self.assertIsNotNone(state.revoke_requested_at)
        self.assertFalse(self.listed())
        before = self.settled()
        with self.captureOnCommitCallbacks(execute=True):
            binding.delete()  # the hold goes with it: a grant, not a revocation
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual((state.desired_revision, state.revoke_requested_at), (before.desired_revision + 1, None))
        before = self.settled()
        with self.captureOnCommitCallbacks(execute=True):
            ServiceDomain.objects.create(service=self.account.service, domain=domain)  # a held-off binding again
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual(state.desired_revision, before.desired_revision + 1)
        self.assertIsNotNone(state.revoke_requested_at)

    def test_a_value_left_out_of_a_partial_save_is_a_change_when_a_later_save_writes_it(self) -> None:
        domain = self.bound_domain(name="addon-" + self.account.domain)
        ServiceDomain.objects.create(service=self.account.service, domain=domain)
        before = self.settled()
        domain.name = self.account.domain  # assigned, not yet saved
        domain.suspend()
        with self.captureOnCommitCallbacks(execute=True):
            domain.save(update_fields=["status"])
        self.assertEqual(self.revision(), before.desired_revision + 1)
        before = self.settled()
        with self.captureOnCommitCallbacks(execute=True):
            domain.save(update_fields=["name"])  # the hold now matches the account's own domain
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual(state.desired_revision, before.desired_revision + 1)
        self.assertIsNotNone(state.revoke_requested_at)

    def test_a_binding_with_deferred_fields_moves_and_deletes_safely(self) -> None:
        domain = self.bound_domain(status="suspended")
        binding = ServiceDomain.objects.create(service=self.account.service, domain=domain)
        other = bind(make_account(make_server()))
        before = self.settled()
        moved = ServiceDomain.objects.only("id", "service_id").get(pk=binding.pk)
        moved.service = other.service
        with self.captureOnCommitCallbacks(execute=True):
            moved.save(update_fields=["service"])
        self.assertEqual(self.revision(), before.desired_revision + 1)  # the service it left is pushed too
        with self.captureOnCommitCallbacks(execute=True):
            ServiceDomain.objects.only("id", "service_id").get(pk=binding.pk).delete()
        self.assertFalse(ServiceDomain.objects.filter(pk=binding.pk).exists())

    def test_the_domain_receivers_are_connected(self) -> None:
        from django.apps import apps  # noqa: PLC0415
        from django.db.models.signals import post_delete, post_save  # noqa: PLC0415

        domain = apps.get_model("domains", "Domain")
        for signal, uid in (
            (post_save, "provisioning_sftp_on_domain_save"),
            (post_delete, "provisioning_sftp_on_domain_delete"),
        ):
            self.assertTrue(any(entry[0][0] == uid for entry in signal.receivers))
            self.assertTrue(signal.has_listeners(domain))


class OwnerGenerationTests(SiteCase):
    def test_a_check_that_began_before_the_owner_was_cleared_records_nothing(self) -> None:
        from apps.provisioning.tenant_verification import _owner_generations, record_sftp_identity  # noqa: PLC0415

        owners = _owner_generations(self.server, self.account.domain)
        sftp_push.sftp_account_changed(self.account, identity_changed=True)  # a restore began meanwhile
        receipt = {
            "domain_id": "1700000001",
            "owner": self.account.virtualmin_username,
            "uid": 1001,
            "home": f"/home/{self.account.virtualmin_username}",
        }
        record_sftp_identity(self.server, receipt, owners)
        self.account.refresh_from_db()
        self.assertEqual(self.account.sftp_native_identity, {})
        fresh = _owner_generations(self.server, self.account.domain)
        record_sftp_identity(self.server, receipt, fresh)
        self.account.refresh_from_db()
        self.assertEqual(self.account.sftp_native_identity["uid"], 1001)
        self.assertEqual(self.account.sftp_identity_generation, fresh[self.account.pk] + 1)

    def test_a_restore_elsewhere_keeps_the_accounts_own_owner(self) -> None:
        job = VirtualminProvisioningJob.objects.create(
            operation="restore_domain", server=make_server(), account=self.account, status="running"
        )
        with self.captureOnCommitCallbacks(execute=True):
            _restore_changed_sftp(job, identity_changed=True)
        self.account.refresh_from_db()
        self.assertTrue(self.account.sftp_native_identity)

    def test_failing_restore_bookkeeping_never_raises_into_the_runner(self) -> None:
        job = VirtualminProvisioningJob.objects.create(
            operation="restore_domain", server=self.server, account=self.account, status="running"
        )
        with patch.object(sftp_push, "sftp_account_changed", side_effect=RuntimeError("db gone")):
            _restore_changed_sftp(job, identity_changed=True)


class FollowUpTests(SiteCase):
    def test_a_failed_list_waits_for_its_retry_but_a_changed_list_is_pushed(self) -> None:
        from datetime import timedelta  # noqa: PLC0415

        from django.utils import timezone  # noqa: PLC0415

        wanted = sftp_push.list_digest(sftp_push.sftp_access_for(self.server))
        SftpNodeState.objects.filter(server=self.server).update(
            next_retry_at=timezone.now() + timedelta(minutes=4), failed_digest=wanted
        )
        with patch.object(sftp_push, "push_node", return_value=Ok({})) as push:
            sftp_push.reconcile([self.server])
            push.assert_not_called()
            entry = self.account.sftp_networks.get()
            with self.captureOnCommitCallbacks(execute=True):
                sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()  # its queued push was lost
            sftp_push.reconcile([self.server])
        push.assert_called_once()

    def test_deleting_the_service_requests_a_push_for_the_cascaded_account(self) -> None:
        before = self.revision()
        service = self.account.service
        with self.captureOnCommitCallbacks(execute=True):
            VirtualminAccount.objects.filter(pk=self.account.pk).delete()
        self.assertEqual(self.revision(), before + 1)
        self.assertTrue(type(service).objects.filter(pk=service.pk).exists())

    def test_confirming_the_same_owner_advances_the_generation(self) -> None:
        from apps.provisioning.tenant_verification import _owner_generations, record_sftp_identity  # noqa: PLC0415

        older = _owner_generations(self.server, self.account.domain)
        receipt = {
            "domain_id": "1700000001",
            "owner": self.account.virtualmin_username,
            "uid": 1001,
            "home": f"/home/{self.account.virtualmin_username}",
        }
        record_sftp_identity(self.server, receipt, dict(older))  # the newer check: same owner
        record_sftp_identity(self.server, {**receipt, "uid": 4242}, older)  # the older one, late
        self.account.refresh_from_db()
        self.assertEqual(self.account.sftp_native_identity["uid"], 1001)
