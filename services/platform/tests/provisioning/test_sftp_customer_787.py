"""The customer's File access read: eligibility for one account, and "applied" from the node's acknowledgement (#787)."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from apps.common.types import Err, Ok
from apps.provisioning import sftp_allowlist, sftp_customer, sftp_push
from apps.provisioning.sftp_allowlist_models import SftpNodeState
from apps.provisioning.virtualmin_migration_models import VirtualminMigration
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_sftp_push import SftpCase, bind, receipt


class OneAccountEligibilityTests(SftpCase):
    def listable(self) -> bool:
        return sftp_push._listable(self.server, VirtualminAccount.objects.filter(pk=self.account.pk)).exists()

    def access(self) -> sftp_push.FileAccess:
        return sftp_push.customer_file_access(VirtualminAccount.objects.get(pk=self.account.pk))

    def test_it_is_the_list_rule_for_one_account(self) -> None:
        self.assertEqual((self.access(), self.listable()), (sftp_push.FileAccess(True), True))
        cases: list[tuple[str, dict[str, Any]]] = [
            ("inactive", {"status": "suspended"}),
            ("held", {"tenant_hold_reason": "drift"}),
            ("held", {"restore_hold": "restore"}),
        ]
        for reason, fields in cases:
            with self.subTest(fields=fields):
                VirtualminAccount.objects.filter(pk=self.account.pk).update(**fields)
                self.assertEqual((self.access(), self.listable()), (sftp_push.FileAccess(False, reason), False))
                VirtualminAccount.objects.filter(pk=self.account.pk).update(
                    status="active", tenant_hold_reason="", restore_hold=""
                )
        type(self.account.service).objects.filter(pk=self.account.service_id).update(status="suspended")
        self.assertEqual((self.access(), self.listable()), (sftp_push.FileAccess(False, "disabled"), False))

    def test_a_restore_or_a_move_away_reads_as_moving(self) -> None:
        job = VirtualminProvisioningJob.objects.create(
            operation="restore_domain", server=self.server, account=self.account, status="running"
        )
        self.assertEqual((self.access().reason, self.listable()), ("moving", False))
        job.status = "completed"
        job.save(update_fields=["status"])
        VirtualminMigration.objects.create(
            account=self.account,
            source_server=self.server,
            target_server=make_server(),
            archive_name="a",
            status="quiescing",
        )
        self.assertEqual((self.access().reason, self.listable()), ("moving", False))

    def test_a_node_without_customer_sftp_is_unsupported(self) -> None:
        v3 = make_server("virtualmin-web-only-v3")
        self.assertEqual(sftp_push.customer_file_access(make_account(v3)).reason, "unsupported")

    def test_one_account_is_judged_without_reading_the_other_accounts_work(self) -> None:
        def counted() -> int:
            account = VirtualminAccount.objects.select_related("server").get(pk=self.account.pk)
            with CaptureQueriesContext(connection) as queries:
                sftp_push.customer_file_access(account)
            return len(queries)

        before = counted()
        for _ in range(3):
            other = bind(make_account(self.server))
            VirtualminProvisioningJob.objects.create(
                operation="restore_domain", server=self.server, account=other, status="running"
            )
        self.assertEqual(counted(), before)


class ApplyStateTests(SftpCase):
    def answering(self, *answers: Any) -> None:
        replies = iter(answers)

        def send(_server: object, plan: sftp_push.PushPlan) -> Any:
            answer = next(replies)
            return answer(plan) if callable(answer) else answer

        patcher = patch.object(sftp_push, "_send", side_effect=send)
        patcher.start()
        self.addCleanup(patcher.stop)

    def state(self) -> str:
        return str(sftp_customer.apply_state(VirtualminAccount.objects.get(pk=self.account.pk))["state"])

    def push(self, **fields: Any) -> None:
        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation, **fields)))
        sftp_push.push_node(self.server)

    def test_an_acknowledged_entry_is_applied_and_a_change_is_pending_until_acknowledged(self) -> None:
        self.assertEqual(self.state(), "pending")
        self.push()
        self.assertEqual(self.state(), "applied")
        acked = SftpNodeState.objects.get(server=self.server).applied_accounts
        self.assertEqual(set(acked["entries"]), {str(self.account.pk)})
        with self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.add_network(self.account.pk, "9.9.9.9").unwrap()
        self.assertEqual(self.state(), "pending")
        self.push()
        self.assertEqual(self.state(), "applied")

    def test_push_before_bind_and_bind_before_push(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(sftp_native_identity={})
        self.push()  # the list went out without the unbound account
        self.assertEqual(self.state(), "setting_up")
        bind(self.account)
        self.assertEqual(self.state(), "pending")
        self.push()
        self.assertEqual(self.state(), "applied")

    def test_an_exclusion_acknowledged_during_quiescence_then_rolled_back_is_not_applied(self) -> None:
        self.push()
        move = VirtualminMigration.objects.create(
            account=self.account,
            source_server=self.server,
            target_server=make_server(),
            archive_name="a",
            status="quiescing",
        )
        self.push()  # acknowledged without the account
        move.status = "rolled_back"
        move.save(update_fields=["status"])
        self.assertEqual(self.state(), "pending")
        self.push()
        self.assertEqual(self.state(), "applied")

    def test_an_overtaken_exclusion_never_hides_behind_an_older_inclusion(self) -> None:
        self.push()  # generation 1 includes the account
        move = VirtualminMigration.objects.create(
            account=self.account,
            source_server=self.server,
            target_server=make_server(),
            archive_name="a",
            status="quiescing",
        )

        def overtaken(plan: sftp_push.PushPlan) -> Any:
            sftp_push.build_push(self.server)  # generation 3 is allocated before 2 settles
            return Ok(receipt(plan.accounts, plan.generation))

        self.answering(overtaken)
        sftp_push.push_node(self.server)  # generation 2 (without the account) is discarded: no longer in flight
        move.status = "rolled_back"
        move.save(update_fields=["status"])
        self.assertEqual(self.state(), "applying")

    def test_a_replacement_machine_behind_the_row_is_not_credited(self) -> None:
        self.push()
        self.server.hostname = "rebuilt.example.test"
        self.server.save()
        bind(VirtualminAccount.objects.get(pk=self.account.pk))  # rebound on the new machine before its push settles
        self.assertEqual(self.state(), "pending")

    def test_a_changed_domain_id_alone_is_not_applied(self) -> None:
        self.push()
        bind(self.account, domain_id="1700000002")
        self.assertEqual(self.state(), "pending")

    def test_an_omission_and_a_listener_failure_are_said(self) -> None:
        self.push(omitted=[{"user": self.account.virtualmin_username, "reason": "home_mode"}])
        self.assertEqual(self.state(), "omitted")
        self.push(listener="stopped")
        self.assertEqual(self.state(), "listener_failed")

    def test_a_failed_push_is_retrying_and_a_removal_is_revoking_until_acknowledged(self) -> None:
        with self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.add_network(self.account.pk, "9.9.9.9").unwrap()
        self.answering(Ok({"status": "refused", "reason": "accounts_invalid"}))
        sftp_push.push_node(self.server)
        details = sftp_customer.apply_state(VirtualminAccount.objects.get(pk=self.account.pk))
        self.assertEqual(details["state"], "retrying")
        self.assertIsNotNone(details["next_retry_at"])
        self.push()
        for entry in list(self.account.sftp_networks.all()):
            with self.captureOnCommitCallbacks(execute=True):
                sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()
        self.assertEqual(self.state(), "revoking")
        self.push()
        self.assertEqual(self.state(), "none")


class RevocationEvidenceTests(ApplyStateTests):
    def remove_all(self) -> None:
        for entry in list(self.account.sftp_networks.all()):
            with self.captureOnCommitCallbacks(execute=True):
                sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()

    def test_a_lost_inclusion_receipt_then_a_removal_is_not_called_done(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(sftp_native_identity={})
        self.push()  # acknowledged without the unbound account
        bind(self.account)
        self.answering(Err("Node helper outcome unknown (deadline)"))  # it may have applied the inclusion
        sftp_push.push_node(self.server)
        self.remove_all()
        self.assertEqual(self.state(), "revoking")
        self.push()
        self.assertEqual(self.state(), "none")

    def test_a_state_settled_before_per_account_evidence_is_not_proof(self) -> None:
        self.push()
        SftpNodeState.objects.filter(server=self.server).update(applied_accounts={})  # as the upgrade leaves it
        self.remove_all()
        self.assertEqual(self.state(), "revoking")

    def test_an_account_never_granted_has_nothing_to_revoke(self) -> None:
        fresh = bind(make_account(self.server))
        self.answering(Err("Node helper outcome unknown (deadline)"))
        sftp_push.push_node(self.server)
        self.assertEqual(sftp_customer.apply_state(VirtualminAccount.objects.get(pk=fresh.pk))["state"], "none")


class DetailsTests(SftpCase):
    def test_the_read_carries_no_secret_and_says_when_the_key_is_not_known(self) -> None:
        details = sftp_customer.file_access_details(self.account)
        self.assertEqual(details["access"], "available")
        self.assertEqual((details["port"], details["username"]), (2222, self.account.virtualmin_username))
        self.assertEqual(details["host"], self.server.hostname)
        self.assertEqual(details["fingerprint"], "")
        self.assertNotIn("password", str(details).lower())
        (network,) = details["networks"]
        self.assertEqual((network["network"], network["expired"]), ("8.8.8.8/32", False))

    def test_the_fingerprint_is_the_enrolled_ed25519_key(self) -> None:
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        type(self.server).objects.filter(pk=self.server.pk).update(imported_ssh_host_keys=key)
        self.server.refresh_from_db()
        from apps.provisioning.sftp_keys import fingerprint  # noqa: PLC0415

        self.assertEqual(sftp_customer.server_key_fingerprint(self.server), fingerprint(key))
        self.assertTrue(sftp_customer.server_key_fingerprint(self.server).startswith("SHA256:"))

    def test_an_expired_entry_is_listed_as_expired(self) -> None:
        sftp_allowlist.add_network(self.account.pk, "9.9.9.9", now=timezone.now() - sftp_allowlist.NETWORK_LIFETIME)
        expired = [row for row in sftp_customer.file_access_details(self.account)["networks"] if row["expired"]]
        self.assertEqual([row["network"] for row in expired], ["9.9.9.9/32"])
