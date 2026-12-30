"""Telling a customer their site moved, with the key its SFTP listener now serves (#787, plan D-4, commit 6b).

The email pipeline delivers and retries the notice's one email; its dispatch gate checks the notice again right
before the provider. These tests drive the real pipeline with the provider replaced.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any
from unittest.mock import patch

from django.core.management import call_command
from django.db import DatabaseError
from django.utils import timezone

from apps.notifications.models import EmailLog
from apps.notifications.tasks import send_email_task
from apps.provisioning import server_key_notice, sftp_push
from apps.provisioning.server_key_notice_models import NoticeBranch, NoticeStatus, ServerKeyNotice
from apps.provisioning.sftp_allowlist_models import SftpNodeState
from apps.provisioning.sftp_keys import fingerprint
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminServer
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_sftp_push import SftpCase

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
OTHER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGUTpP7lzSa15ERWR6tBEO9DSXiWNsEVcDm+01OF6fmI"
PROVIDER = "django.core.mail.EmailMultiAlternatives.send"


def keyed(server: VirtualminServer, key: str = KEY) -> VirtualminServer:
    VirtualminServer.objects.filter(pk=server.pk).update(imported_ssh_host_keys=key)
    server.refresh_from_db()
    return server


class NoticeCase(SftpCase):
    def setUp(self) -> None:
        super().setUp()
        call_command("setup_email_templates", verbosity=0)
        self.enterContext(patch("django_q.tasks.async_task"))  # the tests run the email worker themselves
        self.provider = self.enterContext(patch(PROVIDER, autospec=True, return_value=1))
        self.target = keyed(make_server())

    def move(self, to: VirtualminServer, *, cause: Any = None, save: bool = True) -> Any:
        """A committed move to `to`, the way the move contracts call the hook."""
        account = VirtualminAccount.objects.get(pk=self.account.pk)
        previous = account.server_id
        identifier = cause or uuid.uuid4()
        with self.captureOnCommitCallbacks(execute=True):
            if save:
                VirtualminAccount.objects.filter(pk=account.pk).update(server=to)
            sftp_push.sftp_account_changed(
                account, previous_server_id=previous, identity_changed=True, cause=("cutover", identifier)
            )
        return identifier

    def notices(self) -> list[ServerKeyNotice]:
        return list(ServerKeyNotice.objects.filter(account=self.account).order_by("created_at"))

    def status(self, cause: Any) -> str:
        return str(ServerKeyNotice.objects.get(account=self.account, cause_id=str(cause)).status)

    def dispatch(self) -> list[dict[str, Any]]:
        """The email worker sends every queued move email, as the queue would."""
        queued = EmailLog.objects.filter(status="queued", template_key__in=server_key_notice.TEMPLATES)
        return [send_email_task(str(log.pk)) for log in queued]

    def delivered(self) -> list[EmailLog]:
        return list(EmailLog.objects.filter(status="sent", template_key__in=server_key_notice.TEMPLATES))

    def next_pass(self) -> None:
        with self.captureOnCommitCallbacks(execute=True):
            server_key_notice.reconcile_notices()


class MoveNoticeTests(NoticeCase):
    def test_a_committed_move_queues_one_email_with_the_targets_host_and_key(self) -> None:
        self.move(self.target)
        (notice,) = self.notices()
        self.assertEqual((notice.status, notice.branch), (NoticeStatus.QUEUED, NoticeBranch.SFTP))
        self.assertEqual(notice.fingerprint, fingerprint(KEY))
        self.dispatch()
        (log,) = self.delivered()
        self.assertEqual(log.template_key, "site_moved_server_key")
        body = log.get_decrypted_body_text()
        self.assertIn(fingerprint(KEY), body)
        self.assertIn(self.target.hostname, body)  # the machine itself, not a name that may still point back
        self.next_pass()
        self.assertEqual(self.notices()[0].status, NoticeStatus.SENT)

    def test_a_staged_change_or_a_call_without_a_cause_writes_nothing(self) -> None:
        self.move(self.target, save=False)  # the server was never saved: a reprovisioning stage
        with self.captureOnCommitCallbacks(execute=True):
            sftp_push.sftp_account_changed(self.account, previous_server_id=make_server().pk, identity_changed=True)
        self.assertEqual(self.notices(), [])

    def test_a_repeated_verification_of_the_same_move_sends_nothing_more(self) -> None:
        cause = self.move(self.target)
        account = VirtualminAccount.objects.get(pk=self.account.pk)
        with self.captureOnCommitCallbacks(execute=True):
            sftp_push.sftp_account_changed(account, previous_server_id=self.server.pk, cause=("cutover", cause))
        self.dispatch()
        self.assertEqual((len(self.notices()), len(self.delivered())), (1, 1))

    def test_there_and_back_again_sends_two(self) -> None:
        self.move(self.target)
        self.dispatch()
        self.move(keyed(self.server, OTHER_KEY))
        self.dispatch()
        (first, second) = sorted(self.delivered(), key=lambda log: log.sent_at)
        self.assertIn(fingerprint(KEY), first.get_decrypted_body_text())
        self.assertIn(fingerprint(OTHER_KEY), second.get_decrypted_body_text())

    def test_a_deferred_move_overtaken_by_the_way_back_sends_only_the_way_back(self) -> None:
        first = self.move(make_server())  # no key enrolled there yet
        self.assertEqual(self.status(first), NoticeStatus.DEFERRED)
        back = self.move(keyed(self.server))
        self.next_pass()
        self.dispatch()
        self.assertEqual((self.status(first), self.status(back)), (NoticeStatus.SUPERSEDED, NoticeStatus.QUEUED))
        self.assertEqual(len(self.delivered()), 1)

    def test_an_older_notice_to_the_same_server_never_sends_after_a_newer_move(self) -> None:
        unkeyed = make_server()
        first = self.move(unkeyed)  # deferred: no key there yet
        self.move(keyed(self.server))
        self.dispatch()  # told about the way back
        third = self.move(unkeyed)  # deferred again, to the same server as the first
        keyed(unkeyed, OTHER_KEY)
        self.next_pass()
        self.dispatch()
        self.assertEqual((self.status(first), self.status(third)), (NoticeStatus.SUPERSEDED, NoticeStatus.QUEUED))
        self.assertEqual(len(self.delivered()), 2)

    def test_an_unenrolled_target_defers_until_its_key_is_enrolled(self) -> None:
        unkeyed = make_server()
        cause = self.move(unkeyed)
        self.next_pass()
        self.assertEqual(self.status(cause), NoticeStatus.DEFERRED)
        keyed(unkeyed)
        self.next_pass()
        self.dispatch()
        (log,) = self.delivered()
        self.assertIn(fingerprint(KEY), log.get_decrypted_body_text())

    def test_a_suspended_account_waits_and_is_told_once_active_but_never_after_30_days(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        cause = self.move(self.target)
        self.assertEqual(self.status(cause), NoticeStatus.PENDING)
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="active")
        self.next_pass()
        self.dispatch()
        self.assertEqual(len(self.delivered()), 1)
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        late = self.move(keyed(make_server(), OTHER_KEY))
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="active")  # reactivated after day 30
        month_later = timezone.now() + timedelta(days=31)
        with patch("apps.provisioning.server_key_notice.timezone.now", return_value=month_later):
            self.next_pass()
        self.dispatch()
        self.assertEqual(self.status(late), NoticeStatus.EXPIRED)
        self.assertEqual(len(self.delivered()), 1)

    def test_a_customer_without_an_address_waits_until_one_is_set(self) -> None:
        customer = self.account.service.customer
        type(customer).objects.filter(pk=customer.pk).update(primary_email="")
        cause = self.move(self.target)
        self.assertEqual(self.status(cause), NoticeStatus.PENDING)
        type(customer).objects.filter(pk=customer.pk).update(primary_email="owner@example.test")
        self.next_pass()
        self.dispatch()
        self.assertEqual(len(self.delivered()), 1)

    def test_a_failing_notice_never_breaks_the_moves_other_commit_work(self) -> None:
        before = SftpNodeState.objects.get(server=self.server).desired_revision
        with patch.object(server_key_notice, "deliver", side_effect=DatabaseError("notice store down")):
            self.move(self.target)
        # The move's SFTP push, requested by the hook after the notice's, was still recorded.
        self.assertEqual(SftpNodeState.objects.get(server=self.server).desired_revision, before + 1)
        self.assertEqual(self.notices()[0].status, NoticeStatus.PENDING)
        self.next_pass()
        self.assertEqual(self.notices()[0].status, NoticeStatus.QUEUED)


class DispatchGateTests(NoticeCase):
    def test_a_key_replaced_or_a_move_before_dispatch_stops_the_email_for_good(self) -> None:
        for change in ("key", "move"):
            with self.subTest(change=change):
                ServerKeyNotice.objects.all().delete()
                VirtualminAccount.objects.filter(pk=self.account.pk).update(server=self.server)
                target = keyed(make_server())
                cause = self.move(target)
                queued = ServerKeyNotice.objects.get(cause_id=str(cause)).email_log_id
                if change == "key":
                    keyed(target, OTHER_KEY)
                else:
                    VirtualminAccount.objects.filter(pk=self.account.pk).update(server=make_server())
                self.provider.reset_mock()
                self.dispatch()
                self.provider.assert_not_called()
                self.assertEqual(self.status(cause), NoticeStatus.SUPERSEDED)
                log = EmailLog.objects.get(pk=queued)
                self.assertEqual((log.status, log.provider_response.get("permanent_failure")), ("failed", True))

    def test_a_retryable_failure_is_retried_by_the_email_queue_alone(self) -> None:
        self.move(self.target)
        self.provider.side_effect = [ConnectionError("smtp down"), 1]
        self.dispatch()
        (notice,) = self.notices()
        self.assertEqual(notice.status, NoticeStatus.QUEUED)
        self.next_pass()  # the notice pass does not queue a second email for it
        self.assertEqual(EmailLog.objects.filter(template_key__in=server_key_notice.TEMPLATES).count(), 1)
        keyed(self.target, OTHER_KEY)  # the key is replaced before the retry
        EmailLog.objects.update(status="queued", next_attempt_at=timezone.now() - timedelta(minutes=1))
        self.dispatch()
        self.assertEqual(self.delivered(), [])  # the retry met the gate and never told the old key
        self.assertEqual(self.notices()[0].status, NoticeStatus.SUPERSEDED)

    def test_an_account_suspended_before_dispatch_waits_and_gets_one_new_email_later(self) -> None:
        cause = self.move(self.target)
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        self.dispatch()
        self.assertEqual(self.status(cause), NoticeStatus.PENDING)
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="active")
        self.next_pass()
        self.dispatch()
        self.assertEqual(len(self.delivered()), 1)

    def test_a_target_that_takes_up_sftp_before_dispatch_gets_the_sftp_email_and_its_key_is_kept(self) -> None:
        v3 = keyed(make_server("virtualmin-web-only-v3"))
        cause = self.move(v3)
        self.assertEqual(ServerKeyNotice.objects.get(cause_id=str(cause)).branch, NoticeBranch.NO_FILE_ACCESS)
        VirtualminServer.objects.filter(pk=v3.pk).update(security_policy_version="virtualmin-web-only-v4")
        self.dispatch()  # the no-file-access email would be wrong now
        self.next_pass()
        self.dispatch()
        (log,) = self.delivered()
        self.assertEqual(log.template_key, "site_moved_server_key")
        notice = ServerKeyNotice.objects.get(cause_id=str(cause))
        self.assertEqual((notice.branch, notice.fingerprint), (NoticeBranch.SFTP, fingerprint(KEY)))
        self.assertIn(notice.fingerprint, log.get_decrypted_body_text())

    def test_an_address_that_refused_is_never_tried_again_but_a_new_address_gets_one_email(self) -> None:
        cause = self.move(self.target)
        EmailLog.objects.update(status="failed", provider_response={"permanent_failure": True})
        for _ in range(3):
            self.next_pass()
        self.assertEqual(self.status(cause), NoticeStatus.EXPIRED)
        self.assertEqual(EmailLog.objects.filter(template_key__in=server_key_notice.TEMPLATES).count(), 1)
        ServerKeyNotice.objects.all().delete()
        EmailLog.objects.all().delete()
        cause = self.move(keyed(make_server(), OTHER_KEY))
        EmailLog.objects.update(status="failed", provider_response={"permanent_failure": True})
        customer = self.account.service.customer
        type(customer).objects.filter(pk=customer.pk).update(primary_email="new-owner@example.test")
        self.next_pass()
        self.dispatch()
        (log,) = self.delivered()
        self.assertEqual(log.to_addr, "new-owner@example.test")

    def test_an_email_no_longer_on_record_is_not_sent_again(self) -> None:
        cause = self.move(self.target)
        EmailLog.objects.all().delete()  # purged by retention before the notice pass saw its outcome
        self.next_pass()
        self.assertEqual(self.status(cause), NoticeStatus.EXPIRED)
        self.assertFalse(EmailLog.objects.exists())

    def test_an_email_cancelled_by_an_erasure_is_never_replaced(self) -> None:
        cause = self.move(self.target)
        EmailLog.objects.update(
            status="failed",
            to_addr="erased@erased.invalid",
            provider_response={"erased": True, "permanent_failure": True},
        )
        for _ in range(2):
            self.next_pass()
        self.assertEqual(self.status(cause), NoticeStatus.EXPIRED)
        self.assertEqual(EmailLog.objects.count(), 1)

    def test_an_erased_customer_is_never_mailed_and_a_deleted_one_waits_without_new_emails(self) -> None:
        customer = self.account.service.customer
        type(customer).all_objects.filter(pk=customer.pk).update(anonymized_at=timezone.now())
        erased = self.move(self.target)
        self.assertEqual(self.status(erased), NoticeStatus.EXPIRED)
        self.assertFalse(EmailLog.objects.exists())
        type(customer).all_objects.filter(pk=customer.pk).update(anonymized_at=None, deleted_at=timezone.now())
        deleted = self.move(keyed(make_server(), OTHER_KEY))
        for _ in range(3):
            self.next_pass()
        self.assertEqual(self.status(deleted), NoticeStatus.PENDING)
        self.assertFalse(EmailLog.objects.exists())
        type(customer).all_objects.filter(pk=customer.pk).update(deleted_at=None)  # restored
        self.next_pass()
        self.dispatch()
        self.assertEqual(len(self.delivered()), 1)

    def test_an_accepted_email_that_soft_bounced_counts_as_sent(self) -> None:
        cause = self.move(self.target)
        EmailLog.objects.update(status="soft_bounced", sent_at=timezone.now())
        self.next_pass()
        self.assertEqual(self.status(cause), NoticeStatus.SENT)

    def test_a_new_address_or_owner_or_a_delivery_block_before_dispatch_stops_the_stored_email(self) -> None:
        from django.db.models import QuerySet  # noqa: PLC0415

        from apps.customers.models import Customer  # noqa: PLC0415
        from apps.notifications.models import EmailSuppression  # noqa: PLC0415
        from apps.provisioning.service_models import Service  # noqa: PLC0415

        customer = self.account.service.customer
        new_owner = Customer.objects.create(name="New", customer_type="individual", primary_email="next@example.test")
        changes = {
            "address": lambda: type(customer).objects.filter(pk=customer.pk).update(primary_email="moved@example.test"),
            # The plain queryset stands in for a transfer that passed its own fences.
            "owner": lambda: QuerySet(model=Service).filter(pk=self.account.service_id).update(customer=new_owner),
            "block": lambda: EmailSuppression.suppress(
                Service.objects.get(pk=self.account.service_id).customer.primary_email, "hard_bounce"
            ),
        }
        for change, apply in changes.items():
            with self.subTest(change=change):
                ServerKeyNotice.objects.all().delete()
                EmailLog.objects.all().delete()
                cause = self.move(keyed(make_server()))
                apply()
                self.provider.reset_mock()
                self.dispatch()
                self.provider.assert_not_called()
                self.assertEqual(self.status(cause), NoticeStatus.PENDING)  # a new email goes to whoever is current

    def test_a_move_email_no_notice_owns_never_goes_out_and_other_email_passes(self) -> None:
        self.move(self.target)
        log = EmailLog.objects.get(template_key="site_moved_server_key")
        ServerKeyNotice.objects.all().delete()
        self.dispatch()
        self.provider.assert_not_called()
        log.refresh_from_db()
        self.assertEqual(log.status, "failed")
        self.assertTrue(server_key_notice.server_key_dispatch_allowed(str(uuid.uuid4()), None))

    def test_each_pass_tries_the_least_recently_tried_so_none_starves(self) -> None:
        for _ in range(3):
            other = make_account(self.server)
            VirtualminAccount.objects.filter(pk=other.pk).update(status="suspended")
            with self.captureOnCommitCallbacks(execute=True):
                VirtualminAccount.objects.filter(pk=other.pk).update(server=self.target)
                sftp_push.sftp_account_changed(
                    other, previous_server_id=self.server.pk, cause=("cutover", uuid.uuid4())
                )
        with patch.object(server_key_notice, "deliver"):  # its first attempt is lost: it waits like the others
            cause = self.move(self.target)
        with patch.object(server_key_notice, "NOTICES_PER_PASS", 2):
            for _ in range(3):
                self.next_pass()
        self.assertEqual(self.status(cause), NoticeStatus.QUEUED)


class NoFileAccessBranchTests(NoticeCase):
    def test_a_target_without_customer_sftp_says_so_with_no_key_even_with_an_enrolled_admin_key(self) -> None:
        v3 = keyed(make_server("virtualmin-web-only-v3"))
        cause = self.move(v3)
        self.dispatch()
        (log,) = self.delivered()
        self.assertEqual(log.template_key, "site_moved_no_file_access")
        self.assertNotIn(fingerprint(KEY), log.get_decrypted_body_text())
        notice = ServerKeyNotice.objects.get(cause_id=str(cause))
        self.assertEqual((notice.branch, notice.fingerprint), (NoticeBranch.NO_FILE_ACCESS, ""))


class ReconcileTaskTests(NoticeCase):
    def test_the_five_minute_task_runs_the_notice_pass_and_survives_its_fault(self) -> None:
        with patch.object(server_key_notice, "reconcile_notices", return_value=3):
            self.assertEqual(sftp_push.reconcile_task()["notices"], 3)
        with patch.object(server_key_notice, "reconcile_notices", side_effect=RuntimeError("boom")):
            self.assertNotIn("notices", sftp_push.reconcile_task())


class CauseCallersTests(SftpCase):
    def test_only_the_four_move_commits_pass_a_cause(self) -> None:
        # Reprovisioning (a staged server), retry settlement and staff discovery are no customer-visible move.
        import re  # noqa: PLC0415
        from pathlib import Path  # noqa: PLC0415

        root = Path(sftp_push.__file__).resolve().parent
        calls = re.compile(r"sftp_account_changed\((?:[^()]|\([^()]*\))*\)", re.DOTALL)
        passing = sorted(
            f"{path.name}:{source[: match.start()].count(chr(10)) + 1}"
            for path in root.glob("*.py")
            for source in [path.read_text(encoding="utf-8")]
            for match in calls.finditer(source)
            if "cause=" in match.group(0) and not source[: match.start()].rstrip().endswith("def")
        )
        self.assertEqual(
            [entry.split(":")[0] for entry in passing],
            [
                "component_cutover.py",
                "virtualmin_migration_service.py",
                "virtualmin_migration_service.py",
                "virtualmin_recovery_service.py",
            ],
            passing,
        )


def _native_check() -> Any:
    """The native acceptance's read-only server-key check (#787 commit 11b), loaded as the operator runs it."""
    import importlib.util  # noqa: PLC0415
    import sys  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    path = Path(__file__).resolve().parents[4] / "tests/virtualmin_lab/native/server_key_notice_check.py"
    spec = importlib.util.spec_from_file_location("server_key_notice_check_in_platform", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class NativeCheckTests(NoticeCase):
    """The check reads what the section shows and the email as stored (sealed), never a raw column."""

    def test_it_passes_on_a_sent_notice_whose_sealed_email_carries_the_key(self) -> None:
        check = _native_check()
        self.move(self.target)
        self.dispatch()
        self.assertNotIn(fingerprint(KEY), EmailLog.objects.get(template_key="site_moved_server_key").body_text)
        with patch.object(check, "scan", return_value=fingerprint(KEY)) as scan:
            result = check.evidence(self.account.domain)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["file_access"], fingerprint(KEY))
        scan.assert_called_once_with(result["host"])
        with patch.object(check, "scan", return_value=fingerprint(OTHER_KEY)):
            self.assertTrue(check.evidence(self.account.domain)["problems"])

    def test_it_refuses_when_the_section_would_show_no_key(self) -> None:
        check = _native_check()
        self.move(self.target)
        self.dispatch()
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        with (
            patch.object(check, "scan", return_value=fingerprint(KEY)),
            self.assertRaisesMessage(ValueError, "File access"),
        ):
            check.evidence(self.account.domain)


class NativeCheckEvidenceTests(NoticeCase):
    def test_a_failed_email_is_refused_and_the_evidence_names_the_email(self) -> None:
        check = _native_check()
        self.move(self.target)
        self.dispatch()
        log = EmailLog.objects.get(template_key="site_moved_server_key")
        with patch.object(check, "scan", return_value=fingerprint(KEY)):
            result = check.evidence(self.account.domain)
        self.assertEqual((result["email"], result["email_status"]), (str(log.pk), "sent"))
        EmailLog.objects.filter(pk=log.pk).update(status="failed")
        with patch.object(check, "scan", return_value=fingerprint(KEY)), self.assertRaisesMessage(ValueError, "failed"):
            check.evidence(self.account.domain)
