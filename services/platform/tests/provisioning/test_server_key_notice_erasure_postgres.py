"""A GDPR erasure racing the move notice's queueing leaves the person's address in no stored email (#787).

The queueing reads the customer and stores an email to its address; the erasure scrubs every stored email that
names the person and anonymises the customer. Both take the customer row lock (the erasure before it scrubs), so
whichever commits first, no email keeps the address: an erasure that comes second scrubs the queued email, and a
queueing that comes second sees the customer erased and stores nothing. Independent PostgreSQL connections, since
SQLite has no row locks to wait on.
"""

from __future__ import annotations

import uuid
from contextlib import ExitStack
from threading import Event
from time import monotonic, sleep
from typing import Any
from unittest import skipUnless
from unittest.mock import patch

from django.core.management import call_command
from django.db import connection, transaction
from django.db.models import Q
from django.test import TransactionTestCase

from apps.audit.models import ComplianceLog
from apps.audit.services import GDPRDeletionService
from apps.customers.models import Customer
from apps.notifications.models import EmailLog, recipient_digest_term
from apps.provisioning import server_key_notice, sftp_push
from apps.provisioning.server_key_notice_models import NoticeStatus, ServerKeyNotice
from apps.provisioning.sftp_customer import server_key_fingerprint
from apps.users.models import CustomerMembership, User
from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_server_key_notice_787 import keyed
from tests.provisioning.test_sftp_push import CONNECTION, bind


@skipUnless(connection.vendor == "postgresql", "Row-lock waits between erasure and queueing require PostgreSQL")
class NoticeQueueErasurePostgreSQLTests(TransactionTestCase):
    def setUp(self) -> None:
        call_command("setup_email_templates", verbosity=0)
        self.enterContext(patch("django_q.tasks.async_task"))  # the pipeline's worker is not under test
        self.enterContext(patch("apps.provisioning.virtualmin_security.connection_identity", return_value=CONNECTION))
        self.enterContext(patch.object(sftp_push, "_enqueue"))
        target = keyed(make_server())
        self.account = bind(make_account(target))
        self.customer = Customer.all_objects.get(pk=self.account.service.customer_id)
        self.address = self.customer.primary_email
        person = User.objects.create_user(email=self.address, password="x-pass-787")  # a test fixture
        CustomerMembership.objects.create(user=person, customer=self.customer, role="owner", is_primary=True)
        self.request_pk = (
            GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap().pk
        )
        self.notice = ServerKeyNotice.objects.create(
            account=self.account,
            cause_kind="cutover",
            cause_id=str(uuid.uuid4()),
            from_server=make_server(),
            to_server=target,
            fingerprint=server_key_fingerprint(target),
            status=NoticeStatus.PENDING,
        )

    def addressed(self) -> list[Any]:
        """Stored emails that still name the person, by address or by recipient digest."""
        names = Q(to_addr__iexact=self.address) | Q(recipient_hashes__contains=recipient_digest_term(self.address))
        return list(EmailLog.objects.filter(names).values_list("pk", flat=True))

    def erase(self) -> Any:
        return GDPRDeletionService.process_deletion_request(ComplianceLog.objects.get(pk=self.request_pk))

    def deliver(self) -> bool:
        return server_key_notice.deliver(self.notice.pk)

    def notice_emails(self) -> Any:
        return EmailLog.objects.filter(template_key__in=server_key_notice.TEMPLATES)

    @staticmethod
    def waited_on(pid: int, blocker: int, pending: Any, tables: tuple[str, ...]) -> str | None:
        """The statement the worker waited on behind `blocker`, or None when it finished without waiting.

        A COMMIT counts: Django's foreign keys are deferred, so an insert's check of the customer row waits there.
        """
        try:
            return wait_for_blocker(pid, blocker, pending, table=(*tables, "COMMIT"), operation="")
        except AssertionError:
            if not pending.done():
                raise
            return None

    @staticmethod
    def wait_behind(pid: int, blockers: set[int], pending: Any) -> None:
        """Until the worker waits on a lock held, or queued for, by one of `blockers` (a second waiter on a row
        queues behind the first, not behind the holder)."""
        deadline = monotonic() + 10
        while monotonic() < deadline:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_stat_clear_snapshot()")
                cursor.execute(
                    "SELECT wait_event_type, pg_blocking_pids(pid) FROM pg_stat_activity WHERE pid = %s", [pid]
                )
                sample = cursor.fetchone()
            if sample and sample[0] == "Lock" and blockers & set(sample[1]):
                return
            if pending.done():
                raise AssertionError(f"Worker completed without waiting: {pending.result()!r}")
            sleep(0.01)
        raise AssertionError(f"Worker {pid} did not wait behind {blockers}")

    def test_without_a_race_the_erasure_scrubs_the_queued_email(self) -> None:
        self.assertTrue(self.deliver())
        self.assertEqual(self.notice_emails().filter(to_addr__iexact=self.address).count(), 1)  # names the person
        self.assertTrue(self.erase().is_ok())
        self.assertIsNotNone(Customer.all_objects.get(pk=self.customer.pk).anonymized_at)
        self.assertEqual(self.addressed(), [])

    def test_a_queueing_that_waits_for_the_erasure_stores_nothing(self) -> None:
        with ExitStack() as workers:
            with transaction.atomic():
                blocker = backend_pid()
                self.assertTrue(self.erase().is_ok())  # its locks are held until this block commits
                pid, queued = workers.enter_context(database_worker(self.deliver))
                waited = self.waited_on(pid, blocker, queued, (Customer._meta.db_table, EmailLog._meta.db_table))
            delivered = queued.result(timeout=10)
        self.assertEqual(self.addressed(), [])
        self.assertFalse(self.notice_emails().exists())
        self.assertFalse(delivered)
        self.assertEqual(ServerKeyNotice.objects.get(pk=self.notice.pk).status, NoticeStatus.EXPIRED)
        # It waited on the customer row before reading it, not at its commit.
        self.assertTrue(str(waited).lstrip().startswith("SELECT"), waited)
        self.assertIn(Customer._meta.db_table, str(waited))

    def test_an_erasure_that_waits_for_the_queueing_scrubs_its_email(self) -> None:
        entered, release = Event(), Event()
        real = server_key_notice._queue_email

        def hold(*args: Any) -> Any:
            log = real(*args)  # stored, not committed
            entered.set()
            if not release.wait(10):
                raise AssertionError("The queueing was not released")
            return log

        with patch.object(server_key_notice, "_queue_email", side_effect=hold), ExitStack() as workers:
            queue_pid, queued = workers.enter_context(database_worker(self.deliver))
            try:
                self.assertTrue(entered.wait(10))
                erase_pid, erased = workers.enter_context(database_worker(self.erase))
                waited = self.waited_on(erase_pid, queue_pid, erased, (Customer._meta.db_table,))
            finally:
                release.set()
            self.assertTrue(queued.result(timeout=10))
            self.assertTrue(erased.result(timeout=10).is_ok())
        self.assertEqual(self.notice_emails().count(), 1)
        self.assertEqual(self.addressed(), [])
        self.assertIn(Customer._meta.db_table, str(waited))  # the erasure waited on the customer row

    def test_a_contact_change_in_flight_is_read_by_the_erasure_after_it_waits(self) -> None:
        """The erasure reads who the person is only once it holds the customer: a new address is scrubbed too."""
        changed = "new.contact@example.test"
        with ExitStack() as workers:
            with transaction.atomic():
                editor = backend_pid()
                Customer.all_objects.select_for_update().get(pk=self.customer.pk)
                Customer.all_objects.filter(pk=self.customer.pk).update(primary_email=changed)
                queue_pid, queued = workers.enter_context(database_worker(self.deliver))
                wait_for_blocker(queue_pid, editor, queued, table=Customer._meta.db_table)
                erase_pid, erased = workers.enter_context(database_worker(self.erase))
                self.wait_behind(erase_pid, {editor, queue_pid}, erased)
            self.assertTrue(queued.result(timeout=10))
            self.assertTrue(erased.result(timeout=10).is_ok())
        self.assertEqual(self.notice_emails().count(), 1)
        for address in (self.address, changed):
            with self.subTest(address=address):
                names = Q(to_addr__iexact=address) | Q(recipient_hashes__contains=recipient_digest_term(address))
                self.assertFalse(EmailLog.objects.filter(names).exists())
