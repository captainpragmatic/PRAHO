"""A GDPR erasure racing a maintenance notice leaves the person's address in no stored email (#787).

The notice reads the customer's address and queues an email to it; the erasure scrubs every stored email that names
the person and anonymises the customer. Both lock the customer row first. An erasure that comes second waits for the
notice and scrubs its email. A notice that finds the customer locked does not wait (one pass locks several customers):
it stays due for the next pass, which finds the customer erased and queues nothing. Independent PostgreSQL connections,
since SQLite has no row locks.
"""

from __future__ import annotations

from contextlib import ExitStack
from datetime import timedelta
from threading import Event
from time import monotonic, sleep
from typing import Any
from unittest import skipUnless
from unittest.mock import patch

from django.db import connection, transaction
from django.db.models import Q
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from apps.audit.models import ComplianceLog
from apps.audit.services import GDPRDeletionService
from apps.customers.models import Customer
from apps.infrastructure.node_maintenance_delivery import MAINTENANCE_TEMPLATE_KEYS, dispatch_due_notices
from apps.infrastructure.node_maintenance_models import NodeMaintenanceDelivery
from apps.notifications.models import EmailLog, EmailTemplate, recipient_digest_term
from apps.notifications.services import EmailService
from apps.users.models import CustomerMembership, User
from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker
from tests.infrastructure.test_node_maintenance_admission import MaintenanceAdmissionFixture

ADDRESS = "maintenance-erasure@example.test"


@skipUnless(connection.vendor == "postgresql", "Row-lock waits between erasure and a notice require PostgreSQL")
@override_settings(Q_CLUSTER={"name": "maintenance-erasure", "orm": "default", "retry": 100000})
class MaintenanceNoticeErasurePostgreSQLTests(MaintenanceAdmissionFixture, TransactionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch("django_q.tasks.async_task"))  # the mail worker is not under test
        for key in MAINTENANCE_TEMPLATE_KEYS:
            for locale in ("en", "ro"):
                EmailTemplate.objects.get_or_create(
                    key=key,
                    locale=locale,
                    defaults={
                        "subject": "{{ event_label }}",
                        "body_html": "<p>{{ customer_note }}</p>",
                        "body_text": "{{ customer_note }}",
                        "category": "maintenance",
                    },
                )
        self.customer.primary_email = ADDRESS
        self.customer.save(update_fields=["primary_email"])
        person = User.objects.create_user(email=ADDRESS, password="x-pass-787")  # a test fixture
        CustomerMembership.objects.create(user=person, customer=self.customer, role="owner", is_primary=True)
        self.request_pk = (
            GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap().pk
        )
        self.window(future=True)  # the notice is not due yet: the race below makes it due
        NodeMaintenanceDelivery.objects.update(due_at=timezone.now() - timedelta(minutes=1))
        self.assertEqual(NodeMaintenanceDelivery.objects.get().phase, "pending")
        self.assertEqual(self.addressed(), [])

    def addressed(self) -> list[Any]:
        """Stored emails that still name the person, by address or by recipient digest."""
        names = Q(to_addr__iexact=ADDRESS) | Q(recipient_hashes__contains=recipient_digest_term(ADDRESS))
        return list(EmailLog.objects.filter(names).values_list("pk", flat=True))

    def erase(self) -> Any:
        return GDPRDeletionService.process_deletion_request(ComplianceLog.objects.get(pk=self.request_pk))

    @staticmethod
    def maintenance_emails() -> Any:
        return EmailLog.objects.filter(template_key__in=MAINTENANCE_TEMPLATE_KEYS)

    @staticmethod
    def waited_on(pid: int, blocker: int, pending: Any) -> str | None:
        """The statement the worker waited on behind `blocker`, or None when it finished without waiting.

        A COMMIT counts: Django's foreign keys are deferred, so an insert's check of the customer row waits there.
        """
        try:
            return wait_for_blocker(
                pid, blocker, pending, table=(Customer._meta.db_table, EmailLog._meta.db_table, "COMMIT"), operation=""
            )
        except AssertionError:
            if not pending.done():
                raise
            return None

    @staticmethod
    def wait_behind(pid: int, blockers: set[int], pending: Any) -> None:
        """Until the worker waits on a lock held by one of `blockers`."""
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

    def test_without_a_race_the_erasure_scrubs_the_queued_notice(self) -> None:
        dispatch_due_notices()
        self.assertEqual(self.maintenance_emails().filter(to_addr__iexact=ADDRESS).count(), 1)  # names the person
        self.assertTrue(self.erase().is_ok())
        self.assertEqual(self.addressed(), [])

    def test_a_notice_during_the_erasure_waits_a_pass_and_then_queues_nothing(self) -> None:
        with ExitStack() as workers, transaction.atomic():
            blocker = backend_pid()
            self.assertTrue(self.erase().is_ok())  # its locks are held until this block commits
            pid, pending = workers.enter_context(database_worker(dispatch_due_notices))
            waited = self.waited_on(pid, blocker, pending)
            self.assertIsNone(waited, "the notice must not queue an email that waits for the erasure's commit")
            pending.result(timeout=10)
            self.assertEqual(NodeMaintenanceDelivery.objects.get().phase, "pending")
        self.assertFalse(self.maintenance_emails().exists())

        dispatch_due_notices()  # the next pass

        self.assertEqual(self.addressed(), [])
        self.assertFalse(self.maintenance_emails().exists())
        intent = NodeMaintenanceDelivery.objects.get()
        self.assertEqual((intent.phase, intent.refusal_reason), ("refused", "customer_unavailable"))

    def test_a_notice_whose_customer_is_locked_waits_a_pass_not_for_the_lock(self) -> None:
        with ExitStack() as workers, transaction.atomic():
            Customer.all_objects.select_for_update(no_key=True).get(pk=self.customer.pk)  # as billing locks it
            _pid, pending = workers.enter_context(database_worker(dispatch_due_notices))
            pending.result(timeout=10)
        self.assertEqual(NodeMaintenanceDelivery.objects.get().phase, "pending")
        self.assertFalse(self.maintenance_emails().exists())

        dispatch_due_notices()

        self.assertEqual(NodeMaintenanceDelivery.objects.get().phase, "linked")
        self.assertEqual(self.maintenance_emails().filter(to_addr__iexact=ADDRESS).count(), 1)

    def test_an_erasure_that_waits_for_the_notice_scrubs_its_email(self) -> None:
        entered, release = Event(), Event()
        real = EmailService.send_template_email

        def hold(*args: Any, **kwargs: Any) -> Any:
            result = real(*args, **kwargs)  # stored, not committed
            entered.set()
            if not release.wait(10):
                raise AssertionError("the test never released the notice")
            return result

        self.enterContext(patch.object(EmailService, "send_template_email", side_effect=hold))
        with ExitStack() as workers:
            notice_pid, notice = workers.enter_context(database_worker(dispatch_due_notices))
            self.assertTrue(entered.wait(10), "the notice never queued its email")
            erasure_pid, erasure = workers.enter_context(database_worker(self.erase))
            try:
                self.wait_behind(erasure_pid, {notice_pid}, erasure)
            finally:
                release.set()
            notice.result(timeout=10)
            self.assertTrue(erasure.result(timeout=20).is_ok())
        self.assertEqual(self.maintenance_emails().count(), 1)
        self.assertEqual(self.addressed(), [])
        self.assertIsNotNone(Customer.all_objects.get(pk=self.customer.pk).anonymized_at)
