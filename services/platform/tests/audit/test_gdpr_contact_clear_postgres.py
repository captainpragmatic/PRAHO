"""Erasure against the two writers that share its locks, on two PostgreSQL connections (#934).

The erasure takes the user row, the customers, the suppression row, then the messages. A Mailgun bounce takes
the suppression row, then the message; a staff edit takes its customer row. In either order nothing deadlocks,
the suppression row ends `erased`, and a contact that is the address is cleared when the writer commits first.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any
from unittest import skipUnless

from django.core.cache import cache
from django.db import close_old_connections, connection, connections, transaction
from django.test import TransactionTestCase

from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.customers.customer_models import Customer
from apps.customers.erasure_guard import ErasedAddressError
from apps.notifications.models import EmailLog, EmailSuppression, suppression_hash
from apps.notifications.services import EmailService
from apps.users.models import CustomerMembership, User

EMAIL = "racing.owner@example.test"


def _pid() -> int:
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_backend_pid()")
        return int(cursor.fetchone()[0])


@skipUnless(connection.vendor == "postgresql", "Requires two PostgreSQL connections")
class ErasureLockOrderTests(TransactionTestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        self.person = User.objects.create_user(email=EMAIL, password="x-pass-123")
        self.company = Customer.objects.create(
            name="Racing SRL", customer_type="company", company_name="Racing SRL", status="active", primary_email=EMAIL
        )
        CustomerMembership.objects.create(user=self.person, customer=self.company, role="owner")
        self.request = GDPRDeletionService.create_deletion_request(user=self.person, deletion_type="anonymize").unwrap()
        self.pids: dict[str, int] = {}
        self.errors: list[BaseException] = []
        self.results: dict[str, Any] = {}

    def start(self, name: str, action: Callable[[], Any]) -> threading.Thread:
        def run() -> None:
            close_old_connections()
            try:
                self.pids[name] = _pid()
                self.results[name] = action()
            except BaseException as error:  # Reported by the main thread
                self.errors.append(error)
            finally:
                connections.close_all()

        thread = threading.Thread(target=run)
        thread.start()
        return thread

    def wait_until_blocked(self, name: str) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            pid = self.pids.get(name)
            if pid is not None:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s", [pid])
                    row = cursor.fetchone()
                if row and row[0] == "Lock":
                    return
            self.assertFalse(self.errors, self.errors)
            time.sleep(0.05)
        self.fail(f"{name} never waited on a lock")

    def finish(self, threads: list[threading.Thread], release: threading.Event) -> None:
        release.set()
        for thread in threads:
            thread.join(30)
            self.assertFalse(thread.is_alive(), "A writer did not finish")
        if self.errors:
            raise self.errors[0]

    def erase(self) -> bool:
        return GDPRDeletionService.process_deletion_request(self.request).is_ok()

    def held(self, action: Callable[[], Any], holding: threading.Event, release: threading.Event) -> Callable[[], Any]:
        def run() -> Any:
            with transaction.atomic():
                result = action()
                holding.set()
                if not release.wait(20):
                    raise AssertionError("Not released")
            return result

        return run

    def erase_holding_after(self, table: str, holding: threading.Event, release: threading.Event) -> Callable[[], Any]:
        """The erasure, paused right after its first write to `table`, with every lock it took so far."""

        def latch(execute: Callable[..., Any], sql: str, params: Any, many: bool, context: Any) -> Any:
            result = execute(sql, params, many, context)
            if not holding.is_set() and sql.lstrip().upper().startswith(("UPDATE", "INSERT")) and f'"{table}"' in sql:
                holding.set()
                if not release.wait(20):
                    raise AssertionError("Not released")
            return result

        def run() -> bool:
            with connection.execute_wrapper(latch):
                return self.erase()

        return run

    # --- a Mailgun bounce for the address, with a suppression row and a matching message already there ---

    def bounce_setup(self) -> EmailLog:
        EmailSuppression.suppress(EMAIL, "soft_bounce_threshold", expires_days=30)
        message = EmailLog.objects.create(to_addr=EMAIL, subject="Invoice", body_text="Body", status="sent")
        EmailLog.objects.filter(pk=message.pk).update(provider_id="mg-race-1")
        return message

    def bounce(self) -> bool:
        return EmailService.process_delivery_event("bounced", "mg-race-1", EMAIL)

    def assert_bounce_outcome(self, message: EmailLog) -> None:
        self.assertTrue(self.results["eraser"])
        row = EmailSuppression.objects.get(email_hash=suppression_hash(EMAIL))
        self.assertEqual((row.reason, row.expires_at), ("erased", None))
        scrubbed = EmailLog.objects.get(pk=message.pk)
        self.assertEqual(scrubbed.to_addr, GDPRDeletionService.ERASED_EMAIL_ADDRESS)
        self.assertIs(scrubbed.provider_response.get("erased"), True)

    def test_a_bounce_holding_the_suppression_row_first(self) -> None:
        message = self.bounce_setup()
        holding, release = threading.Event(), threading.Event()
        threads = [self.start("bouncer", self.held(self.bounce, holding, release))]
        try:
            self.assertTrue(holding.wait(10), self.errors)
            threads.append(self.start("eraser", self.erase))
            self.wait_until_blocked("eraser")
        finally:
            self.finish(threads, release)
        self.assert_bounce_outcome(message)

    def test_an_erasure_holding_the_suppression_row_first(self) -> None:
        message = self.bounce_setup()
        holding, release = threading.Event(), threading.Event()
        table = EmailSuppression._meta.db_table
        threads = [self.start("eraser", self.erase_holding_after(table, holding, release))]
        try:
            self.assertTrue(holding.wait(10), self.errors)
            threads.append(self.start("bouncer", self.bounce))
            self.wait_until_blocked("bouncer")
        finally:
            self.finish(threads, release)
        self.assert_bounce_outcome(message)

    # --- a staff edit of a customer whose contact is the address ---

    def staff_edit(self, stale: Customer) -> Callable[[], None]:
        def run() -> None:
            stale.primary_phone = "+40722000111"
            with transaction.atomic():  # as the staff form does
                stale.save()  # the staff form saves the instance it read, every field

        return run

    def test_a_staff_edit_holding_the_customer_first_is_cleared_after_it(self) -> None:
        holding, release = threading.Event(), threading.Event()
        stale = Customer.objects.get(pk=self.company.pk)
        threads = [self.start("writer", self.held(self.staff_edit(stale), holding, release))]
        try:
            self.assertTrue(holding.wait(10), self.errors)
            threads.append(self.start("eraser", self.erase))
            self.wait_until_blocked("eraser")
        finally:
            self.finish(threads, release)
        self.assertTrue(self.results["eraser"])
        customer = Customer.objects.get(pk=self.company.pk)
        self.assertEqual((customer.primary_email, customer.primary_phone), ("", "+40722000111"))
        self.assertEqual(
            AuditEvent.objects.filter(action="customer_contact_cleared", object_id=str(self.company.pk)).count(), 1
        )

    def test_an_erasure_holding_the_customer_first_does_not_deadlock_a_staff_edit(self) -> None:
        holding, release = threading.Event(), threading.Event()
        stale = Customer.objects.get(pk=self.company.pk)
        table = Customer._meta.db_table
        threads = [self.start("eraser", self.erase_holding_after(table, holding, release))]
        try:
            self.assertTrue(holding.wait(10), self.errors)
            threads.append(self.start("writer", self.staff_edit(stale)))
            self.wait_until_blocked("writer")
        finally:
            release.set()
            for thread in threads:
                thread.join(30)
                self.assertFalse(thread.is_alive(), "A writer did not finish")
        self.assertTrue(self.results["eraser"])
        self.assertTrue(EmailSuppression.erased_among([EMAIL]))
        # The stale save that waited for the erasure is refused: it would write the erased address back.
        self.assertEqual([type(error) for error in self.errors], [ErasedAddressError])
        customer = Customer.objects.get(pk=self.company.pk)
        self.assertEqual((customer.primary_email, customer.primary_phone), ("", ""))
