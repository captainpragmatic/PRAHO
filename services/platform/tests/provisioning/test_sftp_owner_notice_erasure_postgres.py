"""A GDPR erasure racing the "address allowed" owner email leaves the person's address in no stored email (#787).

The owner email reads the customer's owners and stores one email to each; the erasure scrubs every stored email that
names the person. Both take the customer row lock (the erasure right after the person's User row), so whichever
commits first, no email keeps the address: an erasure that comes second scrubs the stored email, and an owner email
that comes second reads the owners as the erasure left them. Independent PostgreSQL connections, since SQLite has no
row locks to wait on.
"""

from __future__ import annotations

from contextlib import ExitStack
from threading import Event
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
from apps.notifications.services import EmailService
from apps.provisioning import sftp_customer, sftp_push
from apps.users.models import CustomerMembership, User
from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_sftp_push import CONNECTION, bind


@skipUnless(connection.vendor == "postgresql", "Row-lock waits between erasure and the owner email require PostgreSQL")
class OwnerNoticeErasurePostgreSQLTests(TransactionTestCase):
    def setUp(self) -> None:
        call_command("setup_email_templates", verbosity=0)
        self.enterContext(patch("django_q.tasks.async_task"))  # the pipeline's worker is not under test
        self.enterContext(patch("apps.provisioning.virtualmin_security.connection_identity", return_value=CONNECTION))
        self.enterContext(patch.object(sftp_push, "_enqueue"))
        self.account = bind(make_account(make_server()))
        self.customer = Customer.all_objects.get(pk=self.account.service.customer_id)
        self.address = "erased.owner@example.test"
        person = User.objects.create_user(email=self.address, password="x-pass-787")  # a test fixture
        CustomerMembership.objects.create(user=person, customer=self.customer, role="owner", is_primary=True)
        self.request_pk = (
            GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap().pk
        )

    def addressed(self) -> list[Any]:
        """Stored emails that still name the person, by address or by recipient digest."""
        names = Q(to_addr__iexact=self.address) | Q(recipient_hashes__contains=recipient_digest_term(self.address))
        return list(EmailLog.objects.filter(names).values_list("pk", flat=True))

    def erase(self) -> Any:
        return GDPRDeletionService.process_deletion_request(ComplianceLog.objects.get(pk=self.request_pk))

    def notify(self) -> None:
        sftp_customer.notify_address_allowed(str(self.account.pk), "8.8.8.8/32", "actor@example.test", "2027-03-31")

    def owner_emails(self) -> Any:
        return EmailLog.objects.filter(template_key=sftp_customer.ADDRESS_ALLOWED_TEMPLATE)

    def test_without_a_race_the_erasure_scrubs_the_stored_email(self) -> None:
        self.notify()
        self.assertEqual(self.owner_emails().filter(to_addr__iexact=self.address).count(), 1)  # names the person
        self.assertTrue(self.erase().is_ok())
        self.assertEqual(self.addressed(), [])

    def test_an_owner_email_that_waits_for_the_erasure_stores_nothing_for_the_person(self) -> None:
        with ExitStack() as workers:
            with transaction.atomic():
                blocker = backend_pid()
                self.assertTrue(self.erase().is_ok())  # its locks are held until this block commits
                pid, notified = workers.enter_context(database_worker(self.notify))
                waited = wait_for_blocker(
                    pid,
                    blocker,
                    notified,
                    table=(Customer._meta.db_table, EmailLog._meta.db_table, "COMMIT"),
                    operation="",
                )
            notified.result(timeout=10)
        self.assertEqual(self.addressed(), [])
        # It waited on the customer row before it read the owners, not at its commit.
        self.assertTrue(str(waited).lstrip().startswith("SELECT"), waited)
        self.assertIn(Customer._meta.db_table, str(waited))

    def test_a_company_owner_erased_first_is_left_out_and_the_other_owner_is_told(self) -> None:
        # A company is not anonymised: the owners read after the wait decide who is told.
        Customer.all_objects.filter(pk=self.customer.pk).update(customer_type="company", company_name="Acme SRL")
        other = User.objects.create_user(email="other.owner@example.test", password="x-pass-787")  # a test fixture
        CustomerMembership.objects.create(user=other, customer=self.customer, role="owner")
        with ExitStack() as workers:
            with transaction.atomic():
                blocker = backend_pid()
                self.assertTrue(self.erase().is_ok())
                pid, notified = workers.enter_context(database_worker(self.notify))
                wait_for_blocker(pid, blocker, notified, table=Customer._meta.db_table)
            notified.result(timeout=10)
        self.assertEqual(self.addressed(), [])
        self.assertEqual(list(self.owner_emails().values_list("to_addr", flat=True)), ["other.owner@example.test"])

    def test_an_erasure_that_waits_for_the_owner_email_scrubs_it(self) -> None:
        entered, release = Event(), Event()
        real = EmailService.send_template_email

        def hold(*args: Any, **kwargs: Any) -> Any:
            result = real(*args, **kwargs)  # stored, not committed
            entered.set()
            if not release.wait(10):
                raise AssertionError("The owner email was not released")
            return result

        with patch.object(EmailService, "send_template_email", side_effect=hold), ExitStack() as workers:
            notify_pid, notified = workers.enter_context(database_worker(self.notify))
            try:
                self.assertTrue(entered.wait(10))
                erase_pid, erased = workers.enter_context(database_worker(self.erase))
                waited = wait_for_blocker(erase_pid, notify_pid, erased, table=Customer._meta.db_table)
            finally:
                release.set()
            notified.result(timeout=10)
            self.assertTrue(erased.result(timeout=10).is_ok())
        self.assertEqual(self.owner_emails().count(), 1)
        self.assertEqual(self.addressed(), [])
        self.assertIn(Customer._meta.db_table, str(waited))  # the erasure waited on the customer row
