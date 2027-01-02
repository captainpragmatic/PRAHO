"""A write that read the customer before its erasure cannot bring the person back.

The erasure anonymises an individual customer and marks it with `anonymized_at`, under a lock on
the customer row. A writer that loaded the customer earlier and saves afterwards is refused when
the save would add the person's identity again: a new order, proforma, address or membership, or
an identity field on the customer, an address, a proforma or the tax profile. Saves that touch no
identity (credit, status) and invoice issuance (payment convergence, ADR-0038) are not refused.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from django.db import connection
from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from apps.audit.services import GDPRDeletionService
from apps.billing.invoice_models import Invoice
from apps.billing.proforma_models import ProformaInvoice
from apps.customers.contact_models import CustomerAddress
from apps.customers.credit_service import CustomerCreditService
from apps.customers.customer_models import Customer
from apps.customers.erasure_guard import GUARDED_MODELS, UNGUARDED_SCRUBS, CustomerErasedError, ErasedAddressError
from apps.customers.profile_models import CustomerTaxProfile
from apps.orders.models import Order
from apps.users.models import CustomerMembership, User
from tests.factories.billing_factories import create_currency, create_invoice
from tests.factories.core_factories import create_individual_customer

EMAIL = "ioana.rowe@example.test"


def _make_person() -> tuple[User, Customer]:
    person = User.objects.create_user(email=EMAIL, password="x-pass-123", first_name="Ioana")
    customer = create_individual_customer(first_name="Ioana", last_name="Rowe", email=EMAIL)
    CustomerMembership.objects.create(user=person, customer=customer, role="owner", is_primary=True)
    return person, customer


def _erase(person: User) -> None:
    request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
    result = GDPRDeletionService.process_deletion_request(request)
    assert result.is_ok(), result


def _wait_behind(pid: int, blocker: int, pending: Any) -> None:
    """Until the worker `pid` waits on a lock that `blocker` holds."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_stat_clear_snapshot()")
            cursor.execute("SELECT wait_event_type, pg_blocking_pids(pid) FROM pg_stat_activity WHERE pid = %s", [pid])
            sample = cursor.fetchone()
        if sample and sample[0] == "Lock" and blocker in sample[1]:
            return
        if pending.done():
            raise AssertionError(f"Worker completed without waiting: {pending.result()!r}")
        time.sleep(0.01)
    raise AssertionError(f"Worker {pid} did not wait behind {blocker}")


class StaleWritersAreRefusedTests(TestCase):
    def setUp(self) -> None:
        self.person, self.customer = _make_person()
        # Every instance below is loaded before the erasure, as a slow request would hold it.
        self.stale_customer = Customer.objects.get(pk=self.customer.pk)
        self.stale_address = CustomerAddress.objects.filter(customer=self.customer).first()
        self.currency = create_currency()

    def test_the_erasure_marks_the_customer(self) -> None:
        _erase(self.person)
        self.assertIsNotNone(Customer.all_objects.get(pk=self.customer.pk).anonymized_at)

    def test_a_stale_customer_save_is_refused_and_the_marker_survives(self) -> None:
        _erase(self.person)
        with self.assertRaises(CustomerErasedError):
            self.stale_customer.save()
        row = Customer.all_objects.get(pk=self.customer.pk)
        self.assertIsNotNone(row.anonymized_at)
        self.assertNotIn("ioana", f"{row.name} {row.primary_email}".lower())

    def test_a_stale_order_is_refused_and_nothing_is_written(self) -> None:
        _erase(self.person)
        with self.assertRaises(CustomerErasedError):
            Order.objects.create(
                customer=self.stale_customer,
                currency=self.currency,
                customer_email=EMAIL,
                customer_name="Ioana Rowe",
                billing_address={"address_line1": "Str. Rowe 7", "city": "Cluj-Napoca"},
            )
        self.assertFalse(Order.objects.filter(customer=self.customer).exists())

    def test_a_new_proforma_is_refused(self) -> None:
        _erase(self.person)
        with self.assertRaises(CustomerErasedError):
            ProformaInvoice.objects.create(
                customer=self.stale_customer,
                number="PRO-STALE-1",
                currency=self.currency,
                valid_until=timezone.now() + timedelta(days=30),
                bill_to_name="Ioana Rowe",
                bill_to_email=EMAIL,
            )

    def test_a_proforma_buyer_edit_is_refused_but_a_status_save_is_not(self) -> None:
        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            number="PRO-EDIT-1",
            currency=self.currency,
            valid_until=timezone.now() + timedelta(days=30),
        )
        stale = ProformaInvoice.objects.get(pk=proforma.pk)
        _erase(self.person)
        stale.bill_to_name = "Ioana Rowe"
        with self.assertRaises(CustomerErasedError):
            stale.save(update_fields=["bill_to_name"])
        fresh = ProformaInvoice.objects.get(pk=proforma.pk)
        fresh.save(update_fields=["status"])  # No identity field: never refused, never locked

    def test_a_proforma_moved_to_an_erased_customer_is_refused(self) -> None:
        """A move changes no buyer field, but lands the row, and its buyer, on the erased customer."""
        other = create_individual_customer(first_name="Mihai", last_name="Dobre", email="mihai.dobre@example.test")
        for update_fields in (None, ["customer"]):
            with self.subTest(update_fields=update_fields):
                proforma = ProformaInvoice.objects.create(
                    customer=other,
                    number=f"PRO-MOVE-{bool(update_fields)}",
                    currency=self.currency,
                    valid_until=timezone.now() + timedelta(days=30),
                    bill_to_name="Ioana Rowe",
                )
                if Customer.all_objects.get(pk=self.customer.pk).anonymized_at is None:
                    _erase(self.person)
                proforma.customer_id = self.customer.pk
                with self.assertRaises(CustomerErasedError):
                    proforma.save(update_fields=update_fields)
                self.assertEqual(ProformaInvoice.objects.get(pk=proforma.pk).customer_id, other.pk)

    def test_a_stale_partial_save_checks_the_customer_the_row_has_now(self) -> None:
        """A proforma loaded on another customer, then moved to the person's: a stale save of only its buyer name
        keeps the stored customer, so it is the erased one that counts, not the one the instance remembers."""
        other = create_individual_customer(first_name="Mihai", last_name="Dobre", email="mihai.dobre@example.test")
        proforma = ProformaInvoice.objects.create(
            customer=other,
            number="PRO-STALE-MOVE-1",
            currency=self.currency,
            valid_until=timezone.now() + timedelta(days=30),
        )
        stale = ProformaInvoice.objects.get(pk=proforma.pk)
        ProformaInvoice.objects.filter(pk=proforma.pk).update(customer=self.customer)  # moved meanwhile
        _erase(self.person)
        stale.bill_to_name = "Ioana Rowe"
        with self.assertRaises(CustomerErasedError):
            stale.save(update_fields=["bill_to_name"])
        self.assertNotIn("Ioana", ProformaInvoice.objects.get(pk=proforma.pk).bill_to_name)

    def test_a_stale_address_edit_and_a_new_address_are_refused(self) -> None:
        self.assertIsNotNone(self.stale_address)
        _erase(self.person)
        with self.assertRaises(CustomerErasedError):
            self.stale_address.save()
        with self.assertRaises(CustomerErasedError):
            CustomerAddress.objects.create(
                customer=self.stale_customer, address_line1="Str. Rowe 7", city="Cluj-Napoca", postal_code="400001"
            )

    def test_a_new_member_is_refused(self) -> None:
        other = User.objects.create_user(email="second.owner@example.test", password="x-pass-123")
        _erase(self.person)
        with self.assertRaises(CustomerErasedError):
            CustomerMembership.objects.create(user=other, customer=self.stale_customer, role="owner")

    def test_a_stale_tax_profile_cannot_restore_the_cnp(self) -> None:
        profile, _ = CustomerTaxProfile.objects.get_or_create(customer=self.customer)
        profile.cnp = "1960101123456"
        profile.save()
        stale = CustomerTaxProfile.objects.get(pk=profile.pk)
        _erase(self.person)
        with self.assertRaises(CustomerErasedError):
            stale.save()

    def test_identity_free_saves_and_invoice_issuance_still_work(self) -> None:
        _erase(self.person)
        CustomerCreditService.update_credit_score(self.stale_customer, "positive_payment", timezone.now())
        self.assertIn("credit_score", Customer.all_objects.get(pk=self.customer.pk).meta)
        invoice = create_invoice(self.customer, number="INV-AFTER-ERASURE")  # Payment convergence is never refused
        self.assertTrue(Invoice.objects.filter(pk=invoice.pk).exists())

    def test_a_customer_left_for_staff_is_not_marked(self) -> None:
        other = User.objects.create_user(email="second.owner@example.test", password="x-pass-123")
        CustomerMembership.objects.create(user=other, customer=self.customer, role="owner")
        _erase(self.person)
        self.assertIsNone(Customer.all_objects.get(pk=self.customer.pk).anonymized_at)
        # Still someone else's record, so it is not refused as erased; but its stale contact is the erased
        # person's address, which no save writes back (#934).
        with self.assertRaises(ErasedAddressError):
            self.stale_customer.save()
        self.stale_customer.save(update_fields=["primary_phone"])


class EveryScrubHasItsGuardTests(TestCase):
    def test_every_model_the_erasure_scrubs_is_guarded_or_named_exempt(self) -> None:
        """A model the erasure scrubs with a queryset update needs a guard, or a stated reason why not."""
        scrubbed: set[str] = set()
        for function in (
            GDPRDeletionService._anonymize_user_records,
            GDPRDeletionService._anonymize_individual_customers,
        ):
            for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(function)))):
                if (
                    isinstance(node, ast.Attribute)
                    and node.attr in {"objects", "all_objects"}
                    and isinstance(node.value, ast.Name)
                    and node.value.id[0].isupper()
                ):
                    scrubbed.add(node.value.id)
        scrubbed -= {"CustomerMembership", "User"}  # Read for ownership and locked, not customer copies
        guarded = {model.__name__ for model in GUARDED_MODELS}
        self.assertEqual(scrubbed - guarded, set(UNGUARDED_SCRUBS))


class ErasureLockTests(TransactionTestCase):
    """On PostgreSQL a writer waits for the erasure's customer lock, then is refused."""

    def test_an_autocommit_writer_waits_for_the_erasure_and_is_then_refused(self) -> None:
        """A save outside any transaction (the proforma edit view's plain save()) still holds the lock."""
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from django.db import transaction  # noqa: PLC0415

        _person, customer = _make_person()
        proforma = ProformaInvoice.objects.create(
            customer=customer,
            number="PRO-AUTOCOMMIT-1",
            currency=create_currency(),
            valid_until=timezone.now() + timedelta(days=30),
            bill_to_name="Ioana Rowe",
        )
        stale = ProformaInvoice.objects.get(pk=proforma.pk)
        locked = threading.Event()
        outcome: list[str] = []

        def writer() -> None:
            locked.wait(5)
            try:
                stale.save()  # Autocommit: no caller transaction
                outcome.append("saved")
            except CustomerErasedError:
                outcome.append("refused")
            finally:
                connection.close()

        thread = threading.Thread(target=writer)
        thread.start()
        with transaction.atomic():
            list(Customer.all_objects.select_for_update().filter(pk=customer.pk))
            ProformaInvoice.objects.filter(pk=proforma.pk).update(bill_to_name="Anonymized User")
            locked.set()
            time.sleep(0.5)
            Customer.all_objects.filter(pk=customer.pk).update(name="Anonymized User", anonymized_at=timezone.now())
        thread.join(10)
        self.assertEqual(outcome, ["refused"])
        self.assertEqual(ProformaInvoice.objects.get(pk=proforma.pk).bill_to_name, "Anonymized User")

    def test_a_writer_waits_for_the_erasure_and_is_then_refused(self) -> None:
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from django.db import transaction  # noqa: PLC0415

        person, customer = _make_person()
        stale = Customer.objects.get(pk=customer.pk)
        locked = threading.Event()
        outcome: list[str] = []

        def writer() -> None:
            locked.wait(5)
            try:
                with transaction.atomic():
                    stale.save()
                outcome.append("saved")
            except CustomerErasedError:
                outcome.append("refused")
            finally:
                connection.close()

        thread = threading.Thread(target=writer)
        thread.start()
        with transaction.atomic():
            list(Customer.all_objects.select_for_update().filter(pk=customer.pk))  # The erasure's first lock
            locked.set()
            time.sleep(0.5)
            self.assertEqual(outcome, [], "the writer must wait for the erasure")
            Customer.all_objects.filter(pk=customer.pk).update(name="Anonymized User", anonymized_at=timezone.now())
        thread.join(10)
        self.assertEqual(outcome, ["refused"])
        self.assertIsNotNone(person.pk)

    def test_a_new_row_waits_for_an_erasure_in_progress_and_is_then_refused(self) -> None:
        """A new order or address is guarded by the customer's lock alone: it must wait for the erasure, then see it.

        The check locks the customer by pk and then reads anonymized_at. A locking read that also filtered on
        anonymized_at would skip the row an uncommitted erasure is changing without waiting, and the new row would
        land once the erasure committed (its foreign key is checked only at COMMIT).
        """
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from contextlib import ExitStack  # noqa: PLC0415

        from django.db import transaction  # noqa: PLC0415

        from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker  # noqa: PLC0415

        _person, customer = _make_person()
        currency = create_currency()
        stale = Customer.all_objects.get(pk=customer.pk)
        writers = {
            "order": lambda: Order.objects.create(
                customer=stale,
                currency=currency,
                customer_email=EMAIL,
                customer_name="Ioana Rowe",
                billing_address={"address_line1": "Str. Rowe 7", "city": "Cluj-Napoca"},
            ),
            "address": lambda: CustomerAddress.objects.create(
                customer=stale, address_line1="Str. Rowe 7", city="Cluj-Napoca", county="Cluj", postal_code="400001"
            ),
        }
        for name, write in writers.items():
            with self.subTest(row=name):
                Customer.all_objects.filter(pk=customer.pk).update(anonymized_at=None)

                def writer(write: Callable[[], object] = write) -> str:  # binds this loop's writer
                    try:
                        with transaction.atomic():
                            write()
                    except CustomerErasedError:
                        return "refused"
                    return "written"

                with ExitStack() as workers:
                    with transaction.atomic():
                        erasure = backend_pid()
                        Customer.all_objects.select_for_update().get(pk=customer.pk)  # the erasure's customer lock
                        Customer.all_objects.filter(pk=customer.pk).update(
                            name="Anonymized User", anonymized_at=timezone.now()
                        )
                        pid, pending = workers.enter_context(database_worker(writer))
                        waited = wait_for_blocker(
                            pid, erasure, pending, table=(Customer._meta.db_table, "COMMIT"), operation=""
                        )
                    outcome = pending.result(timeout=10)
                self.assertEqual(outcome, "refused")
                self.assertFalse(Order.objects.filter(customer_id=customer.pk).exists())
                self.assertFalse(CustomerAddress.objects.filter(customer_id=customer.pk, city="Cluj-Napoca").exists())
                # It waited on the customer row before reading it, not at its commit.
                self.assertTrue(waited.lstrip().startswith("SELECT"), waited)

    def test_a_new_row_does_not_wait_for_a_billing_lock_on_the_customer(self) -> None:
        """Billing locks the customer FOR NO KEY UPDATE, then a proforma sequence. An order path holds the sequence
        first, then saves a guarded row: its check must not wait on billing's lock, or the two deadlock."""
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from concurrent.futures import TimeoutError as FutureTimeoutError  # noqa: PLC0415
        from contextlib import ExitStack  # noqa: PLC0415

        from django.db import transaction  # noqa: PLC0415

        from tests.common.postgres_locking import database_worker  # noqa: PLC0415

        _person, customer = _make_person()
        currency = create_currency()

        def writer() -> str:
            with transaction.atomic():
                Order.objects.create(
                    customer=customer,
                    currency=currency,
                    customer_email=EMAIL,
                    customer_name="Ioana Rowe",
                    billing_address={"address_line1": "Str. Rowe 7", "city": "Cluj-Napoca"},
                )
            return "written"

        with ExitStack() as workers:
            with transaction.atomic():
                Customer.all_objects.select_for_update(no_key=True).get(pk=customer.pk)  # recurring billing's lock
                _pid, pending = workers.enter_context(database_worker(writer))
                try:
                    while_held = pending.result(timeout=5)
                except FutureTimeoutError:
                    while_held = "waited"
            after = pending.result(timeout=10)
        self.assertEqual((while_held, after), ("written", "written"))

    def test_an_address_edit_does_not_wait_for_a_staff_lock_on_the_customer(self) -> None:
        """A staff edit locks the customer FOR UPDATE, then saves its address. A portal edit of that address locks the
        address first: its check must not then wait on the customer, or the two deadlock. An existing row needs no
        customer lock: the erasure scrubs it by an UPDATE that waits for its row."""
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from concurrent.futures import TimeoutError as FutureTimeoutError  # noqa: PLC0415
        from contextlib import ExitStack  # noqa: PLC0415

        from django.db import transaction  # noqa: PLC0415

        from tests.common.postgres_locking import database_worker  # noqa: PLC0415

        _person, customer = _make_person()
        address = CustomerAddress.objects.create(
            customer=customer, address_line1="Str. Rowe 7", city="Cluj-Napoca", county="Cluj", postal_code="400001"
        )

        def portal_edit() -> str:
            with transaction.atomic():
                current = CustomerAddress.objects.get(pk=address.pk)
                current.city = "Turda"
                current.save(update_fields=["city"])
            return "written"

        with ExitStack() as workers:
            with transaction.atomic():
                Customer.all_objects.select_for_update().get(pk=customer.pk)  # the staff form's full customer save
                _pid, pending = workers.enter_context(database_worker(portal_edit))
                try:
                    while_held = pending.result(timeout=5)
                except FutureTimeoutError:
                    while_held = "waited"
            after = pending.result(timeout=10)
        self.assertEqual((while_held, after), ("written", "written"))
        self.assertEqual(CustomerAddress.objects.get(pk=address.pk).city, "Turda")

    def test_a_row_moved_to_a_customer_being_erased_waits_and_is_refused(self) -> None:
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from contextlib import ExitStack  # noqa: PLC0415

        from django.db import transaction  # noqa: PLC0415

        from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker  # noqa: PLC0415

        _person, customer = _make_person()
        other = create_individual_customer(first_name="Mihai", last_name="Dobre", email="mihai.dobre@example.test")
        proforma = ProformaInvoice.objects.create(
            customer=other,
            number="PRO-MOVE-RACE-1",
            currency=create_currency(),
            valid_until=timezone.now() + timedelta(days=30),
            bill_to_name="Ioana Rowe",
        )

        def writer() -> str:
            try:
                with transaction.atomic():
                    row = ProformaInvoice.objects.get(pk=proforma.pk)
                    row.customer_id = customer.pk
                    row.save(update_fields=["customer"])
            except CustomerErasedError:
                return "refused"
            return "written"

        with ExitStack() as workers:
            with transaction.atomic():
                erasure = backend_pid()
                Customer.all_objects.select_for_update().get(pk=customer.pk)  # the erasure's customer lock
                Customer.all_objects.filter(pk=customer.pk).update(name="Anonymized User", anonymized_at=timezone.now())
                pid, pending = workers.enter_context(database_worker(writer))
                wait_for_blocker(pid, erasure, pending, table=(Customer._meta.db_table, "COMMIT"), operation="")
            outcome = pending.result(timeout=10)
        self.assertEqual(outcome, "refused")
        self.assertEqual(ProformaInvoice.objects.get(pk=proforma.pk).customer_id, other.pk)

    def test_a_cnp_given_while_the_erasure_runs_is_cleared(self) -> None:
        """An edit that gives the person's CNP holds its own row and takes no customer lock. The erasure's CNP
        clear locks the customer's tax profiles by customer, never by the CNP, so it waits for that edit and then
        clears the CNP it committed."""
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        from contextlib import ExitStack  # noqa: PLC0415

        from django.db import transaction  # noqa: PLC0415

        from tests.common.postgres_locking import database_worker  # noqa: PLC0415

        person, customer = _make_person()
        profile, _created = CustomerTaxProfile.all_objects.get_or_create(customer=customer)
        CustomerTaxProfile.all_objects.filter(pk=profile.pk).update(cnp=None)
        entered, release = threading.Event(), threading.Event()

        def edit() -> str:
            with transaction.atomic():
                row = CustomerTaxProfile.objects.get(pk=profile.pk)
                row.cnp = "1850101123451"
                row.save()
                entered.set()
                if not release.wait(10):
                    raise AssertionError("the test never released the edit")
            return "saved"

        with ExitStack() as workers:
            edit_pid, edited = workers.enter_context(database_worker(edit))
            self.assertTrue(entered.wait(10), "the edit never saved")
            erasure_pid, erased = workers.enter_context(database_worker(lambda: _erase(person)))
            try:
                _wait_behind(erasure_pid, edit_pid, erased)
            finally:
                release.set()
            self.assertEqual(edited.result(timeout=10), "saved")
            erased.result(timeout=20)
        self.assertIsNotNone(Customer.all_objects.get(pk=customer.pk).anonymized_at)
        self.assertFalse(CustomerTaxProfile.all_objects.filter(pk=profile.pk, cnp__isnull=False).exists())
