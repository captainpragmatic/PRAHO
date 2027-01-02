"""An erasure blocks the person's address and clears it from every customer contact that is that address (#934).

In the erasure's one transaction: the user row, then every customer that is a member or whose contact may be the
address (a superset, each compared again, normalised, under the lock), then the block, before the email sweep.
After the anonymisation succeeds, each customer whose contact is the address has it cleared, with one
`customer_contact_cleared` event that names no address. A failed erasure leaves none of it. Issued invoices keep
the buyer as issued.
"""

from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.billing.invoice_models import Invoice
from apps.customers.customer_models import Customer
from apps.notifications.models import EmailSuppression
from apps.users.models import CustomerMembership, User
from tests.factories.billing_factories import create_invoice
from tests.factories.core_factories import create_individual_customer

EMAIL = "ioana.rowe@example.test"
APPS = Path(__file__).resolve().parents[2] / "apps"


def _company(name: str, email: str) -> Customer:
    return Customer.objects.create(
        name=name, customer_type="company", company_name=name, status="active", primary_email=email
    )


def _cleared_events(customer: Customer) -> list[AuditEvent]:
    return list(AuditEvent.objects.filter(action="customer_contact_cleared", object_id=str(customer.pk)))


class ContactClearTests(TestCase):
    def setUp(self) -> None:
        self.person = User.objects.create_user(email=EMAIL, password="x-pass-123", first_name="Ioana")

    def erase(self, deletion_type: str = "anonymize") -> object:
        request = GDPRDeletionService.create_deletion_request(user=self.person, deletion_type=deletion_type).unwrap()
        return GDPRDeletionService.process_deletion_request(request)

    def assert_contact(self, customer: Customer, expected: str) -> None:
        self.assertEqual(Customer.all_objects.get(pk=customer.pk).primary_email, expected)

    def test_a_company_a_shared_customer_and_a_stranger_company_are_cleared(self) -> None:
        member_company = _company("Rowe Consulting SRL", EMAIL)
        CustomerMembership.objects.create(user=self.person, customer=member_company, role="owner")
        shared = create_individual_customer(first_name="Ioana", last_name="Rowe", email=EMAIL)
        CustomerMembership.objects.create(user=self.person, customer=shared, role="owner")
        other = User.objects.create_user(email="second.owner@example.test", password="x-pass-123")
        CustomerMembership.objects.create(user=other, customer=shared, role="owner")
        stranger = _company("Not A Member SRL", EMAIL)  # names the address, with no membership
        for customer in (member_company, shared, stranger):
            self.assert_contact(customer, EMAIL)

        self.assertTrue(self.erase().is_ok())

        for customer in (member_company, shared, stranger):
            with self.subTest(customer=customer.name):
                self.assert_contact(customer, "")
                events = _cleared_events(customer)
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0].actor_type, "system")
                self.assertIsNone(events[0].user_id)
        self.assertEqual(Customer.all_objects.get(pk=shared.pk).name, "Ioana Rowe", "left to staff otherwise")

    def test_every_shape_of_the_address_is_cleared(self) -> None:
        shapes = (f"Ioana Rowe <{EMAIL}>", f"  {EMAIL}  ", EMAIL.upper(), '"ioana.rowe"@example.test')
        customers = [_company(f"Shape {index} SRL", shape) for index, shape in enumerate(shapes)]
        self.assertTrue(self.erase().is_ok())
        for customer in customers:
            with self.subTest(stored=customer.primary_email):
                self.assert_contact(customer, "")

    def test_a_longer_or_tagged_address_is_left_as_it_is(self) -> None:
        others = (
            "ioana.rowe+billing@example.test",
            "another.ioana.rowe@example.test",
            "ioana.rowe@example.test.other.test",
            "ioana.rowe@example.testing",
        )
        customers = [_company(f"Other {index} SRL", other) for index, other in enumerate(others)]
        self.assertTrue(self.erase().is_ok())
        for customer, other in zip(customers, others, strict=True):
            with self.subTest(other=other):
                self.assert_contact(customer, other)
                self.assertEqual(_cleared_events(customer), [])

    def test_an_issued_invoice_keeps_the_buyer_email(self) -> None:
        company = _company("Rowe Consulting SRL", EMAIL)
        CustomerMembership.objects.create(user=self.person, customer=company, role="owner")
        invoice = create_invoice(company, number="INV-CONTACT-1")
        Invoice.objects.filter(pk=invoice.pk).update(bill_to_email=EMAIL, locked_at=timezone.now())
        self.assertTrue(self.erase().is_ok())
        self.assert_contact(company, "")
        self.assertEqual(Invoice.objects.get(pk=invoice.pk).bill_to_email, EMAIL)

    def test_the_event_names_no_address_and_survives_a_later_co_owners_erasure(self) -> None:
        shared = create_individual_customer(first_name="Ioana", last_name="Rowe", email=EMAIL)
        CustomerMembership.objects.create(user=self.person, customer=shared, role="owner")
        co_owner = User.objects.create_user(email="co.owner@example.test", password="x-pass-123")
        CustomerMembership.objects.create(user=co_owner, customer=shared, role="owner")
        self.assertTrue(self.erase().is_ok())
        (event,) = _cleared_events(shared)
        stored = f"{event.description} {event.metadata} {event.old_values} {event.new_values}"
        self.assertNotIn("@", stored)
        self.assertNotIn("ioana", stored.lower())

        later = GDPRDeletionService.create_deletion_request(user=co_owner, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(later).is_ok())

        survivor = AuditEvent.objects.get(pk=event.pk)
        self.assertEqual((survivor.action, survivor.description), (event.action, event.description))

    def test_the_block_is_written_before_the_email_sweep(self) -> None:
        seen: list[bool] = []
        sweep = GDPRDeletionService._erase_emails.__func__

        def spy(cls: type[GDPRDeletionService], subject: object) -> None:
            seen.append(EmailSuppression.erased_among([EMAIL]))
            sweep(cls, subject)

        with patch.object(GDPRDeletionService, "_erase_emails", classmethod(spy)):
            self.assertTrue(self.erase().is_ok())
        self.assertEqual(seen, [True])
        row = EmailSuppression.objects.get()
        self.assertEqual((row.reason, row.email_encrypted), ("erased", ""))

    def test_a_failed_erasure_writes_no_block_and_clears_nothing(self) -> None:
        company = _company("Rowe Consulting SRL", EMAIL)
        CustomerMembership.objects.create(user=self.person, customer=company, role="owner")
        with patch.object(GDPRDeletionService, "_revoke_user_exports", side_effect=RuntimeError("disk full")):
            self.assertTrue(self.erase().is_err())
        self.assertFalse(EmailSuppression.objects.exists())
        self.assert_contact(company, EMAIL)
        self.assertEqual(_cleared_events(company), [])
        self.assertEqual(User.objects.get(pk=self.person.pk).email, EMAIL)

    def test_delete_mode_with_a_membership_added_after_the_request_fails_before_any_write(self) -> None:
        request = GDPRDeletionService.create_deletion_request(user=self.person, deletion_type="delete").unwrap()
        company = _company("Late Member SRL", EMAIL)
        CustomerMembership.objects.create(user=self.person, customer=company, role="owner")

        result = GDPRDeletionService.process_deletion_request(request)

        self.assertTrue(result.is_err())
        self.assertIn("Customer relationship exists", result.unwrap_err())
        self.assertEqual(User.objects.get(pk=self.person.pk).email, EMAIL)
        self.assertFalse(EmailSuppression.objects.exists())
        self.assert_contact(company, EMAIL)

    def test_an_address_that_is_no_mailbox_blocks_nothing_and_still_rechecks(self) -> None:
        for stored in ("", "anonymized_0a1b2c3d@example.com"):
            with self.subTest(stored=stored):
                person = User.objects.create_user(email=f"person.{len(stored)}@example.test", password="x-pass-123")
                User.objects.filter(pk=person.pk).update(email=stored)
                request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="delete").unwrap()
                late = _company(f"Late {len(stored)} SRL", "someone@example.test")
                CustomerMembership.objects.create(user=person, customer=late, role="owner")
                result = GDPRDeletionService.process_deletion_request(request)
                self.assertTrue(result.is_err())
                self.assertFalse(EmailSuppression.objects.exists())
        placeholder = User.objects.create_user(email="placeholder.user@example.test", password="x-pass-123")
        User.objects.filter(pk=placeholder.pk).update(email="anonymized_9f8e7d6c@example.com")
        self.person = User.objects.get(pk=placeholder.pk)
        self.assertTrue(self.erase().is_ok())
        self.assertFalse(EmailSuppression.objects.exists())


class ContactWriteGuardTests(TestCase):
    def test_only_clear_erased_contact_rewrites_a_contact_in_bulk(self) -> None:
        writers = sorted(
            str(path.relative_to(APPS))
            for path in APPS.rglob("*.py")
            if "migrations" not in path.parts and re.search(r"\.update\(\s*primary_email=", path.read_text())
        )
        self.assertEqual(writers, ["customers/recipients.py"])
