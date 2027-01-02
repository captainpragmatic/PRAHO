"""A customer notice goes to the customer's live contact, read now, or it is held (#934).

`notice_recipient` re-reads the customer. Anonymised or soft-deleted: no recipient and nothing recorded. A live
contact that is one real mailbox and not an erased person's address is the recipient. Otherwise the notice is
held: a contact that is an erased person's address is cleared first, and one `notice_held` event names the
document, the customer and the template, with no address. One hold per document and template.
"""

from __future__ import annotations

from django.test import TestCase

from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.customers.customer_models import Customer
from apps.customers.recipients import hold_notice, notice_recipient
from apps.orders.models import Order
from apps.users.models import CustomerMembership, User
from tests.factories.billing_factories import create_currency, create_invoice
from tests.factories.core_factories import create_individual_customer

LIVE = "billing.contact@example.test"
ERASED = "erased.owner@example.test"


def _company(email: str) -> Customer:
    return Customer.objects.create(
        name="Notice SRL", customer_type="company", company_name="Notice SRL", status="active", primary_email=email
    )


def _holds(document: object | None = None, template_key: str = "invoice_issued") -> list[AuditEvent]:
    """The holds this test wrote: creating an invoice fires its own notice (invoice_created), held the same way."""
    events = AuditEvent.objects.filter(action="notice_held", metadata__template_key=template_key)
    if document is not None:
        events = events.filter(object_id=str(document.pk))
    return list(events)


def _erase(user: User) -> None:
    request = GDPRDeletionService.create_deletion_request(user=user, deletion_type="anonymize").unwrap()
    result = GDPRDeletionService.process_deletion_request(request)
    assert result.is_ok(), result


class NoticeRecipientTests(TestCase):
    def test_a_live_contact_is_the_recipient_and_nothing_is_recorded(self) -> None:
        customer = _company(f"  {LIVE}  ")
        invoice = create_invoice(customer, number="INV-NOTICE-1")
        self.assertEqual(notice_recipient(customer.pk, template_key="invoice_issued", document=invoice), LIVE)
        self.assertEqual(_holds(), [])

    def test_no_contact_holds_the_notice_once_per_document_and_template(self) -> None:
        customer = _company("")
        first = create_invoice(customer, number="INV-NOTICE-2")
        second = create_invoice(customer, number="INV-NOTICE-3")
        for _ in range(2):
            self.assertIsNone(notice_recipient(customer.pk, template_key="invoice_issued", document=first))
        self.assertIsNone(notice_recipient(customer.pk, template_key="invoice_overdue", document=first))
        self.assertIsNone(notice_recipient(customer.pk, template_key="invoice_issued", document=second))
        self.assertEqual(len(_holds(first)), 1, "a repeat is one hold")
        self.assertEqual(len(_holds(first, "invoice_overdue")), 1, "another template is another hold")
        self.assertEqual(len(_holds(second)), 1)
        event = _holds(second)[0]
        self.assertEqual(event.actor_type, "system")
        self.assertIsNone(event.user_id)
        self.assertEqual(event.metadata.get("customer_id"), str(customer.pk))
        self.assertEqual(event.metadata.get("template_key"), "invoice_issued")
        self.assertNotIn("@", f"{event.description} {event.metadata}")

    def test_a_placeholder_or_a_malformed_contact_is_held(self) -> None:
        for index, contact in enumerate(
            ("anonymized_0a1b2c3d@example.com", "not-an-address", "a@x.ro, b@y.ro", "a@b", "invalid@-")
        ):
            with self.subTest(contact=contact):
                customer = _company(contact)
                invoice = create_invoice(customer, number=f"INV-NOTICE-P{index}")
                self.assertIsNone(notice_recipient(customer.pk, template_key="invoice_issued", document=invoice))
                self.assertEqual(len(_holds(invoice)), 1)

    def test_a_contact_that_is_an_erased_persons_address_is_cleared_and_held(self) -> None:
        owner = User.objects.create_user(email=ERASED, password="x-pass-123")
        customer = _company(ERASED)
        CustomerMembership.objects.create(user=owner, customer=customer, role="owner")
        _erase(owner)
        self.assertEqual(Customer.objects.get(pk=customer.pk).primary_email, "", "the erasure cleared it")
        # A write that bypassed the erasure put the address back (a stale save, a bulk update).
        Customer.objects.filter(pk=customer.pk).update(primary_email=f"Owner <{ERASED.upper()}>")
        invoice = create_invoice(customer, number="INV-NOTICE-4")

        self.assertIsNone(notice_recipient(customer.pk, template_key="invoice_issued", document=invoice))

        self.assertEqual(Customer.objects.get(pk=customer.pk).primary_email, "")
        self.assertEqual(len(_holds(invoice)), 1)
        self.assertEqual(
            AuditEvent.objects.filter(action="customer_contact_cleared", object_id=str(customer.pk)).count(), 2
        )

    def test_an_anonymised_or_deleted_customer_has_no_recipient_and_no_hold(self) -> None:
        person = User.objects.create_user(email=ERASED, password="x-pass-123")
        individual = create_individual_customer(first_name="Erased", last_name="Owner", email=ERASED)
        CustomerMembership.objects.create(user=person, customer=individual, role="owner")
        _erase(person)
        self.assertIsNotNone(Customer.all_objects.get(pk=individual.pk).anonymized_at)
        deleted = _company(LIVE)
        deleted.soft_delete()
        for customer in (individual, deleted):
            with self.subTest(customer=customer.pk):
                invoice = create_invoice(customer, number=f"INV-NOTICE-D{customer.pk}")
                self.assertIsNone(notice_recipient(customer.pk, template_key="invoice_issued", document=invoice))
                self.assertEqual(_holds(invoice), [])
        self.assertIsNone(notice_recipient(10**9, template_key="invoice_issued", document=deleted))

    def test_a_hold_on_an_order_survives_the_owners_erasure(self) -> None:
        owner = User.objects.create_user(email="order.owner@example.test", password="x-pass-123")
        customer = _company("")
        CustomerMembership.objects.create(user=owner, customer=customer, role="owner")
        order = Order.objects.create(
            customer=customer, currency=create_currency(), customer_email="order.owner@example.test"
        )
        hold_notice(customer.pk, template_key="order_placed", document=order)
        (event,) = _holds(order, "order_placed")
        _erase(owner)
        self.assertTrue(AuditEvent.objects.filter(pk=event.pk, action="notice_held").exists())
