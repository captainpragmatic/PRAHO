"""The staff invoice sender writes to the customer's live contact, and never to an erased person's address (#934)."""

from __future__ import annotations

from unittest.mock import patch

from django.core import mail
from django.test import TestCase, override_settings

from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.billing.invoice_models import Invoice
from apps.billing.invoice_service import send_invoice_email
from apps.customers.customer_models import Customer
from apps.notifications.models import EmailSuppression
from apps.users.models import CustomerMembership, User
from tests.factories.billing_factories import create_invoice
from tests.factories.core_factories import create_individual_customer

LIVE = "live.contact@example.test"


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class InvoiceSenderRecipientTests(TestCase):
    def setUp(self) -> None:
        self.customer = Customer.objects.create(
            name="Sender SRL", customer_type="company", company_name="Sender SRL", status="active", primary_email=LIVE
        )
        self.invoice = create_invoice(self.customer, number="INV-SENDER-1")
        Invoice.objects.filter(pk=self.invoice.pk).update(bill_to_email="frozen@example.test")
        self.invoice.refresh_from_db()
        pdf = patch("apps.billing.invoice_service.generate_invoice_pdf", return_value=b"%PDF-1.4")
        pdf.start()
        self.addCleanup(pdf.stop)
        mail.outbox.clear()

    def test_the_default_recipient_is_the_live_contact(self) -> None:
        self.assertTrue(send_invoice_email(self.invoice))
        self.assertEqual([message.to for message in mail.outbox], [[LIVE]])

    def test_with_no_contact_nothing_is_sent_and_the_notice_is_held(self) -> None:
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="")
        self.assertFalse(send_invoice_email(self.invoice))
        self.assertEqual(mail.outbox, [])
        held = AuditEvent.objects.filter(
            action="notice_held", object_id=str(self.invoice.pk), metadata__template_key="invoice_issued"
        )
        self.assertEqual(held.count(), 1)

    def test_an_erasure_that_lands_while_the_pdf_is_made_stops_the_send(self) -> None:
        owner = User.objects.create_user(email=LIVE, password="x-pass-123")
        CustomerMembership.objects.create(user=owner, customer=self.customer, role="owner")
        request = GDPRDeletionService.create_deletion_request(user=owner, deletion_type="anonymize").unwrap()
        erasures: list[bool] = []

        def erased_while_rendering(invoice: Invoice) -> bytes:
            erasures.append(GDPRDeletionService.process_deletion_request(request).is_ok())
            return b"%PDF-1.4"

        with patch("apps.billing.invoice_service.generate_invoice_pdf", side_effect=erased_while_rendering):
            self.assertFalse(send_invoice_email(self.invoice))
        self.assertEqual(erasures, [True], "the PDF was made and the erasure committed meanwhile")
        self.assertTrue(EmailSuppression.erased_among([LIVE]))
        self.assertEqual(mail.outbox, [])

    def test_an_anonymised_customer_whose_contact_was_not_the_login_gets_nothing(self) -> None:
        person = User.objects.create_user(email="login.address@example.test", password="x-pass-123")
        individual = create_individual_customer(first_name="Other", last_name="Address", email=LIVE)
        CustomerMembership.objects.create(user=person, customer=individual, role="owner")
        invoice = create_invoice(individual, number="INV-SENDER-2")
        request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
        erasures: list[bool] = []

        def erased_while_rendering(invoice: Invoice) -> bytes:
            erasures.append(GDPRDeletionService.process_deletion_request(request).is_ok())
            return b"%PDF-1.4"

        with patch("apps.billing.invoice_service.generate_invoice_pdf", side_effect=erased_while_rendering):
            self.assertFalse(send_invoice_email(invoice))
        self.assertEqual(erasures, [True])
        self.assertIsNotNone(Customer.all_objects.get(pk=individual.pk).anonymized_at)
        self.assertEqual(mail.outbox, [])

    def test_an_erased_persons_address_given_explicitly_is_refused(self) -> None:
        person = User.objects.create_user(email="erased.payer@example.test", password="x-pass-123")
        request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(request).is_ok())

        self.assertFalse(send_invoice_email(self.invoice, recipient_email="Payer <ERASED.PAYER@example.test>"))
        self.assertEqual(mail.outbox, [])
        self.assertTrue(send_invoice_email(self.invoice, recipient_email="accounts@example.test"))
        self.assertEqual([message.to for message in mail.outbox], [["accounts@example.test"]])
