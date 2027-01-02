"""Every customer notice goes to the customer's live contact, never to the address frozen on a document (#934).

The 16 document notices and the 4 payment notices ask `notice_recipient`. With a contact, the notice is addressed
to it and the buyer email on the invoice or the customer email on the order is ignored. With none, nothing is
sent and one `notice_held` event names the document (the payment, for a payment notice).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.billing import signals as billing_signals
from apps.billing.fiscal_correction_worker import _send_credit_note_email
from apps.billing.invoice_models import DOCUMENT_KIND_CREDIT_NOTE, Invoice
from apps.billing.models import Payment
from apps.billing.payment_models import PaymentRetryAttempt
from apps.customers.customer_models import Customer
from apps.customers.recipients import NOTICE_HELD_ERROR
from apps.notifications.services import EmailResult, EmailService
from apps.orders import signals as order_signals
from apps.orders.models import Order, OrderItem
from apps.products.models import Product
from tests.factories.billing_factories import create_currency, create_invoice

LIVE = "live.contact@example.test"
FROZEN = "frozen.on.document@example.test"
APPS = Path(__file__).resolve().parents[2] / "apps"


class Sent:
    """Stands in for the template send: records the address each notice was written to."""

    def __init__(self) -> None:
        self.recipients: list[str] = []

    def __call__(self, *args: Any, **kwargs: Any) -> EmailResult:
        self.recipients.append(kwargs["recipient"])
        return EmailResult(success=True)


class NoticeSiteTests(TestCase):
    def setUp(self) -> None:
        self.customer = Customer.objects.create(
            name="Sites SRL", customer_type="company", company_name="Sites SRL", status="active", primary_email=LIVE
        )
        self.currency = create_currency()
        self.invoice = create_invoice(self.customer, currency=self.currency, number="INV-SITES-1")
        Invoice.objects.filter(pk=self.invoice.pk).update(
            bill_to_email=FROZEN, due_at=timezone.now() - timezone.timedelta(days=2)
        )
        self.invoice.refresh_from_db()
        self.payment = Payment.objects.create(
            customer=self.customer,
            invoice=self.invoice,
            currency=self.currency,
            amount_cents=100,
            payment_method="bank",
        )
        self.order = Order.objects.create(
            order_number=f"SITES-{uuid4().hex[:8]}",
            customer=self.customer,
            currency=self.currency,
            customer_name="Sites SRL",
            customer_email=FROZEN,
        )
        product = Product.objects.create(
            name="Sites hosting", slug=f"sites-{uuid4().hex}", product_type="shared_hosting", is_active=True
        )
        self.item = OrderItem.objects.create(
            order=self.order,
            product=product,
            product_name=product.name,
            product_type="shared_hosting",
            quantity=1,
            unit_price_cents=1000,
            tax_rate=Decimal("0.21"),
        )

    def sites(self) -> list[tuple[str, Callable[[], object], object]]:
        """(template key, the notice, the document its hold names)."""
        invoice, payment, order, item = self.invoice, self.payment, self.order, self.item
        retry = PaymentRetryAttempt(payment=payment)
        return [
            ("invoice_created", lambda: billing_signals._send_invoice_created_email(invoice), invoice),
            ("invoice_issued", lambda: billing_signals._send_invoice_issued_email(invoice), invoice),
            ("payment_received", lambda: billing_signals._send_payment_received_email(invoice), invoice),
            ("invoice_overdue", lambda: billing_signals._send_invoice_overdue_email(invoice), invoice),
            ("invoice_voided", lambda: billing_signals._send_invoice_voided_email(invoice), invoice),
            (
                "invoice_refund_confirmation",
                lambda: billing_signals._send_invoice_refund_confirmation(invoice),
                invoice,
            ),
            ("invoice_issued", lambda: EmailService.send_invoice_created(invoice), invoice),
            ("payment_received", lambda: EmailService.send_invoice_paid(invoice), invoice),
            ("payment_overdue", lambda: EmailService.send_payment_reminder(invoice), invoice),
            ("payment_success", lambda: billing_signals._send_payment_success_email(payment), payment),
            ("payment_failed", lambda: billing_signals._send_payment_failed_email(payment), payment),
            ("payment_refund", lambda: billing_signals._send_payment_refund_email(payment), payment),
            ("payment_retry_success", lambda: billing_signals._send_retry_success_email(retry), payment),
            ("order_placed", lambda: order_signals._send_order_confirmation_email(order), order),
            ("order_completed", lambda: order_signals._send_order_completed_email(order), order),
            ("order_cancelled", lambda: order_signals._send_order_cancelled_email(order), order),
            ("service_ready", lambda: order_signals._send_service_ready_email(item), order),
            ("provisioning_failed", lambda: order_signals._send_provisioning_failed_email(item), order),
        ]

    def test_each_notice_goes_to_the_live_contact(self) -> None:
        for key, notice, _document in self.sites():
            with self.subTest(site=key, notice=notice):
                sent = Sent()
                with patch.object(EmailService, "send_template_email", side_effect=sent):
                    notice()
                self.assertEqual(sent.recipients, [LIVE])
        self.assertFalse(AuditEvent.objects.filter(action="notice_held").exists())

    def test_with_no_contact_nothing_is_sent_and_the_document_holds_the_notice(self) -> None:
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="")
        for key, notice, document in self.sites():
            with self.subTest(site=key, notice=notice):
                sent = Sent()
                with patch.object(EmailService, "send_template_email", side_effect=sent):
                    notice()
                self.assertEqual(sent.recipients, [])
                self.assertTrue(
                    AuditEvent.objects.filter(
                        action="notice_held", object_id=str(document.pk), metadata__template_key=key
                    ).exists(),
                    key,
                )

    def test_a_held_facade_send_answers_with_the_held_error(self) -> None:
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="")
        for send in (
            EmailService.send_invoice_created,
            EmailService.send_invoice_paid,
            EmailService.send_payment_reminder,
        ):
            with self.subTest(send=send.__name__):
                result = send(self.invoice)
                self.assertEqual((result.success, result.error), (False, NOTICE_HELD_ERROR))

    def test_the_credit_note_goes_to_the_live_contact_or_is_held_once(self) -> None:
        note = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="CN-SITES-1",
            document_kind=DOCUMENT_KIND_CREDIT_NOTE,
            subtotal_cents=-100,
            total_cents=-100,
            bill_to_email=FROZEN,
            reverses_invoice=self.invoice,
            issued_at=timezone.now(),
        )
        sent = Sent()
        with (
            patch("apps.billing.issuers.documents.get_invoice_pdf_bytes", return_value=b"%PDF-1.4"),
            patch.object(EmailService, "send_template_email", side_effect=sent),
        ):
            self.assertEqual(_send_credit_note_email(note), (True, ""))
            Customer.objects.filter(pk=self.customer.pk).update(primary_email="")
            for _ in range(2):  # the hourly sweep retries a held note
                self.assertEqual(_send_credit_note_email(note), (False, "No email address for the customer"))
        self.assertEqual(sent.recipients, [LIVE])
        holds = AuditEvent.objects.filter(action="notice_held", object_id=str(note.pk))
        self.assertEqual(holds.count(), 1)

    def test_the_order_proforma_goes_to_the_live_contact(self) -> None:
        proforma = self._order_proforma()
        addressed: list[str] = []

        def queued(proforma: object, email: str, **kwargs: Any) -> EmailResult:
            addressed.append(email)
            return EmailResult(success=True)

        with patch("apps.billing.proforma_service.queue_proforma_message", side_effect=queued):
            order_signals._send_proforma_email_for_order(self.order)
        self.assertEqual(addressed, [LIVE])
        self.assertEqual(type(proforma).objects.get(pk=proforma.pk).status, "sent")

    def _order_proforma(self) -> Any:
        from apps.billing.proforma_models import ProformaInvoice  # noqa: PLC0415

        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="PRO-SITES-1",
            bill_to_email=FROZEN,
            valid_until=timezone.now() + timezone.timedelta(days=30),
        )
        Order.objects.filter(pk=self.order.pk).update(proforma=proforma)
        self.order.refresh_from_db()
        return proforma


class FrozenAddressGuardTests(TestCase):
    def test_no_notice_is_addressed_to_an_address_frozen_on_a_document(self) -> None:
        pattern = re.compile(r"(recipient|recipient_email|to)=\[?[^,)\n]*\b(bill_to_email|customer_email)\b")
        assignment = re.compile(r"recipient = [^#\n]*\b(bill_to_email|customer_email)\b")
        offenders = [
            f"{path.relative_to(APPS)}:{number}"
            for path in sorted(APPS.rglob("*.py"))
            if "migrations" not in path.parts
            for number, line in enumerate(path.read_text().splitlines(), start=1)
            if pattern.search(line) or assignment.search(line)
        ]
        self.assertEqual(offenders, [])
