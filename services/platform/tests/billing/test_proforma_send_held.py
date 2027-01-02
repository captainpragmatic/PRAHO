"""A proforma with no customer contact is held, not sent, and stays a draft (#934)."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.billing.proforma_models import ProformaInvoice
from apps.billing.proforma_service import send_proforma_email
from apps.customers.customer_models import Customer
from apps.notifications.services import EmailResult
from apps.orders import signals as order_signals
from apps.orders.models import Order
from tests.factories.billing_factories import create_currency


class ProformaSendHeldTests(TestCase):
    def setUp(self) -> None:
        self.customer = Customer.objects.create(
            name="Held SRL", customer_type="company", company_name="Held SRL", status="active", primary_email=""
        )
        currency = create_currency()
        self.proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=currency,
            number="PRO-HELD-1",
            bill_to_email="frozen@example.test",
            valid_until=timezone.now() + timezone.timedelta(days=30),
        )
        self.order = Order.objects.create(
            customer=self.customer, currency=currency, customer_email="frozen@example.test", proforma=self.proforma
        )

    def test_no_contact_returns_false_with_a_warning_and_the_proforma_stays_a_draft(self) -> None:
        with (
            patch("apps.billing.proforma_service.queue_proforma_message") as queued,
            self.assertLogs("apps.billing.proforma_service", level="WARNING") as logs,
        ):
            self.assertFalse(send_proforma_email(self.proforma))
            order_signals._send_proforma_email_for_order(self.order)
        queued.assert_not_called()
        self.assertTrue(all(record.levelname == "WARNING" for record in logs.records), logs.output)
        self.assertEqual(ProformaInvoice.objects.get(pk=self.proforma.pk).status, "draft")
        held = AuditEvent.objects.filter(
            action="notice_held", object_id=str(self.proforma.pk), metadata__template_key="proforma"
        )
        self.assertEqual(held.count(), 1)

    def test_with_a_contact_it_is_sent_there_and_not_to_the_frozen_address(self) -> None:
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="billing@example.test")
        with patch(
            "apps.billing.proforma_service.queue_proforma_message", return_value=EmailResult(success=True)
        ) as queued:
            self.assertTrue(send_proforma_email(self.proforma))
        self.assertEqual(queued.call_args.args[1], "billing@example.test")
