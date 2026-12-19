"""Dates a customer or a tax rule carries are the operator's calendar day (#778).

An instant just after midnight in Bucharest is still the previous day in UTC: `strftime` on the
stored UTC value, or `timezone.now().date()`, dates it a day early.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from unittest.mock import patch

from django.core import mail
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from freezegun import freeze_time

from apps.billing.invoice_service import send_invoice_email
from apps.billing.tax_models import TaxRule
from apps.common.utils import format_document_datetime
from tests.factories.billing_factories import create_currency, create_customer, create_invoice

# 1 January 2027, 00:30 in Bucharest (EET, UTC+2); still 31 December in UTC.
NEW_YEAR_0030 = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class InvoiceEmailDueDateTests(TestCase):
    @patch("apps.billing.invoice_service.generate_invoice_pdf", return_value=b"pdf")
    def test_the_due_date_is_the_operator_day(self, _pdf: object) -> None:
        customer = create_customer("Due Date SRL")
        invoice = create_invoice(customer, create_currency("RON"), number="INV-DUE-1")
        invoice.due_at = datetime(2027, 1, 31, 22, 30, tzinfo=UTC)  # 1 February, 00:30 in Bucharest
        invoice.save(update_fields=["due_at"])

        with timezone.override("America/New_York"):
            self.assertTrue(send_invoice_email(invoice, recipient_email="billing@example.com"))

        self.assertIn("Due Date: 01.02.2027", mail.outbox[0].body)


class TaxRuleSetupStartDayTests(TestCase):
    @freeze_time(NEW_YEAR_0030)
    def test_rules_created_after_operator_midnight_start_on_the_operator_day(self) -> None:
        TaxRule.objects.filter(country_code="US").delete()

        call_command("setup_tax_rules", stdout=open("/dev/null", "w"))  # noqa: SIM115  # discard the report

        self.assertEqual(TaxRule.objects.get(country_code="US", tax_type="vat").valid_from, date(2027, 1, 1))


class DocumentDatetimeFormatTests(SimpleTestCase):
    def test_an_instant_is_written_as_the_operator_wall_clock(self) -> None:
        with timezone.override("America/New_York"):
            self.assertEqual(format_document_datetime(NEW_YEAR_0030), "01.01.2027 00:30")

    def test_summer_time_is_applied(self) -> None:
        self.assertEqual(format_document_datetime(datetime(2026, 7, 1, 21, 15, tzinfo=UTC)), "02.07.2026 00:15")
