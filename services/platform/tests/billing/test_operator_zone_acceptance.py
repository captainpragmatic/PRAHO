"""Acceptance for #778: a New York staff member working at 00:30 Bucharest on 1 January.

The order, the tax point, the VAT rule and the dates the customer is sent are all the operator's
1 January 2027, although it is still 31 December both in UTC and where the staff member sits. The
staff member's zone is activated for the whole flow, the way a viewer-zone feature would, so this
also guards against that feature ever moving a fiscal date.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal

from django.conf import settings
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone
from freezegun import freeze_time

from apps.billing.invoice_models import Invoice
from apps.billing.models import Currency
from apps.billing.signals import _invoice_email_context
from apps.billing.tax_models import TaxRule
from apps.common.tax_service import TaxService
from apps.common.utils import format_document_date
from apps.customers.models import Customer
from apps.orders.models import Order
from apps.users.models import UserProfile
from tests.factories.core_factories import create_staff_user

NEW_YEAR_0030 = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)


@override_settings(CACHES=settings.LOCMEM_TEST_CACHE)
class NewYorkStaffAtBucharestMidnightTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        TaxRule.objects.filter(country_code="RO", tax_type="vat").delete()
        TaxRule.objects.create(
            country_code="RO", tax_type="vat", rate=Decimal("0.2100"),
            valid_from=date(2017, 1, 1), valid_to=date(2026, 12, 31), is_eu_member=True,
        )
        TaxRule.objects.create(
            country_code="RO", tax_type="vat", rate=Decimal("0.2500"), valid_from=date(2027, 1, 1), is_eu_member=True,
        )
        TaxService.invalidate_cache("RO")
        staff = create_staff_user(username="ny_staff")
        self.profile, _ = UserProfile.objects.update_or_create(user=staff, defaults={"timezone": "America/New_York"})
        self.currency = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})[0]
        self.customer = Customer.objects.create(
            name="Bucharest SRL", customer_type="company", status="active", primary_email="buyer@example.ro"
        )

    @freeze_time(NEW_YEAR_0030)
    def test_the_whole_flow_is_dated_on_the_operator_new_year(self) -> None:
        with timezone.override(self.profile.timezone):
            order = Order.objects.create(customer=self.customer, currency=self.currency)
            rate = TaxService.get_vat_rate("RO")
            invoice = Invoice.objects.create(
                customer=self.customer,
                currency=self.currency,
                number="INV-NY-1",
                status="draft",
                subtotal_cents=10000,
                tax_cents=2500,
                total_cents=12500,
                bill_to_name=self.customer.name,
                bill_to_country="RO",
            )
            invoice.issue()
            invoice.save()
            email = _invoice_email_context(invoice)

        invoice.refresh_from_db()
        self.assertTrue(order.order_number.startswith("ORD-2027-"), order.order_number)
        self.assertEqual(rate, Decimal("25"))
        self.assertEqual(invoice.tax_point_date, date(2027, 1, 1))
        self.assertEqual(email["invoice_date"], "01.01.2027")
        self.assertEqual(format_document_date(invoice.issued_at), "01.01.2027")  # the PDF's issue date
