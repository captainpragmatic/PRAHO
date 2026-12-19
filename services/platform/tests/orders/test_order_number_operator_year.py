"""An order placed in the first hours of 1 January is numbered in the new year (#778).

Between 00:00 and 02:00 Bucharest on 1 January the UTC year is still the old one. Order numbers are
the operator's year: ORD-2027-..., not ORD-2026-...
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from django.test import TestCase
from freezegun import freeze_time

from apps.billing.models import Currency
from apps.customers.models import Customer
from apps.orders.models import Order
from apps.orders.services import OrderNumberingService

# 1 January 2027, 00:30 in Bucharest (EET, UTC+2); still 2026 in UTC.
NEW_YEAR_0030 = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)


class OrderNumberYearTests(TestCase):
    def setUp(self) -> None:
        self.currency = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})[0]
        self.customer = Customer.objects.create(
            name="New Year SRL", customer_type="company", status="active", primary_email="ny@example.ro"
        )
        self.prefix = f"ORD-2027-{str(self.customer.pk).replace('-', '')[:8].upper()}-"

    def test_orders_in_the_first_hours_of_the_year_carry_the_new_year(self) -> None:
        with freeze_time(NEW_YEAR_0030):
            first = Order.objects.create(customer=self.customer, currency=self.currency)
        with freeze_time(NEW_YEAR_0030 + timedelta(minutes=10)):
            second = Order.objects.create(customer=self.customer, currency=self.currency)

        self.assertEqual(first.order_number, f"{self.prefix}0001")
        self.assertEqual(second.order_number, f"{self.prefix}0002")

    @freeze_time(NEW_YEAR_0030)
    def test_the_service_numbers_in_the_operator_year(self) -> None:
        self.assertEqual(OrderNumberingService.generate_order_number(self.customer), f"{self.prefix}0001")
