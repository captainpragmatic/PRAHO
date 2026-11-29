"""A coupon removed from an order can be applied to it again (#421).

Removing a coupon reverses its redemption row and keeps it as evidence. Each application is its own
row: a re-apply inserts a new one beside the reversed one, and at most one row per coupon and order
is live (pending or applied). Counters move once per row, so they equal the live applications.
"""

from decimal import Decimal

from django.db import IntegrityError, transaction
from django.test import TestCase
from django.utils import timezone

from apps.billing.models import Currency
from apps.customers.models import Customer
from apps.orders.models import Order, OrderItem
from apps.products.models import Product
from apps.promotions.models import Coupon, CouponRedemption, PromotionCampaign
from apps.promotions.services import CouponService


class CouponReapplyTests(TestCase):
    def setUp(self) -> None:
        self.currency, _ = Currency.objects.get_or_create(
            code="RON", defaults={"name": "Romanian Leu", "symbol": "lei"}
        )
        self.customer = Customer.objects.create(name="Reapply Customer", customer_type="individual", status="active")
        product = Product.objects.create(slug="reapply-hosting", name="Reapply Hosting", product_type="shared_hosting")
        self.order = Order.objects.create(
            customer=self.customer,
            currency=self.currency,
            customer_email="reapply@example.com",
            customer_name="Reapply Customer",
            subtotal_cents=10000,
            total_cents=10000,
        )
        OrderItem.objects.create(
            order=self.order,
            product=product,
            product_name="Reapply Hosting",
            product_type="shared_hosting",
            billing_period="monthly",
            quantity=1,
            unit_price_cents=10000,
            setup_cents=0,
            line_total_cents=10000,
        )
        self.campaign = PromotionCampaign.objects.create(
            name="Reapply Campaign",
            slug="reapply-campaign",
            campaign_type="seasonal",
            start_date=timezone.now() - timezone.timedelta(days=1),
            budget_cents=100000,
            budget_currency=self.currency,
            spent_cents=0,
            status="active",
            is_active=True,
        )
        self.coupon = Coupon.objects.create(
            code="REAPPLY",
            name="Reapply",
            discount_type="percent",
            discount_percent=Decimal("20.00"),
            status="active",
            is_active=True,
            valid_from=timezone.now(),
            campaign=self.campaign,
        )

    def _apply(self) -> object:
        return CouponService.apply_coupon(code="REAPPLY", order=self.order, customer=self.customer)

    def _remove(self) -> int:
        return CouponService.remove_coupon(order=self.order, coupon=self.coupon)

    def _counters(self) -> tuple[int, int, int]:
        self.coupon.refresh_from_db()
        self.campaign.refresh_from_db()
        return self.coupon.total_uses, self.coupon.total_discount_cents, self.campaign.spent_cents

    def test_a_removed_coupon_can_be_applied_again(self) -> None:
        self.assertTrue(self._apply().success)
        self.assertEqual(self._remove(), 1)
        self.assertEqual(self._counters(), (0, 0, 0))  # precondition: the removal reversed it

        result = self._apply()

        self.assertTrue(result.success, getattr(result, "error_message", result))
        rows = list(CouponRedemption.objects.filter(coupon=self.coupon, order=self.order).order_by("created_at"))
        self.assertEqual([row.status for row in rows], ["reversed", "applied"])
        self.assertIsNotNone(rows[0].reversed_at)
        self.assertEqual(self._counters(), (1, 2000, 2000))
        self.order.refresh_from_db()
        self.assertEqual(self.order.discount_cents, 2000)

    def test_two_cycles_leave_two_reversed_rows_and_zero_counters(self) -> None:
        for _ in range(2):
            self.assertTrue(self._apply().success)
            self.assertEqual(self._remove(), 1)

        statuses = list(
            CouponRedemption.objects.filter(coupon=self.coupon, order=self.order).values_list("status", flat=True)
        )
        self.assertEqual(statuses, ["reversed", "reversed"])
        self.assertEqual(self._counters(), (0, 0, 0))
        self.order.refresh_from_db()
        self.assertEqual(self.order.discount_cents, 0)

    def test_a_coupon_still_applied_is_refused(self) -> None:
        self.assertTrue(self._apply().success)

        result = self._apply()

        self.assertFalse(result.success)
        self.assertIn("already applied", result.error_message)
        self.assertEqual(self._counters(), (1, 2000, 2000))

    def test_the_database_allows_one_live_row_per_coupon_and_order(self) -> None:
        self.assertTrue(self._apply().success)
        live = CouponRedemption.objects.get(coupon=self.coupon, order=self.order)
        # Every column of the live row, so the only rule a copy can break is the unique one.
        fields = CouponRedemption.objects.filter(pk=live.pk).values().get()
        for key in ("id", "status", "created_at", "updated_at"):
            fields.pop(key, None)

        with self.assertRaises(IntegrityError) as refused, transaction.atomic():
            CouponRedemption.objects.create(status="applied", **fields)
        self.assertIn("unique", str(refused.exception).lower())

        self.assertTrue(live.mark_reversed())
        CouponRedemption.objects.create(status="applied", **fields)  # beside a reversed row: allowed
        self.assertEqual(
            CouponRedemption.objects.filter(coupon=self.coupon, order=self.order, status="applied").count(), 1
        )

    def test_a_per_customer_limit_counts_live_applications_only(self) -> None:
        Coupon.objects.filter(pk=self.coupon.pk).update(max_uses_per_customer=1)

        self.assertTrue(self._apply().success)
        self.assertEqual(self._remove(), 1)

        self.assertTrue(self._apply().success)
