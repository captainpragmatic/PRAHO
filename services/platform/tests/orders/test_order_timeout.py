"""
Tests for payment-method-aware order-timeout cancellation (#222).

`_handle_order_timeout` cancelled ANY awaiting_payment order 24h after creation, including
bank-transfer / manual orders whose wire legitimately settles over 1-3 business days — cancelling
paying customers and expiring the proforma the customer was still holding.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from decimal import Decimal
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from apps.billing.models import Currency
from apps.billing.proforma_models import ProformaInvoice
from apps.billing.proforma_service import ProformaService
from apps.customers.models import Customer
from apps.orders.models import Order, OrderItem
from apps.orders.services import OrderService, StatusChangeData
from apps.orders.tasks import process_pending_orders
from apps.products.models import Product
from tests.helpers.fsm_helpers import force_status


class OrderTimeoutTestCase(TestCase):
    """#222: the auto-cancel deadline must depend on payment method, not a flat 24h."""

    def setUp(self) -> None:
        self.currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        self.customer = Customer.objects.create(
            name="Timeout Test SRL",
            customer_type="company",
            status="active",
            primary_email="timeout@test.ro",
        )

    def _order(self, *, payment_method: str, hours_old: float, with_proforma_valid_days: int | None = None) -> Order:
        order = Order.objects.create(
            customer=self.customer,
            currency=self.currency,
            customer_email=self.customer.primary_email,
            customer_name=self.customer.name,
            payment_method=payment_method,
            subtotal_cents=10000,
            tax_cents=2100,
            total_cents=12100,
            billing_address={},
        )
        force_status(order, "awaiting_payment")

        if with_proforma_valid_days is not None:
            proforma = ProformaInvoice.objects.create(
                customer=self.customer,
                currency=self.currency,
                number=f"PRO-{uuid.uuid4().hex[:8]}",
                total_cents=12100,
                valid_until=timezone.now() + timedelta(days=with_proforma_valid_days),
            )
            order.proforma = proforma
            order.save(update_fields=["proforma"])

        # created_at is auto_now_add, so push it into the past via an update.
        Order.objects.filter(pk=order.pk).update(created_at=timezone.now() - timedelta(hours=hours_old))
        order.refresh_from_db()
        return order

    def _run(self) -> None:
        # The cancellation email fires on transaction commit.
        with self.captureOnCommitCallbacks(execute=True):
            process_pending_orders()

    def _status(self, order: Order) -> str:
        order.refresh_from_db()
        return order.status

    # --- card / immediate methods: unchanged 24h behaviour ---

    def test_card_order_past_24h_is_cancelled(self) -> None:
        """Non-regression: card orders still time out at 24h."""
        order = self._order(payment_method="card", hours_old=25)

        self._run()

        self.assertEqual(self._status(order), "cancelled")

    def test_card_order_under_24h_is_not_cancelled(self) -> None:
        order = self._order(payment_method="card", hours_old=1)

        self._run()

        self.assertEqual(self._status(order), "awaiting_payment")

    def test_paypal_crypto_wallet_keep_the_24h_card_path(self) -> None:
        for method in ("paypal", "crypto", "wallet"):
            with self.subTest(method=method):
                order = self._order(payment_method=method, hours_old=25)

                self._run()

                self.assertEqual(self._status(order), "cancelled")

    # --- the proforma the customer holds is the deadline, whatever the method (#916) ---

    def test_card_order_is_not_cancelled_while_its_proforma_is_valid(self) -> None:
        """#916: a proforma that says 30 days must not be withdrawn after 24 hours."""
        order = self._order(payment_method="card", hours_old=25, with_proforma_valid_days=29)

        self._run()

        self.assertEqual(self._status(order), "awaiting_payment")

    def test_card_order_is_cancelled_once_its_proforma_expires(self) -> None:
        order = self._order(payment_method="card", hours_old=1, with_proforma_valid_days=-1)

        self._run()

        self.assertEqual(self._status(order), "cancelled")

    def test_blank_method_promoted_to_card_keeps_the_deadline_it_was_issued(self) -> None:
        """Confirming a PaymentIntent turns a blank method into "card" after the proforma was issued."""
        order = self._order(payment_method="", hours_old=25)
        self._run()
        order.refresh_from_db()
        assert order.proforma is not None
        promised = order.proforma.valid_until
        Order.objects.filter(pk=order.pk).update(payment_method="card")

        self._run()

        self.assertEqual(self._status(order), "awaiting_payment")
        self.assertGreater(promised, timezone.now() + timedelta(days=29))

    # --- the window opens when payment is requested, not when the order is drafted (#916) ---

    def _submit(self, order: Order) -> None:
        product = Product.objects.create(slug=f"timeout-{uuid.uuid4().hex[:8]}", name="Hosting", product_type="other")
        OrderItem.objects.create(
            order=order,
            product=product,
            product_name=product.name,
            product_type=product.product_type,
            quantity=1,
            unit_price_cents=10000,
            tax_rate=Decimal("0.2100"),
        )
        with (
            patch("apps.orders.preflight.OrderPreflightValidationService.assert_valid"),
            self.captureOnCommitCallbacks(execute=False),
        ):
            result = OrderService.update_order_status(order, StatusChangeData(new_status="awaiting_payment"))
        self.assertTrue(result.is_ok(), str(result))
        order.refresh_from_db()

    def test_late_submission_and_retry_get_the_whole_window(self) -> None:
        for method, hours in (("card", 24), ("bank_transfer", 72)):
            for status in ("draft", "failed"):
                with self.subTest(method=method, status=status):
                    order = self._order(payment_method=method, hours_old=240)
                    force_status(order, status)
                    before = timezone.now()

                    self._submit(order)

                    assert order.proforma is not None
                    self.assertGreaterEqual(order.proforma.valid_until, before + timedelta(hours=hours))
                    self.assertLessEqual(order.proforma.valid_until, timezone.now() + timedelta(hours=hours))
                    self._run()
                    self.assertEqual(self._status(order), "awaiting_payment")

    def test_a_reused_proforma_gets_the_whole_window(self) -> None:
        """A retry extends the proforma it reuses; a draft's proforma takes its deadline on submission."""
        for status, left in (("failed", timedelta(minutes=30)), ("draft", timedelta(days=20))):
            with self.subTest(status=status):
                order = self._order(payment_method="card", hours_old=23, with_proforma_valid_days=1)
                ProformaInvoice.objects.filter(pk=order.proforma_id).update(valid_until=timezone.now() + left)
                force_status(order, status)
                order.refresh_from_db()
                reused, before = order.proforma_id, timezone.now()

                self._submit(order)

                self.assertEqual(order.proforma_id, reused)
                assert order.proforma is not None
                self.assertGreaterEqual(order.proforma.valid_until, before + timedelta(hours=24))
                self.assertLessEqual(order.proforma.valid_until, timezone.now() + timedelta(hours=24))

    def test_a_retry_never_shortens_the_date_the_customer_was_given(self) -> None:
        order = self._order(payment_method="card", hours_old=23, with_proforma_valid_days=20)
        assert order.proforma is not None
        promised = order.proforma.valid_until
        force_status(order, "failed")

        self._submit(order)

        self.assertEqual(order.proforma.valid_until, promised)

    def test_a_draft_proforma_is_not_capped_before_submission(self) -> None:
        """Checkout with a gift card issues the proforma, and holds the gift value, on the draft."""
        order = self._order(payment_method="card", hours_old=23)
        force_status(order, "draft")

        proforma = ProformaService.create_from_order(order).unwrap()

        self.assertGreater(proforma.valid_until, timezone.now() + timedelta(days=29))

    def test_a_repaired_proforma_counts_from_the_submission(self) -> None:
        """A lost proforma is rebuilt with the original window: neither shortened nor restarted."""
        order = self._order(payment_method="card", hours_old=240)
        force_status(order, "draft")
        self._submit(order)
        submitted = timezone.now() - timedelta(hours=10)
        order.status_history.filter(new_status="awaiting_payment").update(created_at=submitted)
        Order.objects.filter(pk=order.pk).update(proforma=None)

        self._run()

        order.refresh_from_db()
        self.assertEqual(order.status, "awaiting_payment")
        assert order.proforma is not None
        self.assertEqual(order.proforma.valid_until, submitted + timedelta(hours=24))

    # --- bank_transfer / manual: the #222 fix ---

    def test_bank_transfer_order_is_not_cancelled_at_25h(self) -> None:
        """The #222 bug: a bank-transfer wire in flight must not be cancelled at 25h."""
        order = self._order(payment_method="bank_transfer", hours_old=25, with_proforma_valid_days=30)

        self._run()

        self.assertEqual(self._status(order), "awaiting_payment")

    def test_bank_transfer_order_is_cancelled_past_its_proforma_validity(self) -> None:
        """Offline orders still time out — just at the proforma window the customer was given."""
        order = self._order(payment_method="bank_transfer", hours_old=1)
        # A proforma that already expired.
        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number=f"PRO-{uuid.uuid4().hex[:8]}",
            total_cents=12100,
            valid_until=timezone.now() - timedelta(hours=1),
        )
        order.proforma = proforma
        order.save(update_fields=["proforma"])

        self._run()

        self.assertEqual(self._status(order), "cancelled")

    def test_bank_transfer_missing_proforma_is_cancelled_at_73h(self) -> None:
        """A repaired proforma keeps the effective deadline anchored to order creation."""
        order = self._order(payment_method="bank_transfer", hours_old=73)

        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            process_pending_orders()
            order.refresh_from_db()
            self.assertEqual(order.status, "cancelled")
            self.assertIsNotNone(order.proforma, "the sweep repairs the missing proforma before timing out")
            assert order.proforma is not None
            self.assertEqual(order.proforma.valid_until, order.created_at + timedelta(hours=72))

        for callback in callbacks:
            callback()
        order.refresh_from_db()
        self.assertIsNone(order.proforma, "cancellation removes the unsent draft")

    def test_bank_transfer_fallback_deadline_used_when_no_proforma_can_be_anchored(self) -> None:
        """Helper-level: when an offline order genuinely has no proforma, the deadline is the 72h
        fallback rather than the 24h card window."""
        from apps.orders.tasks import _order_timeout_deadline  # noqa: PLC0415

        order = self._order(payment_method="bank_transfer", hours_old=1)
        self.assertIsNone(order.proforma)

        deadline, basis = _order_timeout_deadline(order)

        self.assertEqual(basis, "bank_transfer_fallback")
        self.assertEqual(deadline, order.created_at + timedelta(hours=72))

    def test_empty_payment_method_is_treated_as_offline(self) -> None:
        """An unknown method is fail-open: never cancel a possible payer at 25h."""
        order = self._order(payment_method="", hours_old=25)

        self._run()

        self.assertEqual(self._status(order), "awaiting_payment")

    def test_unknown_nonempty_payment_method_is_treated_as_offline(self) -> None:
        """Fail-open must cover NOVEL methods too, not just the empty string: a
        method this code has never heard of must get the customer-safe offline
        window, never the aggressive card sweep (review of #222)."""
        order = self._order(payment_method="sepa_debit", hours_old=25, with_proforma_valid_days=30)

        self._run()

        self.assertEqual(self._status(order), "awaiting_payment")
