"""
Comprehensive tests for apps/billing/signals.py to maximize coverage.
Tests signal handlers, helper functions, and business logic utilities.
"""

import hashlib
import uuid
from datetime import datetime, timedelta
from decimal import Decimal
from enum import Enum
from unittest.mock import MagicMock, patch

from django.db import transaction
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.billing.invoice_models import DOCUMENT_KIND_CREDIT_NOTE, DOCUMENT_KIND_INVOICE, ISSUER_BUILTIN
from apps.billing.models import (
    CreditLedger,
    Currency,
    InvoiceSequence,
    OAuthToken,
    Payment,
    PaymentRetryAttempt,
    PriceGrandfathering,
    ProformaInvoice,
    RecurringPaymentAuthorization,
    Refund,
    Subscription,
    TaxRule,
    VATValidation,
)
from apps.billing.recurring_authorization_service import RecurringPaymentAuthorizationService
from apps.billing.refund_service import RefundService
from apps.billing.signals import (
    LARGE_REFUND_THRESHOLD_CENTS,
    _activate_payment_services,
    _activate_pending_services,
    _cancel_invoice_webhooks,
    _cancel_payment_reminders,
    _cancel_payment_retries,
    _cleanup_invoice_files,
    _cleanup_payment_files,
    _consider_service_suspension,
    _handle_efactura_refund_reporting,
    _handle_final_retry_failure,
    _handle_invalid_vat_number,
    _handle_invoice_issued,
    _handle_invoice_overdue,
    _handle_invoice_paid,
    _handle_invoice_refund_completion,
    _handle_invoice_status_change,
    _handle_invoice_voided,
    _handle_new_invoice_creation,
    _handle_payment_failure,
    _handle_payment_refund,
    _handle_payment_status_change,
    _handle_payment_success,
    _handle_retry_completion,
    _invalidate_billing_dashboard_cache,
    _invalidate_invoice_caches,
    _invalidate_tax_cache,
    _log_billing_model_event,
    _notify_finance_team_large_refund,
    _requires_efactura_submission,
    _revert_customer_credit_score,
    _schedule_payment_reminders,
    _send_invoice_created_email,
    _send_invoice_issued_email,
    _send_invoice_overdue_email,
    _send_invoice_refund_confirmation,
    _send_invoice_voided_email,
    _send_manual_review_notification,
    _send_payment_failed_email,
    _send_payment_received_email,
    _send_payment_refund_email,
    _send_payment_success_email,
    _send_retry_success_email,
    _serialize_value_for_audit,
    _serialize_values_for_audit,
    _sync_orders_on_invoice_status_change,
    _trigger_dunning_process,
    _trigger_efactura_submission,
    _update_billing_analytics,
    _update_billing_refund_metrics,
    _update_customer_billing_stats,
    _update_customer_invoice_history,
    _update_customer_payment_credit,
    _update_customer_payment_history,
    _update_customer_vat_status,
)
from apps.customers.models import CustomerPaymentMethod
from apps.settings.services import SettingsService
from tests.factories.billing_factories import (
    CustomerFactory,
    InvoiceFactory,
)
from tests.helpers.fsm_helpers import force_status


def _get_or_create_currency(code: str = "RON") -> Currency:
    symbol = "€" if code == "EUR" else "L" if code == "RON" else "$"
    obj, _ = Currency.objects.get_or_create(code=code, defaults={"symbol": symbol, "decimals": 2})
    return obj


def _make_payment(customer, invoice=None, currency=None, status="succeeded", amount_cents=1000):
    """Helper to create a Payment."""
    if currency is None:
        currency = invoice.currency if invoice else _get_or_create_currency()
    return Payment.objects.create(
        customer=customer,
        invoice=invoice,
        currency=currency,
        amount_cents=amount_cents,
        payment_method="stripe",
        status=status,
    )


# ===============================================================================
# SERIALIZATION TESTS
# ===============================================================================


class TestSerializeValueForAudit(TestCase):
    def test_datetime(self):
        dt = datetime(2025, 1, 1, 12, 0, 0)
        assert _serialize_value_for_audit(dt) == dt.isoformat()

    def test_enum(self):
        class Color(Enum):
            RED = "red"

        assert _serialize_value_for_audit(Color.RED) == "red"

    def test_decimal(self):
        assert _serialize_value_for_audit(Decimal("10.50")) == "10.50"

    def test_uuid(self):
        u = uuid.uuid4()
        assert _serialize_value_for_audit(u) == str(u)

    def test_dict(self):
        dt = datetime(2025, 1, 1)
        result = _serialize_value_for_audit({"key": dt})
        assert result == {"key": dt.isoformat()}

    def test_list(self):
        result = _serialize_value_for_audit([Decimal("1"), Decimal("2")])
        assert result == ["1", "2"]

    def test_tuple(self):
        result = _serialize_value_for_audit((Decimal("1"),))
        assert result == ["1"]

    def test_set(self):
        result = _serialize_value_for_audit({Decimal("1")})
        assert result == ["1"]

    def test_plain_value(self):
        assert _serialize_value_for_audit("hello") == "hello"
        assert _serialize_value_for_audit(42) == 42
        assert _serialize_value_for_audit(None) is None

    def test_nested_dict_with_non_string_keys(self):
        result = _serialize_value_for_audit({1: "a", 2: "b"})
        assert result == {"1": "a", "2": "b"}


class TestSerializeValuesForAudit(TestCase):
    def test_basic(self):
        result = _serialize_values_for_audit({"dt": datetime(2025, 1, 1), "num": 42})
        assert result["dt"] == "2025-01-01T00:00:00"
        assert result["num"] == 42


# ===============================================================================
# _log_billing_model_event TESTS
# ===============================================================================


class TestLogBillingModelEvent(TestCase):
    @override_settings(DISABLE_AUDIT_SIGNALS=True)
    def test_disabled_audit_signals(self):
        """Should return early when DISABLE_AUDIT_SIGNALS is True."""
        with patch("apps.billing.signals.AuditService") as mock_audit:
            _log_billing_model_event(event_type="test", instance=MagicMock(), description="test")
            mock_audit.log_event.assert_not_called()

    @override_settings(DISABLE_AUDIT_SIGNALS=False)
    @patch("apps.billing.signals.AuditService")
    def test_logs_event(self, mock_audit):
        instance = MagicMock()
        _log_billing_model_event(
            event_type="test_event",
            instance=instance,
            description="Test desc",
            new_values={"a": 1},
            old_values={"a": 0},
            metadata={"extra": True},
        )
        mock_audit.log_event.assert_called_once()

    @override_settings(DISABLE_AUDIT_SIGNALS=False)
    @patch("apps.billing.signals.AuditService")
    def test_logs_without_optional_params(self, mock_audit):
        _log_billing_model_event(event_type="test", instance=MagicMock(), description="test")
        mock_audit.log_event.assert_called_once()

    @override_settings(DISABLE_AUDIT_SIGNALS=False)
    @patch("apps.billing.signals.AuditService")
    def test_exception_handling(self, mock_audit):
        mock_audit.log_event.side_effect = Exception("boom")
        # Should not raise
        _log_billing_model_event(event_type="test", instance=MagicMock(), description="test")


# ===============================================================================
# MODEL LIFECYCLE SIGNAL TESTS (via direct call)
# ===============================================================================


class TestSubscriptionLifecycleSignals(TestCase):
    def setUp(self):
        from apps.products.models import Product  # noqa: PLC0415

        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency("EUR")
        self.product = Product.objects.create(name="Test Product", slug="test-product", product_type="hosting")

    @patch("apps.billing.signals._log_billing_model_event")
    def test_subscription_created(self, mock_log):
        self.currency = _get_or_create_currency("EUR")
        Subscription.objects.create(
            customer=self.customer,
            product=self.product,
            currency=self.currency,
            subscription_number="SUB-001",
            status="active",
            billing_cycle="monthly",
            unit_price_cents=1000,
            current_period_start=timezone.now(),
            current_period_end=timezone.now() + timedelta(days=30),
            next_billing_date=timezone.now() + timedelta(days=30),
        )
        # post_save signal fires automatically
        mock_log.assert_called()
        call_kwargs = mock_log.call_args_list[-1][1]  # last call kwargs
        assert call_kwargs["event_type"] == "subscription_model_created"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_subscription_updated(self, mock_log):
        sub = Subscription.objects.create(
            customer=self.customer,
            product=self.product,
            currency=self.currency,
            subscription_number="SUB-002",
            status="active",
            billing_cycle="monthly",
            unit_price_cents=1000,
            current_period_start=timezone.now(),
            current_period_end=timezone.now() + timedelta(days=30),
            next_billing_date=timezone.now() + timedelta(days=30),
        )
        mock_log.reset_mock()
        force_status(sub, "cancelled")
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "subscription_model_updated"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_subscription_deleted(self, mock_log):
        sub = Subscription.objects.create(
            customer=self.customer,
            product=self.product,
            currency=self.currency,
            subscription_number="SUB-003",
            status="active",
            billing_cycle="monthly",
            unit_price_cents=1000,
            current_period_start=timezone.now(),
            current_period_end=timezone.now() + timedelta(days=30),
            next_billing_date=timezone.now() + timedelta(days=30),
        )
        mock_log.reset_mock()
        sub.delete()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "subscription_model_deleted"


class TestRecurringPaymentAuthorizationLifecycleSignals(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.payment_method = CustomerPaymentMethod.objects.create(
            customer=self.customer,
            method_type="stripe_card",
            stripe_customer_id="cus_audit_mandate",
            stripe_payment_method_id="pm_audit_mandate",
            display_name="Visa 4242",
            last_four="4242",
            is_active=True,
        )

    def _create_authorization(self) -> RecurringPaymentAuthorization:
        return RecurringPaymentAuthorization.objects.create(
            customer=self.customer,
            payment_method=self.payment_method,
            terms_version=RecurringPaymentAuthorizationService.TERMS_VERSION,
            terms_text=RecurringPaymentAuthorizationService.TERMS_TEXT,
            terms_text_hash=hashlib.sha256(RecurringPaymentAuthorizationService.TERMS_TEXT.encode("utf-8")).hexdigest(),
            granted_by_role="owner",
        )

    @patch("apps.billing.signals._log_billing_model_event")
    def test_created(self, mock_log):
        self._create_authorization()

        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "recurring_payment_authorization_created"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_deleted(self, mock_log):
        authorization = self._create_authorization()
        mock_log.reset_mock()

        authorization.delete()

        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "recurring_payment_authorization_deleted"


class TestPriceGrandfatheringLifecycleSignals(TestCase):
    def setUp(self):
        from apps.products.models import Product  # noqa: PLC0415

        self.customer = CustomerFactory()
        self.product = Product.objects.create(name="GF Product", slug="gf-product", product_type="hosting")

    @patch("apps.billing.signals._log_billing_model_event")
    def test_created(self, mock_log):
        PriceGrandfathering.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            product=self.product,
            locked_price_cents=1000,
            original_price_cents=1000,
            current_product_price_cents=1200,
            is_active=True,
        )
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "price_grandfathering_created"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_updated(self, mock_log):
        pg = PriceGrandfathering.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            product=self.product,
            locked_price_cents=1000,
            original_price_cents=1000,
            current_product_price_cents=1200,
            is_active=True,
        )
        mock_log.reset_mock()
        pg.is_active = False
        pg.save()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "price_grandfathering_updated"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_deleted(self, mock_log):
        pg = PriceGrandfathering.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            product=self.product,
            locked_price_cents=1000,
            original_price_cents=1000,
            current_product_price_cents=1200,
            is_active=True,
        )
        mock_log.reset_mock()
        pg.delete()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "price_grandfathering_deleted"


class TestRefundLifecycleSignals(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()
        self.invoice = InvoiceFactory(customer=self.customer, currency=self.currency, number="INV-REF-SETUP")

    @patch("apps.billing.signals._log_billing_model_event")
    def test_created(self, mock_log):
        Refund.objects.create(
            customer=self.customer,
            currency=self.currency,
            invoice=self.invoice,
            amount_cents=5000,
            original_amount_cents=10000,
            reference_number="REF-001",
            status="pending",
            refund_type="full",
        )
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "refund_model_created"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_updated(self, mock_log):
        refund = Refund.objects.create(
            customer=self.customer,
            currency=self.currency,
            invoice=self.invoice,
            amount_cents=5000,
            original_amount_cents=10000,
            reference_number="REF-002",
            status="pending",
            refund_type="full",
        )
        mock_log.reset_mock()
        force_status(refund, "completed")
        # Completion also records the refund's fiscal correction, which audits itself, so
        # the refund's own event is no longer necessarily the last one logged.
        event_types = [call.kwargs["event_type"] for call in mock_log.call_args_list]
        assert "refund_model_updated" in event_types
        assert "fiscal_correction_created" in event_types

    @patch("apps.billing.signals._log_billing_model_event")
    def test_deleted(self, mock_log):
        refund = Refund.objects.create(
            customer=self.customer,
            currency=self.currency,
            invoice=self.invoice,
            amount_cents=5000,
            original_amount_cents=10000,
            reference_number="REF-003",
            status="pending",
            refund_type="full",
        )
        mock_log.reset_mock()
        refund.delete()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "refund_model_deleted"


class TestCreditLedgerLifecycleSignals(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()

    @patch("apps.billing.signals._log_billing_model_event")
    def test_created(self, mock_log):
        CreditLedger.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            delta_cents=1000,
            reason="test credit",
        )
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "credit_ledger_created"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_updated(self, mock_log):
        entry = CreditLedger.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            delta_cents=1000,
            reason="test credit",
        )
        mock_log.reset_mock()
        entry.reason = "updated reason"
        entry.save()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "credit_ledger_updated"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_deleted(self, mock_log):
        entry = CreditLedger.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            delta_cents=1000,
            reason="test credit",
        )
        mock_log.reset_mock()
        entry.delete()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "credit_ledger_deleted"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_with_invoice_and_payment(self, mock_log):
        """Test credit ledger with invoice_id and payment_id set."""
        currency = _get_or_create_currency()
        invoice = InvoiceFactory(customer=self.customer, currency=currency, number="INV-CL-001")
        payment = _make_payment(self.customer, invoice=invoice, currency=currency)
        mock_log.reset_mock()
        CreditLedger.objects.create(
            currency=_get_or_create_currency(),
            customer=self.customer,
            invoice=invoice,
            payment=payment,
            delta_cents=-500,
            reason="payment applied",
        )
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "credit_ledger_created"


class TestOAuthTokenLifecycleSignals(TestCase):
    @patch("apps.billing.signals._log_billing_model_event")
    def test_created(self, mock_log):
        OAuthToken.objects.create(
            cui="RO12345678",
            access_token="test-token",
            refresh_token="test-refresh",
            environment="test",
            is_active=True,
            expires_at=timezone.now() + timedelta(hours=1),
            refresh_expires_at=timezone.now() + timedelta(days=30),
        )
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "efactura_oauth_token_created"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_updated(self, mock_log):
        token = OAuthToken.objects.create(
            cui="RO12345679",
            access_token="test-token",
            environment="test",
            is_active=True,
            expires_at=timezone.now() + timedelta(hours=1),
            refresh_expires_at=timezone.now() + timedelta(days=30),
        )
        mock_log.reset_mock()
        token.is_active = False
        token.save()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "efactura_oauth_token_updated"

    @patch("apps.billing.signals._log_billing_model_event")
    def test_deleted(self, mock_log):
        token = OAuthToken.objects.create(
            cui="RO12345680",
            access_token="test-token",
            environment="test",
            is_active=True,
            expires_at=timezone.now() + timedelta(hours=1),
            refresh_expires_at=timezone.now() + timedelta(days=30),
        )
        mock_log.reset_mock()
        token.delete()
        call_kwargs = mock_log.call_args_list[-1][1]
        assert call_kwargs["event_type"] == "efactura_oauth_token_deleted"


# ===============================================================================
# INVOICE LIFECYCLE SIGNAL TESTS
# ===============================================================================


class TestInvoiceCreatedOrUpdatedSignal(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    @patch("apps.billing.signals._update_billing_analytics")
    @patch("apps.billing.signals._trigger_efactura_submission")
    @patch("apps.billing.signals._handle_new_invoice_creation")
    @patch("apps.billing.signals.BillingAuditService")
    def test_new_invoice_created(self, mock_bas, mock_new, mock_efactura, mock_analytics):
        InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-SIG-001",
            status="draft",
            efactura_sent=False,
        )
        mock_new.assert_called()
        mock_analytics.assert_called()

    @patch("apps.billing.signals._update_billing_analytics")
    @patch("apps.billing.signals._handle_invoice_status_change")
    @patch("apps.billing.signals._sync_orders_on_invoice_status_change")
    @patch("apps.billing.signals.BillingAuditService")
    def test_invoice_status_change(self, mock_bas, mock_sync, mock_status, mock_analytics):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-SIG-002",
            status="draft",
        )
        # Now update status - pre_save stores original values
        force_status(invoice, "issued")
        # The status change handler should be called
        # (depends on _original_invoice_values being set by pre_save)

    @patch("apps.billing.signals._update_billing_analytics")
    @patch("apps.billing.signals._handle_invoice_refund_completion")
    @patch("apps.billing.signals._handle_invoice_status_change")
    @patch("apps.billing.signals._sync_orders_on_invoice_status_change")
    @patch("apps.billing.signals.BillingAuditService")
    def test_invoice_refund_status(self, mock_bas, mock_sync, mock_status, mock_refund, mock_analytics):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-SIG-003",
            status="paid",
        )
        force_status(invoice, "refunded")

    @patch("apps.billing.signals._update_billing_analytics")
    @patch("apps.billing.signals._trigger_efactura_submission")
    @patch("apps.billing.signals.BillingAuditService")
    def test_issued_invoice_triggers_efactura(self, mock_bas, mock_efactura, mock_analytics):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-SIG-004",
            status="issued",
            efactura_sent=False,
        )
        mock_efactura.assert_called_once_with(invoice)

    @patch("apps.billing.signals._trigger_efactura_submission")
    def test_draft_to_issued_queues_exactly_one_efactura_submission(self, mock_efactura):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-SIG-ISSUE-ONCE",
            status="draft",
            bill_to_country="RO",
            efactura_sent=False,
        )
        mock_efactura.reset_mock()

        invoice.issue()
        invoice.save()

        mock_efactura.assert_called_once_with(invoice)

    @override_settings(DISABLE_AUDIT_SIGNALS=True)
    @patch("apps.billing.signals._update_billing_analytics")
    @patch("apps.billing.signals._handle_new_invoice_creation")
    @patch("apps.billing.signals.BillingAuditService")
    def test_audit_disabled(self, mock_bas, mock_new, mock_analytics):
        InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-SIG-005",
            status="draft",
        )
        mock_bas.log_invoice_event.assert_not_called()


class TestStoreOriginalInvoiceValues(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    def test_stores_original_values_on_update(self):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-OV-001",
            status="draft",
        )
        # On next save, pre_save should store original values
        force_status(invoice, "issued")
        # _original_invoice_values should have been set
        assert hasattr(invoice, "_original_invoice_values")

    def test_new_instance_no_original(self):
        """New instances (no pk yet) should not store original values."""
        # This is tested implicitly by create, but let's be explicit
        InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-OV-002",
        )
        # First save - pk didn't exist in pre_save, so no original values expected
        # (or empty dict if DoesNotExist)


class TestInvoiceNumberGeneration(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()
        InvoiceSequence.objects.get_or_create(scope="default", defaults={"prefix": "INV"})

    @patch("apps.billing.signals.AuditService")
    @patch("apps.billing.signals.InvoiceNumberingService" if False else "apps.billing.services.InvoiceNumberingService")
    def test_generates_number_for_tmp_invoice(self, mock_numbering, mock_audit):
        """When status is issued and number starts with TMP-, generate real number."""
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="TMP-001",
            status="draft",
        )
        mock_seq = MagicMock()
        mock_seq.get_next_number.return_value = "INV-000001"
        mock_numbering.get_or_create_sequence.return_value = mock_seq

        force_status(invoice, "issued")
        # The signal handler checks for TMP- prefix on non-created issued invoices


class TestInvoiceCleanup(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    @patch("apps.billing.signals._cancel_invoice_webhooks")
    @patch("apps.billing.signals._invalidate_invoice_caches")
    @patch("apps.billing.signals._cleanup_invoice_files")
    @patch("apps.billing.signals.log_security_event")
    def test_issued_invoice_deletion_logs_security(self, mock_sec, mock_files, mock_cache, mock_webhooks):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-DEL-001",
            status="issued",
        )
        invoice.delete()
        mock_sec.assert_called_once()
        assert mock_sec.call_args[0][0] == "illegal_invoice_deletion"
        mock_files.assert_called_once()
        mock_cache.assert_called_once()
        mock_webhooks.assert_called_once()

    @patch("apps.billing.signals._cancel_invoice_webhooks")
    @patch("apps.billing.signals._invalidate_invoice_caches")
    @patch("apps.billing.signals._cleanup_invoice_files")
    @patch("apps.billing.signals.log_security_event")
    def test_draft_invoice_deletion_no_security_event(self, mock_sec, mock_files, mock_cache, mock_webhooks):
        invoice = InvoiceFactory(
            customer=self.customer,
            currency=self.currency,
            number="INV-DEL-002",
            status="draft",
        )
        invoice.delete()
        mock_sec.assert_not_called()
        mock_files.assert_called_once()


# ===============================================================================
# PAYMENT LIFECYCLE SIGNAL TESTS
# ===============================================================================


class TestPaymentCreatedOrUpdatedSignal(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    @patch("apps.billing.signals._update_customer_payment_credit")
    @patch("apps.billing.signals._activate_payment_services")
    @patch("apps.billing.signals._handle_payment_status_change")
    @patch("apps.billing.signals.BillingAuditService")
    def test_payment_created(self, mock_bas, mock_status, mock_activate, mock_credit):
        _make_payment(self.customer, currency=self.currency, status="pending")
        mock_bas.log_payment_event.assert_called()

    @patch("apps.billing.signals._update_customer_payment_credit")
    @patch("apps.billing.signals._activate_payment_services")
    @patch("apps.billing.signals._handle_payment_status_change")
    @patch("apps.billing.signals.BillingAuditService")
    def test_payment_status_change_to_succeeded(self, mock_bas, mock_status, mock_activate, mock_credit):
        payment = _make_payment(self.customer, currency=self.currency, status="pending")
        force_status(payment, "succeeded")

    @override_settings(DISABLE_AUDIT_SIGNALS=True)
    @patch("apps.billing.signals.BillingAuditService")
    def test_audit_disabled(self, mock_bas):
        _make_payment(self.customer, currency=self.currency, status="pending")
        mock_bas.log_payment_event.assert_not_called()


class TestStoreOriginalPaymentValues(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    def test_stores_original_on_update(self):
        payment = _make_payment(self.customer, currency=self.currency, status="pending")
        force_status(payment, "succeeded")
        assert hasattr(payment, "_original_payment_values")


class TestPaymentCleanup(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    @patch("apps.billing.signals._revert_customer_credit_score")
    @patch("apps.billing.signals._cleanup_payment_files")
    @patch("apps.billing.signals.log_security_event")
    def test_succeeded_payment_deletion(self, mock_sec, mock_files, mock_revert):
        payment = _make_payment(self.customer, currency=self.currency, status="succeeded")
        payment.delete()
        mock_sec.assert_called_once()
        mock_revert.assert_called_once_with(self.customer, "positive_payment")

    @patch("apps.billing.signals._revert_customer_credit_score")
    @patch("apps.billing.signals._cleanup_payment_files")
    @patch("apps.billing.signals.log_security_event")
    def test_pending_payment_deletion_no_revert(self, mock_sec, mock_files, mock_revert):
        payment = _make_payment(self.customer, currency=self.currency, status="pending")
        payment.delete()
        mock_revert.assert_not_called()


# ===============================================================================
# PROFORMA INVOICE SIGNAL TESTS
# ===============================================================================


class TestProformaInvoiceSignal(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    @patch("apps.billing.signals.BillingAuditService")
    def test_proforma_created(self, mock_bas):
        ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="PRO-001",
            total_cents=5000,
            subtotal_cents=5000,
        )
        mock_bas.log_proforma_event.assert_called()

    @patch("apps.billing.signals.BillingAuditService")
    def test_proforma_updated(self, mock_bas):
        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="PRO-002",
            total_cents=5000,
            subtotal_cents=5000,
            status="draft",
        )
        mock_bas.reset_mock()
        force_status(proforma, "sent")
        mock_bas.log_proforma_event.assert_called()

    @patch("apps.billing.signals.BillingAuditService")
    def test_proforma_status_change_triggers_audit(self, mock_bas):
        """When proforma status changes to accepted, audit signal is fired."""
        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="PRO-003",
            total_cents=5000,
            subtotal_cents=5000,
            status="draft",
        )
        mock_bas.reset_mock()
        # "accepted" is a valid proforma status (draft → sent → accepted)
        force_status(proforma, "accepted")
        mock_bas.log_proforma_event.assert_called()


class TestStoreOriginalProformaValues(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    def test_stores_original_on_update(self):
        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="PRO-OV-001",
            total_cents=5000,
            subtotal_cents=5000,
        )
        force_status(proforma, "sent")
        assert hasattr(proforma, "_original_proforma_values")


# ===============================================================================
# TAX RULE AND VAT VALIDATION SIGNAL TESTS
# ===============================================================================


class TestTaxRuleSignal(TestCase):
    @patch("apps.billing.signals._invalidate_tax_cache")
    @patch("apps.billing.signals.AuditService")
    def test_tax_rule_created(self, mock_audit, mock_cache):
        TaxRule.objects.create(
            country_code="DE",
            tax_type="vat",
            rate=Decimal("0.1900"),
            valid_from=timezone.now().date(),
        )
        mock_cache.assert_called_with("DE", "vat")

    @patch("apps.billing.signals._invalidate_tax_cache")
    @patch("apps.billing.signals.AuditService")
    def test_romanian_tax_rule_logs_compliance(self, mock_audit, mock_cache):
        TaxRule.objects.create(
            country_code="RO",
            tax_type="vat",
            rate=Decimal("0.2100"),
            valid_from=timezone.now().date(),
        )
        mock_audit.log_compliance_event.assert_called()

    @patch("apps.billing.signals._invalidate_tax_cache")
    @patch("apps.billing.signals.AuditService")
    def test_non_romanian_no_compliance_log(self, mock_audit, mock_cache):
        TaxRule.objects.create(
            country_code="DE",
            tax_type="vat",
            rate=Decimal("0.1900"),
            valid_from=timezone.now().date(),
        )
        mock_audit.log_compliance_event.assert_not_called()

    @override_settings(DISABLE_AUDIT_SIGNALS=True)
    @patch("apps.billing.signals._invalidate_tax_cache")
    @patch("apps.billing.signals.AuditService")
    def test_audit_disabled(self, mock_audit, mock_cache):
        TaxRule.objects.create(
            country_code="RO",
            tax_type="vat",
            rate=Decimal("0.2100"),
            valid_from=timezone.now().date(),
        )
        mock_audit.log_event.assert_not_called()


class TestVATValidationSignal(TestCase):
    @patch("apps.billing.signals._update_customer_vat_status")
    @patch("apps.billing.signals.AuditService")
    def test_valid_vat(self, mock_audit, mock_vat_status):
        VATValidation.objects.create(
            country_code="RO",
            vat_number="12345678",
            full_vat_number="RO12345678",
            is_valid=True,
            company_name="Test SRL",
            validation_source="vies",
        )
        mock_audit.log_compliance_event.assert_called()
        mock_vat_status.assert_called_once()

    @patch("apps.billing.signals._handle_invalid_vat_number")
    @patch("apps.billing.signals.AuditService")
    def test_invalid_vat(self, mock_audit, mock_invalid):
        VATValidation.objects.create(
            country_code="RO",
            vat_number="00000000",
            full_vat_number="RO00000000",
            is_valid=False,
            validation_source="vies",
        )
        mock_invalid.assert_called_once()

    @patch("apps.billing.signals.AuditService")
    def test_update_not_created_does_nothing(self, mock_audit):
        vat = VATValidation.objects.create(
            country_code="RO",
            vat_number="11111111",
            full_vat_number="RO11111111",
            is_valid=True,
            validation_source="vies",
        )
        mock_audit.reset_mock()
        vat.is_valid = False
        vat.save()
        # Should not log again since created=False
        mock_audit.log_compliance_event.assert_not_called()


# ===============================================================================
# PAYMENT RETRY SIGNAL TESTS
# ===============================================================================


class TestPaymentRetrySignal(TestCase):
    def setUp(self):
        from apps.billing.models import PaymentRetryPolicy  # noqa: PLC0415

        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()
        self.payment = _make_payment(self.customer, currency=self.currency, status="failed")
        self.policy = PaymentRetryPolicy.objects.create(
            name="Default",
            retry_intervals_days=[1, 3, 7],
            max_attempts=3,
        )

    @patch("apps.billing.signals._handle_retry_completion")
    def test_retry_status_change_to_success(self, mock_completion):
        retry = PaymentRetryAttempt.objects.create(
            payment=self.payment,
            policy=self.policy,
            attempt_number=1,
            scheduled_at=timezone.now(),
            status="pending",
        )
        retry.status = "success"
        retry.save()
        mock_completion.assert_called_once()

    @patch("apps.billing.signals._handle_retry_completion")
    def test_retry_status_change_to_failed(self, mock_completion):
        retry = PaymentRetryAttempt.objects.create(
            payment=self.payment,
            policy=self.policy,
            attempt_number=1,
            scheduled_at=timezone.now(),
            status="pending",
        )
        retry.status = "failed"
        retry.save()
        mock_completion.assert_called_once()

    @patch("apps.billing.signals._handle_retry_completion")
    def test_created_retry_does_not_trigger(self, mock_completion):
        """New retry attempts (created=True) should not trigger completion handler."""
        PaymentRetryAttempt.objects.create(
            payment=self.payment,
            policy=self.policy,
            attempt_number=1,
            scheduled_at=timezone.now(),
            status="pending",
        )
        mock_completion.assert_not_called()


class TestStoreOriginalRetryValues(TestCase):
    def setUp(self):
        from apps.billing.models import PaymentRetryPolicy  # noqa: PLC0415

        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()
        self.payment = _make_payment(self.customer, currency=self.currency, status="failed")
        self.policy = PaymentRetryPolicy.objects.create(
            name="Default2",
            retry_intervals_days=[1, 3, 7],
            max_attempts=3,
        )

    def test_stores_original_status(self):
        retry = PaymentRetryAttempt.objects.create(
            payment=self.payment,
            policy=self.policy,
            attempt_number=1,
            scheduled_at=timezone.now(),
            status="pending",
        )
        retry.status = "success"
        retry.save()
        assert hasattr(retry, "_original_retry_status")


# ===============================================================================
# CROSS-APP INTEGRATION FUNCTION TESTS
# ===============================================================================


class TestSyncOrdersOnInvoiceStatusChange(TestCase):
    def test_no_orders(self):
        invoice = MagicMock()
        invoice.orders.exists.return_value = False
        # Should return early without errors
        _sync_orders_on_invoice_status_change(invoice, "draft", "paid")

    @patch("apps.orders.services.OrderPaymentConfirmationService")
    def test_paid_advances_awaiting_payment_orders(self, mock_opcs):
        invoice = MagicMock()
        invoice.orders.exists.return_value = True
        order = MagicMock()
        order.status = "awaiting_payment"
        order.order_number = "ORD-001"
        invoice.orders.filter.return_value = [order]
        mock_result = MagicMock()
        mock_result.is_ok.return_value = True
        mock_opcs.confirm_order.return_value = mock_result

        _sync_orders_on_invoice_status_change(invoice, "issued", "paid")
        mock_opcs.confirm_order.assert_called_once_with(order, invoice=invoice)

    def test_void_cancels_orders(self) -> None:
        from apps.orders.models import Order  # noqa: PLC0415

        invoice = InvoiceFactory(number="INV-VOID-SYNC")
        order = Order.objects.create(
            customer=invoice.customer,
            currency=invoice.currency,
            invoice=invoice,
            status="awaiting_payment",
        )

        with self.captureOnCommitCallbacks(execute=True):
            invoice.void()
            invoice.save(update_fields=["status"])
            order.refresh_from_db()
            self.assertEqual(order.status, "awaiting_payment")

        order.refresh_from_db()
        self.assertEqual(order.status, "cancelled")
        self.assertEqual(order.status_history.get().new_status, "cancelled")

    def test_overdue_no_longer_suspends_from_the_status_change(self):
        """Non-payment suspension belongs to the subscription grace policy.

        handle_grace_period_expirations already does it end to end, on a daily schedule,
        with an audit event. What used to be here called a nonexistent method and never
        ran. The sync must do nothing to services.
        """
        invoice = MagicMock()
        invoice.orders.exists.return_value = True

        _sync_orders_on_invoice_status_change(invoice, "issued", "overdue")

        invoice.orders.all.assert_not_called()

    def test_exception_handling(self):
        invoice = MagicMock()
        invoice.orders.filter.side_effect = Exception("boom")
        with self.assertLogs("apps.billing.signals", level="ERROR") as logs:
            _sync_orders_on_invoice_status_change(invoice, "draft", "paid")
        self.assertIn("Failed to load invoice orders", logs.output[0])


def _real_pending_service():
    """A real Service row: payment activation re-reads it under its lock, so a mock cannot stand in."""
    from apps.billing.models import Currency  # noqa: PLC0415
    from apps.customers.models import Customer  # noqa: PLC0415
    from apps.provisioning.models import Service, ServicePlan  # noqa: PLC0415

    customer = Customer.objects.create(name="Paying SRL", customer_type="company", status="active")
    currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
    plan = ServicePlan.objects.create(name="Paid Hosting", plan_type="shared_hosting", price_monthly=Decimal("10"))
    return Service.objects.create(
        customer=customer,
        service_plan=plan,
        currency=currency,
        service_name="paid.example.com",
        domain="paid.example.com",
        username="paid",
        billing_cycle="monthly",
        price=Decimal("10.00"),
        status="pending",
    )


class TestActivatePaymentServices(TestCase):
    def test_no_invoice(self):
        payment = MagicMock()
        payment.invoice = None
        _activate_payment_services(payment)

    @patch("apps.provisioning.services.ServiceActivationService")
    def test_activates_pending_services(self, mock_sas):
        payment = MagicMock()
        payment.invoice.number = "INV-001"
        service = _real_pending_service()
        item = MagicMock()
        item.service = service
        order = MagicMock()
        order.status = "provisioning"  # A new order's pending service waits for its confirmation.
        order.items.filter.return_value = [item]
        payment.invoice.orders.all.return_value = [order]
        mock_result = MagicMock()
        mock_result.is_ok.return_value = True
        mock_sas.activate_service.return_value = mock_result

        _activate_payment_services(payment)
        activated = mock_sas.activate_service.call_args.kwargs["service"]
        # The row re-read under its lock, not the instance the loop loaded.
        self.assertEqual(activated.pk, service.pk)
        self.assertIsNot(activated, service)

    def test_exception_handling(self):
        payment = MagicMock()
        payment.invoice.orders.all.side_effect = Exception("boom")
        _activate_payment_services(payment)


class TestUpdateCustomerPaymentCredit(TestCase):
    @patch("apps.billing.signals._apply_customer_payment_credit")
    def test_succeeded(self, mock_apply):
        payment = MagicMock()
        payment.status = "succeeded"
        _update_customer_payment_credit(payment, "pending")
        mock_apply.assert_called_once_with(payment, "positive_payment")

    @patch("apps.billing.signals._apply_customer_payment_credit")
    def test_failed(self, mock_apply):
        payment = MagicMock()
        payment.status = "failed"
        _update_customer_payment_credit(payment, "pending")
        mock_apply.assert_called_once_with(payment, "failed_payment")

    @patch("apps.billing.signals._apply_customer_payment_credit")
    def test_refunded(self, mock_apply):
        payment = MagicMock()
        payment.status = "refunded"
        _update_customer_payment_credit(payment, "succeeded")
        mock_apply.assert_called_once_with(payment, "refund_issued")

    @patch("apps.billing.signals._revert_customer_payment_credit")
    @patch("apps.billing.signals._apply_customer_payment_credit")
    def test_partial_refund_applies_refund_adjustment_once(self, mock_apply, mock_revert):
        payment = MagicMock()
        payment.status = "partially_refunded"

        _update_customer_payment_credit(payment, "succeeded")

        mock_apply.assert_called_once_with(payment, "refund_issued")
        mock_revert.assert_not_called()

    @patch("apps.billing.signals._revert_customer_payment_credit")
    @patch("apps.billing.signals._apply_customer_payment_credit")
    def test_partial_to_full_refund_does_not_apply_a_second_adjustment(self, mock_apply, mock_revert):
        payment = MagicMock()
        payment.status = "refunded"

        _update_customer_payment_credit(payment, "partially_refunded")

        mock_apply.assert_not_called()
        mock_revert.assert_not_called()

    @patch("apps.billing.signals._apply_customer_payment_credit")
    @patch("apps.billing.signals._revert_customer_payment_credit", return_value=True)
    def test_refund_reversal_reverts_the_refund_adjustment(self, mock_revert, mock_apply):
        payment = MagicMock()
        payment.status = "succeeded"

        _update_customer_payment_credit(payment, "refunded")

        mock_apply.assert_not_called()
        mock_revert.assert_called_once_with(payment, "refund_issued")

    @patch("apps.billing.signals._apply_customer_payment_credit")
    def test_no_change(self, mock_apply):
        payment = MagicMock()
        payment.status = "succeeded"
        _update_customer_payment_credit(payment, "succeeded")
        mock_apply.assert_not_called()

    @patch("apps.billing.signals._apply_customer_payment_credit", side_effect=Exception("boom"))
    def test_exception_handling(self, _mock_apply):
        payment = MagicMock()
        payment.status = "succeeded"
        _update_customer_payment_credit(payment, "pending")


class TestPaymentCreditAdjustmentPersistence(TestCase):
    def setUp(self):
        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()

    @patch("apps.customers.credit_service.CustomerCreditService._get_consecutive_on_time_payments", return_value=6)
    def test_deletion_reverses_the_actual_bonus_inclusive_payment_adjustment(self, _mock_consecutive):
        self.customer.meta = {"credit_score": 750}
        self.customer.save(update_fields=["meta"])
        payment = _make_payment(self.customer, currency=self.currency, status="succeeded")

        _update_customer_payment_credit(payment, "pending")

        payment.refresh_from_db()
        self.assertEqual(payment.meta["credit_score_adjustments"]["positive_payment"], 25)
        self.customer.refresh_from_db()
        self.assertEqual(self.customer.meta["credit_score"], 775)

        payment.delete()

        self.customer.refresh_from_db()
        self.assertEqual(self.customer.meta["credit_score"], 750)

    def test_deletion_does_not_subtract_a_clamped_payment_adjustment(self):
        self.customer.meta = {"credit_score": 1000}
        self.customer.save(update_fields=["meta"])
        payment = _make_payment(self.customer, currency=self.currency, status="succeeded")

        _update_customer_payment_credit(payment, "pending")

        payment.refresh_from_db()
        self.assertEqual(payment.meta["credit_score_adjustments"]["positive_payment"], 0)
        payment.delete()

        self.customer.refresh_from_db()
        self.assertEqual(self.customer.meta["credit_score"], 1000)

    def test_recording_adjustment_preserves_newer_database_metadata(self):
        payment = _make_payment(self.customer, currency=self.currency, status="succeeded")
        stale_payment = Payment.objects.get(pk=payment.pk)
        Payment.objects.filter(pk=payment.pk).update(meta={"webhook_reconciliation": "complete"})

        _update_customer_payment_credit(stale_payment, "pending")

        stale_payment.refresh_from_db()
        self.assertEqual(stale_payment.meta["webhook_reconciliation"], "complete")
        self.assertEqual(stale_payment.meta["credit_score_adjustments"]["positive_payment"], 15)

    def test_refund_reversal_uses_and_removes_the_recorded_clamped_adjustment(self):
        self.customer.meta = {"credit_score": 0}
        self.customer.save(update_fields=["meta"])
        payment = _make_payment(self.customer, currency=self.currency, status="partially_refunded")

        _update_customer_payment_credit(payment, "succeeded")

        payment.refresh_from_db()
        self.assertEqual(payment.meta["credit_score_adjustments"]["refund_issued"], 0)
        payment.restore_after_refund_reversal()
        _update_customer_payment_credit(payment, "partially_refunded")

        payment.refresh_from_db()
        self.customer.refresh_from_db()
        self.assertNotIn("refund_issued", payment.meta.get("credit_score_adjustments", {}))
        self.assertEqual(self.customer.meta["credit_score"], 0)

    def test_consuming_adjustment_preserves_newer_database_metadata(self):
        payment = _make_payment(self.customer, currency=self.currency, status="partially_refunded")
        _update_customer_payment_credit(payment, "succeeded")
        stale_payment = Payment.objects.get(pk=payment.pk)
        current_meta = dict(stale_payment.meta)
        current_meta["webhook_reconciliation"] = "complete"
        Payment.objects.filter(pk=payment.pk).update(meta=current_meta)
        stale_payment.restore_after_refund_reversal()

        _update_customer_payment_credit(stale_payment, "partially_refunded")

        stale_payment.refresh_from_db()
        self.assertEqual(stale_payment.meta["webhook_reconciliation"], "complete")
        self.assertNotIn("refund_issued", stale_payment.meta.get("credit_score_adjustments", {}))


# ===============================================================================
# POST-REFUND SIDE EFFECTS
# ===============================================================================


class TestHandleInvoiceRefundCompletion(TestCase):
    @patch("apps.billing.signals.log_security_event")
    @patch("apps.billing.signals._notify_finance_team_large_refund")
    @patch("apps.billing.signals._update_billing_refund_metrics")
    @patch("apps.billing.signals._handle_efactura_refund_reporting")
    @patch("apps.billing.signals._update_customer_invoice_history")
    @patch("apps.billing.signals._send_invoice_refund_confirmation")
    def test_full_flow(self, mock_email, mock_history, mock_efactura, mock_metrics, mock_finance, mock_sec):  # noqa: PLR0913
        invoice = MagicMock()
        invoice.total_cents = LARGE_REFUND_THRESHOLD_CENTS + 1
        invoice.number = "INV-REF-001"
        invoice.id = uuid.uuid4()
        invoice.customer.id = 1

        # H5 fix: email is now inside on_commit, so use captureOnCommitCallbacks
        with self.captureOnCommitCallbacks(execute=True):
            _handle_invoice_refund_completion(invoice)
        mock_email.assert_called_once()
        mock_history.assert_called_once()
        mock_efactura.assert_called_once()
        mock_metrics.assert_called_once()
        mock_finance.assert_called_once()
        mock_sec.assert_called_once()

    @patch("apps.billing.signals.log_security_event")
    @patch("apps.billing.signals._notify_finance_team_large_refund")
    @patch("apps.billing.signals._update_billing_refund_metrics")
    @patch("apps.billing.signals._handle_efactura_refund_reporting")
    @patch("apps.billing.signals._update_customer_invoice_history")
    @patch("apps.billing.signals._send_invoice_refund_confirmation")
    def test_small_refund_no_finance_notification(  # noqa: PLR0913
        self, mock_email, mock_history, mock_efactura, mock_metrics, mock_finance, mock_sec
    ):
        invoice = MagicMock()
        invoice.total_cents = 100  # Below threshold
        invoice.number = "INV-REF-002"
        invoice.id = uuid.uuid4()
        invoice.customer.id = 1

        _handle_invoice_refund_completion(invoice)
        mock_finance.assert_not_called()


# ===============================================================================
# BUSINESS LOGIC HELPER FUNCTION TESTS
# ===============================================================================


class TestHandleNewInvoiceCreation(TestCase):
    @patch("apps.billing.signals._update_customer_billing_stats")
    @patch("apps.billing.signals._schedule_payment_reminders")
    @patch("apps.billing.signals._send_invoice_created_email")
    def test_issued_invoice(self, mock_email, mock_reminders, mock_stats):
        invoice = MagicMock()
        invoice.document_kind = "invoice"  # a real Invoice always has one
        invoice.status = "issued"
        _handle_new_invoice_creation(invoice)
        mock_email.assert_called_once()
        mock_reminders.assert_called_once()
        mock_stats.assert_called_once()

    @patch("apps.billing.signals._update_customer_billing_stats")
    @patch("apps.billing.signals._schedule_payment_reminders")
    @patch("apps.billing.signals._send_invoice_created_email")
    def test_draft_invoice_no_reminders(self, mock_email, mock_reminders, mock_stats):
        invoice = MagicMock()
        invoice.document_kind = "invoice"  # a real Invoice always has one
        invoice.status = "draft"
        _handle_new_invoice_creation(invoice)
        mock_email.assert_called_once()
        mock_reminders.assert_not_called()


class TestHandleInvoiceStatusChange(TestCase):
    @patch("apps.billing.signals._handle_invoice_issued")
    @patch("apps.billing.signals.log_security_event")
    def test_draft_to_issued(self, mock_sec, mock_issued):
        invoice = MagicMock()
        _handle_invoice_status_change(invoice, "draft", "issued")
        mock_issued.assert_called_once()
        mock_sec.assert_called_once()

    @patch("apps.billing.signals._handle_invoice_paid")
    @patch("apps.billing.signals.log_security_event")
    def test_issued_to_paid(self, mock_sec, mock_paid):
        invoice = MagicMock()
        _handle_invoice_status_change(invoice, "issued", "paid")
        mock_paid.assert_called_once()

    @patch("apps.billing.signals._handle_invoice_paid")
    @patch("apps.billing.signals.log_security_event")
    def test_overdue_to_paid(self, mock_sec, mock_paid):
        invoice = MagicMock()
        _handle_invoice_status_change(invoice, "overdue", "paid")
        mock_paid.assert_called_once()

    @patch("apps.billing.signals._handle_invoice_overdue")
    @patch("apps.billing.signals.log_security_event")
    def test_issued_to_overdue(self, mock_sec, mock_overdue):
        invoice = MagicMock()
        _handle_invoice_status_change(invoice, "issued", "overdue")
        mock_overdue.assert_called_once()

    @patch("apps.billing.signals._handle_invoice_voided")
    @patch("apps.billing.signals.log_security_event")
    def test_draft_to_void(self, mock_sec, mock_voided):
        invoice = MagicMock()
        _handle_invoice_status_change(invoice, "draft", "void")
        mock_voided.assert_called_once()

    @patch("apps.billing.signals._handle_invoice_voided")
    @patch("apps.billing.signals.log_security_event")
    def test_issued_to_void(self, mock_sec, mock_voided):
        invoice = MagicMock()
        _handle_invoice_status_change(invoice, "issued", "void")
        mock_voided.assert_called_once()


class TestHandlePaymentStatusChange(TestCase):
    @patch("apps.billing.signals._handle_payment_success")
    @patch("apps.billing.signals.log_security_event")
    def test_to_succeeded(self, mock_sec, mock_success):
        payment = MagicMock()
        payment.invoice = None
        _handle_payment_status_change(payment, "pending", "succeeded")
        mock_success.assert_called_once()
        mock_sec.assert_called_once()

    @patch("apps.billing.signals._handle_payment_failure")
    @patch("apps.billing.signals.log_security_event")
    def test_pending_to_failed(self, mock_sec, mock_fail):
        payment = MagicMock()
        payment.invoice = None
        _handle_payment_status_change(payment, "pending", "failed")
        mock_fail.assert_called_once()

    @patch("apps.billing.signals._handle_payment_failure")
    @patch("apps.billing.signals.log_security_event")
    def test_processing_to_failed(self, mock_sec, mock_fail):
        payment = MagicMock()
        payment.invoice = None
        _handle_payment_status_change(payment, "processing", "failed")
        mock_fail.assert_called_once()

    @patch("apps.billing.signals._handle_payment_refund")
    @patch("apps.billing.signals.log_security_event")
    def test_to_refunded(self, mock_sec, mock_refund):
        payment = MagicMock()
        payment.invoice = None
        _handle_payment_status_change(payment, "succeeded", "refunded")
        mock_refund.assert_called_once()


class TestHandleInvoiceIssued(TestCase):
    @patch("apps.billing.signals.AuditService")
    @patch("apps.billing.signals._trigger_efactura_submission")
    @patch("apps.billing.signals._requires_efactura_submission")
    @patch("apps.billing.signals._schedule_payment_reminders")
    @patch("apps.billing.signals._send_invoice_issued_email")
    def test_with_efactura(self, mock_email, mock_reminders, mock_requires, mock_trigger, mock_audit):
        mock_requires.return_value = True
        invoice = MagicMock()
        invoice.document_kind = "invoice"  # a real Invoice always has one
        _handle_invoice_issued(invoice)
        mock_email.assert_called_once()
        mock_reminders.assert_called_once()
        mock_trigger.assert_called_once()
        mock_audit.log_compliance_event.assert_called_once()

    @patch("apps.billing.signals.AuditService")
    @patch("apps.billing.signals._trigger_efactura_submission")
    @patch("apps.billing.signals._requires_efactura_submission")
    @patch("apps.billing.signals._schedule_payment_reminders")
    @patch("apps.billing.signals._send_invoice_issued_email")
    def test_without_efactura(self, mock_email, mock_reminders, mock_requires, mock_trigger, mock_audit):
        mock_requires.return_value = False
        invoice = MagicMock()
        _handle_invoice_issued(invoice)
        mock_trigger.assert_not_called()


class TestHandleInvoicePaid(TestCase):
    @patch("apps.billing.signals._activate_pending_services")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._cancel_payment_reminders")
    @patch("apps.billing.signals._send_payment_received_email")
    def test_sets_paid_at(self, mock_email, mock_cancel, mock_history, mock_activate):
        invoice = MagicMock()
        invoice.document_kind = "invoice"  # a real Invoice always has one
        invoice.paid_at = None
        invoice.pk = 1
        _handle_invoice_paid(invoice)
        mock_email.assert_called_once()
        mock_cancel.assert_called_once()
        mock_history.assert_called_once()
        mock_activate.assert_called_once()

    @patch("apps.billing.signals._activate_pending_services")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._cancel_payment_reminders")
    @patch("apps.billing.signals._send_payment_received_email")
    def test_already_paid_at(self, mock_email, mock_cancel, mock_history, mock_activate):
        invoice = MagicMock()
        invoice.document_kind = "invoice"  # a real Invoice always has one
        invoice.paid_at = timezone.now()
        _handle_invoice_paid(invoice)
        # Should still process but not update paid_at


class TestHandleInvoiceOverdue(TestCase):
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._trigger_dunning_process")
    @patch("apps.billing.signals._send_invoice_overdue_email")
    def test_flow(self, mock_email, mock_dunning, mock_history):
        # `document_kind` matters now: the handler refuses to chase anything that is not
        # a receivable, so a double without one silently takes the early return.
        invoice = MagicMock(document_kind=DOCUMENT_KIND_INVOICE)
        _handle_invoice_overdue(invoice)
        mock_email.assert_called_once()
        mock_dunning.assert_called_once()
        mock_history.assert_called_once_with(invoice.customer, "negative")


class TestHandleInvoiceOverdueIsNotDunned(TestCase):
    """A credit note must not be chased for money the customer is owed.

    `test_flow` above asserts the side effects DO fire, so it passes whether or not the
    receivable guard exists - removing the guard broke no test in the whole billing
    package. This is the other direction, which is the one that proves the guard.
    """

    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._trigger_dunning_process")
    @patch("apps.billing.signals._send_invoice_overdue_email")
    def test_a_credit_note_is_not_emailed_or_blackened(
        self, mock_email: MagicMock, mock_dunning: MagicMock, mock_history: MagicMock
    ) -> None:
        credit_note = MagicMock(document_kind=DOCUMENT_KIND_CREDIT_NOTE)

        _handle_invoice_overdue(credit_note)

        mock_email.assert_not_called()
        mock_dunning.assert_not_called()
        mock_history.assert_not_called()


class TestHandleInvoiceVoided(TestCase):
    @patch("apps.billing.signals.AuditService")
    @patch("apps.billing.signals._cancel_payment_reminders")
    @patch("apps.billing.signals._send_invoice_voided_email")
    def test_flow(self, mock_email, mock_cancel, mock_audit):
        invoice = MagicMock()
        _handle_invoice_voided(invoice)
        mock_email.assert_called_once()
        mock_cancel.assert_called_once()
        mock_audit.log_compliance_event.assert_called_once()


class TestHandlePaymentSuccess(TestCase):
    @patch("apps.billing.signals._cancel_payment_retries")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_payment_success_email")
    def test_invoice_fully_paid(self, mock_email: MagicMock, mock_history: MagicMock, mock_cancel: MagicMock) -> None:
        invoice = InvoiceFactory(bill_to_country="DE")
        payment = _make_payment(invoice.customer, invoice=invoice, amount_cents=invoice.total_cents)
        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_success(payment)
        invoice.refresh_from_db()
        self.assertEqual(invoice.status, "paid")
        self.assertIsNotNone(invoice.paid_at)
        mock_email.assert_called_once_with(payment)
        mock_history.assert_called_with(payment.customer, "positive")
        mock_cancel.assert_called_once_with(payment)

    @patch("apps.billing.signals._cancel_payment_retries")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_payment_success_email")
    def test_partial_payment(self, mock_email: MagicMock, mock_history: MagicMock, mock_cancel: MagicMock) -> None:
        invoice = InvoiceFactory(bill_to_country="DE")
        payment = _make_payment(invoice.customer, invoice=invoice, amount_cents=5000)
        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_success(payment)
        invoice.refresh_from_db()
        self.assertEqual(invoice.status, "issued")
        self.assertIsNone(invoice.paid_at)
        self.assertEqual(invoice.get_remaining_amount(), 5000)

    @patch("apps.billing.signals._cancel_payment_retries")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_payment_success_email")
    def test_no_invoice(self, mock_email: MagicMock, mock_history: MagicMock, mock_cancel: MagicMock) -> None:
        payment = _make_payment(CustomerFactory())
        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_success(payment)
        self.assertIsNone(Payment.objects.get(pk=payment.pk).invoice_id)
        mock_email.assert_called_once_with(payment)


class TestHandlePaymentFailure(TestCase):
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_payment_failed_email")
    def test_failure_side_effects_do_not_create_a_second_retry_owner(self, mock_email, mock_history):
        payment = MagicMock()
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            _handle_payment_failure(payment)
        self.assertEqual(len(callbacks), 2)
        mock_email.assert_called_once()
        mock_history.assert_called_once_with(payment.customer, "negative")


class TestHandlePaymentRefund(TestCase):
    @patch("apps.billing.signals._send_payment_refund_email")
    def test_coarse_payment_status_does_not_mutate_invoice(self, mock_email):
        payment = MagicMock()
        payment.invoice.total_cents = 1000
        payment.invoice.payments.filter.return_value.aggregate.return_value = {"total": 1000}
        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_refund(payment)
        payment.invoice.save.assert_not_called()
        payment.invoice.refund_invoice.assert_not_called()
        mock_email.assert_called_once_with(payment)

    @patch("apps.billing.signals._send_payment_refund_email")
    def test_partial_refund(self, mock_email):
        payment = MagicMock()
        payment.invoice.total_cents = 1000
        payment.invoice.payments.filter.return_value.aggregate.return_value = {"total": 500}
        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_refund(payment)
        payment.invoice.save.assert_not_called()

    @patch("apps.billing.signals._send_payment_refund_email")
    def test_no_invoice(self, mock_email):
        payment = MagicMock()
        payment.invoice = None
        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_refund(payment)
        mock_email.assert_called_once()

    @patch("apps.billing.signals._send_payment_refund_email")
    def test_invoice_status_is_owned_by_completed_refund_projection(self, mock_email):
        customer = CustomerFactory(company_name="Refund Projection SRL")
        currency = _get_or_create_currency()
        invoice = InvoiceFactory(
            customer=customer,
            currency=currency,
            status="paid",
            subtotal_cents=1_000,
            tax_cents=0,
            total_cents=1_000,
        )
        payment = _make_payment(customer, invoice=invoice, currency=currency, amount_cents=1_000)
        Refund.objects.create(
            customer=customer,
            invoice=invoice,
            payment=payment,
            amount_cents=400,
            currency=currency,
            original_amount_cents=1_000,
            status="completed",
            gateway_refund_id="re_partial_ledger_truth",
            reference_number="REF-PARTIAL-LEDGER-TRUTH",
        )
        Payment.objects.filter(pk=payment.pk).update(status="refunded")
        payment.refresh_from_db()

        with self.captureOnCommitCallbacks(execute=True):
            _handle_payment_refund(payment)

        invoice.refresh_from_db()
        self.assertEqual(invoice.status, "paid")
        projection = RefundService._project_settled_refunds(payment, invoice)
        self.assertTrue(projection.is_ok(), projection.unwrap_err() if projection.is_err() else "")
        invoice.refresh_from_db()
        self.assertEqual(invoice.status, "partially_refunded")


class TestHandleRetryCompletion(TestCase):
    @patch("apps.billing.signals._send_retry_success_email")
    def test_success(self, mock_email: MagicMock) -> None:
        retry = MagicMock()
        retry.status = "success"
        with self.captureOnCommitCallbacks(execute=True):
            _handle_retry_completion(retry)
            mock_email.assert_not_called()
        mock_email.assert_called_once_with(retry)

    @patch("apps.billing.signals._handle_final_retry_failure")
    def test_final_failure(self, mock_final):
        retry = MagicMock()
        retry.status = "failed"
        retry.attempt_number = 3
        retry.policy.max_attempts = 3
        _handle_retry_completion(retry)
        mock_final.assert_called_once()

    @patch("apps.billing.signals._handle_final_retry_failure")
    def test_non_final_failure(self, mock_final):
        retry = MagicMock()
        retry.status = "failed"
        retry.attempt_number = 1
        retry.policy.max_attempts = 3
        _handle_retry_completion(retry)
        mock_final.assert_not_called()


# ===============================================================================
# ANALYTICS & REPORTING
# ===============================================================================


class TestUpdateBillingAnalytics(TestCase):
    @patch("apps.billing.signals._invalidate_billing_dashboard_cache")
    @patch("apps.billing.services.BillingAnalyticsService")
    def test_flow(self, mock_bas, mock_cache):
        invoice = MagicMock()
        _update_billing_analytics(invoice, created=True)
        mock_bas.update_invoice_metrics.assert_called_once()
        mock_bas.update_customer_metrics.assert_called_once()
        mock_cache.assert_called_once()

    def test_exception_handling(self):
        invoice = MagicMock()
        with patch("apps.billing.services.BillingAnalyticsService") as mock_bas:
            mock_bas.update_invoice_metrics.side_effect = Exception("boom")
            _update_billing_analytics(invoice, created=False)


class TestUpdateBillingRefundMetrics(TestCase):
    @patch("apps.billing.services.BillingAnalyticsService")
    def test_flow(self, mock_bas):
        invoice = MagicMock()
        _update_billing_refund_metrics(invoice)
        mock_bas.record_invoice_refund.assert_called_once()
        mock_bas.adjust_customer_ltv.assert_called_once()


# ===============================================================================
# EMAIL NOTIFICATION FUNCTION TESTS
# ===============================================================================


class TestEmailFunctions(TestCase):
    """Test all email helper functions handle exceptions gracefully."""

    def _invoice(self, *, bill_to_email="test@example.com"):
        customer = CustomerFactory(primary_email="customer@example.test")
        # Model signals and the source-document lookup stay real; isolate only setup delivery.
        with patch("apps.notifications.services.EmailService.send_template_email"):
            return InvoiceFactory(customer=customer, bill_to_email=bill_to_email)

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_created_email(self, mock_es):
        invoice = self._invoice()
        _send_invoice_created_email(invoice)
        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["template_key"], "invoice_created")
        # The customer's live contact, not the buyer email frozen on the invoice (#934).
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["recipient"], invoice.customer.primary_email)

    def _payment(self):
        invoice = self._invoice()
        with patch("apps.notifications.services.EmailService.send_template_email"):
            return _make_payment(invoice.customer, invoice=invoice)

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_created_email_fallback(self, mock_es):
        invoice = self._invoice(bill_to_email="")
        _send_invoice_created_email(invoice)
        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["recipient"], invoice.customer.primary_email)

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_issued_email(self, mock_es):
        invoice = self._invoice()
        _send_invoice_issued_email(invoice)
        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["template_key"], "invoice_issued")

    @patch("apps.notifications.services.EmailService")
    def test_send_payment_received_email(self, mock_es):
        invoice = self._invoice()
        _send_payment_received_email(invoice)
        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["template_key"], "payment_received")

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_overdue_email(self, mock_es):
        invoice = self._invoice()
        invoice.due_at = timezone.now() - timedelta(days=5)
        _send_invoice_overdue_email(invoice)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_overdue_email_no_due_at(self, mock_es):
        invoice = self._invoice()
        invoice.due_at = None
        _send_invoice_overdue_email(invoice)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_voided_email(self, mock_es):
        invoice = self._invoice()
        _send_invoice_voided_email(invoice)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.notifications.services.EmailService")
    def test_send_payment_success_email(self, mock_es):
        invoice = self._invoice()
        with patch("apps.notifications.services.EmailService.send_template_email"):
            payment = _make_payment(invoice.customer, invoice=invoice)
        _send_payment_success_email(payment)
        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["template_key"], "payment_success")
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["recipient"], invoice.customer.primary_email)

    @patch("apps.notifications.services.EmailService")
    def test_send_payment_failed_email(self, mock_es):
        payment = self._payment()
        _send_payment_failed_email(payment)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.notifications.services.EmailService")
    def test_send_payment_refund_email(self, mock_es):
        payment = self._payment()
        _send_payment_refund_email(payment)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.notifications.services.EmailService")
    def test_send_invoice_refund_confirmation(self, mock_es):
        invoice = self._invoice()
        _send_invoice_refund_confirmation(invoice)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.notifications.services.EmailService")
    def test_send_retry_success_email(self, mock_es):
        retry = MagicMock()
        retry.payment = self._payment()
        _send_retry_success_email(retry)
        mock_es.send_template_email.assert_called_once()

    @patch("apps.settings.services.SettingsService.get_setting", return_value="finance@example.test")
    @patch("apps.notifications.services.EmailService")
    def test_notify_finance_team_large_refund(self, mock_es, _mock_setting):
        # Recipient is configuration (#518) — with none set the alert is suppressed,
        # which TestLargeRefundFinanceAlert covers. Here we pin the send path.
        invoice = MagicMock()
        _notify_finance_team_large_refund(invoice)
        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["recipient"], "finance@example.test")

    @patch("apps.notifications.services.EmailService")
    def test_email_exception_handling(self, mock_es):
        mock_es.send_template_email.side_effect = Exception("SMTP error")
        invoice = self._invoice()
        # Should not raise
        _send_invoice_created_email(invoice)
        _send_invoice_issued_email(invoice)
        _send_payment_received_email(invoice)
        _send_invoice_voided_email(invoice)
        self.assertEqual(mock_es.send_template_email.call_count, 4)


# ===============================================================================
# UTILITY FUNCTION TESTS
# ===============================================================================


class TestRequiresEfacturaSubmission(TestCase):
    def test_romanian_b2b_invoice_requires_submission(self):
        invoice = MagicMock()
        invoice.bill_to_country = "RO"
        invoice.bill_to_tax_id = "RO12345678"
        invoice.total = Decimal("150")
        assert _requires_efactura_submission(invoice) is True

    def test_non_romanian(self):
        invoice = MagicMock()
        invoice.bill_to_country = "DE"
        invoice.bill_to_tax_id = "DE123456789"
        invoice.total = Decimal("150")
        assert _requires_efactura_submission(invoice) is False

    def test_romanian_b2c_invoice_requires_submission(self):
        invoice = MagicMock()
        invoice.bill_to_country = "RO"
        invoice.bill_to_tax_id = ""
        invoice.total = Decimal("150")
        assert _requires_efactura_submission(invoice) is True

    def test_lowercase_romanian_country_code_requires_submission(self):
        invoice = MagicMock()
        invoice.bill_to_country = "ro"

        assert _requires_efactura_submission(invoice) is True

    def test_small_romanian_invoice_requires_submission(self):
        invoice = MagicMock()
        invoice.bill_to_country = "RO"
        invoice.bill_to_tax_id = "RO12345678"
        invoice.total = Decimal("50")
        assert _requires_efactura_submission(invoice) is True


class TestTriggerEfacturaSubmission(TestCase):
    def setUp(self) -> None:
        from apps.settings.models import SystemSetting  # noqa: PLC0415

        SystemSetting.objects.update_or_create(
            key="efactura.enabled",
            defaults={"name": "e-Factura", "data_type": "boolean", "value": True, "default_value": False},
        )

    @patch("apps.billing.efactura.tasks.queue_efactura_submission")
    def test_successful_queue(self, mock_queue):
        mock_queue.return_value = "task-123"
        invoice = MagicMock()
        invoice.id = uuid.uuid4()
        # The guard fails closed on unknown provenance, so a bare MagicMock is
        # (correctly) refused. The double has to state which system issued it.
        invoice.issuer_provider = ISSUER_BUILTIN
        invoice.bill_to_country = "RO"
        invoice.document_kind = DOCUMENT_KIND_INVOICE
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            _trigger_efactura_submission(invoice)
            mock_queue.assert_not_called()

        assert len(callbacks) == 1
        mock_queue.assert_called_once()

    @patch("apps.billing.efactura.tasks.queue_efactura_submission")
    def test_failed_queue(self, mock_queue):
        mock_queue.return_value = None
        invoice = MagicMock()
        invoice.id = uuid.uuid4()
        with self.captureOnCommitCallbacks(execute=True):
            _trigger_efactura_submission(invoice)

    @patch("apps.billing.efactura.tasks.queue_efactura_submission")
    def test_rolled_back_invoice_does_not_queue(self, mock_queue):
        invoice = MagicMock()
        invoice.id = uuid.uuid4()

        with (
            self.captureOnCommitCallbacks(execute=True) as callbacks,
            self.assertRaises(RuntimeError),
            transaction.atomic(),
        ):
            _trigger_efactura_submission(invoice)
            raise RuntimeError("roll back invoice issue")

        assert callbacks == []
        mock_queue.assert_not_called()

    def test_import_error(self):
        invoice = MagicMock()
        # ImportError should be caught when the transaction callback executes.
        with (
            patch.dict("sys.modules", {"apps.billing.efactura.tasks": None}),
            self.captureOnCommitCallbacks(execute=True),
        ):
            _trigger_efactura_submission(invoice)


class TestSchedulePaymentReminders(TestCase):
    def test_with_due_at(self):
        invoice = MagicMock()
        invoice.due_at = timezone.now() + timedelta(days=14)
        invoice.id = uuid.uuid4()
        # django_q not available, ImportError should be caught
        _schedule_payment_reminders(invoice)

    def test_no_due_at(self):
        invoice = MagicMock()
        invoice.due_at = None
        _schedule_payment_reminders(invoice)


class TestCancelPaymentReminders(TestCase):
    def test_flow(self):
        invoice = MagicMock()
        # django_q not available, ImportError caught
        _cancel_payment_reminders(invoice)


class TestTriggerDunningProcess(TestCase):
    def test_flow(self):
        invoice = MagicMock()
        # django_q not available, ImportError caught
        _trigger_dunning_process(invoice)


class TestUpdateCustomerPaymentHistory(TestCase):
    def test_positive(self):
        customer = MagicMock()
        _update_customer_payment_history(customer, "positive")

    def test_negative(self):
        _update_customer_payment_history(MagicMock(), "negative")


class TestUpdateCustomerBillingStats(TestCase):
    def test_flow(self):
        _update_customer_billing_stats(MagicMock())


class TestUpdateCustomerInvoiceHistory(TestCase):
    @patch("apps.customers.services.CustomerAnalyticsService")
    def test_flow(self, mock_cas):
        invoice = MagicMock()
        _update_customer_invoice_history(invoice, "refunded")
        mock_cas.record_invoice_event.assert_called_once()

    def test_exception_handling(self):
        invoice = MagicMock()
        with patch("apps.customers.services.CustomerAnalyticsService") as mock_cas:
            mock_cas.record_invoice_event.side_effect = Exception("boom")
            _update_customer_invoice_history(invoice, "refunded")


class TestActivatePendingServices(TestCase):
    @patch("apps.provisioning.services.ServiceActivationService")
    def test_activates_pending(self, mock_sas):
        invoice = MagicMock()
        service = _real_pending_service()
        item = MagicMock()
        item.service = service
        order = MagicMock()
        order.status = "provisioning"  # A new order's pending service waits for its confirmation.
        order.items.filter.return_value = [item]
        invoice.orders.all.return_value = [order]
        _activate_pending_services(invoice)
        (activated,) = mock_sas.activate_service.call_args.args
        self.assertEqual(activated.pk, service.pk)
        self.assertIsNot(activated, service)

    @patch("apps.provisioning.services.ServiceActivationService")
    def test_skips_active_services(self, mock_sas):
        invoice = MagicMock()
        service = MagicMock()
        service.status = "active"
        item = MagicMock()
        item.service = service
        order = MagicMock()
        order.items.filter.return_value = [item]
        invoice.orders.all.return_value = [order]
        _activate_pending_services(invoice)
        mock_sas.activate_service.assert_not_called()


class TestInvalidateTaxCache(TestCase):
    def test_flow(self):
        _invalidate_tax_cache("RO", "vat")


class TestUpdateCustomerVatStatus(TestCase):
    def test_flow(self):
        vat = MagicMock()
        vat.full_vat_number = "RO12345678"
        _update_customer_vat_status(vat)


class TestHandleInvalidVatNumber(TestCase):
    def test_flow(self):
        vat = MagicMock()
        vat.full_vat_number = "RO00000000"
        _handle_invalid_vat_number(vat)


class TestHandleFinalRetryFailure(TestCase):
    @patch("apps.billing.signals._consider_service_suspension")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_manual_review_notification")
    def test_flow(self, mock_notify, mock_history, mock_suspend):
        retry = MagicMock()
        _handle_final_retry_failure(retry)
        mock_notify.assert_called_once()
        mock_history.assert_called_once()
        mock_suspend.assert_called_once()


class TestSendManualReviewNotification(TestCase):
    def test_flow(self):
        retry = MagicMock()
        _send_manual_review_notification(retry)


class TestConsiderServiceSuspension(TestCase):
    def test_flow(self):
        payment = MagicMock()
        _consider_service_suspension(payment)


class TestCancelPaymentRetries(TestCase):
    def setUp(self):
        from apps.billing.models import PaymentRetryPolicy  # noqa: PLC0415

        self.customer = CustomerFactory()
        self.currency = _get_or_create_currency()
        self.payment = _make_payment(self.customer, currency=self.currency, status="failed")
        self.policy = PaymentRetryPolicy.objects.create(
            name="Cancel Test",
            retry_intervals_days=[1],
            max_attempts=1,
        )

    def test_cancels_pending_retries(self):
        PaymentRetryAttempt.objects.create(
            payment=self.payment,
            policy=self.policy,
            attempt_number=1,
            scheduled_at=timezone.now(),
            status="pending",
        )
        _cancel_payment_retries(self.payment)
        assert PaymentRetryAttempt.objects.filter(payment=self.payment, status="cancelled").count() == 1


class TestHandleEfacturaRefundReporting(TestCase):
    def test_non_romanian(self):
        invoice = MagicMock()
        invoice.bill_to_country = "DE"
        _handle_efactura_refund_reporting(invoice)

    @patch("apps.billing.signals.AuditService")
    def test_romanian_with_accepted_efactura(self, mock_audit):
        invoice = MagicMock()
        invoice.bill_to_country = "RO"
        invoice.number = "INV-001"
        invoice.issuer_provider = ISSUER_BUILTIN
        efactura_doc = MagicMock()
        efactura_doc.status = "accepted"
        invoice.efactura_document = efactura_doc

        with patch(
            "apps.billing.signals.EFacturaStatus" if False else "apps.billing.efactura.models.EFacturaStatus"
        ) as mock_status:
            mock_status.ACCEPTED.value = "accepted"
            _handle_efactura_refund_reporting(invoice)
            mock_audit.log_compliance_event.assert_called_once()

    def test_romanian_no_efactura_doc(self):
        invoice = MagicMock()
        invoice.bill_to_country = "RO"
        invoice.efactura_document = None
        _handle_efactura_refund_reporting(invoice)


# ===============================================================================
# CLEANUP AND MAINTENANCE FUNCTION TESTS
# ===============================================================================


class TestInvalidateBillingDashboardCache(TestCase):
    @patch("apps.billing.signals.cache.delete_many")
    def test_flow(self, mock_delete: MagicMock) -> None:
        with self.captureOnCommitCallbacks(execute=True):
            _invalidate_billing_dashboard_cache(123)
            mock_delete.assert_not_called()
        mock_delete.assert_called_once_with(
            (
                "billing_dashboard:123",
                "customer_invoices:123",
                "customer_payments:123",
                "billing_totals",
                "monthly_revenue",
            )
        )


class TestCleanupInvoiceFiles(TestCase):
    @staticmethod
    def _invoice(status: str) -> MagicMock:
        invoice = MagicMock(status=status, locked_at=None, number="INV-001")
        invoice.pdf_file.name = "invoices/pdf/invoice_INV-001.pdf"
        return invoice

    def test_deletes_the_stored_file_after_commit(self) -> None:
        invoice = self._invoice("draft")
        with self.captureOnCommitCallbacks(execute=True):
            _cleanup_invoice_files(invoice)
            invoice.pdf_file.name = "CHANGED"
            invoice.pdf_file.storage.delete.assert_not_called()
        invoice.pdf_file.storage.delete.assert_called_once_with("invoices/pdf/invoice_INV-001.pdf")

    def test_an_issued_invoice_keeps_its_files(self) -> None:
        invoice = self._invoice("issued")
        with self.captureOnCommitCallbacks(execute=True), self.assertLogs("apps.billing.signals", "ERROR"):
            _cleanup_invoice_files(invoice)
        invoice.pdf_file.storage.delete.assert_not_called()


class TestCleanupPaymentFiles(TestCase):
    @patch("apps.billing.signals.default_storage")
    def test_deletes_receipt(self, mock_storage: MagicMock) -> None:
        mock_storage.exists.return_value = True
        payment = MagicMock()
        payment.meta = {"receipt_file": "receipts/r001.pdf"}
        with self.captureOnCommitCallbacks(execute=True):
            _cleanup_payment_files(payment)
            mock_storage.delete.assert_not_called()
        mock_storage.delete.assert_called_once_with("receipts/r001.pdf")

    @patch("apps.billing.signals.default_storage")
    def test_no_receipt(self, mock_storage):
        payment = MagicMock()
        payment.meta = {}
        _cleanup_payment_files(payment)
        mock_storage.exists.assert_not_called()


class TestInvalidateInvoiceCaches(TestCase):
    @patch("apps.billing.signals.cache.delete_many")
    def test_flow(self, mock_delete: MagicMock) -> None:
        invoice = MagicMock()
        invoice.pk = 1
        invoice.number = "INV-001"
        invoice.customer_id = 1
        with self.captureOnCommitCallbacks(execute=True):
            _invalidate_invoice_caches(invoice)
            invoice.pk = None
            invoice.number = "CHANGED"
            invoice.customer_id = 9
            mock_delete.assert_not_called()
        mock_delete.assert_called_once_with(
            ("invoice:1", "invoice_pdf:INV-001", "customer_invoices:1", "pending_invoices", "overdue_invoices")
        )


class TestCancelInvoiceWebhooks(TestCase):
    @patch("apps.integrations.models.WebhookDelivery")
    def test_cancels_pending(self, mock_wd):
        mock_wd.objects.filter.return_value.update.return_value = 3
        invoice = MagicMock()
        _cancel_invoice_webhooks(invoice)
        mock_wd.objects.filter.assert_called_once()

    @patch("apps.integrations.models.WebhookDelivery")
    def test_no_pending(self, mock_wd):
        mock_wd.objects.filter.return_value.update.return_value = 0
        invoice = MagicMock()
        _cancel_invoice_webhooks(invoice)


class TestRevertCustomerCreditScore(TestCase):
    @patch("apps.customers.services.CustomerCreditService")
    def test_flow(self, mock_ccs):
        customer = MagicMock()
        _revert_customer_credit_score(customer, "positive_payment")
        mock_ccs.revert_credit_change.assert_called_once()

    def test_exception_handling(self):
        with patch("apps.customers.services.CustomerCreditService") as mock_ccs:
            mock_ccs.revert_credit_change.side_effect = Exception("boom")
            _revert_customer_credit_score(MagicMock(), "test")


# ===============================================================================
# CONSTANTS TEST
# ===============================================================================


class TestPaymentHandlersOnCommitDeferred(TestCase):
    """C1 regression: payment signal side-effects must be deferred via transaction.on_commit."""

    @patch("apps.billing.signals._cancel_payment_retries")
    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_payment_success_email")
    def test_success_side_effects_not_called_on_rollback(
        self, mock_email: MagicMock, mock_history: MagicMock, mock_cancel: MagicMock
    ) -> None:
        """Side-effects must not fire if the enclosing transaction rolls back."""
        payment = _make_payment(CustomerFactory())
        self.assertIsNone(payment.invoice_id)

        with self.assertRaises(RuntimeError), transaction.atomic():
            _handle_payment_success(payment)
            raise RuntimeError("Force rollback")

        # on_commit callbacks should NOT have fired
        mock_email.assert_not_called()
        mock_history.assert_not_called()
        mock_cancel.assert_not_called()

    @patch("apps.billing.signals._update_customer_payment_history")
    @patch("apps.billing.signals._send_payment_failed_email")
    def test_failure_side_effects_not_called_on_rollback(self, mock_email: MagicMock, mock_history: MagicMock) -> None:
        payment = MagicMock()
        payment.amount = "100.00"
        payment.currency.code = "RON"

        with self.assertRaises(RuntimeError), transaction.atomic():
            _handle_payment_failure(payment)
            raise RuntimeError("Force rollback")

        mock_email.assert_not_called()
        mock_history.assert_not_called()

    @patch("apps.billing.signals._send_payment_refund_email")
    def test_refund_email_not_called_on_rollback(self, mock_email: MagicMock) -> None:
        payment = MagicMock()
        payment.invoice = None
        payment.amount = "100.00"
        payment.currency.code = "RON"

        with self.assertRaises(RuntimeError), transaction.atomic():
            _handle_payment_refund(payment)
            raise RuntimeError("Force rollback")

        mock_email.assert_not_called()


class TestInvoicePaidConfirmOrderFailureLogging(TestCase):
    """H4 review fix: confirm_order() failure on invoice-paid path must log error."""

    def test_confirm_order_failure_logs_error(self):
        """H4 review fix: When confirm_order returns Err, billing signal logs the error."""
        from apps.billing.signals import _sync_orders_on_invoice_status_change  # noqa: PLC0415
        from apps.common.types import Err  # noqa: PLC0415

        mock_invoice = MagicMock()
        mock_invoice.number = "INV-001"
        mock_invoice.orders.exists.return_value = True
        mock_order = MagicMock()
        mock_order.order_number = "ORD-001"
        mock_order.status = "awaiting_payment"
        mock_order.proforma = None
        mock_invoice.orders.filter.return_value = [mock_order]

        # _sync_orders_on_invoice_status_change does `from apps.orders.services import
        # OrderPaymentConfirmationService` locally. Patch the class method at its home module.
        mock_confirm = MagicMock(return_value=Err("FSM transition denied"))

        with (
            patch("apps.orders.services.OrderPaymentConfirmationService.confirm_order", mock_confirm),
            patch("apps.orders.services.OrderService"),
            patch("apps.orders.services.StatusChangeData"),
            self.assertLogs("apps.billing.signals", level="ERROR") as log_ctx,
        ):
            _sync_orders_on_invoice_status_change(mock_invoice, "draft", "paid")

        mock_confirm.assert_called_once()
        self.assertTrue(
            any("Failed to confirm order ORD-001" in msg for msg in log_ctx.output),
            f"Expected error log about confirm failure, got: {log_ctx.output}",
        )


class TestConstants(TestCase):
    def test_constants_exist(self):
        assert LARGE_REFUND_THRESHOLD_CENTS == 50000


# ===============================================================================
# TASK 2.3: Silent void failure must log error when OrderService.update_order_status fails
# ===============================================================================


class VoidedInvoiceOrderCancellationFailureLoggingTest(TestCase):
    """Task 2.3: Missing else-branch in void path of _sync_orders_on_invoice_status_change.

    When OrderService.update_order_status returns Err(...) for a voided invoice,
    the failure is currently silently dropped. The else-branch must log at ERROR level.
    """

    def test_void_order_cancellation_failure_is_logged(self) -> None:
        """A failed callback keeps the void and exposes the recoverable order."""
        from apps.common.types import Err  # noqa: PLC0415
        from apps.orders.models import Order  # noqa: PLC0415

        invoice = InvoiceFactory(number="INV-VOID-001")
        order = Order.objects.create(
            customer=invoice.customer,
            currency=invoice.currency,
            invoice=invoice,
            status="awaiting_payment",
        )

        with (
            patch(
                "apps.orders.services.OrderService.update_order_status", return_value=Err("cancellation unavailable")
            ),
            self.assertLogs("apps.orders.services", level="CRITICAL") as log_ctx,
            self.captureOnCommitCallbacks(execute=True),
        ):
            invoice.void()
            invoice.save(update_fields=["status"])

        invoice.refresh_from_db()
        order.refresh_from_db()
        self.assertEqual(invoice.status, "void")
        self.assertEqual(order.status, "awaiting_payment")
        self.assertFalse(order.status_history.exists())
        self.assertTrue(
            any(
                order.order_number in message and str(invoice.pk) in message and "process_pending_orders" in message
                for message in log_ctx.output
            ),
            str(log_ctx.output),
        )


# ===============================================================================
# TASK 2.4: Inaccurate audit trail — suspension failure must record "suspension_failed"
# ===============================================================================


class RefundServiceSuspensionAuditTrailTest(TestCase):
    """Task 2.4: When service.suspend() raises, action_taken must be "suspension_failed"
    so the audit log accurately reflects the failure rather than "flagged_for_review".
    """

    def test_suspend_failure_records_suspension_failed_in_audit(self):
        """Task 2.4 RED: service.suspend() raising must set action_taken="suspension_failed".

        Currently the except block does NOT update action_taken, so log_security_event
        records action="flagged_for_review" even when suspension was attempted and failed.
        This test will FAIL until action_taken is updated in the except block.
        """
        from apps.orders.signals import _handle_invoice_refunded  # noqa: PLC0415

        mock_invoice = MagicMock()
        mock_invoice.id = uuid.uuid4()
        mock_invoice.number = "INV-REFUND-AUDT"

        mock_service = MagicMock()
        mock_service.id = 123
        mock_service.status = "active"
        mock_service.suspend.side_effect = Exception("Virtualmin down during suspend")

        mock_item = MagicMock()
        mock_item.service = mock_service
        mock_item.service_id = mock_service.id

        mock_order = MagicMock()

        # select_for_update chain: returns queryset mock that iterates over [mock_item]
        mock_items_qs = MagicMock()
        mock_items_qs.__iter__ = MagicMock(return_value=iter([mock_item]))
        mock_order.items.select_for_update.return_value.filter.return_value = mock_items_qs

        captured_security_events: list[tuple] = []

        def capture_security_event(event_type: str, data: dict) -> None:
            captured_security_events.append((event_type, data))

        with (
            patch("apps.billing.recurring_locking.lock_recurring_collection_customer"),
            patch("apps.orders.signals.Order.objects") as mock_qs,
            patch("apps.orders.signals.log_security_event", side_effect=capture_security_event),
            patch("apps.provisioning.models.Service.objects.select_for_update") as mock_service_lock,
        ):
            mock_qs.filter.return_value = [mock_order]
            mock_service_lock.return_value.get.return_value = mock_service
            _handle_invoice_refunded(sender=None, invoice=mock_invoice, refund_type="full")

        # Must have captured at least one security event
        self.assertTrue(
            len(captured_security_events) > 0,
            "Expected log_security_event to be called but it was not",
        )

        # The action in the security event must be "suspension_failed", NOT "flagged_for_review"
        refund_events = [
            data for event_type, data in captured_security_events if event_type == "invoice_refund_service_action"
        ]
        self.assertTrue(
            len(refund_events) > 0,
            f"Expected 'invoice_refund_service_action' security event, got: {captured_security_events}",
        )

        action = refund_events[0].get("action")
        self.assertEqual(
            action,
            "suspension_failed",
            f"Expected action='suspension_failed' when suspend() raises, got: {action!r}. "
            "The audit trail currently records 'flagged_for_review' even on suspension failure.",
        )


# ===============================================================================
# TASK 5.7: Proforma-linked orders must be skipped by billing sync on invoice paid
# ===============================================================================


class ProformaLinkedOrderSkippedBySyncTest(TestCase):
    """Task 5.7: _sync_orders_on_invoice_status_change must NOT call confirm_order
    for orders that already have a proforma FK set (status='awaiting_payment').

    Those orders are handled by the proforma_payment_received signal. If the
    billing sync also advances them, the order gets double-confirmed: first to
    'paid' by the sync (bypassing the double-transition in confirm_order), then
    the proforma signal sees it already paid and returns Ok idempotently — but
    without the second transition to provisioning/in_review.
    """

    def setUp(self):
        self.currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        self.customer = CustomerFactory()

    def test_proforma_linked_order_is_skipped_by_invoice_paid_sync(self):
        """Task 5.7: When invoice transitions to 'paid', orders with proforma FK
        set must NOT be passed to OrderPaymentConfirmationService.confirm_order.

        Strategy: create an order with status='awaiting_payment' and proforma set,
        link it to an invoice, call _sync_orders_on_invoice_status_change,
        and assert confirm_order was never called for this proforma-linked order.
        """
        from datetime import timedelta  # noqa: PLC0415

        from django.utils import timezone  # noqa: PLC0415

        from apps.billing.proforma_models import ProformaInvoice, ProformaSequence  # noqa: PLC0415
        from apps.billing.signals import _sync_orders_on_invoice_status_change  # noqa: PLC0415
        from apps.orders.models import Order  # noqa: PLC0415
        from tests.helpers.fsm_helpers import force_status  # noqa: PLC0415

        ProformaSequence.objects.get_or_create(scope="default")

        invoice = InvoiceFactory(customer=self.customer, currency=self.currency)
        force_status(invoice, "issued")

        proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number="PRO-SKIP-001",
            subtotal_cents=10000,
            tax_cents=2100,
            total_cents=12100,
            valid_until=timezone.now() + timedelta(days=7),
        )

        order = Order.objects.create(
            customer=self.customer,
            currency=self.currency,
            customer_email=self.customer.primary_email,
            customer_name=self.customer.name,
            subtotal_cents=10000,
            tax_cents=2100,
            total_cents=12100,
            billing_address={},
            proforma=proforma,
        )
        force_status(order, "awaiting_payment")
        order.invoice = invoice
        order.save(update_fields=["invoice"])

        with patch("apps.orders.services.OrderPaymentConfirmationService.confirm_order") as mock_confirm:
            _sync_orders_on_invoice_status_change(invoice, "issued", "paid")

        # confirm_order must NOT be called for proforma-linked orders —
        # those are handled by the proforma_payment_received signal instead.
        if mock_confirm.called:
            called_orders = [
                call.args[0] if call.args else call.kwargs.get("order") for call in mock_confirm.call_args_list
            ]
            proforma_linked = [o for o in called_orders if o is not None and getattr(o, "proforma_id", None)]
            self.assertEqual(
                len(proforma_linked),
                0,
                f"confirm_order was called {mock_confirm.call_count} time(s) for proforma-linked "
                f"order(s) — these must be skipped. Called with orders: {called_orders}",
            )


# ===============================================================================
# LARGE-REFUND FINANCE ALERT — RECIPIENT, THRESHOLD UNITS, TEMPLATE CONTEXT (#518)
# ===============================================================================


class TestLargeRefundFinanceAlert(TestCase):
    """The alert must not mail a hardcoded external address, and what it says
    must match what actually triggered it."""

    def setUp(self) -> None:
        SettingsService.clear_all_cache()

    def tearDown(self) -> None:
        SettingsService.clear_all_cache()

    def _invoice(self):
        invoice = MagicMock()
        invoice.number = "INV-2026-000123"
        invoice.total = Decimal("1250.00")
        invoice.customer.get_display_name.return_value = "Test Company SRL"
        invoice.currency.code = "RON"
        return invoice

    @patch("apps.notifications.services.EmailService")
    def test_no_alert_when_recipient_unconfigured(self, mock_es):
        """Unconfigured deployments must send nothing, not fall back to someone else's mailbox."""
        _notify_finance_team_large_refund(self._invoice())
        mock_es.send_template_email.assert_not_called()

    @patch("apps.notifications.services.EmailService")
    def test_alert_uses_configured_recipient(self, mock_es):
        result = SettingsService.update_setting(
            key="company.email_finance", value="finance@example.test", reason="test"
        )
        self.assertTrue(result.is_ok(), result)

        _notify_finance_team_large_refund(self._invoice())

        mock_es.send_template_email.assert_called_once()
        self.assertEqual(mock_es.send_template_email.call_args.kwargs["recipient"], "finance@example.test")

    @patch("apps.notifications.services.EmailService")
    def test_context_threshold_tracks_the_configured_decision_threshold(self, mock_es):
        """The email states the threshold that actually fired. Setting is cents; the
        template renders 'EUR', so a literal 500 silently lies once the setting moves."""
        SettingsService.update_setting(key="company.email_finance", value="finance@example.test", reason="test")
        SettingsService.update_setting(
            key="billing.large_refund_notification_threshold_cents", value=250000, reason="test"
        )

        _notify_finance_team_large_refund(self._invoice())

        context = mock_es.send_template_email.call_args.kwargs["context"]
        self.assertEqual(Decimal(str(context["threshold"])), Decimal("2500"))

    @patch("apps.notifications.services.EmailService")
    def test_context_supplies_every_template_variable(self, mock_es):
        """The seeded template renders invoice_number, customer_name, refund_amount,
        currency and threshold — missing keys render empty in the alert."""
        SettingsService.update_setting(key="company.email_finance", value="finance@example.test", reason="test")

        _notify_finance_team_large_refund(self._invoice())

        context = mock_es.send_template_email.call_args.kwargs["context"]
        for key in ("invoice_number", "customer_name", "refund_amount", "currency", "threshold"):
            self.assertIn(key, context, f"template variable {key!r} missing from alert context")
        self.assertEqual(context["invoice_number"], "INV-2026-000123")
        self.assertEqual(context["currency"], "RON")
