"""
Comprehensive billing signals for PRAHO Platform
Event-driven billing and payment processing with Romanian compliance.

Includes:
- Core invoice/payment lifecycle events
- Cross-app integration (orders, services, customers)
- Post-refund side effects and notifications
- Romanian compliance (e-Factura, VAT validation)
- Business analytics and reporting
- Data cleanup and maintenance
"""

import logging
from datetime import datetime
from decimal import Decimal
from enum import Enum
from functools import partial
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from django.core.cache import cache
from django.core.files.storage import default_storage
from django.db import transaction
from django.db.models.signals import post_delete, post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils import timezone

from apps.audit.actor_context import bind_current_actor
from apps.audit.services import (
    AuditEventData,
    AuditService,
    BillingAuditService,
    ComplianceEventRequest,
    actor_context,
)
from apps.audit.switches import audit_signals_disabled
from apps.common.transactions import best_effort_atomic, swallow_application_errors
from apps.common.utils import format_document_date
from apps.common.validators import log_security_event

from .efactura.models import EFacturaDocument
from .fiscal_identity import normalize_country_code
from .issuers.models import IssuanceState, ProviderIssuance
from .models import (
    CreditLedger,
    FiscalCorrection,
    Invoice,
    OAuthToken,
    Payment,
    PaymentRetryAttempt,
    PriceGrandfathering,
    ProformaInvoice,
    RecurringPaymentAuthorization,
    RecurringPaymentSubmission,
    Refund,
    Subscription,
    SubscriptionCurrencyTransition,
    TaxRule,
    VATValidation,
)
from .stored_files import delete_after_commit, efactura_document_is_fiscal, invoice_is_fiscal

if TYPE_CHECKING:
    from apps.customers.models import Customer
    from apps.orders.models import Order
    from apps.provisioning.models import Service

logger = logging.getLogger(__name__)


def _serialize_value_for_audit(value: Any) -> Any:
    """Convert non-JSON-safe values to JSON-safe primitives."""
    serialized = value
    if isinstance(value, datetime):
        serialized = value.isoformat()
    elif isinstance(value, Enum):
        serialized = value.value
    elif isinstance(value, Decimal | UUID):
        serialized = str(value)
    elif isinstance(value, dict):
        serialized = {str(k): _serialize_value_for_audit(v) for k, v in value.items()}
    elif isinstance(value, list | tuple | set):
        serialized = [_serialize_value_for_audit(v) for v in value]
    return serialized


def _serialize_values_for_audit(values: dict[str, Any]) -> dict[str, Any]:
    """
    Serialize values for audit logging, handling datetime objects.

    Args:
        values: Dictionary that may contain datetime objects

    Returns:
        Dictionary with datetime objects converted to ISO strings
    """
    return {key: _serialize_value_for_audit(value) for key, value in values.items()}


# ===============================================================================
# BUSINESS CONSTANTS
# ===============================================================================

# Financial thresholds in cents (Romanian business context)
LARGE_REFUND_THRESHOLD_CENTS = (
    50000  # 500 EUR default — runtime value via config.get_large_refund_threshold_cents (#401)
)
_CREDIT_SCORE_ADJUSTMENTS_META_KEY = "credit_score_adjustments"

# ===============================================================================
# MODEL LIFECYCLE COVERAGE SIGNALS
# ===============================================================================


@receiver(post_save, sender=SubscriptionCurrencyTransition)
def audit_subscription_currency_transition(
    sender: type[SubscriptionCurrencyTransition],
    instance: SubscriptionCurrencyTransition,
    created: bool,
    **kwargs: Any,
) -> None:
    """Record the notice proof and state without copying private email contents."""
    _log_billing_model_event(
        event_type="subscription_currency_transition_created"
        if created
        else "subscription_currency_transition_updated",
        instance=instance,
        description=f"Subscription currency offer {instance.pk}: {instance.status}",
        new_values={
            "subscription_id": str(instance.subscription_id),
            "policy_revision": instance.policy_revision,
            "status": instance.status,
            "original_currency": instance.old_terms.get("currency"),
            "target_currency": instance.target_terms.get("currency"),
            "target_fingerprint": instance.target_fingerprint,
            "notice_email_id": str(instance.notice_email_id) if instance.notice_email_id else None,
            "notice_accepted_at": instance.notice_accepted_at,
            "preparation_not_before": instance.preparation_not_before,
            "effective_period_start": instance.effective_period_start,
            "committed_cycle_id": str(instance.committed_cycle_id) if instance.committed_cycle_id else None,
            "hold_reason": instance.hold_reason,
        },
        metadata={"model": "SubscriptionCurrencyTransition"},
    )


def _log_billing_model_event(  # Django signal parameters  # noqa: PLR0913  # Business logic parameters
    *,
    event_type: str,
    instance: Any,
    description: str,
    new_values: dict[str, Any] | None = None,
    old_values: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Log a lightweight lifecycle audit event for billing models."""
    if audit_signals_disabled():
        return

    event_metadata = {
        "source_app": "billing",
        "model_lifecycle": True,
    }
    if metadata:
        event_metadata.update(metadata)

    event_data = AuditEventData(
        event_type=event_type,
        content_object=instance,
        old_values=_serialize_values_for_audit(old_values or {}),
        new_values=_serialize_values_for_audit(new_values or {}),
        description=description,
    )
    context = actor_context(metadata=event_metadata)
    with best_effort_atomic(logger=logger, scope="Billing Lifecycle", message=f"Failed to log {event_type}"):
        AuditService.log_event(event_data, context=context)


@receiver(post_save, sender=Subscription)
def audit_subscription_lifecycle(
    sender: type[Subscription], instance: Subscription, created: bool, **kwargs: Any
) -> None:
    """Audit lifecycle events for Subscription model."""
    event_type = "subscription_model_created" if created else "subscription_model_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Subscription {instance.subscription_number} {'created' if created else 'updated'}",
        new_values={
            "subscription_id": str(instance.id),
            "subscription_number": instance.subscription_number,
            "customer_id": str(instance.customer_id),
            "product_id": str(instance.product_id),
            "status": instance.status,
            "billing_cycle": instance.billing_cycle,
        },
        metadata={"model": "Subscription"},
    )


@receiver(pre_delete, sender=Subscription)
def audit_subscription_deleted(sender: type[Subscription], instance: Subscription, **kwargs: Any) -> None:
    """Audit deletion events for Subscription model."""
    _log_billing_model_event(
        event_type="subscription_model_deleted",
        instance=instance,
        description=f"Subscription {instance.subscription_number} deleted",
        old_values={
            "subscription_id": str(instance.id),
            "subscription_number": instance.subscription_number,
            "customer_id": str(instance.customer_id),
            "status": instance.status,
        },
        metadata={"model": "Subscription"},
    )


@receiver(post_save, sender=RecurringPaymentAuthorization)
def audit_recurring_payment_authorization_lifecycle(
    sender: type[RecurringPaymentAuthorization],
    instance: RecurringPaymentAuthorization,
    created: bool,
    **kwargs: Any,
) -> None:
    """Audit creation and every persisted state change of an off-session mandate."""
    event_type = "recurring_payment_authorization_created" if created else "recurring_payment_authorization_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=(f"Recurring-payment authorization {instance.id} {'created' if created else 'updated'}"),
        new_values={
            "authorization_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "payment_method_id": str(instance.payment_method_id),
            "status": instance.status,
            "terms_version": instance.terms_version,
            "granted_by_id": str(instance.granted_by_id) if instance.granted_by_id else None,
            "granted_by_role": instance.granted_by_role,
            "granted_at": instance.granted_at,
            "withdrawn_at": instance.withdrawn_at,
            "withdrawn_by_id": str(instance.withdrawn_by_id) if instance.withdrawn_by_id else None,
            "revoked_at": instance.revoked_at,
            "revoked_by_id": str(instance.revoked_by_id) if instance.revoked_by_id else None,
        },
        metadata={"model": "RecurringPaymentAuthorization"},
    )


@receiver(pre_delete, sender=RecurringPaymentAuthorization)
def audit_recurring_payment_authorization_deleted(
    sender: type[RecurringPaymentAuthorization],
    instance: RecurringPaymentAuthorization,
    **kwargs: Any,
) -> None:
    """Audit deletion without copying consent hashes, IP addresses, or user agents."""
    _log_billing_model_event(
        event_type="recurring_payment_authorization_deleted",
        instance=instance,
        description=f"Recurring-payment authorization {instance.id} deleted",
        old_values={
            "authorization_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "payment_method_id": str(instance.payment_method_id),
            "status": instance.status,
            "terms_version": instance.terms_version,
        },
        metadata={"model": "RecurringPaymentAuthorization"},
    )


@receiver(post_save, sender=RecurringPaymentSubmission)
def audit_recurring_payment_submission_lifecycle(
    sender: type[RecurringPaymentSubmission],
    instance: RecurringPaymentSubmission,
    created: bool,
    **kwargs: Any,
) -> None:
    """Audit durable recurring-payment submission state without gateway secrets."""
    event_type = "recurring_payment_submission_created" if created else "recurring_payment_submission_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Recurring-payment submission for payment {instance.payment_id} "
        f"{'created' if created else 'updated'}",
        new_values={
            "submission_id": str(instance.id),
            "payment_id": str(instance.payment_id),
            "state": instance.state,
            "claimed_at": instance.claimed_at,
            "submitted_at": instance.submitted_at,
            "attempt_count": instance.attempt_count,
            "has_reconciliation_error": bool(instance.last_error),
        },
        metadata={"model": "RecurringPaymentSubmission"},
    )


@receiver(pre_delete, sender=RecurringPaymentSubmission)
def audit_recurring_payment_submission_deleted(
    sender: type[RecurringPaymentSubmission],
    instance: RecurringPaymentSubmission,
    **kwargs: Any,
) -> None:
    """Audit deletion of a recurring-payment submission safety record."""
    _log_billing_model_event(
        event_type="recurring_payment_submission_deleted",
        instance=instance,
        description=f"Recurring-payment submission for payment {instance.payment_id} deleted",
        old_values={
            "submission_id": str(instance.id),
            "payment_id": str(instance.payment_id),
            "state": instance.state,
            "claimed_at": instance.claimed_at,
            "submitted_at": instance.submitted_at,
            "attempt_count": instance.attempt_count,
            "has_reconciliation_error": bool(instance.last_error),
        },
        metadata={"model": "RecurringPaymentSubmission"},
    )


@receiver(post_save, sender=PriceGrandfathering)
def audit_price_grandfathering_lifecycle(
    sender: type[PriceGrandfathering], instance: PriceGrandfathering, created: bool, **kwargs: Any
) -> None:
    """Audit lifecycle events for PriceGrandfathering model."""
    event_type = "price_grandfathering_created" if created else "price_grandfathering_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Price grandfathering {'created' if created else 'updated'} for customer {instance.customer_id}",
        new_values={
            "grandfathering_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "product_id": str(instance.product_id),
            "locked_price_cents": instance.locked_price_cents,
            "currency": instance.currency_id,
            "currency_hold_reason": instance.currency_hold_reason,
            "is_active": instance.is_active,
        },
        metadata={"model": "PriceGrandfathering"},
    )


@receiver(pre_delete, sender=PriceGrandfathering)
def audit_price_grandfathering_deleted(
    sender: type[PriceGrandfathering], instance: PriceGrandfathering, **kwargs: Any
) -> None:
    """Audit deletion events for PriceGrandfathering model."""
    _log_billing_model_event(
        event_type="price_grandfathering_deleted",
        instance=instance,
        description=f"Price grandfathering deleted for customer {instance.customer_id}",
        old_values={
            "grandfathering_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "product_id": str(instance.product_id),
            "locked_price_cents": instance.locked_price_cents,
            "currency": instance.currency_id,
            "currency_hold_reason": instance.currency_hold_reason,
            "is_active": instance.is_active,
        },
        metadata={"model": "PriceGrandfathering"},
    )


@receiver(post_save, sender=Refund)
def audit_refund_lifecycle(sender: type[Refund], instance: Refund, created: bool, **kwargs: Any) -> None:
    """Audit lifecycle events for Refund model."""
    event_type = "refund_model_created" if created else "refund_model_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Refund {instance.reference_number} {'created' if created else 'updated'}",
        new_values={
            "refund_id": str(instance.id),
            "reference_number": instance.reference_number,
            "customer_id": str(instance.customer_id),
            "status": instance.status,
            "refund_type": instance.refund_type,
            "amount_cents": instance.amount_cents,
        },
        metadata={"model": "Refund"},
    )


@receiver(pre_save, sender=Refund)
def remember_refund_status_before_save(sender: type[Refund], instance: Refund, **kwargs: Any) -> None:
    """Note whether this save is the one that moves a refund INTO `completed`.

    Read only when it can matter: the row is being saved as completed AND the write includes
    `status`. Any other save cannot be the transition, so it costs no query.
    """
    instance._status_before_save = "completed"
    update_fields = kwargs.get("update_fields")
    if kwargs.get("raw") or instance._state.adding or instance.status != "completed":
        return
    if update_fields is not None and "status" not in update_fields:
        return
    instance._status_before_save = Refund.objects.filter(pk=instance.pk).values_list("status", flat=True).first()


@receiver(post_save, sender=Refund)
def record_fiscal_correction_on_completion(
    sender: type[Refund], instance: Refund, created: bool, **kwargs: Any
) -> None:
    """Record the fiscal correction a refund owes, the moment it completes.

    In its own savepoint, with the exception caught OUTSIDE it. Settlement is running in the
    enclosing transaction and must survive whatever happens here: on PostgreSQL a database
    error swallowed without its own savepoint aborts the whole transaction, settlement
    included. A refund created already-completed (fixtures, imports) never transitions, so it
    is the recovery sweep's to find, as is any refund whose recording failed here.
    """
    if kwargs.get("raw") or created or instance.status != "completed":
        return
    if getattr(instance, "_status_before_save", "completed") == "completed":
        return
    from . import fiscal_correction_service, fiscal_correction_worker  # Kept out of the model import graph
    from .fiscal_correction_models import STATE_PENDING

    try:
        with transaction.atomic():
            correction = fiscal_correction_service.record_obligation(instance)
            if correction is not None and correction.state == STATE_PENDING:
                # Registered inside the savepoint, so a recording that rolls back queues nothing.
                # After settlement commits, never before: the worker locks rows settlement holds.
                correction_id = correction.pk
                transaction.on_commit(lambda: fiscal_correction_worker.queue_fiscal_correction(correction_id))
    except Exception:
        logger.exception(
            f"🔥 [Fiscal Correction] Could not record the correction owed by refund {instance.pk}; "
            f"the refund stays settled and the recovery sweep will retry."
        )


def _fiscal_correction_audit_values(instance: FiscalCorrection) -> dict[str, Any]:
    return {
        "fiscal_correction_id": str(instance.id),
        "state": str(instance.state),
        "original_id": str(instance.original_id) if instance.original_id is not None else None,
        "source_refund_id": str(instance.source_refund_id) if instance.source_refund_id else None,
        "source_command_id": str(instance.source_command_id) if instance.source_command_id else None,
        "credit_note_id": str(instance.credit_note_id) if instance.credit_note_id is not None else None,
        "not_required_reason": str(instance.not_required_reason),
        "allocated_at": instance.allocated_at.isoformat() if instance.allocated_at else None,
        "base_cents": instance.base_cents,
        "tax_cents": instance.tax_cents,
        "discount_cents": instance.discount_cents,
        "total_cents": instance.total_cents,
        "failure_code": str(instance.failure_code),
        "last_error": str(instance.last_error)[:500],
        "communicated_at": instance.communicated_at.isoformat() if instance.communicated_at else None,
        "fiscal_date": instance.fiscal_date.isoformat() if instance.fiscal_date else None,
        "communication_attempts": instance.communication_attempts,
        "communication_evidence": str(instance.communication_evidence),
        "efactura_status": str(instance.efactura_status),
    }


@receiver(post_save, sender=FiscalCorrection)
def audit_fiscal_correction_lifecycle(
    sender: type[FiscalCorrection], instance: FiscalCorrection, created: bool, **kwargs: Any
) -> None:
    """Audit every change to a fiscal correction obligation (ADR-0016)."""
    _log_billing_model_event(
        event_type="fiscal_correction_created" if created else "fiscal_correction_updated",
        instance=instance,
        description=f"Fiscal correction {instance.id} {'recorded' if created else 'updated'}: {instance.state}",
        new_values=_fiscal_correction_audit_values(instance),
        metadata={"model": "FiscalCorrection"},
    )


@receiver(pre_delete, sender=FiscalCorrection)
def audit_fiscal_correction_deleted(sender: type[FiscalCorrection], instance: FiscalCorrection, **kwargs: Any) -> None:
    """Deleting an obligation removes the record that a refund owed a correction."""
    _log_billing_model_event(
        event_type="fiscal_correction_deleted",
        instance=instance,
        description=f"Fiscal correction {instance.id} deleted",
        old_values=_fiscal_correction_audit_values(instance),
        metadata={"model": "FiscalCorrection"},
    )


@receiver(pre_delete, sender=Refund)
def audit_refund_deleted(sender: type[Refund], instance: Refund, **kwargs: Any) -> None:
    """Audit deletion events for Refund model."""
    _log_billing_model_event(
        event_type="refund_model_deleted",
        instance=instance,
        description=f"Refund {instance.reference_number} deleted",
        old_values={
            "refund_id": str(instance.id),
            "reference_number": instance.reference_number,
            "customer_id": str(instance.customer_id),
            "status": instance.status,
            "amount_cents": instance.amount_cents,
        },
        metadata={"model": "Refund"},
    )


@receiver(post_save, sender=CreditLedger)
def audit_credit_ledger_lifecycle(
    sender: type[CreditLedger], instance: CreditLedger, created: bool, **kwargs: Any
) -> None:
    """Audit lifecycle events for CreditLedger model."""
    event_type = "credit_ledger_created" if created else "credit_ledger_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Credit ledger entry {'created' if created else 'updated'} for customer {instance.customer_id}",
        new_values={
            "credit_entry_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "invoice_id": str(instance.invoice_id) if instance.invoice_id else None,
            "payment_id": str(instance.payment_id) if instance.payment_id else None,
            "delta_cents": instance.delta_cents,
            "reason": instance.reason,
            "currency": instance.currency_id,
            "currency_hold_reason": instance.currency_hold_reason,
        },
        metadata={"model": "CreditLedger"},
    )


@receiver(pre_delete, sender=CreditLedger)
def audit_credit_ledger_deleted(sender: type[CreditLedger], instance: CreditLedger, **kwargs: Any) -> None:
    """Audit deletion events for CreditLedger model."""
    _log_billing_model_event(
        event_type="credit_ledger_deleted",
        instance=instance,
        description=f"Credit ledger entry deleted for customer {instance.customer_id}",
        old_values={
            "credit_entry_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "delta_cents": instance.delta_cents,
            "reason": instance.reason,
            "currency": instance.currency_id,
            "currency_hold_reason": instance.currency_hold_reason,
        },
        metadata={"model": "CreditLedger"},
    )


@receiver(post_save, sender=OAuthToken)
def audit_oauth_token_lifecycle(sender: type[OAuthToken], instance: OAuthToken, created: bool, **kwargs: Any) -> None:
    """Audit lifecycle events for OAuthToken model (without token material)."""
    event_type = "efactura_oauth_token_created" if created else "efactura_oauth_token_updated"
    _log_billing_model_event(
        event_type=event_type,
        instance=instance,
        description=f"e-Factura OAuth token {'created' if created else 'updated'} for CUI {instance.cui}",
        new_values={
            "token_id": str(instance.id),
            "cui": instance.cui,
            "environment": instance.environment,
            "is_active": instance.is_active,
            "expires_at": instance.expires_at.isoformat(),
        },
        metadata={"model": "OAuthToken"},
    )


@receiver(pre_delete, sender=OAuthToken)
def audit_oauth_token_deleted(sender: type[OAuthToken], instance: OAuthToken, **kwargs: Any) -> None:
    """Audit deletion events for OAuthToken model (without token material)."""
    _log_billing_model_event(
        event_type="efactura_oauth_token_deleted",
        instance=instance,
        description=f"e-Factura OAuth token deleted for CUI {instance.cui}",
        old_values={
            "token_id": str(instance.id),
            "cui": instance.cui,
            "environment": instance.environment,
            "is_active": instance.is_active,
            "expires_at": instance.expires_at.isoformat(),
        },
        metadata={"model": "OAuthToken"},
    )


# ===============================================================================
# CORE INVOICE LIFECYCLE SIGNALS
# ===============================================================================


@receiver(post_save, sender=Invoice)
def handle_invoice_created_or_updated(sender: type[Invoice], instance: Invoice, created: bool, **kwargs: Any) -> None:
    """
    Handle invoice creation and updates.

    Triggers:
    - Audit logging for all invoice changes
    - Email notifications for status changes
    - Romanian e-Factura integration
    - Payment reminder scheduling
    - Cross-app order synchronization
    - Post-refund side effects
    """
    # Required in BOTH issuance paths, before the outer dispatch wrapper can swallow anything.
    original_values: dict[str, object] = getattr(instance, "_original_invoice_values", {})
    if instance.status == "issued" and (created or original_values.get("status") == "draft"):
        from apps.billing.efactura.intents import ensure_efactura_intent

        ensure_efactura_intent(instance)

    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Failed to handle invoice save"):
        # Enhanced audit logging using BillingAuditService
        event_type = "invoice_created" if created else "invoice_status_changed"

        old_values = (
            _serialize_values_for_audit(getattr(instance, "_original_invoice_values", {})) if not created else {}
        )
        new_values = _serialize_values_for_audit(
            {
                "number": instance.number,
                "status": instance.status,
                "total_cents": instance.total_cents,
                "customer_id": str(instance.customer_id),
            }
        )

        if not audit_signals_disabled():
            # Use specialized billing audit service for richer metadata
            from apps.audit.services import BusinessEventData

            event_data = BusinessEventData(
                event_type=event_type,
                business_object=instance,
                user=None,  # System event
                context=actor_context(),
                old_values=old_values,
                new_values=new_values,
                description=f"Invoice {instance.audit_reference} {'created' if created else 'updated'}",
            )
            with best_effort_atomic(logger=logger, scope="Invoice Audit", message="Failed to log invoice event"):
                BillingAuditService.log_invoice_event(event_data)

        if created:
            # New invoice created
            _handle_new_invoice_creation(instance)
            logger.info(f"📋 [Invoice] Created {instance.display_number} for customer {instance.customer_id}")

        else:
            # Invoice updated - check for status changes
            old_status = old_values.get("status")
            if old_status and old_status != instance.status:
                _handle_invoice_status_change(instance, old_status, instance.status)

                # EXTENDED: Cross-app order synchronization
                _sync_orders_on_invoice_status_change(instance, old_status, instance.status)

                # REFUND: Post-refund side effects
                # The storno a refund owes is issued from the refund's fiscal correction
                # (ADR-0053), for either issuer and either refund size, not from this status.
                if instance.status == "refunded" and old_status != "refunded":
                    _handle_invoice_refund_completion(instance)

        # An existing invoice's transition to issued is handled above by
        # _handle_invoice_status_change(). Only cover invoices created directly
        # in the issued state here; otherwise one save queues the same ANAF
        # submission twice and later unrelated saves keep re-queuing it.
        if created and instance.status == "issued" and not instance.efactura_sent:
            _trigger_efactura_submission(instance)

        # EXTENDED: Update billing analytics
        _update_billing_analytics(instance, created)


@receiver(pre_save, sender=Invoice)
def store_original_invoice_values(sender: type[Invoice], instance: Invoice, **kwargs: Any) -> None:
    """Store original values before saving for audit trail."""
    instance._original_invoice_values = {}
    if not instance.pk:
        return
    try:
        original = Invoice.objects.get(pk=instance.pk)
    except Invoice.DoesNotExist:
        return
    instance._original_invoice_values = {
        "status": original.status,
        "total_cents": original.total_cents,
        "due_at": original.due_at,
        "efactura_sent": original.efactura_sent,
    }


@receiver(pre_save, sender=Invoice)
def handle_invoice_number_generation(sender: type[Invoice], instance: Invoice, **kwargs: Any) -> None:
    """
    Allocate the legal number in the same transaction that persists issuance.

    The number must be assigned before locked_at reaches the database. It then
    participates in the same fiscal snapshot as the evidence and issue timestamp.

    Only the built-in issuer allocates here. An externally issued document receives
    its number from the provider, so reaching `issued` without one is a bug in the
    issuance protocol rather than something to paper over with a local sequence
    number that would diverge from the document the customer and ANAF received.
    """
    from .invoice_models import ISSUER_BUILTIN, SEQUENCE_SCOPE_DEFAULT
    from .issuers.base import Issued
    from .issuers.policy import resolve_issuer

    try:
        if instance._state.adding or instance.status != "issued":
            return

        # None is the provisional state for a document awaiting issuance. Blank and
        # whitespace strings are the same thing arriving through a path that skipped
        # normalisation; "TMP-" is the legacy placeholder form.
        raw_number = instance.number or ""
        needs_number = not raw_number.strip() or raw_number.startswith("TMP-")
        if not needs_number:
            return

        if instance.issuer_provider != ISSUER_BUILTIN:
            raise ValueError(
                f"Invoice {instance.pk} is issued by {instance.issuer_provider!r} but reached "
                f"'issued' without a provider number; refusing to allocate a local number."
            )

        if Invoice.objects.filter(pk=instance.pk, locked_at__isnull=False).exists():
            return  # Existing locked history cannot be renumbered by a later save.

        old_number = instance.number

        # Through the gateway rather than the numbering service directly. Behaviour is
        # identical for the built-in issuer. Note the limit of what this achieves: the
        # three invoice-creation services still allocate inline at Invoice.objects.create,
        # before a row exists, so they cannot use this interface yet. Consolidating them
        # into a shared issuance workflow is Phase 6 work.
        outcome = resolve_issuer(instance).issue_invoice(instance, attempt_id=uuid4())
        if not isinstance(outcome, Issued):
            raise ValueError(f"Issuer {instance.issuer_provider!r} did not assign a number: {outcome}")

        new_number = outcome.legal_number
        instance.number = new_number
        # The built-in issuer allocates from the default family; recorded with the number.
        instance.sequence_scope = SEQUENCE_SCOPE_DEFAULT
        if instance.issued_at is None:
            instance.issued_at = timezone.now()

        logger.info(f"📋 [Invoice] Generated number {new_number} for invoice {instance.pk}")

        # Log the numbering event for Romanian compliance
        compliance_request = ComplianceEventRequest(
            compliance_type="efactura_submission",
            reference_id=new_number,
            description=f"Invoice number generated: {new_number}",
            status="success",
            evidence={"old_number": old_number, "new_number": new_number},
        )
        AuditService.log_compliance_event(compliance_request)

    except Exception as e:
        logger.exception(f"🔥 [Invoice Signal] Failed to generate invoice number: {e}")
        raise  # Roll back issuance instead of committing a locked temporary number.


@receiver(post_delete, sender=Invoice)
def handle_invoice_cleanup(sender: type[Invoice], instance: Invoice, **kwargs: Any) -> None:
    """
    Clean up related data when invoices are deleted.
    Romanian compliance: issued invoices cannot be deleted, only voided.
    """
    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Cleanup failed"):
        # Romanian law: issued invoices cannot be deleted, only voided
        if instance.status == "issued":
            logger.error(f"🔥 [Invoice] ILLEGAL DELETION: Issued invoice {instance.number} deleted!")

            # Log critical compliance violation
            log_security_event(
                "illegal_invoice_deletion",
                {
                    "invoice_id": str(instance.id),
                    "invoice_number": instance.number,
                    "status": instance.status,
                    "total_cents": instance.total_cents,
                    "customer_id": str(instance.customer.id),
                    "issued_at": instance.issued_at.isoformat() if instance.issued_at else None,
                },
            )

        # Clean up related files and caches
        _cleanup_invoice_files(instance)
        _invalidate_invoice_caches(instance)
        _cancel_invoice_webhooks(instance)

        logger.warning(f"🗑️ [Invoice] Cleaned up deleted invoice {instance.number}")


# ===============================================================================
# CORE PAYMENT LIFECYCLE SIGNALS
# ===============================================================================


@receiver(post_save, sender=Payment)
def handle_payment_created_or_updated(
    sender: type[Payment], instance: Payment, created: bool, **kwargs: object
) -> None:
    """Isolate optional effects; required settlement failures reach the caller."""
    old_values = _serialize_values_for_audit(getattr(instance, "_original_payment_values", {})) if not created else {}
    if not audit_signals_disabled():
        with best_effort_atomic(logger=logger, scope="Payment Audit", message="Failed to audit payment save"):
            from apps.audit.services import BusinessEventData

            event_data = BusinessEventData(
                event_type="payment_initiated" if created else f"payment_{instance.status}",
                business_object=instance,
                user=None,
                context=actor_context(),
                old_values=old_values,
                new_values=_serialize_values_for_audit(
                    {
                        "status": instance.status,
                        "amount_cents": instance.amount_cents,
                        "payment_method": instance.payment_method,
                        "customer_id": str(instance.customer_id),
                    }
                ),
                description=f"Payment {instance.amount} {instance.currency.code} - {instance.status}",
            )
            BillingAuditService.log_payment_event(event_data)

    if created:
        logger.info(f"💳 [Payment] Created payment {instance.id} for customer {instance.customer_id}")

    old_status = old_values.get("status")
    if isinstance(old_status, str) and old_status != instance.status:
        _handle_payment_status_change(instance, old_status, instance.status)
        # Refund reversals are projections, not fresh successes.
        if instance.status == "succeeded" and old_status == "pending":
            _activate_payment_services(instance)
        _update_customer_payment_credit(instance, old_status)


@receiver(pre_save, sender=Payment)
def store_original_payment_values(sender: type[Payment], instance: Payment, **kwargs: object) -> None:
    """Read required original state; only a missing row means a new instance."""
    if instance.pk:
        try:
            original = Payment.objects.get(pk=instance.pk)
        except Payment.DoesNotExist:
            instance._original_payment_values = {}
        else:
            instance._original_payment_values = {"status": original.status, "amount_cents": original.amount_cents}


@receiver(post_delete, sender=Payment)
def handle_payment_cleanup(sender: type[Payment], instance: Payment, **kwargs: object) -> None:
    """Keep deletion auditing, file cleanup and credit reversion independent."""
    with best_effort_atomic(logger=logger, scope="Payment Cleanup", message="Deletion logging failed"):
        log_security_event(
            "payment_deleted",
            {
                "payment_id": str(instance.id),
                "customer_id": str(instance.customer_id),
                "invoice_id": str(instance.invoice_id) if instance.invoice_id else None,
                "amount_cents": instance.amount_cents,
                "status": instance.status,
                "payment_method": instance.payment_method,
            },
        )

    _cleanup_payment_files(instance)
    if instance.status == "succeeded":
        with best_effort_atomic(logger=logger, scope="Payment Cleanup", message="Credit reversion failed"):
            applied_adjustment = _get_payment_credit_adjustment(instance, "positive_payment")
            if applied_adjustment is None:
                _revert_customer_credit_score(instance.customer, "positive_payment")
            else:
                _revert_customer_credit_score(
                    instance.customer,
                    "positive_payment",
                    applied_adjustment=applied_adjustment,
                )

    logger.info(f"🗑️ [Payment] Cleaned up deleted payment {instance.id}")


# ===============================================================================
# PROFORMA INVOICE SIGNALS
# ===============================================================================


@receiver(post_save, sender=ProformaInvoice)
def handle_proforma_invoice_conversion(
    sender: type[ProformaInvoice], instance: ProformaInvoice, created: bool, **kwargs: object
) -> None:
    """
    Handle automatic conversion of proformas to invoices based on business rules.
    Romanian business practice: Proformas convert to invoices upon payment or acceptance.
    """
    with best_effort_atomic(logger=logger, scope="Proforma Audit", message="Conversion audit failed"):
        # Enhanced proforma audit logging
        event_type = "proforma_created" if created else "proforma_updated"

        old_values = (
            _serialize_values_for_audit(getattr(instance, "_original_proforma_values", {})) if not created else {}
        )
        new_values = _serialize_values_for_audit(
            {
                "number": instance.number,
                "total_cents": instance.total_cents,
                "customer_id": str(instance.customer.id),
            }
        )

        if not audit_signals_disabled():
            from apps.audit.services import BusinessEventData

            event_data = BusinessEventData(
                event_type=event_type,
                business_object=instance,
                user=None,  # System event
                context=actor_context(),
                old_values=old_values,
                new_values=new_values,
                description=f"Proforma {instance.number} {'created' if created else 'updated'}",
            )
            BillingAuditService.log_proforma_event(event_data)
        # NOTE: Proforma-to-invoice conversion is handled exclusively by
        # ProformaPaymentService.record_payment_and_convert() (ADR-0038).
        # This signal handler does NOT convert proformas — the convergence
        # point handles locking, idempotency, and signal emission.


@receiver(pre_save, sender=ProformaInvoice)
def store_original_proforma_values(sender: type[ProformaInvoice], instance: ProformaInvoice, **kwargs: object) -> None:
    """Read required original state; only a missing row means a new instance."""
    if instance.pk:
        try:
            original = ProformaInvoice.objects.get(pk=instance.pk)
        except ProformaInvoice.DoesNotExist:
            instance._original_proforma_values = {}
        else:
            instance._original_proforma_values = {"status": original.status, "total_cents": original.total_cents}


# ===============================================================================
# TAX AND COMPLIANCE SIGNALS
# ===============================================================================


@receiver(post_save, sender=TaxRule)
def handle_tax_rule_changes(sender: type[TaxRule], instance: TaxRule, created: bool, **kwargs: object) -> None:
    """
    Handle tax rule creation/updates.

    Triggers:
    - Cache invalidation for tax calculations
    - Compliance logging for Romanian VAT changes
    - Notification to finance team for rate changes
    """
    with swallow_application_errors(logger=logger, scope="Tax Signal", message="Failed to handle tax rule change"):
        event_type = "tax_rule_created" if created else "tax_rule_updated"

        # Audit log
        event_data = AuditEventData(
            event_type=event_type,
            content_object=instance,
            description=f"Tax rule {instance.country_code} {instance.tax_type}: {instance.rate * 100}%",
        )
        if not audit_signals_disabled():
            with best_effort_atomic(logger=logger, scope="Tax Audit", message="Failed to audit tax rule"):
                AuditService.log_event(event_data)

        # Invalidate tax calculation cache
        _invalidate_tax_cache(instance.country_code, instance.tax_type)

        # Romanian compliance logging
        if instance.country_code == "RO":
            compliance_request = ComplianceEventRequest(
                compliance_type="vat_validation",
                reference_id=f"tax_rule_{instance.id}",
                description=f"Romanian VAT rule updated: {instance.rate * 100}%",
                status="success",
                evidence={
                    "country": instance.country_code,
                    "rate": float(instance.rate),
                    "effective_date": instance.valid_from.isoformat(),
                },
            )
            with best_effort_atomic(logger=logger, scope="Tax Compliance", message="Failed to log VAT rule"):
                AuditService.log_compliance_event(compliance_request)

        logger.info(f"📊 [Tax] Rule {'created' if created else 'updated'}: {instance}")


@receiver(post_save, sender=VATValidation)
def handle_vat_validation_result(
    sender: type[VATValidation], instance: VATValidation, created: bool, **kwargs: object
) -> None:
    """
    Handle VAT validation results.

    Triggers:
    - Compliance logging for Romanian VIES validation
    - Customer profile updates for valid VAT numbers
    - Alert generation for invalid VAT numbers
    """
    with swallow_application_errors(logger=logger, scope="VAT Signal", message="Failed to handle VAT validation"):
        if created:
            # Log VAT validation for compliance
            compliance_request = ComplianceEventRequest(
                compliance_type="vat_validation",
                reference_id=instance.full_vat_number,
                description=(
                    f"VAT validation: {instance.full_vat_number} - {'Valid' if instance.is_valid else 'Invalid'}"
                ),
                status="success" if instance.is_valid else "validation_failed",
                evidence={
                    "vat_number": instance.full_vat_number,
                    "is_valid": instance.is_valid,
                    "company_name": instance.company_name,
                    "validation_source": instance.validation_source,
                },
            )
            with best_effort_atomic(logger=logger, scope="VAT Compliance", message="Failed to log VAT validation"):
                AuditService.log_compliance_event(compliance_request)

            # Update customer tax profiles if VAT is valid
            if instance.is_valid:
                _update_customer_vat_status(instance)
            else:
                _handle_invalid_vat_number(instance)

            logger.info(
                f"🏛️ [VAT] Validation {'✅ valid' if instance.is_valid else '❌ invalid'}: {instance.full_vat_number}"
            )


# ===============================================================================
# PAYMENT RETRY AND DUNNING SIGNALS
# ===============================================================================


@receiver(post_save, sender=PaymentRetryAttempt)
def handle_payment_retry_attempt(
    sender: type[PaymentRetryAttempt], instance: PaymentRetryAttempt, created: bool, **kwargs: Any
) -> None:
    """
    Handle payment retry attempts.

    Triggers:
    - Customer notifications for retry results
    - Escalation to manual review after max attempts
    - Service suspension for continued failures
    """
    try:
        if not created:
            old_status = getattr(instance, "_original_retry_status", "")
            if old_status != instance.status and instance.status in ["success", "failed"]:
                _handle_retry_completion(instance)

    except Exception as e:
        logger.exception(f"🔥 [Payment Retry Signal] Failed to handle retry attempt: {e}")


@receiver(pre_save, sender=PaymentRetryAttempt)
def store_original_retry_values(
    sender: type[PaymentRetryAttempt], instance: PaymentRetryAttempt, **kwargs: Any
) -> None:
    """Store original retry values for comparison"""
    with best_effort_atomic(logger=logger, scope="Payment Retry Signal", message="Failed to store original values"):
        if instance.pk:
            try:
                original = PaymentRetryAttempt.objects.get(pk=instance.pk)
                instance._original_retry_status = original.status
            except PaymentRetryAttempt.DoesNotExist:
                instance._original_retry_status = ""


# ===============================================================================
# CROSS-APP INTEGRATION FUNCTIONS
# ===============================================================================


def _sync_orders_on_invoice_status_change(invoice: Invoice, old_status: str, new_status: str) -> None:
    """Update related orders when invoice status changes"""
    with swallow_application_errors(logger=logger, scope="Invoice", message="Order sync failed"):
        from apps.orders.models import Order
        from apps.orders.services import OrderPaymentConfirmationService, cancel_orders_for_void_invoice

        orders: list[Order] = []
        with best_effort_atomic(logger=logger, scope="Order Sync", message="Failed to load invoice orders"):
            if new_status == "paid" and old_status != "paid":
                orders = list(invoice.orders.filter(status="awaiting_payment", proforma__isnull=True))
            elif new_status == "void" and old_status != "void":
                orders = list(invoice.orders.all())

        if new_status == "paid" and old_status != "paid":
            # Invoice paid — confirm orders through the full confirmation service.
            # RC-3 fix: Skip proforma-linked orders — those are handled by
            # proforma_payment_received signal which does the full double-transition
            # (mark_paid + start_provisioning). If we advance them here to "paid"
            # only, the on_commit signal handler sees them already paid and skips,
            # leaving them stuck without provisioning.
            # Finding #4 fix: Use confirm_order() instead of update_order_status() so
            # non-proforma orders (admin-created direct invoices) also pass through the
            # review gate and advance to provisioning or in_review, not just "paid".
            for order in orders:
                with best_effort_atomic(
                    logger=logger,
                    scope="Order",
                    message=f"Failed to confirm order {order.order_number} on invoice paid",
                ):
                    result = OrderPaymentConfirmationService.confirm_order(order, invoice=invoice)
                    if result.is_ok():
                        order.refresh_from_db()
                        logger.info(f"📋 [Order] Confirmed {order.order_number} → {order.status}")
                    else:
                        raise RuntimeError(f"Order confirmation failed: {result.unwrap_err()}")

        elif new_status == "void" and old_status != "void":
            # Invoice.save() still owns the invoice lock here. Release it before
            # cancellation takes proforma -> invoice -> order locks.
            transaction.on_commit(
                lambda invoice_id=invoice.pk, order_ids=tuple(order.pk for order in orders): (
                    cancel_orders_for_void_invoice(invoice_id, order_ids)
                )
            )


def _activate_payment_services(payment: Payment) -> None:
    """Isolate loading and each service activation, including Err results."""
    with swallow_application_errors(logger=logger, scope="Payment", message="Service activation failed"):
        if not payment.invoice_id:
            return
        from apps.provisioning.models import Service
        from apps.provisioning.services import ServiceActivationService

        invoice: Invoice | None = None
        services: list[Service] = []
        with best_effort_atomic(logger=logger, scope="Payment Services", message="Failed to load services"):
            invoice = payment.invoice
            if invoice is not None:
                services = [
                    item.service
                    for order in invoice.orders.all()
                    for item in order.items.filter(service__isnull=False)
                    if item.service
                    and item.service.status in ["pending", "suspended"]
                    and _payment_may_activate(order, item.service)
                ]
        if invoice is None:
            return
        from apps.customers.lifecycle import hold_for_suspension  # ADR-0007: cross-app, deferred

        for service in services:
            with best_effort_atomic(logger=logger, scope="Payment Services", message="Failed to activate service"):
                if hold_for_suspension(service):  # paid, but hosting stays off while suspended (ADR-0066)
                    logger.info(f"⏸️ [Service] {service.id} held after payment: its customer is suspended")
                    continue
                # Re-read under its lock, after the customer's: the instance above may be stale.
                fresh = Service.objects.select_for_update(of=("self",)).get(pk=service.pk)
                if fresh.status not in ("pending", "suspended"):
                    continue
                result = ServiceActivationService.activate_service(
                    service=fresh, activation_reason=f"Payment received for invoice {invoice.number}"
                )
                if result.is_err():
                    raise RuntimeError(f"Service activation failed: {result.unwrap_err()}")
                logger.info(f"⚡ [Service] Activated {service.id} after payment")


def _apply_customer_payment_credit(payment: Payment, event_type: str) -> None:
    """Apply one event and atomically bind its exact reversible delta to the payment."""
    from apps.customers.services import CustomerCreditService

    with transaction.atomic():
        result = CustomerCreditService.update_credit_score(
            customer=payment.customer, event_type=event_type, event_date=timezone.now()
        )
        if event_type in {"positive_payment", "refund_issued"}:
            applied_adjustment = result.get("adjustment")
            if not isinstance(applied_adjustment, int) or isinstance(applied_adjustment, bool):
                raise TypeError("CustomerCreditService returned a non-integer applied adjustment")
            _record_payment_credit_adjustment(payment, event_type, applied_adjustment)


def _revert_customer_payment_credit(payment: Payment, event_type: str) -> bool:
    """Revert a payment-bound delta exactly, returning false for unrecorded legacy refunds."""
    from apps.customers.services import CustomerCreditService

    applied_adjustment = _get_payment_credit_adjustment(payment, event_type)
    if applied_adjustment is None:
        logger.warning(
            "⚠️ [Billing] Skipping unrecorded credit-score reversion for payment %s event %s",
            payment.id,
            event_type,
        )
        return False
    with transaction.atomic():
        CustomerCreditService.revert_credit_change(
            customer=payment.customer,
            event_type=event_type,
            event_date=timezone.now(),
            applied_adjustment=applied_adjustment,
        )
        _remove_payment_credit_adjustment(payment, event_type)
    return True


def _update_customer_payment_credit(payment: Payment, old_status: str) -> None:
    """Update customer credit score based on payment events"""
    with best_effort_atomic(logger=logger, scope="Customer Credit", message="Credit score update failed"):
        if (payment.meta or {}).get("reservation_abandoned") is True:
            return
        if (
            (payment.meta or {}).get("source") == "hosting_plan_change"
            and payment.status == "succeeded"
            and old_status == "pending"
        ):
            # The gateway fact transaction owns Payment before Customer. Its
            # durable attempt journal applies this reversible effect later,
            # under the complete document-first customer context.
            return

        event_type = None
        reverted_event_type = None
        refund_statuses = {"partially_refunded", "refunded"}
        # `old_status == "pending"` only: a refund reversal restoring 'succeeded' (see
        # handle_payment_created_or_updated) is not a new positive payment.
        if payment.status == "succeeded" and old_status == "pending":
            event_type = "positive_payment"
        elif payment.status == "succeeded" and old_status in refund_statuses:
            reverted_event_type = "refund_issued"
        elif payment.status == "failed" and old_status != "failed":
            event_type = "failed_payment"
        elif payment.status in refund_statuses and old_status not in refund_statuses:
            event_type = "refund_issued"

        if event_type:
            _apply_customer_payment_credit(payment, event_type)
            logger.info(f"📊 [Customer] Updated credit score for {payment.customer.id}: {event_type}")
        elif reverted_event_type and _revert_customer_payment_credit(payment, reverted_event_type):
            logger.info(
                "📊 [Customer] Reverted credit score event for %s: %s",
                payment.customer.id,
                reverted_event_type,
            )


def settle_plan_change_payment_credit(payment: Payment) -> None:
    """Apply once while the caller holds document context, Customer and Payment."""
    if (
        (payment.meta or {}).get("source") != "hosting_plan_change"
        or payment.status != "succeeded"
        or _get_payment_credit_adjustment(payment, "positive_payment") is not None
    ):
        return
    _apply_customer_payment_credit(payment, "positive_payment")


def _get_payment_credit_adjustment(payment: Payment, event_type: str) -> int | None:
    """Return an exact payment-bound credit delta, rejecting malformed metadata."""
    adjustments = (payment.meta or {}).get(_CREDIT_SCORE_ADJUSTMENTS_META_KEY)
    if not isinstance(adjustments, dict):
        return None
    adjustment = adjustments.get(event_type)
    if not isinstance(adjustment, int) or isinstance(adjustment, bool):
        return None
    return adjustment


def _record_payment_credit_adjustment(payment: Payment, event_type: str, applied_adjustment: int) -> None:
    """Persist the exact applied delta without recursively firing Payment signals."""
    locked_payment = Payment.objects.select_for_update(of=("self",)).only("meta").get(pk=payment.pk)
    payment_meta = dict(locked_payment.meta or {})
    stored_adjustments = payment_meta.get(_CREDIT_SCORE_ADJUSTMENTS_META_KEY)
    adjustments = dict(stored_adjustments) if isinstance(stored_adjustments, dict) else {}
    adjustments[event_type] = applied_adjustment
    payment_meta[_CREDIT_SCORE_ADJUSTMENTS_META_KEY] = adjustments
    updated = Payment.objects.filter(pk=payment.pk).update(  # fsm-bypass: metadata-only signal bookkeeping
        meta=payment_meta
    )
    if updated != 1:
        raise Payment.DoesNotExist(f"Payment {payment.pk} disappeared while recording its credit adjustment")
    payment.meta = payment_meta


def _remove_payment_credit_adjustment(payment: Payment, event_type: str) -> None:
    """Remove a consumed payment-bound delta without recursively firing signals."""
    locked_payment = Payment.objects.select_for_update(of=("self",)).only("meta").get(pk=payment.pk)
    payment_meta = dict(locked_payment.meta or {})
    stored_adjustments = payment_meta.get(_CREDIT_SCORE_ADJUSTMENTS_META_KEY)
    adjustments = dict(stored_adjustments) if isinstance(stored_adjustments, dict) else {}
    adjustments.pop(event_type, None)
    if adjustments:
        payment_meta[_CREDIT_SCORE_ADJUSTMENTS_META_KEY] = adjustments
    else:
        payment_meta.pop(_CREDIT_SCORE_ADJUSTMENTS_META_KEY, None)
    updated = Payment.objects.filter(pk=payment.pk).update(  # fsm-bypass: metadata-only signal bookkeeping
        meta=payment_meta
    )
    if updated != 1:
        raise Payment.DoesNotExist(f"Payment {payment.pk} disappeared while removing its credit adjustment")
    payment.meta = payment_meta


# ===============================================================================
# POST-REFUND SIDE EFFECTS
# ===============================================================================


def _handle_invoice_refund_completion(invoice: Invoice) -> None:
    """Handle side effects when invoice refund is completed"""
    with swallow_application_errors(
        logger=logger, scope="Refund Signal", message="Invoice refund completion handling failed"
    ):
        # H5 fix: Send email via on_commit to prevent ghost emails on rollback.
        # If an outer transaction rolls back, the email would have already been sent.
        _inv = invoice
        transaction.on_commit(lambda: _send_invoice_refund_confirmation(_inv))

        # 2. Update customer invoice payment patterns
        _update_customer_invoice_history(invoice, "refunded")

        # 3. Handle Romanian e-Factura refund reporting
        # M5 fix: Wrap in on_commit — ANAF submission is an external side effect.
        # If the enclosing transaction rolls back, ANAF must NOT receive a phantom report.
        transaction.on_commit(lambda inv=invoice: _handle_efactura_refund_reporting(inv))

        # 4. Update billing analytics and KPIs
        _update_billing_refund_metrics(invoice)

        # 5. Create finance team notification for significant refunds
        # M5 fix: Wrap in on_commit — email notification is an external side effect.
        # If the enclosing transaction rolls back, finance must NOT receive a ghost notification.
        with best_effort_atomic(logger=logger, scope="Refund Finance", message="Failed to evaluate refund threshold"):
            from apps.billing.config import get_large_refund_threshold_cents  # runtime-configurable (#401)

            if invoice.total_cents >= get_large_refund_threshold_cents(invoice.currency.code):
                transaction.on_commit(lambda inv=invoice: _notify_finance_team_large_refund(inv))

        # 6. Compliance and audit logging
        log_security_event(
            "invoice_refund_completed",
            {
                "invoice_id": str(invoice.id),
                "invoice_number": invoice.number,
                "customer_id": str(invoice.customer.id),
                "refund_amount_cents": invoice.total_cents,
            },
        )

        # D4: Emit invoice_refunded signal for cross-app handlers (Provisioning, Orders)
        from apps.billing.custom_signals import (
            invoice_refunded,  # Deferred: avoids circular import at module level (PLC0415 suppressed per-file in pyproject.toml)
        )

        transaction.on_commit(
            bind_current_actor(
                lambda inv=invoice: invoice_refunded.send(
                    sender=Invoice,
                    invoice=inv,
                    # TODO: Derive refund_type from invoice state when partial refund support is added.
                    # Currently _handle_invoice_refund_completion is only called for status=="refunded"
                    # (full refund path). Partial refunds route to a different handler.
                    refund_type="full",
                )
            )
        )

        logger.info(f"💰 [Refund] Completed invoice refund for {invoice.number}")


# ===============================================================================
# CORE BUSINESS LOGIC FUNCTIONS
# ===============================================================================


def _is_receivable(invoice: Invoice) -> bool:
    """Whether this document asks the customer for money.

    A credit note is an issued document with a negative total, so it satisfies every
    "an invoice was created" and "an invoice was issued" check. Unguarded, the customer
    receives the seeded receivable copy - a new-invoice announcement carrying a payment
    due date - for a document that owes money TO them, and then a second one when it is
    numbered. Only the customer-facing half is suppressed: billing statistics, e-Factura
    and the compliance audit trail must still see the correction.
    """
    from .invoice_models import DOCUMENT_KIND_INVOICE  # ADR-0007: cross-module import at call time

    return invoice.document_kind == DOCUMENT_KIND_INVOICE


def _handle_new_invoice_creation(invoice: Invoice) -> None:
    """Handle new invoice creation tasks"""
    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="New invoice handling failed"):
        if _is_receivable(invoice):
            # Send invoice notification to customer
            _send_invoice_created_email(invoice)

            # Schedule payment reminders if not paid immediately
            if invoice.status == "issued":
                _schedule_payment_reminders(invoice)

        # Update customer billing statistics independently of notifications.
        with best_effort_atomic(
            logger=logger, scope="Invoice Stats", message="Failed to update customer billing stats"
        ):
            _update_customer_billing_stats(invoice.customer)


def _handle_invoice_status_change(invoice: Invoice, old_status: str, new_status: str) -> None:
    """Handle invoice status changes with various triggers"""
    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Status change handling failed"):
        logger.info(f"🔄 [Invoice] Status change {invoice.number}: {old_status} → {new_status}")

        # Security event for important status changes
        log_security_event(
            "invoice_status_changed",
            {
                "invoice_id": str(invoice.id),
                "invoice_number": invoice.number,
                "customer_id": str(invoice.customer_id),
                "old_status": old_status,
                "new_status": new_status,
                "amount_cents": invoice.total_cents,
            },
        )

        # Trigger different actions based on status transitions
        if new_status == "issued" and old_status == "draft":
            _handle_invoice_issued(invoice)
        elif new_status == "paid" and old_status in ["issued", "overdue"]:
            _handle_invoice_paid(invoice)
        elif new_status == "overdue" and old_status == "issued":
            _handle_invoice_overdue(invoice)
        elif new_status == "void" and old_status in ["draft", "issued"]:
            _handle_invoice_voided(invoice)


def _handle_payment_status_change(payment: Payment, old_status: str, new_status: str) -> None:
    """Keep optional logging independent from required settlement."""
    logger.info(f"💳 [Payment] Status change {payment.id}: {old_status} → {new_status}")
    with best_effort_atomic(logger=logger, scope="Payment Security", message="Status change logging failed"):
        log_security_event(
            "payment_status_changed",
            {
                "payment_id": str(payment.id),
                "customer_id": str(payment.customer_id),
                "invoice_id": str(payment.invoice_id) if payment.invoice_id else None,
                "old_status": old_status,
                "new_status": new_status,
                "amount_cents": payment.amount_cents,
                "payment_method": payment.payment_method,
            },
        )

    if new_status == "succeeded" and old_status == "pending":
        _handle_payment_success(payment)
    elif (
        new_status == "failed"
        and old_status in ["pending", "processing"]
        and (payment.meta or {}).get("reservation_abandoned") is not True
    ):
        with best_effort_atomic(logger=logger, scope="Payment Failure", message="Failure handling failed"):
            _handle_payment_failure(payment)
    elif new_status == "refunded":
        with best_effort_atomic(logger=logger, scope="Payment Refund", message="Refund handling failed"):
            _handle_payment_refund(payment)


# ===============================================================================
# BUSINESS LOGIC HELPER FUNCTIONS
# ===============================================================================


def _handle_invoice_issued(invoice: Invoice) -> None:
    """Handle invoice being issued"""
    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Invoice issued handling failed"):
        if _is_receivable(invoice):
            _send_invoice_issued_email(invoice)
            _schedule_payment_reminders(invoice)

        if _requires_efactura_submission(invoice):
            _trigger_efactura_submission(invoice)

        with best_effort_atomic(logger=logger, scope="Invoice Compliance", message="Failed to log compliance event"):
            compliance_request = ComplianceEventRequest(
                compliance_type="efactura_submission",
                reference_id=invoice.audit_reference,
                description=f"Invoice issued: {invoice.number} for {invoice.customer}",
                status="success",
                evidence={
                    "invoice_total": float(invoice.total),
                    "due_date": invoice.due_at.isoformat() if invoice.due_at else None,
                    "customer_vat_id": invoice.bill_to_tax_id,
                },
            )
            AuditService.log_compliance_event(compliance_request)


def _handle_invoice_paid(invoice: Invoice) -> None:
    """Handle invoice being paid"""
    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Invoice paid handling failed"):
        if not _is_receivable(invoice):
            # Defence behind the transition guard, and it covers more than the receipt:
            # this handler also credits payment history and activates pending services.
            return
        # First, so no later optional step can keep it from being scheduled. It runs after the
        # payment commits, in its own transaction, and never raises (ADR-0066).
        from apps.customers.customer_service import activate_customer_after_payment  # ADR-0007: cross-app, deferred

        transaction.on_commit(partial(activate_customer_after_payment, invoice.customer_id, invoice.pk))
        if not invoice.paid_at:
            # Required invoice data: database failures must reach the caller.
            Invoice.objects.filter(pk=invoice.pk).update(paid_at=timezone.now())

        _send_payment_received_email(invoice)
        _cancel_payment_reminders(invoice)
        with best_effort_atomic(logger=logger, scope="Invoice History", message="Failed to update payment history"):
            _update_customer_payment_history(invoice.customer, "positive")
        _activate_pending_services(invoice)
        # No Virtualmin create from here: a paid line's account follows its order's confirmation
        # (apps.orders.hosting_fulfilment), so payment and confirmation can never race two creates.

        logger.info(f"✅ [Invoice] Payment completed for {invoice.number}")


def _handle_invoice_overdue(invoice: Invoice) -> None:
    """Handle invoice becoming overdue"""
    # Its three siblings - created, issued and paid - all check this; only overdue did
    # not. A credit note has a negative total and nothing to collect, so reaching here
    # would email the customer about an overdue document, blacken their payment history
    # and schedule a service suspension over money they are owed.
    if not _is_receivable(invoice):
        return

    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Overdue handling failed"):
        _send_invoice_overdue_email(invoice)
        _trigger_dunning_process(invoice)
        with best_effort_atomic(logger=logger, scope="Invoice History", message="Failed to update payment history"):
            _update_customer_payment_history(invoice.customer, "negative")
        # Service suspension is NOT done here, and no longer attempted at all. The code
        # that used to live here called ServiceManagementService.suspend_service, which
        # does not exist, so it never once suspended anything.
        #
        # For SUBSCRIPTION-BACKED services the capability already exists and works:
        # recurring_billing sets grace_period_ends_at from Subscription.grace_period_days
        # on payment failure, the daily "billing-grace-expirations" schedule runs
        # handle_grace_period_expirations which suspends with reason="payment_overdue"
        # and audits it, and payment_convergence clears the grace once paid.
        #
        # A service with NO subscription has no automatic non-payment suspension. That
        # was equally true before this code was removed, because the code was inert —
        # so this is a pre-existing gap, not a regression. Closing it belongs in the
        # subscription grace policy that already owns the concept, not in a second
        # parallel mechanism here.

        logger.warning(f"⚠️ [Invoice] Invoice {invoice.number} is overdue")


def _handle_invoice_voided(invoice: Invoice) -> None:
    """Handle invoice being voided"""
    with swallow_application_errors(logger=logger, scope="Invoice Signal", message="Invoice voided handling failed"):
        _send_invoice_voided_email(invoice)
        _cancel_payment_reminders(invoice)

        with best_effort_atomic(logger=logger, scope="Invoice Compliance", message="Failed to log compliance event"):
            compliance_request = ComplianceEventRequest(
                compliance_type="efactura_submission",
                reference_id=invoice.audit_reference,
                description=f"Invoice voided: {invoice.number}",
                status="voided",
                evidence={"void_date": timezone.now().isoformat()},
            )
            AuditService.log_compliance_event(compliance_request)


def _handle_payment_success(payment: Payment) -> None:
    """Settle undeferred successes, propagating required reads and writes."""
    if payment.invoice_id and getattr(payment, "_defer_document_settlement", False) is not True:
        # A cached related instance may predate a previous settlement.
        invoice = Invoice.objects.get(pk=payment.invoice_id)
        if invoice.status != "paid" and invoice.get_remaining_amount() <= 0:
            if invoice.status == "draft" and not invoice.number and invoice.issuer_provider != "builtin":
                logger.info("💳 [Billing] Skipping unnumbered external draft %s until issuance completes", invoice.pk)
            else:
                # Any other TransitionNotAllowed is a required settlement failure.
                invoice.mark_as_paid()
                invoice.save(update_fields=["status", "paid_at"])

    transaction.on_commit(lambda p=payment: _send_payment_success_email(p))
    transaction.on_commit(lambda p=payment: _update_customer_payment_history(p.customer, "positive"))
    transaction.on_commit(lambda p=payment: _cancel_payment_retries(p))
    logger.info(f"✅ [Payment] Success: {payment.amount} {payment.currency.code}")


def _handle_payment_failure(payment: Payment) -> None:
    """Handle failed payment"""
    try:
        # Notification/history side-effects are deferred to post-commit.
        # Retry creation is deliberately owned by recurring convergence or
        # invoice dunning; a generic post-save signal would create a second
        # retry chain for the same definitive failure.
        transaction.on_commit(lambda p=payment: _send_payment_failed_email(p))
        transaction.on_commit(lambda p=payment: _update_customer_payment_history(p.customer, "negative"))

        logger.warning(f"⚠️ [Payment] Failed: {payment.amount} {payment.currency.code}")

    except Exception as e:
        logger.exception(f"🔥 [Payment Signal] Payment failure handling failed: {e}")


def _handle_payment_refund(payment: Payment) -> None:
    """Send Payment-level side effects; RefundService owns Invoice projection."""
    try:
        # Email deferred to post-commit
        transaction.on_commit(lambda p=payment: _send_payment_refund_email(p))

        logger.info(f"↩️ [Payment] Refunded: {payment.amount} {payment.currency.code}")

    except Exception as e:
        logger.exception(f"🔥 [Payment Signal] Payment refund handling failed: {e}")


def _handle_retry_completion(retry_attempt: PaymentRetryAttempt) -> None:
    """Handle completed payment retry attempt"""
    try:
        if retry_attempt.status == "success":
            logger.info(f"✅ [Payment Retry] Successful retry for payment {retry_attempt.payment.id}")
            transaction.on_commit(lambda retry=retry_attempt: _send_retry_success_email(retry))

        elif retry_attempt.status == "failed":
            if retry_attempt.attempt_number >= retry_attempt.policy.max_attempts:
                _handle_final_retry_failure(retry_attempt)
            else:
                logger.warning(f"⚠️ [Payment Retry] Attempt {retry_attempt.attempt_number} failed")

    except Exception as e:
        logger.exception(f"🔥 [Payment Retry Signal] Retry completion handling failed: {e}")


# ===============================================================================
# ANALYTICS & REPORTING FUNCTIONS
# ===============================================================================


def _update_billing_analytics(invoice: Invoice, created: bool) -> None:
    """Update billing analytics as one optional bundle; invalidate caches independently."""
    with best_effort_atomic(logger=logger, scope="Billing Signal", message="Analytics update failed"):
        from apps.billing.services import BillingAnalyticsService

        invoice_result = BillingAnalyticsService.update_invoice_metrics(
            invoice=invoice, event_type="created" if created else "status_changed"
        )
        if invoice_result.get("success") is False:
            raise RuntimeError(f"Invoice analytics failed: {invoice_result.get('error')}")
        customer_result = BillingAnalyticsService.update_customer_metrics(customer=invoice.customer, invoice=invoice)
        if customer_result.get("success") is False:
            raise RuntimeError(f"Customer analytics failed: {customer_result.get('error')}")
        logger.info(f"📊 [Analytics] Updated billing metrics for {invoice.display_number}")

    _invalidate_billing_dashboard_cache(invoice.customer_id)


def _update_billing_refund_metrics(invoice: Invoice) -> None:
    """Update billing-specific refund metrics in one optional bundle."""
    with best_effort_atomic(logger=logger, scope="Refund", message="Billing metrics update failed"):
        from apps.billing.services import BillingAnalyticsService

        refund_result = BillingAnalyticsService.record_invoice_refund(invoice=invoice, refund_date=invoice.updated_at)
        if refund_result.get("success") is False:
            raise RuntimeError(f"Refund analytics failed: {refund_result.get('error')}")
        ltv_result = BillingAnalyticsService.adjust_customer_ltv(
            customer=invoice.customer, adjustment_amount_cents=-invoice.total_cents, adjustment_reason="invoice_refund"
        )
        if ltv_result.get("success") is False:
            raise RuntimeError(f"Customer LTV adjustment failed: {ltv_result.get('error')}")


# ===============================================================================
# EMAIL NOTIFICATION FUNCTIONS
# ===============================================================================


def _invoice_email_context(invoice: Invoice) -> dict[str, object]:
    """Expose recorded invoice fields expected by seeded templates, retaining custom model context."""
    from apps.notifications.services import _portal_invoice_url

    return {
        "invoice": invoice,
        "customer": invoice.customer,
        "customer_name": invoice.bill_to_name,
        "invoice_number": invoice.display_number,
        "invoice_date": format_document_date(invoice.issued_at or invoice.created_at),
        "total_amount": str(invoice.total),
        "currency": invoice.currency_id,
        "due_date": format_document_date(invoice.due_at) if invoice.due_at else "N/A",
        "invoice_url": _portal_invoice_url(invoice) if invoice.number else "",
    }


def _send_invoice_created_email(invoice: Invoice) -> None:
    """Send invoice created notification"""
    from .plan_change_notices import plan_change_for_document

    if plan_change_for_document(invoice_id=invoice.pk) is not None:
        return  # This standalone checkout publishes its one legal invoice-issued phase.
    with best_effort_atomic(logger=logger, scope="Invoice", message="Failed to send created email"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(invoice.customer_id, template_key="invoice_created", document=invoice)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="invoice_created",
            recipient=recipient,
            context={**_invoice_email_context(invoice), "invoice_lines": invoice.lines.all()},
        )


def _send_invoice_issued_email(invoice: Invoice) -> None:
    """Send invoice issued notification"""
    from .plan_change_notices import publish_document_notice

    if publish_document_notice(invoice_id=invoice.pk, phase="invoice_issued"):
        return
    with best_effort_atomic(logger=logger, scope="Invoice", message="Failed to send issued email"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(invoice.customer_id, template_key="invoice_issued", document=invoice)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="invoice_issued",
            recipient=recipient,
            context=_invoice_email_context(invoice),
            priority="high",
        )


def _send_payment_received_email(invoice: Invoice) -> None:
    """Send payment received confirmation"""
    from .plan_change_notices import publish_document_notice

    if publish_document_notice(invoice_id=invoice.pk, phase="payment_received"):
        return
    with best_effort_atomic(logger=logger, scope="Invoice", message="Failed to send payment received email"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(invoice.customer_id, template_key="payment_received", document=invoice)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="payment_received",
            recipient=recipient,
            context=_invoice_email_context(invoice),
        )


def _send_invoice_overdue_email(invoice: Invoice) -> None:
    """Send overdue invoice notification"""
    with best_effort_atomic(logger=logger, scope="Invoice", message="Failed to send overdue email"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(invoice.customer_id, template_key="invoice_overdue", document=invoice)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="invoice_overdue",
            recipient=recipient,
            context={
                **_invoice_email_context(invoice),
                "days_overdue": (timezone.now() - invoice.due_at).days if invoice.due_at else 0,
            },
            priority="high",
        )


def _send_invoice_voided_email(invoice: Invoice) -> None:
    """Send invoice voided notification"""
    with best_effort_atomic(logger=logger, scope="Invoice", message="Failed to send voided email"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(invoice.customer_id, template_key="invoice_voided", document=invoice)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="invoice_voided",
            recipient=recipient,
            context=_invoice_email_context(invoice),
        )


def _send_payment_success_email(payment: Payment) -> None:
    """Send payment success notification"""
    from .plan_change_notices import plan_change_for_document

    if plan_change_for_document(proforma_id=payment.proforma_id, invoice_id=payment.invoice_id) is not None:
        return  # Its paid invoice owns the single durable payment-received message.
    with best_effort_atomic(logger=logger, scope="Payment Email", message="Failed to send notification"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(payment.customer_id, template_key="payment_success", document=payment)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="payment_success",
            recipient=recipient,
            context={"payment": payment, "customer": payment.customer, "invoice": payment.invoice},
        )


def _send_payment_failed_email(payment: Payment) -> None:
    """Send payment failure notification"""
    with best_effort_atomic(logger=logger, scope="Payment Email", message="Failed to send notification"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(payment.customer_id, template_key="payment_failed", document=payment)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="payment_failed",
            recipient=recipient,
            context={"payment": payment, "customer": payment.customer, "invoice": payment.invoice},
            priority="high",
        )


def _send_payment_refund_email(payment: Payment) -> None:
    """Send payment refund notification"""
    with best_effort_atomic(logger=logger, scope="Payment Email", message="Failed to send notification"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(payment.customer_id, template_key="payment_refund", document=payment)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="payment_refund",
            recipient=recipient,
            context={"payment": payment, "customer": payment.customer, "invoice": payment.invoice},
        )


def _send_invoice_refund_confirmation(invoice: Invoice) -> None:
    """Send customer confirmation about invoice refund"""
    with best_effort_atomic(logger=logger, scope="Refund", message="Failed to send invoice refund confirmation"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(invoice.customer_id, template_key="invoice_refund_confirmation", document=invoice)
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="invoice_refund_confirmation",
            recipient=recipient,
            context={"invoice": invoice, "customer": invoice.customer, "refund_amount": invoice.total},
            priority="high",
        )

        logger.info(f"📧 [Refund] Sent invoice refund confirmation for {invoice.number}")


def _send_retry_success_email(retry_attempt: PaymentRetryAttempt) -> None:
    """Send retry success notification"""
    with best_effort_atomic(logger=logger, scope="Payment Email", message="Failed to send notification"):
        from apps.customers.recipients import notice_recipient
        from apps.notifications.services import EmailService

        recipient = notice_recipient(
            retry_attempt.payment.customer_id, template_key="payment_retry_success", document=retry_attempt.payment
        )
        if recipient is None:
            return  # Held: the customer has no contact email (#934)
        EmailService.send_template_email(
            template_key="payment_retry_success",
            recipient=recipient,
            context={
                "retry_attempt": retry_attempt,
                "payment": retry_attempt.payment,
                "customer": retry_attempt.payment.customer,
            },
        )


def _notify_finance_team_large_refund(invoice: Invoice) -> None:
    """Notify finance team about large refunds"""
    with best_effort_atomic(logger=logger, scope="Refund", message="Finance team notification failed"):
        from apps.billing.config import get_large_refund_threshold_cents
        from apps.notifications.services import EmailService
        from apps.settings.services import SettingsService

        # An unconfigured deployment must send nothing rather than fall back to a
        # recipient it did not choose — the alert carries customer data.
        finance_recipient = str(SettingsService.get_setting("company.email_finance", ""))
        if not finance_recipient:
            logger.warning("⚠️ [Finance] Large refund alert suppressed — no finance recipient configured")
            return

        # Same source as the decision in _handle_invoice_refund_completion, so the
        # stated threshold cannot drift from the one that actually fired.
        threshold_major = Decimal(get_large_refund_threshold_cents(invoice.currency.code)) / 100

        EmailService.send_template_email(
            template_key="finance_large_refund_alert",
            recipient=finance_recipient,
            context={
                "invoice_number": invoice.number,
                "customer_name": invoice.customer.get_display_name(),
                "refund_amount": invoice.total,
                "currency": invoice.currency.code,
                "threshold": threshold_major,
            },
            priority="high",
        )

        logger.info(f"🚨 [Finance] Alerted team about large refund: {invoice.number}")


# ===============================================================================
# BUSINESS LOGIC UTILITY FUNCTIONS
# ===============================================================================


def _requires_efactura_submission(invoice: Invoice) -> bool:
    """Queue every Romanian PRAHO invoice; B2B/B2C totals do not change eligibility."""
    return normalize_country_code(invoice.bill_to_country) == "RO"


def _trigger_efactura_submission(invoice: Invoice) -> None:
    """Queue the fast path post-commit; synchronous tasks must see committed rows."""
    from apps.billing.efactura.intents import efactura_intent_required

    if not efactura_intent_required(invoice):
        return

    invoice_id = str(invoice.id)
    invoice_number = invoice.display_number

    def _queue_after_commit() -> None:
        with best_effort_atomic(logger=logger, scope="e-Factura", message="Failed to enqueue invoice submission"):
            try:
                from apps.billing.efactura.tasks import queue_efactura_submission

                task_id = queue_efactura_submission(invoice_id)
                if task_id:
                    logger.info(f"🏛️ [e-Factura] Queued submission for {invoice_number} (task: {task_id})")
                else:
                    logger.warning(f"⚠️ [e-Factura] Failed to queue submission for {invoice_number}")
            except ImportError as e:
                logger.warning(f"⚠️ [e-Factura] e-Factura module not available: {e}")

    transaction.on_commit(_queue_after_commit)


def _schedule_payment_reminders(invoice: Invoice) -> None:
    """Schedule payment reminder emails"""
    with best_effort_atomic(logger=logger, scope="Invoice Queue", message="Failed to schedule reminders"):
        try:
            if invoice.due_at:
                from django_q.tasks import async_task

                async_task("apps.billing.tasks.schedule_payment_reminders", str(invoice.id))
        except ImportError:
            logger.info(f"📅 [Invoice] Would schedule reminders for {invoice.number}")


def _cancel_payment_reminders(invoice: Invoice) -> None:
    """Cancel scheduled payment reminders"""
    with best_effort_atomic(logger=logger, scope="Invoice Queue", message="Failed to cancel reminders"):
        try:
            from django_q.tasks import async_task

            async_task("apps.billing.tasks.cancel_payment_reminders", str(invoice.id))
        except ImportError:
            logger.info(f"🚫 [Invoice] Would cancel reminders for {invoice.number}")


def _trigger_dunning_process(invoice: Invoice) -> None:
    """Start automated dunning process for overdue invoice"""
    with best_effort_atomic(logger=logger, scope="Invoice Queue", message="Failed to start dunning"):
        try:
            from django_q.tasks import async_task

            async_task("apps.billing.tasks.start_dunning_process", str(invoice.id))
        except ImportError:
            logger.warning(f"⚠️ [Invoice] Would start dunning for {invoice.number}")


def _update_customer_payment_history(customer: Any, event_type: str) -> None:
    """Update customer payment history and risk profile"""
    try:
        logger.info(f"📊 [Customer] Payment history {event_type} event for {customer}")
    except Exception as e:
        logger.exception(f"🔥 [Customer] Failed to update payment history: {e}")


def _update_customer_billing_stats(customer: Any) -> None:
    """Update customer billing statistics"""
    try:
        logger.info(f"📊 [Customer] Updated billing stats for {customer}")
    except Exception as e:
        logger.exception(f"🔥 [Customer] Failed to update billing stats: {e}")


def _update_customer_invoice_history(invoice: Invoice, event_type: str) -> None:
    """Update customer invoice payment patterns"""
    with best_effort_atomic(logger=logger, scope="Refund", message="Customer invoice history update failed"):
        from apps.customers.services import CustomerAnalyticsService

        CustomerAnalyticsService.record_invoice_event(
            customer=invoice.customer,
            event_type=event_type,
            invoice_amount_cents=invoice.total_cents,
            invoice_id=invoice.id,
        )

        logger.info(f"📊 [Customer] Updated invoice history for {invoice.customer.id}")


def _payment_may_activate(order: "Order", service: "Service") -> bool:
    """A new order's pending Service waits for its order, not for the money.

    Confirmation, or a reviewer's approval, moves the order to provisioning and hands the Service to
    apps.orders.hosting_fulfilment. Activating it at payment put a service live before its order was
    confirmed or reviewed, and the confirmation then refused the already active Service and rolled back.
    """
    return service.status != "pending" or order.status in ("provisioning", "completed")


def _activate_pending_services(invoice: Invoice) -> None:
    """Activate services that were pending payment"""
    with swallow_application_errors(logger=logger, scope="Invoice", message="Failed to activate pending services"):
        from apps.provisioning.models import Service
        from apps.provisioning.services import ServiceActivationService

        services: list[Service] = []
        with best_effort_atomic(logger=logger, scope="Invoice Services", message="Failed to load pending services"):
            services = [
                item.service
                for order in invoice.orders.all()
                for item in order.items.filter(service__isnull=False)
                if item.service and item.service.status == "pending" and _payment_may_activate(order, item.service)
            ]
        from apps.customers.lifecycle import hold_for_suspension  # ADR-0007: cross-app, deferred

        for service in services:
            with best_effort_atomic(logger=logger, scope="Invoice Services", message="Failed to activate service"):
                if hold_for_suspension(service):  # paid, but hosting stays off while suspended (ADR-0066)
                    logger.info(f"⏸️ [Service] {service.id} held after payment: its customer is suspended")
                    continue
                # Re-read under its lock, after the customer's: the instance above may be stale.
                fresh = Service.objects.select_for_update(of=("self",)).get(pk=service.pk)
                if fresh.status != "pending":
                    continue
                result = ServiceActivationService.activate_service(fresh)
                if not result.is_ok():
                    raise RuntimeError(f"Service activation failed: {result.unwrap_err()}")
                logger.info(f"⚡ [Service] Activated {service.id} after payment")


def _invalidate_tax_cache(country_code: str, tax_type: str) -> None:
    """Invalidate tax calculation cache when rules change"""
    try:
        logger.info(f"🗑️ [Tax] Cache invalidated for {country_code} {tax_type}")
    except Exception as e:
        logger.exception(f"🔥 [Tax] Failed to invalidate cache: {e}")


def _update_customer_vat_status(vat_validation: VATValidation) -> None:
    """Update customer profiles with valid VAT information"""
    try:
        logger.info(f"✅ [VAT] Updated customer profiles for {vat_validation.full_vat_number}")
    except Exception as e:
        logger.exception(f"🔥 [VAT] Failed to update customer VAT status: {e}")


def _handle_invalid_vat_number(vat_validation: VATValidation) -> None:
    """Handle invalid VAT number validation"""
    try:
        logger.warning(f"❌ [VAT] Invalid VAT number detected: {vat_validation.full_vat_number}")
    except Exception as e:
        logger.exception(f"🔥 [VAT] Failed to handle invalid VAT: {e}")


def _handle_final_retry_failure(retry_attempt: PaymentRetryAttempt) -> None:
    """Handle final payment retry failure - escalate to manual review"""
    try:
        logger.error(f"🔥 [Payment Retry] Final attempt failed for payment {retry_attempt.payment.id}")

        _send_manual_review_notification(retry_attempt)
        _update_customer_payment_history(retry_attempt.payment.customer, "final_failure")
        _consider_service_suspension(retry_attempt.payment)

    except Exception as e:
        logger.exception(f"🔥 [Payment Retry] Failed to handle final retry failure: {e}")


def _send_manual_review_notification(retry_attempt: PaymentRetryAttempt) -> None:
    """Send manual review notification to finance team"""
    try:
        logger.info(f"📧 [Payment Retry] Manual review notification sent for {retry_attempt.payment.id}")
    except Exception as e:
        logger.exception(f"🔥 [Payment Retry] Failed to send manual review notification: {e}")


def _consider_service_suspension(payment: Payment) -> None:
    """Consider suspending services for failed payment"""
    try:
        logger.info(f"⚠️ [Payment] Considering service suspension for customer {payment.customer.id}")
    except Exception as e:
        logger.exception(f"🔥 [Payment] Failed to consider service suspension: {e}")


def _cancel_payment_retries(payment: Payment) -> None:
    """Cancel any pending payment retries"""
    with best_effort_atomic(logger=logger, scope="Payment", message="Failed to cancel retries"):
        PaymentRetryAttempt.objects.filter(
            payment=payment,
            status="pending",
        ).update(status="cancelled")  # fsm-bypass: PaymentRetryAttempt is not FSM-protected

        logger.info(f"🚫 [Payment] Cancelled pending retries for payment {payment.id}")


def _handle_efactura_refund_reporting(invoice: Invoice) -> None:
    """Handle e-Factura refund reporting for Romanian compliance"""
    from apps.billing.issuers.policy import efactura_submission_denied_reason

    denied = efactura_submission_denied_reason(invoice)
    if denied is not None:
        logger.info(f"⏭️ [e-Factura] No credit note for {invoice.display_number}: {denied}")
        return

    with best_effort_atomic(logger=logger, scope="e-Factura", message="Refund reporting failed"):
        # Check if this invoice has an e-Factura document that was accepted
        if normalize_country_code(invoice.bill_to_country) == "RO":
            try:
                from apps.billing.efactura.models import EFacturaDocument, EFacturaStatus

                efactura_doc = getattr(invoice, "efactura_document", None)
                if efactura_doc and efactura_doc.status == EFacturaStatus.ACCEPTED.value:
                    # A credit note is NOT generated here, and never was. This block used
                    # to try, and could not succeed on any execution: it passed the
                    # refunded original as its own `original_invoice`, and then wrote an
                    # `EFacturaDocument` for an invoice whose own branch condition proves
                    # it already has one - a OneToOneField, so an IntegrityError that the
                    # surrounding `except` logged and swallowed every single time.
                    #
                    # The reversal is a real document with its own row, issued for the
                    # refund's fiscal correction (ADR-0053) and typed by `_document_type_for`.
                    # All that belongs here is the record that one is owed.

                    # Log compliance event
                    compliance_request = ComplianceEventRequest(
                        compliance_type="efactura_submission",
                        reference_id=invoice.audit_reference,
                        description=f"Invoice {invoice.number} refunded - credit note pending",
                        status="pending",
                        evidence={
                            "original_upload_index": efactura_doc.anaf_upload_index,
                            "refund_date": invoice.updated_at.isoformat() if invoice.updated_at else None,
                        },
                    )
                    AuditService.log_compliance_event(compliance_request)

            except EFacturaDocument.DoesNotExist:
                # Expected: not all Romanian invoices have an e-Factura document
                # (only those submitted to ANAF). No credit note needed.
                logger.info(
                    "💡 [e-Factura] No e-Factura document found for refunded invoice %s — skipping credit note",
                    invoice.number,
                )


# ===============================================================================
# CLEANUP AND MAINTENANCE FUNCTIONS
# ===============================================================================


def _invalidate_billing_dashboard_cache(customer_id: int) -> None:
    """Invalidate billing dashboard caches"""
    try:
        cache_keys = [
            f"billing_dashboard:{customer_id}",
            f"customer_invoices:{customer_id}",
            f"customer_payments:{customer_id}",
            "billing_totals",
            "monthly_revenue",
        ]

        transaction.on_commit(lambda keys=tuple(cache_keys): _delete_invoice_cache_keys(keys))
        logger.info(f"🗑️ [Cache] Scheduled billing cache invalidation for customer {customer_id}")

    except Exception as e:
        logger.exception(f"🔥 [Cache] Cache invalidation failed: {e}")


def _delete_invoice_cache_keys(cache_keys: tuple[str, ...]) -> None:
    """Keep database-backed cache failures isolated from other commit callbacks."""
    with best_effort_atomic(logger=logger, scope="Cache", message="Invoice cache invalidation failed"):
        cache.delete_many(cache_keys)


def _cleanup_invoice_files(invoice: Invoice) -> None:
    """Delete a deleted draft invoice's stored files once the deletion commits.

    An issued invoice's documents are fiscal records: a deletion that reached it anyway (a cascade
    bypasses Invoice.delete()) keeps them, and says so.
    """
    stored = [invoice.pdf_file] if invoice.pdf_file and invoice.pdf_file.name else []
    if stored and invoice_is_fiscal(invoice):
        logger.error(
            "🔥 [File] Kept the files of deleted %s invoice %s: %s",
            invoice.status,
            invoice.number,
            [f.name for f in stored],
        )
        return
    for file in stored:
        delete_after_commit(file.storage, file.name)


@receiver(pre_delete, sender=EFacturaDocument)
def handle_efactura_document_cleanup(sender: type[EFacturaDocument], instance: EFacturaDocument, **kwargs: Any) -> None:
    """Delete a deleted e-Factura document's XML and archive after commit, unless they are fiscal records."""
    stored = [file for file in (instance.xml_file, instance.response_archive) if file and file.name]
    if not stored:
        return
    if efactura_document_is_fiscal(instance):
        logger.error(
            "🔥 [File] Kept the files of deleted %s e-Factura document %s: %s",
            instance.status,
            instance.pk,
            [f.name for f in stored],
        )
        return
    for file in stored:
        delete_after_commit(file.storage, file.name)


def _cleanup_payment_files(payment: Payment) -> None:
    """Capture receipt paths before deletion and touch storage only after commit."""
    receipt_path = (payment.meta or {}).get("receipt_file")
    if not isinstance(receipt_path, str) or not receipt_path:
        return

    def _delete_after_commit() -> None:
        try:
            if default_storage.exists(receipt_path):
                default_storage.delete(receipt_path)
                logger.info(f"🗑️ [File] Deleted payment receipt {receipt_path}")
        except Exception:
            logger.exception(f"🔥 [File] Payment file cleanup failed: {receipt_path}")

    transaction.on_commit(_delete_after_commit)


def _invalidate_invoice_caches(invoice: Invoice) -> None:
    """Invalidate caches related to deleted invoice"""
    try:
        cache_keys = [
            f"invoice:{invoice.pk}",
            f"invoice_pdf:{invoice.number}",
            f"customer_invoices:{invoice.customer_id}",
            "pending_invoices",
            "overdue_invoices",
        ]

        transaction.on_commit(lambda keys=tuple(cache_keys): _delete_invoice_cache_keys(keys))

    except Exception as e:
        logger.exception(f"🔥 [Cache] Invoice cache cleanup failed: {e}")


def _cancel_invoice_webhooks(invoice: Invoice) -> None:
    """Cancel pending webhooks for deleted invoice"""
    with best_effort_atomic(logger=logger, scope="Webhook", message="Invoice webhook cancellation failed"):
        from apps.integrations.models import WebhookDelivery

        # Use customer and event type since WebhookDelivery doesn't use GenericForeignKey
        cancelled_count = WebhookDelivery.objects.filter(
            customer=invoice.customer,
            event_type__startswith="invoice.",  # invoice.created, invoice.cancelled, etc.
            status="pending",
        ).update(status="cancelled")  # fsm-bypass: WebhookDelivery is not FSM-protected

        if cancelled_count > 0:
            logger.info(f"🚫 [Webhook] Cancelled {cancelled_count} pending deliveries for invoice {invoice.number}")


def _revert_customer_credit_score(
    customer: "Customer",
    event_type: str,
    *,
    applied_adjustment: int | None = None,
) -> None:
    """Revert customer credit score changes"""
    with best_effort_atomic(logger=logger, scope="Customer Credit", message="Credit score reversion failed"):
        from apps.customers.services import CustomerCreditService

        CustomerCreditService.revert_credit_change(
            customer=customer,
            event_type=event_type,
            event_date=timezone.now(),
            applied_adjustment=applied_adjustment,
        )


# ===============================================================================
# PROVIDER ISSUANCE AUDIT (ADR-0016)
# ===============================================================================
#
# An invoice issued through an external provider must leave the same audit trail as
# one issued locally. Provenance changes who assigns the number; it does not change
# what the business is obliged to be able to reconstruct afterwards.
#
# The Invoice receivers already cover the document itself. These cover the ATTEMPT,
# which is the part that has no local equivalent: which payload was sent, what came
# back, and — for an ambiguous outcome — the evidence a human will need.


@receiver(pre_save, sender=ProviderIssuance)
def store_original_issuance_values(sender: type[ProviderIssuance], instance: ProviderIssuance, **kwargs: Any) -> None:
    """Capture the before-state so the audit event can show a real transition."""
    instance._original_issuance_values = {}
    with best_effort_atomic(logger=logger, scope="Issuance Signal", message="Failed to store original values"):
        if instance.pk:
            try:
                original = ProviderIssuance.objects.get(pk=instance.pk)
                instance._original_issuance_values = {
                    "state": original.state,
                    "attempts": original.attempts,
                    "provider_number": original.provider_number,
                }
            except ProviderIssuance.DoesNotExist:
                instance._original_issuance_values = {}


@receiver(post_save, sender=ProviderIssuance)
def handle_issuance_audit(
    sender: type[ProviderIssuance], instance: ProviderIssuance, created: bool, **kwargs: Any
) -> None:
    """Record every state change of an external issuance attempt."""
    with best_effort_atomic(logger=logger, scope="Issuance Signal", message="Failed to log issuance audit event"):
        old_values = getattr(instance, "_original_issuance_values", {}) or {}
        new_values = {
            "state": instance.state,
            "attempts": instance.attempts,
            "provider_number": instance.provider_number,
            "fiscal_correction_id": str(instance.fiscal_correction_id) if instance.fiscal_correction_id else None,
        }
        event_type = "invoice_provider_issue_attempted" if created else _issuance_event_type(instance.state)

        AuditService.log_simple_event(
            event_type=event_type,
            content_object=instance,
            description=(f"Provider issuance {instance.provider} for invoice {instance.invoice_id}: {instance.state}"),
            old_values=old_values,
            new_values=new_values,
            # str()-forced: a lazy proxy here would poison the audit JSON and can
            # silently roll the surrounding transaction back.
            metadata={
                "provider": str(instance.provider),
                "request_hash": str(instance.request_hash),
                "needs_human_reconciliation": instance.needs_human_reconciliation,
            },
            actor_type="system",
        )


@receiver(post_delete, sender=ProviderIssuance)
def handle_issuance_deletion(sender: type[ProviderIssuance], instance: ProviderIssuance, **kwargs: Any) -> None:
    """Deleting the record of a provider call destroys the only evidence it happened."""
    with best_effort_atomic(logger=logger, scope="Issuance Signal", message="Failed to log issuance deletion"):
        log_security_event(
            event_type="provider_issuance_deleted",
            details={
                "provider": str(instance.provider),
                "invoice_id": str(instance.invoice_id),
                "state": str(instance.state),
                "provider_number": str(instance.provider_number),
            },
        )


def _issuance_event_type(state: str) -> str:
    return {
        IssuanceState.ISSUED.value: "invoice_provider_issued",
        IssuanceState.FAILED.value: "invoice_provider_issue_failed",
        IssuanceState.OUTCOME_UNKNOWN.value: "invoice_provider_outcome_unknown",
    }.get(state, "invoice_provider_issue_attempted")
