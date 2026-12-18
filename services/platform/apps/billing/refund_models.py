"""
Refund models for PRAHO Platform
Comprehensive refund tracking with Romanian compliance and audit trails.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable
from decimal import Decimal
from typing import Any, ClassVar

from django.core.validators import MinValueValidator
from django.db import models
from django.db.models.functions import Coalesce
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_fsm import ConcurrentTransitionMixin, FSMField, transition

from .currency_models import Currency
from .validators import validate_financial_amount, validate_financial_json, validate_financial_text_field

logger = logging.getLogger(__name__)

# ===============================================================================
# REFUND MODELS
# ===============================================================================


class Refund(ConcurrentTransitionMixin, models.Model):
    """
    Comprehensive refund tracking model.
    Supports both order and invoice refunds with audit trails and Romanian compliance.
    """

    STATUS_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("pending", _("Pending")),
        ("processing", _("Processing")),
        ("approved", _("Approved")),
        ("completed", _("Completed")),
        ("rejected", _("Rejected")),
        ("failed", _("Failed")),
        ("cancelled", _("Cancelled")),
    )

    TYPE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("full", _("Full Refund")),
        ("partial", _("Partial Refund")),
    )

    REASON_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("customer_request", _("Customer Request")),
        ("error_correction", _("Error Correction")),
        ("dispute", _("Dispute")),
        ("service_failure", _("Service Failure")),
        ("duplicate_payment", _("Duplicate Payment")),
        ("fraud", _("Fraud")),
        ("cancellation", _("Cancellation")),
        ("downgrade", _("Downgrade")),
        ("administrative", _("Administrative")),
        # Added to match the vocabulary the refund forms have always offered. Django does
        # not validate choices on objects.create(), so eight of the eleven selectable
        # reasons had been persisting as invalid values in silence.
        ("quality_issue", _("Quality Issue")),
        ("technical_issue", _("Technical Issue")),
        ("billing_error", _("Billing Error")),
        ("policy_violation", _("Policy Violation")),
        ("unsatisfied_service", _("Unsatisfied Service")),
        ("other", _("Other")),
    )

    # Primary key
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Core relationships - either order OR invoice (not both)
    customer = models.ForeignKey("customers.Customer", on_delete=models.RESTRICT, related_name="refunds")
    order = models.ForeignKey("orders.Order", on_delete=models.RESTRICT, null=True, blank=True, related_name="refunds")
    invoice = models.ForeignKey(
        "billing.Invoice", on_delete=models.RESTRICT, null=True, blank=True, related_name="refunds"
    )
    payment = models.ForeignKey(
        "billing.Payment", on_delete=models.SET_NULL, null=True, blank=True, related_name="refunds"
    )

    # Refund details
    status = FSMField(max_length=20, choices=STATUS_CHOICES, default="pending", protected=True)
    refund_type = models.CharField(max_length=20, choices=TYPE_CHOICES, default="full")
    reason = models.CharField(max_length=50, choices=REASON_CHOICES, default="customer_request")

    # Financial amounts
    amount_cents = models.BigIntegerField(validators=[MinValueValidator(1)])
    currency = models.ForeignKey(Currency, on_delete=models.PROTECT)
    original_amount_cents = models.BigIntegerField(help_text=_("Original transaction amount for reference"))

    # External references
    gateway_refund_id = models.CharField(max_length=255, blank=True, help_text=_("Payment gateway refund ID"))
    reference_number = models.CharField(max_length=100, unique=True, help_text=_("Unique refund reference number"))

    # Descriptive fields
    reason_description = models.TextField(blank=True, help_text=_("Detailed reason for refund"))
    internal_notes = models.TextField(blank=True, help_text=_("Internal notes not visible to customer"))

    # Processing details
    processed_at = models.DateTimeField(null=True, blank=True, help_text=_("When refund was actually processed"))
    gateway_processed_at = models.DateTimeField(null=True, blank=True, help_text=_("When gateway confirmed processing"))

    # Metadata and audit
    metadata = models.JSONField(default=dict, blank=True, help_text=_("Additional refund metadata"))

    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Audit fields
    created_by = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, related_name="created_refunds")
    approved_by = models.ForeignKey(
        "users.User", on_delete=models.SET_NULL, null=True, blank=True, related_name="approved_refunds"
    )
    processed_by = models.ForeignKey(
        "users.User", on_delete=models.SET_NULL, null=True, blank=True, related_name="processed_refunds"
    )

    class Meta:
        db_table = "billing_refunds"
        verbose_name = _("Refund")
        verbose_name_plural = _("Refunds")
        indexes = (
            models.Index(fields=["customer", "-created_at"]),
            models.Index(fields=["status", "-created_at"]),
            models.Index(fields=["refund_type"]),
            models.Index(fields=["reason"]),
            models.Index(fields=["gateway_refund_id"]),
            models.Index(fields=["reference_number"]),
            models.Index(fields=["order"]),
            models.Index(fields=["invoice"]),
            models.Index(fields=["payment"]),
        )
        constraints: ClassVar[list[models.BaseConstraint]] = [
            # Ensure either order OR invoice is specified, not both
            models.CheckConstraint(
                condition=(
                    (models.Q(order__isnull=False) & models.Q(invoice__isnull=True))
                    | (models.Q(order__isnull=True) & models.Q(invoice__isnull=False))
                ),
                name="refund_order_or_invoice_not_both",
            ),
            # Ensure refund amount is positive
            models.CheckConstraint(condition=models.Q(amount_cents__gt=0), name="refund_amount_positive"),
            models.CheckConstraint(
                condition=models.Q(
                    status__in=[
                        "pending",
                        "processing",
                        "approved",
                        "completed",
                        "rejected",
                        "failed",
                        "cancelled",
                    ]
                ),
                name="refund_status_valid_values",
            ),
            models.UniqueConstraint(
                fields=["gateway_refund_id"],
                condition=~models.Q(gateway_refund_id=""),
                name="uniq_refund_gateway_id_present",
            ),
        ]

    def __str__(self) -> str:
        entity = f"Order {self.order.id}" if self.order else f"Invoice {self.invoice.id if self.invoice else 'None'}"
        return f"Refund {self.reference_number} - {entity} - {self.amount} {self.currency.code}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        # Auto-generate reference number if not provided
        if not self.reference_number:
            self.reference_number = f"REF-{timezone.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:8].upper()}"

        # Set processed_at when status changes to completed
        if self.status == "completed" and not self.processed_at:
            self.processed_at = timezone.now()

        super().save(*args, **kwargs)

    def clean(self) -> None:
        """Validate refund data"""
        super().clean()

        # Validate financial amounts
        validate_financial_amount(self.amount_cents, "Refund amount")
        validate_financial_amount(self.original_amount_cents, "Original amount")

        # Validate text fields
        validate_financial_text_field(self.reason_description, "Reason description")
        validate_financial_text_field(self.internal_notes, "Internal notes")
        validate_financial_text_field(self.reference_number, "Reference number", 100)

        # Validate metadata
        validate_financial_json(self.metadata, "Refund metadata")

    def refresh_from_db(
        self,
        using: str | None = None,
        fields: Any = None,
        from_queryset: Any = None,
    ) -> None:
        """Override to allow refresh_from_db to work with FSMField(protected=True).

        django-fsm protected fields block setattr via the descriptor. Temporarily
        removing the protected field from __dict__ lets Django's setattr path bypass
        the descriptor guard and populate the field from the database.
        """
        fsm_fields = ["status"]
        if fields is not None:
            fields_set = set(fields)
            fsm_fields = [f for f in fsm_fields if f in fields_set]
        saved = {f: self.__dict__.pop(f) for f in fsm_fields if f in self.__dict__}
        try:
            super().refresh_from_db(using=using, fields=fields, from_queryset=from_queryset)
        except Exception:
            self.__dict__.update(saved)
            raise

    # =========================================================================
    # FSM TRANSITION METHODS
    # =========================================================================

    @transition(field=status, source="pending", target="processing")
    def start_processing(self) -> None:
        """Move refund into processing."""

    @transition(field=status, source=["pending", "processing", "approved"], target="cancelled")
    def cancel(self) -> None:
        """Cancel the refund request."""

    @transition(field=status, source="processing", target="approved")
    def approve(self) -> None:
        """Approve the refund."""

    @transition(field=status, source="processing", target="rejected")
    def reject(self) -> None:
        """Reject the refund."""

    @transition(field=status, source=["processing", "approved"], target="failed")
    def mark_failed(self) -> None:
        """Mark refund processing as failed."""

    @transition(field=status, source="approved", target="completed")
    def complete(self) -> None:
        """Mark refund as completed."""

    @transition(field=status, source="failed", target="pending")
    def retry(self) -> None:
        """Retry a failed refund."""

    @property
    def amount(self) -> Decimal:
        """Refund amount as Decimal"""
        return Decimal(self.amount_cents) / 100

    @property
    def original_amount(self) -> Decimal:
        """Original amount as Decimal"""
        return Decimal(self.original_amount_cents) / 100

    @property
    def is_partial(self) -> bool:
        """Check if this is a partial refund"""
        return self.refund_type == "partial"

    @property
    def is_full(self) -> bool:
        """Check if this is a full refund"""
        return self.refund_type == "full"

    @property
    def entity_type(self) -> str:
        """Get the type of entity being refunded"""
        return "order" if self.order else "invoice"

    @property
    def entity_id(self) -> str:
        """Get the ID of the entity being refunded"""
        return str(self.order.id) if self.order else str(self.invoice.id if self.invoice else 0)

    def get_entity(self) -> Any:
        """Get the actual entity being refunded"""
        return self.order if self.order else self.invoice


# THE rule for which invoice a refund belongs to. A refund names its document in one of three
# ways, and each path writes a different one:
#
# * `invoice` - a direct invoice refund;
# * `payment.invoice` - the payment that settled the invoice;
# * `order.invoice` - an order refund. The `refund_order_or_invoice_not_both` constraint leaves
#   its own `invoice` NULL by schema, and its payment may name only the proforma, so this link is
#   often the ONLY one that finds it.
#
# A refund belongs to exactly ONE invoice, the first of those that is set. Reading only the first
# link counted an order-path full refund as no refund at all; ORing all three counted a refund
# whose links disagree (payment of A, order of B - gateway convergence can produce that) against
# both invoices, returning the same money twice. Every reader of "refunds of this invoice" - the
# balances, the projection, the storno eligibility, the reports and the fiscal obligation - goes
# through here, so they always agree on where a refund belongs.
_RESOLUTION_ORDER = ("invoice_id", "payment__invoice_id", "order__invoice_id")


def resolved_invoice_expression() -> Coalesce:
    """The one invoice a refund belongs to, as an expression to `annotate(resolved_invoice_id=...)`."""
    return Coalesce(*_RESOLUTION_ORDER)


def refunds_for_invoices(invoices: Any) -> models.QuerySet[Refund]:
    """Refunds belonging to any of `invoices` (a queryset of invoices, or their ids), all statuses.

    Selected through an id subquery, so a `Sum()` over the result counts each refund once however
    the joins behind the resolution grow.
    """
    invoice_ids = invoices.values("pk") if isinstance(invoices, models.QuerySet) else list(invoices)
    matching = (
        Refund.objects.annotate(resolved_invoice_id=resolved_invoice_expression())
        .filter(resolved_invoice_id__in=invoice_ids)
        .values("id")
    )
    return Refund.objects.filter(id__in=matching)


def refunds_for_invoice(invoice: Any) -> models.QuerySet[Refund]:
    """Refunds belonging to `invoice` under the shared resolution rule (all statuses)."""
    matching = (
        Refund.objects.annotate(resolved_invoice_id=resolved_invoice_expression())
        .filter(resolved_invoice_id=invoice.pk)
        .values("id")
    )
    return Refund.objects.filter(id__in=matching)


def refunded_cents_for_invoice(invoice: Any, *, statuses: Iterable[str] = ("completed",)) -> int:
    """Cents refunded against `invoice` under the shared resolution rule, each refund counted once."""
    total = (
        refunds_for_invoice(invoice)
        .filter(status__in=list(statuses))
        .aggregate(total=models.Sum("amount_cents", default=0))["total"]
    )
    return int(total)


COLLECTED_PAYMENT_STATUSES = ("succeeded", "partially_refunded", "refunded")
# Invoice states that are only ever reached after the invoice was collected in full.
FULLY_COLLECTED_INVOICE_STATES = frozenset({"paid", "partially_refunded", "refunded"})


def collected_cents_for_invoice(invoice: Any, *, as_of: Any = None) -> int:
    """Cents collected for `invoice`, each payment counted against one invoice only.

    Two tiers, mirroring the refund rule. A payment belongs to its own invoice first. A payment
    with no invoice of its own (an order paid against its proforma) belongs to the invoice its
    refunds resolve to, which is the only link the ledger records between them. Refunded
    payments still count: the money was collected, and the refunds say what went back.

    Without `as_of`, a payment counts by its current status (succeeded, partially refunded or
    refunded). With `as_of`, it counts by what was true then, whatever has happened since:

    * a payment with a success time counts if it succeeded at or before `as_of`, even if it is now
      disputed or failed - it was held at that moment;
    * a row older than `succeeded_at` has none. It counts only if its current status is a collected
      one and it was received by `as_of`. A disputed or failed row without a success time is never
      counted, because nothing shows it ever succeeded.
    """
    from .payment_models import Payment  # noqa: PLC0415  # Avoid a model import cycle

    unlinked_payment_ids = refunds_for_invoice(invoice).filter(payment__isnull=False).values("payment_id")
    payments = Payment.objects.filter(
        models.Q(invoice=invoice) | models.Q(invoice__isnull=True, id__in=unlinked_payment_ids)
    )
    if as_of is None:
        payments = payments.filter(status__in=COLLECTED_PAYMENT_STATUSES)
    else:
        payments = payments.filter(
            models.Q(succeeded_at__isnull=False, succeeded_at__lte=as_of)
            | models.Q(succeeded_at__isnull=True, status__in=COLLECTED_PAYMENT_STATUSES, received_at__lte=as_of)
        )
    total = payments.aggregate(total=models.Sum("amount_cents", default=0))["total"]
    return int(total)


def net_collected_cents_for_invoice(invoice: Any) -> int:
    """What is still held against `invoice` after its completed refunds.

    THE one definition, read by the outstanding balance (`Invoice.get_remaining_amount`), the
    refund projection and the storno eligibility check, so they cannot disagree.

    For an invoice in a state only full collection reaches (paid, partially_refunded, refunded),
    collected is floored at the invoice total: a ledger that cannot show every payment - a legacy
    row, a payment linked only by metadata - must not make a partial refund look like a full one,
    or a paid invoice look unpaid. The floor never lowers what the ledger does show, so an
    overpayment still counts in full. Any other invoice is measured by its ledger alone.
    """
    collected = collected_cents_for_invoice(invoice)
    if invoice.status in FULLY_COLLECTED_INVOICE_STATES:
        collected = max(collected, int(invoice.total_cents))
    return collected - refunded_cents_for_invoice(invoice)


def resolved_invoice_id_of(refund: Refund) -> int | None:
    """The one invoice `refund` belongs to: the same precedence as `resolved_invoice_expression`.

    Walked from the refund rather than through the annotation, so callers holding an instance
    need no query against the invoice table. Links that disagree are resolved by precedence and
    logged: the money and the fiscal obligation must land on the same document, and someone has
    to know the ledger linked one refund to two.
    """
    from apps.orders.models import Order  # noqa: PLC0415  # ADR-0007 cross-app import

    from .payment_models import Payment  # noqa: PLC0415  # Avoid a model import cycle

    via_payment = (
        Payment.objects.filter(pk=refund.payment_id).values_list("invoice_id", flat=True).first()
        if refund.payment_id is not None
        else None
    )
    via_order = (
        Order.objects.filter(pk=refund.order_id).values_list("invoice_id", flat=True).first()
        if refund.order_id is not None
        else None
    )
    links = [link for link in (refund.invoice_id, via_payment, via_order) if link is not None]
    if not links:
        return None
    if len(set(links)) > 1:
        logger.warning(
            f"⚠️ [Refund] Refund {refund.pk} is linked to invoices {links} (own, payment, order); "
            f"it belongs to invoice {links[0]} by precedence."
        )
    return links[0]


class RefundNote(models.Model):
    """
    Notes and comments on refunds for audit trail and communication.
    Supports both internal notes and customer-visible comments.
    """

    NOTE_TYPES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("internal", _("Internal Note")),
        ("customer", _("Customer Communication")),
        ("gateway", _("Gateway Response")),
        ("system", _("System Generated")),
    )

    # Primary key
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Relationships
    refund = models.ForeignKey(Refund, on_delete=models.CASCADE, related_name="notes")

    # Note details
    note_type = models.CharField(max_length=20, choices=NOTE_TYPES, default="internal")
    title = models.CharField(max_length=200, blank=True, help_text=_("Optional note title"))
    content = models.TextField(help_text=_("Note content"))

    # Visibility
    is_customer_visible = models.BooleanField(default=False, help_text=_("Whether customer can see this note"))

    # Metadata
    metadata = models.JSONField(default=dict, blank=True, help_text=_("Additional note metadata"))

    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)

    # Audit
    created_by = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, related_name="refund_notes")

    class Meta:
        db_table = "billing_refund_notes"
        verbose_name = _("Refund Note")
        verbose_name_plural = _("Refund Notes")
        indexes = (
            models.Index(fields=["refund", "-created_at"]),
            models.Index(fields=["note_type", "-created_at"]),
            models.Index(fields=["is_customer_visible", "-created_at"]),
        )
        ordering = ("-created_at",)

    def __str__(self) -> str:
        # Romanian wall clock, not the stored UTC one — this string surfaces in the admin,
        # logs and audit trails, where a UTC time read as local is misleading (#286).
        created_local = timezone.localtime(self.created_at, timezone.get_default_timezone())
        return f"Note on {self.refund.reference_number} - {self.note_type} - {created_local.strftime('%Y-%m-%d %H:%M')}"

    def clean(self) -> None:
        """Validate note data"""
        super().clean()

        # Validate text fields
        validate_financial_text_field(self.title, "Note title", 200)
        validate_financial_text_field(self.content, "Note content")

        # Validate metadata
        validate_financial_json(self.metadata, "Note metadata")


class RefundStatusHistory(models.Model):
    """
    Track status changes for refunds for complete audit trail.
    Critical for Romanian compliance and dispute resolution.
    """

    # Primary key
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Relationships
    refund = models.ForeignKey(Refund, on_delete=models.CASCADE, related_name="status_history")

    # Status change details
    previous_status = models.CharField(max_length=20, choices=Refund.STATUS_CHOICES, blank=True, default="")
    new_status = models.CharField(max_length=20, choices=Refund.STATUS_CHOICES)
    change_reason = models.TextField(blank=True, help_text=_("Reason for status change"))

    # Metadata
    metadata = models.JSONField(default=dict, blank=True, help_text=_("Additional status change metadata"))

    # Timestamps
    changed_at = models.DateTimeField(auto_now_add=True)

    # Audit
    changed_by = models.ForeignKey(
        "users.User", on_delete=models.SET_NULL, null=True, related_name="refund_status_changes"
    )

    class Meta:
        db_table = "billing_refund_status_history"
        verbose_name = _("Refund Status History")
        verbose_name_plural = _("Refund Status Histories")
        indexes = (
            models.Index(fields=["refund", "-changed_at"]),
            models.Index(fields=["new_status", "-changed_at"]),
        )
        ordering = ("-changed_at",)

    def __str__(self) -> str:
        change = (
            f"{self.previous_status} → {self.new_status}" if self.previous_status else f"Initial → {self.new_status}"
        )
        return f"{self.refund.reference_number}: {change}"

    def clean(self) -> None:
        """Validate status history data"""
        super().clean()

        # Validate text fields
        validate_financial_text_field(self.change_reason, "Change reason")

        # Validate metadata
        validate_financial_json(self.metadata, "Status change metadata")
