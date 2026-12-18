"""
Subscription models for PRAHO Platform
Comprehensive recurring billing with subscription lifecycle management.

Supports:
- Multiple billing cycles (monthly, quarterly, yearly, custom)
- Trial periods with automatic conversion
- Price grandfathering for existing customers
- Dunning and grace periods
- Usage-based billing integration
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta
from decimal import ROUND_UP, Decimal
from typing import TYPE_CHECKING, Any, ClassVar

from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models, transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_fsm import ConcurrentTransitionMixin, FSMField, transition

if TYPE_CHECKING:
    pass

from apps.settings.services import SettingsService

from .currency_models import Currency
from .validators import log_security_event, validate_financial_amount

logger = logging.getLogger(__name__)

# ===============================================================================
# CONSTANTS
# ===============================================================================

# Billing cycle days
BILLING_CYCLE_DAYS = {
    "monthly": 30,
    "quarterly": 90,
    "semi_annual": 180,
    "yearly": 365,
}

# Grace period before suspension (days) — module-level fallback for model field default
_DEFAULT_GRACE_PERIOD_DAYS = 7
DEFAULT_GRACE_PERIOD_DAYS = _DEFAULT_GRACE_PERIOD_DAYS


def get_subscription_grace_period_days() -> int:
    """Get grace period days from SettingsService (runtime)."""
    try:
        return max(
            0, SettingsService.get_integer_setting("billing.subscription_grace_period_days", _DEFAULT_GRACE_PERIOD_DAYS)
        )
    except Exception:
        return _DEFAULT_GRACE_PERIOD_DAYS


# ===============================================================================
# SUBSCRIPTION MODEL
# ===============================================================================


class Subscription(ConcurrentTransitionMixin, models.Model):
    """
    Core subscription model for recurring billing.

    Manages the complete subscription lifecycle:
    - Trialing → Active → Past Due → Cancelled/Expired

    Supports grandfathered pricing and PRAHO-owned renewal collection.
    """

    STATUS_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("trialing", _("Trialing")),
        ("active", _("Active")),
        ("past_due", _("Past Due")),
        ("paused", _("Paused")),
        ("cancelled", _("Cancelled")),
        ("expired", _("Expired")),
        ("pending", _("Pending Activation")),
    )

    BILLING_CYCLE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("monthly", _("Monthly")),
        ("quarterly", _("Quarterly")),
        ("semi_annual", _("Semi-Annual")),
        ("yearly", _("Yearly")),
        ("custom", _("Custom")),
    )

    CANCELLATION_REASON_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("customer_request", _("Customer Request")),
        ("non_payment", _("Non-Payment")),
        ("fraud", _("Fraud")),
        ("service_issue", _("Service Issue")),
        ("upgrade", _("Upgrade to Different Plan")),
        ("downgrade", _("Downgrade to Different Plan")),
        ("business_closed", _("Business Closed")),
        ("competitor", _("Switched to Competitor")),
        ("other", _("Other")),
    )

    # Primary key
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Core relationships
    customer = models.ForeignKey(
        "customers.Customer",
        on_delete=models.PROTECT,
        related_name="subscriptions",
        help_text=_("Customer who owns this subscription"),
    )
    product = models.ForeignKey(
        "products.Product",
        on_delete=models.PROTECT,
        related_name="subscriptions",
        help_text=_("Product/plan being subscribed to"),
    )
    service = models.OneToOneField(
        "provisioning.Service",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="subscription",
        help_text=_("Independently cancellable service whose recurring billing PRAHO owns"),
    )

    # Subscription identification
    subscription_number = models.CharField(
        max_length=50,
        unique=True,
        help_text=_("Unique subscription identifier (e.g., SUB-000001)"),
    )

    # Status — protected FSMField; use lifecycle methods to transition.
    status = FSMField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="pending",
        protected=True,
        db_index=True,
    )

    # Billing configuration
    billing_cycle = models.CharField(
        max_length=20,
        choices=BILLING_CYCLE_CHOICES,
        default="monthly",
    )
    custom_cycle_days = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1), MaxValueValidator(730)],
        help_text=_("Custom billing cycle in days (only if billing_cycle='custom')"),
    )

    # Currency and pricing
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        help_text=_("Currency for this subscription"),
    )

    # Regular price (from product, may differ if grandfathered)
    unit_price_cents = models.BigIntegerField(
        validators=[MinValueValidator(0)],
        help_text=_("Current billing amount per cycle in cents"),
    )

    # Grandfathered/locked price (if different from current product price)
    locked_price_cents = models.BigIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(0)],
        help_text=_("Grandfathered price if customer is on legacy pricing"),
    )
    locked_price_reason = models.CharField(
        max_length=200,
        blank=True,
        help_text=_("Reason for locked pricing (e.g., 'Early adopter discount')"),
    )
    locked_price_expires_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When grandfathered pricing expires (null = never)"),
    )

    # Quantity (for per-seat or quantity-based billing)
    quantity = models.PositiveIntegerField(
        default=1,
        validators=[MinValueValidator(1)],
        help_text=_("Number of units (e.g., seats, domains, GB)"),
    )

    # Billing period tracking
    current_period_start = models.DateTimeField(
        help_text=_("Start of current billing period"),
    )
    current_period_end = models.DateTimeField(
        help_text=_("End of current billing period"),
    )
    next_billing_date = models.DateTimeField(
        db_index=True,
        help_text=_("Date when next invoice will be generated"),
    )
    billing_anchor_day = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1), MaxValueValidator(31)],
        help_text=_("Original calendar day used when advancing month-based periods"),
    )
    next_proforma_at = models.DateTimeField(null=True, blank=True, db_index=True)
    next_charge_at = models.DateTimeField(null=True, blank=True, db_index=True)
    effective_terms_cycle = models.ForeignKey(
        "billing.BillingCycle",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="effective_subscriptions",
    )
    effective_terms_at = models.DateTimeField(null=True, blank=True)

    # Trial configuration
    trial_start = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When trial period started"),
    )
    trial_end = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When trial period ends"),
    )
    trial_converted = models.BooleanField(
        default=False,
        help_text=_("Whether trial has converted to paid subscription"),
    )

    # Lifecycle dates
    started_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When subscription became active"),
    )
    cancelled_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When subscription was cancelled"),
    )
    cancel_at_period_end = models.BooleanField(
        default=False,
        help_text=_("If true, cancel at end of current period instead of immediately"),
    )
    cancellation_reason = models.CharField(
        max_length=50,
        choices=CANCELLATION_REASON_CHOICES,
        blank=True,
    )
    cancellation_feedback = models.TextField(
        blank=True,
        help_text=_("Customer feedback on cancellation"),
    )
    paused_at = models.DateTimeField(
        null=True,
        blank=True,
    )
    resume_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("Scheduled date to resume paused subscription"),
    )
    ended_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When subscription actually ended"),
    )

    # Payment tracking
    last_payment_currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="last_paid_subscriptions",
    )
    last_payment = models.ForeignKey(
        "billing.Payment",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="last_paid_subscriptions",
    )
    saved_payment_method = models.ForeignKey(
        "customers.CustomerPaymentMethod",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="subscriptions",
    )
    payment_authorization = models.ForeignKey(
        "billing.RecurringPaymentAuthorization",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="subscriptions",
    )
    auto_payment_enabled = models.BooleanField(
        default=False,
        help_text=_("Collect this subscription automatically under its active customer mandate"),
    )
    last_payment_date = models.DateTimeField(
        null=True,
        blank=True,
    )
    last_payment_amount_cents = models.BigIntegerField(
        null=True,
        blank=True,
    )
    failed_payment_count = models.PositiveIntegerField(
        default=0,
        help_text=_("Consecutive failed payment attempts"),
    )

    # Grace period and dunning
    grace_period_days = models.PositiveIntegerField(
        default=get_subscription_grace_period_days,
        help_text=_("Days of grace after payment failure before suspension"),
    )
    grace_period_ends_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When grace period expires (set on payment failure)"),
    )

    # External references
    external_reference = models.CharField(
        max_length=255,
        blank=True,
        help_text=_("External system reference if applicable"),
    )

    # Metadata
    meta = models.JSONField(
        default=dict,
        blank=True,
        help_text=_("Additional subscription metadata"),
    )
    notes = models.TextField(
        blank=True,
        help_text=_("Internal notes about this subscription"),
    )

    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        "users.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_subscriptions",
    )

    class Meta:
        db_table = "billing_subscriptions"
        verbose_name = _("Subscription")
        verbose_name_plural = _("Subscriptions")
        ordering = ("-created_at",)
        indexes = (
            models.Index(fields=["customer", "status"]),
            models.Index(fields=["status", "next_billing_date"]),
            models.Index(fields=["product", "status"]),
            models.Index(
                fields=["status", "next_billing_date"],
                condition=Q(status="active"),
                name="idx_active_billing_date",
            ),
        )
        constraints: ClassVar[list] = [
            models.CheckConstraint(
                condition=Q(unit_price_cents__gte=0),
                name="subscription_price_non_negative",
            ),
            models.CheckConstraint(
                condition=Q(quantity__gte=1),
                name="subscription_quantity_positive",
            ),
            models.CheckConstraint(
                condition=Q(status__in=["trialing", "active", "past_due", "paused", "cancelled", "expired", "pending"]),
                name="subscription_status_valid_values",
            ),
            models.CheckConstraint(
                condition=(
                    Q(auto_payment_enabled=False)
                    | (Q(saved_payment_method__isnull=False) & Q(payment_authorization__isnull=False))
                ),
                name="subscription_auto_payment_has_mandate",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.subscription_number} - {self.customer} ({self.status})"

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Generate subscription number if not set."""
        if not self.subscription_number:
            self.subscription_number = self._generate_subscription_number()

        self.clean()
        super().save(*args, **kwargs)

    def clean(self) -> None:
        """Validate subscription data."""
        super().clean()

        # Validate custom cycle
        if self.billing_cycle == "custom" and not self.custom_cycle_days:
            raise ValidationError(_("Custom billing cycle requires custom_cycle_days to be set"))

        # Validate price
        validate_financial_amount(self.unit_price_cents, "Unit price")
        if self.locked_price_cents:
            validate_financial_amount(self.locked_price_cents, "Locked price")

        # Validate period dates
        if (
            self.current_period_end
            and self.current_period_start
            and self.current_period_end <= self.current_period_start
        ):
            raise ValidationError(_("Period end must be after period start"))

        if self.saved_payment_method_id:
            saved_payment_method = self.saved_payment_method
            if saved_payment_method is None or saved_payment_method.customer_id != self.customer_id:
                raise ValidationError({"saved_payment_method": _("Saved payment method must belong to the customer.")})

        if self.payment_authorization_id:
            authorization = self.payment_authorization
            if authorization is None or authorization.customer_id != self.customer_id:
                raise ValidationError(
                    {"payment_authorization": _("Recurring payment authorization must belong to the customer.")}
                )
            if self.saved_payment_method_id and authorization.payment_method_id != self.saved_payment_method_id:
                raise ValidationError(
                    {"payment_authorization": _("Authorization must cover the selected saved payment method.")}
                )
        if self.auto_payment_enabled and (not self.saved_payment_method_id or not self.payment_authorization_id):
            raise ValidationError(
                _("Automatic payment requires both a saved payment method and recurring-payment authorization.")
            )

    def _generate_subscription_number(self) -> str:
        """Generate unique subscription number."""
        from .numbering_service import InvoiceNumberingService  # noqa: PLC0415

        return InvoiceNumberingService.get_next_number(scope="subscription")

    # =========================================================================
    # PRICE PROPERTIES
    # =========================================================================

    @property
    def effective_price_cents(self) -> int:
        """Get the effective price (locked if grandfathered, otherwise regular)."""
        if self.locked_price_cents is not None:
            # Check if lock has expired
            if self.locked_price_expires_at and timezone.now() > self.locked_price_expires_at:
                return self.unit_price_cents
            return self.locked_price_cents
        return self.unit_price_cents

    @property
    def effective_price(self) -> Decimal:
        """Get effective price as Decimal."""
        return Decimal(self.effective_price_cents) / 100

    @property
    def total_price_cents(self) -> int:
        """Get total price including quantity."""
        return self.effective_price_cents * self.quantity

    @property
    def total_price(self) -> Decimal:
        """Get total price as Decimal."""
        return Decimal(self.total_price_cents) / 100

    @property
    def is_grandfathered(self) -> bool:
        """Check if subscription has grandfathered pricing."""
        if self.locked_price_cents is None:
            return False
        return not (self.locked_price_expires_at and timezone.now() > self.locked_price_expires_at)

    # =========================================================================
    # STATUS PROPERTIES
    # =========================================================================

    @property
    def is_active(self) -> bool:
        """Check if subscription is currently active."""
        return self.status in ("active", "trialing")

    @property
    def is_trialing(self) -> bool:
        """Check if subscription is in trial period."""
        if self.status != "trialing":
            return False
        if not self.trial_end:
            return False
        return timezone.now() < self.trial_end

    @property
    def is_past_due(self) -> bool:
        """Check if subscription has past due payments."""
        return self.status == "past_due"

    @property
    def is_cancelled(self) -> bool:
        """Check if subscription is cancelled."""
        return self.status == "cancelled"

    @property
    def will_cancel_at_period_end(self) -> bool:
        """Check if subscription will cancel at end of period."""
        return self.cancel_at_period_end and not self.is_cancelled

    @property
    def days_until_renewal(self) -> int:
        """Calculate days until next billing date."""
        if not self.next_billing_date:
            return 0
        delta = self.next_billing_date - timezone.now()
        return max(0, delta.days)

    @property
    def cycle_days(self) -> int:
        """Get billing cycle length in days."""
        if self.billing_cycle == "custom":
            return self.custom_cycle_days or 30
        return BILLING_CYCLE_DAYS.get(self.billing_cycle, 30)

    # =========================================================================
    # FSM TRANSITION METHODS (private — called by public lifecycle methods)
    # =========================================================================

    @transition(field=status, source="pending", target="active")
    def _activate_now(self) -> None:
        """FSM: pending → active."""

    @transition(field=status, source="trialing", target="active")
    def _convert_trial_now(self) -> None:
        """FSM: trialing → active (trial conversion)."""

    @transition(field=status, source="pending", target="trialing")
    def _start_trial_now(self) -> None:
        """FSM: pending → trialing."""

    @transition(
        field=status,
        source=["pending", "trialing", "active", "past_due", "paused"],
        target="cancelled",
    )
    def _cancel_now(self) -> None:
        """FSM: any active state → cancelled (immediate cancellation)."""

    @transition(field=status, source=["active", "past_due"], target="paused")
    def _pause_now(self) -> None:
        """FSM: active or past_due → paused."""

    @transition(field=status, source=["paused", "past_due"], target="active")
    def _resume_now(self) -> None:
        """FSM: paused or past_due → active."""

    @transition(field=status, source="active", target="past_due")
    def _go_past_due(self) -> None:
        """FSM: active → past_due (first payment failure)."""

    @transition(field=status, source=["active", "past_due", "trialing"], target="expired")
    def expire(self) -> None:
        """Expire the subscription."""

    @transition(field=status, source="cancelled", target="active")
    def _reactivate_now(self) -> None:
        """FSM: cancelled → active (reactivation)."""

    # =========================================================================
    # LIFECYCLE METHODS (public API — preserve existing signatures)
    # =========================================================================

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

    def activate(self, user: Any = None) -> None:
        """Activate the subscription."""
        from .recurring_billing import next_billing_period_end, operator_anchor_day  # noqa: PLC0415

        now = timezone.now()

        with transaction.atomic():
            self._activate_now()
            if self.started_at is None:
                # The first paid period starts now: its operator day is the canonical anchor, whatever
                # was written when the row was created (#778).
                self.billing_anchor_day = operator_anchor_day(now)
            self.started_at = self.started_at or now
            self.current_period_start = now
            self.current_period_end = next_billing_period_end(
                now,
                self.billing_cycle,
                anchor_day=self.billing_anchor_day,
                custom_cycle_days=self.custom_cycle_days,
            )
            self.next_billing_date = self.current_period_end
            self.save()

            log_security_event(
                event_type="subscription_activated",
                details={
                    "subscription_id": str(self.id),
                    "subscription_number": self.subscription_number,
                    "customer_id": str(self.customer_id),
                    "product_id": str(self.product_id),
                    "effective_price_cents": self.effective_price_cents,
                },
                user_email=user.email if user else None,
            )

    def start_trial(self, trial_days: int, user: Any = None) -> None:
        """Start a trial period.

        The trial lasts `trial_days` operator calendar days, and the first paid period starts when it
        ends, so the trial end's operator day is the canonical billing anchor (#778).
        """
        from .recurring_billing import operator_anchor_day, operator_shift_days  # noqa: PLC0415

        now = timezone.now()

        with transaction.atomic():
            self._start_trial_now()
            self.trial_start = now
            self.trial_end = operator_shift_days(now, trial_days)
            self.billing_anchor_day = operator_anchor_day(self.trial_end)
            self.current_period_start = now
            self.current_period_end = self.trial_end
            self.next_billing_date = self.trial_end
            self.save()

            log_security_event(
                event_type="subscription_trial_started",
                details={
                    "subscription_id": str(self.id),
                    "trial_days": trial_days,
                    "trial_end": self.trial_end.isoformat(),
                },
                user_email=user.email if user else None,
            )

    def convert_trial(self, user: Any = None) -> None:
        """Reject unverified trial conversion; convergence owns paid entitlement."""
        raise ValidationError(_("Trial conversion requires a verified payment through PaymentSuccessService."))

    def cancel(
        self,
        reason: str = "customer_request",
        at_period_end: bool = True,
        feedback: str = "",
        user: Any = None,
    ) -> None:
        """Cancel the subscription.

        If at_period_end=True, schedules cancellation for end of billing period
        without changing status immediately.
        If at_period_end=False, cancels immediately via FSM transition.
        """
        with transaction.atomic():
            self.cancelled_at = timezone.now()
            self.cancellation_reason = reason
            self.cancellation_feedback = feedback

            if at_period_end:
                # Scheduled cancellation — only flag, don't change status.
                self.cancel_at_period_end = True
                self.save()
            else:
                # Immediate cancellation via FSM transition.
                self._cancel_now()
                self.ended_at = timezone.now()
                self.save()

            from apps.promotions.renewals import end_benefits  # noqa: PLC0415

            end_benefits(self)
            log_security_event(
                event_type="subscription_cancelled",
                details={
                    "subscription_id": str(self.id),
                    "subscription_number": self.subscription_number,
                    "reason": reason,
                    "at_period_end": at_period_end,
                    "critical_financial_operation": True,
                },
                user_email=user.email if user else None,
            )

    def pause(self, resume_date: Any = None, user: Any = None) -> None:
        """Pause the subscription."""
        with transaction.atomic():
            self._pause_now()
            self.paused_at = timezone.now()
            self.resume_at = resume_date
            self.save()

            log_security_event(
                event_type="subscription_paused",
                details={
                    "subscription_id": str(self.id),
                    "resume_at": resume_date.isoformat() if resume_date else None,
                },
                user_email=user.email if user else None,
            )

    def resume(self, user: Any = None) -> None:
        """Resume a paused subscription.

        The row is reloaded under its lock and the resume is computed and written from that committed
        state: an instance loaded earlier may hold a period or anchor another transaction has since
        changed, and saving it would both move the renewal from the wrong boundary and overwrite them.
        """
        if self.status != "paused":
            raise ValidationError(_("Can only resume paused subscriptions"))

        with transaction.atomic():
            # Subscription before BillingCycle, the order payment convergence and failure handling use,
            # so moving the renewal cycle below cannot deadlock against them.
            fresh = Subscription.objects.select_for_update(of=("self",)).get(pk=self.pk)
            if fresh.status != "paused":
                raise ValidationError(_("Can only resume paused subscriptions"))
            fresh._resume_now()

            # Extend period by paused duration (must happen before clearing paused_at)
            if fresh.paused_at:
                paused_duration = timezone.now() - fresh.paused_at
                paused_period_end = fresh.current_period_end
                fresh.current_period_end += paused_duration
                fresh.next_billing_date += paused_duration
                if fresh.next_proforma_at is not None:
                    fresh.next_proforma_at += paused_duration
                if fresh.next_charge_at is not None:
                    fresh.next_charge_at += paused_duration

                fresh._follow_resumed_boundary(paused_period_end)

            fresh.paused_at = None
            fresh.resume_at = None

            fresh.save(
                update_fields=[
                    "status",
                    "current_period_end",
                    "next_billing_date",
                    "next_proforma_at",
                    "next_charge_at",
                    "paused_at",
                    "resume_at",
                    "updated_at",
                ]
            )
            self.refresh_from_db()

            log_security_event(
                event_type="subscription_resumed",
                details={"subscription_id": str(self.id)},
                user_email=user.email if user else None,
            )

    def _follow_resumed_boundary(self, paused_period_end: datetime) -> None:
        """Move a not-yet-prepared renewal cycle to the period boundary a resume moved (#778).

        A prepared cycle (a document issued or a collection under way), a started one or one with frozen
        terms stays where it is; payment convergence then refuses it as overlapping the extended
        period, for an operator to resolve.
        """
        from .metering_models import BillingCycle  # noqa: PLC0415
        from .recurring_billing import is_movable_cycle, next_billing_period_end  # noqa: PLC0415

        cycle = (
            BillingCycle.objects.select_for_update(of=("self",))
            .filter(subscription=self, period_start=paused_period_end)
            .first()
        )
        if cycle is None or not is_movable_cycle(cycle):
            return
        cycle.period_start = self.current_period_end
        cycle.period_end = next_billing_period_end(
            self.current_period_end,
            self.billing_cycle,
            anchor_day=self.billing_anchor_day,
            custom_cycle_days=self.custom_cycle_days,
        )
        cycle.charge_scheduled_at = self.next_charge_at
        cycle.save(update_fields=["period_start", "period_end", "charge_scheduled_at", "updated_at"])

    def renew(self, user: Any = None) -> None:
        """Reject unverified renewal; convergence owns paid entitlement."""
        raise ValidationError(_("Subscription renewal requires a verified payment through PaymentSuccessService."))

    def mark_payment_failed(self) -> None:
        """Record a failed attempt without consuming entitlement already paid for."""
        with transaction.atomic():
            self.failed_payment_count = F("failed_payment_count") + 1
            self.save(update_fields=["failed_payment_count", "updated_at"])
            self.refresh_from_db()

            # Fixed renewals are collected before the current paid-through
            # boundary. A decline may schedule retries immediately, but grace
            # cannot start while the customer still has paid entitlement.
            now = timezone.now()
            if self.status == "active" and now >= self.current_period_end:
                self._go_past_due()
                self.grace_period_ends_at = now + timedelta(days=self.grace_period_days)
                self.save(update_fields=["status", "grace_period_ends_at", "updated_at"])

            log_security_event(
                event_type="subscription_payment_failed",
                details={
                    "subscription_id": str(self.id),
                    "failed_count": self.failed_payment_count,
                    "grace_period_ends_at": self.grace_period_ends_at.isoformat()
                    if self.grace_period_ends_at
                    else None,
                },
            )

    def record_payment(self, amount_cents: int, user: Any = None) -> None:
        """Reject unverified payment assertions; convergence owns paid state."""
        raise ValidationError(_("Subscription payment requires verification through PaymentSuccessService."))

    def apply_grandfathered_price(
        self,
        locked_price_cents: int,
        reason: str,
        expires_at: Any = None,
        user: Any = None,
    ) -> None:
        """Lock in a grandfathered price for this subscription."""
        with transaction.atomic():
            self.locked_price_cents = locked_price_cents
            self.locked_price_reason = reason
            self.locked_price_expires_at = expires_at
            self.save()

            log_security_event(
                event_type="subscription_price_grandfathered",
                details={
                    "subscription_id": str(self.id),
                    "locked_price_cents": locked_price_cents,
                    "reason": reason,
                    "expires_at": expires_at.isoformat() if expires_at else None,
                    "critical_financial_operation": True,
                },
                user_email=user.email if user else None,
            )


# ===============================================================================
# SUBSCRIPTION CHANGE/UPGRADE MODEL
# ===============================================================================


class SubscriptionChange(models.Model):
    """
    Historical schema for subscription-change audit records.

    The incomplete executable plan-change engine was retired. A replacement must
    coordinate provisioning, renewal-boundary changes, and Romanian fiscal credit
    documents before these records can safely drive billing state.
    """

    CHANGE_TYPE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("upgrade", _("Upgrade")),
        ("downgrade", _("Downgrade")),
        ("quantity_increase", _("Quantity Increase")),
        ("quantity_decrease", _("Quantity Decrease")),
        ("billing_cycle_change", _("Billing Cycle Change")),
        ("price_change", _("Price Change")),
    )

    STATUS_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("pending", _("Pending")),
        ("applied", _("Applied")),
        ("cancelled", _("Cancelled")),
        ("failed", _("Failed")),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Relationships
    subscription = models.ForeignKey(
        Subscription,
        on_delete=models.CASCADE,
        related_name="changes",
    )

    # Change details
    change_type = models.CharField(max_length=30, choices=CHANGE_TYPE_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")

    # Old values
    old_product = models.ForeignKey(
        "products.Product",
        on_delete=models.SET_NULL,
        null=True,
        related_name="subscription_changes_from",
    )
    old_price_cents = models.BigIntegerField()
    old_quantity = models.PositiveIntegerField()
    old_billing_cycle = models.CharField(max_length=20)

    # New values
    new_product = models.ForeignKey(
        "products.Product",
        on_delete=models.SET_NULL,
        null=True,
        related_name="subscription_changes_to",
    )
    new_price_cents = models.BigIntegerField()
    new_quantity = models.PositiveIntegerField()
    new_billing_cycle = models.CharField(max_length=20)

    # Proration
    prorate = models.BooleanField(
        default=True,
        help_text=_("Whether to prorate the change"),
    )
    proration_amount_cents = models.BigIntegerField(
        default=0,
        help_text=_("Proration amount (positive = charge, negative = credit)"),
    )
    unused_credit_cents = models.BigIntegerField(
        default=0,
        help_text=_("Credit for unused portion of old plan"),
    )
    new_charge_cents = models.BigIntegerField(
        default=0,
        help_text=_("Charge for remaining portion of new plan"),
    )

    # Timing
    effective_date = models.DateTimeField(
        help_text=_("When change takes effect"),
    )
    apply_immediately = models.BooleanField(
        default=True,
        help_text=_("Apply immediately vs at next billing cycle"),
    )

    # Invoice reference
    invoice = models.ForeignKey(
        "billing.Invoice",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="subscription_changes",
        help_text=_("Invoice generated for proration charge"),
    )

    # Metadata
    reason = models.TextField(blank=True)
    meta = models.JSONField(default=dict, blank=True)

    # Audit
    created_at = models.DateTimeField(auto_now_add=True)
    applied_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        "users.User",
        on_delete=models.SET_NULL,
        null=True,
        related_name="subscription_changes_created",
    )

    class Meta:
        db_table = "billing_subscription_changes"
        verbose_name = _("Subscription Change")
        verbose_name_plural = _("Subscription Changes")
        ordering = ("-created_at",)
        indexes = (
            models.Index(fields=["subscription", "-created_at"]),
            models.Index(fields=["status", "effective_date"]),
        )

    def __str__(self) -> str:
        return f"{self.subscription.subscription_number} - {self.change_type} ({self.status})"

    @property
    def proration_amount(self) -> Decimal:
        """Get proration amount as Decimal."""
        return Decimal(self.proration_amount_cents) / 100


# ===============================================================================
# PRICE GRANDFATHERING MODEL
# ===============================================================================


class PriceGrandfathering(models.Model):
    """
    Explicit price grandfathering rules for products.
    When product prices change, customers with grandfathering get to keep old prices.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # Target
    customer = models.ForeignKey(
        "customers.Customer",
        on_delete=models.CASCADE,
        related_name="grandfathered_prices",
    )
    product = models.ForeignKey(
        "products.Product",
        on_delete=models.CASCADE,
        related_name="grandfathered_customers",
    )
    currency = models.ForeignKey(Currency, on_delete=models.PROTECT, null=True, blank=True)
    currency_hold_reason = models.CharField(max_length=255, blank=True, editable=False)

    # Locked pricing
    locked_price_cents = models.BigIntegerField(
        validators=[MinValueValidator(0)],
        help_text=_("The grandfathered price in cents"),
    )
    original_price_cents = models.BigIntegerField(
        help_text=_("Price at time of grandfathering (for reference)"),
    )
    current_product_price_cents = models.BigIntegerField(
        help_text=_("Current product price at time of grandfathering"),
    )

    # Validity
    locked_at = models.DateTimeField(
        auto_now_add=True,
        help_text=_("When price was locked"),
    )
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When grandfathering expires (null = never)"),
    )
    is_active = models.BooleanField(
        default=True,
        help_text=_("Whether grandfathering is currently active"),
    )

    # Reason and tracking
    reason = models.CharField(
        max_length=200,
        help_text=_("Reason for grandfathering (e.g., 'Early adopter', 'Loyalty reward')"),
    )
    price_increase_id = models.CharField(
        max_length=100,
        blank=True,
        help_text=_("Reference to the price increase that triggered grandfathering"),
    )
    campaign = models.CharField(
        max_length=100,
        blank=True,
        help_text=_("Campaign or promotion that granted grandfathering"),
    )

    # Notifications
    expiry_notified = models.BooleanField(
        default=False,
        help_text=_("Whether expiry notification has been sent"),
    )
    expiry_notified_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    # Audit
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        "users.User",
        on_delete=models.SET_NULL,
        null=True,
        related_name="created_grandfathering",
    )

    class Meta:
        db_table = "billing_price_locks"
        verbose_name = _("Price Grandfathering")
        verbose_name_plural = _("Price Grandfatherings")
        unique_together = (("customer", "product", "currency"),)
        constraints = (
            models.CheckConstraint(
                condition=(
                    Q(currency__isnull=False, currency_hold_reason="")
                    | (Q(currency__isnull=True) & ~Q(currency_hold_reason=""))
                ),
                name="price_lock_currency_known_or_held",
            ),
            models.UniqueConstraint(
                fields=["customer", "product"],
                condition=Q(currency__isnull=True),
                name="one_unresolved_price_lock",
            ),
        )
        indexes = (
            models.Index(fields=["customer", "is_active"]),
            models.Index(fields=["product", "is_active"]),
            models.Index(fields=["expires_at", "is_active"]),
        )

    def __str__(self) -> str:
        return f"{self.customer} - {self.product} @ {self.locked_price_cents / 100:.2f}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.clean()
        super().save(*args, **kwargs)

    def clean(self) -> None:
        super().clean()
        if not self.currency_id:
            if self._state.adding or not self.currency_hold_reason:
                raise ValidationError({"currency": _("Specify the original currency of this price promise.")})
        elif self.currency_hold_reason:
            raise ValidationError(
                {"currency_hold_reason": _("Resolve the original currency before using this price promise.")}
            )
        if not self._state.adding:
            original_currency = type(self).objects.values_list("currency_id", flat=True).get(pk=self.pk)
            if original_currency and self.currency_id != original_currency:
                raise ValidationError({"currency": _("An existing price promise cannot change currency.")})

    @property
    def locked_price(self) -> Decimal:
        """Get locked price as Decimal."""
        return Decimal(self.locked_price_cents) / 100

    @property
    def savings_cents(self) -> int:
        """Calculate savings compared to current price."""
        return self.current_product_price_cents - self.locked_price_cents

    @property
    def savings_percent(self) -> Decimal:
        """Calculate savings percentage."""
        if self.current_product_price_cents == 0:
            return Decimal("0")
        return (Decimal(self.savings_cents) / Decimal(self.current_product_price_cents) * 100).quantize(
            Decimal("0.01"), rounding=ROUND_UP
        )

    @property
    def is_expired(self) -> bool:
        """Check if grandfathering has expired."""
        if not self.is_active:
            return True
        return bool(self.expires_at and timezone.now() > self.expires_at)

    def expire(self, user: Any = None) -> None:
        """Manually expire this grandfathering."""
        self.is_active = False
        self.save(update_fields=["is_active", "updated_at"])

        log_security_event(
            event_type="grandfathering_expired",
            details={
                "grandfathering_id": str(self.id),
                "customer_id": str(self.customer_id),
                "product_id": str(self.product_id),
                "locked_price_cents": self.locked_price_cents,
            },
            user_email=user.email if user else None,
        )


# ===============================================================================
# SUBSCRIPTION ITEM MODEL (FOR MULTI-PRODUCT SUBSCRIPTIONS)
# ===============================================================================


class SubscriptionItem(models.Model):
    """
    Individual items within a subscription.
    Supports subscriptions with multiple products/add-ons.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    subscription = models.ForeignKey(
        Subscription,
        on_delete=models.CASCADE,
        related_name="items",
    )
    product = models.ForeignKey(
        "products.Product",
        on_delete=models.PROTECT,
        related_name="subscription_items",
    )

    # An add-on's original money must survive a later subscription-currency change.
    currency = models.ForeignKey(Currency, on_delete=models.PROTECT, null=True, blank=True)
    currency_hold_reason = models.CharField(max_length=255, blank=True, editable=False)

    # Pricing
    unit_price_cents = models.BigIntegerField(
        validators=[MinValueValidator(0)],
    )
    locked_price_cents = models.BigIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(0)],
    )
    quantity = models.PositiveIntegerField(default=1)

    # Metadata
    meta = models.JSONField(default=dict, blank=True)

    # Audit
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "billing_subscription_items"
        verbose_name = _("Subscription Item")
        verbose_name_plural = _("Subscription Items")
        unique_together = (("subscription", "product"),)

    def __str__(self) -> str:
        return f"{self.subscription.subscription_number} - {self.product}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self._state.adding and not self.currency_id and not self.currency_hold_reason:
            self.currency_id = self.subscription.currency_id
        original_currency = type(self).objects.filter(pk=self.pk).values_list("currency_id", flat=True).first()
        if original_currency and original_currency != self.currency_id:
            raise ValidationError({"currency": _("An existing subscription item's currency cannot be changed")})
        super().save(*args, **kwargs)

    @property
    def effective_price_cents(self) -> int:
        """Get effective price."""
        return self.locked_price_cents if self.locked_price_cents is not None else self.unit_price_cents

    @property
    def line_total_cents(self) -> int:
        """Get line total."""
        return self.effective_price_cents * self.quantity
