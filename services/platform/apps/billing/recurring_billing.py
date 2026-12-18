"""PRAHO-owned recurring billing primitives and orchestration."""

from __future__ import annotations

import calendar
import logging
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING, Any, TypedDict

from dateutil.relativedelta import relativedelta
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.common.row_locks import lock_many_and_load
from apps.common.types import Err, Ok, Result
from apps.common.utils import operator_local_date, operator_today
from apps.settings.services import SettingsService

from .config import FIXED_RENEWAL_COLLECTION_LEAD_DAYS, get_invoice_generation_lead_days
from .fiscal_identity import billing_country_code, get_customer_fiscal_identity
from .plan_change_renewals import renewal_product_identity, with_plan_change_renewal_data

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from apps.customers.models import CustomerPaymentMethod

    from .cycle_terms import CycleTerms
    from .invoice_models import Invoice
    from .metering_models import BillingCycle
    from .proforma_models import ProformaInvoice
    from .subscription_currency_models import SubscriptionCurrencyTransition
    from .subscription_models import Subscription

_CYCLE_MONTHS: dict[str, int] = {
    "monthly": 1,
    "quarterly": 3,
    "semi_annual": 6,
    "annual": 12,
    "yearly": 12,
}
_MAX_BILLING_ANCHOR_DAY = 31


def unmanaged_auto_renew_service_count() -> int:
    """Count live services that would be skipped by PRAHO subscription billing."""
    from apps.provisioning.models import Service  # noqa: PLC0415

    return Service.objects.filter(
        auto_renew=True,
        status__in=("active", "suspended"),
        subscription__isnull=True,
    ).count()


def _operator_instant(day: date, wall: time) -> datetime:
    """The UTC instant of an operator wall-clock time (#778, ADR-0071).

    fold=0 and the UTC round trip are the normalisation: a time inside the spring gap moves forward
    (03:30 on the last Sunday of March is 04:30 EEST), and an ambiguous autumn time takes its first
    occurrence. Returning UTC means a value computed here equals the same value read back from the
    database; a zone-local aware datetime can compare unequal to its own instant (PEP 495).
    """
    zone = timezone.get_default_timezone()
    return datetime.combine(day, wall).replace(tzinfo=zone, fold=0).astimezone(UTC)


def _operator_wall(instant: datetime) -> tuple[date, time]:
    local = timezone.localtime(instant, timezone.get_default_timezone())
    return local.date(), local.time().replace(tzinfo=None)


def operator_anchor_day(instant: datetime) -> int:
    """The billing anchor of a first paid period starting at `instant`: its operator day of month."""
    return _operator_wall(instant)[0].day


def operator_shift_days(instant: datetime, days: int) -> datetime:
    """`days` operator calendar days later (or earlier), at the same operator wall time, in UTC."""
    day, wall = _operator_wall(instant)
    return _operator_instant(day + timedelta(days=days), wall)


def operator_shift_months(instant: datetime, months: int, anchor_day: int) -> datetime:
    """`months` operator calendar months later (or earlier), on `anchor_day` clamped to the month's length."""
    if not 1 <= anchor_day <= _MAX_BILLING_ANCHOR_DAY:
        raise ValueError("anchor_day must be between 1 and 31")
    day, wall = _operator_wall(instant)
    target = day.replace(day=1) + relativedelta(months=months)
    last_day = calendar.monthrange(target.year, target.month)[1]
    return _operator_instant(target.replace(day=min(anchor_day, last_day)), wall)


def next_billing_period_end(
    current_period_end: datetime,
    billing_cycle: str,
    *,
    anchor_day: int | None = None,
    custom_cycle_days: int | None = None,
) -> datetime:
    """Advance a period on the operator's calendar, keeping its canonical anchor (#778).

    The anchor is the operator day of the first paid period start, written once by creation,
    activation or the start of a trial (and migration 0024 for older rows); it is used as given,
    never inferred, so a month-end anchor clamps in a short month and comes back in the next one.
    Custom cycles count operator calendar days.
    """
    if billing_cycle == "custom":
        if custom_cycle_days is None or custom_cycle_days < 1:
            raise ValueError("custom_cycle_days must be positive for a custom billing cycle")
        return operator_shift_days(current_period_end, custom_cycle_days)

    months = _CYCLE_MONTHS.get(billing_cycle)
    if months is None:
        raise ValueError(f"Unsupported billing cycle: {billing_cycle}")

    anchor = anchor_day if anchor_day is not None else operator_anchor_day(current_period_end)
    return operator_shift_months(current_period_end, months, anchor)


def renewal_schedule(period_end: datetime, invoice_lead_days: int) -> tuple[datetime, datetime]:
    """Notice and charge times for a renewal at `period_end`: operator calendar days before it."""
    return (
        operator_shift_days(period_end, -invoice_lead_days),
        operator_shift_days(period_end, -FIXED_RENEWAL_COLLECTION_LEAD_DAYS),
    )


def fixed_renewal_schedule(period_end: datetime) -> tuple[datetime, datetime]:
    """Return the proforma-notice and automatic-charge times for a fixed renewal."""
    return renewal_schedule(period_end, get_invoice_generation_lead_days())


def usage_collection_schedule(period_end: datetime) -> tuple[datetime, datetime]:
    """Return postpaid usage notice and charge times after the measured period closes."""
    return period_end, operator_shift_days(period_end, 7)


def is_prepared_cycle(cycle: BillingCycle) -> bool:
    """A cycle with a document or a collection under way is a commitment: never moved or recomputed."""
    return bool(
        cycle.proforma_id or cycle.invoice_id or cycle.usage_invoice_id or cycle.collection_status != "unbilled"
    )


def is_movable_cycle(cycle: BillingCycle) -> bool:
    """A cycle whose period may still move: unprepared, not started, and with no frozen terms.

    An active cycle accumulates usage against its period and a frozen one refuses period changes
    (BillingCycle.save), so only an upcoming, unfrozen, unprepared cycle can follow a moved boundary.
    """
    return not is_prepared_cycle(cycle) and cycle.status == "upcoming" and cycle.terms_frozen_at is None


class RecurringCollectionGate:
    """Single fail-closed policy gate for every automatic recurring charge."""

    # "paused" here is a SYSTEM dunning state only: _pause_now()'s sole caller is
    # grace-period expiration (payment_overdue), so collecting from a paused subscription
    # and resuming it on success IS the intended dunning-recovery path. If a customer-facing
    # pause is ever wired to Subscription.pause(), it must NOT reuse this status — a
    # customer pause in the T-14..T-7 window would otherwise be charged and silently
    # resumed against their intent.
    _FIXED_RENEWAL_STATUSES = frozenset({"active", "trialing", "past_due", "paused"})
    _RENEWABLE_SERVICE_STATUSES = frozenset({"active", "suspended"})

    @staticmethod
    def _collection_enabled() -> bool:
        try:
            return SettingsService.get_boolean_setting(
                "billing.recurring_auto_collection_enabled",
                False,
            )
        except Exception:
            return False

    @staticmethod
    def _validate_mandate(subscription: Any, customer_id: object, payment_method: Any) -> str | None:
        if not subscription.auto_payment_enabled:
            return f"Subscription {subscription.subscription_number} is not enrolled in automatic payment"
        if subscription.saved_payment_method_id != payment_method.id:
            return f"Subscription {subscription.subscription_number} does not use the selected saved payment method"

        authorization = subscription.payment_authorization
        if authorization is None or not authorization.is_active:
            return f"Subscription {subscription.subscription_number} has no active recurring-payment authorization"
        if authorization.customer_id != customer_id:
            return "Recurring-payment authorization customer does not match the document customer"
        if authorization.payment_method_id != payment_method.id:
            return "Recurring-payment authorization does not cover the selected saved payment method"
        return None

    @staticmethod
    def _validate_fixed_renewal_lifecycle(subscription: Any) -> str | None:
        from .plan_change_holds import unsettled_plan_change_reason  # noqa: PLC0415 -- Shared charge boundary.

        if subscription.status not in RecurringCollectionGate._FIXED_RENEWAL_STATUSES:
            return (
                f"Subscription {subscription.subscription_number} status "
                f"{subscription.status} does not allow renewal collection"
            )
        if subscription.cancel_at_period_end:
            return f"Subscription {subscription.subscription_number} is scheduled for cancellation"
        service = subscription.service
        if service is None:
            return f"Subscription {subscription.subscription_number} has no linked service"
        if service.status not in RecurringCollectionGate._RENEWABLE_SERVICE_STATUSES:
            return (
                f"Subscription {subscription.subscription_number} linked service status "
                f"{service.status} does not allow renewal collection"
            )
        if not service.auto_renew:
            return f"Subscription {subscription.subscription_number} has automatic renewal disabled"
        return unsettled_plan_change_reason(subscription)

    @staticmethod
    def authorize_invoice(  # noqa: PLR0911  # Preserve distinct fail-closed rejection reasons
        invoice: Invoice,
        payment_method: CustomerPaymentMethod,
    ) -> Result[list[BillingCycle], str]:
        if not RecurringCollectionGate._collection_enabled():
            return Err("Recurring automatic collection is disabled")

        from .metering_models import BillingCycle  # noqa: PLC0415

        cycles = list(
            BillingCycle.objects.filter(Q(invoice=invoice) | Q(usage_invoice=invoice))
            .select_related(
                "subscription__service",
                "subscription__saved_payment_method",
                "subscription__payment_authorization__payment_method",
            )
            .defer(
                "subscription__saved_payment_method__bank_details",
                "subscription__payment_authorization__payment_method__bank_details",
            )
        )
        if not cycles:
            return Err("Recurring invoice has no billing cycles to authorize")

        for cycle in cycles:
            subscription = cycle.subscription
            if subscription.customer_id != invoice.customer_id:
                return Err("Billing cycle customer does not match the invoice customer")
            is_usage_invoice = cycle.usage_invoice_id == invoice.id
            if is_usage_invoice and cycle.status != "invoiced":
                return Err(f"Usage billing cycle {cycle.id} is not invoiced (status: {cycle.status})")
            if not is_usage_invoice and cycle.status != "upcoming":
                return Err(f"Renewal billing cycle {cycle.id} is not upcoming (status: {cycle.status})")
            if not is_usage_invoice and cycle.collection_status not in {"scheduled", "past_due"}:
                return Err(
                    f"Billing cycle {cycle.id} is not scheduled for collection (status: {cycle.collection_status})"
                )
            if is_usage_invoice:
                # Usage bills CONSUMED service, so a cancelled subscription's final usage
                # cycle remains legitimately collectible — but that is the ONLY divergence
                # from the renewal lifecycle. Anything else (expired, incomplete, unpaid
                # teardown states) must not produce an off-session charge: skipping the
                # lifecycle check entirely left long-terminated services chargeable forever.
                if subscription.status not in (RecurringCollectionGate._FIXED_RENEWAL_STATUSES | {"cancelled"}):
                    return Err(
                        f"Subscription {subscription.id} status '{subscription.status}' does not "
                        f"permit automatic usage collection"
                    )
            else:
                lifecycle_error = RecurringCollectionGate._validate_fixed_renewal_lifecycle(subscription)
                if lifecycle_error:
                    return Err(lifecycle_error)
            mandate_error = RecurringCollectionGate._validate_mandate(subscription, invoice.customer_id, payment_method)
            if mandate_error:
                return Err(mandate_error)

        return Ok(cycles)

    @staticmethod
    def authorize_proforma(  # noqa: PLR0911  # Preserve distinct fail-closed rejection reasons
        proforma: ProformaInvoice,
        payment_method: CustomerPaymentMethod,
    ) -> Result[list[BillingCycle], str]:
        """Authorize a grouped recurring proforma before creating a gateway charge."""
        if not RecurringCollectionGate._collection_enabled():
            return Err("Recurring automatic collection is disabled")

        from .metering_models import BillingCycle  # noqa: PLC0415

        cycles = list(
            BillingCycle.objects.filter(proforma=proforma)
            .select_related(
                "subscription__service",
                "subscription__saved_payment_method",
                "subscription__payment_authorization__payment_method",
            )
            .defer(
                "subscription__saved_payment_method__bank_details",
                "subscription__payment_authorization__payment_method__bank_details",
            )
        )
        if not cycles:
            return Err("Recurring proforma has no billing cycles to authorize")

        proforma_customer_id = getattr(proforma, "customer_id", None)
        for cycle in cycles:
            subscription = cycle.subscription
            if subscription.customer_id != proforma_customer_id:
                return Err("Billing cycle customer does not match the proforma customer")
            if cycle.status != "upcoming":
                return Err(f"Renewal billing cycle {cycle.id} is not upcoming (status: {cycle.status})")
            if cycle.collection_status not in {"prepared", "past_due"}:
                return Err(
                    f"Billing cycle {cycle.id} is not prepared for collection (status: {cycle.collection_status})"
                )
            lifecycle_error = RecurringCollectionGate._validate_fixed_renewal_lifecycle(subscription)
            if lifecycle_error:
                return Err(lifecycle_error)
            mandate_error = RecurringCollectionGate._validate_mandate(
                subscription, proforma_customer_id, payment_method
            )
            if mandate_error:
                return Err(mandate_error)

        return Ok(cycles)


class RecurringPreparationResult(TypedDict):
    subscriptions_checked: int
    unmanaged_services: int
    cycles_prepared: int
    proformas_created: int
    errors: list[str]


class RecurringCollectionResult(TypedDict):
    proformas_checked: int
    payments_created: int
    payments_failed: int
    errors: list[str]


def _resolve_due_unprepared_cycle(
    subscription: Subscription,
    *,
    run_at: datetime,
    invoice_lead_days: int,
    errors: list[str],
) -> tuple[BillingCycle, datetime] | None:
    """Reconcile one fixed-renewal schedule and return its due unprepared cycle."""
    from .metering_models import BillingCycle  # noqa: PLC0415

    period_start = subscription.current_period_end
    expected_proforma_at, expected_charge_at = renewal_schedule(period_start, invoice_lead_days)
    period_end = next_billing_period_end(
        period_start,
        subscription.billing_cycle,
        anchor_day=subscription.billing_anchor_day,
        custom_cycle_days=subscription.custom_cycle_days,
    )
    cycle = (
        BillingCycle.objects.select_for_update(of=("self",))
        .filter(subscription=subscription, period_start=period_start)
        .first()
    )
    if cycle and not _cycle_matches(cycle, period_end, subscription, errors):
        return None
    if cycle and is_prepared_cycle(cycle):
        return None

    # Only the unprepared path reaches here, so a corrected schedule never moves a commitment.
    if (subscription.next_proforma_at, subscription.next_charge_at) != (expected_proforma_at, expected_charge_at):
        subscription.next_proforma_at = expected_proforma_at
        subscription.next_billing_date = expected_proforma_at
        subscription.next_charge_at = expected_charge_at
        subscription.save(update_fields=["next_proforma_at", "next_billing_date", "next_charge_at", "updated_at"])
    if cycle and cycle.charge_scheduled_at != expected_charge_at:
        # Collection reads the cycle's own charge time, so it follows the corrected schedule too.
        cycle.charge_scheduled_at = expected_charge_at
        cycle.save(update_fields=["charge_scheduled_at", "updated_at"])
    # The exact calendar deadline; discovery's cutoff is a day wider (see prepare_due_proformas).
    if expected_proforma_at > run_at:
        return None

    if cycle is None:
        cycle, _created = BillingCycle.objects.get_or_create(
            subscription=subscription,
            period_start=period_start,
            defaults={
                "period_end": period_end,
                "status": "upcoming",
                "collection_status": "unbilled",
                "base_charge_cents": subscription.total_price_cents,
                "charge_scheduled_at": subscription.next_charge_at,
            },
        )
    if not _cycle_matches(cycle, period_end, subscription, errors):
        return None
    if is_prepared_cycle(cycle):
        return None
    return cycle, period_end


def _cycle_matches(cycle: BillingCycle, period_end: datetime, subscription: Subscription, errors: list[str]) -> bool:
    """A stored cycle must end where the operator-calendar formula says, compared as UTC instants.

    There is deliberately no second, legacy formula: migration 0024 moved every unprepared cycle onto
    the new arithmetic, and a prepared one that disagrees is a stop for an operator (ADR-0071).
    """
    if cycle.period_end.astimezone(UTC) == period_end.astimezone(UTC):
        return True
    errors.append(f"Cycle {cycle.id} period does not match subscription {subscription.subscription_number}")
    return False


class RecurringBillingOrchestrator:
    """PRAHO-owned preparation and collection of recurring service charges."""

    @staticmethod
    def prepare_due_proformas(  # noqa: C901, PLR0912, PLR0915  # One transaction creates the document and all cycle-linked lines
        as_of: datetime | None = None,
    ) -> RecurringPreparationResult:
        """Create one proforma per compatible customer collection group.

        Services that share a customer, currency, collection authorization, saved
        method, and charge time are consolidated. Each independently cancellable
        service still owns its own Subscription and BillingCycle.
        """
        from apps.common.tax_service import TaxService  # noqa: PLC0415
        from apps.promotions.gift_cards import release_expired_reservations  # noqa: PLC0415
        from apps.promotions.renewals import reconcile_expired_credits  # noqa: PLC0415

        from .currency_policy import get_selling_currency_policy  # noqa: PLC0415
        from .currency_transitions import commit_prepared_offer, terms_for_preparation  # noqa: PLC0415
        from .plan_change_holds import unsettled_plan_change_reason  # noqa: PLC0415 -- Shared financial hold.
        from .proforma_models import ProformaInvoice, ProformaLine, ProformaSequence  # noqa: PLC0415
        from .services import _build_customer_vat_info  # noqa: PLC0415
        from .subscription_models import Subscription  # noqa: PLC0415
        from .tax_evidence import capture_vat_evidence, derive_tax_category  # noqa: PLC0415

        run_at = as_of or timezone.now()
        result = RecurringPreparationResult(
            subscriptions_checked=0,
            unmanaged_services=unmanaged_auto_renew_service_count(),
            cycles_prepared=0,
            proformas_created=0,
            errors=[],
        )
        if result["unmanaged_services"]:
            result["errors"].append(
                f"{result['unmanaged_services']} active auto-renew services have no PRAHO subscription; "
                "link or migrate them before retiring the legacy renewal engine"
            )

        try:
            reconcile_expired_credits()
            release_expired_reservations()
            invoice_lead_days = get_invoice_generation_lead_days()
            # A day wider than the lead time: the notice deadline is operator calendar days before the
            # period end, which across the autumn change is 23 elapsed hours closer than whole days.
            # The exact deadline is applied per subscription in _resolve_due_unprepared_cycle.
            preparation_cutoff = run_at + timedelta(days=invoice_lead_days + 1)
            with transaction.atomic():
                policy = get_selling_currency_policy(lock=True)
                due_subscriptions = (
                    Subscription.objects.select_related(
                        "customer",
                        "currency",
                        "product",
                        "service",
                        "saved_payment_method",
                        "payment_authorization",
                        "payment_authorization__payment_method",
                    )
                    .defer(
                        "saved_payment_method__bank_details",
                        "payment_authorization__payment_method__bank_details",
                    )
                    .filter(
                        status__in=["active", "trialing"],
                        cancel_at_period_end=False,
                        next_proforma_at__isnull=False,
                        service__isnull=False,
                        service__auto_renew=True,
                        service__status__in=["active", "suspended"],
                    )
                    .filter(Q(next_proforma_at__lte=run_at) | Q(current_period_end__lte=preparation_cutoff))
                    .order_by("customer_id", "currency_id", "next_charge_at", "id")
                )
                # Protect buyer identity before Subscription, matching payment
                # and plan-change acceptance. In particular, an erasure that
                # already owns Customer must finish before fiscal data is read.
                from apps.customers.models import Customer  # noqa: PLC0415 -- Cross-app financial boundary.

                locked_customers = list(
                    Customer.all_objects.filter(pk__in=due_subscriptions.order_by().values("customer_id"))
                    .select_for_update(of=("self",), no_key=True)
                    .order_by("pk")
                    .values_list("pk", flat=True)
                )
                due_subscriptions = due_subscriptions.filter(customer_id__in=locked_customers)
                # A locking SELECT that waits on PostgreSQL refreshes the
                # subscription, but not eager joined mandate/customer rows.
                # Lock IDs first, then materialize fresh relations and recheck
                # the same service eligibility in a new statement.
                candidate_subscriptions = lock_many_and_load(
                    with_plan_change_renewal_data(due_subscriptions), no_key=True
                )
                result["subscriptions_checked"] = len(candidate_subscriptions)

                groups: dict[tuple[object, ...], list[tuple[Subscription, BillingCycle, datetime]]] = {}
                cycle_terms: dict[object, CycleTerms] = {}
                cycle_offers: dict[object, SubscriptionCurrencyTransition | None] = {}
                for subscription in candidate_subscriptions:
                    if reason := unsettled_plan_change_reason(subscription, at=run_at):
                        result["errors"].append(f"Subscription {subscription.subscription_number}: {reason}")
                        continue
                    due_cycle = _resolve_due_unprepared_cycle(
                        subscription,
                        run_at=run_at,
                        invoice_lead_days=invoice_lead_days,
                        errors=result["errors"],
                    )
                    if due_cycle is None:
                        continue
                    cycle, period_end = due_cycle
                    terms, offer = terms_for_preparation(cycle, policy, prepared_at=run_at)
                    cycle_terms[cycle.pk] = terms
                    cycle_offers[cycle.pk] = offer

                    collection_key = (
                        subscription.customer_id,
                        terms.currency.code,
                        subscription.auto_payment_enabled,
                        subscription.saved_payment_method_id if subscription.auto_payment_enabled else None,
                        subscription.payment_authorization_id if subscription.auto_payment_enabled else None,
                        subscription.next_charge_at,
                    )
                    groups.setdefault(collection_key, []).append((subscription, cycle, period_end))

                for grouped_items in groups.values():
                    group_cycles_prepared = 0
                    try:
                        with transaction.atomic():
                            first_subscription = grouped_items[0][0]
                            first_terms = cycle_terms[grouped_items[0][1].pk]
                            # #103: fail closed if the subscription's currency has no
                            # resolvable FX rate (per-group except records the error).
                            from apps.billing.currency_service import (  # noqa: PLC0415  # ADR-0007
                                assert_currency_issuable,
                            )

                            assert_currency_issuable(first_terms.currency.code, operator_today())
                            customer = first_subscription.customer
                            billing_address = customer.get_billing_address()
                            bill_to_country = billing_country_code(getattr(billing_address, "country", ""))
                            vat_result = TaxService.calculate_vat_for_document(
                                subtotal_cents=sum(cycle_terms[item[1].pk].subtotal_cents for item in grouped_items),
                                customer_info=_build_customer_vat_info(customer, country=bill_to_country),
                            )
                            vat_rate = (vat_result.vat_rate / Decimal("100")).quantize(Decimal("0.0001"))
                            tax_category = derive_tax_category(vat_result)

                            sequence, _ = ProformaSequence.objects.get_or_create(scope="default")
                            sequence = ProformaSequence.objects.select_for_update(of=("self",)).get(pk=sequence.pk)
                            try:
                                tax_profile = customer.tax_profile
                            except Exception:
                                tax_profile = None
                            fiscal_identity = get_customer_fiscal_identity(customer)

                            valid_until = max(
                                run_at + timedelta(days=30),
                                max(item[1].period_start for item in grouped_items) + timedelta(days=1),
                            )
                            proforma = ProformaInvoice.objects.create(
                                customer=customer,
                                number=sequence.get_next_number("PRO"),
                                currency=first_terms.currency,
                                valid_until=valid_until,
                                bill_to_name=customer.company_name or customer.name or "",
                                bill_to_email=customer.primary_email or "",
                                bill_to_tax_id=fiscal_identity.business_tax_id,
                                bill_to_cnp=fiscal_identity.cnp,
                                bill_to_registration_number=getattr(tax_profile, "registration_number", "") or "",
                                bill_to_address1=getattr(billing_address, "address_line1", "") or "",
                                bill_to_address2=getattr(billing_address, "address_line2", "") or "",
                                bill_to_city=getattr(billing_address, "city", "") or "",
                                bill_to_region=getattr(billing_address, "county", "") or "",
                                bill_to_postal=getattr(billing_address, "postal_code", "") or "",
                                bill_to_country=bill_to_country,
                                vat_evidence=capture_vat_evidence(vat_result),
                                meta={
                                    "type": "recurring",
                                    "source": "recurring_billing",
                                    "collection_mode": "automatic"
                                    if first_subscription.auto_payment_enabled
                                    else "manual",
                                    "cycle_ids": [str(item[1].id) for item in grouped_items],
                                },
                            )

                            for sort_order, (subscription, cycle, _period_end) in enumerate(grouped_items, start=1):
                                terms = cycle_terms[cycle.pk]
                                product_name, seller_item_id = renewal_product_identity(terms, subscription)
                                line = ProformaLine(
                                    proforma=proforma,
                                    kind="service",
                                    service=subscription.service,
                                    billing_cycle=cycle,
                                    description=(
                                        f"{product_name} - {subscription.billing_cycle.replace('_', ' ').title()} "
                                        f"({operator_local_date(cycle.period_start)} to {operator_local_date(cycle.period_end)})"
                                    ),
                                    quantity=Decimal(terms.quantity),
                                    unit_price_cents=terms.unit_price_cents,
                                    tax_rate=vat_rate,
                                    domain_name=getattr(subscription.service, "domain", "") or "",
                                    # The operator's calendar days (Romanian for e-Factura's InvoicePeriod,
                                    # #220/#286); raw .date() is the UTC day.
                                    period_start=operator_local_date(cycle.period_start),
                                    period_end=operator_local_date(cycle.period_end),
                                    unit_code="C62",
                                    tax_category_code=tax_category,
                                    seller_item_id=seller_item_id,
                                    sort_order=sort_order,
                                )
                                line.calculate_totals()
                                line.save()
                                from apps.common.financial_arithmetic import calculate_line_totals  # noqa: PLC0415
                                from apps.promotions.renewals import reserve_cycle  # noqa: PLC0415

                                cycle.discount_cents = reserve_cycle(subscription, cycle, line.subtotal_cents)
                                cycle.base_charge_cents = line.subtotal_cents
                                net = calculate_line_totals(line.subtotal_cents - cycle.discount_cents, line.tax_rate)
                                cycle.proforma = proforma
                                cycle.collection_status = "prepared"
                                cycle.tax_cents = net.tax_cents
                                cycle.total_cents = net.line_total_cents
                                cycle.save(
                                    update_fields=[
                                        "proforma",
                                        "collection_status",
                                        "discount_cents",
                                        "base_charge_cents",
                                        "tax_cents",
                                        "total_cents",
                                        "updated_at",
                                    ]
                                )
                                commit_prepared_offer(cycle_offers[cycle.pk], cycle)
                                group_cycles_prepared += 1

                            proforma.recalculate_totals()
                            discount = sum(cycle.discount_cents for _, cycle, _ in grouped_items)
                            if discount:
                                from apps.common.financial_arithmetic import calculate_document_totals  # noqa: PLC0415
                                from apps.promotions.pricing import allocate  # noqa: PLC0415

                                totals = calculate_document_totals(list(proforma.lines.all()), discount)
                                proforma.discount_cents = discount
                                proforma.subtotal_cents = totals.subtotal_cents - discount
                                proforma.tax_cents = totals.tax_cents
                                proforma.total_cents = totals.total_cents
                                net_by_cycle = {
                                    str(cycle.pk): cycle.base_charge_cents - cycle.discount_cents
                                    for _, cycle, _ in grouped_items
                                }
                                cycle_taxes = allocate(totals.tax_cents, net_by_cycle)
                                for _, cycle, _ in grouped_items:
                                    cycle.tax_cents = cycle_taxes.get(str(cycle.pk), 0)
                                    cycle.total_cents = net_by_cycle[str(cycle.pk)] + cycle.tax_cents
                                    cycle.save(update_fields=["tax_cents", "total_cents"])
                                proforma.vat_evidence = {
                                    **proforma.vat_evidence,
                                    "subtotal_cents": proforma.subtotal_cents,
                                    "tax_cents": proforma.tax_cents,
                                    "total_cents": proforma.total_cents,
                                }
                                proforma.meta = {
                                    **proforma.meta,
                                    "promotion_version": 2,
                                    "promotion_cycle_discounts": {
                                        str(cycle.pk): cycle.discount_cents for _, cycle, _ in grouped_items
                                    },
                                }
                            proforma.send_proforma()
                            proforma.save(
                                update_fields=[
                                    "subtotal_cents",
                                    "discount_cents",
                                    "tax_cents",
                                    "total_cents",
                                    "status",
                                    "meta",
                                    "vat_evidence",
                                ]
                            )
                            if proforma.total_cents == 0:
                                from .proforma_service import ProformaPaymentService  # noqa: PLC0415

                                settled = ProformaPaymentService.record_payment_and_convert(
                                    str(proforma.pk), 0, "other", reference="Promotional renewal credit"
                                )
                                if settled.is_err():
                                    raise ValueError(settled.unwrap_err())
                    except Exception as exc:
                        result["errors"].append(str(exc))
                        logger.exception(
                            "Recurring proforma preparation failed for customer %s",
                            grouped_items[0][0].customer_id,
                        )
                    else:
                        result["cycles_prepared"] += group_cycles_prepared
                        result["proformas_created"] += 1
        except Exception as exc:
            result["errors"].append(str(exc))
            logger.exception("Recurring proforma preparation failed")

        return result

    @staticmethod
    def collect_due_proformas(as_of: datetime | None = None) -> RecurringCollectionResult:
        """Create one off-session PaymentIntent for every due automatic proforma."""
        from .metering_models import BillingCycle  # noqa: PLC0415
        from .payment_models import Payment  # noqa: PLC0415
        from .payment_service import PaymentService  # noqa: PLC0415
        from .proforma_models import ProformaInvoice  # noqa: PLC0415

        run_at = as_of or timezone.now()
        result = RecurringCollectionResult(
            proformas_checked=0,
            payments_created=0,
            payments_failed=0,
            errors=[],
        )
        proforma_ids = list(
            BillingCycle.objects.filter(
                collection_status="prepared",
                charge_scheduled_at__isnull=False,
                charge_scheduled_at__lte=run_at,
                proforma__status__in=["sent", "accepted"],
                subscription__auto_payment_enabled=True,
            )
            .order_by()
            .values_list("proforma_id", flat=True)
            .distinct()
        )
        result["proformas_checked"] = len(proforma_ids)

        for proforma_id in proforma_ids:
            try:
                with transaction.atomic():
                    proforma = ProformaInvoice.objects.select_for_update(of=("self",)).get(id=proforma_id)
                    cycles = lock_many_and_load(
                        BillingCycle.objects.select_related("subscription__saved_payment_method")
                        .defer("subscription__saved_payment_method__bank_details")
                        .filter(proforma=proforma)
                        .order_by("subscription_id", "id")
                    )
                    existing = (
                        Payment.objects.filter(
                            proforma=proforma,
                            payment_method="stripe",
                            status__in=["pending", "succeeded"],
                        )
                        .order_by("-created_at")
                        .first()
                    )
                    # The first recurring attempt owns this proforma. A pending
                    # gateway-less attempt may already exist at Stripe, so only the
                    # reconciliation task may replay its durable idempotency key.
                    if existing is not None:
                        continue
                    if not cycles:
                        result["errors"].append(f"Proforma {proforma.number} has no recurring cycles")
                        continue

                    saved_method = cycles[0].subscription.saved_payment_method
                    if saved_method is None or not saved_method.stripe_payment_method_id:
                        result["errors"].append(f"Proforma {proforma.number} has no saved Stripe payment method")
                        continue

                    payment_method_id = saved_method.stripe_payment_method_id
                    proforma_number = proforma.number

                # Network I/O must never hold document or cycle row locks. PaymentService
                # owns attempt idempotency and revalidates the mandate immediately before
                # asking the gateway to collect the proforma.
                intent = PaymentService.create_payment_intent_for_proforma(
                    proforma_id=proforma_id,
                    payment_method_id=payment_method_id,
                )
                if not intent.get("success", False):
                    result["payments_failed"] += 1
                    result["errors"].append(
                        f"Proforma {proforma_number}: {intent.get('error') or 'payment creation failed'}"
                    )
                    continue

                with transaction.atomic():
                    cycles = lock_many_and_load(
                        BillingCycle.objects.filter(
                            proforma_id=proforma_id,
                            # NOT past_due: an early failure webhook may have already converged
                            # this attempt — overwriting its verdict back to "processing" hides
                            # the definitive failure from mark_overdue_renewals and corrupts
                            # the attempt state. The webhook's word is final.
                            collection_status__in=["prepared", "processing"],
                        ).order_by("subscription_id", "id")
                    )
                    for cycle in cycles:
                        if cycle.collection_status == "processing":
                            continue
                        cycle.collection_status = "processing"
                        cycle.collection_started_at = cycle.collection_started_at or run_at
                        cycle.collection_attempt_count += 1
                        cycle.save(
                            update_fields=[
                                "collection_status",
                                "collection_started_at",
                                "collection_attempt_count",
                                "updated_at",
                            ]
                        )
                result["payments_created"] += 1
            except Exception as exc:
                logger.exception("Recurring collection failed for proforma %s", proforma_id)
                result["errors"].append(f"Proforma {proforma_id}: {exc}")

        return result

    @staticmethod
    def mark_overdue_renewals(as_of: datetime | None = None) -> int:
        """Start grace when a prepared fixed renewal reaches its paid-through boundary.

        Automatic attempts run before this step. A pending or successful payment is
        deliberately excluded so an uncertain gateway outcome cannot race dunning.
        Manual renewals and fail-closed automatic renewals then share the same grace
        and service-suspension lifecycle without fabricating a failed payment attempt.
        """
        from .metering_models import BillingCycle  # noqa: PLC0415
        from .subscription_models import Subscription  # noqa: PLC0415

        run_at = as_of or timezone.now()
        overdue_cycle_ids = list(
            BillingCycle.objects.filter(
                collection_status__in=["prepared", "past_due"],
                period_start__lte=run_at,
                proforma__status__in=["sent", "accepted"],
                subscription__status="active",
            )
            .exclude(proforma__payments__status__in=["pending", "succeeded"])
            .order_by()
            .values_list("id", flat=True)
            .distinct()
        )
        if not overdue_cycle_ids:
            return 0

        marked = 0
        with transaction.atomic():
            subscription_ids = BillingCycle.objects.filter(id__in=overdue_cycle_ids).values("subscription_id")
            subscriptions = {
                subscription.id: subscription
                for subscription in Subscription.objects.select_for_update(of=("self",))
                .filter(id__in=subscription_ids, status="active")
                .order_by("id")
            }
            cycles = lock_many_and_load(
                BillingCycle.objects.filter(
                    id__in=overdue_cycle_ids,
                    collection_status__in=["prepared", "past_due"],
                    subscription__status="active",
                ).order_by("subscription_id", "id")
            )
            for cycle in cycles:
                subscription = subscriptions.get(cycle.subscription_id)
                if subscription is None:
                    continue
                # Recheck payment state under the document relationship immediately
                # before changing lifecycle state.
                if cycle.proforma_id:
                    proforma = cycle.proforma
                    if proforma is None or proforma.payments.filter(status__in=["pending", "succeeded"]).exists():
                        continue
                if subscription.status == "active":
                    subscription._go_past_due()
                    subscription.grace_period_ends_at = run_at + timedelta(days=subscription.grace_period_days)
                    subscription.save(update_fields=["status", "grace_period_ends_at", "updated_at"])
                elif subscription.status != "past_due":
                    continue
                cycle.collection_status = "past_due"
                cycle.save(update_fields=["collection_status", "updated_at"])
                marked += 1

        return marked
