# ===============================================================================
# SERVICES API SERIALIZERS - CUSTOMER HOSTING SERVICES 📦
# ===============================================================================

from collections.abc import Mapping
from datetime import datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any, ClassVar, cast

from django.core.exceptions import ObjectDoesNotExist
from django.db.models import Q, prefetch_related_objects
from django.utils import timezone
from rest_framework import serializers

from apps.billing.currency_policy import get_selling_currency_policy
from apps.billing.invoice_models import Invoice
from apps.billing.metering_models import BillingCycle
from apps.billing.services import preview_customer_vat_rate
from apps.billing.subscription_models import Subscription
from apps.common.financial_arithmetic import calculate_line_totals
from apps.common.utils import operator_local_date
from apps.domains.models import Domain
from apps.provisioning.hosting_limit_selectors import (
    allowance_gib,
    hosting_limits_summary,
    operational_allowances,
    usage_percentage,
)
from apps.provisioning.hosting_raise_service import prime_hosting_raises, service_raise_public_state
from apps.provisioning.hosting_warning_selectors import prime_hosting_warnings, service_warning_data
from apps.provisioning.relationship_models import ServiceDomain
from apps.provisioning.service_models import Service, ServicePlan, ServicePlanPrice


def service_monthly_price(service: Service) -> Decimal:
    """Display the saved service charge, without repricing it from today's catalog."""
    months = {"monthly": 1, "quarterly": 3, "semi_annual": 6, "annual": 12}[service.billing_cycle]
    return service.price / months


# The stored suspension reasons a customer may be told about; anything else (staff free text) reads "other".
SUSPENSION_REASONS = {
    "payment_overdue": "unpaid",
    "customer_suspended": "account",
    "staff_account_suspend": "policy",
}
# The primary domain's observed DNS state, in the page's words; "unknown", "stale" and "not applicable" stay apart.
DNS_STATES = {"healthy": "connected", "broken": "problem", "unknown": "unknown", "not_applicable": "not_applicable"}
# What the recurring billing renews (apps/billing/recurring_billing.py, its renewal query).
_RENEWING_SUBSCRIPTIONS = frozenset({"active", "trialing"})
_RENEWING_SERVICES = frozenset({"active", "suspended"})
# A PRAHO-registered domain's expiry is shown this close to it (#787).
REGISTRATION_EXPIRY_WINDOW = timedelta(days=60)


def _subscription_of(service: Service) -> Subscription | None:
    """The service's subscription, only while it belongs to the service's current customer.

    Staff can move a service to another customer without moving its subscription; the new owner must
    not be shown the previous customer's renewal, cancellation or grace dates.
    """
    try:
        subscription = service.subscription
    except ObjectDoesNotExist:
        return None
    return subscription if subscription.customer_id == service.customer_id else None


def _local_day(moment: datetime | None) -> str | None:
    return operator_local_date(moment).isoformat() if moment else None


def primary_dns_status(service: Service) -> tuple[str | None, Mapping[str, object] | None]:
    """The service's primary domain, and the cached DNS observation for it.

    The hosting account's own domain is the primary one, and its observation (one per account) is about
    that name only. Without an account, the service's recorded primary domain has no observation.
    """
    from apps.provisioning import hosted_domain_dns_service as monitoring  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.provisioning.virtualmin_models import VirtualminAccount  # noqa: PLC0415  # Cross-app (ADR-0007)

    account = VirtualminAccount.objects.filter(service_id=service.pk).first()
    if account is None:
        return service.get_primary_domain(), None
    return account.domain, monitoring.cached_status(account)


def _dns_word(observed: Mapping[str, object] | None) -> str:
    """The page's word for an observation; a stale reading is "stale", never "unknown" or a past green."""
    state = str((observed or {}).get("state", ""))
    if observed is None or state == "not_applicable":
        return "not_applicable"
    if observed.get("stale"):
        return "stale"
    return DNS_STATES.get(state, "unknown")


def _overdue_invoices(service: Service, subscription: Subscription | None) -> list[dict[str, object]]:
    """The customer's overdue invoices for this service, each at its remaining balance after payments.

    An invoice is this service's when one of its lines bills the service, or when it is the post-paid usage
    invoice of one of the service's subscription cycles (usage lines carry no service).
    """
    now = timezone.now()
    belongs = Q(lines__service=service)
    if subscription is not None:
        belongs |= Q(usage_billing_cycles__subscription=subscription)
    candidates = (
        Invoice.objects.filter(belongs, customer_id=service.customer_id)
        .filter(Q(status="overdue") | Q(status="issued", due_at__lt=now))
        .distinct()
        .order_by("due_at", "pk")
    )
    documents: list[dict[str, object]] = []
    for invoice in candidates:
        remaining = invoice.get_remaining_amount()
        if remaining > 0:
            documents.append(
                {
                    "kind": "invoice",
                    "number": invoice.number,
                    "remaining_cents": remaining,
                    "currency": invoice.currency_id,
                    "due_on": _local_day(invoice.due_at),
                }
            )
    return documents


def overdue_invoices_only_for(service: Service) -> set[int]:
    """The overdue invoices the service page shows that bill this service and nothing else (#787).

    The page's attention region shows each overdue invoice linked to the service (`_overdue_invoices`). The
    account banner leaves out only those whose every line is this service's: a line naming the service, or
    a line naming none on the post-paid usage invoice of this service's own subscription. An invoice that
    also bills another service, or carries an unattributed line, stays in the banner.
    """
    subscription = _subscription_of(service)
    belongs = Q(lines__service=service)
    if subscription is not None:
        belongs |= Q(usage_billing_cycles__subscription=subscription)
    candidates = Invoice.objects.filter(belongs, customer_id=service.customer_id, status="overdue").distinct()
    only: set[int] = set()
    for invoice in candidates.prefetch_related("lines", "usage_billing_cycles"):
        usage_subscriptions = {cycle.subscription_id for cycle in invoice.usage_billing_cycles.all()}
        own_usage = subscription is not None and usage_subscriptions == {subscription.pk}
        if usage_subscriptions and not own_usage:
            continue
        only_this = all(
            line.service_id == service.pk or (line.service_id is None and own_usage) for line in invoice.lines.all()
        )
        if only_this and invoice.get_remaining_amount() > 0:  # the page shows only what is still owed
            only.add(invoice.pk)
    return only


def _unpaid_renewal_proformas(subscription: Subscription) -> list[dict[str, object]]:
    """The renewal proformas a grace period waits on: the subscription's prepared or past-due cycles' unpaid ones.

    The same selection the grace starter uses (`mark_overdue_renewals`), so an unrelated accepted proforma
    (a cancelled plan change, say) is never presented as the overdue renewal.
    """
    cycles = (
        BillingCycle.objects.filter(
            subscription=subscription,
            collection_status__in=("prepared", "past_due"),
            period_start__lte=timezone.now(),  # a later, prepared renewal is not due yet
            proforma__status__in=("sent", "accepted"),
            proforma__customer_id=subscription.customer_id,
        )
        .exclude(proforma__payments__status__in=("pending", "succeeded"))
        .select_related("proforma")
        .order_by("period_start", "pk")
    )
    seen: set[object] = set()
    documents: list[dict[str, object]] = []
    for cycle in cycles:
        proforma = cycle.proforma
        if proforma is None or proforma.pk in seen:
            continue
        seen.add(proforma.pk)
        documents.append(
            {
                "kind": "proforma",
                "number": proforma.number,
                "remaining_cents": proforma.total_cents,
                "currency": proforma.currency_id,
                "due_on": None,
            }
        )
    return documents


def _registration_expiries(service: Service, names: list[str]) -> dict[str, str]:
    """The operator-local expiry day of each displayed name registered through PRAHO, within the warning window.

    Matched by the registered name itself, so a subdomain row never inherits its parent's registration,
    and limited to the service's own customer's active registrations.
    """
    horizon = timezone.now() + REGISTRATION_EXPIRY_WINDOW
    registrations = Domain.objects.filter(
        name__in=[name.lower() for name in names],
        customer_id=service.customer_id,
        status="active",
        expires_at__isnull=False,
        expires_at__lte=horizon,
    ).values_list("name", "expires_at")
    return {name.lower(): day for name, expires in registrations if (day := _local_day(expires)) is not None}


def _money_cents(amount: Decimal) -> int:
    """A saved two-decimal amount in cents (exact)."""
    return int((amount * 100).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))


def hosting_raise_data(service: Service) -> dict[str, object] | None:
    state = service_raise_public_state(service)
    if state is None:
        return None
    return {
        "state": state.state,
        "extra_mib": state.extra_mib,
        "expires_at": state.expires_at.isoformat(),
        "revision": state.revision,
    }


class ServiceDomainSerializer(serializers.ModelSerializer):
    """Customer-visible domain relationships for a hosting service."""

    name = serializers.CharField(source="full_domain_name", read_only=True)
    status = serializers.CharField(source="domain.status", read_only=True)

    class Meta:
        model = ServiceDomain
        fields: ClassVar[list[str]] = [
            "id",
            "name",
            "status",
            "domain_type",
            "subdomain",
            "is_active",
            "ssl_enabled",
        ]
        read_only_fields: ClassVar[list[str]] = fields


class ServicePlanListSerializer(serializers.ModelSerializer):
    """Service plan serializer for service listings"""

    # Plan display information
    plan_type_display = serializers.CharField(source="get_plan_type_display", read_only=True)
    currency_code = serializers.SerializerMethodField()
    price_monthly = serializers.SerializerMethodField()
    price_quarterly = serializers.SerializerMethodField()
    price_annual = serializers.SerializerMethodField()
    setup_fee = serializers.SerializerMethodField()

    def get_currency_code(self, obj: ServicePlan) -> str:
        return str(self.context.get("currency_code") or get_selling_currency_policy().currency_code)

    def _price(self, obj: ServicePlan) -> ServicePlanPrice | None:
        code = self.get_currency_code(obj)
        prices = self.context.setdefault("_currency_prices", {})
        key = (obj.pk, code)
        if key not in prices:
            prices[key] = obj.get_price_for_currency(code)
        return cast(ServicePlanPrice | None, prices[key])

    def _amount(self, obj: ServicePlan, field: str) -> str | None:
        price = self._price(obj)
        cents = getattr(price, field, None) if price is not None else None
        return f"{Decimal(cents) / 100:.2f}" if cents is not None else None

    def get_price_monthly(self, obj: ServicePlan) -> str | None:
        return self._amount(obj, "monthly_price_cents")

    def get_price_quarterly(self, obj: ServicePlan) -> str | None:
        return self._amount(obj, "quarterly_price_cents")

    def get_price_annual(self, obj: ServicePlan) -> str | None:
        return self._amount(obj, "annual_price_cents")

    def get_setup_fee(self, obj: ServicePlan) -> str | None:
        return self._amount(obj, "setup_cents")

    class Meta:
        model = ServicePlan
        fields: ClassVar = [
            "id",
            "name",
            "plan_type",
            "plan_type_display",
            "description",
            "currency_code",
            "price_monthly",
            "price_quarterly",
            "price_annual",
            "setup_fee",
            "disk_space_gb",
            "bandwidth_gb",
            "email_accounts",
            "databases",
            "domains",
            "cpu_cores",
            "ram_gb",
        ]


class ServiceUsageListSerializer(serializers.ListSerializer):
    def to_representation(self, data: Any) -> list[dict[str, object]]:
        from apps.provisioning.virtualmin_usage_service import prime_service_usage  # noqa: PLC0415

        records = list(data.all() if hasattr(data, "all") else data)
        # The renewal date reads each service's subscription: one query for the batch, none when the
        # caller already joined it (ADR-0039, #787).
        prefetch_related_objects(records, "subscription")
        prime_service_usage(records)
        prime_hosting_raises(records)
        prime_hosting_warnings(records)
        return super().to_representation(records)


class UsageRepresentationMixin(serializers.ModelSerializer):
    def to_representation(self, instance: Service) -> dict[str, object]:
        from apps.provisioning.virtualmin_usage_service import (  # noqa: PLC0415
            observations_apply,
            prime_service_usage,
            public_usage,
        )

        if not hasattr(instance, "_hosting_usage_context"):
            prime_service_usage([instance])
        result = super().to_representation(instance)
        result["hosting_limits"] = hosting_limits_summary(instance)
        result["hosting_warnings"] = service_warning_data(instance)
        result["hosting_raise"] = hosting_raise_data(instance)
        if observations_apply(instance):
            result.update(public_usage(instance))
        return result


class ServiceListSerializer(UsageRepresentationMixin):
    """Service list serializer for customer hosting services listing"""

    # Related fields
    customer_name = serializers.CharField(source="customer.company_name", read_only=True)
    service_plan_name = serializers.CharField(source="service_plan.name", read_only=True)
    service_plan_type = serializers.CharField(source="service_plan.plan_type", read_only=True)
    service_plan_type_display = serializers.CharField(source="service_plan.get_plan_type_display", read_only=True)

    # Status display
    status_display = serializers.CharField(source="get_status_display", read_only=True)
    billing_cycle_display = serializers.CharField(source="get_billing_cycle_display", read_only=True)

    # Status colors for UI
    status_color = serializers.SerializerMethodField()

    # Resource usage
    disk_usage_gb = serializers.SerializerMethodField()
    bandwidth_usage_gb = serializers.SerializerMethodField()

    # Pricing
    monthly_price = serializers.SerializerMethodField()
    currency_code = serializers.CharField(source="currency.code", read_only=True)

    # Service lifecycle
    is_overdue = serializers.ReadOnlyField()
    days_until_expiry = serializers.ReadOnlyField()
    is_active = serializers.SerializerMethodField()

    # Dates
    next_billing_date = serializers.SerializerMethodField()

    class Meta:
        model = Service
        list_serializer_class = ServiceUsageListSerializer
        fields: ClassVar = [
            "id",
            "service_name",
            "domain",
            "username",
            "status",
            "status_display",
            "status_color",
            "billing_cycle",
            "billing_cycle_display",
            "price",
            "monthly_price",
            "setup_fee_paid",
            "customer_name",
            "service_plan_name",
            "service_plan_type",
            "service_plan_type_display",
            "auto_renew",
            "is_overdue",
            "days_until_expiry",
            "is_active",
            "disk_usage_gb",
            "bandwidth_usage_gb",
            "email_accounts_used",
            "databases_used",
            "next_billing_date",
            "created_at",
            "activated_at",
            "expires_at",
            "currency_code",
            "updated_at",
        ]

    def get_status_color(self, obj: Service) -> str:
        """Get status color for UI"""
        status_colors = {
            "active": "#10B981",  # Green
            "suspended": "#EF4444",  # Red
            "pending": "#F59E0B",  # Yellow
            "provisioning": "#3B82F6",  # Blue
            "terminated": "#6B7280",  # Gray
            "expired": "#F97316",  # Orange
        }
        return status_colors.get(obj.status, "#6B7280")

    def get_disk_usage_gb(self, obj: Service) -> float:
        """Convert disk usage from MB to GB"""
        return round(obj.disk_usage_mb / 1024, 2)

    def get_bandwidth_usage_gb(self, obj: Service) -> float:
        """Convert bandwidth usage from MB to GB"""
        return round(obj.bandwidth_usage_mb / 1024, 2)

    def get_monthly_price(self, obj: Service) -> Decimal:
        """Get monthly equivalent price"""
        return service_monthly_price(obj)

    def get_is_active(self, obj: Service) -> bool:
        """Check if service is active"""
        return obj.status == "active"

    def get_next_billing_date(self, obj: Service) -> str | None:
        """Get next billing date"""
        next_date = obj.get_next_billing_date()
        return next_date.isoformat() if next_date else None


class ServiceDetailSerializer(UsageRepresentationMixin):
    """Service detail serializer for complete service information"""

    # Related objects with full detail
    service_plan = serializers.SerializerMethodField()
    available_plans = serializers.SerializerMethodField()

    # Customer information (limited for customer API)
    customer_name = serializers.CharField(source="customer.company_name", read_only=True)
    customer_cui = serializers.CharField(source="customer.cui", read_only=True)
    customer_contact_email = serializers.CharField(source="customer.contact_email", read_only=True)
    customer_contact_phone = serializers.CharField(source="customer.primary_phone", read_only=True)

    # Status display
    status_display = serializers.CharField(source="get_status_display", read_only=True)
    billing_cycle_display = serializers.CharField(source="get_billing_cycle_display", read_only=True)
    status_color = serializers.SerializerMethodField()

    # Resource usage
    disk_usage_gb = serializers.SerializerMethodField()
    bandwidth_usage_gb = serializers.SerializerMethodField()
    disk_usage_percentage = serializers.SerializerMethodField()
    bandwidth_usage_percentage = serializers.SerializerMethodField()

    # Pricing information
    monthly_price = serializers.SerializerMethodField()
    total_monthly_cost = serializers.SerializerMethodField()
    vat_amount = serializers.SerializerMethodField()
    currency_code = serializers.CharField(source="currency.code", read_only=True)

    # Service lifecycle
    is_overdue = serializers.ReadOnlyField()
    days_until_expiry = serializers.ReadOnlyField()
    next_billing_date = serializers.SerializerMethodField()
    service_age_days = serializers.SerializerMethodField()

    # Features and limits from service plan
    features = serializers.SerializerMethodField()

    # Customer permissions
    permissions = serializers.SerializerMethodField()

    # The account name to point the customer's domain at, once it is live (ADR-0061 P1.11)
    hosting = serializers.SerializerMethodField()

    # The service page facts (#787): each read here, never computed by the portal
    renews_on = serializers.SerializerMethodField()
    ends_on = serializers.SerializerMethodField()
    cycle_price = serializers.SerializerMethodField()
    amount_due = serializers.SerializerMethodField()
    suspension = serializers.SerializerMethodField()
    domains = serializers.SerializerMethodField()

    class Meta:
        model = Service
        fields: ClassVar = [
            "id",
            "service_name",
            "domain",
            "username",
            "status",
            "status_display",
            "status_color",
            "billing_cycle",
            "billing_cycle_display",
            "price",
            "monthly_price",
            "total_monthly_cost",
            "vat_amount",
            "currency_code",
            "setup_fee_paid",
            "auto_renew",
            # Customer info
            "customer_name",
            "customer_cui",
            "customer_contact_email",
            "customer_contact_phone",
            # Related objects
            "service_plan",
            "available_plans",
            # Usage and limits
            "disk_usage_gb",
            "bandwidth_usage_gb",
            "disk_usage_percentage",
            "bandwidth_usage_percentage",
            "email_accounts_used",
            "databases_used",
            "features",
            # Lifecycle
            "is_overdue",
            "days_until_expiry",
            "next_billing_date",
            "service_age_days",
            "created_at",
            "activated_at",
            "suspended_at",
            "expires_at",
            "updated_at",
            "permissions",
            "hosting",
            # The service page facts (#787)
            "renews_on",
            "ends_on",
            "cycle_price",
            "amount_due",
            "suspension",
            "domains",
        ]

    def get_status_color(self, obj: Service) -> str:
        """Get status color for UI"""
        status_colors = {
            "active": "#10B981",  # Green
            "suspended": "#EF4444",  # Red
            "pending": "#F59E0B",  # Yellow
            "provisioning": "#3B82F6",  # Blue
            "terminated": "#6B7280",  # Gray
            "expired": "#F97316",  # Orange
        }
        return status_colors.get(obj.status, "#6B7280")

    def get_disk_usage_gb(self, obj: Service) -> float:
        """Convert disk usage from MB to GB"""
        return round(obj.disk_usage_mb / 1024, 2)

    def get_bandwidth_usage_gb(self, obj: Service) -> float:
        """Convert bandwidth usage from MB to GB"""
        return round(obj.bandwidth_usage_mb / 1024, 2)

    def get_disk_usage_percentage(self, obj: Service) -> float | None:
        """Calculate disk usage percentage"""
        return usage_percentage(obj.disk_usage_mb, operational_allowances(obj)[0])

    def get_bandwidth_usage_percentage(self, obj: Service) -> float | None:
        """Calculate bandwidth usage percentage"""
        return usage_percentage(obj.bandwidth_usage_mb, operational_allowances(obj)[1])

    def get_monthly_price(self, obj: Service) -> Decimal:
        """Get monthly equivalent price"""
        return service_monthly_price(obj)

    def get_service_plan(self, obj: Service) -> dict[str, Any]:
        result = ServicePlanListSerializer(obj.service_plan, context={"currency_code": obj.currency_id}).data
        disk, bandwidth = operational_allowances(obj)
        result.update(disk_space_gb=allowance_gib(disk), bandwidth_gb=allowance_gib(bandwidth))
        return result

    def get_available_plans(self, obj: Service) -> list[dict[str, Any]]:
        plans = ServicePlan.objects.filter(
            is_active=True,
            is_public=True,
            plan_type=obj.service_plan.plan_type,
            currency_prices__currency_id=obj.currency_id,
            currency_prices__is_active=True,
        ).distinct()
        return ServicePlanAvailableSerializer(plans, many=True, context={"currency_code": obj.currency_id}).data

    def get_total_monthly_cost(self, obj: Service) -> Decimal:
        """Get total monthly cost including the customer's own VAT (#689)."""
        base_price = self.get_monthly_price(obj)
        return round(base_price + base_price * preview_customer_vat_rate(obj.customer), 2)

    def get_vat_amount(self, obj: Service) -> Decimal:
        """Get the VAT at the customer's own rate: reverse charge, non-EU and custom rates included (#689)."""
        base_price = self.get_monthly_price(obj)
        return round(base_price * preview_customer_vat_rate(obj.customer), 2)

    def get_next_billing_date(self, obj: Service) -> str | None:
        """Get next billing date"""
        next_date = obj.get_next_billing_date()
        return next_date.isoformat() if next_date else None

    def get_service_age_days(self, obj: Service) -> int:
        """Get service age in days"""
        if obj.activated_at:
            return (timezone.now() - obj.activated_at).days
        return (timezone.now() - obj.created_at).days

    def get_features(self, obj: Service) -> dict[str, Any]:
        """Get service plan features and limits"""
        plan = obj.service_plan
        disk, bandwidth = operational_allowances(obj)
        return {
            "disk_space_gb": allowance_gib(disk),
            "bandwidth_gb": allowance_gib(bandwidth),
            "email_accounts": plan.email_accounts,
            "databases": plan.databases,
            "domains": plan.domains,
            "cpu_cores": plan.cpu_cores,
            "ram_gb": plan.ram_gb,
            "plan_features": plan.features,
            "auto_provision": plan.auto_provision,
        }

    def get_renews_on(self, obj: Service) -> str | None:
        """The end of the period paid for (the subscription's current period end), not the next invoice date.

        Only for a subscription that will renew then, by the recurring billing's own rule (recurring_billing's
        renewal query): active or trialing, no cancellation scheduled, auto-renew on, the service active or
        suspended. A cancelled, expired, paused, past due or not yet active one has no renewal date.
        """
        subscription = _subscription_of(obj)
        if (
            subscription is None
            or subscription.status not in _RENEWING_SUBSCRIPTIONS
            or subscription.cancel_at_period_end
            or not obj.auto_renew
            or obj.status not in _RENEWING_SERVICES
        ):
            return None
        return _local_day(subscription.current_period_end)

    def get_ends_on(self, obj: Service) -> str | None:
        """The day a scheduled cancellation takes effect, or None when none is scheduled."""
        subscription = _subscription_of(obj)
        if subscription is None or not subscription.will_cancel_at_period_end:
            return None
        return _local_day(subscription.current_period_end)

    def get_cycle_price(self, obj: Service) -> dict[str, object]:
        """The saved price for the service's own billing cycle, with the customer's VAT and the total (#689).

        The VAT is rounded the way invoice lines round it (banker's rounding, `calculate_line_totals`).
        """
        net = _money_cents(obj.price)
        totals = calculate_line_totals(net, preview_customer_vat_rate(obj.customer))
        return {
            "net_cents": net,
            "vat_cents": totals.tax_cents,
            "total_cents": totals.line_total_cents,
            "currency": obj.currency_id,
            "cycle": obj.billing_cycle,
        }

    def get_amount_due(self, obj: Service) -> dict[str, object] | None:
        """What is due now for this service: its overdue documents, each at what is still unpaid, and the pause date.

        Billing facts follow the invoice API's role rule (BILLING_ROLES): other members, and callers whose
        role is unknown, get None. The documents are the customer's overdue invoices that bill this
        service and, while a dunning grace period runs, its unpaid renewal proformas (what starts that
        grace). The pause date is read only from the grace period: without one, none is promised.
        """
        if not self.context.get("billing_visible", False):
            return None
        subscription = _subscription_of(obj)
        documents = _overdue_invoices(obj, subscription)
        grace = None
        if (
            subscription is not None
            and subscription.status == "past_due"
            and subscription.grace_period_ends_at is not None
            and subscription.grace_period_ends_at > timezone.now()  # an expired grace is the worker's to act on
        ):
            grace = subscription.grace_period_ends_at
            documents.extend(_unpaid_renewal_proformas(subscription))
        if not documents and grace is None:
            return None
        return {"documents": documents, "pause_on": _local_day(grace)}

    def get_suspension(self, obj: Service) -> dict[str, object] | None:
        """When and why a suspended service was suspended; staff free text is never sent."""
        if obj.status != "suspended":
            return None
        return {"since": _local_day(obj.suspended_at), "reason": SUSPENSION_REASONS.get(obj.suspension_reason, "other")}

    def get_domains(self, obj: Service) -> list[dict[str, object]]:
        """One row per domain, the primary one first even when no domain binding records it.

        Only the primary domain carries an observed DNS state, and only on the row whose name is the one
        the observation is about; every other row reads "unknown". No certificate state is claimed.
        A registration expiry belongs to the row whose displayed name is the registered name (never a
        subdomain of it), and only for the service's own customer's active PRAHO registrations.
        """
        primary_name, observed = primary_dns_status(obj)
        primary = (primary_name or "").lower()
        rows: list[tuple[str, str]] = [
            (row.full_domain_name, row.domain_type) for row in obj.domains.select_related("domain").order_by("pk")
        ]
        if primary_name and primary not in {name.lower() for name, _ in rows}:
            rows.append((primary_name, "primary"))
        expiries = _registration_expiries(obj, [name for name, _ in rows])
        result: list[dict[str, object]] = [
            {
                "name": name,
                "domain_type": domain_type,
                "is_primary": bool(primary) and name.lower() == primary,
                "dns": _dns_word(observed) if bool(primary) and name.lower() == primary else "unknown",
                "registration_expires_on": expiries.get(name.lower()),
            }
            for name, domain_type in rows
        ]
        # The primary row first, the others in their own order (a stable sort).
        return sorted(result, key=lambda row: row["is_primary"] is not True)

    def get_hosting(self, obj: Service) -> dict[str, Any] | None:
        from apps.provisioning.account_hostname_hosting import hosting_summary  # noqa: PLC0415  # Cross-app (ADR-0007)

        return hosting_summary(obj)

    def get_permissions(self, obj: Service) -> dict[str, bool]:
        """Get customer permissions for this service"""
        # For customer API, most management actions are limited
        return {
            "can_view_details": True,
            "can_view_usage": True,
            "can_change_auto_renew": True,
            "can_request_suspension": obj.status == "active",
            "can_request_reactivation": obj.status == "suspended",
            "can_view_billing": True,
            "can_upgrade_plan": obj.status == "active",
            "can_cancel": obj.status in ["active", "suspended"],
        }


class ServiceSummarySerializer(serializers.Serializer):
    """Service summary statistics for customer dashboard"""

    total = serializers.IntegerField()
    active = serializers.IntegerField()
    suspended = serializers.IntegerField()
    pending = serializers.IntegerField()
    overdue = serializers.IntegerField()
    expiring_soon = serializers.IntegerField()  # Within 30 days

    # Cost information
    currency_code = serializers.CharField(allow_null=True)
    total_monthly_cost = serializers.DecimalField(max_digits=10, decimal_places=2, allow_null=True)
    total_monthly_cost_with_vat = serializers.DecimalField(max_digits=10, decimal_places=2, allow_null=True)
    monthly_costs_by_currency = serializers.ListField(child=serializers.DictField())

    # Usage statistics
    total_disk_usage_gb = serializers.FloatField()
    total_bandwidth_usage_gb = serializers.FloatField()

    # Service type breakdown
    service_types = serializers.DictField()

    # Recent activity
    recent_services = ServiceListSerializer(many=True)


class ServicePlanAvailableSerializer(ServicePlanListSerializer):
    """Available service plans for customer selection"""

    plan_type_display = serializers.CharField(source="get_plan_type_display", read_only=True)

    # Price calculations
    monthly_equivalent = serializers.SerializerMethodField()
    quarterly_savings = serializers.SerializerMethodField()
    annual_savings = serializers.SerializerMethodField()

    # Feature summary
    feature_summary = serializers.SerializerMethodField()

    class Meta:
        model = ServicePlan
        fields: ClassVar = [
            "id",
            "name",
            "plan_type",
            "plan_type_display",
            "description",
            "currency_code",
            "price_monthly",
            "price_quarterly",
            "price_annual",
            "setup_fee",
            "monthly_equivalent",
            "quarterly_savings",
            "annual_savings",
            "disk_space_gb",
            "bandwidth_gb",
            "email_accounts",
            "databases",
            "domains",
            "cpu_cores",
            "ram_gb",
            "feature_summary",
            "is_active",
            "is_public",
            "sort_order",
        ]

    def get_monthly_equivalent(self, obj: ServicePlan) -> dict[str, Decimal]:
        """Get monthly equivalent prices for all cycles"""
        price = self._price(obj)
        if price is None:
            return {}
        return {
            period: Decimal(cents) / (100 * months)
            for period, cents, months in (
                ("monthly", price.monthly_price_cents, 1),
                ("quarterly", price.quarterly_price_cents, 3),
                ("annual", price.annual_price_cents, 12),
            )
            if cents is not None
        }

    def get_quarterly_savings(self, obj: ServicePlan) -> Decimal:
        """Calculate quarterly savings compared to monthly"""
        price = self._price(obj)
        if price is None or price.quarterly_price_cents is None:
            return Decimal("0.00")
        return Decimal(price.monthly_price_cents * 3 - price.quarterly_price_cents) / 100

    def get_annual_savings(self, obj: ServicePlan) -> Decimal:
        """Calculate annual savings compared to monthly"""
        price = self._price(obj)
        if price is None or price.annual_price_cents is None:
            return Decimal("0.00")
        return Decimal(price.monthly_price_cents * 12 - price.annual_price_cents) / 100

    def get_feature_summary(self, obj: ServicePlan) -> list[str]:
        """Get feature summary list for display"""
        features = []

        if obj.disk_space_gb:
            features.append(f"{obj.disk_space_gb} GB Storage")
        if obj.bandwidth_gb:
            features.append(f"{obj.bandwidth_gb} GB Traffic")
        if obj.email_accounts:
            features.append(f"{obj.email_accounts} Email Accounts")
        if obj.databases:
            features.append(f"{obj.databases} Databases")
        if obj.domains:
            features.append(f"{obj.domains} Domains")
        if obj.cpu_cores:
            features.append(f"{obj.cpu_cores} CPU Cores")
        if obj.ram_gb:
            features.append(f"{obj.ram_gb} GB RAM")

        return features
