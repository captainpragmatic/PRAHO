# ===============================================================================
# SERVICES API SERIALIZERS - CUSTOMER HOSTING SERVICES 📦
# ===============================================================================

from decimal import Decimal
from typing import Any, ClassVar, cast

from django.db.models import prefetch_related_objects
from django.utils import timezone
from rest_framework import serializers

from apps.billing.currency_policy import get_selling_currency_policy
from apps.billing.services import preview_customer_vat_rate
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
            # Admin notes (limited)
            "suspension_reason",
            "permissions",
            "hosting",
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
