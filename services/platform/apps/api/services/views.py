# ===============================================================================
# SERVICES API VIEWS - CUSTOMER HOSTING SERVICES 📦
# ===============================================================================

import logging
from decimal import Decimal
from typing import Any

from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q
from django.http import HttpRequest
from django.utils import timezone
from django.utils.translation import gettext as _
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from apps.api.secure_auth import (
    BILLING_ROLES,
    public_api_endpoint,
    require_customer_authentication,
    require_customer_role_in,
)
from apps.billing.currency_policy import get_selling_currency_policy
from apps.billing.recurring_locking import lock_recurring_collection_customer
from apps.billing.services import preview_customer_vat_rate
from apps.customers.models import Customer
from apps.provisioning.hosting_limit_selectors import (
    allowance_gib,
    hosting_limits_summary,
    operational_allowances,
    usage_percentage,
)
from apps.provisioning.hosting_warning_policy import WarningLevel
from apps.provisioning.service_models import Service, ServicePlan

from .serializers import (
    ServiceDetailSerializer,
    ServiceDomainSerializer,
    ServiceListSerializer,
    ServicePlanAvailableSerializer,
    service_monthly_price,
)

logger = logging.getLogger(__name__)
USAGE_WARNING_PERCENT = 80


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_authentication
def customer_services_api(request: HttpRequest, customer: Customer) -> Response:
    """
    📦 Customer Services List API

    POST /api/services/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_services",
        "timestamp": 1699999999,
        "status": "active",       // optional filter
        "service_type": "web",   // optional filter
        "search": "example",     // optional search
        "page": 1,              // optional pagination
        "limit": 20             // optional limit
    }

    Returns:
        {
            "success": true,
            "data": {
                "services": [...],
                "pagination": {...},
                "stats": {...}
            }
        }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Customer ID from signed request body (no URL enumeration)
    - Uniform error responses prevent information leakage
    """
    try:
        # Get optional filters from HMAC-signed request body
        request_data = request.data if hasattr(request, "data") else {}

        # Build base queryset for the authenticated customer
        queryset = Service.objects.filter(customer=customer).select_related(
            "customer", "service_plan", "currency", "hosting_limits", "subscription"
        )

        # Apply filters from request body
        status_filter = request_data.get("status")
        if status_filter:
            queryset = queryset.filter(status=status_filter)

        service_type_filter = request_data.get("service_type")
        if service_type_filter:
            queryset = queryset.filter(service_plan__plan_type=service_type_filter)

        search_query = request_data.get("search")
        if search_query:
            queryset = queryset.filter(
                Q(service_name__icontains=search_query)
                | Q(domain__icontains=search_query)
                | Q(username__icontains=search_query)
                | Q(service_plan__name__icontains=search_query)
                | Q(service_plan__plan_type__icontains=search_query)
                | Q(status__icontains=search_query)
                | Q(price__icontains=search_query)
                | Q(billing_cycle__icontains=search_query)
            )

        # Get stats for this customer's services
        stats = queryset.aggregate(
            total=Count("id"),
            active=Count("id", filter=Q(status="active")),
            suspended=Count("id", filter=Q(status="suspended")),
            pending=Count("id", filter=Q(status="pending")),
            overdue=Count("id", filter=Q(expires_at__lt=timezone.now())),
        )

        # Order by creation date (newest first)
        queryset = queryset.order_by("-created_at")

        # Pagination from request body
        page = int(request_data.get("page", 1))
        limit = min(int(request_data.get("limit", 20)), 100)  # Max 100 items per page

        paginator = Paginator(queryset, limit)
        services_page = paginator.get_page(page)

        # Serialize data
        serializer = ServiceListSerializer(services_page.object_list, many=True)

        return Response(
            {
                "success": True,
                "data": {
                    "services": serializer.data,
                    "pagination": {
                        "page": page,
                        "limit": limit,
                        "total": paginator.count,
                        "pages": paginator.num_pages,
                        "has_next": services_page.has_next(),
                        "has_previous": services_page.has_previous(),
                    },
                    "stats": stats,
                },
            }
        )

    except Exception as e:
        logger.error(f"🔥 [Services API] Error fetching services list: {e}")
        return Response({"success": False, "error": "Unable to fetch services list"}, status=500)


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_authentication
def customer_service_detail_api(request: HttpRequest, customer: Customer, service_id: int) -> Response:
    """
    📦 Customer Service Detail API

    POST /api/services/<service_id>/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_service_detail",
        "timestamp": 1699999999
    }

    Returns:
        {
            "success": true,
            "data": {
                "service": {...}
            }
        }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Service access restricted to customer only
    - Uniform error responses prevent information leakage
    """
    try:
        # Get service with customer access control for the authenticated customer
        try:
            service = Service.objects.select_related(
                "customer", "service_plan", "currency", "hosting_limits", "subscription"
            ).get(id=service_id, customer=customer)
        except Service.DoesNotExist:
            return Response({"success": False, "error": "Service not found or access denied"}, status=404)

        # Serialize data
        # Billing facts follow the invoice API's role rule; an unknown role sees none (#787).
        billing_visible = getattr(request, "_customer_role", None) in BILLING_ROLES
        serializer = ServiceDetailSerializer(service, context={"billing_visible": billing_visible})

        from apps.provisioning.virtualmin_usage_service import observations_apply, usage_history  # noqa: PLC0415

        usage_trends: dict[str, object] = {
            "disk_usage_trend": [],  # Would be populated from monitoring data
            "bandwidth_usage_trend": [],  # Would be populated from monitoring data
        }
        if observations_apply(service):
            usage_trends = usage_history(service)

        from apps.billing.plan_change_models import PlanChange  # noqa: PLC0415 -- Accepted checkout navigation.
        from apps.settings.services import SettingsService  # noqa: PLC0415 -- New acceptance rollout flag.

        data = serializer.data
        current = (
            PlanChange.objects.filter(service=service, customer=customer)
            .exclude(status__in=("cancelled", "expired"))
            .order_by("-created_at", "-pk")
            .values("id", "status")
            .first()
        )
        data["plan_change"] = {"id": str(current["id"]), "status": current["status"]} if current else None
        data["plan_changes_enabled"] = SettingsService.get_boolean_setting(
            "billing.hosting_plan_changes_enabled", False
        )
        return Response({"success": True, "data": {"service": data, "usage_trends": usage_trends}})

    except Exception as e:
        logger.error(f"🔥 [Services API] Error fetching service detail {service_id}: {e}")
        return Response({"success": False, "error": "Unable to fetch service details"}, status=500)


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_service_domains_api(request: HttpRequest, customer: Customer, service_id: int) -> Response:
    """Return domain relationships only for the authenticated customer's service."""
    try:
        try:
            service = Service.objects.get(id=service_id, customer=customer)
        except Service.DoesNotExist:
            return Response({"success": False, "error": _("Service not found or access denied")}, status=404)

        serializer = ServiceDomainSerializer(service.domains.select_related("domain"), many=True)
        return Response({"success": True, "data": {"domains": serializer.data}})
    except Exception:
        logger.exception("🔥 [Services API] Error fetching domains for service %s", service_id)
        return Response({"success": False, "error": _("Unable to fetch service domains")}, status=500)


MAX_ID_DIGITS = 18  # a positive bigint has at most 19 digits; 18 keeps every value in range


def summary_excluded_service(request: HttpRequest, customer: Customer) -> Service | Response | None:
    """The service a summary leaves out (#787), or the refusal: 400 when malformed, 404 when not this customer's.

    The service page shows its own suspension, warnings and overdue invoices in its attention region, so the
    account banner beside it asks the summaries to leave that service's conditions out. Only the customer's
    own service can be named; any other id gets the same 404 a missing one does.
    """
    raw = request.data.get("exclude_service_id") if hasattr(request, "data") else None
    if raw is None:
        return None
    text = str(raw) if isinstance(raw, int | str) and not isinstance(raw, bool) else ""
    # ASCII digits only, and short: str.isdigit() also accepts "²", which int() refuses.
    if not (text.isascii() and text.isdigit() and len(text) <= MAX_ID_DIGITS):
        return Response({"success": False, "error": "Invalid exclude_service_id"}, status=400)
    service = Service.objects.filter(pk=int(text), customer=customer).first()
    if service is None:
        return Response({"success": False, "error": "Service not found"}, status=404)
    return service


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_authentication
def customer_services_summary_api(request: HttpRequest, customer: Customer) -> Response:
    """
    📊 Customer Services Summary API

    POST /api/services/summary/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_services_summary",
        "timestamp": 1699999999
    }

    Returns:
        {
            "success": true,
            "data": {
                "summary": {...}
            }
        }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - No enumeration attacks possible
    """
    excluded = summary_excluded_service(request, customer)
    if isinstance(excluded, Response):
        return excluded
    try:
        # Get services for the authenticated customer
        services = Service.objects.filter(customer=customer).select_related(
            "customer", "service_plan", "currency", "hosting_limits", "subscription"
        )
        # The banner's conditions leave the excluded service out (#787); the totals still count it.
        banner_services = services.exclude(pk=excluded.pk) if excluded is not None else services

        # Calculate stats
        now = timezone.now()
        expiring_soon_date = now + timezone.timedelta(days=30)
        status_count_expressions = {
            f"status_{status}": Count("id", filter=Q(status=status)) for status, _label in Service.STATUS_CHOICES
        }

        stats = services.aggregate(
            total=Count("id"),
            active=Count("id", filter=Q(status="active")),
            suspended=Count("id", filter=Q(status="suspended")),
            pending=Count("id", filter=Q(status="pending")),
            overdue=Count("id", filter=Q(expires_at__lt=now)),
            expiring_soon=Count(
                "id", filter=Q(expires_at__lt=expiring_soon_date, expires_at__gte=now, status="active")
            ),
            **status_count_expressions,
        )
        status_counts = {status: stats[f"status_{status}"] or 0 for status, _label in Service.STATUS_CHOICES}

        # Calculate cost information
        active_services = services.filter(status="active")
        costs: dict[str, Decimal] = {}
        for service in active_services:
            costs[service.currency_id] = costs.get(service.currency_id, Decimal("0")) + service_monthly_price(service)
        # With the customer's own VAT: reverse charge, non-EU and custom rates included (#689)
        vat_multiplier = Decimal("1") + preview_customer_vat_rate(customer)
        monthly_costs = [
            {
                "currency_code": code,
                "total_monthly_cost": round(amount, 2),
                "total_monthly_cost_with_vat": round(amount * vat_multiplier, 2),
            }
            for code, amount in sorted(costs.items())
        ]
        single_cost = monthly_costs[0] if len(monthly_costs) == 1 else {}

        # Calculate usage statistics
        values = ServiceListSerializer(services, many=True).data
        banner_values = [item for item in values if excluded is None or item["id"] != excluded.pk]
        warning_conditions = [
            max(
                (
                    resource["condition"] or 0
                    for resource in item["hosting_warnings"].values()
                    if resource["availability"] in {"fresh", "partial", "stale"}
                ),
                default=0,
            )
            for item in banner_values
            if item["status"] == "active"
        ]
        warning_month_ends = [
            item["hosting_warnings"]["bandwidth"]["period_end"]
            for item in banner_values
            if item["status"] == "active"
            and (item["hosting_warnings"]["bandwidth"]["condition"] or 0) >= WarningLevel.HIGH
            and item["hosting_warnings"]["bandwidth"]["availability"] in {"fresh", "partial", "stale"}
            and item["hosting_warnings"]["bandwidth"]["period_end"] is not None
        ]
        disk_values = [item["disk_usage_gb"] for item in values]
        bandwidth_values = [item["bandwidth_usage_gb"] for item in values]
        total_disk_usage_gb = round(sum(disk_values), 2) if all(value is not None for value in disk_values) else None
        total_bandwidth_usage_gb = (
            round(sum(bandwidth_values), 2) if all(value is not None for value in bandwidth_values) else None
        )

        # Service type breakdown
        service_types: dict[str, int] = {}
        for service in services:
            plan_type = service.service_plan.get_plan_type_display()
            service_types[plan_type] = service_types.get(plan_type, 0) + 1

        # Recent services (last 5)
        recent_services = services.order_by("-created_at")[:5]
        recent_services_serializer = ServiceListSerializer(recent_services, many=True)

        summary_data = {
            "total_services": stats["total"] or 0,
            "active_services": stats["active"] or 0,
            "suspended_services": banner_services.filter(status="suspended").count(),
            "pending_services": stats["pending"] or 0,
            "overdue": stats["overdue"] or 0,
            "expiring_soon": stats["expiring_soon"] or 0,
            "status_counts": status_counts,
            "currency_code": single_cost.get("currency_code"),
            "total_monthly_cost": single_cost.get("total_monthly_cost"),
            "total_monthly_cost_with_vat": single_cost.get("total_monthly_cost_with_vat"),
            "monthly_costs_by_currency": monthly_costs,
            "total_disk_usage_gb": total_disk_usage_gb,
            "total_bandwidth_usage_gb": total_bandwidth_usage_gb,
            "hosting_warning_counts": {
                "critical": warning_conditions.count(WarningLevel.CRITICAL),
                "warning": warning_conditions.count(WarningLevel.HIGH),
            },
            "hosting_warning_counts_valid_until": min(warning_month_ends) if warning_month_ends else None,
            "service_types": service_types,
            "recent_services": recent_services_serializer.data,
        }

        return Response({"success": True, "data": {"summary": summary_data}})

    except Exception as e:
        logger.error(f"🔥 [Services API] Error fetching services summary: {e}")
        return Response({"success": False, "error": "Unable to fetch services summary"}, status=500)


@public_api_endpoint
@api_view(["GET"])
@authentication_classes([])  # public: consumes no credential, so a stray or invalid
# Authorization header must not reject it, and a token issued without a second factor
# must not be usable here (ADR-0031, and the house pattern the other public views follow)
@permission_classes([AllowAny])
def available_service_plans_api(request: HttpRequest) -> Response:
    """
    📦 Available Service Plans API -- intentionally public.

    Public service plan catalog for pricing pages.

    GET /api/services/plans/

    Query Parameters:
        plan_type (str): Filter by plan type (optional)

    Returns:
        {
            "success": true,
            "data": {
                "plans": [...]
            }
        }
    """
    try:
        # Get available service plans
        policy = get_selling_currency_policy()
        queryset = (
            ServicePlan.objects.filter(
                is_active=True,
                is_public=True,
                currency_prices__currency_id=policy.currency_code,
                currency_prices__is_active=True,
            )
            .distinct()
            .order_by("plan_type", "sort_order", "currency_prices__monthly_price_cents")
        )

        # Apply plan type filter
        plan_type_filter = request.GET.get("plan_type")
        if plan_type_filter:
            queryset = queryset.filter(plan_type=plan_type_filter)

        # Serialize data
        serializer = ServicePlanAvailableSerializer(
            queryset, many=True, context={"currency_code": policy.currency_code}
        )

        return Response({"success": True, "data": {"plans": serializer.data, **policy.as_dict()}})

    except Exception as e:
        logger.error(f"🔥 [Services API] Error fetching service plans: {e}")
        return Response({"success": False, "error": "Unable to fetch service plans"}, status=500)


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def update_service_auto_renew_api(request: HttpRequest, customer: Customer, service_id: int) -> Response:
    """
    🔄 Update Service Auto-Renew API

    POST /api/services/<service_id>/auto-renew/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "update_auto_renew",
        "timestamp": 1699999999,
        "auto_renew": true/false
    }

    Returns:
        {
            "success": true,
            "data": {
                "service": {...}
            }
        }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Service access restricted to customer only
    """
    try:
        # Get service with customer access control for the authenticated customer
        try:
            service = Service.objects.select_related("customer", "service_plan", "currency", "hosting_limits").get(
                id=service_id, customer=customer
            )
        except Service.DoesNotExist:
            return Response({"success": False, "error": "Service not found or access denied"}, status=404)

        # Check if service allows auto-renew changes
        if service.status not in ["active", "suspended"]:
            return Response(
                {"success": False, "error": "Auto-renew cannot be modified for this service status"}, status=400
            )

        # Get auto_renew from HMAC-signed request body
        request_data = request.data if hasattr(request, "data") else {}
        auto_renew = request_data.get("auto_renew")
        if auto_renew is None:
            return Response({"success": False, "error": "auto_renew field is required"}, status=400)

        # Serialize customer opt-out with any recurring gateway submission.
        with transaction.atomic():
            locked_customer = lock_recurring_collection_customer(customer.id)
            service = Service.objects.select_for_update(of=("self",)).get(id=service_id, customer=locked_customer)
            if service.status not in ["active", "suspended"]:
                return Response(
                    {"success": False, "error": "Auto-renew cannot be modified for this service status"}, status=400
                )
            service.auto_renew = bool(auto_renew)
            service.save(update_fields=["auto_renew", "updated_at"])

        logger.info(f"✅ [Services API] Auto-renew updated for service {service_id}: {auto_renew}")

        # Serialize updated service
        serializer = ServiceListSerializer(service)

        return Response(
            {
                "success": True,
                "data": {
                    "service": serializer.data,
                    "message": f"Auto-renew {'enabled' if auto_renew else 'disabled'} successfully",
                },
            }
        )

    except Exception as e:
        logger.error(f"🔥 [Services API] Error updating auto-renew for service {service_id}: {e}")
        return Response({"success": False, "error": "Unable to update auto-renew setting"}, status=500)


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_authentication
def service_usage_stats_api(request: HttpRequest, customer: Customer, service_id: int) -> Response:
    """
    📊 Service Usage Statistics API

    POST /api/services/<service_id>/usage/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_usage_stats",
        "timestamp": 1699999999,
        "period": "30d"  // optional: 7d, 30d, 90d (default: 30d)
    }

    Returns:
        {
            "success": true,
            "data": {
                "usage": {...}
            }
        }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Service access restricted to customer only
    """
    try:
        # Get service with customer access control for the authenticated customer
        try:
            service = Service.objects.select_related("customer", "service_plan", "currency", "hosting_limits").get(
                id=service_id, customer=customer
            )
        except Service.DoesNotExist:
            return Response({"success": False, "error": "Service not found or access denied"}, status=404)

        # Get period from HMAC-signed request body
        request_data = request.data if hasattr(request, "data") else {}
        period = request_data.get("period", "30d")

        from apps.provisioning.virtualmin_usage_service import (  # noqa: PLC0415
            observations_apply,
            prime_service_usage,
            public_usage,
            usage_history,
        )

        prime_service_usage([service])
        disk_allowance, bandwidth_allowance = operational_allowances(service)
        usage_data: dict[str, Any] = {
            "hosting_limits": hosting_limits_summary(service),
            "current_usage": {
                "disk_usage_gb": round(service.disk_usage_mb / 1024, 2),
                "disk_limit_gb": allowance_gib(disk_allowance),
                "disk_usage_percentage": usage_percentage(service.disk_usage_mb, disk_allowance),
                "bandwidth_usage_gb": round(service.bandwidth_usage_mb / 1024, 2),
                "bandwidth_limit_gb": allowance_gib(bandwidth_allowance),
                "bandwidth_usage_percentage": usage_percentage(service.bandwidth_usage_mb, bandwidth_allowance),
                "email_accounts_used": service.email_accounts_used,
                "email_accounts_limit": service.service_plan.email_accounts,
                "databases_used": service.databases_used,
                "databases_limit": service.service_plan.databases,
            },
            "historical_usage": {
                "period": period,
                "disk_usage_trend": [],  # Would be populated from monitoring
                "bandwidth_usage_trend": [],  # Would be populated from monitoring
            },
            "alerts": [],  # Would include usage warnings, limits exceeded, etc.
        }

        measured = public_usage(service) if observations_apply(service) else None
        if measured is not None:
            usage_data["current_usage"].update(measured)
            usage_data["last_updated"] = measured["usage_as_of"]
            usage_data["historical_usage"].update(
                usage_history(service, {"7d": 7, "30d": 30, "90d": 90}.get(period, 30))
            )
        disk_percentage = usage_data["current_usage"]["disk_usage_percentage"]
        if (
            (measured is None or measured["usage_state"] == "fresh")
            and disk_percentage is not None
            and disk_percentage > USAGE_WARNING_PERCENT
        ):
            usage_data["alerts"].append(
                {"type": "warning", "message": "Disk usage is above 80% of limit", "resource": "disk"}
            )

        bandwidth_percentage = usage_data["current_usage"]["bandwidth_usage_percentage"]
        if (
            (measured is None or measured["bandwidth_state"] == "fresh")
            and bandwidth_percentage is not None
            and bandwidth_percentage > USAGE_WARNING_PERCENT
        ):
            usage_data["alerts"].append(
                {"type": "warning", "message": "Bandwidth usage is above 80% of limit", "resource": "bandwidth"}
            )

        return Response({"success": True, "data": {"usage": usage_data}})

    except Exception as e:
        logger.error(f"🔥 [Services API] Error fetching usage stats for service {service_id}: {e}")
        return Response({"success": False, "error": "Unable to fetch usage statistics"}, status=500)
