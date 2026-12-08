# ===============================================================================
# ORDERS VIEWS - ORDER MANAGEMENT & LIFECYCLE
# ===============================================================================

from __future__ import annotations

import json
import logging
import re
import uuid
from decimal import Decimal
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from apps.orders.vat_rules import CustomerVATInfo
    from apps.products.models import ProductPrice

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q, QuerySet
from django.forms import ModelForm, modelform_factory
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.text import format_lazy
from django.utils.translation import gettext_lazy as _
from django.views.decorators.http import require_POST

from apps.billing.currency_policy import (
    SellingCurrencyChangedError,
    SellingCurrencyPolicy,
    get_selling_currency_policy,
    require_current_selling_policy,
)
from apps.billing.fiscal_identity import billing_country_code
from apps.billing.refund_service import RefundData, RefundService
from apps.common.decorators import billing_staff_api_required, staff_required_strict
from apps.common.financial_arithmetic import MAX_AMOUNT_CENTS, parse_major_units_to_cents
from apps.common.mixins import get_search_context
from apps.common.operator import operator_country
from apps.common.pagination import pagination_query
from apps.common.request_ip import get_safe_client_ip
from apps.common.utils import json_error, json_success
from apps.common.validators import log_security_event
from apps.customers.models import Customer
from apps.domains.order_fulfilment import ORDERABLE_DOMAIN_ACTIONS
from apps.products.models import Product
from apps.tickets.models import SupportCategory, Ticket
from apps.users.models import User

from .models import Order, OrderItem
from .preflight import OrderPreflightValidationService
from .services import (
    ORDERABLE_BILLING_PERIODS,
    OrderService,
    StatusChangeData,
)

logger = logging.getLogger(__name__)

# Constants for validation and limits
_DEFAULT_MAX_SEARCH_QUERY_LENGTH = 100
_DEFAULT_MAX_PRICE_OVERRIDE_CENTS = 50_000_000  # Matches the catalog default (#542)
_DEFAULT_MAX_PRICE_OVERRIDE_MULTIPLIER = 10
# H3: Roles that can approve/reject orders under review
_REVIEW_APPROVE_ROLES = frozenset({"admin", "billing"})


def _can_fulfil_lines(user: object) -> bool:
    from .line_views import can_fulfil_lines  # noqa: PLC0415  # line_views imports this module's models

    return can_fulfil_lines(user)


def get_max_search_query_length() -> int:
    """Get max search query length from SettingsService (runtime)."""
    from apps.settings.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        SettingsService,  # Circular: cross-app  # Deferred: avoids circular import
    )

    return SettingsService.get_integer_setting("orders.max_search_query_length", _DEFAULT_MAX_SEARCH_QUERY_LENGTH)


def get_max_price_override_cents() -> int:
    """Get max price override cents from SettingsService (runtime)."""
    from apps.settings.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        SettingsService,  # Circular: cross-app  # Deferred: avoids circular import
    )

    return SettingsService.get_integer_setting("orders.max_price_override_cents", _DEFAULT_MAX_PRICE_OVERRIDE_CENTS)


def get_max_price_override_multiplier() -> int:
    """Get max price override multiplier from SettingsService (runtime)."""
    from apps.settings.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        SettingsService,  # Circular: cross-app  # Deferred: avoids circular import
    )

    return SettingsService.get_integer_setting(
        "orders.max_price_override_multiplier", _DEFAULT_MAX_PRICE_OVERRIDE_MULTIPLIER
    )


# ===============================================================================
# SECURITY VALIDATION FUNCTIONS
# ===============================================================================


def _sanitize_search_query(query: str) -> str:
    """🔒 Sanitize search query to prevent injection attacks"""
    if not query:
        return ""

    original_query = query
    original_length = len(query)

    # Check for dangerous patterns first
    dangerous_patterns = [
        r"[';\"\\]",  # Quotes and backslashes
        r"\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE)\b",  # SQL injection
        r"\{\$\w+:",  # NoSQL injection patterns like {$where:
        r"[{}$]",  # MongoDB-style injection chars
        r"<script",  # XSS patterns
        r"javascript:",  # Javascript injection
        r"alert\(",  # Alert calls
    ]

    # Check if query contains any dangerous patterns
    has_dangerous_pattern = False
    for pattern in dangerous_patterns:
        if re.search(pattern, query, flags=re.IGNORECASE):
            has_dangerous_pattern = True
            break

    if has_dangerous_pattern:
        logger.warning(
            f"🚨 [Orders] Search Security: Blocked search with suspicious characters: {original_query[:50]}..."
        )
        return ""

    # Remove dangerous patterns (defensive measure)
    query = re.sub(r"[';\"\\]", "", query)  # Remove quotes and backslashes
    query = re.sub(r"\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE)\b", "", query, flags=re.IGNORECASE)
    query = re.sub(r"\{\$\w+:", "", query)  # Remove NoSQL injection patterns like {$where:
    query = re.sub(r"[{}$]", "", query)  # Remove MongoDB-style injection chars

    # Resolve once after sanitization and reuse the limit for logging and slicing.
    max_length = get_max_search_query_length()
    if len(query) > max_length:
        logger.warning(
            "⚠️ [Orders] Truncated overly long search query from %s to %s characters", original_length, max_length
        )
        query = query[:max_length]

    return query.strip()


def _validate_manual_price_override(
    manual_price_cents: int,
    product_price_cents: int | None,
    user: User,
    context: str = "",
    *,
    minimum_cents: int = 1,
) -> tuple[bool, str]:
    """🔒 Validate manual price override for security"""
    if not getattr(user, "is_staff_user", False):
        logger.warning(
            f"⛔ [Orders] Price Security: Unauthorized price override attempt by user {getattr(user, 'id', 'Unknown')} ({getattr(user, 'email', 'Unknown')}) in context: {context}"
        )
        return False, "Insufficient permissions for price override"

    # Check for specific financial permissions (staff role required)
    if not user.can_manage_financial_data:
        logger.warning(
            f"⛔ [Orders] Price Security: Staff user {getattr(user, 'id', 'Unknown')} ({getattr(user, 'email', 'Unknown')}) lacks financial permissions for price override in context: {context}"
        )
        return False, "Insufficient permissions for price override"

    # Check minimum price
    if manual_price_cents < minimum_cents:
        logger.warning(
            f"⚠️ [Orders] Invalid price override attempt (too low): {manual_price_cents} by {user.email} in context: {context}"
        )
        return False, f"Price must be at least {minimum_cents} cents"

    # Check absolute maximum price limit
    max_cents = get_max_price_override_cents()
    if manual_price_cents > max_cents:
        logger.warning(
            f"⚠️ [Orders] Blocked extremely high price override: {manual_price_cents} by {user.email} in context: {context}"
        )
        return False, f"Price cannot exceed {max_cents} cents"

    # Check the configured multiplier when a positive catalog reference is available
    multiplier = get_max_price_override_multiplier()
    if (
        product_price_cents is not None
        and product_price_cents > 0
        and manual_price_cents > product_price_cents * multiplier
    ):
        logger.warning(
            f"🚨 [Orders] Price Security: Excessive price override {manual_price_cents} "
            f"(max {product_price_cents * multiplier}) by user {user.id} ({user.email}) in context: {context}"
        )
        return False, f"Price override cannot exceed {multiplier}x original price"

    # Log successful validation
    logger.info(
        f"✅ [Orders] Price Override: {manual_price_cents} cents (original: {product_price_cents} cents) by user {user.id} ({user.email}) in context: {context}"
    )
    return True, ""


def _catalog_reference_cents(product_price: ProductPrice | None, billing_period: str) -> tuple[int | None, int]:
    """Return catalog unit and setup prices for the requested billing period."""
    if product_price is None:
        return None, 0

    unit: int | None
    try:
        unit = product_price.get_price_cents_for_period(billing_period)
    except ValueError:
        unit = None

    return unit, product_price.setup_cents


_ITEM_PRICE_FIELDS = frozenset({"unit_price_cents", "setup_cents"})


def _apply_posted_billing_period(item: OrderItem, request: HttpRequest) -> None:
    """Store the item form's billing period in the item's config, where the model keeps it.

    The item ModelForm has no billing period field (the period lives in ``config``), so the
    select's value was dropped and every item was priced and saved as monthly. An unknown or
    empty value keeps whatever the item already has.
    """
    period = request.POST.get("billing_period", "")
    if period in ORDERABLE_BILLING_PERIODS:
        item.billing_period = period


def _payment_method_options() -> list[dict[str, str]]:
    choices = Order._meta.get_field("payment_method").choices or []
    return [{"value": value, "label": str(label)} for value, label in choices]


_TERMINAL_ORDER_STATUSES = frozenset({"completed", "cancelled"})


def _staff_can_edit(user: Any, order: Order, editable_fields: list[str]) -> bool:
    """The staff UI may edit an order with editable fields that is not completed or cancelled."""
    is_staff = bool(getattr(user, "is_staff_user", False))
    return is_staff and bool(editable_fields) and order.status not in _TERMINAL_ORDER_STATUSES


def _validate_item_price_overrides(
    item: OrderItem,
    reference: tuple[int | None, int],
    request: HttpRequest,
    *,
    checked: frozenset[str],
    context: str,
) -> tuple[HttpResponse | None, dict[str, int]]:
    """Validate the checked price fields against their catalog references.

    A checked field whose value differs from its reference is an override; a unit price with no
    catalog reference always is. Returns the accepted overrides for the audit record.
    """
    user = request.user
    if not isinstance(user, User):
        return json_error("Insufficient permissions for price override"), {}

    overrides: dict[str, int] = {}
    if "unit_price_cents" in checked and (reference[0] is None or item.unit_price_cents != reference[0]):
        valid, message = _validate_manual_price_override(
            item.unit_price_cents, reference[0], user, context, minimum_cents=1
        )
        if not valid:
            return json_error(message), {}
        overrides["unit_price_cents"] = item.unit_price_cents

    if "setup_cents" in checked and item.setup_cents != reference[1]:
        valid, message = _validate_manual_price_override(item.setup_cents, reference[1], user, context, minimum_cents=0)
        if not valid:
            return json_error(message), {}
        overrides["setup_cents"] = item.setup_cents

    return None, overrides


def _audit_price_overrides(
    item: OrderItem,
    reference: tuple[int | None, int],
    overrides: dict[str, int],
    request: HttpRequest,
) -> None:
    """Record accepted overrides within the caller's transaction."""
    if not overrides:
        return

    from apps.audit.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        AuditContext,
        BusinessEventData,
        OrdersAuditService,
    )

    user = request.user
    if not isinstance(user, User):
        raise TypeError("Price override auditing requires an authenticated User")

    OrdersAuditService.log_order_item_event(
        BusinessEventData(
            event_type="order_pricing_updated",
            business_object=item,
            user=user,
            context=AuditContext(user=user, ip_address=get_safe_client_ip(request)),
            old_values={"catalog_unit_price_cents": reference[0], "catalog_setup_cents": reference[1]},
            new_values={k: int(v) for k, v in overrides.items()},
            description=f"Price overrides for order item {item.pk}",
        )
    )


# ===============================================================================
# HELPER FUNCTIONS FOR ORDER ITEMS
# ===============================================================================


def _fallback_vat_country(order: Order) -> str:
    """The country for the fallback rate: the snapshot's when it is readable, else the supplier's own."""
    from apps.common.tax_service import TaxService  # noqa: PLC0415

    try:
        return billing_country_code((order.billing_address or {}).get("country"))
    except ValueError:
        return TaxService.get_supplier_country()


def _order_vat_info(order: Order, *, record_vies_refusal: bool) -> CustomerVATInfo:
    """The order's VAT facts: its billing snapshot plus the customer's tax-profile overrides.

    record_vies_refusal decides whether refused VIES evidence is written to the audit trail, as
    pricing an item does, or only read, as a preview on every page view must (#689).
    """
    from apps.billing.vies_evidence import vies_refusal_reason, vies_verified_for  # noqa: PLC0415

    customer = order.customer
    billing_address = order.billing_address or {}
    vat_number = str(billing_address.get("vat_number") or billing_address.get("vat_id") or "")
    info: CustomerVATInfo = {
        "country": billing_country_code(billing_address.get("country")),
        "is_business": bool(billing_address.get("company_name")) or bool(vat_number),
        "vat_number": vat_number,
        "customer_id": str(customer.id),
        "order_id": None,
    }
    # Include per-customer overrides from tax profile if available.
    #
    # `ObjectDoesNotExist` only, matching `apps/api/orders/views.py:71` which builds the same
    # CustomerVATInfo correctly. The previous `except Exception: pass` meant a DatabaseError
    # reading the profile silently produced a dict WITHOUT the customer's overrides, so the
    # order took the country's default VAT with nothing logged — a wrong rate on a Romanian
    # fiscal document. That case now reaches the caller, which logs and falls back deliberately.
    try:
        tax_profile = customer.tax_profile
    except ObjectDoesNotExist:
        return info  # No tax profile — the immutable order snapshot governs
    billing_name = str(billing_address.get("company_name") or customer.get_billing_name())
    info["is_vat_payer"] = tax_profile.is_vat_payer
    info["reverse_charge_eligible"] = tax_profile.reverse_charge_eligible
    info["vies_verified"] = (
        vies_verified_for(tax_profile, vat_number, billing_name=billing_name)
        if record_vies_refusal
        else not vies_refusal_reason(tax_profile, vat_number, billing_name=billing_name)
    )
    info["vat_rate_reason"] = tax_profile.vat_rate_reason
    if tax_profile.vat_rate is not None:
        info["custom_vat_rate"] = tax_profile.vat_rate
    return info


def _vat_preview(order: Order, item: OrderItem | None) -> dict[str, str]:
    """The rate the item form previews: the stored rate for an existing item, else the customer's.

    An edit keeps the item's rate unless its product or period changes, so the preview shows the
    stored one. A new item gets the rate pricing would give it, read without recording anything.
    """
    from apps.common.tax_service import TaxService, VATScenario  # noqa: PLC0415

    if item is not None and item.tax_rate is not None:
        rate = Decimal(item.tax_rate).quantize(Decimal("0.0001"))
        scenario: VATScenario | None = None
    else:
        try:
            scenario, rate = TaxService.preview_vat_rate(_order_vat_info(order, record_vies_refusal=False))
        except Exception as e:
            from apps.billing.config import get_vat_rate  # noqa: PLC0415

            logger.warning("⚠️ [Orders] VAT preview failed for order %s: %s — using country VAT", order.id, e)
            scenario = None
            rate = get_vat_rate(_fallback_vat_country(order))
    reasons = {
        VATScenario.EU_B2B_REVERSE_CHARGE: _("Reverse charge: the customer accounts for VAT"),
        VATScenario.NON_EU_ZERO_VAT: _("No VAT: customer outside the EU"),
        VATScenario.CUSTOM_RATE_OVERRIDE: _("The customer's own VAT rate"),
    }
    return {
        "rate": str(rate),
        # The percentage without trailing zeros: 0.2100 -> "21", 0.2550 -> "25.5".
        "percent": format((rate * 100).normalize(), "f"),
        "reason": str(reasons.get(scenario, "")) if scenario is not None else "",
    }


def _get_vat_rate_for_order(order: Order) -> Decimal:
    """Resolve VAT from the order snapshot plus any explicit customer override."""
    from apps.orders.vat_rules import OrderVATCalculator  # noqa: PLC0415

    try:
        info = _order_vat_info(order, record_vies_refusal=True)
        # Use 10000 (100.00) as dummy subtotal — we only need the rate
        result = OrderVATCalculator.calculate_vat(subtotal_cents=10000, customer_info=info)
        return (result.vat_rate / Decimal("100")).quantize(Decimal("0.0001"))
    except Exception as e:
        from apps.billing.config import get_vat_rate  # noqa: PLC0415

        logger.warning("⚠️ [Orders] VAT rate lookup failed for order %s: %s — using country VAT", order.id, e)
        return get_vat_rate(_fallback_vat_country(order))


def _get_accessible_customer_ids(user: User) -> list[int]:
    """Helper to get customer IDs that user can access"""
    accessible_customers = user.get_accessible_customers()

    if isinstance(accessible_customers, QuerySet):
        return list(accessible_customers.values_list("id", flat=True))
    else:
        return [c.id for c in accessible_customers] if accessible_customers else []


def _validate_order_access(request: HttpRequest, order: Order) -> HttpResponse | None:
    """
    Validate user access to order.
    Returns redirect response if access denied, None if access granted.
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User) or not request.user.can_access_customer(order.customer):
        messages.error(request, _("❌ You do not have permission to access this order."))
        return redirect("orders:order_list")
    return None


@login_required
def order_list(request: HttpRequest) -> HttpResponse:
    """
    🛒 Display paginated list of orders with filtering and search
    Multi-tenant: Users only see orders for their accessible customers
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return redirect("users:login")

    # Get accessible customers
    customer_ids = _get_accessible_customer_ids(request.user)

    # Get search context for template and sanitize query
    search_context = get_search_context(request, "search")
    search_query = _sanitize_search_query(search_context["search_query"]) if search_context.get("search_query") else ""
    # Keep sanitized value in context for template rendering
    search_context["search_query"] = search_query

    # Build base queryset
    queryset = Order.objects.filter(customer_id__in=customer_ids).select_related("customer").prefetch_related("items")

    # Apply filters
    status_filter = request.GET.get("status", "")
    if status_filter:
        queryset = queryset.filter(status=status_filter)

    # Apply search
    if search_query:
        queryset = queryset.filter(
            Q(order_number__icontains=search_query)
            | Q(customer_company__icontains=search_query)
            | Q(customer__company_name__icontains=search_query)
        )

    # Order by newest first
    queryset = queryset.order_by("-created_at")

    # Pagination (15 orders per page)
    paginator = Paginator(queryset, 15)
    page_number = request.GET.get("page")
    orders = paginator.get_page(page_number)

    # Get status counts for filter badges — single aggregate query (#130/L1)
    base_qs = Order.objects.filter(customer_id__in=customer_ids)
    # Namespace the per-status keys (like the services summary API) so a status
    # can never collide with the reserved "total" aggregate name.
    status_aggregates = {
        f"status_{status}": Count("id", filter=Q(status=status)) for status, _label in Order.STATUS_CHOICES
    }
    aggregated = base_qs.aggregate(total=Count("id"), **status_aggregates)
    status_counts = {"total": aggregated["total"]} | {
        status: aggregated[f"status_{status}"] for status, _label in Order.STATUS_CHOICES
    }

    statuses_with_cards = {"draft", "awaiting_payment", "paid", "provisioning", "completed"}
    other_status_priority = {"in_review": 0, "failed": 1, "cancelled": 2}
    other_statuses = sorted(
        ((status, label) for status, label in Order.STATUS_CHOICES if status not in statuses_with_cards),
        key=lambda choice: other_status_priority.get(choice[0], len(other_status_priority)),
    )
    other_status_breakdown = [
        {"label": str(label), "count": status_counts[status]}
        for status, label in other_statuses
        if status_counts[status]
    ]
    other_status_summary = {
        "total": sum(status_counts[status] for status, _label in other_statuses),
        "breakdown": other_status_breakdown,
    }

    context = {
        "orders": orders,
        "extra_params": pagination_query(request),
        "status_counts": status_counts,
        "other_status_summary": other_status_summary,
        "current_status": status_filter,
        # Only superusers or users with a staff_role are considered staff for UI permissions
        "is_staff": getattr(request.user, "is_staff_user", False),
        **search_context,
    }

    return render(request, "orders/order_list.html", context)


@login_required
def order_list_htmx(request: HttpRequest) -> HttpResponse:
    """
    🚀 HTMX endpoint for orders list with dynamic loading
    Returns only the results partial for smooth pagination and filtering
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return redirect("users:login")

    # Get accessible customers
    customer_ids = _get_accessible_customer_ids(request.user)

    # Get search context and sanitize query
    search_context = get_search_context(request, "search")
    search_query = _sanitize_search_query(search_context["search_query"]) if search_context.get("search_query") else ""
    search_context["search_query"] = search_query

    # Build base queryset
    queryset = Order.objects.filter(customer_id__in=customer_ids).select_related("customer").prefetch_related("items")

    # Apply filters
    status_filter = request.GET.get("status", "")
    if status_filter:
        queryset = queryset.filter(status=status_filter)

    # Apply search
    if search_query:
        queryset = queryset.filter(
            Q(order_number__icontains=search_query)
            | Q(customer_company__icontains=search_query)
            | Q(customer__company_name__icontains=search_query)
        )

    # Order by newest first
    queryset = queryset.order_by("-created_at")

    # Pagination (15 orders per page)
    paginator = Paginator(queryset, 15)
    page_number = request.GET.get("page")
    orders = paginator.get_page(page_number)

    # Preserve encoded query parameters for pagination
    extra_params = pagination_query(request)

    context = {
        "orders": orders,
        "page_obj": orders,
        "extra_params": extra_params,
        "current_status": status_filter,
        "is_staff": getattr(request.user, "is_staff_user", False),
    }

    return render(request, "orders/partials/order_list.html", context)


@login_required
def order_detail(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """
    🔍 Display detailed order view with items and status history
    Multi-tenant: Only accessible if user has access to the order's customer
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return redirect("users:login")

    order = get_object_or_404(
        Order.objects.select_related("customer").prefetch_related(
            "items__product", "items__service", "items__domain_order_item", "status_history__changed_by"
        ),
        id=pk,
    )

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    # Basic staff access for viewing and general management (UI-level)
    is_staff = getattr(request.user, "is_staff_user", False)
    editable_fields = order.get_editable_fields()

    can_edit = _staff_can_edit(request.user, order, editable_fields)
    can_record_domains = request.user.is_superuser or request.user.staff_role in _REVIEW_APPROVE_ROLES
    domain_resolution_items = [
        item
        for item in order.items.all()
        if can_record_domains
        and order.status in ("provisioning", "cancelled")
        and item.is_domain_line
        and hasattr(item, "domain_order_item")
        and item.domain_order_item.action in ORDERABLE_DOMAIN_ACTIONS
        and item.provisioning_status in ("pending", "failed", "in_progress")
        and (order.status == "provisioning" or item.provisioning_status == "in_progress")
    ]

    # Preflight validation (only for draft orders)
    preflight_errors: list[str] = []
    preflight_warnings: list[str] = []
    preflight_ok = True
    if order.status == "draft":
        try:
            preflight_errors, preflight_warnings = OrderPreflightValidationService.validate(order)
            preflight_ok = len(preflight_errors) == 0
        except Exception as e:
            logger.warning(f"⚠️ [Orders] Preflight computation failed for {order.order_number}: {e}")
            preflight_ok = False

    context = {
        "order": order,
        "is_staff": is_staff,
        "can_record_domains": can_record_domains,
        "can_fulfil_lines": _can_fulfil_lines(request.user),
        "domain_resolution_items": domain_resolution_items,
        "refund_request_key": str(uuid.uuid4()),
        "unfinished_refund": order.invoice.tender_refund_commands.exclude(status="completed").first()
        if order.invoice is not None
        else None,
        "can_edit": can_edit,
        "editable_fields": editable_fields,
        "can_edit_all": editable_fields == ["*"],
        # Preflight
        "preflight_ok": preflight_ok,
        "preflight_errors": preflight_errors,
        "preflight_warnings": preflight_warnings,
    }

    # orders-items.js refreshes the summary alone. A whole page re-parsed in the browser carries style
    # elements nonce'd for another response, which the CSP reports on every refresh (#206).
    if request.headers.get("HX-Target") == "financial-summary":
        return render(request, "orders/partials/financial_summary.html", context)
    return render(request, "orders/order_detail.html", context)


@staff_required_strict
def order_validate(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """
    🧪 Run preflight validation for an order (HTMX/partial)
    Returns a partial with errors/warnings and a JS hint to enable UI.
    """
    order = get_object_or_404(Order, id=pk)

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    errors: list[str] = []
    warnings: list[str] = []
    ok = False
    try:
        errors, warnings = OrderPreflightValidationService.validate(order)
        ok = len(errors) == 0
    except Exception as e:
        logger.error(f"🔥 [Orders] Preflight validation error for {order.order_number}: {e}")
        errors = ["Validation failed to run"]
        ok = False

    context = {
        "order": order,
        "preflight_ok": ok,
        "preflight_errors": errors,
        "preflight_warnings": warnings,
    }

    return render(request, "orders/partials/preflight_results.html", context)


@staff_required_strict
def order_create(request: HttpRequest) -> HttpResponse:
    """
    ✨ Create new order (staff only) with Romanian business compliance
    """
    # Dynamic form creation for Order — scope customer queryset to accessible customers (H13)
    accessible_customer_ids = _get_accessible_customer_ids(request.user) if isinstance(request.user, User) else []
    order_form = modelform_factory(Order, fields=["customer", "payment_method", "notes", "customer_notes"])
    response_status = 200

    if request.method == "POST":
        form = order_form(request.POST)
        form.fields["customer"].queryset = Customer.objects.filter(id__in=accessible_customer_ids)
        if form.is_valid():
            try:
                with transaction.atomic():
                    policy = _submitted_selling_policy(request)
                    # Create order from form data
                    order = form.save(commit=False)
                    order.currency_id = policy.currency_code

                    # Set customer information snapshot
                    customer = order.customer
                    tax_profile = customer.get_tax_profile()
                    billing_address = customer.get_billing_address()

                    order.customer_email = customer.primary_email
                    order.customer_name = customer.get_display_name()
                    order.customer_company = customer.company_name
                    order.customer_vat_id = tax_profile.vat_number if tax_profile else ""

                    # Set billing address snapshot from customer
                    if billing_address:
                        order.billing_address = {
                            "company_name": customer.company_name,
                            "line1": billing_address.address_line1,
                            "line2": billing_address.address_line2,
                            "city": billing_address.city,
                            "county": billing_address.county,
                            "postal_code": billing_address.postal_code,
                            "country": billing_address.country,
                            "vat_id": tax_profile.vat_number if tax_profile else "",
                            "contact_person": customer.get_display_name(),
                            "contact_email": customer.primary_email,
                            "contact_phone": customer.primary_phone,
                        }
                    else:
                        # Fallback when no billing address exists
                        order.billing_address = {
                            "company_name": customer.company_name,
                            "line1": "",
                            "line2": "",
                            "city": "",
                            "county": "",
                            "postal_code": "",
                            "country": operator_country(),
                            "vat_id": tax_profile.vat_number if tax_profile else "",
                            "contact_person": customer.get_display_name(),
                            "contact_email": customer.primary_email,
                            "contact_phone": customer.primary_phone,
                        }

                    # Initial totals (will be calculated when items are added)
                    order.subtotal_cents = 0
                    order.tax_cents = 0
                    order.total_cents = 0

                    order.save()

                    logger.info(f"✅ [Orders] Created order: {order.order_number} for customer {customer.company_name}")
                    messages.success(
                        request,
                        format_lazy(
                            _("✅ Order '{order_number}' created successfully. You can now add products."),
                            order_number=str(order.order_number),
                        ),
                    )
                    return redirect("orders:order_detail", pk=order.id)

            except SellingCurrencyChangedError as e:
                form.add_error(None, e)
                response_status = 409
            except Exception as e:
                logger.error(f"🔥 [Orders] Error creating order: {e}")
                messages.error(request, _("❌ Error creating order. Please try again."))
        else:
            # Form validation failed - add error message but preserve form data
            messages.error(request, _("❌ Please correct the errors below. All required fields must be filled in."))
    else:
        form = order_form()
        form.fields["customer"].queryset = Customer.objects.filter(id__in=accessible_customer_ids)

    return _render_order_create(request, form, accessible_customer_ids, status=response_status)


def _submitted_selling_policy(request: HttpRequest) -> SellingCurrencyPolicy:
    """Validate the rendered form revision while the enclosing transaction holds the policy lock."""
    try:
        revision = int(request.POST.get("currency_revision", ""))
    except (TypeError, ValueError):
        revision = None
    return require_current_selling_policy(request.POST.get("currency", ""), revision)


def _render_order_create(
    request: HttpRequest,
    form: ModelForm,
    accessible_customer_ids: list[int],
    *,
    status: int = 200,
) -> HttpResponse:
    policy = get_selling_currency_policy()
    # Get customers and products for selection — scoped to accessible customers (H13)
    customers = Customer.objects.filter(id__in=accessible_customer_ids).order_by("company_name")  # any status
    products = (
        Product.objects.filter(
            is_active=True,
            prices__currency_id=policy.currency_code,
            prices__is_active=True,
        )
        .distinct()
        .order_by("name")
    )

    # Convert to component format for dropdowns
    customer_options = []
    for customer in customers:
        tax_profile = customer.get_tax_profile()
        vat_display = tax_profile.cui if tax_profile else "No CUI"
        customer_options.append({"value": customer.id, "label": f"{customer.get_display_name()} ({vat_display})"})

    context = {
        "form": form,
        "action": "create",
        "customers": customers,
        "products": products,
        "customer_options": customer_options,
        **policy.as_dict(),
        "payment_method_options": _payment_method_options(),
        "is_staff_user": True,
    }

    return render(request, "orders/order_form.html", context, status=status)


@staff_required_strict
@require_POST
@transaction.atomic
def order_create_preview(request: HttpRequest) -> HttpResponse:
    """
    🧮 HTMX endpoint: Preview first item + VAT totals during order creation (staff UI)
    No persistence. Uses OrderVATCalculator for authoritative VAT rules.
    """
    try:
        customer_id = request.POST.get("customer")
        currency_code = _submitted_selling_policy(request).currency_code
        product_id = request.POST.get("first_product")
        billing_period = request.POST.get("first_billing_period", "monthly")
        quantity = int(request.POST.get("first_quantity", 1) or 1)
        (request.POST.get("first_domain_name") or "").strip()

        if not (customer_id and product_id):
            return render(
                request,
                "orders/partials/create_preview_totals.html",
                {
                    "error": True,
                    "message": "Select a customer and product to preview totals",
                },
            )

        # Scope customer lookup to accessible customers (H13)
        accessible_customer_ids = _get_accessible_customer_ids(request.user) if isinstance(request.user, User) else []
        customer = get_object_or_404(Customer, id=customer_id, id__in=accessible_customer_ids)
        product = get_object_or_404(Product, id=product_id)

        # Resolve price for selected period + currency
        price = product.get_price_for_period(currency_code, billing_period)
        if price is None:
            return render(
                request,
                "orders/partials/create_preview_totals.html",
                {
                    "error": True,
                    "message": f"No price for {currency_code} / {billing_period}",
                },
            )

        unit_cents = int(price.get_price_cents_for_period(billing_period))
        setup_cents = int(price.setup_cents)
        subtotal_cents = (unit_cents * quantity) + setup_cents

        # VAT calc per rules
        from .vat_rules import (  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import
            OrderVATCalculator,
        )

        billing = customer.get_billing_address()
        tax_profile = customer.get_tax_profile()
        country = billing_country_code(billing.country if billing else None)
        # The VAT number, never the CUI: a company can hold a CUI without being VAT-registered.
        vat_number = getattr(tax_profile, "vat_number", None)
        is_business = bool(getattr(customer, "company_name", ""))

        customer_vat_info: CustomerVATInfo = {
            "country": country,
            "is_business": is_business,
            "vat_number": vat_number,
            "customer_id": str(customer.id),
            "order_id": None,
        }
        # Inject per-customer overrides (must match order creation) so the staff
        # preview quotes the same VAT the persisted order will carry.
        if tax_profile is not None:
            customer_vat_info["is_vat_payer"] = tax_profile.is_vat_payer
            customer_vat_info["reverse_charge_eligible"] = tax_profile.reverse_charge_eligible
            from apps.billing.vies_evidence import vies_verified_for  # noqa: PLC0415

            customer_vat_info["vies_verified"] = vies_verified_for(
                tax_profile, customer_vat_info.get("vat_number"), billing_name=customer.get_billing_name()
            )
            customer_vat_info["vat_rate_reason"] = tax_profile.vat_rate_reason
            if tax_profile.vat_rate is not None:
                customer_vat_info["custom_vat_rate"] = tax_profile.vat_rate
        vat_result = OrderVATCalculator.calculate_vat(subtotal_cents=subtotal_cents, customer_info=customer_vat_info)

        context = {
            "error": False,
            "currency": currency_code,
            "quantity": quantity,
            "product": product,
            "billing_period": billing_period,
            "unit_cents": unit_cents,
            "setup_cents": setup_cents,
            "subtotal_cents": subtotal_cents,
            "vat_cents": int(vat_result.vat_cents),
            "total_cents": int(vat_result.total_cents),
            "vat_reasoning": vat_result.reasoning,
        }
        return render(request, "orders/partials/create_preview_totals.html", context)

    except SellingCurrencyChangedError as e:
        return render(
            request,
            "orders/partials/create_preview_totals.html",
            {"error": True, "message": str(e)},
            status=409,
        )
    except Exception as e:
        logger.error(f"🔥 [Orders] Preview error: {e}")
        return render(
            request,
            "orders/partials/create_preview_totals.html",
            {
                "error": True,
                "message": "Failed to calculate preview",
            },
        )


@staff_required_strict
@require_POST
def order_create_with_item(request: HttpRequest) -> HttpResponse:
    """
    ✨ Create order and first item in one transaction (staff UI).
    Uses server-side price resolution and VAT rules.
    """
    # Scope customer queryset to accessible customers (H13)
    accessible_customer_ids = _get_accessible_customer_ids(request.user) if isinstance(request.user, User) else []
    order_form = modelform_factory(Order, fields=["customer", "payment_method", "notes", "customer_notes"])
    form = order_form(request.POST)
    form.fields["customer"].queryset = Customer.objects.filter(id__in=accessible_customer_ids)
    if not form.is_valid():
        messages.error(request, _("❌ Please correct the errors below."))
        return redirect("orders:order_create")

    try:
        with transaction.atomic():
            policy = _submitted_selling_policy(request)
            # Create order (reuse logic from order_create)
            order = form.save(commit=False)
            order.currency_id = policy.currency_code
            customer = order.customer
            tax_profile = customer.get_tax_profile()
            billing_address = customer.get_billing_address()

            order.customer_email = customer.primary_email
            order.customer_name = customer.get_display_name()
            order.customer_company = customer.company_name
            order.customer_vat_id = tax_profile.vat_number if tax_profile else ""

            if billing_address:
                order.billing_address = {
                    "company_name": customer.company_name,
                    "line1": billing_address.address_line1,
                    "line2": billing_address.address_line2,
                    "city": billing_address.city,
                    "county": billing_address.county,
                    "postal_code": billing_address.postal_code,
                    "country": billing_address.country,
                    "vat_id": tax_profile.vat_number if tax_profile else "",
                    "contact_person": customer.get_display_name(),
                    "contact_email": customer.primary_email,
                    "contact_phone": customer.primary_phone,
                }
            else:
                order.billing_address = {
                    "company_name": customer.company_name,
                    "line1": "",
                    "line2": "",
                    "city": "",
                    "county": "",
                    "postal_code": "",
                    "country": operator_country(),
                    "vat_id": tax_profile.vat_number if tax_profile else "",
                    "contact_person": customer.get_display_name(),
                    "contact_email": customer.primary_email,
                    "contact_phone": customer.primary_phone,
                }

            order.subtotal_cents = 0
            order.tax_cents = 0
            order.total_cents = 0
            order.save()

            # First item fields
            product_id = request.POST.get("first_product")
            billing_period = request.POST.get("first_billing_period", "monthly")
            quantity = int(request.POST.get("first_quantity", 1) or 1)
            domain_name = (request.POST.get("first_domain_name") or "").strip()

            if product_id:
                product = get_object_or_404(Product, id=product_id)
                price = product.get_price_for_period(order.currency.code, billing_period)
                if not price:
                    raise ValueError(f"No price for {order.currency.code} / {billing_period}")

                # Build item
                from .models import OrderItem  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import

                item = OrderItem(
                    order=order,
                    product=product,
                    product_name=product.name,
                    product_type=product.product_type,
                    billing_period=billing_period,
                    quantity=quantity,
                    unit_price_cents=int(price.get_price_cents_for_period(billing_period)),
                    setup_cents=int(price.setup_cents),
                    tax_rate=_get_vat_rate_for_order(order),
                    config={"product_price_id": str(price.id)},
                    domain_name=domain_name,
                )
                # Save triggers total calc in model; but recalc order totals afterward too
                item.save()
                order.calculate_totals()

            messages.success(
                request,
                format_lazy(
                    _("✅ Order '{order_number}' created successfully. You can now add products."),
                    order_number=str(order.order_number),
                ),
            )
            return redirect("orders:order_detail", pk=order.id)

    except SellingCurrencyChangedError as e:
        form.add_error(None, e)
        return _render_order_create(request, form, accessible_customer_ids, status=409)
    except Exception as e:
        logger.error(f"🔥 [Orders] Error creating order with item: {e}")
        messages.error(request, _("❌ Error creating order with first item. Please try again."))
        return redirect("orders:order_create")


@staff_required_strict
def order_edit(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """
    ✏️ Edit existing order (staff only, limited to draft/pending orders)
    """
    order = get_object_or_404(Order, id=pk)

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    # Check if order has any editable fields
    editable_fields = order.get_editable_fields()
    if not editable_fields:
        messages.error(request, _("❌ This order cannot be edited in its current status."))
        return redirect("orders:order_detail", pk=pk)

    if request.method == "POST":
        # Determine which fields to process
        if editable_fields == ["*"]:
            # Exclude FSM-managed fields and internal fields from wildcard editing
            fsm_fields = {"status", "id", "created_at", "updated_at", "deleted_at"}
            valid_field_names = {
                f.name for f in Order._meta.get_fields() if hasattr(f, "column") and f.name not in fsm_fields
            }
            fields_to_update = [k for k in request.POST if k in valid_field_names]
        else:
            fields_to_update = [k for k in request.POST if k in editable_fields]

        updated_fields: list[str] = []
        for field_name in fields_to_update:
            value = request.POST.get(field_name)
            setattr(order, field_name, value)
            updated_fields.append(field_name)

        if updated_fields:
            # Only validate the fields that were actually changed — full_clean() would
            # fail on unrelated required fields (e.g., empty billing_address on legacy orders).
            all_field_names = {f.name for f in Order._meta.get_fields() if hasattr(f, "column")}
            exclude_from_validation = all_field_names - set(updated_fields)
            exclude_from_validation.add("status")  # FSM-protected, never validate via full_clean
            try:
                order.full_clean(exclude=list(exclude_from_validation))
            except ValidationError as e:
                for field, errors in e.message_dict.items():
                    for error in errors:
                        messages.error(request, f"❌ {field}: {error}")
                return redirect("orders:order_edit", pk=pk)

            order.save(update_fields=updated_fields)
            log_security_event(
                event_type="order_edit",
                details={"order": order.order_number, "fields": updated_fields},
                user_email=getattr(request.user, "email", None),
            )
            # M4 fix: Flag payment_method changes on non-draft orders — potential bypass vector.
            if "payment_method" in updated_fields and order.status != "draft":
                log_security_event(
                    event_type="payment_method_changed_non_draft",
                    details={
                        "order_id": str(order.id),
                        "order_number": order.order_number,
                        "order_status": order.status,
                        "payment_method": order.payment_method,
                    },
                    user_email=getattr(request.user, "email", None),
                )
            messages.success(request, _("✅ Order updated successfully."))
        else:
            messages.info(request, _("No changes were made."))

        return redirect("orders:order_detail", pk=pk)

    context = {
        "order": order,
        "editable_fields": editable_fields,
        "can_edit_all": editable_fields == ["*"],
        # Without the options the select held only its placeholder and saving posted "".
        "payment_method_options": _payment_method_options(),
        # The items section and its script are gated on these, as on the detail page.
        "is_staff": getattr(request.user, "is_staff_user", False),
        "can_edit": _staff_can_edit(request.user, order, editable_fields),
        "edit_mode": True,
    }

    return render(request, "orders/order_form.html", context)


@staff_required_strict
@require_POST
def order_change_status(request: HttpRequest, pk: uuid.UUID) -> JsonResponse:
    """
    🔄 Change order status (AJAX endpoint)
    """
    order = get_object_or_404(Order, id=pk)

    # Validate access
    if not isinstance(request.user, User) or not request.user.can_access_customer(order.customer):
        return json_error("Access denied")

    new_status = request.POST.get("status", "")
    notes = request.POST.get("notes", "")

    if not new_status:
        return json_error("Status is required")

    # H3 fix: Review gate transitions require admin/billing privileges.
    # @staff_required_strict only checks bool(staff_role); any staff can reach here.
    if order.status == "in_review" and new_status in ("provisioning", "cancelled"):
        user = request.user
        if not (user.is_superuser or user.staff_role in _REVIEW_APPROVE_ROLES):
            log_security_event(
                "review_gate_unauthorized_attempt",
                {"order_id": str(order.id), "staff_role": user.staff_role, "target": new_status},
                user_email=user.email,
            )
            return json_error("Only admin or billing staff can approve/reject orders under review")

    # Use service to change status
    status_data = StatusChangeData(new_status=new_status, notes=notes, changed_by=request.user)

    result = OrderService.update_order_status(order, status_data)

    if result.is_ok():
        return JsonResponse(
            {
                "success": True,
                "message": f"Order status changed to {new_status}",
                "new_status": new_status,
                "status_display": order.get_status_display(),
            }
        )
    # Handle error case - use hasattr to check for error attribute
    elif hasattr(result, "error"):
        return json_error(result.error)
    else:
        return json_error("Unknown error occurred")


@staff_required_strict
@require_POST
def order_cancel(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """
    ❌ Cancel an order
    """
    order = get_object_or_404(Order, id=pk)

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    # Check if order can be cancelled
    if order.status in ["completed", "cancelled"]:
        messages.error(request, _("❌ This order cannot be cancelled."))
        return redirect("orders:order_detail", pk=pk)

    # CODEX-5 fix: Review gate cancellation requires admin/billing privileges.
    # Consistent with order_change_status role guard (H3 fix).
    if order.status == "in_review":
        if not isinstance(request.user, User):
            return redirect("orders:order_detail", pk=pk)
        if not (request.user.is_superuser or request.user.staff_role in _REVIEW_APPROVE_ROLES):
            log_security_event(
                "review_gate_cancel_unauthorized",
                {"order_id": str(order.id), "staff_role": request.user.staff_role, "action": "cancel"},
                user_email=request.user.email,
            )
            messages.error(request, _("❌ Only admin or billing staff can cancel orders under review."))
            return redirect("orders:order_detail", pk=pk)

    notes = request.POST.get("cancellation_reason", "Order cancelled by staff")

    # Type guard: request.user is always User due to @staff_required_strict decorator
    changed_by = request.user if isinstance(request.user, User) else None

    status_data = StatusChangeData(new_status="cancelled", notes=notes, changed_by=changed_by)

    result = OrderService.update_order_status(order, status_data)

    if result.is_ok():
        messages.success(request, _("✅ Order has been cancelled."))
    # Handle error case - use hasattr to check for error attribute
    elif hasattr(result, "error"):
        messages.error(request, f"❌ Failed to cancel order: {result.error}")
    else:
        messages.error(request, "❌ Unknown error occurred while cancelling order")

    return redirect("orders:order_detail", pk=pk)


@billing_staff_api_required
@require_POST
def order_refund(request: HttpRequest, pk: uuid.UUID) -> JsonResponse:
    """
    💰 Refund an order (bidirectional with invoice refunds)
    """
    order = get_object_or_404(Order, id=pk)

    if not isinstance(request.user, User) or not request.user.can_access_customer(order.customer):
        return json_error("Access denied")

    refund_data: RefundData = {
        "refund_type": request.POST.get("refund_type", "full"),
        "idempotency_key": request.POST.get("idempotency_key", ""),
        # The staff modal posts `refund_reason` (templates/orders/order_detail.html:654).
        # Reading only `reason` discarded every selection and handed the service an empty
        # string, so no order refund has ever recorded the reason the operator chose.
        # `reason` stays accepted for non-form callers.
        "reason": (request.POST.get("refund_reason") or request.POST.get("reason") or "").strip(),
    }
    # The staff dialog posts `refund_amount` in major units (templates/orders/order_detail.html).
    # Reading only `amount_cents`, which the dialog never sends, fell back to the order total, so a
    # typed partial refund returned the whole order. `amount_cents` stays accepted for other callers.
    raw_amount_cents = (request.POST.get("amount_cents") or "").strip()
    if raw_amount_cents:
        # ASCII digits only: str.isdigit() accepts "²", which int() then rejects with a 500.
        if not re.fullmatch(r"[0-9]{1,19}", raw_amount_cents) or not 0 < int(raw_amount_cents) <= MAX_AMOUNT_CENTS:
            return json_error("Invalid or non-positive refund amount")
        refund_data["amount_cents"] = int(raw_amount_cents)
    elif refund_data["refund_type"] == "partial":
        try:
            refund_data["amount_cents"] = parse_major_units_to_cents(request.POST.get("refund_amount") or "")
        except ValueError:
            return json_error("Enter a positive refund amount with at most two decimal places")
    else:
        refund_data["amount_cents"] = order.total_cents

    refund_data["user_id"] = str(request.user.id)
    refund_data["user_email"] = request.user.email

    result = RefundService.refund_order(str(order.id), refund_data, actor=request.user)

    if result.is_ok():
        if result.unwrap().get("refund_status") == "failed":
            return json_error("Part of the refund still needs processing. Retry this request to finish it safely.")
        log_security_event(
            event_type="order_refund",
            details={"order": order.order_number, "refund_type": refund_data.get("refund_type")},
            user_email=getattr(request.user, "email", None),
        )
        return json_success("Refund processed successfully")
    else:
        return json_error(result.unwrap_err())


@login_required
@require_POST
def order_refund_request(request: HttpRequest, pk: uuid.UUID) -> JsonResponse:
    """
    🎫 Create a refund request ticket for an order (customer-facing)
    """

    order = get_object_or_404(Order, id=pk)

    # Validate access - user must be able to access this order's customer
    if not isinstance(request.user, User) or not request.user.can_access_customer(order.customer):
        return json_error("You do not have permission to request refunds for this order")

    # Only allow refund requests for completed or partially refunded orders
    if order.status != "completed":
        return json_error("Refund requests are only allowed for completed orders")

    try:
        refund_reason = request.POST.get("refund_reason", "").strip()
        refund_notes = request.POST.get("refund_notes", "").strip()

        if not refund_reason or not refund_notes:
            return json_error("All fields are required")

        # Map refund reason to user-friendly title
        reason_titles = {
            "customer_request": "General Customer Request",
            "service_failure": "Service Not Working",
            "quality_issue": "Quality Not As Expected",
            "technical_issue": "Technical Problems",
            "cancellation_request": "Want to Cancel Service",
            "duplicate_order": "Duplicate Order",
            "billing_error": "Billing Error",
            "policy_violation": "Service Policy Issue",
            "unsatisfied_service": "Not Satisfied with Service",
            "other": "Other Reason",
        }

        reason_title = reason_titles.get(refund_reason, "Refund Request")

        # Get or create billing category
        billing_category, _ = SupportCategory.objects.get_or_create(
            name="Billing",
            defaults={
                "name_en": "Billing",
                "description": "Billing and refund related issues",
                "icon": "credit-card",
                "color": "#10B981",
            },
        )

        # Create ticket
        ticket = Ticket.objects.create(
            title=f"Refund Request for Order {order.order_number}",
            description=f"""
REFUND REQUEST DETAILS
======================

Order Number: {order.order_number}
Order Total: {order.total_cents / 100:.2f} {order.currency}
Order Status: {order.get_status_display()}
Created Date: {timezone.localtime(order.created_at).strftime("%Y-%m-%d %H:%M")}

Refund Reason: {reason_title}

Customer Details:
{refund_notes}

---
This ticket was automatically created from a customer refund request.
            """.strip(),
            customer=order.customer,
            contact_person=request.user.get_full_name() or request.user.email,
            contact_email=request.user.email,
            contact_phone=getattr(request.user, "phone", ""),
            category=billing_category,
            priority="normal",
            status="open",
            source="web",
            created_by=request.user,
            # Link to order
            content_type=ContentType.objects.get_for_model(Order),
            object_id=str(order.id),
        )

        logger.info(
            f"🎫 Refund request ticket #{ticket.ticket_number} created for order {order.order_number} by user {request.user.email}"
        )

        return json_success(
            {
                "message": "Refund request submitted successfully",
                "ticket_number": ticket.ticket_number,
                "order_number": order.order_number,
            }
        )

    except Exception as e:
        logger.exception(f"Failed to create refund request ticket: {e}")
        return json_error("An unexpected error occurred while submitting your refund request")


# ===============================================================================
# PLACEHOLDER VIEWS - TO BE IMPLEMENTED
# ===============================================================================


@staff_required_strict
def order_pdf(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """📄 Generate order PDF (to be implemented)"""
    messages.info(request, _("PDF generation will be implemented next."))
    return redirect("orders:order_detail", pk=pk)


@staff_required_strict
def order_send(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """📧 Send order by email (to be implemented)"""
    messages.info(request, _("Email sending will be implemented next."))
    return redirect("orders:order_detail", pk=pk)


@staff_required_strict
def order_provision(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """⚙️ Provision order services (to be implemented)"""
    messages.info(request, _("Service provisioning will be implemented next."))
    return redirect("orders:order_detail", pk=pk)


@staff_required_strict
def order_items_list(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """
    📋 HTMX-powered order items list with real-time updates
    Returns order items partial for dynamic loading and manipulation
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return redirect("users:login")

    order = get_object_or_404(
        Order.objects.select_related("customer", "currency").prefetch_related("items__product", "items__service"), id=pk
    )

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    # Get order items with related data
    items = order.items.select_related("product").order_by("created_at")

    # Calculate totals for display
    order.calculate_totals()

    is_staff = request.user.is_staff_user
    context = {
        "order": order,
        "items": items,
        "can_edit": _staff_can_edit(request.user, order, order.get_editable_fields()),
        "is_staff": is_staff,
        # The edit page refetches this list after an add or edit and asks to keep its controls.
        # It only chooses which buttons render; every item endpoint checks access itself.
        "edit_mode": request.GET.get("mode") == "edit",
        "can_fulfil_lines": _can_fulfil_lines(request.user),
    }

    # Return partial template for HTMX requests
    template = "orders/partials/order_items_list.html"
    return render(request, template, context)


def _process_order_item_creation(
    form: ModelForm[Any], order: Order, pk: uuid.UUID, request: HttpRequest
) -> HttpResponse:
    """Process the creation of a new order item with proper price override logic"""
    try:
        with transaction.atomic():
            order = Order.objects.select_for_update().get(pk=order.pk)
            if not order.can_edit_items:
                return json_error("This order's confirmed prices cannot be changed. Cancel it and create a new order.")
            # Create order item
            item = form.save(commit=False)
            item.order = order
            _apply_posted_billing_period(item, request)

            # Get product and pricing information
            product = item.product
            reference = _catalog_reference_cents(
                product.get_price_for_period(order.currency.code, item.billing_period), item.billing_period
            )

            if not item.unit_price_cents or item.unit_price_cents <= 0:
                if reference[0] is None:
                    return json_error(
                        f"No pricing available for {product.name} in {order.currency.code}. Please enter a manual price."
                    )
                item.unit_price_cents = reference[0]
                logger.info(f"💰 [Orders] Using product default unit price: {reference[0]} cents")

            if item.setup_cents is None:
                item.setup_cents = reference[1]

            price_error, overrides = _validate_item_price_overrides(
                item,
                reference,
                request,
                checked=_ITEM_PRICE_FIELDS,
                context=f"order_item_create:{order.order_number}",
            )
            if price_error:
                return price_error

            # Calculate VAT for Romanian customers
            tax_rate = _get_vat_rate_for_order(order)
            item.tax_rate = tax_rate

            # Save the item (totals will be calculated in save method)
            item.save()
            _audit_price_overrides(item, reference, overrides, request)

            # Recalculate order totals
            order.calculate_totals()

            logger.info(
                f"✅ [Orders] Added item {product.name} to order {order.order_number} with final pricing: {item.unit_price_cents}¢ + {item.setup_cents}¢ setup"
            )

            # Return updated items list for HTMX, redirect otherwise
            if request.headers.get("HX-Request"):
                return order_items_list(request, pk)
            return redirect("orders:order_detail", pk=order.id)

    except Exception as e:
        logger.error(f"🔥 [Orders] Error adding item to order {order.order_number}: {e}")
        return json_error("Failed to add item to order")


@staff_required_strict
def order_item_create(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """
    ✨ Add new order item with VAT calculation and Romanian compliance
    HTMX endpoint for dynamic item addition
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return redirect("users:login")

    order = get_object_or_404(Order, id=pk)

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    # Check if order can be edited
    if not order.can_edit_items:
        return json_error("Order cannot be modified in current status")

    # Dynamic form creation for OrderItem
    order_item_form = modelform_factory(
        OrderItem,
        fields=["product", "quantity", "unit_price_cents", "setup_cents", "config", "domain_name"],
    )

    if request.method == "POST":
        form = order_item_form(request.POST)
        if form.is_valid():
            return _process_order_item_creation(form, order, pk, request)

        # Form validation failed
        errors: list[str] = []
        for field, field_errors in form.errors.items():
            errors.extend(f"{field}: {error}" for error in field_errors)
        return json_error("Validation failed: " + "; ".join(errors))

    # GET request - show form
    return _render_order_item_form(request, order_item_form(), order, action="create")


def _render_order_item_form(
    request: HttpRequest, form: ModelForm[Any], order: Order, item: OrderItem | None = None, action: str = "create"
) -> HttpResponse:
    """Render the order item form with all necessary context"""
    # Get available products
    products = Product.objects.filter(is_active=True).order_by("name")

    # Convert billing period choices to component format
    # Only periods an order can be fulfilled with: a two- or three-year item has no service cycle.
    period_labels = {
        "once": _("One Time"),
        "monthly": _("Monthly"),
        "quarterly": _("Quarterly"),
        "semiannual": _("Semi-Annual"),
        "annual": _("Annual"),
    }
    billing_period_choices = [(period, period_labels[period]) for period in ORDERABLE_BILLING_PERIODS]

    billing_period_options = [{"value": choice[0], "label": str(choice[1])} for choice in billing_period_choices]

    # Create product options with pricing data for auto-population
    product_options = []
    for product in products:
        # The catalog price per period, computed as the server computes it when the item is
        # saved, so an automatically filled price is never judged an override. A period the
        # product has no price for is left out and needs a manual price.
        product_price = product.get_price_for_currency(order.currency.code)
        prices_data = {}
        for period, _label in billing_period_choices:
            unit_cents, setup_cents = _catalog_reference_cents(product_price, period)
            if unit_cents is not None:
                prices_data[period] = {"unit_cents": unit_cents, "setup_cents": setup_cents}

        product_options.append(
            {
                "value": product.id,
                "label": f"{product.name} ({product.get_product_type_display()})",
                "data": {
                    "product_type": product.product_type,
                    # The script compares strings: a Python bool would render "True".
                    "requires_domain": "true" if product.requires_domain else "false",
                    "prices": json.dumps(prices_data),  # JSON-encoded pricing data for auto-population
                    # The product's setup fee, the server's reference even for a period with no price.
                    "setup_cents": product_price.setup_cents if product_price else 0,
                },
            }
        )

    context = {
        "form": form,
        "order": order,
        "item": item,
        "products": products,
        "product_options": product_options,
        "billing_period_options": billing_period_options,
        "selected_billing_period": item.billing_period if item else "monthly",
        "action": action,
        "vat_preview": _vat_preview(order, item),
    }

    # Check if this is a request from expandable row (check for inline parameter or HX-Request header)
    is_inline_request = (
        request.headers.get("HX-Request")
        or request.GET.get("inline") == "true"
        or "expandable" in request.headers.get("HX-Trigger", "")
    )

    # Use inline template for expandable rows, full modal template otherwise
    template = "orders/partials/order_item_inline_form.html" if is_inline_request else "orders/order_item_form.html"

    return render(request, template, context)


def _handle_unit_price_update(
    updated_item: OrderItem,
    form: ModelForm[OrderItem],
    reference: tuple[int | None, int],
    pricing_basis_changed: bool,
) -> None:
    """Use the catalog unit price when the pricing basis changes without a manual edit."""
    if "unit_price_cents" in form.changed_data:
        logger.info(f"💰 [Orders] Using manual override unit price: {updated_item.unit_price_cents} cents")
    elif pricing_basis_changed:
        if reference[0] is not None:
            updated_item.unit_price_cents = reference[0]
            logger.info(f"💰 [Orders] Auto-updated unit price from product: {reference[0]} cents")
        else:
            logger.warning(
                f"⚠️ [Orders] No product pricing available for {updated_item.product.name}, "
                f"keeping existing price: {updated_item.unit_price_cents} cents"
            )


def _handle_setup_fee_update(
    updated_item: OrderItem,
    form: ModelForm[OrderItem],
    reference: tuple[int | None, int],
    pricing_basis_changed: bool,
) -> None:
    """Use the catalog setup fee when the pricing basis changes without a manual edit."""
    if "setup_cents" in form.changed_data:
        logger.info(f"🛠️ [Orders] Using manual override setup fee: {updated_item.setup_cents} cents")
    elif pricing_basis_changed:
        updated_item.setup_cents = reference[1]
        logger.info(f"🛠️ [Orders] Auto-updated setup fee from product: {reference[1]} cents")


def _process_order_item_update(form: ModelForm[Any], order: Order, pk: uuid.UUID, request: HttpRequest) -> HttpResponse:
    """Process the update of an existing order item with proper price override logic"""
    try:
        with transaction.atomic():
            order = Order.objects.select_for_update().get(pk=order.pk)
            if not order.can_edit_items:
                return json_error("This order's confirmed prices cannot be changed. Cancel it and create a new order.")
            # Update order item
            # The period before this request, read before anything below can change it.
            original_config = form.initial.get("config")
            original_period = (
                str(original_config.get("billing_period", "monthly"))
                if isinstance(original_config, dict)
                else "monthly"
            )
            updated_item = form.save(commit=False)
            _apply_posted_billing_period(updated_item, request)

            # Get product and pricing information
            product = updated_item.product

            # Check what fields were changed
            product_changed = "product" in form.changed_data
            billing_period_changed = updated_item.billing_period != original_period
            pricing_basis_changed = product_changed or billing_period_changed

            # INDUSTRY STANDARD PRICING LOGIC FOR UPDATES:
            # 1. If user manually changed prices - use those (OVERRIDE)
            # 2. If product/billing period changed but prices not manually changed - auto-update from product
            # 3. If only other fields changed - keep existing prices
            # 4. Always respect manual price edits

            # Get product default pricing for reference
            product_price = product.get_price_for_period(order.currency.code, updated_item.billing_period)

            reference = _catalog_reference_cents(product_price, updated_item.billing_period)

            _handle_unit_price_update(updated_item, form, reference, pricing_basis_changed)
            _handle_setup_fee_update(updated_item, form, reference, pricing_basis_changed)

            price_error, overrides = _validate_item_price_overrides(
                updated_item,
                reference,
                request,
                checked=_ITEM_PRICE_FIELDS
                if pricing_basis_changed
                else _ITEM_PRICE_FIELDS.intersection(form.changed_data),
                context=f"order_item_edit:{order.order_number}",
            )
            if price_error:
                return price_error

            # Recalculate VAT if customer-related or product changed
            if product_changed or billing_period_changed:
                tax_rate = _get_vat_rate_for_order(order)
                updated_item.tax_rate = tax_rate

            # Save the updated item (totals will be calculated in save method)
            updated_item.save()
            _audit_price_overrides(updated_item, reference, overrides, request)

            # Recalculate order totals
            order.calculate_totals()

            logger.info(
                f"✅ [Orders] Updated item {product.name} in order {order.order_number} with final pricing: {updated_item.unit_price_cents}¢ + {updated_item.setup_cents}¢ setup"
            )

            # Return updated items list for HTMX
            return order_items_list(request, pk)

    except Exception as e:
        logger.error(f"🔥 [Orders] Error updating item in order {order.order_number}: {e}")
        return json_error("Failed to update order item")


@staff_required_strict
def order_item_edit(request: HttpRequest, pk: uuid.UUID, item_pk: uuid.UUID) -> HttpResponse:
    """
    ✏️ Edit existing order item with inline editing capabilities
    HTMX endpoint for dynamic item updates
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return redirect("users:login")

    order = get_object_or_404(Order, id=pk)

    # Validate access
    if access_denied := _validate_order_access(request, order):
        return access_denied

    # Check if order can be edited
    if not order.can_edit_items:
        return json_error("Order cannot be modified in current status")

    item = get_object_or_404(OrderItem, id=item_pk, order=order)

    # Dynamic form creation for OrderItem
    order_item_form = modelform_factory(
        OrderItem,
        fields=["product", "quantity", "unit_price_cents", "setup_cents", "config", "domain_name"],
    )

    if request.method == "POST":
        form = order_item_form(request.POST, instance=item)
        if form.is_valid():
            return _process_order_item_update(form, order, pk, request)

        # Form validation failed
        errors: list[str] = []
        for field, field_errors in form.errors.items():
            errors.extend(f"{field}: {error}" for error in field_errors)
        return json_error("Validation failed: " + "; ".join(errors))

    # GET request - show form
    form = order_item_form(instance=item)
    return _render_order_item_form(request, form, order, item=item, action="edit")


@staff_required_strict
@require_POST
def order_item_delete(request: HttpRequest, pk: uuid.UUID, item_pk: uuid.UUID) -> JsonResponse:
    """
    🗑️ Delete order item with AJAX confirmation
    Returns success response for HTMX handling
    """
    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return json_error("Authentication required")

    order = get_object_or_404(Order, id=pk)

    # Validate access
    if not request.user.can_access_customer(order.customer):
        return json_error("Access denied")

    # Check if order can be edited
    if not order.can_edit_items:
        return json_error("Order cannot be modified in current status")

    try:
        item = get_object_or_404(OrderItem, id=item_pk, order=order)
        product_name = item.product_name

        with transaction.atomic():
            order = Order.objects.select_for_update().get(pk=order.pk)
            if not order.can_edit_items:
                return json_error("This order's confirmed prices cannot be changed. Cancel it and create a new order.")
            # Delete the item
            item.delete()

            # Recalculate order totals
            order.calculate_totals()

            logger.info(f"✅ [Orders] Deleted item {product_name} from order {order.order_number}")

            return json_success(
                {
                    "message": f"Item {product_name} removed from order",
                    "order_total": str(order.total),
                    "order_total_cents": order.total_cents,
                    "item_count": order.items.count(),
                }
            )

    except Exception as e:
        logger.error(f"🔥 [Orders] Error deleting item from order {order.order_number}: {e}")
        return json_error("Failed to delete order item")


@staff_required_strict
def order_duplicate(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """📋 Duplicate order (to be implemented)"""
    messages.info(request, _("Order duplication will be implemented next."))
    return redirect("orders:order_detail", pk=pk)


@staff_required_strict
def order_to_invoice(request: HttpRequest, pk: uuid.UUID) -> HttpResponse:
    """🧾 Convert order to invoice (to be implemented)"""
    messages.info(request, _("Order to invoice conversion will be implemented next."))
    return redirect("orders:order_detail", pk=pk)


@staff_required_strict
def order_reports(request: HttpRequest) -> HttpResponse:
    """📊 Order reports and analytics (to be implemented)"""
    messages.info(request, _("Order reports will be implemented next."))
    return redirect("orders:order_list")


@staff_required_strict
def order_export(request: HttpRequest) -> HttpResponse:
    """📤 Export orders (to be implemented)"""
    messages.info(request, _("Order export will be implemented next."))
    return redirect("orders:order_list")


# ===============================================================================
# CART OPERATIONS - CUSTOMER SHOPPING CART 🛒
# ===============================================================================


@login_required
@transaction.atomic
def cart_update(  # noqa: PLR0911  # Complexity: multi-step business logic
    request: HttpRequest,
) -> HttpResponse:  # Complexity: order processing pipeline  # Complexity: multi-step business logic
    """
    📝 Update cart item quantity via HTMX
    """
    if request.method != "POST":
        return HttpResponse("Method not allowed", status=405)

    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return HttpResponse("Authentication required", status=401)

    try:
        customer = request.user.primary_customer
        if not customer:
            return HttpResponse("No customer profile", status=400)

        item_id = request.POST.get("item_id")
        quantity = int(request.POST.get("quantity", 1))

        if not item_id or quantity < 1:
            return HttpResponse("Invalid parameters", status=400)

        # Get cart order and item
        cart_order = Order.objects.select_for_update().filter(customer=customer, status="draft").first()

        if not cart_order:
            return HttpResponse("Cart not found", status=404)

        if not cart_order.can_edit_items:
            return HttpResponse("Confirmed order prices cannot be changed", status=400)

        cart_item = get_object_or_404(OrderItem, id=item_id, order=cart_order)

        # Update quantity
        cart_item.quantity = quantity
        cart_item.save()

        # Recalculate totals
        cart_order.calculate_totals()
        cart_order.save()

        # Return updated cart partial
        context = {
            "cart_order": cart_order,
            "customer": customer,
        }
        return render(request, "orders/cart/cart_items_partial.html", context)

    except Exception as e:
        logger.error(f"🔥 [Cart] Error updating cart item: {e}")
        return HttpResponse("Update error", status=500)


@login_required
@transaction.atomic
def cart_remove(  # noqa: PLR0911  # Complexity: multi-step business logic
    request: HttpRequest,
) -> HttpResponse:  # Complexity: order processing pipeline  # Complexity: multi-step business logic
    """
    🗑️ Remove item from cart via HTMX
    """
    if request.method != "POST":
        return HttpResponse("Method not allowed", status=405)

    # Type guard for authenticated user
    if not isinstance(request.user, User):
        return HttpResponse("Authentication required", status=401)

    try:
        customer = request.user.primary_customer
        if not customer:
            return HttpResponse("No customer profile", status=400)

        item_id = request.POST.get("item_id")
        if not item_id:
            return HttpResponse("Invalid parameters", status=400)

        # Get cart order and item
        cart_order = Order.objects.select_for_update().filter(customer=customer, status="draft").first()

        if not cart_order:
            return HttpResponse("Cart not found", status=404)

        if not cart_order.can_edit_items:
            return HttpResponse("Confirmed order prices cannot be changed", status=400)

        cart_item = get_object_or_404(OrderItem, id=item_id, order=cart_order)

        # Remove item
        cart_item.delete()

        # Recalculate totals
        cart_order.calculate_totals()
        cart_order.save()

        # Return updated cart partial
        context = {
            "cart_order": cart_order,
            "customer": customer,
        }
        return render(request, "orders/cart/cart_items_partial.html", context)

    except Exception as e:
        logger.error(f"🔥 [Cart] Error removing cart item: {e}")
        return HttpResponse("Remove error", status=500)
