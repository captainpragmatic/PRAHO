# ===============================================================================
# BILLING API VIEWS - CUSTOMER INVOICE OPERATIONS 💳
# ===============================================================================

import logging
import uuid
from decimal import Decimal, InvalidOperation
from typing import Any

from django.core.exceptions import ValidationError
from django.db.models import CharField, Q, QuerySet, Value
from django.http import HttpRequest, HttpResponse
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from apps.api.secure_auth import (
    BILLING_ROLES,
    _uniform_error_response,
    public_api_endpoint,
    require_customer_authentication,
    require_customer_role_in,
)
from apps.api.step_up import step_up_refusal
from apps.billing.models import Currency, Invoice
from apps.billing.pdf_generators import RomanianProformaPDFGenerator
from apps.billing.proforma_models import ProformaInvoice
from apps.billing.recurring_authorization_service import RecurringPaymentAuthorizationService
from apps.billing.recurring_models import RecurringPaymentAuthorization
from apps.billing.subscription_models import Subscription
from apps.common.http import mark_download
from apps.common.request_ip import get_safe_client_ip
from apps.common.types import Err
from apps.customers.models import Customer, CustomerPaymentMethod
from apps.settings.services import SettingsService
from apps.users.models import User

from .serializers import (
    CurrencySerializer,
    GiftCardTenderSerializer,
    InvoiceDetailSerializer,
    InvoiceListSerializer,
    InvoiceSummarySerializer,
    ProformaDetailSerializer,
    ProformaListSerializer,
)

logger = logging.getLogger(__name__)

_INVOICE_STATUSES = {value for value, _label in Invoice.STATUS_CHOICES}
_PROFORMA_STATUSES = {value for value, _label in ProformaInvoice.STATUS_CHOICES}
_UNPAID_INVOICE_STATUSES = {"draft", "issued", "overdue"}
_MAX_AMOUNT_SEARCH_LENGTH = 32


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_role_in(*BILLING_ROLES)
def gift_card_payment_api(request: HttpRequest, customer: Customer) -> Response:
    """Spend an existing gift-card balance against a customer-owned document."""
    from apps.promotions.gift_cards import pay_document  # noqa: PLC0415

    serializer = GiftCardTenderSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    model = Invoice if data["document_type"] == "invoice" else ProformaInvoice
    document = model.objects.filter(customer=customer, number=data["document_number"]).first()
    if document is None:
        return _error("Billing document not found", status.HTTP_404_NOT_FOUND)
    try:
        result = pay_document(
            data["code"],
            document,
            customer,
            str(data["operation_key"]),
            data.get("amount_cents"),
            actor=getattr(request, "_customer_user", None),
        )
    except ValidationError as exc:
        return _error("; ".join(exc.messages))
    return Response(result)


def _request_actor(request: HttpRequest) -> User | None:
    """Resolve actor from the already HMAC-validated signed request body."""
    data = request.data if hasattr(request, "data") else {}
    user_id = _positive_int(data.get("user_id"))
    if user_id is None:
        return None
    return User.objects.filter(id=user_id, is_active=True).first()


def _error(message: str, response_status: int = status.HTTP_400_BAD_REQUEST) -> Response:
    return Response({"success": False, "error": message}, status=response_status)


def _billing_actor(request: HttpRequest, customer: Customer) -> tuple[User | None, Response | None]:
    actor = _request_actor(request)
    if actor is None:
        return None, _error("Authentication required", status.HTTP_401_UNAUTHORIZED)
    role = RecurringPaymentAuthorizationService.validate_customer_billing_principal(customer, actor)
    if role.is_err():
        return None, _uniform_error_response()
    return actor, None


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    try:
        parsed = int(value)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def _uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        return None


def _active_card_methods(customer: Customer) -> QuerySet[CustomerPaymentMethod]:
    return (
        CustomerPaymentMethod.objects.filter(
            customer=customer,
            method_type="stripe_card",
            is_active=True,
            deleted_at__isnull=True,
        )
        .defer("bank_details")
        .order_by("-is_default", "created_at")
    )


def _amount_search_cents(search: str) -> set[int]:
    """Interpret numeric searches as both displayed currency units and raw cents."""
    normalized = search.strip().replace(" ", "").replace(",", ".")
    if len(normalized) > _MAX_AMOUNT_SEARCH_LENGTH:
        return set()
    try:
        amount = Decimal(normalized)
    except InvalidOperation:
        return set()
    if not amount.is_finite() or amount < 0 or amount > Decimal("90000000000000000"):
        return set()

    cents = amount * 100
    matches = {int(cents)} if cents == cents.to_integral_value() else set()
    if normalized.isdigit():
        matches.add(int(normalized))
    return matches


def _filter_document_queryset[DocumentT: (Invoice, ProformaInvoice)](
    queryset: QuerySet[DocumentT],
    *,
    document_label: str,
    status_filter: str,
    valid_statuses: set[str],
    search: str,
) -> QuerySet[DocumentT]:
    if status_filter:
        queryset = queryset.filter(status=status_filter) if status_filter in valid_statuses else queryset.none()

    if search:
        predicate = (
            Q(number__icontains=search)
            | Q(status__icontains=search)
            | Q(bill_to_name__icontains=search)
            | Q(bill_to_email__icontains=search)
            | Q(lines__description__icontains=search)
        )
        if search.casefold() in {document_label, f"{document_label}s"}:
            predicate |= Q(pk__isnull=False)
        if queryset.model is ProformaInvoice:
            predicate |= Q(notes__icontains=search)
        amount_matches = _amount_search_cents(search)
        if amount_matches:
            predicate |= Q(total_cents__in=amount_matches)
        queryset = queryset.filter(predicate).distinct()

    return queryset


def _serialize_document_page(
    rows: list[dict[str, Any]],
    invoice_queryset: QuerySet[Invoice],
    proforma_queryset: QuerySet[ProformaInvoice],
) -> list[dict[str, Any]]:
    invoice_ids = [row["id"] for row in rows if row["document_type"] == "invoice"]
    proforma_ids = [row["id"] for row in rows if row["document_type"] == "proforma"]
    invoices = {
        invoice.id: dict(InvoiceListSerializer(invoice).data)
        for invoice in invoice_queryset.filter(id__in=invoice_ids).select_related("currency")
    }
    proformas = {
        proforma.id: dict(ProformaListSerializer(proforma).data)
        for proforma in proforma_queryset.filter(id__in=proforma_ids).select_related("currency")
    }

    documents = []
    for row in rows:
        document_type = row["document_type"]
        document = (invoices if document_type == "invoice" else proformas)[row["id"]]
        document["document_type"] = document_type
        documents.append(document)
    return documents


def _serialize_recurring_overview(customer: Customer) -> dict[str, Any]:
    active_authorizations = {
        authorization.payment_method_id: authorization
        for authorization in RecurringPaymentAuthorization.objects.filter(
            customer=customer,
            status="active",
        )
        .select_related("payment_method")
        .defer("payment_method__bank_details")
    }
    payment_methods = []
    for method in _active_card_methods(customer):
        authorization = active_authorizations.get(method.id)
        payment_methods.append(
            {
                "id": method.id,
                "display_name": method.display_name,
                "last_four": method.last_four,
                "is_default": method.is_default,
                "authorization": (
                    {
                        "id": str(authorization.id),
                        "status": authorization.status,
                        "terms_version": authorization.terms_version,
                        "granted_at": authorization.granted_at.isoformat() if authorization.granted_at else None,
                    }
                    if authorization
                    else None
                ),
            }
        )

    subscription_records = (
        Subscription.objects.filter(customer=customer)
        .select_related("product", "service", "payment_authorization")
        .order_by("subscription_number")
    )
    subscriptions = []
    for subscription in subscription_records:
        service = subscription.service
        subscriptions.append(
            {
                "id": str(subscription.id),
                "number": subscription.subscription_number,
                "name": service.service_name if service is not None else subscription.product.name,
                "status": subscription.status,
                "billing_cycle": subscription.billing_cycle,
                "auto_payment_enabled": subscription.auto_payment_enabled,
                "authorization_id": (
                    str(subscription.payment_authorization_id) if subscription.payment_authorization_id else None
                ),
                "cancel_at_period_end": subscription.cancel_at_period_end,
            }
        )
    return {
        "success": True,
        "terms_version": RecurringPaymentAuthorizationService.TERMS_VERSION,
        "terms_text": RecurringPaymentAuthorizationService.TERMS_TEXT,
        "payment_methods": payment_methods,
        "subscriptions": subscriptions,
    }


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def recurring_payments_overview_api(request: HttpRequest, customer: Customer) -> Response:
    """Return safe mandate and per-subscription enrollment state."""
    _actor, auth_error = _billing_actor(request, customer)
    if auth_error is not None:
        return auth_error
    return Response(_serialize_recurring_overview(customer))


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def begin_recurring_authorization_api(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911  # one per refusal
    actor, auth_error = _billing_actor(request, customer)
    if auth_error is not None:
        return auth_error
    assert actor is not None
    method_id = _positive_int(request.data.get("payment_method_id"))
    if method_id is None:
        return _error("Invalid saved payment method")
    method = _active_card_methods(customer).filter(id=method_id).first()
    if method is None:
        return _error("Saved payment method not found", status.HTTP_404_NOT_FOUND)
    # The authorization lets the card be charged later without the cardholder (ADR-0017 section 7).
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal
    try:
        publishable_key = SettingsService.get_setting("integrations.stripe_publishable_key", default="")
    except Exception:
        publishable_key = ""
    if not publishable_key:
        return _error("Stripe publishable key is not configured", status.HTTP_503_SERVICE_UNAVAILABLE)
    result = RecurringPaymentAuthorizationService.begin(
        customer=customer,
        payment_method=method,
        actor=actor,
        terms_accepted=request.data.get("terms_accepted") is True,
        accepted_terms_version=str(request.data.get("terms_version", "")),
    )
    if result.is_err():
        return _error(result.unwrap_err())
    payload = result.unwrap()
    return Response({"success": True, **payload, "publishable_key": str(publishable_key)})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def complete_recurring_authorization_api(request: HttpRequest, customer: Customer) -> Response:
    actor, auth_error = _billing_actor(request, customer)
    if auth_error is not None:
        return auth_error
    assert actor is not None
    method_id = _positive_int(request.data.get("payment_method_id"))
    if method_id is None:
        return _error("Invalid saved payment method")
    method = _active_card_methods(customer).filter(id=method_id).first()
    if method is None:
        return _error("Saved payment method not found", status.HTTP_404_NOT_FOUND)
    result = RecurringPaymentAuthorizationService.complete(
        customer=customer,
        payment_method=method,
        setup_intent_id=str(request.data.get("setup_intent_id", "")),
        actor=actor,
        ip_address=get_safe_client_ip(request),
        user_agent=request.headers.get("User-Agent", ""),
    )
    if result.is_err():
        return _error(result.unwrap_err())
    return Response({"success": True, "authorization_id": str(result.unwrap().id)})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def withdraw_recurring_authorization_api(request: HttpRequest, customer: Customer) -> Response:
    actor, auth_error = _billing_actor(request, customer)
    if auth_error is not None:
        return auth_error
    assert actor is not None
    authorization_id = _uuid(request.data.get("authorization_id"))
    if authorization_id is None:
        return _error("Invalid recurring-payment authorization")
    authorization = RecurringPaymentAuthorization.objects.filter(id=authorization_id, customer=customer).first()
    if authorization is None:
        return _error("Recurring-payment authorization not found", status.HTTP_404_NOT_FOUND)
    result = RecurringPaymentAuthorizationService.withdraw(
        authorization=authorization,
        actor=actor,
        reason="Customer withdrew authorization in the portal",
    )
    if result.is_err():
        return _error(result.unwrap_err())
    return Response({"success": True})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def subscription_auto_payment_api(request: HttpRequest, customer: Customer) -> Response:
    actor, auth_error = _billing_actor(request, customer)
    if auth_error is not None:
        return auth_error
    assert actor is not None
    enabled_value = request.data.get("enabled")
    subscription_id = _uuid(request.data.get("subscription_id"))
    if subscription_id is None or not isinstance(enabled_value, bool):
        return _error("Invalid automatic-payment request")
    subscription = Subscription.objects.filter(id=subscription_id, customer=customer).first()
    if subscription is None:
        return _error("Subscription not found", status.HTTP_404_NOT_FOUND)
    enabled = enabled_value
    authorization = None
    if enabled:
        authorization_id = _uuid(request.data.get("authorization_id"))
        if authorization_id is None:
            return _error("Invalid recurring-payment authorization")
        authorization = RecurringPaymentAuthorization.objects.filter(
            id=authorization_id, customer=customer, status="active"
        ).first()
    result = RecurringPaymentAuthorizationService.set_subscription_auto_payment(
        subscription=subscription,
        authorization=authorization,
        enabled=enabled,
        actor=actor,
    )
    if result.is_err():
        return _error(result.unwrap_err())
    return Response({"success": True, "auto_payment_enabled": result.unwrap().auto_payment_enabled})


# ===============================================================================
# CUSTOMER INVOICE LIST API 📋
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # No permissions required (auth handled by secure_auth)
@require_customer_role_in(*BILLING_ROLES)
def customer_invoices_api(request: HttpRequest, customer: Customer) -> Response:
    """
    📋 Customer Invoice List API

    POST /api/billing/invoices/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_invoices",
        "timestamp": 1699999999,
        "status": "issued",  // optional filter
        "page": 1,         // optional pagination
        "limit": 20        // optional limit
    }

    Response:
    {
        "success": true,
        "invoices": [
            {
                "id": 123,
                "number": "INV-000123",
                "status": "issued",
                "total_cents": 15000,
                "currency": {
                    "code": "RON",
                    "symbol": "lei"
                },
                "due_at": "2024-01-15T00:00:00Z",
                "created_at": "2024-01-01T10:30:00Z",
                "is_overdue": false
            }
        ],
        "pagination": {
            "current_page": 1,
            "total_pages": 3,
            "total_items": 45,
            "has_next": true,
            "has_previous": false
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

        # Build query for customer's invoices
        invoices_qs = (
            Invoice.objects.filter(customer=customer).exclude(number__isnull=True).select_related("currency")
        )  # unnumbered = not yet issued by its provider, so not customer-visible

        # Apply status filter if provided in request body
        status_filter = request_data.get("status")
        if status_filter and status_filter in ["draft", "issued", "paid", "overdue", "void", "refunded"]:
            invoices_qs = invoices_qs.filter(status=status_filter)

        # Apply pagination from request body
        page = max(1, int(request_data.get("page", 1)))
        limit = min(100, max(1, int(request_data.get("limit", 20))))

        total_items = invoices_qs.count()
        total_pages = (total_items + limit - 1) // limit
        offset = (page - 1) * limit

        invoices = invoices_qs.order_by("-created_at")[offset : offset + limit]

        # Serialize data
        serializer = InvoiceListSerializer(invoices, many=True)

        logger.info(f"✅ [Billing API] Returned {len(invoices)} invoices for customer {customer.company_name}")

        return Response(
            {
                "success": True,
                "invoices": serializer.data,
                "pagination": {
                    "current_page": page,
                    "total_pages": total_pages,
                    "total_items": total_items,
                    "has_next": page < total_pages,
                    "has_previous": page > 1,
                    "limit": limit,
                },
            }
        )

    except Exception as e:
        logger.error(f"🔥 [Billing API] Invoice list error: {e}")
        return Response(
            {"success": False, "error": "Invoice service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# CUSTOMER BILLING DOCUMENT LIST API 📄
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_role_in(*BILLING_ROLES)
def customer_billing_documents_api(request: HttpRequest, customer: Customer) -> Response:
    """Return one authoritative, filtered page across invoices and proformas."""
    try:
        request_data = request.data if hasattr(request, "data") else {}
        page = _positive_int(request_data.get("page")) or 1
        limit = min(100, _positive_int(request_data.get("limit")) or 20)
        document_type = str(request_data.get("document_type", "all")).strip()
        document_type = document_type if document_type in {"all", "invoice", "proforma"} else "all"
        status_filter = str(request_data.get("status") or "").strip()
        search = str(request_data.get("search") or "").strip()[:200]

        # An invoice awaiting its provider has no legal number yet. It is not a
        # document the customer can be shown, quoted or asked to pay against, and
        # serving it would put `number: null` on the wire. Excluded until issued.
        invoice_base = Invoice.objects.filter(customer=customer).exclude(number__isnull=True)
        proforma_base = ProformaInvoice.objects.filter(customer=customer)
        invoice_count = invoice_base.count()
        proforma_count = proforma_base.count()
        unpaid_invoice_count = invoice_base.filter(status__in=_UNPAID_INVOICE_STATUSES).count()

        invoice_queryset = _filter_document_queryset(
            invoice_base,
            document_label="invoice",
            status_filter=status_filter,
            valid_statuses=_INVOICE_STATUSES,
            search=search,
        )
        proforma_queryset = _filter_document_queryset(
            proforma_base,
            document_label="proforma",
            status_filter=status_filter,
            valid_statuses=_PROFORMA_STATUSES,
            search=search,
        )
        if document_type == "invoice":
            proforma_queryset = proforma_queryset.none()
        elif document_type == "proforma":
            invoice_queryset = invoice_queryset.none()

        invoice_rows = invoice_queryset.values("id", "created_at").annotate(
            document_type=Value("invoice", output_field=CharField())
        )
        proforma_rows = proforma_queryset.values("id", "created_at").annotate(
            document_type=Value("proforma", output_field=CharField())
        )
        ordered_rows = invoice_rows.union(proforma_rows).order_by("-created_at", "-document_type", "-id")
        total_items = ordered_rows.count()
        total_pages = max(1, (total_items + limit - 1) // limit)
        page = min(page, total_pages)
        offset = (page - 1) * limit
        rows = list(ordered_rows[offset : offset + limit])

        logger.info(
            "✅ [Billing API] Returned %d document(s) (page %d/%d) for customer %s",
            len(rows),
            page,
            total_pages,
            customer.id,
        )
        return Response(
            {
                "success": True,
                "documents": _serialize_document_page(rows, invoice_queryset, proforma_queryset),
                "pagination": {
                    "current_page": page,
                    "total_pages": total_pages,
                    "total_items": total_items,
                    "has_next": page < total_pages,
                    "has_previous": page > 1,
                    "limit": limit,
                },
                "summary": {
                    "invoice_count": invoice_count,
                    "proforma_count": proforma_count,
                    "unpaid_invoice_count": unpaid_invoice_count,
                    "total_count": invoice_count + proforma_count,
                },
            }
        )
    except Exception as error:
        logger.exception("🔥 [Billing API] Document list failed for customer %s: %s", customer.id, error)
        return Response(
            {"success": False, "error": "Billing document service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# CUSTOMER INVOICE DETAIL API 📄
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def customer_invoice_detail_api(request: HttpRequest, customer: Customer, invoice_number: str) -> Response:
    """
    📄 Customer Invoice Detail API

    POST /api/billing/invoices/{invoice_number}/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_invoice_detail",
        "timestamp": 1699999999
    }

    Response:
    {
        "success": true,
        "invoice": {
            "id": 123,
            "number": "INV-000123",
            "status": "issued",
            "subtotal_cents": 12605,
            "tax_cents": 2395,
            "total_cents": 15000,
            "currency": {
                "code": "RON",
                "symbol": "lei",
                "decimal_places": 2
            },
            "issued_at": "2024-01-01T10:30:00Z",
            "due_at": "2024-01-15T00:00:00Z",
            "bill_to": {
                "name": "Example SRL",
                "tax_id": "RO12345678",
                "email": "contact@example.ro",
                "address": "Str. Example Nr. 123, București"
            },
            "lines": [
                {
                    "description": "Web Hosting Premium",
                    "kind": "service",
                    "quantity": "1.000",
                    "unit_price_cents": 10000,
                    "tax_rate": "0.2100",
                    "line_total_cents": 12100
                }
            ],
            "is_overdue": false,
            "amount_due": 15000
        }
    }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Invoice access restricted to customer only
    - Uniform error responses prevent information leakage
    """
    try:
        # Find invoice for the authenticated customer
        # A blank identifier would become `WHERE number IS NULL`, which can match
        # several unissued documents and raise MultipleObjectsReturned as a 500.
        if not (invoice_number or "").strip():
            return Response(
                {"success": False, "error": "Invoice number is required"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            invoice = (
                Invoice.objects.select_related("currency", "customer")
                .prefetch_related("lines")
                .get(number=invoice_number, customer=customer)
            )
        except Invoice.DoesNotExist:
            logger.warning(
                f"🚨 [Billing API] Invoice access denied - {invoice_number} for customer {customer.company_name}"
            )
            return Response({"success": False, "error": "Invoice not found"}, status=status.HTTP_404_NOT_FOUND)

        # Serialize data
        serializer = InvoiceDetailSerializer(invoice)

        logger.info(f"✅ [Billing API] Invoice detail returned: {invoice_number} for customer {customer.company_name}")

        return Response({"success": True, "invoice": serializer.data})

    except Exception as e:
        logger.error(f"🔥 [Billing API] Invoice detail error for {invoice_number}: {e}")
        return Response(
            {"success": False, "error": "Invoice service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# CUSTOMER INVOICE SUMMARY API 📊
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def customer_invoice_summary_api(request: HttpRequest, customer: Customer) -> Response:
    """
    📊 Customer Invoice Summary API

    POST /api/billing/summary/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_billing_summary",
        "timestamp": 1699999999
    }

    Response:
    {
        "success": true,
        "summary": {
            "total_invoices": 45,
            "draft_invoices": 2,
            "issued_invoices": 8,
            "overdue_invoices": 1,
            "paid_invoices": 34,
            "total_amount_due_cents": null,
            "currency_code": null,
            "amount_due_by_currency": {"RON": 45000, "EUR": 12000},
            "credit_balance_by_currency": {"EUR": 2000},
            "spendable_credit_by_currency": {"EUR": 2000},
            "held_credit_entries": [],
            "credit_spending_on_hold": false,
            "recent_invoices": [
                {
                    "number": "INV-000123",
                    "status": "issued",
                    "total_cents": 15000,
                    "due_at": "2024-01-15T00:00:00Z",
                    "is_overdue": false
                }
            ]
        }
    }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - No enumeration attacks possible

    Used for customer dashboard billing widget.
    """
    from apps.api.services.serializers import overdue_invoices_only_for  # noqa: PLC0415  # ADR-0007
    from apps.api.services.views import summary_excluded_service  # noqa: PLC0415  # ADR-0007

    excluded = summary_excluded_service(request, customer)
    if isinstance(excluded, Response):
        return excluded
    try:
        # Build summary data for the authenticated customer
        # Deliberately NOT filtered on number: this is a financial summary, and an
        # invoice awaiting its provider still represents money owed or paid. Only
        # document LISTINGS hide it, because it is not yet a document.
        invoices_qs = Invoice.objects.filter(customer=customer)

        summary_data = {
            "customer": customer,
            "invoices_queryset": invoices_qs,
            # The service page's own overdue invoices leave the banner's count (#787); nothing else changes.
            "overdue_excluded_ids": overdue_invoices_only_for(excluded) if excluded is not None else set(),
        }

        serializer = InvoiceSummarySerializer(summary_data)

        logger.info(f"✅ [Billing API] Invoice summary returned for customer {customer.company_name}")

        return Response({"success": True, "summary": serializer.data})

    except Exception as e:
        logger.error(f"🔥 [Billing API] Invoice summary error: {e}")
        return Response(
            {"success": False, "error": "Invoice service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# CURRENCY LIST API 💱
# ===============================================================================


@public_api_endpoint
@api_view(["GET"])
@authentication_classes([])  # public: consumes no credential, so a stray or invalid
# Authorization header must not reject it, and a token issued without a second factor
# must not be usable here (ADR-0031, and the house pattern the other public views follow)
@permission_classes([AllowAny])
def currencies_api(request: HttpRequest) -> Response:
    """
    💱 Currency List API -- intentionally public.

    Public reference data for invoice display formatting.

    GET /api/billing/currencies/

    Response:
    {
        "success": true,
        "currencies": [
            {
                "id": 1,
                "code": "RON",
                "name": "Romanian Leu",
                "symbol": "lei",
                "decimal_places": 2
            }
        ]
    }
    """
    try:
        from apps.billing.currency_policy import get_selling_currency_policy  # noqa: PLC0415  # ADR-0007

        currencies = Currency.objects.order_by("code")
        serializer = CurrencySerializer(currencies, many=True)

        return Response({"success": True, "currencies": serializer.data, **get_selling_currency_policy().as_dict()})

    except Exception as e:
        logger.error(f"🔥 [Billing API] Currency list error: {e}")
        return Response(
            {"success": False, "error": "Currency service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# CUSTOMER PROFORMA LIST API 📄
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def customer_proformas_api(request: HttpRequest, customer: Customer) -> Response:
    """
    📄 Customer Proforma List API

    POST /api/billing/proformas/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_proformas",
        "timestamp": 1699999999,
        "status": "sent",   // optional filter
        "page": 1,         // optional pagination
        "limit": 20        // optional limit
    }

    Response:
    {
        "success": true,
        "proformas": [
            {
                "id": 123,
                "number": "PRO-000123",
                "status": "sent",
                "total_cents": 15000,
                "currency": {
                    "code": "RON",
                    "symbol": "lei"
                },
                "valid_until": "2024-01-15T00:00:00Z",
                "created_at": "2024-01-01T10:30:00Z",
                "is_expired": false
            }
        ],
        "pagination": {
            "current_page": 1,
            "total_pages": 3,
            "total_items": 45,
            "has_next": true,
            "has_previous": false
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

        # Build query for customer's proformas
        proformas_qs = ProformaInvoice.objects.filter(customer=customer).select_related("currency")

        # Apply status filter if provided in request body
        status_filter = request_data.get("status")
        if status_filter and status_filter in ["draft", "sent", "accepted", "expired"]:
            proformas_qs = proformas_qs.filter(status=status_filter)

        # Apply pagination from request body
        page = max(1, int(request_data.get("page", 1)))
        limit = min(100, max(1, int(request_data.get("limit", 20))))

        total_items = proformas_qs.count()
        total_pages = (total_items + limit - 1) // limit
        offset = (page - 1) * limit

        proformas = proformas_qs.order_by("-created_at")[offset : offset + limit]

        # Serialize data
        serializer = ProformaListSerializer(proformas, many=True)

        logger.info(f"✅ [Billing API] Returned {len(proformas)} proformas for customer {customer.company_name}")

        return Response(
            {
                "success": True,
                "proformas": serializer.data,
                "pagination": {
                    "current_page": page,
                    "total_pages": total_pages,
                    "total_items": total_items,
                    "has_next": page < total_pages,
                    "has_previous": page > 1,
                    "limit": limit,
                },
            }
        )

    except Exception as e:
        logger.error(f"🔥 [Billing API] Proforma list error: {e}")
        return Response(
            {"success": False, "error": "Proforma service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# CUSTOMER PROFORMA DETAIL API 📄
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def customer_proforma_detail_api(request: HttpRequest, customer: Customer, proforma_number: str) -> Response:
    """
    📄 Customer Proforma Detail API

    POST /api/billing/proformas/{proforma_number}/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "get_proforma_detail",
        "timestamp": 1699999999
    }

    Response:
    {
        "success": true,
        "proforma": {
            "id": 123,
            "number": "PRO-000123",
            "status": "sent",
            "subtotal_cents": 12605,
            "tax_cents": 2395,
            "total_cents": 15000,
            "currency": {
                "code": "RON",
                "symbol": "lei",
                "decimal_places": 2
            },
            "valid_until": "2024-01-15T00:00:00Z",
            "created_at": "2024-01-01T10:30:00Z",
            "bill_to": {
                "name": "Example SRL",
                "tax_id": "RO12345678",
                "email": "contact@example.ro",
                "address": "Str. Example Nr. 123, București"
            },
            "lines": [
                {
                    "description": "Web Hosting Premium",
                    "kind": "service",
                    "quantity": "1.000",
                    "unit_price_cents": 10000,
                    "tax_rate": "0.2100",
                    "line_total_cents": 12100
                }
            ],
            "is_expired": false,
            "notes": "Additional details..."
        }
    }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Proforma access restricted to customer only
    - Uniform error responses prevent information leakage
    """
    try:
        # Find proforma for the authenticated customer
        try:
            proforma = (
                ProformaInvoice.objects.select_related("currency", "customer")
                .prefetch_related("lines")
                .get(number=proforma_number, customer=customer)
            )
        except ProformaInvoice.DoesNotExist:
            logger.warning(
                f"🚨 [Billing API] Proforma access denied - {proforma_number} for customer {customer.company_name}"
            )
            return Response({"success": False, "error": "Proforma not found"}, status=status.HTTP_404_NOT_FOUND)

        # Serialize data
        serializer = ProformaDetailSerializer(proforma)

        logger.info(
            f"✅ [Billing API] Proforma detail returned: {proforma_number} for customer {customer.company_name}"
        )

        return Response({"success": True, "proforma": serializer.data})

    except Exception as e:
        logger.error(f"🔥 [Billing API] Proforma detail error for {proforma_number}: {e}")
        return Response(
            {"success": False, "error": "Proforma service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ===============================================================================
# PDF EXPORT ENDPOINTS 📄
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def invoice_pdf_export(request: HttpRequest, customer: Customer, invoice_number: str) -> Response:
    """
    📄 Export Invoice as PDF

    POST /api/billing/invoices/{invoice_number}/pdf/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "export_invoice_pdf",
        "timestamp": 1699999999
    }

    Response:
        PDF file with proper Content-Disposition headers for download

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Invoice access restricted to customer only
    - Generated using Romanian compliance PDF format
    """
    try:
        # Find invoice for the authenticated customer
        # A blank identifier would become `WHERE number IS NULL`, which can match
        # several unissued documents and raise MultipleObjectsReturned as a 500.
        if not (invoice_number or "").strip():
            return Response(
                {"success": False, "error": "Invoice number is required"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            invoice = (
                Invoice.objects.select_related("currency", "customer")
                .prefetch_related("lines")
                .get(number=invoice_number, customer=customer)
            )
        except Invoice.DoesNotExist:
            logger.warning(
                f"🚨 [Invoice PDF API] Invoice access denied - {invoice_number} for customer {customer.company_name}"
            )
            return Response({"success": False, "error": "Invoice not found"}, status=status.HTTP_404_NOT_FOUND)

        # Generate PDF using the same generator as platform
        # Through the chokepoint: for a provider-issued invoice the customer must
        # receive the provider's own document, not a second rendering of it.
        from apps.billing.issuers.documents import DocumentDeferred, get_invoice_pdf_bytes  # noqa: PLC0415

        try:
            pdf_result = get_invoice_pdf_bytes(invoice)
        except DocumentDeferred as deferred:
            # Paced, not unavailable. A retryable answer so the customer's client
            # comes back rather than being told their invoice does not exist.
            response = Response(
                {"success": False, "error": "Invoice document is being prepared, please retry"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
            response["Retry-After"] = "5"
            logger.info(f"⏳ [Invoice PDF API] {invoice_number} deferred until {deferred.retry_at}")
            return response

        if isinstance(pdf_result, Err):
            logger.warning(f"⚠️ [Invoice PDF API] {invoice_number}: {pdf_result.error}")
            return Response(
                {"success": False, "error": "Invoice document is not available yet"},
                status=status.HTTP_409_CONFLICT,
            )
        pdf_response = HttpResponse(pdf_result.unwrap(), content_type="application/pdf")
        mark_download(pdf_response, f"factura_{invoice.number}.pdf")

        logger.info(
            f"✅ [Invoice PDF API] PDF generated for invoice {invoice_number} by customer {customer.company_name}"
        )
        return pdf_response

    except Exception as e:
        logger.error(f"🔥 [Invoice PDF API] PDF generation error for {invoice_number}: {e}")
        return Response(
            {"success": False, "error": "PDF generation service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def proforma_pdf_export(request: HttpRequest, customer: Customer, proforma_number: str) -> Response:
    """
    📄 Export Proforma as PDF

    POST /api/billing/proformas/{proforma_number}/pdf/

    Request Body (HMAC-signed):
    {
        "customer_id": 123,
        "action": "export_proforma_pdf",
        "timestamp": 1699999999
    }

    Response:
        PDF file with proper Content-Disposition headers for download

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Proforma access restricted to customer only
    - Generated using Romanian compliance PDF format
    """
    try:
        # Find proforma for the authenticated customer
        try:
            proforma = (
                ProformaInvoice.objects.select_related("currency", "customer")
                .prefetch_related("lines")
                .get(number=proforma_number, customer=customer)
            )
        except ProformaInvoice.DoesNotExist:
            logger.warning(
                f"🚨 [Proforma PDF API] Proforma access denied - {proforma_number} for customer {customer.company_name}"
            )
            return Response({"success": False, "error": "Proforma not found"}, status=status.HTTP_404_NOT_FOUND)

        # Generate PDF using the same generator as platform
        pdf_generator = RomanianProformaPDFGenerator(proforma)
        pdf_response = pdf_generator.generate_response()

        logger.info(
            f"✅ [Proforma PDF API] PDF generated for proforma {proforma_number} by customer {customer.company_name}"
        )
        return pdf_response

    except Exception as e:
        logger.error(f"🔥 [Proforma PDF API] PDF generation error for {proforma_number}: {e}")
        return Response(
            {"success": False, "error": "PDF generation service temporarily unavailable"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
