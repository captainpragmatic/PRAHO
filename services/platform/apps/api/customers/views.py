# ===============================================================================
# CUSTOMER API VIEWS 🎯
# ===============================================================================

import json
import logging
from typing import Any, ClassVar, cast

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import Field, Model, Q, QuerySet
from django.http import HttpRequest
from django.utils import translation
from django.utils.translation import gettext as _
from rest_framework import status
from rest_framework.decorators import action, api_view, authentication_classes, permission_classes, throttle_classes
from rest_framework.exceptions import ValidationError as APIValidationError
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.api.core import ReadOnlyAPIViewSet
from apps.api.core.permissions import IsAuthenticatedAndAccessible
from apps.api.core.throttling import BurstAPIThrottle
from apps.api.secure_auth import (
    BILLING_ROLES,
    _uniform_error_response,
    require_customer_authentication,
    require_customer_role_in,
    require_portal_authentication,
)
from apps.api.step_up import step_up_refusal
from apps.common.cnp_validator import CNPValidator
from apps.common.identity_fields import normalize_phone, normalize_vat_number
from apps.common.localisation import country_name
from apps.common.localisation_services import get_localisation_defaults
from apps.common.performance.rate_limiting import (
    BurstRateThrottle,
    CustomerRateThrottle,
    PortalHMACBurstThrottle,
    PortalHMACCreateUserThrottle,
    PortalHMACRateThrottle,
    PublicLookupClientIPThrottle,
    RegistrationClientIPThrottle,
    fixed_window_limited,
)
from apps.common.request_ip import get_safe_client_ip
from apps.common.validators import SecureInputValidator
from apps.customers.contact_models import CustomerAddress
from apps.customers.contact_service import AddressData, ContactService
from apps.customers.erasure_guard import ErasedAddressError
from apps.customers.models import Customer, CustomerTaxProfile
from apps.provisioning.service_models import Service
from apps.users.mfa import staff_must_enrol
from apps.users.models import CustomerMembership, User
from apps.users.security_notices import notify_company_changed, notify_team_change
from apps.users.services import SecureCustomerUserService

from .serializers import (
    CustomerAddressFlagsSerializer,
    CustomerBillingAddressUpdateSerializer,
    CustomerCreationSerializer,
    CustomerDetailSerializer,
    CustomerProfileSerializer,
    CustomerRegistrationSerializer,
    CustomerSearchSerializer,
    CustomerServiceSerializer,
    RegistrationRateLimitError,
)

logger = logging.getLogger(__name__)

# Constants
SEARCH_QUERY_MIN_LENGTH = 2


def _checked_vat_number(value: str, country: str | None) -> tuple[str, str | None]:
    """An EU VAT number with its country prefix, or the reason it is invalid. Non-EU IDs stay as entered.

    Stored with its prefix as the staff forms store it: a document without VAT evidence states a
    buyer VAT identifier only when its tax ID carries a country prefix, since a bare one is a CUI.
    """
    from apps.settings.services import get_default_country  # noqa: PLC0415  # ADR-0007

    try:
        return normalize_vat_number(value, country or get_default_country()), None
    except ValidationError as error:
        return value, error.messages[0]


def _customer_payload_for_role(customer_data: dict[str, object], role: str | None) -> dict[str, object]:
    """Tax and billing profiles are billing data; only the owner and billing roles receive them."""
    if role not in BILLING_ROLES:
        customer_data.pop("tax_profile", None)
        customer_data.pop("billing_profile", None)
    return customer_data


# ===============================================================================
# CUSTOMER SEARCH API 🔍
# ===============================================================================


class CustomerSearchPermission(IsAuthenticatedAndAccessible):
    """Object-level permission for CustomerSearchViewSet detail endpoints."""

    def has_object_permission(self, request: HttpRequest, view: Any, obj: Customer) -> bool:
        """Allow access only if the user has membership for this customer."""
        user = cast(User, request.user)
        accessible = user.get_accessible_customers()
        if isinstance(accessible, QuerySet):
            return accessible.filter(id=obj.id).exists()
        return any(c.id == obj.id for c in accessible)


class CustomerSearchViewSet(ReadOnlyAPIViewSet):
    """
    🔍 Customer search API for dropdowns and autocomplete.

    Migrated from apps.customers.customer_views.customer_search_api
    Now uses DRF with proper rate limiting and permissions.
    """

    permission_classes: ClassVar = [CustomerSearchPermission]
    serializer_class = CustomerSearchSerializer

    def get_queryset(self) -> QuerySet[Customer]:
        """Filter customers based on user access and search query"""
        user = cast(User, self.request.user)
        customers = user.get_accessible_customers()

        # Handle both QuerySet and list return types
        if isinstance(customers, QuerySet):
            return customers
        elif customers:  # List
            customer_ids = [c.id for c in customers]
            return Customer.objects.filter(id__in=customer_ids)
        else:
            return Customer.objects.none()

    def list(self, request: HttpRequest, *args: Any, **kwargs: Any) -> Response:
        """
        Search customers with query parameter.

        Query Parameters:
            q (str): Search query (min 2 characters)

        Returns:
            List of customers matching the search query
        """
        query = request.GET.get("q", "")

        if len(query) < SEARCH_QUERY_MIN_LENGTH:
            return Response({"results": []})

        queryset = self.get_queryset()

        # Apply search filter
        if hasattr(queryset, "filter"):  # QuerySet
            filtered_customers = queryset.filter(
                Q(name__icontains=query) | Q(company_name__icontains=query) | Q(primary_email__icontains=query)
            )[:10]
        else:  # List (fallback)
            filtered_customers = [
                c
                for c in queryset
                if query.lower() in c.name.lower()
                or query.lower() in c.company_name.lower()
                or query.lower() in c.primary_email.lower()
            ][:10]

        serializer = self.get_serializer(filtered_customers, many=True)
        return Response({"results": serializer.data})


# ===============================================================================
# CUSTOMER SERVICES API 🔗
# ===============================================================================


class CustomerServicesPermission(IsAuthenticatedAndAccessible):
    """Object-level permission for CustomerServicesViewSet detail endpoints."""

    def has_object_permission(self, request: HttpRequest, view: Any, obj: Customer) -> bool:
        """Allow access only if the user has membership for this customer."""
        user = cast(User, request.user)
        accessible = user.get_accessible_customers()
        if isinstance(accessible, QuerySet):
            return accessible.filter(id=obj.id).exists()
        return any(c.id == obj.id for c in accessible)


class CustomerServicesViewSet(ReadOnlyAPIViewSet):
    """
    🔗 Customer services API for ticket forms and service management.

    Migrated from apps.customers.customer_views.customer_services_api
    Currently returns empty list - placeholder for future service management.
    """

    permission_classes: ClassVar = [CustomerServicesPermission]
    serializer_class = CustomerServiceSerializer

    def get_queryset(self) -> QuerySet[Customer]:
        """Get customers the user has access to"""
        user = cast(User, self.request.user)
        accessible_customers = user.get_accessible_customers()

        if isinstance(accessible_customers, QuerySet):
            return accessible_customers
        elif accessible_customers:
            customer_ids = [c.id for c in accessible_customers]
            return Customer.objects.filter(id__in=customer_ids)
        else:
            return Customer.objects.none()

    @action(detail=True, methods=["get"], url_path="services")
    def services(self, request: HttpRequest, pk: str | None = None) -> Response:
        """
        Get services for a specific customer.

        Path Parameters:
            pk (int): Customer ID

        Returns:
            List of services for the customer (empty for now)
        """
        try:
            if pk is None:
                raise ValueError("Missing customer ID")
            customer_id = int(pk)
        except (ValueError, TypeError):
            return Response({"error": "Invalid customer ID"}, status=status.HTTP_400_BAD_REQUEST)

        # Verify user has access to this customer
        queryset = self.get_queryset()
        if not queryset.filter(id=customer_id).exists():
            return Response({"error": "Access denied"}, status=status.HTTP_403_FORBIDDEN)

        services = (
            Service.objects.filter(customer_id=customer_id)
            .select_related("service_plan")
            .values("id", "service_name", "status", "domain", "service_plan__name", "created_at")
        )
        logger.info(f"🔗 [API] Customer services requested for customer {customer_id}")
        return Response(list(services))


# ===============================================================================
# CUSTOMER CREATION API 🏢
# ===============================================================================


def _save_company(serializer: CustomerCreationSerializer, user: User) -> Response:
    try:
        result = serializer.save()
    except ErasedAddressError:
        return _contact_refused()

    logger.info(f"✅ [Customer Creation] Company '{result['customer']['company_name']}' created by user {user.email}")

    return Response(
        {"success": True, "customer_id": result["customer"]["id"], "message": "Company created successfully"},
        status=status.HTTP_201_CREATED,
    )


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware
@permission_classes([AllowAny])  # HMAC auth via @require_portal_authentication below
@require_portal_authentication
def customer_create_api(request: HttpRequest) -> Response:
    """
    🏢 Customer Creation API (for existing users to create companies)

    POST /api/customers/create/

    This endpoint allows existing authenticated users to create new companies
    through the Portal. Unlike registration, this is for users who already have
    accounts and want to create additional companies.

    Request Body:
    {
        "user_id": 123,
        "action": "create_company",
        "timestamp": 1234567890,
        "company_data": {
            "name": "Test Company SRL",
            "company_name": "Test Company SRL",
            "vat_number": "RO12345678",
            "trade_registry_number": "J40/12345/2023",
            "industry": "Technology",
            "billing_address": {
                "street_address": "Str. Revolutiei Nr. 123",
                "city": "București",
                "state": "București",
                "postal_code": "010001",
                "country": "România"
            },
            "contact": {
                "primary_email": "contact@testcompany.ro",
                "primary_phone": "+40.21.123.4567",
                "website": "https://testcompany.ro"
            }
        }
    }

    Response:
    {
        "success": true,
        "customer_id": 456,
        "message": "Company created successfully"
    }

    Security Features:
    - HMAC authentication required
    - User validation (user must exist)
    - Romanian business validation
    - Automatic owner membership creation
    """
    try:
        # HMAC authentication enforced by @require_portal_authentication decorator.
        # Validate the request data structure
        user_id = request.data.get("user_id")
        action = request.data.get("action")
        company_data = request.data.get("company_data", {})

        if not user_id or action != "create_company":
            return Response({"success": False, "error": "Invalid request format"}, status=status.HTTP_400_BAD_REQUEST)

        # Validate user exists and is active
        try:
            user = User.objects.get(id=user_id, is_active=True)
        except User.DoesNotExist:
            return Response({"success": False, "error": "User not found"}, status=status.HTTP_404_NOT_FOUND)
        # This call names its user itself rather than through secure_auth, so it applies the
        # staff 2FA policy itself, as the identity checks there do.
        if staff_must_enrol(user):
            return Response({"success": False, "error": "Authentication required"}, status=status.HTTP_401_UNAUTHORIZED)

        # Use CustomerCreationSerializer to validate and create customer
        serializer = CustomerCreationSerializer(data=company_data, context={"request": request, "user": user})

        if serializer.is_valid():
            return _save_company(serializer, user)
        else:
            logger.warning(
                f"⚠️ [Customer Creation] Validation failed for user {user.email}: {list(serializer.errors.keys())}"
            )
            return Response(
                {"success": False, "error": "Validation failed", "errors": serializer.errors},
                status=status.HTTP_400_BAD_REQUEST,
            )

    except Exception as e:
        logger.error(f"🔥 [Customer Creation] Unexpected error: {e}")
        return Response(
            {"success": False, "error": "Internal server error"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


# ===============================================================================
# CUSTOMER REGISTRATION API 🔐
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # HMAC authentication is handled by middleware and the decorator.
@permission_classes([AllowAny])
@throttle_classes(
    [
        PortalHMACRateThrottle,
        PortalHMACBurstThrottle,
        RegistrationClientIPThrottle,
        CustomerRateThrottle,
        BurstRateThrottle,
    ]
)
@require_portal_authentication
def customer_register_api(request: HttpRequest) -> Response:
    """
    🔐 Customer registration request, signed by the Portal.

    Nothing is created here. The registration is stored and a worker mails the address: a link
    to finish creating the account, or a note that the address already has one. The answer is
    the same either way, and the request looks up neither the address nor the company, so it
    cannot tell anyone whether they exist.

    POST /api/customers/register/
    {
        "user_data": {"email": "...", "first_name": "...", "last_name": "...", "phone": "..."},
        "customer_data": {"customer_type": "company", "company_name": "...", "vat_number": "...",
                          "address_line1": "...", "city": "...", "county": "...",
                          "postal_code": "...", "data_processing_consent": true},
        "language": "ro",
        "client_ip": "<end user's IP, signed>"
    }

    202 for every accepted request. 400 for a form error, which depends only on what was
    submitted. 429 when the client's registration budget is spent.
    """
    serializer = CustomerRegistrationSerializer(data=request.data, context={"request": request})
    # The portal shows these messages to the customer: validate in the registration's language.
    language = request.data.get("language") if isinstance(request.data, dict) else None
    with translation.override(language if language in {"en", "ro"} else None):
        valid = serializer.is_valid()
    if not valid:
        logger.warning("⚠️ [Customer Registration] Validation failed for fields: %s", list(serializer.errors.keys()))
        return Response(
            {"success": False, "error": "Validation failed", "errors": serializer.errors},
            status=status.HTTP_400_BAD_REQUEST,
        )
    try:
        serializer.save()
    except RegistrationRateLimitError as e:
        failure = e.failure
        logger.warning("⚠️ [Customer Registration] Security refusal: %s", failure)
        headers = {"Retry-After": str(failure.retry_after)} if failure.retry_after is not None else {}
        return Response({"success": False, "error": str(failure)}, status=failure.status_code, headers=headers)
    except APIValidationError as e:
        return Response(
            {"success": False, "error": "Validation failed", "errors": e.detail},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return Response(
        {"success": True, "message": _("Thank you. Check your email for a message with the next step.")},
        status=status.HTTP_202_ACCEPTED,
    )


# ===============================================================================
# CUSTOMER PROFILE API 👤
# ===============================================================================


class CustomerProfileAPIView(APIView):
    """
    👤 Customer Profile Management API - 🔒 SECURITY: POST-only with customer authentication

    🚨 SECURITY FIX: Converted from GET to POST with require_customer_authentication
    to prevent customer enumeration and unauthorized profile access.
    """

    permission_classes: ClassVar = [IsAuthenticated]
    throttle_classes: ClassVar = [BurstAPIThrottle]

    @require_customer_authentication
    def post(self, request: HttpRequest, customer: Customer) -> Response:
        """
        🔒 POST /api/customers/profile/ (SECURITY: Changed from GET)

        Retrieve customer profile data with proper authentication:
        - Customer-scoped authentication required
        - User basic info (name, phone)
        - Profile preferences (language, timezone)
        - Notification settings

        Request Body: { "action": "get_profile" }

        Response:
        {
            "first_name": "Ion",
            "last_name": "Popescu",
            "phone": "+40.21.123.4567",
            "preferred_language": "ro",
            "timezone": "Europe/Bucharest",
            "email_notifications": true,
            "sms_notifications": false,
            "marketing_emails": false
        }
        """
        # 🔒 SECURITY: customer parameter injected by require_customer_authentication
        user = cast(User, request.user)
        serializer = CustomerProfileSerializer()
        data = serializer.to_representation(user)

        logger.info(f"🔒 [Profile API] Profile retrieved for customer {customer.id}, user: {user.email}")

        return Response({"success": True, "profile": data})

    @require_customer_authentication
    def put(self, request: HttpRequest, customer: Customer) -> Response:
        """
        PUT /api/customers/profile/

        Update user profile data (full update).

        Request Body:
        {
            "first_name": "Ion",
            "last_name": "Popescu",
            "phone": "+40.21.123.4567",
            "preferred_language": "ro",
            "timezone": "Europe/Bucharest",
            "email_notifications": true,
            "sms_notifications": false,
            "marketing_emails": false
        }
        """
        user = cast(User, request.user)
        serializer = CustomerProfileSerializer(data=request.data)

        if serializer.is_valid():
            try:
                updated_user = serializer.update(user, serializer.validated_data)
                response_data = serializer.to_representation(updated_user)

                logger.info(f"🔒 [Profile API] Profile updated for customer {customer.id}, user: {user.email}")

                return Response({"success": True, "message": "Profile updated successfully", "profile": response_data})

            except Exception as e:
                logger.error(f"🔥 [Profile API] Update failed for user {user.email}: {e}")
                return Response(
                    {"success": False, "error": "Profile update failed. Please try again."},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
        else:
            # Log validation errors
            error_fields = list(serializer.errors.keys())
            logger.warning(f"⚠️ [Profile API] Validation failed for user {user.email}, fields: {error_fields}")

            return Response(
                {"success": False, "error": "Validation failed", "errors": serializer.errors},
                status=status.HTTP_400_BAD_REQUEST,
            )

    @require_customer_authentication
    def patch(self, request: HttpRequest, customer: Customer) -> Response:
        """
        PATCH /api/customers/profile/

        Partial update of user profile data.
        Only provided fields will be updated.
        """
        user = cast(User, request.user)
        serializer = CustomerProfileSerializer(data=request.data, partial=True)

        if serializer.is_valid():
            try:
                updated_user = serializer.update(user, serializer.validated_data)
                response_data = serializer.to_representation(updated_user)

                logger.info(
                    f"🔒 [Profile API] Profile partially updated for customer {customer.id}, user: {user.email}"
                )

                return Response({"success": True, "message": "Profile updated successfully", "profile": response_data})

            except Exception as e:
                logger.error(f"🔥 [Profile API] Partial update failed for user {user.email}: {e}")
                return Response(
                    {"success": False, "error": "Profile update failed. Please try again."},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
        else:
            return Response(
                {"success": False, "error": "Validation failed", "errors": serializer.errors},
                status=status.HTTP_400_BAD_REQUEST,
            )


# All public lookups together, whatever their source: ANAF answers one request per second.
COMPANY_LOOKUP_GLOBAL_RATE = "20/m"


@api_view(["POST"])
@authentication_classes([])  # HMAC authentication is handled by middleware and the decorator.
@permission_classes([AllowAny])
@throttle_classes(
    [
        PortalHMACRateThrottle,
        PortalHMACBurstThrottle,
        PublicLookupClientIPThrottle,
        CustomerRateThrottle,
        BurstRateThrottle,
    ]
)
@require_portal_authentication
def company_lookup_api(request: HttpRequest) -> Response:
    """
    🏛️ A Romanian company as ANAF's public register states it, for the registration page.

    POST /api/customers/company-lookup/  {"cui": "14399840", "client_ip": "<end user's IP, signed>"}

    The answer comes from ANAF only: nothing here reads PRAHO's customers, so it says nothing about
    who is registered with this operator (ADR-0021). `available` is false while the lookup is off
    (another operator country, the setting, or no connection to ANAF) or ANAF did not answer.
    """
    from apps.billing.gateways.anaf_gateway import AnafGateway  # noqa: PLC0415  # Deferred: loaded on use
    from apps.common.cui_validator import CUIValidator  # noqa: PLC0415
    from apps.customers.anaf_verification import lookups_enabled  # noqa: PLC0415

    if not lookups_enabled():
        return Response({"success": True, "available": False})
    data = request.data if isinstance(request.data, dict) else {}
    checked = CUIValidator.validate_strict(str(data.get("cui", "")))
    if not checked.is_valid:
        return Response({"success": False, "error": "invalid_cui"}, status=status.HTTP_400_BAD_REQUEST)
    limited, retry_after = fixed_window_limited("anaf:public", COMPANY_LOOKUP_GLOBAL_RATE)
    if limited:
        return Response(
            {"success": False, "error": "rate_limited"},
            status=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
        )

    answer = AnafGateway.lookup([checked.digits])
    if not answer.api_available:
        return Response({"success": True, "available": False})
    company = answer.companies.get(checked.digits)
    if company is None:
        return Response({"success": True, "available": True, "found": False})
    return Response(
        {
            "success": True,
            "available": True,
            "found": True,
            "company": {
                "cui": company.cui,
                "name": company.name,
                "registration_number": company.registration_number,
                # A VAT-registered Romanian company's VAT number is its CUI with the RO prefix.
                "vat_number": f"RO{company.cui}" if company.vat_registered else "",
                "street": company.street,
                "city": company.city,
                "county": company.county,
                "postal_code": company.postal_code,
                "active": company.active,
            },
        }
    )


# ===============================================================================
# CUSTOMER DETAIL API 🏢
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_authentication
def customer_detail_api(request: HttpRequest, customer: Customer) -> Response:
    """
    🏢 Customer Detail API

    POST /api/customers/details/

    Returns customer details with optional expansions for authenticated customers.
    Uses HMAC authentication to prevent enumeration attacks.

    Request Body:
    {
        "customer_id": 123,
        "user_id": 456,
        "action": "get_customer_details",
        "timestamp": 1699999999,
        "include": ["stats", "membership", "billing_profile"]  // Optional
    }

    Response:
    {
        "success": true,
        "customer": {
            "id": 123,
            "display_name": "Test Company SRL",
            "customer_type": "company",
            "status": "active",
            "created_at": "2025-09-01T00:00:00Z",
            "updated_at": "2025-09-02T00:00:00Z",
            "name": "Ion Popescu",
            "company_name": "Test Company SRL",
            "primary_email": "contact@testcompany.ro",
            "primary_phone": "+40.21.123.4567",
            "website": "https://testcompany.ro",
            "industry": "Technology",
            "tax_profile": {
                "vat_number": "RO12345678",
                "cui": "RO12345678",
                "is_vat_payer": true
            },
            "billing_profile": {
                "payment_terms": "net_30",
                "preferred_currency": "RON"
            }
        },
        "meta": {  // Optional, based on 'include' parameter
            "membership": {
                "role": "owner"
            },
            "stats": {
                "services": 12,
                "open_tickets": 1,
                "outstanding_invoices": 0
            },
            "links": {
                "invoices": "/api/billing/invoices/",
                "services": "/api/services/",
                "tickets": "/api/tickets/"
            }
        }
    }

    Security Features:
    - HMAC authentication required (customer passed by decorator)
    - Customer ID from signed request body (no URL enumeration)
    - Customer membership validation via @require_customer_authentication
    - Safe fields only (no CNP, banking details, or internal audit data)
    """
    try:
        # Extract optional includes from request
        request_data = getattr(request, "data", {})
        includes = request_data.get("include", [])
        if isinstance(includes, str):
            includes = [includes]  # Handle single string

        # Optimize query with related fields
        customer_with_profiles = Customer.objects.select_related("tax_profile", "billing_profile").get(id=customer.id)

        # Serialize customer data
        serializer = CustomerDetailSerializer(customer_with_profiles)
        customer_data = _customer_payload_for_role(dict(serializer.data), getattr(request, "_customer_role", None))
        response_data = {"success": True, "customer": customer_data}

        # Add optional expansions if requested
        if includes:
            meta: dict[str, Any] = {}

            # Add membership role for requesting user
            if "membership" in includes:
                user_id = request_data.get("user_id")
                if user_id:
                    try:
                        membership = CustomerMembership.objects.get(user_id=user_id, customer=customer)
                        meta["membership"] = {"role": membership.role}
                    except CustomerMembership.DoesNotExist:
                        logger.warning(
                            "Membership not found for user %s on customer %s during detail expansion",
                            user_id,
                            customer.id,
                        )
                        meta["membership"] = {"role": None}

            # Add stats if requested (cheap aggregates)
            if "stats" in includes:
                meta["stats"] = {
                    "services": customer.services.filter(status="active").count(),
                    "open_tickets": customer.tickets.filter(status__in=["open", "in_progress"]).count(),
                    "outstanding_invoices": customer.invoices.filter(status__in=["issued", "overdue"]).count(),
                }

            # Add billing profile if requested (already included in serializer, but could be conditional)
            if "billing_profile" in includes:
                # Billing profile already included in customer serializer
                pass

            # Add convenience links
            if includes:  # Add links if any includes are requested
                meta["links"] = {
                    "invoices": "/api/billing/invoices/",
                    "services": "/api/services/",
                    "tickets": "/api/tickets/",
                }

            if meta:
                response_data["meta"] = meta

        logger.info(f"✅ [Customer Detail API] Retrieved details for customer {customer.company_name}")

        return Response(response_data, status=status.HTTP_200_OK)

    except Customer.DoesNotExist:
        # This shouldn't happen due to @require_customer_authentication decorator
        logger.error(f"🔥 [Customer Detail API] Customer not found: {customer.id}")
        return Response({"success": False, "error": "Customer not found"}, status=status.HTTP_404_NOT_FOUND)

    except Exception as e:
        logger.error(f"🔥 [Customer Detail API] Unexpected error for customer {customer.id}: {e}")
        return Response(
            {"success": False, "error": "Internal server error"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


# ===============================================================================
# CUSTOMER BILLING ADDRESS UPDATE API 🏠 (CHECKOUT UX ENHANCEMENT)
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by @require_customer_authentication
@permission_classes([AllowAny])  # HMAC auth via @require_customer_authentication below
# #277 follow-up: CustomerRateThrottle/BurstRateThrottle return None for verified portal
# traffic (deferring to the PortalHMAC* limits) but key ANONYMOUS traffic by safe client
# IP. DRF evaluates throttles before @require_customer_authentication rejects an unsigned
# request, so without them the pre-auth path is unthrottled. This restores the full
# DEFAULT_THROTTLE_CLASSES set for this endpoint.
@throttle_classes([PortalHMACRateThrottle, PortalHMACBurstThrottle, CustomerRateThrottle, BurstRateThrottle])
@require_customer_role_in(*BILLING_ROLES)
def update_customer_billing_address(  # noqa: C901, PLR0911, PLR0912, PLR0915  # Complexity: multi-step business logic
    request: Request, customer: Customer
) -> Response:
    """
    🏠 Update customer billing address during checkout validation failures.

    Throttling (#277): same fix as customer_users_create (#186). A per-view
    ``@throttle_classes`` REPLACES DEFAULT_THROTTLE_CLASSES rather than adding to it,
    so the previous ``[BurstAPIThrottle]`` both dropped the global per-portal HMAC
    limits and keyed on client IP — BurstAPIThrottle extends UserRateThrottle and this
    endpoint runs with ``authentication_classes([])``, so request.user is AnonymousUser
    and a caller distributing requests across IPs bypassed the 120/min cap entirely.
    The two PortalHMAC* throttles key signed traffic on the verified portal id
    (X-Portal-Id); CustomerRateThrottle/BurstRateThrottle return None for that traffic
    but key ANONYMOUS traffic by client IP, so the pre-auth path an unsigned caller
    reaches before ``@require_customer_authentication`` stays limited.

    This endpoint enables seamless inline editing of customer profile data
    when checkout validation fails, providing a smooth UX without navigation disruption.

    POST /api/customers/billing-address/

    Request Body:
    {
        "timestamp": 1234567890,
        "user_id": 123,
        "company_name": "Test Company SRL",
        "contact_name": "Ion Popescu",
        "email": "contact@testcompany.com",
        "phone": "+40722123456",
        "address_line1": "Str. Revolutiei nr. 1",
        "city": "Bucharest",
        "county": "Bucharest",
        "postal_code": "010000",
        "country": "România",
        "fiscal_code": "RO12345678",
        "vat_number": "RO12345678"
    }

    Response:
    {
        "success": true,
        "message": "Billing address updated successfully"
    }

    Security:
    - HMAC authentication required
    - Customer scoped access only
    - Validation with Romanian business compliance
    - Rate limited (burst protection)
    """

    logger.info(f"🏠 [Billing Address API] Update request for customer {customer.id}")
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    # Validate input using our custom serializer
    existing_address = customer.get_primary_address()
    existing_country = existing_address.country if existing_address else None
    serializer = CustomerBillingAddressUpdateSerializer(data=request.data, context={"country": existing_country})
    if not serializer.is_valid():
        logger.warning(f"⚠️ [Billing Address API] Validation failed for customer {customer.id}")
        return Response(
            {"success": False, "error": "Validation failed", "errors": serializer.errors},
            status=status.HTTP_400_BAD_REQUEST,
        )

    validated_data = serializer.validated_data
    if validated_data.get("vat_number"):
        vat_number, vat_error = _checked_vat_number(
            validated_data["vat_number"], validated_data.get("country") or existing_country
        )
        validated_data["vat_number"] = vat_number
        if vat_error is not None:
            return Response(
                {"success": False, "error": _("Invalid VAT number: %(error)s") % {"error": vat_error}},
                status=status.HTTP_400_BAD_REQUEST,
            )

    # Resolve the acting user from the HMAC-signed body (user_id is validated by the decorator)
    user_id = request.data.get("user_id")
    try:
        acting_user = User.objects.get(id=int(user_id), is_active=True)
    except (User.DoesNotExist, TypeError, ValueError):
        logger.error(f"🔥 [Billing Address API] Could not resolve user_id={user_id} for customer {customer.id}")
        return Response(
            {"success": False, "error": "Invalid request context"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        with transaction.atomic():
            # Locked and re-read: the owners are told what this write changes (and the old email).
            customer = _lock_customer(customer)
            contact_before = _contact_details(customer)
            # F02 fix: Build update_fields dynamically — only save fields actually provided.
            # Unconditionally saving all 4 fields triggered unnecessary audit signals and
            # could overwrite values with stale data from a prior serializer state.
            customer_update_fields: list[str] = []
            if validated_data.get("company_name"):
                customer.company_name = validated_data["company_name"]
                customer_update_fields.append("company_name")
            if validated_data.get("contact_name"):
                customer.name = validated_data["contact_name"]
                customer_update_fields.append("name")
            if validated_data.get("email"):
                customer.primary_email = validated_data["email"]
                customer_update_fields.append("primary_email")
            if validated_data.get("phone"):
                customer.primary_phone = validated_data["phone"]
                customer_update_fields.append("primary_phone")

            if customer_update_fields:
                # Include updated_at so the auto_now field is written to DB even with update_fields.
                customer.save(update_fields=[*customer_update_fields, "updated_at"])
                _tell_contact_changes(customer, contact_before)

            # F03 fix: Use ContactService.create_address() for atomic versioning.
            # The previous get_or_create + setattr loop bypassed version history and
            # was vulnerable to UniqueConstraint races under concurrent writes.
            address_fields = {
                k: validated_data[k]
                for k in ("address_line1", "city", "county", "postal_code", "country", "address_line2")
                if k in validated_data
            }
            if address_fields:
                # If core fields provided, create new versioned address
                address_line1 = address_fields.get("address_line1", "")
                city = address_fields.get("city", "")
                if address_line1 and city:
                    address_data = AddressData(
                        is_primary=True,
                        is_billing=True,
                        address_line1=address_line1,
                        city=city,
                        county=address_fields.get("county", ""),
                        postal_code=address_fields.get("postal_code", ""),
                    )
                    ContactService.create_address(
                        customer=customer,
                        user=acting_user,
                        address_data=address_data,
                        is_current=True,
                        country=address_fields.get("country")
                        or existing_country
                        or country_name(get_localisation_defaults().default_country),
                        address_line2=address_fields.get("address_line2", ""),
                    )
                else:
                    # Partial update — update existing primary address in place
                    existing_addr = customer.get_primary_address()
                    if existing_addr:
                        for field, value in address_fields.items():
                            setattr(existing_addr, field, value)
                        existing_addr.save(update_fields=[*address_fields.keys(), "updated_at"])

            # Update or create tax profile for Romanian compliance
            tax_fields = {}
            if validated_data.get("fiscal_code"):
                from apps.common.cui_validator import CUIValidator  # noqa: PLC0415

                cui_result = CUIValidator.validate_strict(validated_data["fiscal_code"])
                if not cui_result.is_valid:
                    return Response(
                        {"success": False, "error": f"Invalid CUI: {cui_result.error_message}"},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                tax_fields["cui"] = cui_result.digits
            if validated_data.get("vat_number"):
                tax_fields["vat_number"] = validated_data["vat_number"]
                # Giving a VAT number states VAT registration, also for a profile that began CUI-only.
                tax_fields["is_vat_payer"] = True
            if validated_data.get("registration_number"):
                tax_fields["registration_number"] = validated_data["registration_number"]

            if tax_fields:
                existing = CustomerTaxProfile.objects.select_for_update().filter(customer=customer).first()
                tax_before = _tax_identity(existing) if existing is not None else None
                # A new profile with only a CUI is not a VAT payer; the model default (True) would say so.
                tax_profile, created = CustomerTaxProfile.objects.get_or_create(
                    customer=customer, defaults={"is_vat_payer": bool(tax_fields.get("vat_number")), **tax_fields}
                )

                if not created:
                    for field, value in tax_fields.items():
                        setattr(tax_profile, field, value)
                    tax_profile.save(update_fields=[*tax_fields.keys(), "updated_at"])
                _tell_tax_changes(customer, tax_profile, tax_before)

        logger.info(f"✅ [Billing Address API] Successfully updated billing address for customer {customer.id}")

        return Response({"success": True, "message": "Billing address updated successfully"}, status=status.HTTP_200_OK)

    except ErasedAddressError:
        return _contact_refused()
    except Exception as e:
        logger.error(f"🔥 [Billing Address API] Update failed for customer {customer.id}: {e}")
        return Response(
            {"success": False, "error": "Failed to update billing address. Please try again."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


# ===============================================================================
# CUSTOMER USER MANAGEMENT API 👥 (Phase 7 — Portal Parity)
# ===============================================================================

MAX_ADDRESSES_PER_CUSTOMER = 10


def _get_request_data(request: HttpRequest) -> dict[str, Any]:
    """Extract parsed request body data."""
    if hasattr(request, "data"):
        return dict(request.data)
    try:
        parsed: dict[str, Any] = json.loads(request.body)
        return parsed
    except json.JSONDecodeError:
        return {}


def _extract_user_id(data: dict[str, Any]) -> int:
    """Extract and validate user_id from request data. Raises ValueError if missing."""
    raw = data.get("user_id")
    if raw is None:
        msg = "user_id is required."
        raise ValueError(msg)
    return int(raw)


def _check_self_action(user_id: int | str | None, target_user_id: int | str | None) -> Response | None:
    """Return 400 if user_id and target_user_id refer to the same person."""
    if user_id is not None and target_user_id is not None and str(user_id) == str(target_user_id):
        return Response(
            {"success": False, "error": "Cannot perform this action on yourself."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return None


_CONTACT_FIELDS = ("name", "company_name", "primary_email", "primary_phone", "website", "industry")
_TAX_IDENTITY_FIELDS = ("is_vat_payer", "cui", "vat_number", "registration_number", "cnp")


def _lock_customer(customer: Customer) -> Customer:
    """The customer row, locked and re-read; always before its tax profile, so two writers never deadlock.

    NO KEY UPDATE: the notices written with the change reference this row, and their foreign-key
    checks take a key-share lock that a plain FOR UPDATE would make wait.
    """
    return Customer.objects.select_for_update(no_key=True).get(pk=customer.pk)


def _has_legal_identity(identity: dict[str, Any]) -> bool:
    """Whether a tax profile already names the company or person; filling the first one needs no check."""
    return any(str(identity[field] or "").strip() for field in ("cui", "vat_number", "registration_number", "cnp"))


def _effective(identity: dict[str, Any]) -> dict[str, Any]:
    """What a tax identity says, so a missing value and an empty one, or a reformatted equal one, compare equal."""
    return {
        field: bool(value) if field == "is_vat_payer" else str(value or "").strip() for field, value in identity.items()
    }


def _comparable(identity: dict[str, Any], country: str | None) -> dict[str, Any]:
    """A tax identity as this view would store it, so a value stored in another form is no change.

    The CUI is reduced to its digits and the VAT number given its prefix, as an incoming value is;
    a stored value that no longer validates compares as written.
    """
    from apps.common.cui_validator import CUIValidator  # noqa: PLC0415

    comparable = _effective(identity)
    if comparable["cui"] and (cui := CUIValidator.validate_strict(comparable["cui"])).is_valid:
        comparable["cui"] = cui.digits
    if comparable["vat_number"]:
        vat_number, error = _checked_vat_number(comparable["vat_number"], country)
        if error is None:
            comparable["vat_number"] = vat_number
    return comparable


def _contact_details(customer: Customer) -> dict[str, Any]:
    return {field: getattr(customer, field) for field in _CONTACT_FIELDS}


def _tax_identity(profile: CustomerTaxProfile) -> dict[str, Any]:
    return {field: getattr(profile, field) for field in _TAX_IDENTITY_FIELDS}


def _tell_contact_changes(customer: Customer, before: dict[str, Any]) -> None:
    """Tell the owners which contact details this write changed, and the old address a new email replaced."""
    changed = [field for field in _CONTACT_FIELDS if getattr(customer, field) != before[field]]
    if changed:
        notify_company_changed(
            customer,
            "company_contact_changed",
            fields=[_field_label(Customer, field) for field in changed],
            old_email=before["primary_email"] if "primary_email" in changed else "",
        )


def _tell_tax_changes(customer: Customer, profile: CustomerTaxProfile, before: dict[str, Any] | None) -> None:
    """Tell the owners which legal or tax details this write changed (all it filled in, for a new profile)."""
    if before is None:
        changed = [field for field in _TAX_IDENTITY_FIELDS if getattr(profile, field)]
    else:
        changed = [field for field in _TAX_IDENTITY_FIELDS if getattr(profile, field) != before[field]]
    if changed:
        notify_company_changed(
            customer,
            "company_tax_changed",
            fields=[_field_label(CustomerTaxProfile, field) for field in changed],
        )


def _field_label(model: type[Model], name: str) -> Any:
    """A changed field's label, translated when the notice is written; the name for anything else."""
    field = model._meta.get_field(name)
    return field.verbose_name if isinstance(field, Field) else name


def _actor_email(user_id: int) -> str:
    """The signed-in person who made a team change, for the notice that names them."""
    return User.objects.filter(pk=user_id).values_list("email", flat=True).first() or ""


def _require_owner_role(user_id: int, customer: Customer) -> Response | None:
    """Return error response if user is not an owner of the customer."""
    membership = CustomerMembership.objects.filter(user_id=user_id, customer=customer, is_active=True).first()
    if not membership or membership.role != "owner":
        return _uniform_error_response()
    return None


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_users_list(request: HttpRequest, customer: Customer) -> Response:
    """List users (memberships) for a customer."""
    memberships = (
        CustomerMembership.objects.filter(customer=customer, is_active=True)
        .select_related("user")
        .order_by("role", "user__email")
    )
    users_data = [
        {
            "user_id": m.user.id,
            "email": m.user.email,
            "first_name": m.user.first_name,
            "last_name": m.user.last_name,
            "role": m.role,
            "is_active": m.is_active,
            "is_primary": m.is_primary,
            "created_at": m.created_at.isoformat(),
        }
        for m in memberships
    ]
    return Response({"success": True, "users": users_data})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_users_add(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Add an existing user to a customer organization."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    # Require owner role
    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    target_user_id = data.get("target_user_id")
    role = data.get("role", "viewer")

    if not target_user_id:
        return Response({"success": False, "error": "target_user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    # Validate role
    valid_roles = [c[0] for c in CustomerMembership.CUSTOMER_ROLE_CHOICES]
    if role not in valid_roles:
        return Response(
            {"success": False, "error": f"Invalid role. Must be one of: {', '.join(valid_roles)}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        target_user = User.objects.get(id=target_user_id, is_active=True)
    except User.DoesNotExist:
        return Response({"success": False, "error": "User not found."}, status=status.HTTP_404_NOT_FOUND)

    try:
        with transaction.atomic():
            if CustomerMembership.objects.filter(customer=customer, user=target_user).exists():
                return Response(
                    {"success": False, "error": "User is already a member."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            CustomerMembership.objects.create(customer=customer, user=target_user, role=role)
            notify_team_change(
                customer, "team_member_added", actor_email=_actor_email(user_id), member=target_user, new_role=role
            )
    except IntegrityError:
        return Response(
            {"success": False, "error": "User is already a member of this customer."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    logger.info(f"✅ [User Management API] User {target_user.email} added to customer {customer.id} as {role}")
    return Response({"success": True, "message": f"User added as {role}."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@throttle_classes(
    [
        PortalHMACRateThrottle,
        PortalHMACBurstThrottle,
        PortalHMACCreateUserThrottle,
        CustomerRateThrottle,
        BurstRateThrottle,
    ]
)
@require_customer_authentication
def customer_users_create(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Create a new user and add them to the customer organization.

    Throttling: a per-view ``@throttle_classes`` overrides DEFAULT_THROTTLE_CLASSES,
    so we re-list the global per-portal HMAC throttles and layer a stricter
    create-user cap on top. The previous BurstAPIThrottle (api_burst, 120/min)
    was a regression here — it extends UserRateThrottle and this endpoint runs
    with authentication_classes([]), so it keyed on client IP and a caller
    distributing requests across IPs could bypass it. The first three throttles
    key on the verified portal id (X-Portal-Id) and bound signed traffic;
    CustomerRateThrottle/BurstRateThrottle return None for portal traffic but
    key ANONYMOUS traffic by client IP, so the pre-auth path an unsigned caller
    reaches before @require_customer_authentication is still limited (#277)."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    email_input = data.get("email", "")
    role = data.get("role", "viewer")
    first_name = data.get("first_name", "").strip()
    last_name = data.get("last_name", "").strip()

    if not email_input:
        return Response({"success": False, "error": "Email is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        # Timing-safe validator that also normalizes (strip + lowercase).
        email = str(SecureInputValidator.validate_email_secure(email_input, context="customer_user_creation"))
    except ValidationError:
        return Response(
            {"success": False, "error": "Invalid email address."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    valid_roles = [c[0] for c in CustomerMembership.CUSTOMER_ROLE_CHOICES]
    if role not in valid_roles:
        return Response(
            {"success": False, "error": f"Invalid role. Must be one of: {', '.join(valid_roles)}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        with transaction.atomic():
            existing_user = User.objects.select_for_update().filter(email=email).first()
            if existing_user is not None:
                # The inviter is allowed to know about members of THEIR own customer.
                # Cross-tenant existence is not disclosed — return a generic message instead.
                if CustomerMembership.objects.filter(customer=customer, user=existing_user).exists():
                    return Response(
                        {"success": False, "error": "This user is already a member of your organization."},
                        status=status.HTTP_409_CONFLICT,
                    )
                return Response(
                    {
                        "success": False,
                        "error": "Cannot create a user with this email. Contact support if you need help.",
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            # Invite-only flow: user is created with an unusable password.
            # They must complete account setup via the password-reset link sent separately.
            new_user = User.objects.create_user(email=email, first_name=first_name, last_name=last_name)
            CustomerMembership.objects.create(customer=customer, user=new_user, role=role)
            notify_team_change(
                customer, "team_member_added", actor_email=_actor_email(user_id), member=new_user, new_role=role
            )
    except IntegrityError:
        # Race: a concurrent request created the same email between the SELECT and the INSERT.
        # Mirror the cross-tenant generic message; do not disclose where the row landed.
        return Response(
            {"success": False, "error": "Cannot create a user with this email. Contact support if you need help."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    # Send invite email with password reset link via the public, rate-limited wrapper.
    email_sent = SecureCustomerUserService.send_welcome_invite(
        new_user, customer, request_ip=get_safe_client_ip(request)
    )

    logger.info(f"✅ [User Management API] New user {email} created and added to customer {customer.id}")
    return Response(
        {
            "success": True,
            "user_id": new_user.id,
            "message": f"User created and added as {role}.",
            "invite_email_sent": email_sent,
        },
        status=status.HTTP_201_CREATED,
    )


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_users_role(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Change a user's role within the customer organization."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    target_user_id = data.get("target_user_id")
    new_role = data.get("new_role")

    if not target_user_id or not new_role:
        return Response(
            {"success": False, "error": "target_user_id and new_role are required."}, status=status.HTTP_400_BAD_REQUEST
        )

    self_error = _check_self_action(user_id, target_user_id)
    if self_error:
        return self_error

    valid_roles = [c[0] for c in CustomerMembership.CUSTOMER_ROLE_CHOICES]
    if new_role not in valid_roles:
        return Response(
            {"success": False, "error": f"Invalid role. Must be one of: {', '.join(valid_roles)}"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    with transaction.atomic():
        # Locked and re-read: the role told is the one this write replaces, with its notice in one commit.
        try:
            membership = CustomerMembership.objects.select_for_update().get(
                customer=customer, user_id=target_user_id, is_active=True
            )
        except CustomerMembership.DoesNotExist:
            return Response({"success": False, "error": "Membership not found."}, status=status.HTTP_404_NOT_FOUND)

        # Prevent demoting the last owner
        if membership.role == "owner" and new_role != "owner":
            owner_count = CustomerMembership.objects.filter(customer=customer, role="owner", is_active=True).count()
            if owner_count <= 1:
                return Response(
                    {"success": False, "error": "Cannot remove the last owner. Assign another owner first."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        old_role = membership.role
        membership.role = new_role
        membership.save(update_fields=["role", "updated_at"])
        notify_team_change(
            customer,
            "team_role_changed",
            actor_email=_actor_email(user_id),
            member=membership.user,
            old_role=old_role,
            new_role=new_role,
        )
    logger.info(
        f"✅ [User Management API] Role changed for user {target_user_id} on customer {customer.id}: {old_role} → {new_role}"
    )
    return Response({"success": True, "message": f"Role changed from {old_role} to {new_role}."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_users_remove(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Remove a user from the customer organization."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    target_user_id = data.get("target_user_id")
    if not target_user_id:
        return Response({"success": False, "error": "target_user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    self_error = _check_self_action(user_id, target_user_id)
    if self_error:
        return self_error

    with transaction.atomic():
        # Locked and re-read, the removal and its notice in one commit.
        try:
            membership = CustomerMembership.objects.select_for_update().get(
                customer=customer, user_id=target_user_id, is_active=True
            )
        except CustomerMembership.DoesNotExist:
            return Response({"success": False, "error": "Membership not found."}, status=status.HTTP_404_NOT_FOUND)

        # Prevent removing the last owner
        if membership.role == "owner":
            owner_count = CustomerMembership.objects.filter(customer=customer, role="owner", is_active=True).count()
            if owner_count <= 1:
                return Response(
                    {"success": False, "error": "Cannot remove the last owner."}, status=status.HTTP_400_BAD_REQUEST
                )

        # Prevent removing the last user
        total_members = CustomerMembership.objects.filter(customer=customer, is_active=True).count()
        if total_members <= 1:
            return Response(
                {"success": False, "error": "Cannot remove the last member of a customer."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        membership.is_active = False
        membership.save(update_fields=["is_active", "updated_at"])
        notify_team_change(customer, "team_member_removed", actor_email=_actor_email(user_id), member=membership.user)
    logger.info(f"✅ [User Management API] User {target_user_id} removed from customer {customer.id}")
    return Response({"success": True, "message": "User removed from customer."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_users_toggle_status(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Suspend or activate a user's membership."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    target_user_id = data.get("target_user_id")
    if not target_user_id:
        return Response({"success": False, "error": "target_user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    self_error = _check_self_action(user_id, target_user_id)
    if self_error:
        return self_error

    try:
        target_user = User.objects.get(id=target_user_id)
    except User.DoesNotExist:
        return Response({"success": False, "error": "User not found."}, status=status.HTTP_404_NOT_FOUND)

    # Toggle membership-scoped active status (does not affect global user account)
    with transaction.atomic():
        # Locked and re-read, the change and its notice in one commit.
        try:
            membership = CustomerMembership.objects.select_for_update().get(customer=customer, user=target_user)
        except CustomerMembership.DoesNotExist:
            return Response(
                {"success": False, "error": "User is not a member of this customer."}, status=status.HTTP_404_NOT_FOUND
            )

        membership.is_active = not membership.is_active
        membership.save(update_fields=["is_active", "updated_at"])
        # Suspending a member takes them off the team, reactivating puts them back: told as either.
        notify_team_change(
            customer,
            "team_member_added" if membership.is_active else "team_member_removed",
            actor_email=_actor_email(user_id),
            member=target_user,
            new_role=membership.role,
        )
    new_status = "activated" if membership.is_active else "suspended"
    logger.info(f"✅ [User Management API] Membership for {target_user.email} {new_status} for customer {customer.id}")
    return Response({"success": True, "is_active": membership.is_active, "message": f"User {new_status}."})


# ===============================================================================
# CUSTOMER PROFILE & ADDRESS API 📍 (Phase 7 — Portal Parity)
# ===============================================================================


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_update(request: HttpRequest, customer: Customer) -> Response:
    """Update customer details (name, email, phone, etc.)."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    # Owner or billing role required
    membership = CustomerMembership.objects.filter(user_id=user_id, customer=customer, is_active=True).first()
    if not membership or membership.role not in ("owner", "billing"):
        return _uniform_error_response()
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    try:
        return _apply_customer_update(customer, data)
    except ErasedAddressError:
        return _contact_refused()


def _contact_refused() -> Response:
    """A contact email that is an erased person's address is refused with a generic answer (#934)."""
    return Response(
        {"success": False, "error": "This email address cannot be used as the contact."},
        status=status.HTTP_400_BAD_REQUEST,
    )


def _apply_customer_update(customer: Customer, data: dict[str, Any]) -> Response:
    update_fields = []
    with transaction.atomic():
        # Locked and re-read: the change the owners are told about is the one this write makes.
        customer = _lock_customer(customer)
        before = _contact_details(customer)
        for field in _CONTACT_FIELDS:
            if field in data:
                value = data[field]
                if not isinstance(value, str):
                    return Response(
                        {"success": False, "error": f"Field '{field}' must be a string."},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                if field == "primary_phone" and value.strip():
                    address = customer.get_billing_address()
                    try:
                        value = normalize_phone(value, address.country if address else "")
                    except ValidationError as error:
                        return Response(
                            {"success": False, "error": error.messages[0]}, status=status.HTTP_400_BAD_REQUEST
                        )
                setattr(customer, field, value.strip())
                update_fields.append(field)
        if update_fields:
            customer.save(update_fields=[*update_fields, "updated_at"])
            _tell_contact_changes(customer, before)
    if update_fields:
        logger.info(f"✅ [Customer API] Updated fields {update_fields} for customer {customer.id}")

    return Response({"success": True, "message": "Customer updated."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
@transaction.atomic
def customer_tax_profile_update(  # noqa: C901, PLR0911, PLR0912, PLR0915  # Validate each permitted field, save, and tell the owners
    request: HttpRequest, customer: Customer
) -> Response:
    """Update customer tax profile (CUI, VAT number, etc.)."""

    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    membership = CustomerMembership.objects.filter(user_id=user_id, customer=customer, is_active=True).first()
    if not membership or membership.role not in ("owner", "billing"):
        return _uniform_error_response()

    cnp: str | None = None
    if "cnp" in data:
        raw_cnp = data["cnp"]
        cnp = raw_cnp.strip().replace(" ", "") if isinstance(raw_cnp, str) else ""
        if not cnp.isascii() or not CNPValidator.validate(cnp).is_valid:
            return Response({"success": False, "error": _("Enter a valid CNP.")}, status=status.HTTP_400_BAD_REQUEST)

    tax_bool_fields = {"is_vat_payer"}
    tax_string_fields = {"cui", "vat_number", "registration_number"}
    if "reverse_charge_eligible" in data:
        logger.info("✅ [Customer API] Ignored derived reverse-charge flag for customer %s", customer.id)

    # A new profile is a VAT payer only when given a VAT number; the model default (True) would say so.
    customer = _lock_customer(customer)  # the customer before its tax profile, as billing-address does
    tax_profile, _created = CustomerTaxProfile.objects.get_or_create(
        customer=customer, defaults={"is_vat_payer": bool(str(data.get("vat_number") or "").strip())}
    )
    # Locked and re-read (the view runs in one transaction): owners are told what this write changes.
    tax_profile = CustomerTaxProfile.objects.select_for_update().get(pk=tax_profile.pk)
    before = _tax_identity(tax_profile)
    update_fields = []
    for field in tax_bool_fields | tax_string_fields:
        if field in data:
            value = data[field]
            if field in tax_bool_fields:
                value = value.lower() in ("true", "1", "on", "yes") if isinstance(value, str) else bool(value)
            else:
                if not isinstance(value, str):
                    return Response(
                        {"success": False, "error": f"Field '{field}' must be a string."},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                value = value.strip()
                if field == "cui" and value:
                    from apps.common.cui_validator import CUIValidator  # noqa: PLC0415

                    result = CUIValidator.validate_strict(value)
                    if not result.is_valid:
                        return Response(
                            {"success": False, "error": f"Invalid CUI: {result.error_message}"},
                            status=status.HTTP_400_BAD_REQUEST,
                        )
                    value = result.digits
                if field == "vat_number" and value:
                    billing_address = customer.get_billing_address()
                    value, vat_error = _checked_vat_number(value, billing_address.country if billing_address else None)
                    if vat_error is not None:
                        return Response(
                            {"success": False, "error": _("Invalid VAT number: %(error)s") % {"error": vat_error}},
                            status=status.HTTP_400_BAD_REQUEST,
                        )
            setattr(tax_profile, field, value)

            update_fields.append(field)

    if cnp is not None:
        tax_profile.cnp = cnp
        update_fields.append("cnp")

    if tax_profile.vat_number and "vat_number" in update_fields and "is_vat_payer" not in data:
        # Giving a VAT number states VAT registration, also for a profile that began CUI-only.
        tax_profile.is_vat_payer = True
        update_fields.append("is_vat_payer")

    billing = customer.get_billing_address()
    country = billing.country if billing else None
    if _has_legal_identity(before) and _comparable(_tax_identity(tax_profile), country) != _comparable(before, country):
        refusal = step_up_refusal(request)
        if refusal is not None:
            return refusal

    if update_fields:
        with transaction.atomic():
            tax_profile.save(update_fields=[*update_fields, "updated_at"])
            _tell_tax_changes(customer, tax_profile, before)
        logger.info(f"✅ [Customer API] Updated tax profile fields {update_fields} for customer {customer.id}")

    if cnp is not None:
        from apps.audit.services import (  # noqa: PLC0415  # Cross-app audit (ADR-0007).
            AuditContext,
            AuditEventData,
            AuditService,
        )

        AuditService.log_event(
            AuditEventData(
                event_type="tax_profile_cnp_set",
                content_object=tax_profile,
                description=_("A CNP was set on the tax profile."),
            ),
            AuditContext(user=membership.user),
        )

    return Response({"success": True, "message": "Tax profile updated."}, headers={"Cache-Control": "no-store"})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_addresses_list(request: HttpRequest, customer: Customer) -> Response:
    """List all addresses for a customer."""
    addresses = CustomerAddress.objects.filter(customer=customer).order_by("-is_current", "-is_primary", "-is_billing")
    addresses_data = [
        {
            "id": addr.id,
            "is_primary": addr.is_primary,
            "is_billing": addr.is_billing,
            "label": addr.label,
            "is_current": addr.is_current,
            "address_line1": addr.address_line1,
            "address_line2": getattr(addr, "address_line2", ""),
            "city": addr.city,
            "county": addr.county,
            "country": addr.country,
            "postal_code": addr.postal_code,
        }
        for addr in addresses
    ]
    return Response({"success": True, "addresses": addresses_data})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_addresses_add(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Add a new address to a customer."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    # Enforce max address limit
    current_count = CustomerAddress.objects.filter(customer=customer).count()
    if current_count >= MAX_ADDRESSES_PER_CUSTOMER:
        return Response(
            {"success": False, "error": f"Maximum of {MAX_ADDRESSES_PER_CUSTOMER} addresses per customer."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    address_line1 = data.get("address_line1", "").strip() if isinstance(data.get("address_line1"), str) else ""
    city = data.get("city", "").strip() if isinstance(data.get("city"), str) else ""
    for field, value in (("address_line1", address_line1), ("city", city)):
        if not value:
            return Response(
                {"success": False, "error": f"{field} is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

    flags = CustomerAddressFlagsSerializer(data=data)
    if not flags.is_valid():
        return Response(
            {"success": False, "error": "Validation failed", "errors": flags.errors},
            status=status.HTTP_400_BAD_REQUEST,
        )
    label_raw = data.get("label", "")
    label = str(label_raw).strip() if label_raw else ""

    address = CustomerAddress.objects.create(
        customer=customer,
        is_primary=flags.validated_data["is_primary"],
        is_billing=flags.validated_data["is_billing"],
        label=label,
        is_current=flags.validated_data["is_current"],
        address_line1=address_line1,
        address_line2=data.get("address_line2", ""),
        city=city,
        county=data.get("county", ""),
        country=data.get("country") or country_name(get_localisation_defaults().default_country),
        postal_code=data.get("postal_code", ""),
    )
    logger.info(f"✅ [Customer API] Address {address.id} added to customer {customer.id}")
    return Response(
        {"success": True, "address_id": address.id, "message": "Address added."}, status=status.HTTP_201_CREATED
    )


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_addresses_update(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Update an existing customer address."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    address_id = data.get("address_id")
    if not address_id:
        return Response({"success": False, "error": "address_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        address = CustomerAddress.objects.get(id=address_id, customer=customer)
    except CustomerAddress.DoesNotExist:
        return Response({"success": False, "error": "Address not found."}, status=status.HTTP_404_NOT_FOUND)

    flags = CustomerAddressFlagsSerializer(data=data, partial=True)
    if not flags.is_valid():
        return Response(
            {"success": False, "error": "Validation failed", "errors": flags.errors},
            status=status.HTTP_400_BAD_REQUEST,
        )
    data = {**data, **flags.validated_data}

    updatable = {
        "is_primary",
        "is_billing",
        "label",
        "is_current",
        "address_line1",
        "address_line2",
        "city",
        "county",
        "country",
        "postal_code",
    }
    update_fields = []
    for field in updatable:
        if field in data:
            setattr(address, field, data[field])
            update_fields.append(field)

    if update_fields:
        address.save(update_fields=[*update_fields, "updated_at"])
        logger.info(f"✅ [Customer API] Address {address_id} updated for customer {customer.id}")

    return Response({"success": True, "message": "Address updated."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_addresses_delete(request: HttpRequest, customer: Customer) -> Response:  # noqa: PLR0911
    """Delete a customer address."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    address_id = data.get("address_id")
    if not address_id:
        return Response({"success": False, "error": "address_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        address = CustomerAddress.objects.get(id=address_id, customer=customer)
    except CustomerAddress.DoesNotExist:
        return Response({"success": False, "error": "Address not found."}, status=status.HTTP_404_NOT_FOUND)

    # Guard: cannot delete the last primary or billing address
    if address.is_primary or address.is_billing:
        role_label = "primary" if address.is_primary else "billing"
        flag_filter = {"is_primary": True} if address.is_primary else {"is_billing": True}
        remaining = (
            CustomerAddress.objects.filter(customer=customer, deleted_at__isnull=True, **flag_filter)
            .exclude(pk=address.pk)
            .count()
        )
        if remaining == 0:
            return Response(
                {
                    "success": False,
                    "error": f"Cannot delete the only {role_label} address. Add a replacement first.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

    acting_user = User.objects.filter(id=user_id).first()
    address.soft_delete(user=acting_user)
    logger.info(f"✅ [Customer API] Address {address_id} soft-deleted from customer {customer.id}")
    return Response({"success": True, "message": "Address deleted."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_addresses_set_primary(request: HttpRequest, customer: Customer) -> Response:
    """Set an address as the primary address for a customer."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    address_id = data.get("address_id")
    if not address_id:
        return Response({"success": False, "error": "address_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        address = CustomerAddress.objects.get(id=address_id, customer=customer)
    except CustomerAddress.DoesNotExist:
        return Response({"success": False, "error": "Address not found."}, status=status.HTTP_404_NOT_FOUND)

    address.is_primary = True
    address.save(update_fields=["is_primary", "updated_at"])
    logger.info(f"✅ [Customer API] Address {address_id} set as primary for customer {customer.id}")
    return Response({"success": True, "message": "Address set as primary."})


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_authentication
def customer_addresses_set_billing(request: HttpRequest, customer: Customer) -> Response:
    """Set an address as the billing address for a customer."""
    data = _get_request_data(request)
    try:
        user_id = _extract_user_id(data)
    except ValueError:
        return Response({"success": False, "error": "user_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    owner_error = _require_owner_role(user_id, customer)
    if owner_error:
        return owner_error
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal

    address_id = data.get("address_id")
    if not address_id:
        return Response({"success": False, "error": "address_id is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        address = CustomerAddress.objects.get(id=address_id, customer=customer)
    except CustomerAddress.DoesNotExist:
        return Response({"success": False, "error": "Address not found."}, status=status.HTTP_404_NOT_FOUND)

    address.is_billing = True
    address.save(update_fields=["is_billing", "updated_at"])
    logger.info(f"✅ [Customer API] Address {address_id} set as billing for customer {customer.id}")
    return Response({"success": True, "message": "Address set as billing."})
