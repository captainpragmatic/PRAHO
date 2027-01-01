from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any, TypedDict

from django.contrib.auth import get_user_model
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.db import IntegrityError, NotSupportedError, models, transaction
from django.utils import timezone
from django.utils.translation import gettext as _
from django_fsm import ConcurrentTransition, TransitionNotAllowed

from apps.audit.actor_context import bind_current_actor
from apps.billing.models import Currency
from apps.common.localisation import normalize_country_code
from apps.common.operator import operator_country
from apps.common.row_locks import lock_many_and_load
from apps.common.transactions import best_effort_atomic
from apps.common.types import EmailAddress, Err, Ok, Result
from apps.common.utils import operator_today
from apps.common.validators import log_security_event
from apps.products.models import Product
from apps.provisioning.service_models import Service, ServicePlan

if TYPE_CHECKING:
    from collections.abc import Iterable

    from apps.billing.models import Invoice
    from apps.customers.models import Customer
    from apps.orders.checkout_consents import CheckoutConsents
    from apps.users.models import User

    from .models import Order, OrderItem

"""
Order Management Services for PRAHO Platform
Handles order lifecycle, Romanian VAT compliance, and integration with billing/provisioning.
"""

UserModel = get_user_model()
logger = logging.getLogger(__name__)

_ORDER_PERIOD_ALIASES = {"semi_annual": "semiannual", "yearly": "annual"}
_ORDER_PERIOD_TO_SERVICE_CYCLE = {
    "monthly": "monthly",
    "quarterly": "quarterly",
    "semiannual": "semi_annual",
    "annual": "annual",
    # Service requires a cycle value even when the item is explicitly one-time.
    "once": "monthly",
}
# The periods an order item can be fulfilled with: each has a service cycle.
ORDERABLE_BILLING_PERIODS = tuple(_ORDER_PERIOD_TO_SERVICE_CYCLE)
_ORDER_PERIOD_TO_SUBSCRIPTION_CYCLE = {
    "monthly": "monthly",
    "quarterly": "quarterly",
    "semiannual": "semi_annual",
    "annual": "yearly",
}


def _order_item_billing_period(item: Any) -> str:
    """Return the canonical paid billing-period snapshot for an order item."""
    config = item.config if isinstance(item.config, dict) else {}
    period = str(config.get("billing_period") or config.get("billing_cycle") or "monthly")
    period = _ORDER_PERIOD_ALIASES.get(period, period)
    if period not in _ORDER_PERIOD_TO_SERVICE_CYCLE:
        raise ValueError(f"Unsupported order item billing period: {period}")
    return period


def _attach_domain_order_item(order: Order, line: OrderItem) -> None:
    """Record the registration or transfer a domain line sells, or refuse the whole order.

    Raises inside the order's transaction, so a line that cannot be recorded leaves no order.
    """
    from apps.domains.services import DomainOrderService  # noqa: PLC0415  # ADR-0007: cross-app at call time

    if not line.is_domain_line:
        return
    quoted = DomainOrderService.quote_order_item(line, order.currency_id)
    if quoted.is_err():
        raise ValueError(quoted.unwrap_err())
    quote = quoted.unwrap()
    if line.unit_price_cents * line.quantity != quote.total_cents:
        raise ValueError(f"{quote.domain_name} costs {quote.total_cents}, not {line.unit_price_cents * line.quantity}")
    created, result = DomainOrderService.create_domain_order_item(
        order, quote.domain_name, quote.action, years=quote.years, order_item=line, registrar=quote.registrar
    )
    if not created:
        raise ValueError(str(result))


def _domain_admission_refusal(order: Order) -> str | None:
    """Why the order's recorded domains cannot become payable now, or None.

    Run under the selling-currency lock, so another submission naming the same domain has either
    committed its hold or not started.
    """
    from apps.domains.order_fulfilment import ORDERABLE_DOMAIN_ACTIONS  # noqa: PLC0415  # ADR-0007
    from apps.domains.services import DomainOrderService  # noqa: PLC0415  # ADR-0007

    seen: set[str] = set()
    for item in order.domain_items.filter(action__in=ORDERABLE_DOMAIN_ACTIONS).order_by("created_at", "pk"):
        if item.domain_name in seen:
            reason = _("This domain is on the order twice.")
            return f"{item.domain_name}: {reason}"
        seen.add(item.domain_name)
        refusal = DomainOrderService.admission_refusal(item.domain_name, item.action, exclude_order_id=order.pk)
        if refusal is not None:
            return f"{item.domain_name}: {refusal}"
    return None


def _service_lines(items: Iterable[OrderItem]) -> list[OrderItem]:
    """The lines a hosting service fulfils: domain lines are fulfilled by their registrar."""
    return [item for item in items if not item.is_domain_line]


def _enqueue_domain_item_processing(order: Order) -> None:
    """Enqueue registrar-side processing of the order's domain items on commit.

    BOTH provisioning entry points must call this — the staff/manual
    update_order_status transition AND the automatic confirm_order payment path
    (which calls start_provisioning() directly and never passes through
    update_order_status). Registrar HTTP is network I/O and never runs inside
    the order transaction. The callback logs loudly on enqueue failure: the
    transaction has already committed, so a silent exception here would strand
    paid domain items with no queue record.
    """
    if not order.domain_items.exists():
        return

    domain_order_id = str(order.pk)

    def _enqueue() -> None:
        try:
            from django_q.tasks import async_task  # noqa: PLC0415  # Deferred

            async_task("apps.domains.tasks.process_order_domain_items", domain_order_id)
        except Exception:
            logger.error(
                "🔥 [Orders] Failed to enqueue domain item processing for order %s — "
                "paid domain items will not be processed until manually re-triggered",
                domain_order_id,
                exc_info=True,
            )

    transaction.on_commit(_enqueue)


def _enqueue_service_line_fulfilment(order: Order, *, task_time_limit: int | None = None) -> None:
    """Queue one fulfilment task per pending service line, on commit (apps.orders.hosting_fulfilment).

    BOTH provisioning entry points call this, beside _enqueue_domain_item_processing. A lost enqueue is
    healed by recover_hosting_order_lines; a duplicate is harmless, because fulfilment is idempotent. A
    sweep confirming many orders passes the budget it resolved once, instead of one lookup per order.
    """
    item_ids = [str(item.pk) for item in _service_lines(order.items.filter(provisioning_status="pending"))]
    if not item_ids:
        return

    def _enqueue() -> None:
        from django_q.tasks import async_task  # noqa: PLC0415  # Deferred

        from .tasks import get_task_time_limit  # noqa: PLC0415  # tasks imports this module

        budget = task_time_limit if task_time_limit is not None else get_task_time_limit()
        for item_id in item_ids:
            # One savepoint per job: a failed insert keeps the jobs before it and lets the next one run.
            # The recovery sweep (recover_hosting_order_lines) picks up a line whose job was lost.
            with best_effort_atomic(
                logger=logger, scope="Orders", message=f"Failed to enqueue fulfilment for line {item_id}"
            ):
                async_task("apps.orders.tasks.provision_order_item", item_id, timeout=budget)

    transaction.on_commit(_enqueue)


def _release_promotions_for_cancelled_order(order: Order) -> None:
    """Delegate cancellation cleanup to the shared trigger-aware composite."""
    try:
        from apps.promotions.services import release_promotions_for_order  # noqa: PLC0415

        release_promotions_for_order(order, trigger="cancellation")
    except Exception:
        logger.error(
            "🔥 [Orders] Promotion release failed for cancelled order %s — "
            "promotion value may remain consumed, review manually",
            order.order_number,
            exc_info=True,
        )


def _lock_cancellation_documents(order: Order) -> Order:
    """Lock fresh cancellation documents before the caller locks the order."""
    from apps.billing.models import Invoice, ProformaInvoice  # noqa: PLC0415  # ADR-0007

    from .models import Order as OrderModel  # noqa: PLC0415

    # Match timeout cancellation and settlement: proforma, invoice, then order.
    candidate = OrderModel.objects.only("proforma_id", "invoice_id").get(pk=order.pk)
    if candidate.proforma_id is not None:
        ProformaInvoice.objects.select_for_update(of=("self",)).get(pk=candidate.proforma_id)
    if candidate.invoice_id is not None:
        Invoice.objects.select_for_update(of=("self",)).get(pk=candidate.invoice_id)
    return candidate


VOID_INVOICE_CANCELLABLE_ORDER_STATUSES = ("awaiting_payment", "paid", "in_review", "provisioning")


def cancel_orders_for_void_invoice(invoice_id: int, order_ids: tuple[uuid.UUID, ...]) -> list[str]:
    """Cancel after commit, with fresh state and the canonical document lock order.

    A committed void invoice plus a cancellable order is the durable retry marker.
    process_pending_orders retries these pairs even if the callback never ran.
    """
    from apps.billing.models import Invoice  # noqa: PLC0415  # ADR-0007

    from .models import Order as OrderModel  # noqa: PLC0415

    errors: list[str] = []
    for order_id in order_ids:
        order_number = str(order_id)
        try:
            with transaction.atomic():
                candidate = OrderModel.objects.get(pk=order_id)
                order_number = candidate.order_number
                documents = _lock_cancellation_documents(candidate)
                order = OrderModel.objects.select_for_update(of=("self",)).get(pk=order_id)
                if order.invoice_id != invoice_id or order.status not in VOID_INVOICE_CANCELLABLE_ORDER_STATUSES:
                    continue
                if order.proforma_id != documents.proforma_id or order.invoice_id != documents.invoice_id:
                    raise RuntimeError(_("Order payment documents changed; please retry cancellation."))
                # _lock_cancellation_documents already locked this invoice after the proforma.
                invoice = Invoice.objects.get(pk=invoice_id)
                if invoice.status != "void":
                    continue
                result = OrderService.update_order_status(
                    order,
                    StatusChangeData(
                        new_status="cancelled",
                        notes=_("Related invoice %(number)s was voided") % {"number": invoice.display_number},
                    ),
                )
                if result.is_err():
                    raise RuntimeError(result.unwrap_err())
                logger.info("📋 [Orders] Cancelled %s due to voided invoice %s", order_number, invoice_id)
        except OrderModel.DoesNotExist:
            continue
        except Exception as exc:
            errors.append(f"Invoice {invoice_id}, order {order_id}: {exc}")
            logger.critical(
                "🔥 [Orders] Cancellation failed for order %s (%s), void invoice %s; "
                "process_pending_orders will retry; review if failures persist",
                order_number,
                order_id,
                invoice_id,
                exc_info=True,
            )
    return errors


# ===============================================================================
# ORDER SERVICE PARAMETER OBJECTS
# ===============================================================================


class OrderFilters(TypedDict, total=False):
    """Type definition for order filtering parameters"""

    status: str
    customer_id: uuid.UUID
    order_number: str
    date_from: str
    date_to: str
    min_total: Decimal
    max_total: Decimal
    search: str


class OrderItemData(TypedDict, total=False):
    """Type definition for order item data"""

    product_id: uuid.UUID | None
    service_id: uuid.UUID | None
    quantity: int
    unit_price_cents: int
    setup_cents: int
    billing_period: str
    description: str
    domain_name: str
    meta: dict[str, Any]


class BillingAddressData(TypedDict):
    """Type definition for Romanian billing address with compliance fields"""

    company_name: str
    contact_name: str
    email: EmailAddress
    phone: str
    address_line1: str
    address_line2: str
    city: str
    county: str
    postal_code: str
    country: str
    fiscal_code: str  # CUI in Romania
    registration_number: str
    vat_number: str


@dataclass
class OrderCreateData:
    """Parameter object for order creation"""

    customer: Customer
    items: list[OrderItemData]
    billing_address: BillingAddressData
    currency: str | None = None
    notes: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    idempotency_key: str = ""
    payment_method: str = ""
    coupon_codes: list[str] = field(default_factory=list)
    promotion_quote: str = ""
    gift_code: str = ""
    currency_revision: int | None = None
    # What the customer accepted at checkout; staff-created orders carry none.
    consents: CheckoutConsents | None = None
    # First-touch UTM tags and referring site, cleaned (apps.common.intent).
    attribution: dict[str, str] = field(default_factory=dict)


@dataclass
class OrderUpdateData:
    """Parameter object for order updates"""

    billing_address: BillingAddressData | None = None
    notes: str | None = None
    meta: dict[str, Any] | None = None


@dataclass
class StatusChangeData:
    """Parameter object for order status changes"""

    new_status: str
    notes: str = ""
    changed_by: User | None = None


# ===============================================================================
# ORDER CALCULATION SERVICES
# ===============================================================================


class OrderCalculationService:
    """
    Service for order financial calculations with Romanian VAT compliance.

    IMPORTANT: All VAT calculations delegated to OrderVATCalculator for consistency.
    This ensures all financial calculations use the same rounding and tax rules.
    """

    @staticmethod
    def calculate_order_totals(
        items: list[OrderItemData], customer: Customer | None = None, billing_address: dict[str, Any] | None = None
    ) -> dict[str, int]:
        """
        Calculate order subtotal, VAT, and total in cents using authoritative VAT calculator.

        Args:
            items: Order items with pricing
            customer: Customer for VAT determination (optional, defaults to Romanian business)
            billing_address: Billing address for VAT calculation (optional)

        Returns:
            Dict with subtotal_cents, tax_cents, total_cents
        """
        # Calculate subtotal from items
        subtotal_cents = 0
        for item in items:
            unit = int(item["unit_price_cents"]) if item.get("unit_price_cents") is not None else 0
            qty = int(item["quantity"]) if item.get("quantity") is not None else 0
            setup = int(item.get("setup_cents", 0))
            subtotal_cents += (qty * unit) + setup

        # Use authoritative VAT calculator for consistency
        from .vat_rules import (  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import
            CustomerVATInfo,
            OrderVATCalculator,
        )

        # Determine customer context for VAT calculation
        if billing_address:
            country = normalize_country_code(billing_address.get("country")) or operator_country()
            vat_number = billing_address.get("vat_number") or billing_address.get("vat_id")
            is_business = bool(billing_address.get("company_name")) or bool(vat_number)
        elif customer:
            country = normalize_country_code(getattr(customer, "country", "")) or operator_country()
            is_business = bool(getattr(customer, "company_name", ""))
            vat_number = getattr(customer.tax_profile, "vat_number", "") if hasattr(customer, "tax_profile") else ""
        else:
            # Default to a business in the operator's country
            country = operator_country()
            is_business = True
            vat_number = ""

        # Calculate VAT using authoritative calculator
        customer_vat_info: CustomerVATInfo = {
            "country": country,
            "is_business": is_business,
            "vat_number": vat_number,
            "customer_id": str(customer.id) if customer else "unknown",
            "order_id": "calculation",
        }

        # Inject per-customer overrides from CustomerTaxProfile (if available)
        if customer and hasattr(customer, "tax_profile"):
            try:
                tax_profile = customer.tax_profile
                customer_vat_info["is_vat_payer"] = tax_profile.is_vat_payer
                customer_vat_info["reverse_charge_eligible"] = tax_profile.reverse_charge_eligible
                from apps.billing.vies_evidence import vies_verified_for  # noqa: PLC0415

                customer_vat_info["vies_verified"] = vies_verified_for(
                    tax_profile,
                    customer_vat_info.get("vat_number"),
                    billing_name=str((billing_address or {}).get("company_name") or customer.get_billing_name()),
                )
                customer_vat_info["vat_rate_reason"] = tax_profile.vat_rate_reason
                # Pass custom rate if explicitly set (None means "use country default")

                if tax_profile.vat_rate is not None:
                    customer_vat_info["custom_vat_rate"] = tax_profile.vat_rate
            except (ObjectDoesNotExist, AttributeError):
                pass  # Profile doesn't exist yet — use defaults
        vat_result = OrderVATCalculator.calculate_vat(subtotal_cents=subtotal_cents, customer_info=customer_vat_info)

        return {
            "subtotal_cents": subtotal_cents,
            "tax_cents": int(vat_result.vat_cents),
            "total_cents": int(vat_result.total_cents),
        }


# ===============================================================================
# ORDER NUMBERING SERVICE
# ===============================================================================


class OrderNumberingService:
    """Service for generating sequential order numbers per Romanian compliance"""

    @staticmethod
    @transaction.atomic
    def generate_order_number(customer: Customer) -> str:
        """Generate sequential order number for customer compliance.

        Uses select_for_update() to serialize reads within the transaction,
        preventing TOCTOU races where two processes read the same MAX and
        generate duplicate numbers.
        """
        from .models import Order  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import

        # The operator's year: on 1 January before 02:00 Bucharest the UTC year is still the old one.
        current_year = operator_today().year
        # Use first 8 characters of UUID hex (no hyphens) as customer identifier
        customer_id = str(customer.pk).replace("-", "")[:8].upper()
        prefix = f"ORD-{current_year}-{customer_id}"

        # select_for_update() serializes concurrent reads within the transaction,
        # preventing two processes from reading the same latest order number.
        # Falls back to plain query on SQLite (no SELECT FOR UPDATE support).
        qs = Order.objects.filter(
            customer=customer,
            order_number__startswith=prefix,
        ).order_by("-order_number")
        try:
            latest_order = qs.select_for_update(of=("self",)).first()
        except NotSupportedError:
            # SQLite doesn't support SELECT FOR UPDATE — fall back to plain query
            latest_order = qs.first()

        if latest_order and latest_order.order_number.startswith(prefix):
            # Extract sequence number and increment
            try:
                sequence_part = latest_order.order_number.split("-")[-1]
                next_sequence = int(sequence_part) + 1
            except (ValueError, IndexError):
                next_sequence = 1
        else:
            next_sequence = 1

        return f"{prefix}-{next_sequence:04d}"


# ===============================================================================
# MAIN ORDER SERVICE
# ===============================================================================

# FSM transition dispatch map: target status → method name on Order model
# FSM transition dispatch map: (source, target) → method name on Order model.
# Keyed by (source, target) because different source states may need different
# methods to reach the same target (e.g., draft→pending via submit vs failed→pending via retry).
_ORDER_TRANSITION_MAP: dict[tuple[str, str], str] = {
    # Happy path
    ("draft", "awaiting_payment"): "submit",
    ("awaiting_payment", "paid"): "mark_paid",
    ("paid", "provisioning"): "start_provisioning",
    ("paid", "in_review"): "flag_for_review",
    ("in_review", "provisioning"): "approve_review",
    ("in_review", "cancelled"): "reject_review",
    ("provisioning", "completed"): "complete",
    # Cancellation (multiple sources; in_review→cancelled uses reject_review above)
    ("draft", "cancelled"): "cancel",
    ("awaiting_payment", "cancelled"): "cancel",
    ("paid", "cancelled"): "cancel",
    ("provisioning", "cancelled"): "cancel",
    ("failed", "cancelled"): "cancel",
    # Failure + retry
    ("awaiting_payment", "failed"): "fail",
    ("paid", "failed"): "fail",
    ("provisioning", "failed"): "fail",
    ("failed", "awaiting_payment"): "retry",
    # Refunds removed — handled at Invoice/Payment level, not Order FSM
}


class OrderService:
    """Main service for order management operations"""

    @staticmethod
    def build_billing_address_from_customer(customer: Customer) -> BillingAddressData:
        """
        Build billing address data from customer profile (database lookup).
        This ensures we always use the most current customer data.
        """
        from apps.customers.models import (  # noqa: PLC0415  # Deferred: avoids circular import
            CustomerAddress,  # Circular: cross-app  # Deferred: avoids circular import
        )

        # Get current address from CustomerAddress model - try multiple strategies
        address = None

        # First, try to get billing address marked as current
        address = CustomerAddress.objects.filter(customer=customer, is_billing=True, is_current=True).first()

        # If no billing address, try primary address marked as current
        if not address:
            address = CustomerAddress.objects.filter(customer=customer, is_primary=True, is_current=True).first()

        # If still no address, get any current address
        if not address:
            address = CustomerAddress.objects.filter(customer=customer, is_current=True).first()

        # Last resort: get the most recent address for this customer
        if not address:
            address = CustomerAddress.objects.filter(customer=customer).order_by("-created_at").first()

        return BillingAddressData(
            company_name=customer.company_name or "",
            contact_name=customer.name,
            email=customer.primary_email,
            phone=customer.primary_phone if customer.primary_phone != "+40712345678" else "",  # Skip default phone
            address_line1=address.address_line1 if address else "",
            address_line2=address.address_line2 if address else "",
            city=address.city if address else "",
            county=address.county if address else "",
            postal_code=address.postal_code if address else "",
            country=(normalize_country_code(address.country) or address.country) if address else operator_country(),
            fiscal_code=getattr(customer.tax_profile, "cui", "") if hasattr(customer, "tax_profile") else "",
            registration_number=getattr(customer, "registration_number", ""),
            vat_number=getattr(customer.tax_profile, "vat_number", "") if hasattr(customer, "tax_profile") else "",
        )

    @staticmethod
    def _audit_checkout_consents(order: Order, user: User | None) -> None:
        """Record what the customer accepted, in the order's transaction: no order without its record."""
        from apps.audit.services import AuditService  # noqa: PLC0415  # ADR-0007: cross-app service at call time

        if order.terms_document is not None:
            AuditService.log_simple_event(
                "order_terms_accepted",
                user=user,
                content_object=order,
                description=f"Terms of Service accepted with order {order.order_number}",
                metadata={"terms_document": order.terms_document.reference()},
            )
        if order.early_start_requested:
            AuditService.log_simple_event(
                "early_performance_requested",
                user=user,
                content_object=order,
                description=f"Services asked to start within the withdrawal period for order {order.order_number}",
            )

    @staticmethod
    @transaction.atomic
    def create_order(data: OrderCreateData, created_by: User | None = None) -> Result[Order, str]:  # noqa: C901, PLR0915  # Atomic order and quote reservation
        """Create new order with validation and audit trail"""
        logger.warning(f"🧮 [OrderService] Starting order creation for customer {data.customer.id}")
        try:
            from apps.billing.currency_policy import (  # noqa: PLC0415  # ADR-0007
                get_selling_currency_policy,
                require_current_selling_policy,
            )

            from .models import (  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import
                Order,
                OrderItem,
            )

            policy = get_selling_currency_policy(lock=True)
            currency_code = data.currency if data.currency is not None else policy.currency_code
            require_current_selling_policy(
                currency_code, data.currency_revision if data.currency_revision is not None else policy.revision
            )

            # Generate order number
            order_number = OrderNumberingService.generate_order_number(data.customer)

            # Calculate financial totals using consistent VAT calculator
            totals = OrderCalculationService.calculate_order_totals(
                items=data.items, customer=data.customer, billing_address=dict(data.billing_address)
            )

            logger.warning(
                f"🧮 [OrderService] Calculated totals for order creation: subtotal={totals['subtotal_cents']}¢, tax={totals['tax_cents']}¢, total={totals['total_cents']}¢"
            )

            # Get currency instance (Currency already imported at top)
            currency_instance = Currency.objects.get(code=currency_code)

            # Create order (idempotency_key set atomically to prevent race conditions)
            order = Order.objects.create(
                order_number=order_number,
                customer=data.customer,
                currency=currency_instance,
                notes=data.notes,
                meta=data.meta,
                idempotency_key=data.idempotency_key,
                payment_method=data.payment_method,
                # Customer snapshot fields
                customer_email=data.customer.primary_email,
                # The snapshot is what invoices bill from now on: capture the LEGAL billing
                # identity (registered/trading name first, per Customer.get_billing_name),
                # not the internal label — an individual/PFA with a registered trading name
                # must be invoiced under it (#211).
                customer_name=data.customer.get_billing_name(),
                customer_company=data.customer.company_name or "",
                customer_vat_id=getattr(data.customer.tax_profile, "vat_number", "")
                if hasattr(data.customer, "tax_profile")
                else "",
                # Billing address as JSON
                billing_address=dict(data.billing_address),
                terms_document=data.consents.terms if data.consents else None,
                early_start_requested=bool(data.consents and data.consents.early_start_requested),
                utm_source=data.attribution.get("utm_source", ""),
                utm_medium=data.attribution.get("utm_medium", ""),
                utm_campaign=data.attribution.get("utm_campaign", ""),
                referrer=data.attribution.get("referrer", ""),
                # Financial totals
                **totals,
            )
            OrderService._audit_checkout_consents(order, created_by)

            # Resolve product snapshots once for the whole cart, including repeated products.
            products = Product.objects.only("id", "name", "slug", "product_type").in_bulk(
                [item["product_id"] for item in data.items if item.get("product_id") is not None]
            )
            # Create order items
            for item_data in data.items:
                # Calculate line totals (include setup fee if provided) with VAT rules
                subtotal_cents = item_data["quantity"] * item_data["unit_price_cents"] + int(
                    item_data.get("setup_cents", 0)
                )

                # Determine VAT using comprehensive VAT rules (per customer country/business)
                try:
                    from .vat_rules import (  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import
                        CustomerVATInfo,
                        OrderVATCalculator,
                    )

                    # Extract customer VAT context from billing address snapshot
                    customer_country = normalize_country_code(data.billing_address.get("country")) or operator_country()
                    vat_number = str(data.billing_address.get("vat_number") or data.billing_address.get("vat_id") or "")
                    is_business = bool(data.billing_address.get("company_name")) or bool(vat_number)

                    customer_vat_info: CustomerVATInfo = {
                        "country": customer_country,
                        "is_business": is_business,
                        "vat_number": vat_number,
                        "customer_id": str(data.customer.id),
                        "order_id": None,
                    }

                    # Inject per-customer overrides (must match calculate_order_totals)
                    if hasattr(data.customer, "tax_profile"):
                        try:
                            tax_profile = data.customer.tax_profile
                            customer_vat_info["is_vat_payer"] = tax_profile.is_vat_payer
                            customer_vat_info["reverse_charge_eligible"] = tax_profile.reverse_charge_eligible
                            from apps.billing.vies_evidence import vies_verified_for  # noqa: PLC0415

                            customer_vat_info["vies_verified"] = vies_verified_for(
                                tax_profile,
                                customer_vat_info.get("vat_number"),
                                billing_name=str(
                                    data.billing_address.get("company_name") or data.customer.get_billing_name()
                                ),
                            )
                            customer_vat_info["vat_rate_reason"] = tax_profile.vat_rate_reason
                            if tax_profile.vat_rate is not None:
                                customer_vat_info["custom_vat_rate"] = tax_profile.vat_rate
                        except (ObjectDoesNotExist, AttributeError):
                            pass  # No tax profile yet — use defaults

                    vat_result = OrderVATCalculator.calculate_vat(
                        subtotal_cents=subtotal_cents, customer_info=customer_vat_info
                    )
                    # Convert percent to decimal rate with 4 places for storage
                    tax_rate_decimal = (vat_result.vat_rate / Decimal("100")).quantize(Decimal("0.0001"))
                    tax_cents = int(vat_result.vat_cents)
                except Exception as e:
                    # Fallback to centralized VAT service if VAT rules fail
                    logger.warning(f"🔥 [OrderService] VAT calculation failed, using fallback: {e}")
                    from apps.common.tax_service import (  # noqa: PLC0415  # Deferred: avoids circular import
                        TaxService,  # Circular: cross-app  # Deferred: avoids circular import
                    )

                    fallback_vat_result = TaxService.calculate_vat(
                        amount_cents=subtotal_cents,
                        country_code=operator_country(),  # The operator's own rate, the conservative default
                    )
                    tax_rate_decimal = (fallback_vat_result["vat_rate_percent"] / Decimal("100")).quantize(
                        Decimal("0.0001")
                    )
                    tax_cents = fallback_vat_result["vat_cents"]

                line_total_cents = subtotal_cents + tax_cents

                # Fail if product_id is missing — silently skipping causes total/line-item mismatch (#127)
                product_id = item_data.get("product_id")
                if product_id is None:
                    raise ValueError(f"Order item missing product_id: {item_data.get('description', 'unknown')}")

                # OrderItemData.service_id was accepted but silently dropped here, so renewal
                # items never linked back to their Service and renewal history was invisible
                # on Service.order_items (#223). Stringified because django-stubs' FK-id
                # setter union does not include UUID; Django adapts it back at the DB layer.
                service_id = item_data.get("service_id")
                billing_period = item_data.get("billing_period", "monthly")
                if billing_period not in OrderItem.BILLING_PERIOD_CHOICES:
                    raise ValueError(f"Unsupported order item billing period: {billing_period}")

                # OrderItem stores the period in config. Override any client-supplied config value
                # with the validated top-level field so the amount and persisted period cannot diverge.
                item_config = dict(item_data.get("meta") or {})
                item_config["billing_period"] = billing_period
                product = products.get(uuid.UUID(str(product_id)))
                if product is None:
                    raise ValueError(f"Order item references an unknown product: {product_id}")
                line = OrderItem.objects.create(
                    order=order,
                    product=product,
                    service_id=str(service_id) if service_id else None,
                    quantity=item_data["quantity"],
                    unit_price_cents=item_data["unit_price_cents"],
                    setup_cents=int(item_data.get("setup_cents", 0)),
                    tax_rate=tax_rate_decimal,
                    tax_cents=tax_cents,
                    line_total_cents=line_total_cents,
                    product_name=item_data["description"],
                    product_type=product.product_type,
                    domain_name=item_data.get("domain_name", ""),
                    config=item_config,
                )
                _attach_domain_order_item(order, line)

            # After creating items, ensure order totals are consistent with item data (includes setup fees)
            try:
                order.calculate_totals()
            except Exception:
                # Fallback to previously computed totals if calculation fails
                logger.warning("⚠️ [Orders] Failed to recalc totals after item creation; using precomputed totals")

            # Create status history entry
            from apps.promotions.engine import freeze_order  # noqa: PLC0415

            freeze_order(order, data.coupon_codes, data.promotion_quote, gift_code=data.gift_code)

            OrderService._create_status_history(order, None, "draft", "Order created", created_by)

            # Log audit event
            log_security_event(
                "order_created",
                {
                    "order_number": order.order_number,
                    "customer_name": data.customer.name,
                    "order_id": str(order.id),
                    "customer_id": str(data.customer.id),
                    "total_cents": totals["total_cents"],
                    "user_id": str(created_by.id) if created_by else None,
                },
            )

            return Ok(order)

        except ValidationError as e:
            transaction.set_rollback(True)
            return Err("; ".join(e.messages))
        except IntegrityError:
            # Let IntegrityError propagate — idempotency race conditions must be
            # handled at the view level where the existing order can be returned.
            raise
        except Exception as e:
            logger.exception(f"Failed to create order: {e}")
            transaction.set_rollback(True)
            return Err(f"Failed to create order: {e!s}")

    @staticmethod
    @transaction.atomic
    def update_order_status(  # noqa: C901, PLR0911, PLR0912, PLR0915  # Explicit FSM, billing, domain and provisioning guards
        order: Order, status_data: StatusChangeData
    ) -> Result[Order, str]:
        """Update order status via FSM transition with validation and audit trail."""
        try:
            from .models import Order as OrderModel  # noqa: PLC0415

            if status_data.new_status == "awaiting_payment" and order.domain_items.exists():
                # Policy before Order, the order create_domain_order_item takes them in: two submissions
                # naming one domain then run one after the other, and the second sees the first's hold.
                from apps.billing.currency_policy import get_selling_currency_policy  # noqa: PLC0415

                get_selling_currency_policy(lock=True)
            cancellation_order = _lock_cancellation_documents(order) if status_data.new_status == "cancelled" else None
            order = OrderModel.objects.select_for_update(of=("self",)).get(pk=order.pk)
            if cancellation_order is not None and (
                order.proforma_id != cancellation_order.proforma_id or order.invoice_id != cancellation_order.invoice_id
            ):
                logger.warning(
                    "⚠️ [Orders] Payment documents changed while locking cancellation for %s",
                    order.order_number,
                )
                return Err(_("Order payment documents changed; please retry cancellation."))
            old_status = order.status

            if status_data.new_status == "cancelled" and order.proforma_id is not None:
                from apps.billing.payment_models import Payment  # noqa: PLC0415

                if Payment.objects.filter(
                    proforma_id=order.proforma_id,
                    payment_method="stripe",
                    status="pending",
                ).exists():
                    return Err("Order has an unresolved card payment and cannot be cancelled")

            # Every way into awaiting_payment, a failed order's retry included, makes its domains payable.
            if status_data.new_status == "awaiting_payment":
                refusal = _domain_admission_refusal(order)
                if refusal is not None:
                    logger.warning("⛔ [Orders] %s cannot become payable: %s", order.order_number, refusal)
                    return Err(refusal)

            # Enforce preflight validation on draft → awaiting_payment
            if old_status == "draft" and status_data.new_status == "awaiting_payment":
                try:
                    from .preflight import (  # noqa: PLC0415  # Deferred: avoids circular import
                        OrderPreflightValidationService,  # Circular: same-app  # Deferred: avoids circular import
                    )

                    OrderPreflightValidationService.assert_valid(order)
                    logger.info(
                        "✅ [Orders] Preflight validation passed for %s before awaiting_payment",
                        order.order_number,
                    )
                except Exception as e:
                    logger.warning(
                        "⛔ [Orders] Preflight validation failed for %s: %s",
                        order.order_number,
                        e,
                    )
                    return Err(f"Preflight validation failed: {e!s}")

            # Look up FSM transition method by (source, target) tuple
            method_name = _ORDER_TRANSITION_MAP.get((old_status, status_data.new_status))
            if not method_name:
                return Err(f"No transition from '{old_status}' to '{status_data.new_status}'")

            # Execute FSM transition
            try:
                getattr(order, method_name)()
                order.save()
            except ConcurrentTransition:
                logger.warning(
                    "⚠️ [OrderService] Concurrent transition on order %s from %s to %s — retriable",
                    order.order_number,
                    old_status,
                    status_data.new_status,
                )
                return Err(f"Concurrent modification on order {order.order_number} — please retry")
            except TransitionNotAllowed:
                return Err(f"Invalid status transition from {old_status} to {status_data.new_status}")

            if status_data.new_status == "cancelled":
                # Keyed on the TARGET status so both cancel() and reject_review()
                # FSM edges are covered — all five production cancellation paths
                # funnel through this method.
                _release_promotions_for_cancelled_order(order)

            if status_data.new_status == "provisioning":
                enrollment = OrderServiceCreationService.update_service_status_on_payment(order)
                if enrollment.is_err():
                    transaction.set_rollback(True)
                    return Err(
                        f"Cannot transition to provisioning: recurring enrollment failed: {enrollment.unwrap_err()}"
                    )

                _enqueue_domain_item_processing(order)
                _enqueue_service_line_fulfilment(order)

            # Phase B: Create proforma when order transitions to awaiting_payment.
            # Per F3: MUST be inside the same transaction, NOT in on_commit callback.
            # Proforma creation is sync DB-only (~20ms). PDF/email is async (on_commit).
            if status_data.new_status == "awaiting_payment" and order.total_cents > 0:
                from apps.billing.proforma_service import ProformaService  # noqa: PLC0415

                requested_at = timezone.now()
                # H4 fix: Check for existing valid proforma before creating a new one.
                # Prevents orphan proformas when retrying failed → awaiting_payment.
                if (
                    order.proforma
                    and not order.proforma.is_expired
                    and order.proforma.status
                    not in (
                        "void",
                        "cancelled",
                    )
                ):
                    logger.info(
                        "💡 [Orders] Reusing existing proforma %s for order %s",
                        order.proforma.number,
                        order.order_number,
                    )
                    deadline = ProformaService.payment_deadline(order, requested_at)
                    # A draft's proforma has promised the customer nothing yet. After that, only extend.
                    if old_status == "draft" or deadline > order.proforma.valid_until:
                        order.proforma.valid_until = deadline
                        order.proforma.save(update_fields=["valid_until"])
                else:
                    proforma_result = ProformaService.create_from_order(order, requested_at=requested_at)
                    if proforma_result.is_err():
                        # H3 fix: Proforma creation failure aborts the transition.
                        # An order awaiting_payment without a proforma has no payment document,
                        # which means the customer has no way to pay. Fail fast.
                        logger.error(
                            "🔥 [Orders] Proforma creation failed for %s, aborting status transition: %s",
                            order.order_number,
                            proforma_result.unwrap_err(),
                        )
                        transaction.set_rollback(True)
                        return Err(
                            f"Cannot transition to awaiting_payment: proforma creation failed: {proforma_result.unwrap_err()}"
                        )

            # Create status history entry
            OrderService._create_status_history(
                order, old_status, status_data.new_status, status_data.notes, status_data.changed_by
            )

            # Log audit event
            log_security_event(
                "order_status_changed",
                {
                    "order_number": order.order_number,
                    "order_id": str(order.id),
                    "old_status": old_status,
                    "new_status": status_data.new_status,
                    "user_id": str(status_data.changed_by.id) if status_data.changed_by else None,
                    "notes": status_data.notes,
                },
            )

            return Ok(order)

        except Exception as e:
            logger.exception(f"Failed to update order status: {e}")
            # The transition may already be saved, with its proforma: returning Err from inside this
            # atomic block would commit them.
            transaction.set_rollback(True)
            return Err(f"Failed to update order status: {e!s}")

    @staticmethod
    def _create_status_history(
        order: Order, old_status: str | None, new_status: str, notes: str, changed_by: User | None
    ) -> None:
        """Create order status history entry"""
        from .models import (  # noqa: PLC0415  # Deferred: avoids circular import
            OrderStatusHistory,  # Circular: same-app  # Deferred: avoids circular import
        )

        OrderStatusHistory.objects.create(
            order=order,
            old_status=old_status or "",  # Convert None to empty string
            new_status=new_status,
            notes=notes,
            changed_by=changed_by,
        )


# ===============================================================================
# ORDER SERVICE CREATION SERVICE
# ===============================================================================


class OrderServiceCreationService:
    """
    Service for creating Service records when orders become pending.

    This implements the industry standard approach where services are visible
    to customers immediately when an order becomes payable, following WHMCS/cPanel patterns.
    """

    @staticmethod
    @transaction.atomic
    def create_pending_services(order: Order) -> Result[list[Service], str]:
        """
        Create Service records for all order items when order transitions to pending.

        This makes services immediately visible in the customer's "My Services" section
        with status='pending', following industry best practices.

        Args:
            order: Order instance that is transitioning to pending status

        Returns:
            Result containing list of created services or error message
        """
        try:
            from apps.provisioning.models import (  # noqa: PLC0415  # Deferred: avoids circular import
                Service,  # Circular: cross-app  # Deferred: avoids circular import
            )

            services_created = []

            logger.info(f"🔧 [ServiceCreation] Creating pending services for order {order.order_number}")

            items = lock_many_and_load(order.items.select_related("product"))
            for item in _service_lines(items):
                # Skip if service already exists for this item
                if item.service_id:
                    logger.info(f"🔧 [ServiceCreation] Service already exists for item {item.id}, skipping")
                    continue

                # Map product to service plan
                service_plan_result = OrderServiceCreationService._get_service_plan_for_product(item.product)
                if service_plan_result.is_err():
                    error = service_plan_result.unwrap_err()
                    logger.error("🔥 [ServiceCreation] Could not map product to service plan: %s", error)
                    transaction.set_rollback(True)
                    return Err(f"Could not map product to service plan: {error}")

                service_plan = service_plan_result.unwrap()

                # Generate service name
                service_name = f"{item.product_name}"
                if item.domain_name:
                    service_name = f"{item.product_name} - {item.domain_name}"

                # create_order validates the top-level period and forces it into config,
                # so the config-derived read below is server-authoritative for new orders.
                billing_period = _order_item_billing_period(item)
                billing_cycle = _ORDER_PERIOD_TO_SERVICE_CYCLE[billing_period]

                # Generate unique username (will be updated during provisioning) (#130/M7)
                username = f"tmp_{uuid.uuid4().hex[:12]}"

                # Create service with pending status
                service = Service.objects.create(
                    customer=order.customer,
                    service_plan=service_plan,
                    currency=order.currency,
                    service_name=service_name,
                    domain=item.domain_name or "",
                    username=username,  # Temporary unique username
                    billing_cycle=billing_cycle,
                    price=item.unit_price,  # Already converted from cents by property
                    auto_renew=billing_period != "once",
                    status="pending",  # Key status - visible to customer
                    # Link to order for tracking
                    admin_notes=f"Created from order {order.order_number}",
                )

                # Link the service to the order item
                item.service = service
                item.save(update_fields=["service"])

                services_created.append(service)

                logger.info(f"✅ [ServiceCreation] Created pending service {service.id} for item {item.id}")

                # Log audit event
                log_security_event(
                    "service_created_from_order",
                    {
                        "service_id": str(service.id),
                        "order_id": str(order.id),
                        "order_number": order.order_number,
                        "customer_id": str(order.customer.id),
                        "service_name": service.service_name,
                        "status": "pending",
                    },
                )

            if services_created:
                logger.info(
                    f"🎉 [ServiceCreation] Successfully created {len(services_created)} pending services for order {order.order_number}"
                )
            else:
                logger.info(
                    f"💡 [ServiceCreation] No new services created for order {order.order_number} (services may already exist)"
                )

            return Ok(services_created)

        except Exception as e:
            logger.exception(
                f"🔥 [ServiceCreation] Failed to create pending services for order {order.order_number}: {e}"
            )
            transaction.set_rollback(True)
            return Err(f"Failed to create pending services: {e}")

    @staticmethod
    def _get_service_plan_for_product(product: Product) -> Result[ServicePlan, str]:
        """
        Map a product to its corresponding service plan for service creation.

        This handles the Product → ServicePlan mapping needed for service creation.

        Args:
            product: Product instance from order item

        Returns:
            Result containing ServicePlan or error message
        """
        try:
            from apps.provisioning.models import (  # noqa: PLC0415  # Deferred: avoids circular import
                ServicePlan,  # Circular: cross-app  # Deferred: avoids circular import
            )

            # Strategy 1: Check if product has a direct service plan reference
            if hasattr(product, "default_service_plan") and product.default_service_plan:
                return Ok(product.default_service_plan)

            # Strategy 2: Map based on product type
            product_type = product.product_type
            service_plan_mapping = {
                "shared_hosting": "shared_hosting",
                "vps": "vps",
                "dedicated": "dedicated",
                "cloud": "cloud",
                "domain": "domain",
                "ssl": "ssl",
                "email": "email",
                "backup": "backup",
            }

            plan_type = service_plan_mapping.get(product_type, "shared_hosting")

            # Find a service plan of the matching type
            service_plan = ServicePlan.objects.filter(plan_type=plan_type, is_active=True).first()

            if service_plan:
                logger.info(
                    f"🔧 [ServiceCreation] Mapped product {product.name} ({product_type}) to service plan {service_plan.name}"
                )
                return Ok(service_plan)

            # Strategy 3: Fallback to any active service plan
            fallback_plan = ServicePlan.objects.filter(is_active=True).first()
            if fallback_plan:
                logger.warning(
                    f"⚠️ [ServiceCreation] Using fallback service plan {fallback_plan.name} for product {product.name}"
                )
                return Ok(fallback_plan)

            return Err(f"No suitable service plan found for product {product.name} (type: {product_type})")

        except Exception as e:
            logger.exception(f"🔥 [ServiceCreation] Failed to map product to service plan: {e}")
            return Err(f"Failed to map product to service plan: {e}")

    @staticmethod
    def update_service_status_on_payment(order: Order) -> Result[list[Service], str]:
        """
        Update service status from 'pending' to 'provisioning' when payment is confirmed.

        This is called when order moves to 'processing' status after payment.

        Args:
            order: Order that has been paid

        Returns:
            Result containing list of updated services or error message
        """
        if order.status != "provisioning":
            return Err(
                f"Cannot enroll services for order {order.order_number} from status {order.status}; "
                "payment confirmation and review approval are required"
            )

        try:
            with transaction.atomic():
                from apps.billing.subscription_service import SubscriptionService  # noqa: PLC0415

                updated_services = []

                items_query = order.items.select_related("product")
                items = _service_lines(lock_many_and_load(items_query))
                if any(item.service_id is None for item in items):
                    creation_result = OrderServiceCreationService.create_pending_services(order)
                    if creation_result.is_err():
                        raise ValueError(
                            f"Cannot create missing services for paid order: {creation_result.unwrap_err()}"
                        )
                    # QuerySet evaluation above cached the pre-creation rows. Clone it so
                    # the newly linked services are read back under the same row locks.
                    items = _service_lines(lock_many_and_load(items_query.all()))

                # #294: lock every service in ONE statement ordered by pk. Locking per item
                # in iteration order can deadlock against paths that lock the same rows in
                # pk order (the recurring-collection and renewal paths do).
                service_pks = sorted({item.service_id for item in items if item.service_id is not None})
                locked_services = {
                    service.pk: service
                    for service in lock_many_and_load(
                        Service.objects.select_related("currency").filter(pk__in=service_pks).order_by("pk")
                    )
                }

                for item in items:
                    if item.service_id is None:
                        raise ValueError(f"Paid order item {item.id} has no service")
                    service = locked_services[item.service_id]
                    if service.status not in {"pending", "provisioning"}:
                        raise ValueError(f"Service {service.id} cannot enter provisioning from status {service.status}")

                    billing_period = _order_item_billing_period(item)
                    if billing_period != "once":
                        subscription_result = SubscriptionService.create_subscription(
                            customer=order.customer,
                            product=item.product,
                            data={
                                "billing_cycle": _ORDER_PERIOD_TO_SUBSCRIPTION_CYCLE[billing_period],
                                "quantity": item.quantity,
                                "custom_price_cents": item.unit_price_cents,
                                "currency_code": service.currency.code,
                                "service_id": str(service.id),
                                "metadata": {
                                    "source": "paid_order_item",
                                    "initial_order_id": str(order.id),
                                    "initial_order_item_id": str(item.id),
                                    "initial_invoice_id": str(order.invoice_id) if order.invoice_id else None,
                                },
                            },
                        )
                        if subscription_result.is_err():
                            raise ValueError(
                                f"Cannot enroll service {service.id} for recurring billing: "
                                f"{subscription_result.unwrap_err()}"
                            )
                        from apps.promotions.models import RenewalBenefit  # noqa: PLC0415

                        RenewalBenefit.objects.filter(order_item=item, subscription__isnull=True).update(
                            subscription=subscription_result.unwrap()
                        )

                    if service.status == "pending":
                        service.start_provisioning()
                        service.save(update_fields=["status"])
                        updated_services.append(service)

                        event_details = {
                            "service_id": str(service.id),
                            "order_id": str(order.id),
                            "old_status": "pending",
                            "new_status": "provisioning",
                            "reason": "payment_confirmed",
                        }

                        # #294: emit the (non-monetary) status audit only after commit — a
                        # failure in audit emission must never roll back the financial
                        # transaction, and a rolled-back transaction must not emit audits.
                        def log_committed_transition(details: dict[str, str] = event_details) -> None:
                            logger.info(
                                "🔄 [ServiceCreation] Updated service %s status to provisioning",
                                details["service_id"],
                            )
                            log_security_event(
                                "service_status_updated",
                                details,
                            )

                        transaction.on_commit(bind_current_actor(log_committed_transition), robust=True)

            return Ok(updated_services)

        except Exception as e:
            logger.exception(f"🔥 [ServiceCreation] Failed to update service status on payment: {e}")
            return Err(f"Failed to update service status: {e}")


# ===============================================================================
# ORDER PAYMENT CONFIRMATION SERVICE (Phase B)
# ===============================================================================


class OrderPaymentConfirmationService:
    """Confirms order after payment received, with review gate logic.

    Called by the proforma_payment_received signal receiver. Handles the
    awaiting_payment → paid → provisioning (or in_review) transitions atomically (F5).
    """

    @staticmethod
    @transaction.atomic
    def confirm_order(  # noqa: PLR0911  # Each lifecycle rejection must remain explicit and fail closed
        order: Order, invoice: Invoice | None = None, *, task_time_limit: int | None = None
    ) -> Result[Order, str]:
        """Confirm an order after payment. Atomic double-transition (F5).

        Why atomic: mark_paid() + start_provisioning() must both succeed or both fail.
        If only mark_paid succeeds, order is stuck in 'paid' with no recovery path.
        The 'paid' state is an audit checkpoint visible only in OrderStatusHistory.

        Review gate: enforced here (threshold check) and in order_change_status view
        (role guard: admin/billing only for in_review transitions). Direct FSM calls
        bypass the review gate — always route through this method or the view.
        """
        try:
            from .models import Order as OrderModel  # noqa: PLC0415

            # H1 fix: Re-fetch with row lock to prevent TOCTOU race.
            # Callers (signals, tasks) pass in-memory objects without select_for_update.
            order = OrderModel.objects.select_for_update(of=("self",)).get(pk=order.pk)

            # Idempotent: already paid/provisioning/completed → return Ok
            if order.status in ("paid", "in_review", "provisioning", "completed"):
                logger.info(
                    "💡 [OrderConfirm] Order %s already in %s, skipping confirmation",
                    order.order_number,
                    order.status,
                )
                return Ok(order)

            if order.status != "awaiting_payment":
                return Err(f"Cannot confirm order {order.order_number} from status {order.status}")

            # Link invoice if provided
            if invoice:
                order.invoice = invoice

            from apps.promotions.engine import settle_order  # noqa: PLC0415

            settle_order(order)

            # Transition: awaiting_payment → paid (audit checkpoint)
            order.mark_paid()
            # B-3 fix: write the first history record immediately after mark_paid(),
            # before the second FSM transition mutates the order status.
            # If written after flag_for_review()/start_provisioning(), the record's
            # position in the audit trail is misleading and latent bugs arise if
            # the hardcoded strings are ever replaced with order.status reads.
            OrderService._create_status_history(order, "awaiting_payment", "paid", "Payment confirmed", None)

            # Review gate: configurable threshold determines if admin review is needed.
            threshold = OrderPaymentConfirmationService._get_review_threshold(order.currency_id)
            if order.total_cents >= threshold:
                # High-value order → flag for admin review
                order.flag_for_review()
                order.save()
                OrderService._create_status_history(
                    order,
                    "paid",
                    "in_review",
                    f"Flagged for review (total >= {threshold} {order.currency_id} cents)",
                    None,
                )
                log_security_event(
                    "order_flagged_for_review",
                    {
                        "order_id": str(order.id),
                        "order_number": order.order_number,
                        "total_cents": order.total_cents,
                        "threshold_cents": threshold,
                        "currency": order.currency_id,
                    },
                )
            else:
                # Below threshold → auto-advance to provisioning
                order.start_provisioning()
                order.save()
                enrollment = OrderServiceCreationService.update_service_status_on_payment(order)
                if enrollment.is_err():
                    transaction.set_rollback(True)
                    return Err(f"Cannot confirm order: recurring enrollment failed: {enrollment.unwrap_err()}")
                # The automatic payment path is the NORMAL customer flow — it must
                # enqueue domain item processing exactly like update_order_status.
                _enqueue_domain_item_processing(order)
                _enqueue_service_line_fulfilment(order, task_time_limit=task_time_limit)
                OrderService._create_status_history(
                    order, "paid", "provisioning", "Auto-provisioning (below review threshold)", None
                )

            log_security_event(
                "order_marked_paid",
                {
                    "order_id": str(order.id),
                    "order_number": order.order_number,
                    "invoice_id": str(invoice.id) if invoice else None,
                    "total_cents": order.total_cents,
                },
            )

            # C6 fix: Log the canonical payment confirmation audit event linked to the Order.
            # SFH-3 fix: Audit failures must NEVER roll back the financial transaction.
            try:
                from apps.audit.services import AuditService  # noqa: PLC0415

                AuditService.log_simple_event(
                    "order_payment_confirmed",
                    content_object=order,
                    description=f"Payment confirmed for order {order.order_number}",
                    metadata={
                        "order_id": str(order.id),
                        "order_number": order.order_number,
                        "invoice_id": str(invoice.id) if invoice else None,
                        "total_cents": order.total_cents,
                        "resulting_status": order.status,
                    },
                    actor_type="system",
                )
            except Exception:
                logger.error(
                    "🔥 [OrderConfirm] Audit log failed for order %s (confirmation succeeded)",
                    order.order_number,
                    exc_info=True,
                )

            logger.info("✅ [OrderConfirm] Order %s confirmed → %s", order.order_number, order.status)
            return Ok(order)

        except OrderModel.DoesNotExist:
            # SFH-1 fix: Order deleted between caller and select_for_update re-fetch.
            # Money may have been received for a non-existent order — requires investigation.
            logger.critical(
                "🔥 [OrderConfirm] Order pk=%s deleted before confirmation — "
                "payment may have been received for a non-existent order",
                order.pk,
            )
            return Err(f"Order {order.pk} no longer exists — cannot confirm")
        except (TransitionNotAllowed, ConcurrentTransition) as e:
            transaction.set_rollback(True)
            logger.warning(
                "⚠️ [OrderConfirm] FSM transition denied for %s (in-memory status=%s): %s",
                order.order_number,
                order.status,
                e,
            )
            return Err(f"Order transition denied at status '{order.status}': {e}")
        except Exception as e:
            transaction.set_rollback(True)
            logger.exception("🔥 [OrderConfirm] Failed to confirm order %s: %s", order.order_number, e)
            return Err(f"Failed to confirm order: {e}")

    @staticmethod
    def _get_review_threshold(currency_code: str | None = None) -> int:
        """Use a limit in the order's currency; unconfigured foreign orders need review.

        The single legacy limit (orders.review_threshold_cents) is in the default selling currency.
        """
        from apps.billing.currency_service import default_selling_currency  # noqa: PLC0415  # ADR-0007
        from apps.billing.currency_thresholds import get_currency_threshold_cents  # noqa: PLC0415  # ADR-0007

        _DEFAULT_REVIEW_THRESHOLD = 500000  # 5000 in the default currency  # noqa: N806
        _MAX_THRESHOLD = 100_000_000  # 1,000,000 — upper bound guard  # noqa: N806
        _MIN_SAFE_THRESHOLD = 1000  # 10 — below this is likely misconfiguration  # noqa: N806
        currency_code = currency_code or default_selling_currency()
        try:
            from apps.settings.services import SettingsService  # noqa: PLC0415

            threshold = get_currency_threshold_cents(
                "orders.review_thresholds_cents",
                currency_code,
                legacy_threshold=SettingsService.get_integer_setting(
                    "orders.review_threshold_cents", _DEFAULT_REVIEW_THRESHOLD
                ),
            )
            # H8 fix: Clamp to [0, 100_000_000] to reject misconfigured/negative values.
            clamped = max(0, min(threshold, _MAX_THRESHOLD))
            # M1 fix: Warn when threshold is suspiciously low — likely misconfiguration.
            if clamped < _MIN_SAFE_THRESHOLD:
                logger.warning(
                    "⚠️ [OrderConfirm] Review threshold %d cents is below %d — all/most orders may enter review",
                    clamped,
                    _MIN_SAFE_THRESHOLD,
                )
            return clamped
        except Exception as e:
            logger.warning(
                "⚠️ [OrderConfirm] Could not read review threshold, using default %d: %s",
                _DEFAULT_REVIEW_THRESHOLD,
                e,
            )
            return _DEFAULT_REVIEW_THRESHOLD if currency_code == default_selling_currency() else 0


# ===============================================================================
# ORDER QUERY SERVICE
# ===============================================================================


class OrderQueryService:
    """Service for order querying and filtering operations"""

    @staticmethod
    def get_orders_for_customer(customer: Customer, filters: OrderFilters | None = None) -> Result[list[Order], str]:
        """Get orders for a specific customer with optional filtering"""
        try:
            from .models import Order  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import

            queryset = Order.objects.filter(customer=customer).select_related("customer")

            if filters:
                if status := filters.get("status"):
                    queryset = queryset.filter(status=status)
                if order_number := filters.get("order_number"):
                    queryset = queryset.filter(order_number__icontains=order_number)
                if search := filters.get("search"):
                    queryset = queryset.filter(
                        models.Q(order_number__icontains=search)
                        | models.Q(customer_company__icontains=search)
                        | models.Q(customer_name__icontains=search)
                    )

            orders = list(queryset.order_by("-created_at"))
            return Ok(orders)

        except Exception as e:
            logger.exception(f"Failed to get orders for customer: {e}")
            return Err(f"Failed to get orders: {e!s}")

    @staticmethod
    def get_order_with_items(order_id: uuid.UUID, customer: Customer | None = None) -> Result[Order, str]:
        """Get order with related items, optionally scoped to customer"""
        try:
            from .models import Order  # Circular: same-app  # noqa: PLC0415  # Deferred: avoids circular import

            queryset = Order.objects.select_related("customer").prefetch_related(
                "items__product", "items__service", "status_history__changed_by"
            )

            if customer:
                queryset = queryset.filter(customer=customer)

            order = queryset.get(id=order_id)
            return Ok(order)

        except Order.DoesNotExist:
            return Err("Order not found")
        except Exception as e:
            logger.exception(f"Failed to get order with items: {e}")
            return Err(f"Failed to get order: {e!s}")
