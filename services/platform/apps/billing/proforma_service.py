"""
Proforma Services for PRAHO Platform
Business logic for proforma invoice management, PDF generation,
and the proforma payment convergence point (Phase B).
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from django.db import DatabaseError, transaction
from django.utils import timezone
from django.utils.translation import gettext, override

from apps.audit.actor_context import bind_current_actor
from apps.billing.tax_evidence import capture_vat_evidence, derive_tax_category
from apps.common.types import Err, Ok, Result
from apps.common.utils import operator_local_date, operator_today
from apps.common.validators import log_security_event

# ---------------------------------------------------------------------------
# EN16931 pipeline helpers
# ---------------------------------------------------------------------------

BILLING_PERIOD_TO_UNIT_CODE: dict[str, str] = {
    "monthly": "MON",
    "semiannual": "MON",
    "annual": "ANN",
    "quarterly": "MON",
    "biennial": "ANN",
}


def _period_delta(billing_period: str) -> timedelta:
    return {
        "monthly": timedelta(days=30),
        "semiannual": timedelta(days=182),
        "annual": timedelta(days=365),
        "quarterly": timedelta(days=91),
    }.get(billing_period, timedelta(days=30))


if TYPE_CHECKING:
    from apps.notifications.services import EmailResult
    from apps.orders.models import Order
    from apps.users.models import User

    from .proforma_models import ProformaInvoice

logger = logging.getLogger(__name__)


def _get_proforma_validity_days() -> int:
    """Get proforma validity days from SettingsService (H1 fix)."""
    from apps.settings.services import SettingsService  # noqa: PLC0415

    return SettingsService.get_integer_setting("billing.proforma_validity_days", 30)


# ===============================================================================
# PROFORMA PDF GENERATION & EMAIL SERVICES
# ===============================================================================


def generate_proforma_pdf(proforma: Any) -> bytes:  # ProformaInvoice type would create circular import
    """Generate PDF for a proforma invoice using the ReportLab generator."""
    logger.info(f"📄 [PDF] Generating PDF for proforma {proforma.number}")
    from apps.billing.pdf_generators import generate_proforma_pdf as _generate_pdf  # noqa: PLC0415

    return _generate_pdf(proforma)


def queue_proforma_message(
    proforma: Any, email: str, *, customer: Any = None, context: dict[str, Any] | None = None
) -> EmailResult:
    """The existing proforma PDF pipeline, with durable async-only storage when source-bound."""
    from apps.customers.services import get_customer_locale  # noqa: PLC0415  # ADR-0007 cross-app import.
    from apps.notifications.attachments import AttachmentRef  # noqa: PLC0415
    from apps.notifications.services import EmailService  # noqa: PLC0415

    with override(get_customer_locale(customer if customer is not None else proforma.customer)):
        body = gettext("Please find attached proforma invoice %(number)s.") % {"number": proforma.number}
        if context:
            body += "\n" + str(context["target_plan_name"]) + ": " + str(context["disk_allowance"])
        return EmailService.send_email(
            to=email,
            subject=gettext("Proforma Invoice %(number)s") % {"number": proforma.number},
            body_text=body,
            attachments=[AttachmentRef("proforma_pdf", str(proforma.pk))],
            customer=customer,
            template_key="proforma" if context else "",
            require_async=bool(context),
        )


def send_proforma_email(
    proforma: Any, recipient_email: str | None = None
) -> bool:  # ProformaInvoice type would create circular import
    """Send proforma invoice via email with PDF attachment."""
    email = recipient_email or proforma.customer.primary_email
    logger.info(f"📧 [Email] Sending proforma {proforma.number} to {email}")
    try:
        from .plan_change_notices import plan_change_for_document, publish_plan_change_notice  # noqa: PLC0415

        change = plan_change_for_document(proforma_id=proforma.pk)
        if change is not None:
            publish_plan_change_notice(change, "proforma")
            return True
        email_result = queue_proforma_message(proforma, email)
        if not email_result.success:
            logger.error(f"🔥 [Email] Proforma {proforma.number} send failed: {email_result.error}")
            return False
        logger.info(f"✅ [Email] Proforma {proforma.number} sent to {email}")
        return True
    except Exception as exc:
        logger.error(f"🔥 [Email] Failed to send proforma {proforma.number}: {exc}")
        return False


# ===============================================================================
# PROFORMA SERVICE CLASS
# ===============================================================================


class ProformaService:
    """Service class for proforma invoice business logic"""

    @staticmethod
    def update_proforma(proforma: ProformaInvoice, update_data: dict[str, Any], user: User) -> Result[bool, str]:
        """Update proforma invoice with new data"""
        try:
            # Update basic fields
            if "bill_to_name" in update_data:
                proforma.bill_to_name = update_data["bill_to_name"]
            if "bill_to_email" in update_data:
                proforma.bill_to_email = update_data["bill_to_email"]
            if "notes" in update_data:
                proforma.notes = update_data["notes"]

            # Save changes
            proforma.save()

            logger.info(f"📝 [Proforma] Updated proforma {proforma.number} by user {user.email}")
            return Ok(True)

        except Exception as e:
            logger.error(f"Failed to update proforma {proforma.number}: {e}")
            return Err(f"Failed to update proforma: {e}")

    @staticmethod
    def payment_deadline(order: Order, requested_at: datetime | None = None) -> datetime:
        """The deadline a proforma for this order states; the order is cancelled when it passes."""
        from apps.orders.tasks import proforma_validity_cap  # noqa: PLC0415  # ADR-0007

        valid_until = timezone.now() + timedelta(days=_get_proforma_validity_days())
        validity_cap = proforma_validity_cap(order, requested_at)
        return valid_until if validity_cap is None else min(valid_until, validity_cap)

    @staticmethod
    @transaction.atomic
    def create_from_order(order: Order, *, requested_at: datetime | None = None) -> Result[Any, str]:  # noqa: PLR0915  # #103 admission guard pushed >50
        """Create a proforma invoice from an order, synchronously (DB only, ~20ms).

        Why synchronous: proforma creation is a DB-only operation (no PDF, no email).
        PDF generation and email sending happen asynchronously after commit.
        This ensures the proforma exists in the same transaction that sets order to awaiting_payment.
        Per F3: must be inside the same transaction, NOT in on_commit callback.

        requested_at is when the order became payable, for a caller that is submitting it now.
        """
        from apps.billing.currency_service import (  # noqa: PLC0415  # ADR-0007: deferred billing dependency
            CurrencyNotIssuableError,
            assert_currency_issuable,
        )
        from apps.billing.proforma_models import (  # noqa: PLC0415
            ProformaInvoice as ProformaModel,
        )
        from apps.billing.proforma_models import (  # noqa: PLC0415
            ProformaLine,
            ProformaSequence,
        )
        from apps.common.financial_arithmetic import calculate_document_totals  # noqa: PLC0415
        from apps.common.tax_service import TaxService  # noqa: PLC0415

        try:
            order_items = tuple(order.items.select_related("product"))
            requested_discount_cents = int(getattr(order, "discount_cents", 0) or 0)
            source_totals = calculate_document_totals(order_items, requested_discount_cents)
            taxable_subtotal = source_totals.total_cents - source_totals.tax_cents
            discount_cents = source_totals.subtotal_cents - taxable_subtotal

            # Get proforma sequence with lock to prevent race conditions.
            # get_or_create is not atomic with respect to the row lock, so we
            # re-fetch with select_for_update after creation to hold the lock.
            sequence, _ = ProformaSequence.objects.get_or_create(scope="default")
            sequence = ProformaSequence.objects.select_for_update(of=("self",)).get(pk=sequence.pk)
            proforma_number = sequence.get_next_number("PRO")

            # Extract bill_to from order billing_address JSON
            billing_addr = order.billing_address or {}
            bill_to_name = billing_addr.get("company_name", "") or order.customer_name
            from apps.billing.fiscal_identity import (  # noqa: PLC0415
                billing_country_code,
                get_customer_fiscal_identity,
                normalize_business_tax_id,
            )

            bill_to_country = billing_country_code(billing_addr.get("country"))

            fiscal_identity = get_customer_fiscal_identity(order.customer)
            business_tax_id = (
                normalize_business_tax_id(billing_addr.get("vat_number", ""))
                or normalize_business_tax_id(billing_addr.get("vat_id", ""))
                or fiscal_identity.business_tax_id
            )

            # Set currency explicitly from order (F10: never rely on defaults)
            currency = order.currency
            # #103: fail closed BEFORE writing — a non-RON order with no resolvable FX
            # rate must not create a proforma that could later strand a payment.
            assert_currency_issuable(order.currency.code, operator_today())

            # Calculate VAT using the same engine as invoices for consistency.
            # H5 fix: Subtract discount_cents from subtotal before VAT calculation so
            # the proforma reflects the actual amount the customer owes.
            from apps.billing.services import _build_customer_vat_info  # noqa: PLC0415

            vat_result = TaxService.calculate_vat_for_document(
                subtotal_cents=taxable_subtotal,
                customer_info=_build_customer_vat_info(
                    order.customer,
                    order_id=str(order.id),
                    country=bill_to_country,
                ),
            )

            valid_until = ProformaService.payment_deadline(order, requested_at)

            # Create proforma — status stays "draft" (email sending is separate)
            proforma = ProformaModel.objects.create(
                customer=order.customer,
                number=proforma_number,
                currency=currency,
                subtotal_cents=vat_result.subtotal_cents,
                tax_cents=vat_result.vat_cents,
                vat_evidence=capture_vat_evidence(vat_result),
                total_cents=vat_result.total_cents,
                valid_until=valid_until,
                bill_to_name=bill_to_name,
                bill_to_email=order.customer_email,
                bill_to_country=bill_to_country,
                bill_to_city=billing_addr.get("city", ""),
                bill_to_address1=billing_addr.get("address_line1", "") or billing_addr.get("line1", ""),
                bill_to_tax_id=business_tax_id,
                bill_to_cnp=fiscal_identity.cnp if not business_tax_id else "",
                discount_cents=discount_cents,
                meta={
                    "order_id": str(order.id),
                    "order_number": order.order_number,
                    "promotion_quote": order.meta.get("promotion_quote"),
                },
            )

            # Create proforma lines from order items
            vat_rate_decimal = (vat_result.vat_rate / Decimal("100")).quantize(Decimal("0.0001"))
            sort_order = 0
            for item in order_items:
                billing_period = getattr(item, "billing_period", "") or ""
                # Period bounds are the operator's calendar days, fixed here at derivation, and
                # the e-Factura XML emits them VERBATIM as InvoicePeriod (BT-134/135). Raw .date()
                # yields the UTC day, one behind just after the operator's midnight (#220, #286).
                period_start = operator_local_date(order.created_at)
                period_end = operator_local_date(order.created_at + _period_delta(billing_period))
                sort_order += 1
                line = ProformaLine(
                    proforma=proforma,
                    kind="service",
                    description=item.product_name,
                    quantity=Decimal(str(item.quantity)),
                    unit_price_cents=item.unit_price_cents,
                    tax_rate=vat_rate_decimal,
                    domain_name=getattr(item, "domain_name", "") or "",
                    seller_item_id=getattr(item, "product_slug", "")
                    or (getattr(item.product, "slug", "") if getattr(item, "product", None) else ""),
                    unit_code=BILLING_PERIOD_TO_UNIT_CODE.get(billing_period, "C62"),
                    period_start=period_start,
                    period_end=period_end,
                    sort_order=sort_order,
                    tax_category_code=derive_tax_category(vat_result),
                )
                line.calculate_totals()
                line.save()

                # Setup fee as its own line so Σ(line gross) includes it (EN16931 BT-106);
                # OrderItem.subtotal_cents already counts setup, so the proforma reconciles.
                setup_cents = int(getattr(item, "setup_cents", 0) or 0)
                if setup_cents > 0:
                    sort_order += 1
                    setup_line = ProformaLine(
                        proforma=proforma,
                        kind="service",
                        description=f"Setup fee - {item.product_name}",
                        quantity=Decimal("1"),
                        unit_price_cents=setup_cents,
                        tax_rate=vat_rate_decimal,
                        unit_code="C62",
                        period_start=period_start,
                        period_end=period_end,
                        sort_order=sort_order,
                        tax_category_code=derive_tax_category(vat_result),
                    )
                    setup_line.calculate_totals()
                    setup_line.save()

            if order.has_frozen_quote:
                # The customer confirmed these totals. Preserve their per-line rounding.
                if any(Decimal(str(item.tax_rate)) != vat_rate_decimal for item in order_items):
                    raise ValueError("The VAT scenario changed after quotation. Create a fresh order.")
                proforma.subtotal_cents = order.subtotal_cents - order.discount_cents
                proforma.tax_cents = order.tax_cents
                proforma.total_cents = order.total_cents
                proforma.vat_evidence = {
                    **proforma.vat_evidence,
                    "subtotal_cents": proforma.subtotal_cents,
                    "tax_cents": proforma.tax_cents,
                    "total_cents": proforma.total_cents,
                }
                proforma.save(update_fields=["subtotal_cents", "tax_cents", "total_cents", "vat_evidence"])

            # NOTE: Do NOT call proforma.recalculate_totals() here.
            # The correct totals (including discount_cents) were already set at creation.
            # recalculate_totals() recomputes from full-price lines and would overwrite
            # the discount-aware amounts, producing a proforma that charges full price.

            # Link proforma to order (inside same transaction per F3)
            order.proforma = proforma
            order.save(update_fields=["proforma", "updated_at"])

            log_security_event(
                "proforma_created_from_order",
                {
                    "proforma_id": str(proforma.id),
                    "proforma_number": proforma.number,
                    "order_id": str(order.id),
                    "order_number": order.order_number,
                    "total_cents": proforma.total_cents,
                    "critical_financial_operation": True,
                },
            )

            logger.info(
                "✅ [Proforma] Created %s from order %s (total: %d cents)",
                proforma.number,
                order.order_number,
                proforma.total_cents,
            )
            return Ok(proforma)

        except CurrencyNotIssuableError as e:
            # Fail closed: returning Err inside transaction.atomic() would otherwise COMMIT
            # the already-allocated sequence number. Roll back so no state leaks.
            transaction.set_rollback(True)
            logger.warning("⚠️ [Proforma] Currency admission rejected order %s: %s", order.id, e)
            return Err(str(e))
        except Exception as e:
            # Same trap as the handler above: an Err return is a normal return, so
            # @transaction.atomic has no reason to roll back and the allocated
            # sequence number would commit against a proforma that does not exist.
            transaction.set_rollback(True)
            logger.exception("🔥 [Proforma] Failed to create proforma from order: %s", e)
            return Err(f"Failed to create proforma from order: {e}")


PAYMENT_METHOD_MAP: dict[str, str] = {"bank_transfer": "bank", "card": "stripe"}


def _normalize_payment_method(raw: str) -> str:
    """Canonical mapping to prevent data corruption from inconsistent method names."""
    return PAYMENT_METHOD_MAP.get(raw.lower(), raw.lower())


class ProformaPaymentService:
    """Convergence point for all payment paths (bank transfer, Stripe, admin).

    Why a single convergence point: both Stripe webhook and admin "Record Payment"
    must follow identical logic — lock proforma, validate, create/link payment,
    convert to invoice, emit signal. Duplicating this logic would create divergent
    behavior and race conditions.
    """

    @staticmethod
    def payment_block_reason(
        proforma: ProformaInvoice, *, manual: bool = False, card_payment: Any | None = None
    ) -> str | None:
        """Explain document eligibility; callers must recheck under the payment lock.

        A card payment starts only on a valid proforma, but it can settle after expiry (3-D Secure,
        a late webhook). The customer has been charged by then, so this proforma's own payment counts.
        """
        from apps.billing.payment_models import Payment  # noqa: PLC0415

        if proforma.status not in ("draft", "sent", "accepted"):
            return gettext("Proforma %(number)s cannot accept payment (status: %(status)s)") % {
                "number": proforma.number,
                "status": proforma.status,
            }
        settling = card_payment is not None and card_payment.proforma_id == proforma.pk
        if proforma.is_expired and not settling:
            return gettext("Proforma %(number)s has expired") % {"number": proforma.number}
        if manual and Payment.objects.filter(proforma=proforma, payment_method="stripe", status="pending").exists():
            return gettext("Proforma has an unresolved automatic card payment")
        return None

    @staticmethod
    @transaction.atomic
    def record_payment_and_convert(  # noqa: PLR0913, PLR0911, PLR0912, PLR0915, C901  # Convergence point: all payment paths share 6 params; guards are intentional
        proforma_id: str,
        amount_cents: int,
        payment_method: str,
        reference: str = "",
        created_by: Any | None = None,
        existing_payment: Any | None = None,
    ) -> Result[Any, str]:
        """Record payment on proforma and convert to invoice.

        Lock ordering: ALWAYS lock Proforma first, then Payment (F4).
        Signal emission via on_commit to prevent rollback issues (F2).
        Idempotent: already-converted proforma returns Ok(existing_invoice) (M9).
        """
        from apps.billing.models import Invoice  # noqa: PLC0415
        from apps.billing.payment_models import Payment  # noqa: PLC0415
        from apps.billing.proforma_models import ProformaInvoice  # noqa: PLC0415
        from apps.billing.services import ProformaConversionService  # noqa: PLC0415

        # H9 fix: Normalize and validate payment method at the convergence point.
        payment_method = _normalize_payment_method(payment_method)
        valid_methods = frozenset({"bank", "stripe", "cash", "other"})
        if payment_method not in valid_methods:
            return Err(f"Invalid payment method: {payment_method}")
        if payment_method == "stripe" and existing_payment is None:
            return Err("Stripe conversion requires a verified existing payment")

        try:
            # Lock proforma first (F4: consistent lock ordering prevents deadlock)
            proforma = ProformaInvoice.objects.select_for_update(of=("self",)).get(id=proforma_id)
        except ProformaInvoice.DoesNotExist:
            return Err(f"Proforma not found: {proforma_id}")

        from apps.promotions.locking import lock_document_context  # noqa: PLC0415

        lock_document_context(proforma)

        # Idempotent: already converted → return existing invoice (M9)
        if proforma.status == "converted":
            invoice_id = (proforma.meta or {}).get("invoice_id")
            if invoice_id:
                try:
                    return Ok(Invoice.objects.get(id=invoice_id))
                except Invoice.DoesNotExist:
                    # B-2 fix: Invoice was hard-deleted after conversion. Returning Err would
                    # cause Stripe retry storms — the proforma is converted, payment exists,
                    # and no retry can recreate a hard-deleted invoice. Return Ok(None) so
                    # Stripe acknowledges the webhook. Log at CRITICAL so alerting surfaces
                    # this data-loss for manual investigation.
                    logger.critical(
                        "🔥 [ProformaPayment] DATA LOSS: Proforma %s (id=%s) is converted but "
                        "invoice %s was hard-deleted. Payment accepted — returning Ok(None) to "
                        "prevent Stripe retry storm. Manual investigation required.",
                        proforma.number,
                        proforma.id,
                        invoice_id,
                    )
                    return Ok(None)
            return Err(f"Proforma {proforma.number} already converted but no invoice_id in meta")

        blocked = ProformaPaymentService.payment_block_reason(
            proforma,
            manual=existing_payment is None,
            card_payment=existing_payment if payment_method == "stripe" else None,
        )
        if blocked:
            return Err(blocked)

        from apps.promotions.gift_cards import capture_reservations, reserved_value  # noqa: PLC0415

        gift_cents = reserved_value(proforma)
        # The complete tender set must settle the frozen tax-inclusive total.
        if amount_cents + gift_cents != proforma.total_cents:
            return Err(
                f"Payment amount ({amount_cents}) must equal proforma total ({proforma.total_cents}). "
                f"Partial payments not supported."
            )

        # Create or link payment (pending — do NOT mark succeeded until conversion succeeds).
        # H2 fix: Payment is kept in its initial state until proforma→invoice conversion
        # succeeds. If conversion fails, the atomic transaction rolls back the payment too.
        if existing_payment:
            existing_payment = Payment.objects.select_for_update(of=("self",)).get(pk=existing_payment.pk)
            # C5: Guard against cross-customer payment linking
            if existing_payment.customer_id != proforma.customer_id:
                return Err("Payment customer does not match proforma customer")
            if existing_payment.payment_method != payment_method:
                return Err("Existing payment method does not match requested conversion method")
            if existing_payment.amount_cents != amount_cents or existing_payment.currency_id != proforma.currency_id:
                return Err("Existing payment amount or currency does not match proforma")
            if payment_method == "stripe":
                payment_meta = existing_payment.meta or {}
                if (
                    existing_payment.status != "succeeded"
                    or not existing_payment.gateway_txn_id
                    or payment_meta.get("stripe_amount_received") != amount_cents
                    or str(payment_meta.get("stripe_currency", "")).upper() != proforma.currency.code.upper()
                ):
                    return Err("Stripe conversion requires a verified succeeded existing payment")
            # Stripe path: update existing payment with proforma link
            payment = existing_payment
            payment.proforma = proforma
            payment.save(update_fields=["proforma", "updated_at"])
        else:
            # Bank transfer / admin path: create payment record (status stays "pending" for now)
            payment = Payment.objects.create(
                customer=proforma.customer,
                proforma=proforma,
                amount_cents=amount_cents,
                currency=proforma.currency,
                payment_method=payment_method,
                reference_number=reference,
                created_by=created_by,
                meta={"proforma_id": str(proforma.id), "proforma_number": proforma.number},
            )

        log_security_event(
            "payment_recorded_on_proforma",
            {
                "proforma_id": str(proforma.id),
                "payment_id": str(payment.id),
                "amount_cents": amount_cents,
                "payment_method": payment_method,
                "critical_financial_operation": True,
            },
        )

        # Convert proforma to invoice using existing conversion service.
        # H2 fix: Do conversion BEFORE marking payment succeeded. If conversion fails,
        # mark the atomic block for rollback so the payment record is not persisted.
        conversion_result = ProformaConversionService.convert_to_invoice(str(proforma.id))
        if conversion_result.is_err():
            # set_rollback(True) ensures the @transaction.atomic block rolls back on return,
            # preventing the payment record from being committed to the DB.
            transaction.set_rollback(True)
            return Err(f"Proforma conversion failed: {conversion_result.unwrap_err()}")

        invoice = conversion_result.unwrap()
        capture_reservations(proforma, invoice)

        # H2 fix: Now that conversion succeeded, mark bank/admin payment as succeeded.
        # For existing_payment (Stripe path) the payment was already succeeded by the gateway.
        # H9 fix: Catch ConcurrentTransition — Payment uses ConcurrentTransitionMixin and a
        # concurrent webhook could have already called succeed(). This is idempotent.
        if not existing_payment:
            from django_fsm import ConcurrentTransition as _ConcurrentTransition  # noqa: PLC0415
            from django_fsm import TransitionNotAllowed as _TransitionNotAllowed2  # noqa: PLC0415

            try:
                payment._defer_document_settlement = True
                payment.succeed()
                payment.save(update_fields=["status", "updated_at"])
            except (_TransitionNotAllowed2, _ConcurrentTransition):
                logger.warning("⚠️ [Proforma] Payment %s already succeeded (concurrent race)", payment.id)

        # Re-link payment to the new invoice
        payment.invoice = invoice
        payment.save(update_fields=["invoice", "updated_at"])

        # H7 fix: Mark the invoice as paid now that payment is confirmed.
        # ProformaConversionService creates the invoice in "issued" state.
        # We must transition it to "paid" so the order confirmation path sees a paid invoice.
        # C5 fix: Catch only TransitionNotAllowed (idempotent retry), not all exceptions.
        # A bare except Exception would swallow DatabaseError/OperationalError, leaving
        # the invoice stuck in "issued" state after a successful payment.
        from django_fsm import TransitionNotAllowed as _TransitionNotAllowed  # noqa: PLC0415

        try:
            invoice.mark_as_paid()
            invoice.save(update_fields=["status", "paid_at"])
        except _TransitionNotAllowed:
            # Already paid (idempotent retry) — safe to continue
            logger.warning(
                "⚠️ [ProformaPayment] Could not mark invoice %s as paid (status: %s)",
                invoice.number,
                invoice.status,
            )

        from apps.billing.payment_convergence import PaymentSuccessService  # noqa: PLC0415

        convergence = PaymentSuccessService.converge_local_paid_document(payment.id)
        if convergence.is_err():
            transaction.set_rollback(True)
            return Err(f"Paid document convergence failed: {convergence.unwrap_err()}")

        # Link orders to the new invoice
        from apps.audit.services import AuditService  # noqa: PLC0415

        for linked_order in proforma.orders.all():
            linked_order.invoice = invoice
            linked_order.save(update_fields=["invoice", "updated_at"])
            # L1 fix: Explicit audit event for order-invoice linkage (financial compliance).
            # SFH-3 fix: Audit failures must NEVER roll back the financial transaction.
            try:
                AuditService.log_simple_event(
                    "order_invoice_linked",
                    content_object=linked_order,
                    description=f"Invoice {invoice.number} linked to order {linked_order.order_number}",
                    metadata={
                        "order_id": str(linked_order.id),
                        "invoice_id": str(invoice.id),
                        "proforma_id": str(proforma.id),
                    },
                    actor_type="system",
                )
            except (OSError, DatabaseError, RuntimeError):
                # narrow-db-catch: inside the conversion transaction; on an unusable connection the
                # conversion cannot commit, so InterfaceError must abort it rather than be logged past.
                # SFH-3 + H4 fix: Catch infra errors only — let code bugs
                # (TypeError, AttributeError) propagate so they surface in CI/Sentry.
                logger.error(
                    "🔥 [ProformaPayment] Audit log failed for order-invoice link %s → %s",
                    linked_order.order_number,
                    invoice.number,
                    exc_info=True,
                )

        log_security_event(
            "proforma_converted_to_invoice",
            {
                "proforma_id": str(proforma.id),
                "invoice_id": str(invoice.id),
                "invoice_number": invoice.number,
                "payment_id": str(payment.id),
                "critical_financial_operation": True,
            },
        )

        # Emit signal via on_commit — ensures DB is committed before receivers run (F2).
        # Receivers (Orders app) will confirm the order and start provisioning.
        from apps.billing.custom_signals import proforma_payment_received  # noqa: PLC0415

        # H8: Refresh proforma so the closure captures the post-conversion status
        # ("converted"), not the pre-transaction state seen by signal receivers.
        proforma.refresh_from_db()
        _proforma = proforma
        _invoice = invoice
        _payment = payment
        transaction.on_commit(
            bind_current_actor(
                lambda: proforma_payment_received.send(
                    sender=ProformaPaymentService,
                    proforma=_proforma,
                    invoice=_invoice,
                    payment=_payment,
                )
            )
        )

        logger.info(
            "✅ [ProformaPayment] Recorded payment %s on %s → converted to %s",
            payment.id,
            proforma.number,
            invoice.number,
        )
        return Ok(invoice)
