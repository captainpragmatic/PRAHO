"""Who a customer notice goes to, and clearing a contact that is an erased person's address (#934).

A customer's contact email is the one address PRAHO writes to about the customer. When the person whose address
it is is erased, the contact is cleared, and the customer shows as having no contact email until staff or the
customer set a new one.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from django.db import transaction
from django.utils import timezone

from apps.customers.customer_models import Customer

if TYPE_CHECKING:
    from django.db.models import Model

logger = logging.getLogger(__name__)

# The error a notice send answers with when it was held: callers tell a held notice from a failed send by it.
NOTICE_HELD_ERROR = "Notice held: the customer has no contact email"


def notice_recipient(customer_id: int, *, template_key: str, document: Model) -> str | None:
    """The address a notice about `document` goes to: the customer's live contact, read now, or None.

    The address frozen on a document (an invoice's buyer email, an order's customer email) is never a delivery
    address. An anonymised or soft-deleted customer has no recipient and nothing is recorded. A contact that is
    one real mailbox and not an erased person's address is the recipient. Otherwise the notice is held: a contact
    that is an erased person's address is cleared first (never waiting on the row), then `hold_notice`.
    """
    from apps.audit.person_events import is_anonymized_placeholder  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.models import EmailSuppression, normalize_recipient  # noqa: PLC0415  # Cross-app
    from apps.notifications.services import sendable_address  # noqa: PLC0415  # Cross-app (ADR-0007)

    customer = Customer.all_objects.filter(pk=customer_id).only("pk", "primary_email", "deleted_at", "anonymized_at")
    found = customer.first()
    if found is None or found.deleted_at is not None or found.anonymized_at is not None:
        return None
    contact = (found.primary_email or "").strip()
    address = normalize_recipient(contact)
    erased = bool(address) and EmailSuppression.erased_among([address])
    if address and not erased and not is_anonymized_placeholder(address) and sendable_address(contact):
        return contact
    if erased:
        clear_erased_contact(customer_id, address)
    hold_notice(customer_id, template_key=template_key, document=document)
    return None


def hold_notice(customer_id: int, *, template_key: str, document: Model) -> None:
    """Record that a notice about `document` was not sent: the customer has no contact email to send it to.

    One `notice_held` event per document and template: the document as its object, the customer and template in
    its metadata, a system actor, and no address. A customer whose contact is empty (an erasure cleared it) is
    listed under "no contact email"; a contact the delivery check refuses shows in the list as written.
    """
    from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

    from apps.audit.models import AuditEvent  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.audit.services import AuditService  # noqa: PLC0415  # Cross-app (ADR-0007)

    content_type = ContentType.objects.get_for_model(document)
    if AuditEvent.objects.filter(
        action="notice_held",
        content_type=content_type,
        object_id=str(document.pk),
        metadata__template_key=template_key,
    ).exists():
        return
    AuditService.log_simple_event(
        "notice_held",
        content_object=document,
        description="Notice held: the customer has no contact email to send it to",
        metadata={"customer_id": str(customer_id), "template_key": template_key},
        actor_type="system",
    )
    logger.warning(f"⚠️ [Customers] {template_key} notice held for customer {customer_id}: no contact email")


def clear_erased_contact(customer_id: int, address: str) -> bool:
    """Clear the customer's contact email when it is `address` (normalised), in its own short transaction.

    The row is taken with `skip_locked`, so a caller never waits on it: a row another transaction holds is left
    for the next attempt that finds it free. Inside the erasure the row is the erasure's own, so it is found.
    One `customer_contact_cleared` event records it, with the customer and no address. Returns whether it
    cleared the contact.
    """
    from apps.audit.services import AuditService  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.models import normalize_recipient  # noqa: PLC0415  # Cross-app (ADR-0007)

    if not address:
        return False
    with transaction.atomic():
        customer = Customer.all_objects.select_for_update(of=("self",), skip_locked=True).filter(pk=customer_id).first()
        if customer is None or normalize_recipient(customer.primary_email or "") != address:
            return False
        # A queryset update: only the contact and its timestamp, never the rest of a stale instance.
        Customer.all_objects.filter(pk=customer_id).update(primary_email="", updated_at=timezone.now())
        AuditService.log_simple_event(
            "customer_contact_cleared",
            content_object=customer,
            description="Contact email cleared: it was the address of a person whose data was erased",
            actor_type="system",
        )
    logger.info(f"🔒 [Customers] Contact email cleared for customer {customer_id} (erased address)")
    return True
