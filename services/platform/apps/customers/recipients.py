"""Who a customer notice goes to, and clearing a contact that is an erased person's address (#934).

A customer's contact email is the one address PRAHO writes to about the customer. When the person whose address
it is is erased, the contact is cleared, and the customer shows as having no contact email until staff or the
customer set a new one.
"""

from __future__ import annotations

import logging

from django.db import transaction
from django.utils import timezone

from apps.customers.customer_models import Customer

logger = logging.getLogger(__name__)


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
