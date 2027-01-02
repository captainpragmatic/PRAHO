"""No write brings an erased person back (GDPR erasure, owner decision O5).

The erasure anonymises an individual customer and its non-fiscal copies (orders, proformas,
unissued invoices, addresses, the tax profile's CNP) with queryset updates, and marks the customer
with `anonymized_at`, under a lock on the customer row. A writer that read the customer before
then could still save the person's identity afterwards: a staff form's full save, an order built
from an address read earlier, a new member. Reloading cannot help when the stale data came from
the caller, so the write is refused instead.

Each guarded save checks the customer only when it would add identity: a new row, or a change to
an identity field. It refuses with `CustomerErasedError` once the customer is erased. Whichever
commits first, the person is gone:
- A new row, or one moved to this customer, takes the customer row's KEY SHARE lock, the lock its
  foreign key check takes at COMMIT anyway, so it waits for an erasure in progress and is then
  refused. The erasure cannot scrub a row it cannot see yet.
- An edit of an existing row takes no customer lock (a staff form holds the customer and then
  saves its rows, so one would deadlock). It has locked its own row: the erasure scrubs it by an
  update, or a read locked by customer, that waits for this commit, or the edit waited for the
  erasure's scrub and then reads the customer erased.
Saves that touch no identity (credit, status, totals) never take a lock.

Invoices are not guarded: their creation is payment convergence (ADR-0038), and a refusal there
would roll a recorded payment back. Conversion copies the buyer from the proforma row it locks,
which the erasure has already scrubbed.

Lock order: the person's User row, then customers in pk order. A writer that holds an order or
proforma row lock when it takes the customer lock inverts that order; PostgreSQL detects the
deadlock and aborts one side, which rolls back whole and can be retried.
"""

from __future__ import annotations

import logging
from typing import Any, cast

from django.core.exceptions import PermissionDenied
from django.db import connection, models
from django.db.models.signals import pre_save
from django.utils.translation import gettext_lazy as _

logger = logging.getLogger(__name__)


class CustomerErasedError(PermissionDenied):
    """The customer's personal data was erased; this write would add it back."""

    def __init__(self, customer_id: int) -> None:
        super().__init__(_("This customer's personal data was erased. Its record can no longer take personal data."))
        self.customer_id = customer_id


ERASED_ADDRESS_MESSAGE = _(
    "This email address belongs to a person whose data was erased, so it cannot be a contact. "
    "An administrator can lift its block, or its owner can confirm it by registering or setting a password."
)


class ErasedAddressError(PermissionDenied):
    """The contact email is an erased person's address (#934): it is blocked until proven or lifted by staff."""

    def __init__(self, customer_id: int | None) -> None:
        super().__init__(ERASED_ADDRESS_MESSAGE)
        self.customer_id = customer_id


def _refuse_erased_contact(instance: models.Model, update_fields: Any) -> None:
    """A Customer save that writes a contact email that is an erased person's address is refused (#934)."""
    from apps.notifications.models import EmailSuppression  # noqa: PLC0415  # Cross-app (ADR-0007)

    if update_fields is not None and "primary_email" not in update_fields:
        return
    contact = (getattr(instance, "primary_email", "") or "").strip()
    if contact and EmailSuppression.erased_among([contact]):
        logger.warning("⚠️ [GDPR] Refused an erased person's address as the contact of customer %s", instance.pk)
        raise ErasedAddressError(cast("int | None", instance.pk))


# Model label -> identity fields. A new row of a model listed with None is refused outright.
_IDENTITY_FIELDS: dict[str, tuple[str, ...]] = {
    "customers.Customer": ("name", "company_name", "primary_email", "primary_phone", "website", "anonymized_at"),
    "customers.CustomerAddress": ("label", "address_line1", "address_line2", "city", "county", "postal_code"),
    "customers.CustomerTaxProfile": ("cnp",),
    "users.CustomerMembership": (),
    "security.CustomerIPObservation": ("user_id", "customer_id", "address_family", "address", "last_seen_at"),
    "orders.Order": ("customer_email", "customer_name", "customer_company", "customer_vat_id", "billing_address"),
    "billing.ProformaInvoice": (
        "bill_to_name",
        "bill_to_email",
        "bill_to_tax_id",
        "bill_to_cnp",
        "bill_to_registration_number",
        "bill_to_address1",
        "bill_to_address2",
        "bill_to_city",
        "bill_to_region",
        "bill_to_postal",
    ),
}
# Models whose new rows are refused for an erased customer. A Customer row is never new to its own erasure.
_REFUSE_NEW = frozenset(label for label in _IDENTITY_FIELDS if label != "customers.Customer")

# Models the erasure scrubs that are deliberately not guarded, with the reason.
UNGUARDED_SCRUBS: dict[str, str] = {
    "Invoice": "creation is payment convergence (ADR-0038); conversion copies the scrubbed proforma",
}

GUARDED_MODELS: list[type[models.Model]] = []


def _customer_id(instance: models.Model) -> int | None:
    """The customer's id, without loading a deferred field (that read can fail and poison the save)."""
    if instance._meta.label == "customers.Customer":
        return cast("int | None", instance.pk)
    if "customer_id" in instance.__dict__:
        return cast("int | None", instance.__dict__["customer_id"])
    stored = type(instance)._base_manager.filter(pk=instance.pk).values_list("customer_id", flat=True).first()
    return cast("int | None", stored)


def customer_is_erased(customer_id: int, *, wait: bool = True) -> bool:
    """Whether the customer was erased; with ``wait``, read under a row lock on PostgreSQL inside a transaction.

    The lock names the row by pk alone, and the marker is read from the locked row. READ COMMITTED evaluates a locking
    read's filter on the statement's snapshot first: a filter on anonymized_at would skip, without waiting, the row an
    uncommitted erasure is changing, so a new row would land once the erasure committed (its foreign key is checked
    only at COMMIT).

    The lock is FOR KEY SHARE, the one that foreign key check takes anyway. It conflicts only with FOR UPDATE, which
    the erasure holds on the customer, so it waits for an erasure and then sees it, and the erasure waits for this
    writer's commit and then scrubs its row. It never waits on the FOR NO KEY UPDATE that billing takes, so a guarded
    save behind a billing lock (a proforma sequence, then the customer) adds no deadlock. Django has no FOR KEY SHARE.

    Only a NEW row (or one moved to this customer) needs to wait: the erasure's scrub cannot see a row that is not
    committed yet, or not yet this customer's. A change to an existing row has already locked that row
    (``_identity_change``): the erasure scrubs it by an UPDATE that waits for this commit, or this save waited for
    the erasure's scrub and then reads it committed. So ``wait=False`` reads without a lock and adds no customer lock
    to an edit, which would otherwise invert a staff edit's customer-first order (the customer, then its address).
    """
    from .customer_models import Customer  # noqa: PLC0415  # Deferred: models import this module's app

    if wait and connection.in_atomic_block and connection.vendor == "postgresql":
        table, key = (
            connection.ops.quote_name(Customer._meta.db_table),
            connection.ops.quote_name(Customer._meta.pk.column),
        )
        with connection.cursor() as cursor:
            sql = f"SELECT anonymized_at FROM {table} WHERE {key} = %s FOR KEY SHARE"  # noqa: S608 -- quoted names
            cursor.execute(sql, [customer_id])  # nosemgrep: sqlalchemy-execute-raw-query — Django cursor, value bound
            row = cursor.fetchone()
        return row is not None and row[0] is not None
    return Customer.all_objects.filter(pk=customer_id).values_list("anonymized_at", flat=True).first() is not None


def _identity_change(
    instance: models.Model, fields: tuple[str, ...], update_fields: Any
) -> tuple[bool, bool, int | None]:
    """Whether this save of a stored row changes an identity field, whether it lands on another customer, and
    the customer the row has after the save.

    Landing means the row moves to a customer, or the stored row is gone and the save inserts it. Either way
    the erasure's scrub cannot have seen it there, so it waits like a new row. A save that does not write the
    customer keeps the stored one, which is the one checked, not the one a stale instance remembers. One read
    under the row's lock.
    """
    if update_fields is not None:
        fields = tuple(field for field in fields if field in update_fields)
    moving = (
        instance._meta.label != "customers.Customer"
        and "customer_id" in instance.__dict__  # a deferred customer is not being set by this save
        and (update_fields is None or bool({"customer", "customer_id"} & set(update_fields)))
    )
    if not fields and not moving:
        return False, False, None
    rows = type(instance)._base_manager.filter(pk=instance.pk)
    if connection.in_atomic_block:
        # The row's own lock, which its UPDATE takes anyway: a plain read would see the row as it
        # was before an erasure still in progress, and miss that this save puts the person back.
        rows = rows.select_for_update(of=("self",))
    stored = rows.first()
    if stored is None:
        return True, True, _customer_id(instance)
    stored_customer = _customer_id(stored)
    after = instance.__dict__["customer_id"] if moving else stored_customer
    changes = any(getattr(instance, field) != getattr(stored, field) for field in fields)
    return changes, moving and after != stored_customer, after


def refuse_identity_for_erased_customer(
    sender: type[models.Model], instance: models.Model, raw: bool = False, update_fields: Any = None, **_: Any
) -> None:
    """pre_save: refuse a save that would put identity back on an erased customer."""
    if raw:
        return
    label = sender._meta.label
    adding = instance._state.adding
    contact = label == "customers.Customer"
    if adding and label not in _REFUSE_NEW:
        if contact:
            _refuse_erased_contact(instance, update_fields)
        return
    if adding:
        lands, customer_id = True, _customer_id(instance)
    else:
        changes, lands, customer_id = _identity_change(instance, _IDENTITY_FIELDS[label], update_fields)
        if not changes and not lands:
            if contact:  # a contact held from before is not written back either (L4)
                _refuse_erased_contact(instance, update_fields)
            return
    if customer_id is not None and customer_is_erased(customer_id, wait=lands):
        logger.warning("⚠️ [GDPR] Refused a %s write that would restore erased customer %s", label, customer_id)
        raise CustomerErasedError(customer_id)
    if contact:
        _refuse_erased_contact(instance, update_fields)


def connect() -> None:
    """Register the guard on every model whose identity the erasure removes."""
    from django.apps import apps  # noqa: PLC0415

    for label in _IDENTITY_FIELDS:
        model = apps.get_model(label)
        GUARDED_MODELS.append(model)
        pre_save.connect(refuse_identity_for_erased_customer, sender=model, dispatch_uid=f"erasure_guard:{label}")
