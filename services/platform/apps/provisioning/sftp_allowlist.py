"""The customer SFTP allowlist chokepoint (#787, ADR-0073): every add, extension and removal of a network.

Each function takes the account's row lock before it reads the rows it judges, so two concurrent adds can never
both pass the cap and an extension never races the expiry sweep. An add first sweeps the account's expired rows
(each audited), then allows at most `MAX_NETWORKS`. Every entry lasts `NETWORK_LIFETIME`; extending one gives it
a fresh lifetime, and extending one that already expired is a renewal that rechecks the cap.

Every add, extension and removal advances the account's `sftp_grant_version`, so a transfer marker published
before it no longer counts (plan D-6). A customer's write names its customer: under the lock the account's service
must still be that customer's, and an add or extension also needs the account eligible (plan D-3). A removal
narrows access, so it needs only the ownership.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.common.types import Err, Ok, Result

from .sftp_allowlist_models import SftpAllowedNetwork
from .sftp_networks import canonical_sftp_network

if TYPE_CHECKING:
    from collections.abc import Callable
    from uuid import UUID

    from apps.users.models import User

    from .virtualmin_models import VirtualminAccount

logger = logging.getLogger(__name__)

MAX_NETWORKS = 10
NETWORK_LIFETIME = timedelta(days=90)
MAX_LABEL = 100


def _audit(event: str, entry: SftpAllowedNetwork, account: VirtualminAccount, user: User | None, **values: Any) -> None:
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    AuditService.log_simple_event(
        event,
        user=user,
        content_object=account,
        description=f"SFTP network {entry.network} on {account.domain}",
        new_values={"network": entry.network, **values},
        actor_type="user" if user is not None else "system",
    )


def _changed(account: VirtualminAccount, *, revoke: bool) -> None:
    from .sftp_push import sftp_access_changed  # noqa: PLC0415 -- app cycle

    sftp_access_changed(account.server_id, revoke=revoke)


def _locked_account(account_id: UUID | str) -> VirtualminAccount | None:
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    return VirtualminAccount.objects.select_for_update().filter(pk=account_id).first()


def _customer_refusal(account: VirtualminAccount, customer_id: int | None, *, widens: bool) -> str | None:
    """Why this customer may not change the account's networks now; None for a staff write (no customer named)."""
    from .service_models import Service  # noqa: PLC0415 -- app cycle
    from .sftp_push import customer_file_access  # noqa: PLC0415 -- app cycle

    if customer_id is None:
        return None
    owner = Service.objects.filter(pk=account.service_id).values_list("customer_id", flat=True).first()
    if owner != customer_id:
        return _("The hosting account no longer exists")
    if widens and not customer_file_access(account).available:
        return _("File access can't be changed right now. Try again when the move or the hold on this site ends")
    return None


def _granted(account: VirtualminAccount) -> None:
    """Advance the grant version: any transfer marker published before this change no longer counts."""
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    VirtualminAccount.objects.filter(pk=account.pk).update(sftp_grant_version=F("sftp_grant_version") + 1)


def _bind_when_unbound(account_id: UUID | str) -> Callable[[], None]:
    def queue_owner_check() -> None:
        from .sftp_push import enqueue_bind_if_needed  # noqa: PLC0415 -- app cycle

        enqueue_bind_if_needed(str(account_id))

    return queue_owner_check


def _sweep_locked(account: VirtualminAccount, now: datetime) -> int:
    """Delete and audit the account's expired rows; the caller holds the account lock."""
    expired = list(SftpAllowedNetwork.objects.filter(account=account, expires_at__lte=now))
    for entry in expired:
        _audit("sftp_network_expired", entry, account, None, expires_at=entry.expires_at.isoformat())
        entry.delete()
    if expired:
        _changed(account, revoke=True)
    return len(expired)


def sweep_expired(account_id: UUID | str, *, now: datetime | None = None) -> int:
    """The reconcile's expiry sweep for one account."""
    with transaction.atomic():
        account = _locked_account(account_id)
        return 0 if account is None else _sweep_locked(account, now or timezone.now())


def add_network(  # noqa: PLR0913 -- the network, its label, who asked and for which customer
    account_id: UUID | str,
    raw: object,
    *,
    label: str = "",
    user: User | None = None,
    now: datetime | None = None,
    customer_id: int | None = None,
) -> Result[SftpAllowedNetwork, str]:
    try:
        network, family = canonical_sftp_network(raw)
    except ValidationError as error:
        return Err(error.messages[0])
    with transaction.atomic():
        account = _locked_account(account_id)
        if account is None:
            return Err(_("The hosting account no longer exists"))
        if refusal := _customer_refusal(account, customer_id, widens=True):
            return Err(refusal)
        moment = now or timezone.now()  # read after the lock: a wait for it can cross an expiry
        _sweep_locked(account, moment)
        current = SftpAllowedNetwork.objects.filter(account=account)
        if current.filter(network=network).exists():
            return Err(_("This network is already allowed"))
        if current.count() >= MAX_NETWORKS:
            return Err(_("At most %(count)s networks can be allowed") % {"count": MAX_NETWORKS})
        entry = SftpAllowedNetwork(
            account=account,
            network=network,
            family=family,
            label=label.strip()[:MAX_LABEL],
            added_by=user,
            expires_at=moment + NETWORK_LIFETIME,
        )
        entry.save()
        _audit("sftp_network_added", entry, account, user, expires_at=entry.expires_at.isoformat())
        _granted(account)
        _changed(account, revoke=False)
        # Binding follows the first live network: an unbound account is checked now, not at the next pass.
        transaction.on_commit(_bind_when_unbound(account.pk), robust=True)
    logger.info("✅ [SFTP] %s allowed on %s", network, account.domain)
    return Ok(entry)


def extend_network(
    account_id: UUID | str,
    entry_id: UUID | str,
    *,
    user: User | None = None,
    now: datetime | None = None,
    customer_id: int | None = None,
) -> Result[SftpAllowedNetwork, str]:
    with transaction.atomic():
        account = _locked_account(account_id)
        if account is None:
            return Err(_("The hosting account no longer exists"))
        if refusal := _customer_refusal(account, customer_id, widens=True):
            return Err(refusal)
        moment = now or timezone.now()  # read after the lock: a wait for it can cross an expiry
        entry = SftpAllowedNetwork.objects.filter(pk=entry_id, account=account).first()
        if entry is None:
            return Err(_("This network is no longer allowed"))
        if entry.expires_at <= moment:
            # A renewal: the entry no longer counts, so it must fit under the cap again.
            others = SftpAllowedNetwork.objects.filter(account=account, expires_at__gt=moment).exclude(pk=entry.pk)
            if others.count() >= MAX_NETWORKS:
                return Err(_("At most %(count)s networks can be allowed") % {"count": MAX_NETWORKS})
        previous = entry.expires_at
        entry.expires_at = moment + NETWORK_LIFETIME
        entry.save(update_fields=["expires_at", "updated_at"])
        _audit(
            "sftp_network_extended",
            entry,
            account,
            user,
            previous_expires_at=previous.isoformat(),
            expires_at=entry.expires_at.isoformat(),
        )
        _granted(account)
        _changed(account, revoke=False)
    return Ok(entry)


def remove_network(
    account_id: UUID | str, entry_id: UUID | str, *, user: User | None = None, customer_id: int | None = None
) -> Result[str, str]:
    with transaction.atomic():
        account = _locked_account(account_id)
        if account is None:
            return Err(_("The hosting account no longer exists"))
        if refusal := _customer_refusal(account, customer_id, widens=False):
            return Err(refusal)
        entry = SftpAllowedNetwork.objects.filter(pk=entry_id, account=account).first()
        if entry is None:
            return Err(_("This network is no longer allowed"))
        _audit("sftp_network_removed", entry, account, user)
        entry.delete()
        _granted(account)
        _changed(account, revoke=True)
    logger.info("✅ [SFTP] %s removed on %s", entry.network, account.domain)
    return Ok(entry.network)
