"""Revoking a site's file access before its hosting changes owner (#787, ADR-0073, plan D-6).

Zero networks is not enough: a removal only requests a push after commit, and an acknowledged push alone does not
prove the account's sessions ended. Staff therefore publish a "revoked for transfer" marker. It is published only
when the node confirmed the fence (`fence_account_sftp`), and only if nothing changed while the fence ran: the grant
version, the server, the machine behind it and the recorded owner's generation are all as captured, and there are
still no networks. The ownership fences admit a transfer only while that marker matches all four current values,
so any later grant change invalidates it with no clearing step to forget.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.common.types import Err, Ok, Result

from .sftp_allowlist_models import SftpAllowedNetwork
from .sftp_push import fence_account_sftp, node_takes_sftp

if TYPE_CHECKING:
    from uuid import UUID

    from apps.users.models import User

    from .virtualmin_models import VirtualminAccount

logger = logging.getLogger(__name__)


def _captured(account: VirtualminAccount) -> dict[str, Any]:
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    return {
        "grant_version": account.sftp_grant_version,
        "server_id": str(account.server_id),
        "node_identity": node_identity(account.server),
        "identity_generation": account.sftp_identity_generation,
    }


def transfer_marker_current(account: VirtualminAccount) -> bool:
    """Whether the account's marker still names its current grants, server, machine and owner generation."""
    marker = account.sftp_transfer_fence if isinstance(account.sftp_transfer_fence, dict) else {}
    captured = _captured(account)
    return bool(marker) and all(marker.get(key) == value for key, value in captured.items())


def _locked(account_id: UUID | str) -> VirtualminAccount | None:
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    # No select_related: a locked read must not join rows it does not lock. The server is read after the lock.
    return VirtualminAccount.objects.select_for_update(of=("self",)).filter(pk=account_id).first()


def revoke_for_transfer(account_id: UUID | str, *, user: User | None = None) -> Result[None, str]:
    """Fence the account off its node's SFTP list, then publish the marker if nothing changed meanwhile."""
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    with transaction.atomic():
        account = _locked(account_id)
        if account is None:
            return Err(_("The hosting account no longer exists"))
        if SftpAllowedNetwork.objects.filter(account=account).exists():
            return Err(_("Remove every network first."))
        if not node_takes_sftp(account.server):
            return Err(_("This node has no customer SFTP: the transfer needs no revocation."))
        captured = _captured(account)
    fenced = fence_account_sftp(account, account.server)  # outside any transaction: a network call
    if fenced.is_err():
        return Err(_("The node did not confirm the revocation: %(error)s") % {"error": fenced.unwrap_err()})
    with transaction.atomic():
        current = _locked(account_id)
        if (
            current is None
            or _captured(current) != captured
            or SftpAllowedNetwork.objects.filter(account=current).exists()
        ):
            return Err(_("File access changed while the node was updated. Try again."))
        marker = {**captured, "at": timezone.now().isoformat()}
        VirtualminAccount.objects.filter(pk=current.pk).update(sftp_transfer_fence=marker)
        AuditService.log_simple_event(
            "sftp_revoked_for_transfer",
            user=user,
            content_object=current,
            description=f"SFTP access revoked for transfer on {current.domain}",
            new_values={key: value for key, value in marker.items() if key != "node_identity"},
            actor_type="user" if user is not None else "system",
        )
    logger.info("✅ [SFTP] %s revoked for transfer", account.domain)
    return Ok(None)


def transfer_refusal(account_ids: tuple[Any, ...], using: str) -> str | None:
    """Why these accounts' hosting may not change owner yet (plan D-6); the caller holds their locks."""
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    if SftpAllowedNetwork.objects.using(using).filter(account_id__in=account_ids).exists():
        return _("Remove this site's file access networks and revoke file access for transfer first.")
    accounts = VirtualminAccount.objects.using(using).select_related("server", "server__node_deployment")
    for account in accounts.filter(pk__in=account_ids):
        if node_takes_sftp(account.server) and not transfer_marker_current(account):
            return _("Revoke file access for transfer first.")
    return None
