"""What the customer's File access section shows for one account (#787, ADR-0073, plan D-3).

`file_access_details` is the files endpoint's read: where to connect, the server's key fingerprint, the account's
networks and whether the node applied them. "Applied" is read from what the node acknowledged for this account
(`SftpNodeState.applied_accounts`), never from revision numbers: revisions are per node, a receipt settles with a
listener error or an omission, and an account can be deliberately absent from an acknowledged list.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import TYPE_CHECKING, Any

from django.db import transaction
from django.utils import timezone

from .sftp_allowlist_models import SftpAllowedNetwork, SftpNodeState
from .sftp_push import customer_file_access, entry_digest, node_takes_sftp, wanted_entry

if TYPE_CHECKING:
    from .virtualmin_models import VirtualminAccount, VirtualminServer

logger = logging.getLogger(__name__)

PORT = 2222
# The 2222 listener serves the node's enrolled admin host key (praho-sshd-config-sftp: HostKey ssh_host_ed25519_key).
_LISTENER_KEY_TYPE = "ssh-ed25519"


def server_key_fingerprint(server: VirtualminServer) -> str:
    """The SHA256 fingerprint of the key the node's SFTP listener serves, or "" while none is enrolled.

    Read from the stored enrolment only: a page view never enrols or scans a key.
    """
    from apps.common.ssh import parse_ssh_host_keys  # noqa: PLC0415 -- paramiko is heavy

    from .sftp_keys import fingerprint  # noqa: PLC0415 -- app cycle

    deployment = getattr(server, "node_deployment", None)
    stored = deployment.ssh_host_keys if deployment is not None else server.imported_ssh_host_keys
    if not stored:
        return ""
    try:
        keys = parse_ssh_host_keys(stored)
    except ValueError:
        logger.warning("⚠️ [SFTP] %s has unreadable enrolled host keys; no fingerprint shown", server.hostname)
        return ""
    for key in keys:
        if key.get_name() == _LISTENER_KEY_TYPE:
            return fingerprint(f"{_LISTENER_KEY_TYPE} {key.get_base64()}")
    return ""


def login_host(account: VirtualminAccount) -> str:
    """The account's hosting name when it is live on the account's current server, else the server's hostname."""
    from .account_hostname_hosting import live_account_name  # noqa: PLC0415 -- deferred: imports acme

    name = live_account_name(account)
    if name is not None and name.target_server_id == account.server_id:
        return str(name.fqdn)
    return str(account.server.hostname)


def _acknowledged(state: SftpNodeState | None, node: str) -> tuple[dict[str, Any], int]:
    """The node's acknowledged entries by account id, and their generation, if they were for this very machine."""
    if state is None or not node:
        return {}, 0
    acked = state.applied_accounts if isinstance(state.applied_accounts, dict) else {}
    entries = acked.get("entries")
    generation = acked.get("generation")
    if acked.get("node_identity") != node or not isinstance(entries, dict) or type(generation) is not int:
        return {}, 0
    return entries, generation


def apply_state(account: VirtualminAccount, *, now: datetime | None = None) -> dict[str, Any]:  # noqa: PLR0911 -- one per state
    """Whether the node applied this account's networks, as the customer page says it.

    state is one of: none, revoking (a removal the node has not acknowledged), unavailable (see `access`),
    setting_up (no native owner recorded yet), applied, listener_failed (applied, but the listener does not serve),
    omitted (the node left the account out), retrying, applying, pending (not confirmed yet).
    """
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    moment = now or timezone.now()
    server = account.server
    node = node_identity(server) if node_takes_sftp(server) else ""
    state = SftpNodeState.objects.filter(server=server).first()
    entries, generation = _acknowledged(state, node)
    acked = entries.get(str(account.pk))
    live = SftpAllowedNetwork.objects.filter(account=account, expires_at__gt=moment).exists()
    newer_in_flight = (
        state is not None and state.in_flight_generation is not None and state.in_flight_generation > generation
    )
    if not live:
        if acked:
            return {"state": "revoking"}
        # No acknowledgement of this account is not proof the node dropped it: a push whose reply was lost, a failed
        # one, or a state settled before acknowledgements were recorded per account. An account never granted has
        # nothing to revoke.
        uncertain = state is not None and (
            newer_in_flight
            or state.next_retry_at is not None
            or bool(state.last_error)
            or (state.applied_generation > 0 and not entries and generation == 0)
        )
        return {"state": "revoking" if uncertain and account.sftp_grant_version > 0 else "none"}
    if not customer_file_access(account).available:
        return {"state": "unavailable"}
    wanted = wanted_entry(account, now=moment)
    if wanted is None:
        return {"state": "setting_up"}
    if state is None:
        return {"state": "pending"}  # nothing was ever pushed to this node
    omitted = wanted["user"] in (state.applied_omitted or {})
    if acked == entry_digest(wanted) and not newer_in_flight and not omitted:
        if state.last_error and state.failed_digest == state.applied_digest:
            return {"state": "listener_failed"}
        return {"state": "applied"}
    if omitted:
        return {"state": "omitted"}
    if state.next_retry_at is not None or state.last_error:
        retry = state.next_retry_at.isoformat() if state.next_retry_at is not None else None
        return {"state": "retrying", "next_retry_at": retry}
    return {"state": "applying" if newer_in_flight else "pending"}


def file_access_details(account: VirtualminAccount, *, now: datetime | None = None) -> dict[str, Any]:
    """The files endpoint's read: no secret, and nothing that needs an identity check."""
    moment = now or timezone.now()
    access = customer_file_access(account)
    server = account.server
    fingerprint = server_key_fingerprint(server) if access.reason != "unsupported" else ""
    networks = [
        {
            "id": str(row.pk),
            "network": row.network,
            "label": row.label,
            "expires_at": row.expires_at.isoformat(),
            "expired": row.expires_at <= moment,
        }
        for row in SftpAllowedNetwork.objects.filter(account=account).order_by("created_at", "network")
    ]
    return {
        "access": access.reason or "available",
        "host": login_host(account),
        "port": PORT,
        "username": account.virtualmin_username,
        "fingerprint": fingerprint,
        "networks": networks,
        "apply": apply_state(account, now=moment),
    }


ADDRESS_ALLOWED_TEMPLATE = "sftp_address_allowed"


def notify_address_allowed(account_id: str, network: str, actor_email: str, expires_on: str) -> None:
    """Tell every active owner that an address can now reach the site's files; a failed send is logged, never raised.

    Called once the add or extension committed, so no message speaks of an address that was not allowed.

    The customer row is locked before the owners are read, and held while their emails are stored, as a GDPR erasure
    locks it (right after the person's User row) before it scrubs stored emails. An erasure in progress is waited for,
    and the owners are then read as it left them; one that starts later waits for these emails and scrubs them. The
    emails' foreign key is no help: Django defers its check to COMMIT. No User row is locked here, so the erasure's
    User-then-customer order gains no cycle.
    """
    from apps.customers.models import Customer  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.customers.services import get_customer_locale  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.services import EmailService  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.users.models import CustomerMembership  # noqa: PLC0415  # Cross-app (ADR-0007)

    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    customer_id = VirtualminAccount.objects.filter(pk=account_id).values_list("service__customer_id", flat=True).first()
    if customer_id is None:
        return
    with transaction.atomic():
        # By pk alone: a locking read that also filtered on anonymized_at would skip, without waiting, the row an
        # uncommitted erasure is changing. After a wait it returns the row as the erasure left it.
        customer = Customer.all_objects.select_for_update(of=("self",)).filter(pk=customer_id).first()
        # Read again after the wait: the account may have changed hands, or the customer been erased, meanwhile.
        account = VirtualminAccount.objects.select_related("service").filter(pk=account_id).first()
        if (
            customer is None
            or customer.anonymized_at is not None
            or account is None
            or account.service.customer_id != customer.pk
        ):
            return
        owners = CustomerMembership.objects.filter(
            customer=customer, role="owner", is_active=True, user__is_active=True
        ).values_list("user__email", flat=True)
        for email in sorted(set(owners)):
            try:
                with transaction.atomic():  # a failed store must not end the others' transaction
                    result = EmailService.send_template_email(
                        template_key=ADDRESS_ALLOWED_TEMPLATE,
                        recipient=email,
                        context={
                            "customer_name": customer.get_display_name(),
                            "domain": account.domain,
                            "network": network,
                            "actor": actor_email,
                            "expires_on": expires_on,
                        },
                        locale=get_customer_locale(customer),
                        customer=customer,
                        essential=True,  # account protection: a marketing opt-out never silences it
                    )
            except Exception:  # the address stays allowed; the audit records it
                logger.exception("🔥 [SFTP] Could not tell an owner of %s about %s", account.domain, network)
                continue
            if not result.success:
                logger.warning(
                    "⚠️ [SFTP] Owner message about %s on %s not sent: %s", network, account.domain, result.error
                )
