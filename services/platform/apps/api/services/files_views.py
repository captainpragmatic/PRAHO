"""The customer's File access endpoints (#787, ADR-0073, plan "Commit 6").

All are POST, for owners and technical members of the service's current customer, never readable in a customer
view (they are not in the customer-view READS), and answered with `Cache-Control: no-store`.

- `files/` is a read with no secret and no identity check, so polling it never redirects the page: where to connect,
  the server's key fingerprint, the account's networks and whether the node applied them.
- `files/password/` shows the SFTP password, after an identity check made on the confirm page (not by login), to an
  eligible account with a current native owner on this node. Audited and budgeted.
- `files/networks/add`, `.../<id>/extend` and `.../<id>/remove` change who may connect, after the same check.
  An add or extension needs the account eligible and tells the owners; a removal narrows access, so it needs only the
  ownership and the check.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from django.db import transaction
from django.http import HttpResponse
from django.views.decorators.cache import never_cache
from rest_framework.decorators import api_view, authentication_classes, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response

from apps.api.secure_auth import TECH_ROLES, require_customer_role_in
from apps.api.step_up import step_up_refusal
from apps.common.performance.rate_limiting import (
    BurstRateThrottle,
    CustomerRateThrottle,
    CustomerSecretRevealThrottle,
    CustomerSftpAllowlistWriteThrottle,
    PortalHMACBurstThrottle,
    PortalHMACRateThrottle,
)
from apps.customers.models import Customer
from apps.provisioning import sftp_allowlist, sftp_customer
from apps.provisioning.service_models import Service
from apps.provisioning.sftp_allowlist_models import SftpAllowedNetwork
from apps.provisioning.sftp_push import customer_file_access, node_takes_sftp
from apps.provisioning.virtualmin_models import VirtualminAccount
from apps.users import portal_sessions
from apps.users.models import PortalSession, User

logger = logging.getLogger(__name__)

MAX_CLIENT_ADDRESSES = 2
# A view's own throttle_classes replace the defaults: keep the portal-wide ones and add this view's budget.
_DEFAULT_THROTTLES = (PortalHMACRateThrottle, PortalHMACBurstThrottle, CustomerRateThrottle, BurstRateThrottle)


def _response(payload: dict[str, Any], *, status: int = 200) -> Response:
    return Response(payload, status=status, headers={"Cache-Control": "no-store"})


def _not_found() -> Response:
    return _response({"success": False, "error": "Service not found"}, status=404)


def _account(customer: Customer, service_id: int) -> VirtualminAccount | None:
    """The hosting account of a service this customer owns now, or None (answered 404, like a foreign service)."""
    if not Service.objects.filter(customer_id=customer.pk, pk=service_id).exists():
        return None
    return (
        VirtualminAccount.objects.select_related("server", "server__node_deployment")
        .filter(service_id=service_id)
        .first()
    )


def _actor(request: Request) -> User | None:
    actor = getattr(request, "_customer_user", None)
    return actor if isinstance(actor, User) and actor.is_active else None


def _authority_refusal(
    request: Request, customer: Customer, service_id: int, actor: User
) -> Response | HttpResponse | None:
    """Read again once the caller holds the account lock: authentication and the window were read before the wait.

    The service must still be this customer's, the requester still an active owner or technical member, the session
    still live for the person's current credentials, and the confirmed window still open. So a transfer, a demotion,
    an ended session or a password or second factor changed elsewhere, committed meanwhile, wins.
    """
    from apps.users.models import CustomerMembership  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    # First: the session row's lock is a second wait (a confirmation in this session holds it while it checks the
    # password), so the service and the membership are read after both.
    ended = _session_ended(request, actor)
    if not Service.objects.filter(customer_id=customer.pk, pk=service_id).exists():
        return _not_found()
    member = CustomerMembership.objects.filter(
        user_id=actor.pk, user__is_active=True, customer_id=customer.pk, is_active=True, role__in=TECH_ROLES
    )
    if not member.exists():
        return _response({"success": False, "error": "Access denied"}, status=403)
    if ended:
        return portal_sessions.session_refused()
    return step_up_refusal(request, confirmed=True)


def _session_ended(request: Request, actor: User) -> bool:
    """Whether the request's session ended, or no longer matches the person's credentials, while it waited.

    The window check re-reads the session's liveness but not its credentials. The row is locked after the account
    (the confirm page takes it the same way) and joined to nothing, since a waited lock re-reads only the locked
    row. The person is read fresh, not locked: `actor` holds the password and credential version read before the
    wait. A change that commits after this read orders after the action.
    """
    row = getattr(request, "portal_session", None)
    if row is None:
        return False  # the window check refuses a request with no session
    session = PortalSession.objects.select_for_update().filter(pk=row.pk).first()
    person = User.objects.filter(pk=actor.pk).first()
    return session is None or person is None or not portal_sessions.still_live(session, person)


def _lock_account(service_id: int) -> VirtualminAccount | None:
    # No select_related: a locked read must not join rows it does not lock. The server is read after the lock.
    return VirtualminAccount.objects.select_for_update(of=("self",)).filter(service_id=service_id).first()


def _covered(raw: object, account: VirtualminAccount) -> dict[str, bool] | None:
    """Which of the browser's addresses (at most two) a live network covers; None for a malformed list."""
    if raw is None:
        return {}
    if not isinstance(raw, list) or len(raw) > MAX_CLIENT_ADDRESSES:
        return None
    try:
        addresses = [ipaddress.ip_address(item) for item in raw if isinstance(item, str)]
    except ValueError:
        return None
    if len(addresses) != len(raw):
        return None
    from django.utils import timezone  # noqa: PLC0415

    networks = [
        ipaddress.ip_network(row.network)
        for row in SftpAllowedNetwork.objects.filter(account=account, expires_at__gt=timezone.now())
    ]
    return {
        str(address): any(address.version == net.version and address in net for net in networks)
        for address in addresses
    }


@never_cache
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@require_customer_role_in(*TECH_ROLES)
def service_files_api(request: Request, customer: Customer, service_id: int) -> Response:
    account = _account(customer, service_id)
    if account is None:
        return _not_found()
    covered = _covered(request.data.get("client_addresses"), account)
    if covered is None:
        return _response({"success": False, "error": "Invalid client addresses"}, status=400)
    details = sftp_customer.file_access_details(account)
    # Read again after the details: a transfer committed meanwhile must not hand the new owner's networks to this one.
    if account.service_id != service_id or _account(customer, service_id) is None:
        return _not_found()
    if details["access"] != "available":
        # Not eligible now (a move, a hold, no customer SFTP): the reason and the networks, so a removal stays
        # possible, but none of the login facts.
        details = {key: details[key] for key in ("access", "networks", "apply")}
    return _response({"success": True, "data": {"files": {**details, "covered": covered}}})


@never_cache
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
# Above the role check: its wrapper hides this view's throttles otherwise.
@throttle_classes([*_DEFAULT_THROTTLES, CustomerSecretRevealThrottle])
@require_customer_role_in(*TECH_ROLES)
def service_files_password_api(request: Request, customer: Customer, service_id: int) -> Response:  # noqa: PLR0911 -- one per refusal
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)
    from apps.common.encryption import DecryptionError  # noqa: PLC0415
    from apps.provisioning.sftp_push import _identity_for  # noqa: PLC0415 -- the list's own binding rule
    from apps.provisioning.virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    if _account(customer, service_id) is None:
        return _not_found()
    if refusal := step_up_refusal(request, confirmed=True):
        return refusal
    actor = _actor(request)
    if actor is None:
        return _response({"success": False, "error": "Access denied"}, status=403)
    with transaction.atomic():
        account = _lock_account(service_id)  # a transfer holds this lock until it commits
        if account is None:
            return _not_found()
        if refusal := _authority_refusal(request, customer, service_id, actor):
            return refusal
        if not customer_file_access(account).available:
            return _response({"success": False, "error": "unavailable"}, status=409)
        if _identity_for(account, account.server, node_identity(account.server)) is None:
            # Setting up starts with the first allowed address (sftp_push._needs_identity): with none, waiting never helps.
            from django.utils import timezone  # noqa: PLC0415

            if not SftpAllowedNetwork.objects.filter(account=account, expires_at__gt=timezone.now()).exists():
                return _response({"success": False, "error": "allow_address_first"}, status=409)
            return _response({"success": False, "error": "not_ready"}, status=409)
        try:
            password = account.get_password()
        except (DecryptionError, ValueError):
            logger.warning(  # nosemgrep: python-logger-credential-disclosure — logs the domain, never the password
                "⚠️ [SFTP] The stored password of %s cannot be read", account.domain
            )
            password = ""
        if not password:
            return _response({"success": False, "error": "unavailable"}, status=409)
        AuditService.log_simple_event(
            "sftp_password_shown",
            user=actor,
            content_object=account,
            description=f"SFTP password shown for {account.domain}",
            new_values={"service_id": service_id},
            actor_type="user",
        )
    return _response({"success": True, "data": {"password": password}})


def _allowed(account_id: str, entry: SftpAllowedNetwork, actor: User) -> None:
    transaction.on_commit(
        lambda: sftp_customer.notify_address_allowed(
            account_id, entry.network, actor.email, entry.expires_at.date().isoformat()
        ),
        robust=True,
    )


def _entry(entry: SftpAllowedNetwork) -> dict[str, Any]:
    return {
        "id": str(entry.pk),
        "network": entry.network,
        "label": entry.label,
        "expires_at": entry.expires_at.isoformat(),
    }


@never_cache
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@throttle_classes([*_DEFAULT_THROTTLES, CustomerSftpAllowlistWriteThrottle])
@require_customer_role_in(*TECH_ROLES)
def service_files_network_api(  # noqa: PLR0911 -- one per refusal
    request: Request, customer: Customer, service_id: int, operation: str, entry_id: str | None = None
) -> Response:
    account = _account(customer, service_id)
    if account is None:
        return _not_found()
    if refusal := step_up_refusal(request, confirmed=True):
        return refusal
    actor = _actor(request)
    if actor is None:
        return _response({"success": False, "error": "Access denied"}, status=403)
    if operation != "remove" and not node_takes_sftp(account.server):
        return _response({"success": False, "error": "File access isn't available on this server"}, status=409)
    with transaction.atomic():
        if _lock_account(service_id) is None:
            return _not_found()
        if refusal := _authority_refusal(request, customer, service_id, actor):
            return refusal
        if operation == "add":
            label = request.data.get("label", "")
            result = sftp_allowlist.add_network(
                account.pk,
                request.data.get("network"),
                label=label if isinstance(label, str) else "",
                user=actor,
                customer_id=customer.pk,
            )
        elif operation == "extend":
            result = sftp_allowlist.extend_network(account.pk, str(entry_id), user=actor, customer_id=customer.pk)
        else:
            removed = sftp_allowlist.remove_network(account.pk, str(entry_id), user=actor, customer_id=customer.pk)
            if removed.is_err():
                return _response({"success": False, "error": removed.unwrap_err()}, status=409)
            return _response({"success": True, "data": {"removed": removed.unwrap()}})
        if result.is_err():
            return _response({"success": False, "error": result.unwrap_err()}, status=409)
        entry = result.unwrap()
        _allowed(str(account.pk), entry, actor)
    return _response({"success": True, "data": {"network": _entry(entry)}})
