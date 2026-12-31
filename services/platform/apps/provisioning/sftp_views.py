"""Staff view of an account's customer SFTP allowlist (#787, plan 3.8).

GET shows the account's networks with their expiry, what its node last applied, and any failure: a push error,
or a revocation the node has not acknowledged within 5 minutes. POST removes one network (audited, then pushed).
Node addresses are never shown.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, cast

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from apps.common.decorators import staff_required_strict

from .sftp_allowlist import remove_network
from .sftp_allowlist_models import SftpAllowedNetwork, SftpNodeState
from .sftp_push import node_takes_sftp
from .sftp_transfer import revoke_for_transfer, transfer_marker_current
from .virtualmin_models import VirtualminAccount

if TYPE_CHECKING:
    from apps.users.models import User

REVOKE_DEADLINE = timedelta(minutes=5)


@staff_required_strict
@require_GET
def sftp_access(request: HttpRequest, account_id: str) -> HttpResponse:
    account = get_object_or_404(VirtualminAccount.objects.select_related("server"), pk=account_id)
    now = timezone.now()
    state = SftpNodeState.objects.filter(server=account.server).first()
    revoke_overdue = bool(
        state is not None
        and state.revoke_requested_at is not None
        and state.acked_revision < state.desired_revision
        and state.revoke_requested_at <= now - REVOKE_DEADLINE
    )
    context = {
        "account": account,
        "entries": SftpAllowedNetwork.objects.filter(account=account).order_by("network"),
        "node_has_sftp": node_takes_sftp(account.server),
        "state": state,
        "revoke_overdue": revoke_overdue,
        "omitted_reason": (state.applied_omitted or {}).get(account.virtualmin_username, "") if state else "",
        "now": now,
        # Plan D-6: an ownership transfer needs a current marker on a node with customer SFTP.
        "revoked_for_transfer": node_takes_sftp(account.server) and transfer_marker_current(account),
    }
    return render(request, "provisioning/sftp_access.html", context)


@staff_required_strict
@require_POST
def sftp_access_remove(request: HttpRequest, account_id: str, entry_id: str) -> HttpResponse:
    result = remove_network(account_id, entry_id, user=cast("User", request.user))  # staff_required_strict: signed in
    if result.is_ok():
        account = VirtualminAccount.objects.select_related("server").filter(pk=account_id).first()
        if account is not None and not node_takes_sftp(account.server):
            text = _("%(network)s removed. This node has no customer SFTP, so nothing changes on it.")
        else:
            text = _("%(network)s removed. The node is being updated; this page shows when it confirms.")
        messages.success(request, text % {"network": result.unwrap()})
    else:
        messages.error(request, result.unwrap_err())
    return redirect("provisioning:sftp_access", account_id=account_id)


@staff_required_strict
@require_POST
def sftp_access_revoke_for_transfer(request: HttpRequest, account_id: str) -> HttpResponse:
    """Confirm on the node that the account is off its SFTP list with its sessions ended, so it may change owner."""
    result = revoke_for_transfer(account_id, user=cast("User", request.user))  # staff_required_strict: signed in
    if result.is_ok():
        messages.success(
            request, _("File access is revoked for transfer. The service can now move to another customer.")
        )
    else:
        messages.error(request, result.unwrap_err())
    return redirect("provisioning:sftp_access", account_id=account_id)
