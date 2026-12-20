"""The tenant baseline's lifecycle gate: an account becomes active only once its node shows it converged (ADR-0078).

After a PRAHO step makes an account serve (create, adoption, restore, migration import, enable, recovery), Platform
asks the node to converge that one account and report. The receipt is accepted only when it names this node's
current connection identity, this account's domain and this operation, and says verified. A timeout, a transport
error or any other receipt is never verification: the caller leaves the job in attention and the account inactive.
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ValidationError
from django.utils.translation import gettext as _

from apps.common.types import Err, Ok, Result, Retriability

from .node_security_profiles import has_tenant_baseline
from .virtualmin_security import connection_identity, selected_profile

if TYPE_CHECKING:
    from .virtualmin_models import VirtualminAccount, VirtualminServer

logger = logging.getLogger(__name__)

RECEIPT_KEYS = frozenset(
    {
        "schema",
        "identity",
        "operation",
        "domain",
        "domain_id",
        "owner",
        "uid",
        "gid",
        "home",
        "sites",
        "drift",
        "error",
        "verified",
    }
)


def verify_account_tenancy(server: VirtualminServer, domain: str, operation: str) -> Result[dict[str, Any], str]:
    """Converge and verify one account on its node; Ok only for a receipt bound to this node, domain and operation."""
    from .hosting_node_transport import run_tenant_verification  # noqa: PLC0415 -- transport boundary

    try:
        profile = selected_profile(server)
    except ValidationError as error:
        return Err(str(error), retriability=Retriability.NOT_RETRIABLE)
    if not has_tenant_baseline(profile):
        # A node on an earlier profile carries no tenant program; its admission says what it guarantees.
        return Ok({"verified": True, "skipped": "profile"})
    identity = connection_identity(server)
    request = {"domain": domain, "operation": operation, "identity": identity}
    try:
        receipt = run_tenant_verification(server, request)
    except ValidationError as error:
        # Timed out, unreachable, refused by the transport or unreadable: unknown, so never verified.
        return Err(
            _("Tenant baseline verification did not complete: %(error)s") % {"error": "; ".join(error.messages)},
            retriability=Retriability.UNKNOWN,
        )
    except Exception:  # any other transport fault is equally "not verified"
        logger.exception("🔥 [Tenancy] Verification of %s on %s raised", domain, server.hostname)
        return Err(_("Tenant baseline verification did not complete."), retriability=Retriability.UNKNOWN)
    if refusal := receipt_refusal(receipt, identity=identity, domain=domain, operation=operation):
        return Err(refusal, retriability=Retriability.NOT_RETRIABLE)
    return Ok(receipt)


def restore_operation(account: VirtualminAccount, server: VirtualminServer) -> str:
    """A restore's verify operation: unique to this account, node and moment, in the node program's alphabet."""
    from django.utils import timezone  # noqa: PLC0415 -- keep the module import-light

    seed = f"{account.pk}:{server.pk}:{timezone.now().isoformat()}"
    return "restore-" + hashlib.sha256(seed.encode()).hexdigest()[:40]


def receipt_refusal(  # noqa: PLR0911 -- one refusal per way a receipt can fail to bind
    receipt: dict[str, Any], *, identity: str, domain: str, operation: str
) -> str | None:
    """Why this receipt does not verify this account for this operation on this node, if it does not."""
    if set(receipt) != RECEIPT_KEYS or receipt["schema"] != 1:
        return _("The node returned an unsupported tenant verification receipt.")
    if receipt["identity"] != identity:
        return _("The tenant verification receipt belongs to another node or credential.")
    if receipt["domain"] != domain:
        return _("The tenant verification receipt belongs to another account.")
    if receipt["operation"] != operation:
        return _("The tenant verification receipt belongs to another operation.")
    if receipt["verified"] is not True:
        detail = str(receipt["error"] or ", ".join(map(str, receipt["drift"] or [])))[:200]
        return _("The account did not converge to the tenant baseline: %(detail)s") % {"detail": detail}
    if not re.fullmatch(r"[0-9]{1,20}", str(receipt["domain_id"])) or receipt["drift"] or receipt["error"]:
        return _("The node returned an unsupported tenant verification receipt.")
    return None
