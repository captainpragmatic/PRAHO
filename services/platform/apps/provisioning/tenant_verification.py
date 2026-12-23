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

from .node_security_profiles import has_tenant_baseline, is_lab_profile
from .tenant_baseline_policy import TENANT_CONTROLS, VERDICTS
from .virtualmin_security import connection_identity, selected_profile

if TYPE_CHECKING:
    from .virtualmin_models import VirtualminAccount, VirtualminServer

logger = logging.getLogger(__name__)

# The node's wait for the tenant lock behind the repair the step itself fired (300 s), its wait for an idle account
# (180 s, tenant_wait_idle), one account's converge and the SSH around it. Every worker that runs a gated step budgets
# this on top of its own work (virtualmin_tasks, migration_enabled_state, virtualmin_pair_restore).
TENANT_VERIFY_TIMEOUT = 600

# The status_message of an account held suspended because its node refused it (ADR-0078). Its domain is disabled, and
# an enable is allowed only once the node verifies it while still disabled (and again after the enable).
TENANT_HOLD_PREFIX = "Tenant baseline not verified: "


def tenant_hold_message(refusal: str) -> str:
    return (TENANT_HOLD_PREFIX + refusal)[:255]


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
        "node",
    }
)


def verify_account_tenancy(  # noqa: PLR0911 -- skipped, transport, identity, transient, refusal and verified
    server: VirtualminServer, domain: str, operation: str, *, converge: bool = True
) -> Result[dict[str, Any], str]:
    """Converge and verify one account on its node; Ok only for a receipt bound to this node, domain and operation.

    The node row is read afresh, so a profile or credential changed since the caller loaded it is the one judged, and
    its identity is read again after the call: a credential or endpoint that changed meanwhile voids the receipt.
    """
    from .hosting_node_transport import run_tenant_verification  # noqa: PLC0415 -- transport boundary
    from .virtualmin_models import VirtualminServer as ServerRow  # noqa: PLC0415 -- app cycle

    try:
        current = ServerRow.objects.select_related("node_deployment").get(pk=server.pk)
        profile = selected_profile(current)
        if not has_tenant_baseline(profile):
            # A node on an earlier profile carries no tenant program; its admission says what it guarantees.
            return Ok({"verified": True, "skipped": "profile"})
        identity = connection_identity(current)
        request = {"domain": domain, "operation": operation, "identity": identity}
        # converge=False judges without writing or locking (a sealed component target); the receipt is the same.
        receipt = (
            run_tenant_verification(current, request)
            if converge
            else run_tenant_verification(current, request, converge=False)
        )
        after = connection_identity(ServerRow.objects.select_related("node_deployment").get(pk=server.pk))
    except ValidationError as error:
        # Unreadable identity inputs, a timeout, an unreachable node or a transport refusal: never verified.
        return Err(
            _("Tenant baseline verification did not complete: %(error)s") % {"error": "; ".join(error.messages)},
            retriability=Retriability.UNKNOWN,
        )
    except Exception:  # any other fault is equally "not verified"
        logger.exception("🔥 [Tenancy] Verification of %s on %s raised", domain, server.hostname)
        return Err(_("Tenant baseline verification did not complete."), retriability=Retriability.UNKNOWN)
    if after != identity:
        return Err(
            _("The tenant verification receipt belongs to another node or credential."),
            retriability=Retriability.UNKNOWN,
        )
    if refusal := receipt_refusal(receipt, identity=identity, domain=domain, operation=operation, profile=profile):
        if is_transient_receipt(receipt):
            # The node could not judge the account yet (a lock, a native operation or a component fence changing):
            # not a refusal. The caller retries; nothing is held against the account for it.
            return Err(
                _("The node could not check the account yet: %(detail)s") % {"detail": receipt["error"][:200]},
                retriability=Retriability.RETRIABLE,
            )
        return Err(refusal, retriability=Retriability.NOT_RETRIABLE)
    return Ok(receipt)


# The node's own words for a state that passes: it waited out its bound for a lock, an idle account, or a component
# fence being changed. Matched on the receipt's error, which the node program writes (praho-tenant-policy.pl).
_TRANSIENT_ERRORS = (
    "Lock busy: ",
    "Busy: a native operation",
    "Held by a component move: a component fence is being changed",
)


def is_transient_receipt(receipt: dict[str, Any]) -> bool:
    error = receipt.get("error")
    return receipt.get("verified") is not True and type(error) is str and error.startswith(_TRANSIENT_ERRORS)


def restore_operation(account: VirtualminAccount, server: VirtualminServer) -> str:
    """A restore's verify operation: unique to this account, node and moment, in the node program's alphabet."""
    from django.utils import timezone  # noqa: PLC0415 -- keep the module import-light

    seed = f"{account.pk}:{server.pk}:{timezone.now().isoformat()}"
    return "restore-" + hashlib.sha256(seed.encode()).hexdigest()[:40]


def _well_formed(receipt: object) -> bool:
    """The node program's exact receipt shape and JSON types; anything else is never interpreted."""
    if not isinstance(receipt, dict) or set(receipt) != RECEIPT_KEYS:
        return False
    strings = ("identity", "operation", "domain", "domain_id", "owner", "home", "error")
    return bool(
        type(receipt["schema"]) is int
        and receipt["schema"] == 1
        and all(type(receipt[key]) is str for key in strings)
        and type(receipt["uid"]) is int
        and type(receipt["gid"]) is int
        and type(receipt["verified"]) is bool
        and isinstance(receipt["sites"], list)
        and all(type(site) is str for site in receipt["sites"])
        and isinstance(receipt["drift"], list)
        and all(type(entry) is str for entry in receipt["drift"])
        and isinstance(receipt["node"], dict)
        and set(receipt["node"]) == TENANT_CONTROLS
        and all(type(verdict) is str and verdict in VERDICTS for verdict in receipt["node"].values())
    )


def receipt_refusal(  # noqa: PLR0911 -- one refusal per way a receipt can fail to bind
    receipt: dict[str, Any], *, identity: str, domain: str, operation: str, profile: str
) -> str | None:
    """Why this receipt does not verify this account for this operation on this node, if it does not."""
    if not _well_formed(receipt):
        return _("The node returned an unsupported tenant verification receipt.")
    if receipt["identity"] != identity:
        return _("The tenant verification receipt belongs to another node or credential.")
    if receipt["domain"] != domain:
        return _("The tenant verification receipt belongs to another account.")
    if receipt["operation"] != operation:
        return _("The tenant verification receipt belongs to another operation.")
    # Between inspections the node's own baseline can break (a stopped repair path, a re-enabled CGI module); the
    # account then waits, whatever its own state. Only the lab profile may skip the kernel tier.
    broken = [
        f"{name}: {verdict}"
        for name, verdict in sorted(receipt["node"].items())
        if verdict != "pass" and not (name == "kernel" and verdict == "skipped" and is_lab_profile(profile))
    ]
    if broken:
        return _("The node's tenant isolation baseline no longer holds: %(detail)s") % {"detail": ", ".join(broken)}
    if receipt["verified"] is not True:
        detail = (receipt["error"] or ", ".join(receipt["drift"]))[:200]
        return _("The account did not converge to the tenant baseline: %(detail)s") % {"detail": detail}
    if (
        not re.fullmatch(r"[0-9]{1,20}", receipt["domain_id"])
        or receipt["drift"]
        or receipt["error"]
        or receipt["uid"] <= 0
        or receipt["gid"] <= 0
        or not receipt["owner"]
        or not receipt["home"]
        or receipt["domain_id"] not in receipt["sites"]
    ):
        return _("The node returned an unsupported tenant verification receipt.")
    return None
