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
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.common.types import Err, Ok, Result, Retriability

from .node_security_profiles import has_tenant_baseline, is_lab_profile
from .tenant_baseline_policy import TENANT_CONTROLS, VERDICTS
from .virtualmin_security import connection_identity, node_identity, selected_profile

if TYPE_CHECKING:
    from uuid import UUID

    from .virtualmin_models import VirtualminAccount, VirtualminServer

logger = logging.getLogger(__name__)

# The node's waits (the usage lock, the tenant lock behind the repair the step itself fired, an idle account) share one
# 300 s deadline; then one account's converge and the SSH around it. Every worker that runs a gated step budgets
# this on top of its own work (virtualmin_tasks, migration_enabled_state, virtualmin_pair_restore).
TENANT_VERIFY_TIMEOUT = 600
# An enable may check twice: a held account is verified while still disabled, and every enable again afterwards.
TENANT_ENABLE_VERIFY_TIMEOUT = 2 * TENANT_VERIFY_TIMEOUT

# The display text of a held account's status message. The hold itself is VirtualminAccount.tenant_hold_reason,
# which no lifecycle writer touches (ADR-0078): only set_tenant_hold sets it, and only a passing receipt clears it.
TENANT_HOLD_PREFIX = "Tenant baseline not verified: "


def tenant_hold_message(refusal: str) -> str:
    return (TENANT_HOLD_PREFIX + refusal)[:255]


def set_tenant_hold(account_id: UUID | str, refusal: str) -> None:
    """Hold an account its node refused: while held it is enabled only after its node verifies it while disabled.

    The hold and its audit event commit together (ADR-0016), judged on the locked row.
    """
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    reason = refusal[:255] or "refused"
    with transaction.atomic():
        account = VirtualminAccount.objects.select_for_update(no_key=True).filter(pk=account_id).first()
        if account is None:
            return
        previous = account.tenant_hold_reason
        # Every refusal is a new revision, even with the same words: a pass taken before it can no longer release it.
        VirtualminAccount.objects.filter(pk=account_id).update(
            tenant_hold_reason=reason, tenant_hold_generation=F("tenant_hold_generation") + 1, updated_at=timezone.now()
        )
        from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

        sftp_account_changed(account)
        if previous == reason:
            return
        AuditService.log_simple_event(
            "tenant_hold_set",
            content_object=account,
            description=f"Tenant baseline hold on {account.domain}",
            old_values={"tenant_hold_reason": previous},
            new_values={"tenant_hold_reason": reason},
            actor_type="system",
        )


def _holds_before(server: VirtualminServer, domain: str) -> dict[Any, int]:
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    return dict(
        VirtualminAccount.objects.filter(domain=domain, server=server).values_list("pk", "tenant_hold_generation")
    )


def _clear_tenant_hold(server: VirtualminServer, domain: str, before: dict[Any, int] | None = None) -> bool:
    """Release the holds a passing check answers for; False if a hold changed while the check ran.

    Only the node that hosts the account releases its hold, and only the hold that was there when the check began: a
    refusal recorded meanwhile is newer evidence than this pass, so it stays and the caller does not enable.
    """
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    settled = True
    for account in VirtualminAccount.objects.filter(domain=domain, server=server).exclude(tenant_hold_reason=""):
        reason, generation = account.tenant_hold_reason, account.tenant_hold_generation
        if before is not None and before.get(account.pk) != generation:
            settled = False
            continue
        with transaction.atomic():
            # The observed reason too: a revision another pass already released is not released (or audited) twice.
            cleared = VirtualminAccount.objects.filter(
                pk=account.pk, server=server, tenant_hold_generation=generation, tenant_hold_reason=reason
            ).update(tenant_hold_reason="", updated_at=timezone.now())
            if cleared:
                from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

                sftp_account_changed(account)
                AuditService.log_simple_event(
                    "tenant_hold_cleared",
                    content_object=account,
                    description=f"Tenant baseline verified on {account.domain} by {server.hostname}",
                    old_values={"tenant_hold_reason": reason},
                    new_values={"tenant_hold_reason": ""},
                    actor_type="system",
                )
            else:
                settled = False
    return settled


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


# A receipt naming another native account than the caller pinned: never this account's verdict.
IDENTITY_MISMATCH = "The tenant receipt names another native account"
# A pinned read-only check that bound to the pinned account and found only drift: what a converge is for.
REPAIRABLE_DRIFT = "The pinned account drifts from the tenant baseline"


def verify_account_tenancy(  # noqa: PLR0911 -- skipped, transport, identity, pin, transient, refusal and verified
    server: VirtualminServer,
    domain: str,
    operation: str,
    *,
    converge: bool = True,
    expect: tuple[str, str] | None = None,
) -> Result[dict[str, Any], str]:
    """Converge and verify one account on its node; Ok only for a receipt bound to this node, domain and operation.

    The node row is read afresh, so a profile or credential changed since the caller loaded it is the one judged, and
    its identity is read again after the call: a credential or endpoint that changed meanwhile voids the receipt.

    expect: the native (domain id, owner) the caller pinned. A receipt that names any other account is refused, so a
    read-only check before a converge proves which account the converge will change.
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
        holds = _holds_before(current, domain)
        owners = _owner_generations(current, domain)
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
    if expect is not None and _names_another_account(receipt, expect):
        return Err(
            _("%(prefix)s: the node answered for %(found)s, not %(expected)s.")
            % {
                "prefix": IDENTITY_MISMATCH,
                "found": f"{receipt.get('domain_id')!s}/{receipt.get('owner')!s}",
                "expected": f"{expect[0]}/{expect[1]}",
            },
            retriability=Retriability.NOT_RETRIABLE,
        )
    if refusal := receipt_refusal(receipt, identity=identity, domain=domain, operation=operation, profile=profile):
        if (
            expect is not None
            and not converge
            and _repairable_drift(receipt, expect, identity, domain, operation, profile)
        ):
            # Bound, well formed, the pinned account, the node's baseline whole, and drift with no error: the one
            # read-only answer that lets a caller converge. Every other refusal keeps its own class.
            # Not translated: a caller matches this verdict, and a translation must never change what it decides.
            return Err(
                f"{REPAIRABLE_DRIFT}: {', '.join(receipt['drift'])[:200]}", retriability=Retriability.NOT_RETRIABLE
            )
        # Only an answer that binds, with the node's baseline whole and no drift, can be "not judged yet": a busy
        # account never hides a broken baseline, another node's receipt or drift the node did see.
        binds = not _binding_refusal(receipt, identity=identity, domain=domain, operation=operation, profile=profile)
        if binds and not receipt["drift"] and is_transient_receipt(receipt):
            # The node could not judge the account yet (a lock, a native operation or a component fence changing):
            # not a refusal. The caller retries; nothing is held against the account for it.
            return Err(
                _("The node could not check the account yet: %(detail)s") % {"detail": receipt["error"][:200]},
                retriability=Retriability.RETRIABLE,
            )
        return Err(refusal, retriability=Retriability.NOT_RETRIABLE)
    # A passing receipt from this node is the only thing that releases a tenant hold, and only the one it answers for.
    # The native owner it reports is recorded in the same transaction: the SFTP allowlist binds to nothing else.
    with transaction.atomic():
        if not _clear_tenant_hold(current, domain, holds):
            return Err(
                _("The account's tenant hold changed while it was being checked; it is checked again."),
                retriability=Retriability.RETRIABLE,
            )
        record_sftp_identity(current, receipt, owners)
    return Ok(receipt)


def _owner_generations(server: VirtualminServer, domain: str) -> dict[Any, int]:
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    return dict(
        VirtualminAccount.objects.filter(domain=domain, server=server).values_list("pk", "sftp_identity_generation")
    )


def record_sftp_identity(server: VirtualminServer, receipt: dict[str, Any], owners: dict[Any, int]) -> None:
    """Bind the account to the native owner this node's passing receipt names (#787, ADR-0073).

    It is bound to the machine (node_identity), not to the connection identity the receipt was checked against: a
    Platform-side change such as the egress networks or a credential rotation changes no owner on the machine.

    Only accounts whose owner generation is the one read before the check: a restore, move or newer check since
    then has newer evidence, and this receipt is not recorded over it.
    """
    from django.db.models import Q  # noqa: PLC0415

    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    native = {
        "server_id": str(server.pk),
        "node_identity": node_identity(server),
        "domain_id": str(receipt["domain_id"]),
        "user": str(receipt["owner"]),
        "uid": int(receipt["uid"]),
        "home": str(receipt["home"]),
    }
    current = Q()
    for pk, generation in owners.items():
        current |= Q(pk=pk, sftp_identity_generation=generation)
    if not owners:
        return
    # Every accepted pass advances the generation, a confirmation of the same owner included: an older check that saw
    # something else can then never record over it. The accounts are locked first, as the account mutex every writer
    # takes, so a check never waits on a restore or a create holding the account with a bare UPDATE outside that order.
    locked = list(
        VirtualminAccount.objects.select_for_update(no_key=True)
        .filter(current, server=server)
        .values_list("pk", flat=True)
    )
    if not locked:
        return
    accepted = VirtualminAccount.objects.filter(pk__in=locked)
    newly_bound = accepted.exclude(sftp_native_identity=native).exists()
    accepted.update(
        sftp_native_identity=native,
        sftp_identity_generation=F("sftp_identity_generation") + 1,
        updated_at=timezone.now(),
    )
    if newly_bound:
        # A move's target, a restore or a re-create is now bound here: its node gets the account's grants (D9: a
        # failed push never blocks serving; the list stays without it and the reconcile retries).
        from .sftp_push import sftp_access_changed  # noqa: PLC0415 -- app cycle

        sftp_access_changed(server.pk, revoke=False)


# The node's own words for a state that passes: it waited out its bound for a lock, an idle account, or a component
# fence being changed. Matched on the receipt's error, which the node program writes (praho-tenant-policy.pl).
_TRANSIENT_ERRORS = (
    "Lock busy: ",
    "Busy: a native operation",
    "Held by a component move: a component fence is being changed",
)


def _names_another_account(receipt: object, expect: tuple[str, str]) -> bool:
    """A receipt that names an account (any verified one does) must name the pinned one.

    A busy or unknown-account answer names none (empty id); it is judged by the ordinary refusal rules instead. A busy
    answer whose record could not be re-read names the account by id alone, with no owner: only that id is compared.
    """
    if not isinstance(receipt, dict) or not _well_formed(receipt):
        return False
    named = receipt["verified"] is True or receipt["domain_id"] != ""
    if named and receipt["owner"] == "" and is_transient_receipt(receipt):
        return bool(receipt["domain_id"] != expect[0])
    return named and (receipt["domain_id"], receipt["owner"]) != expect


_UNREPAIRABLE_DRIFT = frozenset({"htaccess_content"})
# The verify receipt schema from which restored .htaccess content is reported apart, as htaccess_content.
_CONTENT_DRIFT_SCHEMA = 2


def _repairable_drift(  # noqa: PLR0913 -- the receipt and every value it must bind to
    receipt: dict[str, Any], expect: tuple[str, str], identity: str, domain: str, operation: str, profile: str
) -> bool:
    if _binding_refusal(receipt, identity=identity, domain=domain, operation=operation, profile=profile):
        return False
    return bool(
        receipt["verified"] is False
        and receipt["drift"]
        # Each drift entry names a control, as the node writes them ("shell", "php_pool"; a site may prefix its id).
        and all(re.fullmatch(r"(?:[0-9]{1,20}:)?[a-z_]{1,40}", entry) for entry in receipt["drift"])
        # Restored .htaccess content that asks for more than the baseline: every converge refuses it, after other writes.
        and not any(entry.rpartition(":")[2] in _UNREPAIRABLE_DRIFT for entry in receipt["drift"])
        # A program before schema 2 reports restored .htaccess content as "htaccess" too, so from it that name is
        # never repairable (ADR-0078 section 5).
        and not (
            receipt["schema"] < _CONTENT_DRIFT_SCHEMA
            and any(entry.rpartition(":")[2] == "htaccess" for entry in receipt["drift"])
        )
        and receipt["home"].startswith("/")
        and receipt["error"] == ""
        and (receipt["domain_id"], receipt["owner"]) == expect
        and re.fullmatch(r"[0-9]{1,20}", receipt["domain_id"])
        and receipt["domain_id"] in receipt["sites"]
        and receipt["uid"] > 0
        and receipt["gid"] > 0
    )


def is_transient_receipt(receipt: dict[str, Any]) -> bool:
    error = receipt.get("error")
    return receipt.get("verified") is False and type(error) is str and error.startswith(_TRANSIENT_ERRORS)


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
        and receipt["schema"] in (1, _CONTENT_DRIFT_SCHEMA)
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


def receipt_refusal(receipt: dict[str, Any], *, identity: str, domain: str, operation: str, profile: str) -> str | None:
    """Why this receipt does not verify this account for this operation on this node, if it does not."""
    if refusal := _binding_refusal(receipt, identity=identity, domain=domain, operation=operation, profile=profile):
        return refusal
    return _account_refusal(receipt)


def _binding_refusal(
    receipt: dict[str, Any], *, identity: str, domain: str, operation: str, profile: str
) -> str | None:
    """Whether the receipt is this node's answer for this account and operation, with its baseline whole."""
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
    return None


def _account_refusal(receipt: dict[str, Any]) -> str | None:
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
