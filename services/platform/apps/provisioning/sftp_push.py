"""Who may reach each node's customer SFTP listener, and pushing that full list to the node (#787, ADR-0073).

`sftp_access_for(server)` is the one access rule (plan D3). An account is pushed to its node only when all of these
hold: it lives there, is active, its hosting policy is enabled (ADR-0051), it carries no tenant or restore hold, no
restore job is running on it, and no migration away from the node has begun quiescing without committing. A
committed migration target also needs its recorded activation on this node. The account must have a native owner
recorded from a passing tenant check on this very machine (`virtualmin_security.node_identity`), and at least one
unexpired network.

`push_node(server)` sends that list under a fresh generation, allocated under the node's `SftpNodeState` lock in
the transaction that reads it. The allocator never decreases: a node ahead of Platform (after a database
restore) reports its applied generation, and the push is rebuilt once above it. A receipt settles the node's
state only when it answers the generation currently in flight. `sftp_access_changed` records, in the caller's
transaction, that a node's list must be pushed again; the 5-minute `reconcile` pushes every node whose wish is
unacknowledged, whose list changed, whose retry is due, or whose last confirmed push is over an hour old.
"""

from __future__ import annotations

import hashlib
import json
import logging
import random
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone

from apps.common.types import Err, Ok, Result

from .node_security_profiles import has_customer_sftp
from .sftp_allowlist_models import SftpAllowedNetwork, SftpNodeState

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from uuid import UUID

    from django.db.models import QuerySet

    from .virtualmin_models import VirtualminAccount, VirtualminServer

logger = logging.getLogger(__name__)

RESULT_PREFIX = "SFTP_ALLOW_RESULT"
PUSH_DEADLINE_SECONDS = 30.0
RETRY_AFTER = timedelta(minutes=5)
# One queued push per node: the next build takes the latest wish, so wishes made meanwhile ride on it. A queued push
# that never ran (a lost task) is given up after this long; the 5-minute reconcile pushes the node meanwhile.
QUEUED_PUSH_EXPIRES = timedelta(minutes=5)
CONFIRM_EVERY = timedelta(hours=1)
PUSH_TASK = "apps.provisioning.sftp_push.push_node_task"
BIND_TASK = "apps.provisioning.sftp_push.bind_identity_task"
BINDS_PER_PASS = 20
# The listener is on (the migration fence guards it): a push counts only while it is active; stopped or disabled fails.
ACCEPTED_LISTENER = frozenset({"active"})
# A fence holds when the listener reloaded the new list (active) or this apply confirmed the stop (drift). "disabled" is
# neither: the helper writes the include without stopping or reloading sshd, so a running daemon may still serve the
# previous list. "stopped" comes only from a replay of the node's current generation, read from `systemctl is-active`,
# where a failed query also reads as stopped; the next fence, at a higher generation, gets a fresh answer.
FENCE_LISTENER = frozenset({"active", "drift"})
# A migration away from the node excludes the account from `quiescing` on, until it commits or ends.
_TERMINAL_MIGRATION = ("completed", "failed", "rolled_back")
_BEFORE_FENCE = ("pending", "lowering_ttl")
_ACTIVE_JOB = ("pending", "running", "attention")
# The helper's request bounds (praho-sftp-allow USER, DOMAIN_ID, MIN_UID, MAX_UID, home == /home/<user>).
_WIRE_USER = re.compile(r"[a-z0-9_][a-z0-9_-]{0,31}")
_WIRE_DOMAIN_ID = re.compile(r"[0-9]{1,30}")
_MIN_UID = 1000
_MAX_UID = 2**31


def node_takes_sftp(server: VirtualminServer) -> bool:
    return has_customer_sftp(server.security_policy_version)


def _helper_digest(generation: int, accounts: list[dict[str, Any]]) -> str:
    """The helper's own request digest (praho-sftp-allow `digest`)."""
    canonical = json.dumps({"generation": generation, "accounts": accounts}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def list_digest(accounts: list[dict[str, Any]]) -> str:
    """What Platform wants on the node, independent of the generation that carries it."""
    return hashlib.sha256(json.dumps(accounts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _identity_for(account: VirtualminAccount, server: VirtualminServer, node: str) -> dict[str, Any] | None:
    """The recorded native owner, if it was recorded on this very machine (virtualmin_security.node_identity)."""
    native = account.sftp_native_identity
    if (
        not isinstance(native, dict)
        or native.get("server_id") != str(server.pk)
        or native.get("node_identity") != node
        or native.get("user") != account.virtualmin_username
        or type(native.get("uid")) is not int
        or not isinstance(native.get("domain_id"), str)
        or not isinstance(native.get("home"), str)
    ):
        return None
    if (
        not _WIRE_USER.fullmatch(native["user"])
        or not _WIRE_DOMAIN_ID.fullmatch(native["domain_id"])
        or not _MIN_UID <= native["uid"] <= _MAX_UID
        or native["home"] != f"/home/{native['user']}"
    ):
        # Outside what the helper accepts on the wire: one such owner would refuse the whole list, revokes included.
        logger.warning("⚠️ [SFTP] %s has a native owner the helper cannot take; left off the list", account.domain)
        return None
    return {"domain_id": native["domain_id"], "user": native["user"], "uid": native["uid"], "home": native["home"]}


def _excluded_accounts(server: VirtualminServer, account_ids: Iterable[Any] | None = None) -> set[Any]:
    """Accounts a running restore or an unfinished migration keeps off this node's list (only these, if given)."""
    from .virtualmin_migration_models import VirtualminMigration  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminProvisioningJob  # noqa: PLC0415 -- app cycle

    restoring = VirtualminProvisioningJob.objects.filter(
        server=server, operation="restore_domain", status__in=_ACTIVE_JOB, account__isnull=False
    )
    leaving = VirtualminMigration.objects.filter(source_server=server, cutover_committed_at__isnull=True).exclude(
        status__in=(*_TERMINAL_MIGRATION, *_BEFORE_FENCE)
    )
    if account_ids is not None:
        wanted = list(account_ids)
        restoring = restoring.filter(account_id__in=wanted)
        leaving = leaving.filter(account_id__in=wanted)
    return set(restoring.values_list("account_id", flat=True)) | set(leaving.values_list("account_id", flat=True))


def _activation_proved(barrier: object, server: VirtualminServer) -> bool:
    proof = (barrier if isinstance(barrier, dict) else {}).get("target_activation") or {}
    return isinstance(proof, dict) and proof.get("complete") is True and proof.get("server_id") == str(server.pk)


def _unactivated(server: VirtualminServer, account_ids: Iterable[Any] | None = None) -> set[Any]:
    """Accounts whose committed component move to this node has no recorded activation here (plan D3, v5 #6), read
    in one query for the whole node.

    Other contracts verify tenancy on the target before activating, and that verification is what records the
    native owner this list binds to.
    """
    from .virtualmin_migration_models import VirtualminMigration  # noqa: PLC0415 -- app cycle

    moves = VirtualminMigration.objects.filter(
        target_server=server,
        cutover_committed_at__isnull=False,
        contract=VirtualminMigration.Contract.IMPORTED_WEB,
    ).exclude(status__in=_TERMINAL_MIGRATION)
    if account_ids is not None:
        moves = moves.filter(account_id__in=list(account_ids))
    return {
        account_id
        for account_id, barrier in moves.values_list("account_id", "barrier_state")
        if not _activation_proved(barrier, server)
    }


def _activated_here(account: VirtualminAccount, server: VirtualminServer) -> bool:
    return account.pk not in _unactivated(server, [account.pk])


@dataclass(frozen=True)
class FileAccess:
    """Whether one account may be on its node's list (plan D-3), and the reason code when it may not."""

    available: bool
    reason: str = ""  # unsupported, inactive, held, moving, disabled


def customer_file_access(account: VirtualminAccount) -> FileAccess:
    """`_listable`'s rule for one account, read without node-wide queries: what the customer's File access shows.

    A recorded native owner is not part of it: binding follows the first live network, so an eligible account
    can add its first address and the bind is enqueued then.
    """
    from .migration_enabled_state import current_policy  # noqa: PLC0415 -- app cycle

    server = account.server
    if not node_takes_sftp(server):
        return FileAccess(False, "unsupported")
    if account.status != "active":
        return FileAccess(False, "inactive")
    if account.tenant_hold_reason or account.restore_hold:
        return FileAccess(False, "held")
    if account.pk in _excluded_accounts(server, [account.pk]) or not _activated_here(account, server):
        return FileAccess(False, "moving")
    if not current_policy(account).enabled:
        return FileAccess(False, "disabled")
    return FileAccess(True)


def _listable(server: VirtualminServer, accounts: QuerySet[VirtualminAccount]) -> QuerySet[VirtualminAccount]:
    """The access rule's account conditions for one node as one query, however many accounts it holds: active,
    unheld, enabled (ADR-0051), not kept off by a restore or a move away, and activated here if it moved in."""
    from .migration_enabled_state import enabled_accounts  # noqa: PLC0415 -- app cycle

    held_off = _excluded_accounts(server) | _unactivated(server)
    return enabled_accounts(
        accounts.filter(server=server, status="active", tenant_hold_reason="", restore_hold="")
    ).exclude(pk__in=held_off)


def network_wire(row: SftpAllowedNetwork) -> dict[str, Any]:
    """One network as the helper takes it."""
    return {"cidr": row.network, "expires_at": int(row.expires_at.timestamp())}


def wanted_entry(account: VirtualminAccount, *, now: datetime | None = None) -> dict[str, Any] | None:
    """The wire entry the node's list would carry for this one account now, or None when it would carry none."""
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    server = account.server
    if not customer_file_access(account).available:
        return None
    identity = _identity_for(account, server, node_identity(server))
    rows = SftpAllowedNetwork.objects.filter(account=account, expires_at__gt=now or timezone.now()).order_by("network")
    networks = [network_wire(row) for row in rows]
    return {**identity, "networks": networks} if identity is not None and networks else None


def entry_digest(entry: dict[str, Any]) -> str:
    """The digest of one complete wire entry, exactly as sent: user, uid, home, domain_id and networks (#787)."""
    return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _access_with_owners(
    server: VirtualminServer, *, now: datetime | None = None, without: frozenset[Any] = frozenset()
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """The node's list, and which account each entry is (by user), so an acknowledgement can be read per account."""
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    if not node_takes_sftp(server):
        return [], {}
    moment = now or timezone.now()
    node = node_identity(server)
    networks: dict[Any, list[dict[str, Any]]] = {}
    for row in SftpAllowedNetwork.objects.filter(account__server=server, expires_at__gt=moment).order_by("network"):
        networks.setdefault(row.account_id, []).append(network_wire(row))
    accounts = _listable(server, VirtualminAccount.objects.filter(pk__in=list(networks))).exclude(pk__in=set(without))
    payload = []
    owners: dict[str, str] = {}
    for account in accounts:
        identity = _identity_for(account, server, node)
        if identity is not None:
            payload.append({**identity, "networks": networks[account.pk]})
            owners[identity["user"]] = str(account.pk)
    return sorted(payload, key=lambda entry: entry["user"]), owners


def sftp_access_for(
    server: VirtualminServer, *, now: datetime | None = None, without: frozenset[Any] = frozenset()
) -> list[dict[str, Any]]:
    """The full list for one node, as the helper takes it: one entry per account, sorted by user."""
    return _access_with_owners(server, now=now, without=without)[0]


@dataclass(frozen=True)
class PushPlan:
    generation: int
    accounts: list[dict[str, Any]]
    revision: int
    server: VirtualminServer
    # Which account each entry is, by user; and the machine the plan was built for (#787).
    owners: dict[str, str] = field(default_factory=dict)
    node_identity: str = ""


def _locked_state(server: VirtualminServer) -> SftpNodeState:
    SftpNodeState.objects.get_or_create(server=server)
    return SftpNodeState.objects.select_for_update().get(server=server)


def build_push(server: VirtualminServer, *, above: int = 0, without: frozenset[Any] = frozenset()) -> PushPlan:
    """Lock the node's state first, then read the list and allocate its generation in the same transaction."""
    from .virtualmin_models import VirtualminServer as ServerRow  # noqa: PLC0415 -- app cycle

    with transaction.atomic():
        state = _locked_state(server)
        # Read the node afresh under the lock: the list and the transport bind to its current identity, not to
        # whatever the caller loaded before waiting.
        current = ServerRow.objects.select_related("node_deployment").get(pk=server.pk)
        accounts, owners = _access_with_owners(current, without=without)
        state.generation = max(state.generation, above) + 1
        state.in_flight_generation = state.generation
        state.push_requested_at = None  # this build takes the queued push: a later wish queues another
        state.save(update_fields=["generation", "in_flight_generation", "push_requested_at", "updated_at"])
        from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

        node = node_identity(current) if node_takes_sftp(current) else ""
        return PushPlan(state.generation, accounts, state.desired_revision, current, owners, node)


def _audit_failure(server: VirtualminServer, error: str) -> None:
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    AuditService.log_simple_event(
        "sftp_push_failed",
        content_object=server,
        description=f"SFTP allowlist push to {server.hostname} failed",
        new_values={"error": error[:255]},
        actor_type="system",
    )
    logger.warning("⚠️ [SFTP] Push to %s failed: %s", server.hostname, error)


def _record_failure(
    server: VirtualminServer, error: str, generation: int | None = None, accounts: list[dict[str, Any]] | None = None
) -> None:
    """Audit every failure; mark the node failed only if no newer push has settled since this one was built."""
    with transaction.atomic():
        state = _locked_state(server)
        if generation is None or generation > state.applied_generation:
            state.last_error = error[:255]
            state.next_retry_at = timezone.now() + RETRY_AFTER
            state.failed_digest = list_digest(accounts) if accounts is not None else ""
            state.save(update_fields=["last_error", "next_retry_at", "failed_digest", "updated_at"])
        _audit_failure(server, error)


def _omissions(receipt: dict[str, Any]) -> dict[str, str]:
    """The receipt's omitted accounts as username -> reason code, keeping only well-formed short strings."""
    found: dict[str, str] = {}
    for row in receipt.get("omitted") or []:
        if isinstance(row, dict) and isinstance(row.get("user"), str) and isinstance(row.get("reason"), str):
            found[row["user"][:32]] = row["reason"][:64]
    return found


def _settle(
    server: VirtualminServer, plan: PushPlan, omitted: dict[str, str] | None = None, listener_error: str = ""
) -> bool:
    """Record the receipt only if it answers the generation still in flight; an older one changes nothing.

    A node that applied the list but whose listener does not serve keeps that as its error and its retry, set under
    the same lock, so a late receipt never overwrites a newer push's state.
    """
    with transaction.atomic():
        state = _locked_state(server)
        if state.in_flight_generation != plan.generation or plan.generation < state.applied_generation:
            return False
        state.applied_generation = plan.generation
        state.applied_digest = list_digest(plan.accounts)
        state.applied_at = timezone.now()
        state.in_flight_generation = None
        state.acked_revision = max(state.acked_revision, plan.revision)
        state.last_error = listener_error[:255]
        state.next_retry_at = timezone.now() + RETRY_AFTER if listener_error else None
        # The applied list is also the one that "failed": an unchanged list waits for the retry time.
        state.failed_digest = state.applied_digest if listener_error else ""
        state.applied_omitted = omitted or {}
        # Per account, what the node acknowledged, and for which machine (the customer page's "applied").
        state.applied_accounts = {
            "node_identity": plan.node_identity,
            "generation": plan.generation,
            "entries": {
                plan.owners[entry["user"]]: entry_digest(entry)
                for entry in plan.accounts
                if entry["user"] in plan.owners
            },
        }
        if state.acked_revision == state.desired_revision:
            state.revoke_requested_at = None
        state.save()
        return True


def _send(server: VirtualminServer, plan: PushPlan) -> Result[dict[str, Any], str]:
    from .node_helper_transport import helper_rpc  # noqa: PLC0415 -- transport boundary

    payload = {"mode": "apply", "schema": 1, "generation": plan.generation, "accounts": plan.accounts}
    return helper_rpc(
        plan.server,
        key_path=str(getattr(settings, "PRAHO_SFTP_ALLOW_SSH_PRIVATE_KEY_PATH", "") or ""),
        payload=payload,
        result_prefix=RESULT_PREFIX,
        deadline_seconds=PUSH_DEADLINE_SECONDS,
    )


def _receipt_mismatch(plan: PushPlan, receipt: dict[str, Any]) -> str | None:
    """Why the receipt does not prove the node applied exactly this push; None when it does, whatever the listener."""
    if receipt.get("status") != "ok":
        return f"the node answered {str(receipt.get('status'))[:40]}"
    if receipt.get("applied_generation") != plan.generation or receipt.get("digest") != _helper_digest(
        plan.generation, plan.accounts
    ):
        return "the node's receipt does not answer this push"
    return None


def _listener_refusal(receipt: dict[str, Any]) -> str | None:
    """A node that applied the list but whose listener does not serve (drift, stopped or disabled)."""
    if receipt.get("listener") not in ACCEPTED_LISTENER:
        return f"the node's SFTP listener is {str(receipt.get('listener'))[:20]}"
    return None


def _fence_gap(receipt: dict[str, Any], user: str) -> str | None:
    """Why an applied list does not fence this user out: a listener that may still serve the old list, or the user."""
    if receipt.get("listener") not in FENCE_LISTENER:
        return f"the node's SFTP listener is {str(receipt.get('listener'))[:20]}: sshd may still serve the old list"
    users = receipt.get("users")
    if not isinstance(users, dict) or user in users:
        return "The node still lists the account after the fence"
    return None


def _build(server: VirtualminServer, *, above: int = 0, without: frozenset[Any] = frozenset()) -> Result[PushPlan, str]:
    """Build a push, or the reason it could not be built (an unreadable identity input), recorded for this node."""
    try:
        return Ok(build_push(server, above=above, without=without))
    except (ValidationError, ValueError, OSError) as error:
        detail = "; ".join(getattr(error, "messages", [])) or type(error).__name__
        message = f"the push could not be built: {detail}"[:255]
        _record_failure(server, message)
        return Err(message)


# The node is ahead of Platform's counter (after a Platform database restore, say): it applied a later generation, or
# this very generation with another list.
_AHEAD = frozenset({"stale_generation", "generation_conflict"})


def _send_overtaking(
    server: VirtualminServer, plan: PushPlan, *, without: frozenset[Any] = frozenset()
) -> Result[tuple[PushPlan, dict[str, Any]], str]:
    """Send the plan, rebuilding once above the generation a node ahead of Platform reports.

    An Err is already recorded as the node's failure. A second "ahead" answer is returned as a receipt, for the caller
    to refuse as not answering its push.
    """
    from apps.common.types import Retriability, retriability_of  # noqa: PLC0415

    result = _send(server, plan)
    if result.is_ok() and result.unwrap().get("status") in _AHEAD:
        reported = result.unwrap().get("applied_generation")
        if type(reported) is not int or reported < 0:
            _record_failure(server, "the node reported no usable generation", plan.generation, plan.accounts)
            return Err("The node reported no usable generation", retriability=Retriability.UNKNOWN)
        built = _build(server, above=reported, without=without)
        if built.is_err():
            return Err(built.unwrap_err(), retriability=Retriability.UNKNOWN)
        plan = built.unwrap()
        result = _send(server, plan)
    if result.is_err():
        _record_failure(server, result.unwrap_err(), plan.generation, plan.accounts)
        return Err(result.unwrap_err(), retriability=retriability_of(result))
    return Ok((plan, result.unwrap()))


def push_node(server: VirtualminServer) -> Result[dict[str, Any], str]:
    """Push the node's full list; Ok only for a receipt that answers exactly this push."""
    if not node_takes_sftp(server):
        return Ok({"status": "skipped"})
    built = _build(server)
    if built.is_err():
        return Err(built.unwrap_err())
    sent = _send_overtaking(server, built.unwrap())
    if sent.is_err():
        return Err(sent.unwrap_err())
    plan, receipt = sent.unwrap()
    if refusal := _receipt_mismatch(plan, receipt):
        _record_failure(server, refusal, plan.generation, plan.accounts)
        return Err(refusal)
    omitted = _omissions(receipt)
    if omitted:
        logger.warning("⚠️ [SFTP] %s omitted %d account(s): %s", server.hostname, len(omitted), sorted(omitted)[:10])
    # The node applied this list whatever its listener does: record it, so acknowledged revocations stop showing as
    # overdue, and keep a listener that does not serve as the node's error and retry, under the same lock.
    down = _listener_refusal(receipt) or ""
    settled = _settle(server, plan, omitted, listener_error=down)
    if down:
        if settled:
            _audit_failure(server, down)
        return Err(down)
    logger.info("✅ [SFTP] %s applied generation %d", server.hostname, plan.generation)
    return Ok(receipt)


def fence_account_sftp(account: VirtualminAccount, server: VirtualminServer) -> Result[None, str]:  # noqa: PLR0911 -- each outcome named
    """Take one account off a node's SFTP list and end its sessions, confirmed, before a destructive step (#787).

    A synchronous push of the node's list without the account; Ok only when the node applied that list (or a later
    one, after one rebuild above a node ahead of Platform) and the account is absent from it, and, with a recorded
    owner, its sessions were dropped. A definite refusal is NOT_RETRIABLE; anything uncertain is UNKNOWN. A node
    without customer SFTP has nothing to fence.
    """
    from apps.common.types import Retriability, retriability_of  # noqa: PLC0415

    from .node_helper_transport import helper_rpc  # noqa: PLC0415 -- transport boundary

    if not node_takes_sftp(server):
        return Ok(None)
    without = frozenset({account.pk})
    built = _build(server, without=without)
    if built.is_err():
        return Err(built.unwrap_err(), retriability=Retriability.UNKNOWN)
    sent = _send_overtaking(server, built.unwrap(), without=without)
    if sent.is_err():
        return Err(sent.unwrap_err(), retriability=retriability_of(sent))
    plan, receipt = sent.unwrap()
    # The fence needs the applied list without the account and a listener that reloaded it or that this apply confirmed
    # stopped, not a serving one: one tenant's home-mode drift stops the listener for everyone, and must not block every
    # restore and migration away from the node.
    if refusal := _receipt_mismatch(plan, receipt):
        _record_failure(server, refusal, plan.generation, plan.accounts)
        definite = receipt.get("status") not in {"ok", *_AHEAD}
        return Err(refusal, retriability=Retriability.NOT_RETRIABLE if definite else Retriability.UNKNOWN)
    if gap := _fence_gap(receipt, account.virtualmin_username):
        _record_failure(server, gap, plan.generation, plan.accounts)
        return Err(gap, retriability=Retriability.UNKNOWN)
    down = _listener_refusal(receipt) or ""
    if _settle(server, plan, _omissions(receipt), listener_error=down) and down:
        _audit_failure(server, down)  # the node still needs attention; the fence itself holds
    # The applied list just shrank, so the helper's own cleanup already ended the account's sessions there. The
    # explicit drop-user is for an owner recorded on this very node: a restore elsewhere carries the source's owner,
    # which the target never had (it would refuse the foreign uid).
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    native = account.sftp_native_identity if isinstance(account.sftp_native_identity, dict) else {}
    uid = native.get("uid")
    if (
        type(uid) is int
        and native.get("user") == account.virtualmin_username
        and native.get("server_id") == str(plan.server.pk)
        and native.get("node_identity") == node_identity(plan.server)
    ):
        dropped = helper_rpc(
            plan.server,
            key_path=str(getattr(settings, "PRAHO_SFTP_ALLOW_SSH_PRIVATE_KEY_PATH", "") or ""),
            payload={"mode": "drop-user", "schema": 1, "user": account.virtualmin_username, "uid": uid},
            result_prefix=RESULT_PREFIX,
            deadline_seconds=PUSH_DEADLINE_SECONDS,
        )
        if dropped.is_err() or dropped.unwrap().get("dropped") is not True:
            return Err("The node did not confirm the account's SFTP sessions ended", retriability=Retriability.UNKNOWN)
    logger.info("✅ [SFTP] %s fenced off %s at generation %d", account.domain, server.hostname, plan.generation)
    return Ok(None)


def push_node_task(server_id: str) -> None:
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    server = VirtualminServer.objects.filter(pk=server_id).first()
    if server is not None:
        push_node(server)


def _enqueue(server_id: str) -> None:
    from django_q.tasks import async_task  # noqa: PLC0415  # Optional queue boundary

    async_task(PUSH_TASK, server_id, timeout=120, sync=False)


def _record_requests(server_ids: set[str], revoke: bool) -> None:
    """After the caller's commit: a new desired revision per SFTP node, then its push queued unless one already is.

    Done after the commit, not inside it, so a lifecycle transaction never takes a node's state lock between its
    own row locks (two lifecycle writes on one node would otherwise lock in opposite orders). A process that dies
    before this runs loses only the prompt push: the list it changed no longer matches the node's applied digest,
    and the 5-minute reconcile pushes it. Each node is handled on its own; a failure is logged, never raised.
    """
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    for server in VirtualminServer.objects.filter(pk__in=server_ids):
        if not node_takes_sftp(server):
            continue
        try:
            now = timezone.now()
            SftpNodeState.objects.get_or_create(server=server)
            rows = SftpNodeState.objects.filter(server=server)
            rows.update(desired_revision=F("desired_revision") + 1, updated_at=now)
            if revoke:
                rows.filter(revoke_requested_at__isnull=True).update(revoke_requested_at=now)
            unqueued = Q(push_requested_at__isnull=True) | Q(push_requested_at__lte=now - QUEUED_PUSH_EXPIRES)
            if rows.filter(unqueued).update(push_requested_at=now):
                try:
                    _enqueue(str(server.pk))
                except Exception:
                    rows.filter(push_requested_at=now).update(push_requested_at=None)  # the next wish queues again
                    raise
        except Exception:  # one node's bookkeeping or queue failure must not cost the others theirs
            logger.exception("🔥 [SFTP] Could not request a push to %s", server.hostname)


def _request_after_commit(server_ids: set[str], revoke: bool) -> Callable[[], None]:
    """A named hook: Django's robust on_commit logs a failing hook by its qualified name."""

    def request_sftp_pushes() -> None:
        _record_requests(server_ids, revoke)

    return request_sftp_pushes


def sftp_access_changed(*server_ids: UUID | str | None, revoke: bool = True) -> None:
    """These nodes' lists must be pushed again: recorded and queued once the caller's transaction commits.

    Outside a transaction it happens at once. A failure after the commit is logged, never raised into the caller.
    """
    wanted = {str(server_id) for server_id in server_ids if server_id}
    if wanted:
        transaction.on_commit(_request_after_commit(wanted, revoke), robust=True)


def sftp_account_changed(
    account: VirtualminAccount,
    *,
    previous_server_id: UUID | str | None = None,
    identity_changed: bool = False,
    cause: tuple[str, object] | None = None,
) -> None:
    """A lifecycle write changed who may log in: request the affected nodes' pushes in the caller's transaction.

    identity_changed: the account's native owner may differ from the one recorded (it moved, was restored, deleted
    or created again), so the recorded owner is cleared until a passing tenant check on its node records it anew.

    cause: (contract, migration id) of a committed move of a serving site. Only the move contracts pass one; the
    customer is then told about the new server's key (server_key_notice), if the account's server really changed.
    """
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    if cause is not None:
        from .server_key_notice import record_move  # noqa: PLC0415 -- app cycle

        record_move(account, previous_server_id, cause)

    if identity_changed:
        # A new generation, so a check that read the old owner can no longer record it (record_sftp_identity).
        VirtualminAccount.objects.filter(pk=account.pk).update(
            sftp_native_identity={}, sftp_identity_generation=F("sftp_identity_generation") + 1
        )
        # A later full save of this instance must write neither the old owner nor the old generation back.
        account.refresh_from_db(fields=["sftp_native_identity", "sftp_identity_generation"])
    sftp_access_changed(account.server_id, previous_server_id)


def _due(state: SftpNodeState | None, wanted: str, now: datetime) -> bool:
    if state is None:
        return True
    if state.next_retry_at is not None and state.next_retry_at > now and state.failed_digest == wanted:
        # A failed node waits for its retry time while Platform still wants the list that failed: an unreachable node
        # must not take every pass's time from the others. A changed list (a revocation) is pushed at once.
        return False
    return (
        state.acked_revision < state.desired_revision
        or state.applied_digest != wanted
        or state.next_retry_at is not None
        or state.applied_at is None
        or state.applied_at <= now - CONFIRM_EVERY
    )


def accounts_needing_identity(server: VirtualminServer, *, now: datetime | None = None) -> list[Any]:
    """Accounts that would be listed but for a missing or stale recorded owner on this node."""
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    moment = now or timezone.now()
    node = node_identity(server)
    candidates = _listable(server, VirtualminAccount.objects.filter(sftp_networks__expires_at__gt=moment)).distinct()
    unbound = [account.pk for account in candidates if _identity_for(account, server, node) is None]
    # A fair share each pass: accounts whose check keeps failing never hold the others back.
    return random.sample(unbound, len(unbound))


def _needs_identity(account: VirtualminAccount) -> bool:
    """The scheduler's rule for one account, without scanning the node's other accounts."""
    from .migration_enabled_state import current_policy  # noqa: PLC0415 -- app cycle
    from .virtualmin_security import node_identity  # noqa: PLC0415 -- app cycle

    server = account.server
    return (
        account.status == "active"
        and not account.tenant_hold_reason
        and not account.restore_hold
        and account.sftp_networks.filter(expires_at__gt=timezone.now()).exists()
        and account.pk not in _excluded_accounts(server)
        and _identity_for(account, server, node_identity(server)) is None
        and current_policy(account).enabled
        and _activated_here(account, server)
    )


def bind_identity_task(account_id: str) -> None:
    """Record an account's native owner through a read-only tenant check on its node (#787).

    The account moved, was restored or created again, or its node row now names another machine, since its last
    passing check. A passing check records the owner it reports; anything else leaves the account off the list.
    """
    from uuid import uuid4  # noqa: PLC0415

    from .tenant_verification import verify_account_tenancy  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    account = VirtualminAccount.objects.select_related("server").filter(pk=account_id).first()
    if account is None or not node_takes_sftp(account.server) or account.tenant_hold_reason or account.restore_hold:
        return
    if not _needs_identity(account):
        return  # no longer listable, already bound, or a restore or move is changing the owner
    result = verify_account_tenancy(account.server, account.domain, f"sftp-identity-{uuid4().hex}", converge=False)
    if result.is_err():
        logger.warning("⚠️ [SFTP] No native owner recorded for %s: %s", account.domain, result.unwrap_err())
    # A passing check that records the owner requests the node's push itself (record_sftp_identity).


def enqueue_bind_if_needed(account_id: str) -> None:
    """Queue the owner check for an account the list would carry but for its missing owner; never raises."""
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle

    try:
        account = VirtualminAccount.objects.select_related("server").filter(pk=account_id).first()
        if account is not None and node_takes_sftp(account.server) and _needs_identity(account):
            _enqueue_bind(account_id)
    except Exception:  # the 5-minute pass queues it instead
        logger.exception("🔥 [SFTP] Could not queue the owner check for account %s", account_id)


def _enqueue_bind(account_id: str) -> None:
    from django_q.tasks import async_task  # noqa: PLC0415  # Optional queue boundary

    from .tenant_verification import TENANT_VERIFY_TIMEOUT  # noqa: PLC0415 -- app cycle

    async_task(BIND_TASK, account_id, timeout=TENANT_VERIFY_TIMEOUT + 60, sync=False)


def _reconcile_node(server: VirtualminServer, now: datetime) -> tuple[str, int]:
    """One node's share of the pass: queue its owner checks, then push it if due. Returns (outcome, binds queued)."""
    state = SftpNodeState.objects.filter(server=server).first()
    try:
        wanted = list_digest(sftp_access_for(server, now=now))
        unbound = accounts_needing_identity(server, now=now)[:BINDS_PER_PASS]
    except (ValidationError, ValueError, OSError):
        wanted, unbound = "", []  # unreadable now: push_node records why, and the other nodes still run
    binding = 0
    for account_id in unbound:
        try:
            _enqueue_bind(str(account_id))
            binding += 1
        except Exception:  # an enqueue that fails is retried by the next pass
            logger.exception("🔥 [SFTP] Could not queue the owner check for account %s", account_id)
    if not _due(state, wanted, now):
        return "skipped", binding
    return ("pushed" if push_node(server).is_ok() else "failed"), binding


def reconcile(servers: Iterable[VirtualminServer] | None = None) -> dict[str, int]:
    """The 5-minute pass: sweep expired entries, then push each SFTP node whose list is due.

    One account's or one node's unexpected fault is logged and counted, never raised: the rest of the pass runs.
    """
    from . import sftp_allowlist  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    now = timezone.now()
    swept = 0
    expired = SftpAllowedNetwork.objects.filter(expires_at__lte=now).values_list("account_id", flat=True).distinct()
    for account_id in list(expired):
        try:
            swept += sftp_allowlist.sweep_expired(account_id, now=now)
        except Exception:  # the next pass sweeps it again; meanwhile no list includes an expired entry
            logger.exception("🔥 [SFTP] Could not sweep the expired networks of account %s", account_id)
    counts = {"pushed": 0, "failed": 0, "binding": 0}
    # Every SFTP node, whatever its placement status: a disabled node may still serve and still hold grants.
    candidates = servers if servers is not None else VirtualminServer.objects.all()
    for server in candidates:
        if not node_takes_sftp(server):
            continue
        try:
            outcome, binding = _reconcile_node(server, now)
        except Exception:
            logger.exception("🔥 [SFTP] Reconciling %s raised; the other nodes still run", server.hostname)
            outcome, binding = "failed", 0
        counts["binding"] += binding
        if outcome != "skipped":
            counts[outcome] += 1
    return {"swept": swept, **counts}


def reconcile_task() -> dict[str, int]:
    counts = reconcile()
    from .server_key_notice import reconcile_notices  # noqa: PLC0415 -- app cycle

    try:
        counts["notices"] = reconcile_notices()  # retries, deferred keys and expiry of the move notices
    except Exception:  # the allowlist pass above never depends on the notices
        logger.exception("🔥 [SFTP] The move notice pass raised; the next pass tries again")
    return counts
