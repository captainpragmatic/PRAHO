"""Who may reach each node's customer SFTP listener, and pushing that full list to the node (#787, ADR-0073).

`sftp_access_for(server)` is the one access rule (plan D3). An account is pushed to its node only when all of these
hold: it lives there, is active, its hosting policy is enabled (ADR-0051), it carries no tenant or restore hold, no
restore job is running on it, and no migration away from the node has begun quiescing without committing. A
committed migration target also needs its recorded activation on this node. The account must have a native owner
recorded from a passing tenant check on this node's current connection identity, and at least one unexpired
network.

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
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from apps.common.types import Err, Ok, Result

from .node_security_profiles import has_customer_sftp
from .sftp_allowlist_models import SftpAllowedNetwork, SftpNodeState

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from uuid import UUID

    from .virtualmin_models import VirtualminAccount, VirtualminServer

logger = logging.getLogger(__name__)

RESULT_PREFIX = "SFTP_ALLOW_RESULT"
PUSH_DEADLINE_SECONDS = 30.0
RETRY_AFTER = timedelta(minutes=5)
CONFIRM_EVERY = timedelta(hours=1)
PUSH_TASK = "apps.provisioning.sftp_push.push_node_task"
# Until the listener is turned on (commit 4 of #787) a node reports it disabled; afterwards only `active` is a push.
ACCEPTED_LISTENER = frozenset({"active", "disabled"})
# A migration away from the node excludes the account from `quiescing` on, until it commits or ends.
_TERMINAL_MIGRATION = ("completed", "failed", "rolled_back")
_BEFORE_FENCE = ("pending", "lowering_ttl")
_ACTIVE_JOB = ("pending", "running", "attention")


def node_takes_sftp(server: VirtualminServer) -> bool:
    return has_customer_sftp(server.security_policy_version)


def _helper_digest(generation: int, accounts: list[dict[str, Any]]) -> str:
    """The helper's own request digest (praho-sftp-allow `digest`)."""
    canonical = json.dumps({"generation": generation, "accounts": accounts}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def list_digest(accounts: list[dict[str, Any]]) -> str:
    """What Platform wants on the node, independent of the generation that carries it."""
    return hashlib.sha256(json.dumps(accounts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _identity_for(account: VirtualminAccount, server: VirtualminServer, connection: str) -> dict[str, Any] | None:
    native = account.sftp_native_identity
    if (
        not isinstance(native, dict)
        or native.get("server_id") != str(server.pk)
        or native.get("connection_identity") != connection
        or native.get("user") != account.virtualmin_username
        or type(native.get("uid")) is not int
        or not isinstance(native.get("domain_id"), str)
        or not isinstance(native.get("home"), str)
    ):
        return None
    return {"domain_id": native["domain_id"], "user": native["user"], "uid": native["uid"], "home": native["home"]}


def _excluded_accounts(server: VirtualminServer) -> set[Any]:
    """Accounts a running restore or an unfinished migration keeps off this node's list."""
    from .virtualmin_migration_models import VirtualminMigration  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminProvisioningJob  # noqa: PLC0415 -- app cycle

    restoring = VirtualminProvisioningJob.objects.filter(
        server=server, operation="restore_domain", status__in=_ACTIVE_JOB, account__isnull=False
    ).values_list("account_id", flat=True)
    leaving = (
        VirtualminMigration.objects.filter(source_server=server, cutover_committed_at__isnull=True)
        .exclude(status__in=(*_TERMINAL_MIGRATION, *_BEFORE_FENCE))
        .values_list("account_id", flat=True)
    )
    return set(restoring) | set(leaving)


def _activated_here(account: VirtualminAccount, server: VirtualminServer) -> bool:
    """A committed move to this node counts only once its activation on this node is recorded."""
    from .virtualmin_migration_models import VirtualminMigration  # noqa: PLC0415 -- app cycle

    moves = VirtualminMigration.objects.filter(
        account=account, target_server=server, cutover_committed_at__isnull=False
    ).exclude(status__in=_TERMINAL_MIGRATION)
    for move in moves:
        proof = (move.barrier_state or {}).get("target_activation") or {}
        if proof.get("complete") is not True or proof.get("server_id") != str(server.pk):
            return False
    return True


def sftp_access_for(server: VirtualminServer, *, now: datetime | None = None) -> list[dict[str, Any]]:
    """The full list for one node, as the helper takes it: one entry per account, sorted by user."""
    from .migration_enabled_state import current_policy  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminAccount  # noqa: PLC0415 -- app cycle
    from .virtualmin_security import connection_identity  # noqa: PLC0415 -- app cycle

    if not node_takes_sftp(server):
        return []
    moment = now or timezone.now()
    connection = connection_identity(server)
    excluded = _excluded_accounts(server)
    networks: dict[Any, list[dict[str, Any]]] = {}
    for row in SftpAllowedNetwork.objects.filter(account__server=server, expires_at__gt=moment).order_by("network"):
        networks.setdefault(row.account_id, []).append(
            {"cidr": row.network, "expires_at": int(row.expires_at.timestamp())}
        )
    accounts = VirtualminAccount.objects.filter(
        pk__in=list(networks), server=server, status="active", tenant_hold_reason="", restore_hold=""
    ).exclude(pk__in=excluded)
    payload = []
    for account in accounts:
        identity = _identity_for(account, server, connection)
        if identity is None or not current_policy(account).enabled or not _activated_here(account, server):
            continue
        payload.append({**identity, "networks": networks[account.pk]})
    return sorted(payload, key=lambda entry: entry["user"])


@dataclass(frozen=True)
class PushPlan:
    generation: int
    accounts: list[dict[str, Any]]
    revision: int


def _locked_state(server: VirtualminServer) -> SftpNodeState:
    SftpNodeState.objects.get_or_create(server=server)
    return SftpNodeState.objects.select_for_update().get(server=server)


def build_push(server: VirtualminServer, *, above: int = 0) -> PushPlan:
    """Lock the node's state first, then read the list and allocate its generation in the same transaction."""
    with transaction.atomic():
        state = _locked_state(server)
        accounts = sftp_access_for(server)
        state.generation = max(state.generation, above) + 1
        state.in_flight_generation = state.generation
        state.save(update_fields=["generation", "in_flight_generation", "updated_at"])
        return PushPlan(state.generation, accounts, state.desired_revision)


def _record_failure(server: VirtualminServer, error: str) -> None:
    from apps.audit.services import AuditService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    with transaction.atomic():
        state = _locked_state(server)
        state.last_error = error[:255]
        state.next_retry_at = timezone.now() + RETRY_AFTER
        state.save(update_fields=["last_error", "next_retry_at", "updated_at"])
        AuditService.log_simple_event(
            "sftp_push_failed",
            content_object=server,
            description=f"SFTP allowlist push to {server.hostname} failed",
            new_values={"error": error[:255]},
            actor_type="system",
        )
    logger.warning("⚠️ [SFTP] Push to %s failed: %s", server.hostname, error)


def _settle(server: VirtualminServer, plan: PushPlan) -> bool:
    """Record the receipt only if it answers the generation still in flight; an older one changes nothing."""
    with transaction.atomic():
        state = _locked_state(server)
        if state.in_flight_generation != plan.generation or plan.generation < state.applied_generation:
            return False
        state.applied_generation = plan.generation
        state.applied_digest = list_digest(plan.accounts)
        state.applied_at = timezone.now()
        state.in_flight_generation = None
        state.acked_revision = max(state.acked_revision, plan.revision)
        state.last_error = ""
        state.next_retry_at = None
        if state.acked_revision == state.desired_revision:
            state.push_requested_at = None
            state.revoke_requested_at = None
        state.save()
        return True


def _send(server: VirtualminServer, plan: PushPlan) -> Result[dict[str, Any], str]:
    from .node_helper_transport import helper_rpc  # noqa: PLC0415 -- transport boundary

    payload = {"mode": "apply", "schema": 1, "generation": plan.generation, "accounts": plan.accounts}
    return helper_rpc(
        server,
        key_path=str(getattr(settings, "PRAHO_SFTP_ALLOW_SSH_PRIVATE_KEY_PATH", "") or ""),
        payload=payload,
        result_prefix=RESULT_PREFIX,
        deadline_seconds=PUSH_DEADLINE_SECONDS,
    )


def _receipt_refusal(plan: PushPlan, receipt: dict[str, Any]) -> str | None:
    if receipt.get("status") != "ok":
        return f"the node answered {str(receipt.get('status'))[:40]}"
    if receipt.get("applied_generation") != plan.generation or receipt.get("digest") != _helper_digest(
        plan.generation, plan.accounts
    ):
        return "the node's receipt does not answer this push"
    if receipt.get("listener") not in ACCEPTED_LISTENER:
        return f"the node's SFTP listener is {str(receipt.get('listener'))[:20]}"
    return None


def push_node(server: VirtualminServer) -> Result[dict[str, Any], str]:
    """Push the node's full list; Ok only for a receipt that answers exactly this push."""
    if not node_takes_sftp(server):
        return Ok({"status": "skipped"})
    plan = build_push(server)
    result = _send(server, plan)
    if result.is_ok() and result.unwrap().get("status") == "stale_generation":
        reported = result.unwrap().get("applied_generation")
        if type(reported) is not int or reported < 0:
            _record_failure(server, "the node reported no usable generation")
            return Err("the node reported no usable generation")
        plan = build_push(server, above=reported)
        result = _send(server, plan)
    if result.is_err():
        _record_failure(server, result.unwrap_err())
        return Err(result.unwrap_err())
    receipt = result.unwrap()
    if refusal := _receipt_refusal(plan, receipt):
        _record_failure(server, refusal)
        return Err(refusal)
    omitted = receipt.get("omitted") or []
    if omitted:
        logger.warning("⚠️ [SFTP] %s omitted %d account(s): %s", server.hostname, len(omitted), omitted[:10])
    _settle(server, plan)
    logger.info("✅ [SFTP] %s applied generation %d", server.hostname, plan.generation)
    return Ok(receipt)


def push_node_task(server_id: str) -> None:
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    server = VirtualminServer.objects.filter(pk=server_id).first()
    if server is not None:
        push_node(server)


def _enqueue(server_id: str) -> None:
    from django_q.tasks import async_task  # noqa: PLC0415  # Optional queue boundary

    async_task(PUSH_TASK, server_id, timeout=120, sync=False)


def _enqueue_after_commit(server_id: str) -> Callable[[], None]:
    """A named hook: Django's robust on_commit logs a failing hook by its qualified name."""

    def enqueue_sftp_push() -> None:
        _enqueue(server_id)

    return enqueue_sftp_push


def sftp_access_changed(*server_ids: UUID | str | None, revoke: bool = True) -> None:
    """Record, in the caller's transaction, that these nodes' lists must be pushed again; queue it after commit.

    The durable request (a revision and a request time) commits with the caller's change; an enqueue that fails
    after the commit is logged, never raised into the caller, and the 5-minute reconcile pushes it anyway.
    """
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    now = timezone.now()
    for server in VirtualminServer.objects.filter(pk__in={sid for sid in server_ids if sid}):
        if not node_takes_sftp(server):
            continue
        SftpNodeState.objects.get_or_create(server=server)
        SftpNodeState.objects.filter(server=server).update(
            desired_revision=F("desired_revision") + 1, push_requested_at=now, updated_at=now
        )
        if revoke:
            SftpNodeState.objects.filter(server=server, revoke_requested_at__isnull=True).update(
                revoke_requested_at=now
            )
        transaction.on_commit(_enqueue_after_commit(str(server.pk)), robust=True)


def _due(state: SftpNodeState | None, wanted: str, now: datetime) -> bool:
    if state is None:
        return True
    return (
        state.acked_revision < state.desired_revision
        or state.applied_digest != wanted
        or (state.next_retry_at is not None and state.next_retry_at <= now)
        or state.applied_at is None
        or state.applied_at <= now - CONFIRM_EVERY
    )


def reconcile(servers: Iterable[VirtualminServer] | None = None) -> dict[str, int]:
    """The 5-minute pass: sweep expired entries, then push each SFTP node whose list is due."""
    from .sftp_allowlist import sweep_expired  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    now = timezone.now()
    swept = 0
    expired = SftpAllowedNetwork.objects.filter(expires_at__lte=now).values_list("account_id", flat=True).distinct()
    for account_id in list(expired):
        swept += sweep_expired(account_id, now=now)
    pushed = failed = 0
    candidates = servers if servers is not None else VirtualminServer.objects.exclude(status="disabled")
    for server in candidates:
        if not node_takes_sftp(server):
            continue
        state = SftpNodeState.objects.filter(server=server).first()
        if not _due(state, list_digest(sftp_access_for(server, now=now)), now):
            continue
        if push_node(server).is_ok():
            pushed += 1
        else:
            failed += 1
    return {"swept": swept, "pushed": pushed, "failed": failed}


def reconcile_task() -> dict[str, int]:
    return reconcile()
