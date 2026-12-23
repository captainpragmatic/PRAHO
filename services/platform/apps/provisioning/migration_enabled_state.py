"""Current hosting policy on a committed target, separate from one-time restore evidence."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import timedelta
from time import perf_counter
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from django.db import transaction
from django.utils import timezone

from apps.common.types import Retriability

from .domain_veto import blocking_domain_status
from .service_models import Service
from .virtualmin_gateway import listing_attribute
from .virtualmin_migration_models import ACTIVE_JOB_STATUSES, VirtualminMigration
from .virtualmin_models import VirtualminAccount, VirtualminProvisioningJob

if TYPE_CHECKING:
    from .virtualmin_migration_service import VirtualminMigrationService

_READY_PHASES = frozenset({"bridging", "repointing"})
_IDENTITY_READ_SECONDS = 90
# Native policy action (300s), two bounded identity reads (180s), plus queue/DB margin. An enabled policy on a gated
# contract adds the tenant baseline's verify call (tenant_verification.TENANT_VERIFY_TIMEOUT).
_MIN_POLICY_TASK_SECONDS = 600


@dataclass(frozen=True)
class EnabledPolicy:
    enabled: bool
    service_status: str
    domain_hold: str | None
    service_reason: str = ""

    @property
    def reason(self) -> str:
        return (
            f"domain_{self.domain_hold}"
            if self.domain_hold
            else self.service_reason or f"service_{self.service_status}"
        )


def current_policy(account: VirtualminAccount) -> EnabledPolicy:
    """ADR-0051's live predicate; the original migration snapshot is never edited."""
    service = Service.objects.filter(pk=account.service_id).values("status", "suspension_reason").first()
    status = str(service["status"]) if service else "missing"
    hold = blocking_domain_status(account)
    return EnabledPolicy(
        status == "active" and hold is None, status, hold, str(service["suspension_reason"] or "") if service else ""
    )


@contextmanager
def activation_guard(migration: VirtualminMigration, token: UUID) -> Iterator[VirtualminAccount]:
    """Use the existing Migration→Account order while activating only committed ownership."""
    with transaction.atomic():
        current = VirtualminMigration.objects.select_for_update().get(pk=migration.pk)
        account = VirtualminAccount.objects.select_for_update(no_key=True).get(pk=current.account_id)
        if (
            current.cutover_committed_at is None
            or current.status != "activating"
            or current.lease_token != token
            or current.worker_lease_expires_at is None
            or current.worker_lease_expires_at <= timezone.now()
            or account.server_id != current.target_server_id
            or account.restore_hold
        ):
            raise ValueError("Target activation no longer owns a committed, unrestored account")
        migration.account = account
        yield account


def _target(migration: VirtualminMigration) -> dict[str, Any]:
    from .virtualmin_migration_service import (  # noqa: PLC0415  # Same-app orchestration.
        VirtualminMigrationService,
        list_migration_domains,
    )

    result = list_migration_domains(
        VirtualminMigrationService()._gateway(migration.target_server), deadline=perf_counter() + _IDENTITY_READ_SECONDS
    )
    if result.is_err():
        raise ValueError("The committed target's identity could not be read within its policy budget")
    matches = [row for row in result.unwrap() if row["domain"] == migration.account.domain]
    if len(matches) != 1:
        raise ValueError("The committed target's domain identity is absent or ambiguous")
    remote = matches[0]
    expected = str(migration.barrier_state.get("target_domain_id", ""))
    actual = str(listing_attribute(remote["attributes"], "ID") or "")
    if (
        not expected.isdigit()
        or actual != expected
        or remote["username"] != migration.account.virtualmin_username
        or remote["enabled"] not in (True, False)
    ):
        raise ValueError("The committed target's domain identity or enabled state changed")
    return remote


def apply_target_policy(migration: VirtualminMigration, policy: EnabledPolicy) -> dict[str, Any]:
    """Native policy callbacks preserve current credentials/cron; they never replay a backup."""
    _target(migration)
    if migration.contract == VirtualminMigration.Contract.IMPORTED_WEB:
        from .component_target_transport import run_target_operation  # noqa: PLC0415 -- exact current native scope

        if migration.lease_token is None:
            raise ValueError("Current component policy requires its own unexpired worker lease")
        run_target_operation(migration, migration.lease_token, "target_policy", enabled=policy.enabled)
    elif migration.contract == VirtualminMigration.Contract.RECOVERY:
        from .migration_target_hold import run_held_target_node  # noqa: PLC0415  # Native transport seam

        run_held_target_node(migration, "reconcile_policy", enabled=policy.enabled)
    else:
        from .migration_bridge_service import enforce_target_policy  # noqa: PLC0415  # Native transport seam

        result = enforce_target_policy(migration, policy.enabled)
        if result.is_err():
            raise RuntimeError("The committed target's current hosting policy could not be applied")
    remote = _target(migration)
    if remote["enabled"] is not policy.enabled:
        raise ValueError("The committed target did not converge to the current hosting policy")
    return remote


def converge_before_release(
    service: VirtualminMigrationService, migration: VirtualminMigration, token: UUID, account: VirtualminAccount
) -> EnabledPolicy:
    """Re-read after native I/O; rapidly changing policy defers instead of exposing stale intent."""
    for _attempt in range(2):
        policy = current_policy(account)
        service._move(migration, token, "activating")
        apply_target_policy(migration, policy)
        if current_policy(account) == policy:
            return policy
    from .virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415  # Same-app orchestration

    raise MigrationDeferredError(timezone.now() + timedelta(seconds=1), "Hosting policy changed during activation")


def _enabled_target_refusal(
    migration: VirtualminMigration, account: VirtualminAccount
) -> tuple[dict[str, Any] | None, bool]:
    """Hold an enabled policy to the tenant gate before it may enable the committed target (ADR-0078).

    Any enabled policy may enable the native target, whatever the database last recorded. The committed identity is
    checked before the node is asked, and the policy is read again afterwards: a hold that landed meanwhile is applied.
    A component (website) target is judged read-only, as at activation: a converge could rewrite its sealed vhost.
    Returns (refusal result, whether the node verified it); only an accepted receipt counts as verified.
    """
    from .tenant_verification import set_tenant_hold, tenant_hold_message, verify_account_tenancy  # noqa: PLC0415

    _target(migration)
    component = migration.contract == VirtualminMigration.Contract.IMPORTED_WEB
    tenancy = verify_account_tenancy(
        migration.target_server,
        account.domain,
        f"{migration.pk}-policy-check" if component else f"{migration.pk}-policy",
        converge=not component,
    )
    policy = current_policy(account)
    if tenancy.is_ok():
        return None, True
    if getattr(tenancy, "retriability", None) is Retriability.RETRIABLE:
        # The node could not judge it yet: nothing is switched off or held; the next reconcile checks again.
        if not policy.enabled:
            return None, False
        return {"success": False, "action": "migration_policy", "error": tenancy.unwrap_err(), "retriable": True}, False
    # The native target may already be enabled (a lost disable response, or one enabled before a brief hold): apply
    # OFF and keep the record, whatever the policy says now; a refusal is never left serving.
    try:
        apply_target_policy(migration, replace(policy, enabled=False))
        contained = True
    except (ValueError, RuntimeError):
        contained = False
    if contained:
        # Recorded as the suspended native state it now is (desired state stays on the Service): after the
        # migration completes, the ordinary reconcile enables it only through the gated unsuspend.
        account.status = "suspended"  # fsm-bypass: CharField; the observed native state.
        account.status_message = tenant_hold_message(tenancy.unwrap_err())
        account.save(update_fields=["status", "status_message", "updated_at"])
    set_tenant_hold(account.pk, tenancy.unwrap_err())
    if not policy.enabled:
        # Held meanwhile: contained all the same, and the caller decides again from the current policy.
        return None, False
    return {
        "success": False,
        "action": "migration_policy",
        "error": tenancy.unwrap_err(),
        "re_disabled": contained,
    }, False


def _record_account_policy(account: VirtualminAccount, policy: EnabledPolicy) -> bool:
    desired = "active" if policy.enabled else "suspended"
    reason = "" if policy.enabled else policy.reason
    if (account.status, account.status_message) == (desired, reason):
        return False
    account.status = desired  # fsm-bypass: VirtualminAccount status is a CharField; reconciled native state.
    account.status_message = reason
    account.save(update_fields=["status", "status_message", "updated_at"])
    return True


def record_activation(
    service: VirtualminMigrationService, migration: VirtualminMigration, token: UUID, policy: EnabledPolicy, phase: str
) -> None:
    """Grant only enabled-policy convergence after all one-time native work and hold release."""
    account = migration.account
    _record_account_policy(account, policy)
    proof = {
        "complete": True,
        "server_id": str(migration.target_server_id),
        "domain_id": str(migration.barrier_state["target_domain_id"]),
        "owner": account.virtualmin_username,
        "service_id": str(account.service_id),
        "enabled": policy.enabled,
        "completed_at": timezone.now().isoformat(),
    }
    service._move(migration, token, phase, barrier_state={**migration.barrier_state, "target_activation": proof})
    from .virtualmin_migration_service import _reconcile_after_migration  # noqa: PLC0415  # Post-commit seam

    transaction.on_commit(lambda: _reconcile_after_migration(str(account.service_id)), robust=True)


def _eligible(migration: VirtualminMigration, account: VirtualminAccount) -> bool:
    phase = migration.parked_phase if migration.status == "needs_review" else migration.status
    proof = migration.barrier_state.get("target_activation") or {}
    return bool(
        migration.cutover_committed_at is not None
        and phase in _READY_PHASES
        and (migration.status in _READY_PHASES or migration.status == "needs_review")
        and migration.contract
        in {
            VirtualminMigration.Contract.CUTOVER,
            VirtualminMigration.Contract.RECOVERY,
            VirtualminMigration.Contract.IMPORTED_WEB,
        }
        and account.server_id == migration.target_server_id
        and proof.get("complete") is True
        and proof.get("server_id") == str(account.server_id)
        and proof.get("domain_id") == str(migration.barrier_state.get("target_domain_id"))
        and proof.get("owner") == account.virtualmin_username
    )


def _other_operation(account: VirtualminAccount) -> bool:
    return bool(
        account.restore_hold
        or VirtualminProvisioningJob.objects.filter(
            account=account, status__in=ACTIVE_JOB_STATUSES, operation__in=("restore_domain", "delete_domain")
        ).exists()
        or VirtualminProvisioningJob.objects.filter(account=account, status="running").exists()
    )


def reconcile_committed_target(  # noqa: C901, PLR0911, PLR0912 -- distinct ownership, active operation, budget, tenant and native outcomes
    service_id: str, *, task_budget_seconds: int
) -> dict[str, Any] | None:
    """A dedicated reconciler branch; no general lifecycle writer gains migration permission."""
    identifier = (
        VirtualminMigration.objects.filter(account__service_id=service_id)
        .exclude(status__in=("completed", "failed", "rolled_back"))
        .values_list("pk", flat=True)
        .first()
    )
    if identifier is None:
        return None
    with transaction.atomic():
        migration = VirtualminMigration.objects.select_for_update().get(pk=identifier)
        account = VirtualminAccount.objects.select_for_update(no_key=True).get(pk=migration.account_id)
        if str(account.service_id) != service_id or not _eligible(migration, account):
            return None
        if _other_operation(account):
            return {"success": True, "action": "operation_active"}
        from .tenant_verification import TENANT_VERIFY_TIMEOUT  # noqa: PLC0415 -- app cycle

        gated = current_policy(account).enabled
        required = _MIN_POLICY_TASK_SECONDS + (TENANT_VERIFY_TIMEOUT if gated else 0)
        if task_budget_seconds < required:
            return {
                "success": False,
                "action": "migration_policy",
                "error": f"Current target policy requires a task budget of at least {required} seconds",
            }
        component_token = None
        if migration.contract == VirtualminMigration.Contract.IMPORTED_WEB:
            component_token = uuid4()
            if not migration.acquire_lease(component_token, timedelta(seconds=task_budget_seconds + 60)):
                return {"success": True, "action": "operation_active"}
            migration.refresh_from_db()
        migration.account = account
        from .virtualmin_migration_service import _reconcile_after_migration  # noqa: PLC0415  # Race follow-up

        try:
            policy = current_policy(account)
            verified = False
            if policy.enabled:
                refused, verified = _enabled_target_refusal(migration, account)
                if refused is not None:
                    return refused
            current = current_policy(account)
            if current.enabled and not verified:
                # A hold released after the first read: never enabled unchecked. The next reconcile decides again,
                # gated and with the budget for it.
                transaction.on_commit(lambda: _reconcile_after_migration(str(account.service_id)), robust=True)
                return {"success": True, "action": "migration_policy_deferred"}
            policy = current
            apply_target_policy(migration, policy)
            _record_account_policy(account, policy)
        except (ValueError, RuntimeError) as error:
            return {"success": False, "action": "migration_policy", "error": str(error)}
        finally:
            if component_token is not None:
                migration.transition(
                    component_token,
                    migration.status,
                    migration.status,
                    lease_token=None,
                    worker_lease_expires_at=None,
                )
        if current_policy(account) != policy:
            transaction.on_commit(lambda: _reconcile_after_migration(str(account.service_id)), robust=True)
        return {"success": True, "action": "migration_policy", "enabled": policy.enabled}
