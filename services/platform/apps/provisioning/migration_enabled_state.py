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

from apps.common.types import Result, Retriability

from .domain_veto import blocking_domain_status, exclude_domain_disabled
from .service_models import Service
from .virtualmin_gateway import listing_attribute
from .virtualmin_migration_models import ACTIVE_JOB_STATUSES, VirtualminMigration
from .virtualmin_models import VirtualminAccount, VirtualminProvisioningJob

if TYPE_CHECKING:
    from django.db.models import QuerySet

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


def enabled_accounts(accounts: QuerySet[VirtualminAccount]) -> QuerySet[VirtualminAccount]:
    """`current_policy(account).enabled` for many accounts in one query: the Service is active and no domain bound
    under the account's own name holds hosting off (domain_veto's same match)."""
    return exclude_domain_disabled(accounts.filter(service__status="active"))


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


def _check_target_tenancy(migration: VirtualminMigration, account: VirtualminAccount) -> Result[dict[str, Any], str]:
    """Ask the target's node about the committed account. Run with no transaction open: it can take minutes.

    A component (website) target is judged read-only, as at activation: a converge could rewrite its sealed vhost.
    """
    from .tenant_verification import verify_account_tenancy  # noqa: PLC0415 -- app cycle

    _target(migration)
    component = migration.contract == VirtualminMigration.Contract.IMPORTED_WEB
    return verify_account_tenancy(
        migration.target_server,
        account.domain,
        f"{migration.pk}-policy-check" if component else f"{migration.pk}-policy",
        converge=not component,
        # A component target's receipt must answer for its committed native account (ADR-0078 section 5).
        expect=(str(migration.barrier_state.get("target_domain_id") or ""), account.virtualmin_username)
        if component
        else None,
    )


def _act_on_target_tenancy(
    migration: VirtualminMigration, account: VirtualminAccount, tenancy: Result[dict[str, Any], str]
) -> tuple[dict[str, Any] | None, bool]:
    """Apply a tenant check's answer under the re-taken lock (ADR-0078).

    Any enabled policy may enable the native target, whatever the database last recorded, so it is held to the check.
    The policy is read again here: a hold that landed during the check is applied. Returns (refusal result, whether the
    node verified it); only an accepted receipt counts as verified.
    """
    from .tenant_verification import set_tenant_hold, tenant_hold_message  # noqa: PLC0415 -- app cycle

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
        from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

        sftp_account_changed(account)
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
    from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

    sftp_account_changed(account)
    return True


def record_activation(
    service: VirtualminMigrationService, migration: VirtualminMigration, token: UUID, policy: EnabledPolicy, phase: str
) -> None:
    """Grant only enabled-policy convergence after all one-time native work and hold release."""
    account = migration.account
    policy_changed = _record_account_policy(account, policy)  # a change already requests the target's push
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
    if not policy_changed:
        from .sftp_push import sftp_access_changed  # noqa: PLC0415 -- app cycle (#787)

        # A component target lists the account only once this proof exists (sftp_push._activated_here).
        sftp_access_changed(migration.target_server_id, revoke=False)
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


def _locked_target(identifier: UUID, service_id: str) -> tuple[VirtualminMigration, VirtualminAccount] | None:
    migration = VirtualminMigration.objects.select_for_update().get(pk=identifier)
    account = VirtualminAccount.objects.select_for_update(no_key=True).get(pk=migration.account_id)
    if str(account.service_id) != service_id or not _eligible(migration, account):
        return None
    return migration, account


def reconcile_committed_target(  # noqa: PLR0911 -- ownership, operation, budget, lease, identity and checked outcomes
    service_id: str, *, task_budget_seconds: int
) -> dict[str, Any] | None:
    """A dedicated reconciler branch; no general lifecycle writer gains migration permission.

    The tenant check runs between two locked phases, never inside one (ADR-0078): the first admits the work and, for a
    component target, takes the migration lease that spans the check; the second re-reads ownership, eligibility, the
    lease and the policy, and acts only on what is still true.
    """
    identifier = (
        VirtualminMigration.objects.filter(account__service_id=service_id)
        .exclude(status__in=("completed", "failed", "rolled_back"))
        .values_list("pk", flat=True)
        .first()
    )
    if identifier is None:
        return None
    from .tenant_verification import TENANT_VERIFY_TIMEOUT  # noqa: PLC0415 -- app cycle

    with transaction.atomic():
        locked = _locked_target(identifier, service_id)
        if locked is None:
            return None
        migration, account = locked
        if _other_operation(account):
            return {"success": True, "action": "operation_active"}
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
    follow_ups: list[str] = []
    try:
        try:
            tenancy = _check_target_tenancy(migration, account) if gated else None
        except (ValueError, RuntimeError) as error:
            # The committed identity could not be read or changed: the structured failure, as before the check moved.
            return {"success": False, "action": "migration_policy", "error": str(error)}
        return _apply_checked_target(identifier, service_id, component_token, tenancy, account, follow_ups)
    finally:
        if component_token is not None:
            with transaction.atomic():
                current = VirtualminMigration.objects.select_for_update().get(pk=identifier)
                current.transition(
                    component_token, current.status, current.status, lease_token=None, worker_lease_expires_at=None
                )
        # Queued only once the lease is released, so the follow-up never finds it still taken.
        _queue_follow_ups(service_id, follow_ups)


def _queue_follow_ups(service_id: str, follow_ups: list[str]) -> None:
    from .virtualmin_migration_service import _reconcile_after_migration  # noqa: PLC0415  # Race follow-up
    from .virtualmin_tasks import schedule_reconcile_recheck  # noqa: PLC0415 -- app cycle

    if "now" in follow_ups:
        _reconcile_after_migration(service_id)
    if "recheck" in follow_ups:
        schedule_reconcile_recheck(service_id)


def _apply_checked_target(  # noqa: C901, PLR0911, PLR0913 -- the check's answer and what it is applied to
    identifier: UUID,
    service_id: str,
    component_token: UUID | None,
    tenancy: Result[dict[str, Any], str] | None,
    admitted: VirtualminAccount,
    follow_ups: list[str],
) -> dict[str, Any] | None:
    from .tenant_verification import set_tenant_hold  # noqa: PLC0415 -- app cycle

    def queue(kind: str) -> None:
        # Run by the caller once this transaction has committed and any component lease is released.
        follow_ups.append(kind)

    with transaction.atomic():
        locked = _locked_target(identifier, service_id)
        if locked is None:
            lost_refusal = tenancy is not None and tenancy.is_err()
            if lost_refusal and getattr(tenancy, "retriability", None) is not Retriability.RETRIABLE:
                # The migration completed (or left its committed phase) during a refusing check. The refusal is still
                # true of the account if it lives where it was checked: held, and handed to the ordinary reconcile,
                # whose contain branch disables a held active account.
                assert tenancy is not None
                if VirtualminAccount.objects.filter(pk=admitted.pk, server_id=admitted.server_id).exists():
                    set_tenant_hold(admitted.pk, tenancy.unwrap_err())
                queue("now")
                return {"success": False, "action": "migration_policy", "error": tenancy.unwrap_err()}
            return None
        migration, account = locked
        if component_token is not None and migration.lease_token != component_token:
            return {"success": True, "action": "operation_active"}
        if _other_operation(account):
            # Something else took the account during the check; it decides, and the next reconcile checks again.
            return {"success": True, "action": "operation_active"}
        migration.account = account
        try:
            verified = False
            if tenancy is not None:
                refused, verified = _act_on_target_tenancy(migration, account, tenancy)
                if refused is not None:
                    if refused.get("retriable"):
                        # Nothing else would look again (the divergence sweep skips an active, unheld account).
                        queue("recheck")
                    return refused
            policy = current_policy(account)
            if policy.enabled and verified and account.tenant_hold_reason:
                # A refusal committed after this pass was taken: newer evidence, so nothing enables on the older pass.
                queue("recheck")
                return {"success": True, "action": "migration_policy_deferred"}
            if policy.enabled and not verified:
                # Enabled after the check was decided: never enabled unchecked. The next reconcile decides again,
                # gated and with the budget for it.
                queue("now")
                return {"success": True, "action": "migration_policy_deferred"}
            apply_target_policy(migration, policy)
            _record_account_policy(account, policy)
        except (ValueError, RuntimeError) as error:
            return {"success": False, "action": "migration_policy", "error": str(error)}
        if current_policy(account) != policy:
            queue("now")
        return {"success": True, "action": "migration_policy", "enabled": policy.enabled}
