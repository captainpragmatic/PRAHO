"""Leased imported-website orchestration; retained source services never use domain migration callbacks."""

from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from cryptography import x509
from django.db import transaction
from django.utils import timezone

from apps.common.types import Err, Ok, Result, Retriability
from apps.infrastructure.permissions import can_deploy_nodes

from . import account_hostname_service
from .account_hostname_lifecycle import ensure_on_recreated_node
from .account_hostname_service import retire_removed_node_name
from .component_bridge_transport import run_bridge_operation
from .component_cutover import commit_component_cutover
from .component_migration_manifest import ComponentManifest
from .component_migration_transfer import transfer_selected_archive
from .component_migration_transport import component_network_current, run_source_operation
from .component_target_transport import run_target_operation
from .migration_bridge_service import BridgePreparation
from .migration_enabled_state import EnabledPolicy, activation_guard, current_policy, record_activation
from .migration_routing import observe_frontends, prepare_frontend_snapshot
from .virtualmin_migration_models import _TERMINAL_STATUSES, PRE_COMMIT_STATUSES, MigrationBridge, VirtualminMigration
from .virtualmin_migration_service import (
    TTL_POLL_SECONDS,
    DefiniteMigrationFailureError,
    MigrationDeferredError,
    MigrationLeaseLostError,
    VirtualminMigrationService,
)
from .virtualmin_models import VirtualminAccount, VirtualminServer
from .virtualmin_node_capability import destination_refusal

if TYPE_CHECKING:
    from apps.users.models import User

logger = logging.getLogger(__name__)
# A read-only check the node could not run yet (a lock, a native operation): retried, never a refusal.
_TRANSIENT_CHECK = "Tenant check deferred on the target: "
# The pinned check's drift verdict (tenant_verification.REPAIRABLE_DRIFT), matched without importing the module here.
_REPAIRABLE_DRIFT = "The pinned account drifts from the tenant baseline"
_NOT_VERIFIED = "Tenant baseline not verified on the target: "
_FORWARD_PHASES = frozenset({"activating", "bridging", "repointing"})


def _forward_only(migration: VirtualminMigration) -> bool:
    return (
        migration.cutover_committed_at is not None
        or migration.barrier_state.get("component_source_seal_intent") is True
    )


AUTO_CONVERGE_SETTING = "provisioning.component_auto_converge_enabled"


def component_auto_converge_enabled() -> bool:
    """Whether a component activation may converge drift on its pinned target (ADR-0078 section 5). Default off."""
    from apps.settings.services import SettingsService  # noqa: PLC0415 -- settings read at the decision point

    return SettingsService.get_boolean_setting(AUTO_CONVERGE_SETTING, False)


class ComponentMigrationWorker(VirtualminMigrationService):
    """Every remote mutation has its own native identity receipt and current lease guard."""

    # Set once an activation's guarded policy step has sent an enable, whatever its reply.
    _enable_issued = False

    def _state(self, migration: VirtualminMigration, token: UUID, **fields: object) -> None:
        self._store_barrier_state(migration, token, {**migration.barrier_state, **fields})

    @staticmethod
    def _assert_contract(migration: VirtualminMigration) -> None:
        approval, obligation = migration.component_approval, migration.component_source_obligation
        if (
            migration.contract != VirtualminMigration.Contract.IMPORTED_WEB
            or approval is None
            or obligation is None
            or approval.review.account_id != migration.account_id
            or approval.review.source_server_id != migration.source_server_id
            or approval.review.target_server_id != migration.target_server_id
            or obligation.source_server_id != migration.source_server_id
            or hasattr(obligation, "release")
        ):
            raise ValueError(
                "The component worker requires its consumed approval and unresolved retained source obligation"
            )
        ComponentManifest.parse(approval.review.manifest).assert_ready(approved=True)

    def _quiesce(self, migration: VirtualminMigration, token: UUID) -> None:
        # An SFTP session would hold website files the source fence must bind read-only: take the account off the
        # source's SFTP list and end its sessions first (#787, plan 3.6).
        from .sftp_push import fence_account_sftp  # noqa: PLC0415 -- app cycle

        fenced = fence_account_sftp(migration.account, migration.source_server)
        if fenced.is_err():
            # Nothing is held yet: the compensation finishes rolled back, and the account returns to the source's list.
            self._abort(
                migration,
                token,
                DefiniteMigrationFailureError(f"SFTP fence before the component source hold: {fenced.unwrap_err()}"),
            )
            return
        self._state(migration, token, component_source_hold_issued=True)
        run_source_operation(migration, token, "source_hold")
        run_source_operation(migration, token, "source_verify")
        self._move(migration, token, "backing_up")

    def _backup(self, migration: VirtualminMigration, token: UUID) -> None:
        receipt = run_source_operation(migration, token, "source_export")
        self._move(
            migration,
            token,
            "fetching",
            archive_sha256=receipt["export"]["sha256"],
            barrier_state={**migration.barrier_state, "component_export": receipt["export"]},
        )

    def _transfer(self, migration: VirtualminMigration, token: UUID) -> None:
        transfer_selected_archive(self, migration, token)

    def _restore(self, migration: VirtualminMigration, token: UUID) -> None:
        self._move(migration, token, "restoring")
        from .hosting_limit_execution import (  # noqa: PLC0415
            reserve_managed_migration,
        )

        reserved = reserve_managed_migration(migration)
        if reserved.is_err():
            raise ValueError(reserved.unwrap_err())
        self._move(migration, token, "restoring", restore_issued=True)
        prepared = run_target_operation(migration, token, "target_prepare")
        self._state(migration, token, target_domain_id=prepared["target_domain_id"])
        restored = run_target_operation(migration, token, "target_restore")
        self._move(
            migration,
            token,
            "verifying",
            barrier_state={
                **migration.barrier_state,
                "component_target_receipt_sha256": restored["target_receipt_sha256"],
            },
        )

    def _prepare_bridge(self, migration: VirtualminMigration, token: UUID) -> None:
        if migration.pre_migration_snapshot["component_account_name"]:
            named = ensure_on_recreated_node(migration.account, migration.target_server, enabled=False)
            outcome = named.unwrap() if named.is_ok() else None
            if outcome is None or outcome.enabled or not outcome.certificate_installed or not outcome.neutral:
                raise ValueError("The reviewed target account name is not independently neutral and TLS ready")
        self._state(migration, token, component_bridge_source_prepare_issued=True)
        manifest = run_bridge_operation(migration, token, "prepare")
        self._state(migration, token, component_bridge_manifest=manifest, component_bridge_origin_issued=True)
        certificate = run_bridge_operation(migration, token, "origin_install", manifest=manifest)
        if not isinstance(certificate, str) or not certificate:
            raise ValueError("The component bridge has no public origin certificate")
        self._state(migration, token, component_bridge_origin_certificate=certificate)
        run_bridge_operation(migration, token, "origin_verify", origin_certificate=certificate)
        certificates = [
            certificate,
            *(row["public_certificate"] for row in manifest["vhosts"] if row.get("public_certificate")),
        ]
        deadline = min(x509.load_pem_x509_certificate(pem.encode()).not_valid_after_utc for pem in certificates)
        names = tuple(sorted({name for row in manifest["vhosts"] for name in row["names"]}))
        frontend = prepare_frontend_snapshot(migration, BridgePreparation(certificate, deadline, names))
        self._state(migration, token, **frontend, component_bridge_verified=True)

    def _verify(self, migration: VirtualminMigration, token: UUID) -> None:
        if not _forward_only(migration):
            run_source_operation(migration, token, "source_verify")
            target = run_target_operation(migration, token, "target_verify")
            if target["target_receipt_sha256"] != migration.barrier_state.get("component_target_receipt_sha256"):
                raise ValueError("The selected held target changed after restoration")
            self._prepare_bridge(migration, token)
        commit_component_cutover(self, migration, token)

    def _converge_policy(
        self, migration: VirtualminMigration, token: UUID, *, check_enabled: bool = True
    ) -> EnabledPolicy:
        for _attempt in range(2):
            policy = current_policy(migration.account)
            # Every enable is held to a fresh read-only check (ADR-0078 section 5): a payment or domain hold released
            # after the target drifted would otherwise switch it on unverified. Activation checks before this itself.
            if check_enabled and policy.enabled:
                if refusal := self._target_tenancy_refusal(migration):
                    if refusal.startswith(_TRANSIENT_CHECK):
                        # Not judged yet: the target keeps its state and the step runs again shortly.
                        raise MigrationDeferredError(timezone.now() + timedelta(seconds=60), refusal)
                    self._contain_refused_target(migration, token, refusal)
                    raise ValueError(refusal)
                if current_policy(migration.account) != policy:
                    continue  # a hold that arrived during the check is applied, never the stale enable
            self._move(migration, token, migration.status)
            # Recorded before the call: an enable whose reply is lost may have switched the site on.
            self._enable_issued = self._enable_issued or policy.enabled
            run_target_operation(migration, token, "target_policy", enabled=policy.enabled)
            if current_policy(migration.account) == policy:
                return policy
        raise MigrationDeferredError(
            timezone.now() + timedelta(seconds=1), "Hosting policy changed during component activation"
        )

    def _activate(self, migration: VirtualminMigration, token: UUID) -> None:
        from .hosting_limit_execution import (  # noqa: PLC0415 -- Current canonical-target policy completion barrier.
            ensure_managed_limits,
        )

        limits = ensure_managed_limits(migration.account, migration=migration, native_server=migration.target_server)
        if limits.is_err():
            raise ValueError(limits.unwrap_err())
        with activation_guard(migration, token):
            self._record_activation_decision(migration, token)
            enabled = migration.barrier_state.get("component_target_activation_enabled")
            if type(enabled) is not bool:
                raise ValueError("The target activation lost its original explicit enabled policy")
            if migration.barrier_state.get("component_target_activation_native_complete") is not True:
                run_target_operation(migration, token, "target_activate", enabled=enabled)
                self._state(migration, token, component_target_activation_native_complete=True)
        # The activation decision and its confirmed native checkpoint are committed, so a resumed activation replays
        # exactly what the node already did. The ingress fence is released, so the node now converges the account and
        # verifies it, pinned to the target's native id and owner; it runs with no row locked (it can take minutes),
        # this worker's lease keeps the migration, and the guard below re-validates lease, state and account first.
        refusal = self._target_tenancy_refusal(migration, converge=self._auto_converge(migration))
        if refusal is not None:
            # The target the node just activated may serve, so it is switched off, but only while this worker still
            # owns a committed, unrestored account: the guard re-validates that first.
            with activation_guard(migration, token):
                contained = self._contain_refused_target(migration, token, refusal)
            raise self._refused(refusal, contained=contained)
        self._enable_issued = False
        try:
            with activation_guard(migration, token):
                # Enabled only now, through the guarded policy step, and never past a hold that arrived after the verify.
                late_hold = migration.account.tenant_hold_reason
                generation = migration.account.tenant_hold_generation
                if late_hold:
                    # Contained like every other refusal, and committed with the guard: the row then records the
                    # disabled target it is, so the ordinary reconcile enables it only through the gated unsuspend. The
                    # hold that arrived keeps its own reason.
                    contained = self._contain_refused_target(migration, token, late_hold, keep_hold=True)
                else:
                    policy = self._converge_policy(migration, token, check_enabled=False)
                    if not policy.enabled:
                        self._complete_activation(migration, token, policy)
        except Exception as error:
            if not self._enable_issued:
                raise
            # The enable was sent and its outcome is unknown (a lost or malformed reply, a policy change after it):
            # the site may serve the restored configuration unjudged, so it is switched off and held, under a fresh
            # guard, like every other refusal.
            # A policy that kept changing around the enable is only not judged yet: switched off and deferred.
            prefix = _TRANSIENT_CHECK if isinstance(error, MigrationDeferredError) else _NOT_VERIFIED
            refusal = f"{prefix}the outcome of its enable is unknown: {error}"
            with activation_guard(migration, token):
                contained = self._contain_refused_target(migration, token, refusal)
            raise self._refused(refusal, contained=contained) from error
        if late_hold:
            raise self._late_hold(late_hold, contained=contained)
        if policy.enabled:
            # The enable is committed; what now serves is judged with no row locked (ADR-0078 section 5).
            self._judge_served(migration, token, policy, generation)

    def _complete_activation(self, migration: VirtualminMigration, token: UUID, policy: EnabledPolicy) -> None:
        self._state(migration, token, component_target_activation_complete=True)
        record_activation(self, migration, token, policy, "bridging")

    @staticmethod
    def _late_hold(hold: str, *, contained: bool) -> ValueError:
        # Not a failed verify: the verify passed, and the hold stops the activation. A target that could not be
        # switched off stays as it is, logged, for the operator's review like any uncontained refusal.
        unswitched = "" if contained else " (the target could not be switched off)"
        return ValueError(f"A tenant hold arrived before the target was enabled: {hold}{unswitched}")

    def _judge_served(
        self, migration: VirtualminMigration, token: UUID, policy: EnabledPolicy, generation: int
    ) -> None:
        """Judge what serves after the enable, unlocked, then count the activation only if nothing changed meanwhile.

        Virtualmin's enable restores what its disable saved (the shell and password, the vhost's override, cron), so
        the configuration that now serves gets the same pinned read-only check. It runs outside any guard (it is
        bounded by the verify timeout, not by seconds); the guard after it re-validates the lease and the committed,
        unrestored account, and this re-reads the pin, the hold, its generation and the policy before anything counts.
        """
        pin = (str(migration.barrier_state.get("target_domain_id") or ""), migration.account.virtualmin_username)
        served = self._target_tenancy_refusal(migration)
        if (
            served is not None
            and served.startswith(f"{_NOT_VERIFIED}{_REPAIRABLE_DRIFT}")
            and self._auto_converge(migration)
        ):
            # The enable restored what the disable saved (the override, shell or cron): the converge the node would run
            # on that change anyway, once, pinned and unlocked like the first; its verify is the verdict. Holding the
            # account here would only repeat the disable, converge and enable cycle on every resume.
            served = self._target_tenancy_refusal(migration, converge=True)
        late_hold = ""
        with activation_guard(migration, token) as account:
            state = VirtualminMigration.objects.filter(pk=migration.pk).values_list("barrier_state", flat=True).get()
            if served is None and pin != (str(state.get("target_domain_id") or ""), account.virtualmin_username):
                served = f"{_NOT_VERIFIED}its pinned identity changed during the check"
            if account.tenant_hold_reason:
                late_hold = account.tenant_hold_reason
                contained = self._contain_refused_target(migration, token, late_hold, keep_hold=True)
            elif served is None and account.tenant_hold_generation != generation:
                # Something judged the account while it was checked: that verdict is newer than this one.
                served = f"{_TRANSIENT_CHECK}the account's tenant hold changed during the check"
            if served is not None and not late_hold:
                contained = self._contain_refused_target(migration, token, served)
            elif served is None and not late_hold:
                if current_policy(account) != policy:
                    # A suspension that arrived meanwhile is applied now, never the stale enable. An enable stays
                    # the enable just judged: the policy step changes nothing native for it.
                    policy = self._converge_policy(migration, token, check_enabled=False)
                self._complete_activation(migration, token, policy)
        if late_hold:
            raise self._late_hold(late_hold, contained=contained)
        if served is not None:
            raise self._refused(served, contained=contained)

    def _record_activation_decision(self, migration: VirtualminMigration, token: UUID) -> None:
        """Under the activation guard: the decisions an activation records once and every resume keeps."""
        if not migration.barrier_state.get("component_target_activation_issued"):
            self._state(
                migration,
                token,
                component_target_activation_issued=True,
                # Disabled first (ADR-0078 section 5): the restored configuration never serves before the node
                # converges and verifies it below; the policy it was meant to have is recorded with it. An
                # activation issued before this rule keeps the decision it recorded.
                component_target_activation_enabled=False,
                component_target_activation_intended=current_policy(migration.account).enabled
                and not migration.account.tenant_hold_reason,
            )
        if "component_target_auto_converge" not in migration.barrier_state:
            # Read once and recorded with the activation, so every resume keeps the same decision.
            self._state(migration, token, component_target_auto_converge=component_auto_converge_enabled())

    @staticmethod
    def _auto_converge(migration: VirtualminMigration) -> bool:
        """The decision this activation recorded when it was issued; never re-read from the setting."""
        return migration.barrier_state.get("component_target_auto_converge") is True

    @staticmethod
    def _refused(refusal: str, *, contained: bool) -> Exception:
        """What a contained activation refusal raises once its guard has committed."""
        if refusal.startswith(_TRANSIENT_CHECK) and contained:
            # Not judged yet: the checkpoint stands, and the resumed activation checks again, converges and enables
            # the policy it decided (as the bridge and repoint steps defer).
            return MigrationDeferredError(timezone.now() + timedelta(seconds=60), refusal)
        return ValueError(refusal)

    def _contain_refused_target(
        self, migration: VirtualminMigration, token: UUID, refusal: str, *, keep_hold: bool = False
    ) -> bool:
        """Under this worker's lease: switch the refused target off (it may be serving already) and record it held.

        Recorded as the suspended native state it then is, so the ordinary reconcile enables it only through the
        gated unsuspend once the node verifies it. A failed disable leaves the record for the operator's review.
        """
        from .tenant_verification import set_tenant_hold, tenant_hold_message  # noqa: PLC0415 -- app cycle

        transient = refusal.startswith(_TRANSIENT_CHECK)
        # keep_hold: the account is already held (a hold that arrived after a passing verify); it is not rewritten.
        if not transient and not keep_hold:
            set_tenant_hold(migration.account_id, refusal)
        try:
            self._move(migration, token, migration.status)
            run_target_operation(migration, token, "target_policy", enabled=False)
        except (ValueError, RuntimeError, MigrationDeferredError):
            logger.error("🔥 [ComponentMigration] Refused target %s could not be disabled", migration.account.domain)
            if transient and not keep_hold:
                # Not judged and possibly serving: held, so every later enable verifies first.
                set_tenant_hold(migration.account_id, refusal)
            return False
        VirtualminAccount.objects.filter(pk=migration.account_id).update(  # fsm-bypass: observed native state
            status="suspended", status_message=tenant_hold_message(refusal), updated_at=timezone.now()
        )
        from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

        sftp_account_changed(migration.account)
        return True

    @staticmethod
    def _target_tenancy_refusal(migration: VirtualminMigration, *, converge: bool = False) -> str | None:
        """The target account's tenant verdict, pinned to its native id and owner (ADR-0078 section 5).

        converge=True only at activation, after target_activate released the ingress fence: the restored vhost is
        sealed for the fence until then, so an earlier converge could strand the forward-only move. A read-only check
        runs first; the converge follows when that check passed or found bound drift on the pinned account, and any
        other answer stops before a write. The node does not
        enforce the pin: its converge repairs whatever account holds the domain name then, and a receipt for another
        account is refused after the fact and held. Bridge, repoint and committed-target checks stay read-only. A failed converge or remaining drift is a refusal (contained and held for review); an
        answer the node could not give yet is transient.
        """
        from .tenant_verification import verify_account_tenancy  # noqa: PLC0415 -- app cycle

        expect = (str(migration.barrier_state.get("target_domain_id") or ""), migration.account.virtualmin_username)
        server, domain = migration.target_server, migration.account.domain
        steps = [("check", False), ("converge", True)] if converge else [("check", False)]
        for index, (suffix, mutate) in enumerate(steps):
            checked = verify_account_tenancy(server, domain, f"{migration.pk}-{suffix}", converge=mutate, expect=expect)
            if checked.is_ok():
                if mutate or len(steps) == 1:
                    return None
                continue
            if getattr(checked, "retriability", None) is Retriability.RETRIABLE:
                return f"{_TRANSIENT_CHECK}{checked.unwrap_err()}"
            if index == 0 and converge and checked.unwrap_err().startswith(_REPAIRABLE_DRIFT):
                # Drift on the pinned account, from a bound receipt: what the converge is for. Any other answer
                # (another account, a malformed or unbound receipt, a transport failure) stops before any write.
                continue
            return f"{_NOT_VERIFIED}{checked.unwrap_err()}"
        return None

    def _bridge(self, migration: VirtualminMigration, token: UUID) -> None:
        self._converge_policy(migration, token)
        certificate = migration.barrier_state.get("component_bridge_origin_certificate")
        if not isinstance(certificate, str):
            raise ValueError("The committed component bridge lost its pinned public origin trust")
        run_bridge_operation(migration, token, "install", origin_certificate=certificate)
        run_bridge_operation(migration, token, "verify")
        with transaction.atomic():
            bridge = MigrationBridge.objects.select_for_update().get(migration=migration)
            if bridge.status == MigrationBridge.Status.PENDING:
                bridge.activate()
                bridge.save()
            self._move(migration, token, "repointing")

    def _publish_name(self, migration: VirtualminMigration, token: UUID) -> dict[str, Any] | None:
        from apps.infrastructure.dns_agreement import authoritative_agreement  # noqa: PLC0415 -- routing read boundary

        from .account_hostname_models import AccountHostname  # noqa: PLC0415 -- optional name boundary
        from .managed_dns_service import observe_routing  # noqa: PLC0415 -- fenced provider publisher

        expected = migration.pre_migration_snapshot["component_account_name"]
        if not expected:
            return None
        hostname = AccountHostname.objects.get(account=migration.account, retired_at__isnull=True)
        if hostname.fqdn != expected or hostname.target_server_id != migration.target_server_id:
            raise ValueError("The committed component account hostname changed")
        published = account_hostname_service.sync_account_hostname(hostname)
        if published.is_err():
            raise MigrationDeferredError(timezone.now() + timedelta(seconds=TTL_POLL_SECONDS), published.unwrap_err())
        network = migration.pre_migration_snapshot["component_network"]
        agreement = authoritative_agreement(hostname.fqdn, network["target_ipv4"], network["target_ipv6"] or None)
        managed = observe_routing(hostname)
        if not agreement.agreed or managed.is_err() or not managed.unwrap()["agreed"]:
            self._state(migration, token, component_name_dns=asdict(agreement))
            raise MigrationDeferredError(
                timezone.now() + timedelta(seconds=TTL_POLL_SECONDS), "Waiting for committed component hostname routing"
            )
        return managed.unwrap()

    def _repoint(self, migration: VirtualminMigration, token: UUID) -> None:
        self._converge_policy(migration, token)
        bridge = MigrationBridge.objects.get(migration=migration, status=MigrationBridge.Status.ACTIVE)
        route = run_source_operation(migration, token, "source_route")
        self._state(migration, token, component_routing=route)
        managed = self._publish_name(migration, token)
        routing, waiting = observe_frontends(bridge)
        with transaction.atomic():
            bridge = MigrationBridge.objects.select_for_update().get(pk=bridge.pk)
            bridge.evidence = {**bridge.evidence, "routing": routing}
            bridge.save(update_fields=["evidence", "updated_at"])
            self._state(migration, token, frontend_dns=routing)
        if waiting:
            raise MigrationDeferredError(timezone.now() + timedelta(seconds=TTL_POLL_SECONDS), "; ".join(waiting))
        self._complete_component(migration, token, managed)

    def _complete_component(self, migration: VirtualminMigration, token: UUID, managed: dict[str, Any] | None) -> None:
        from .managed_dns_service import routing_is_current_locked  # noqa: PLC0415 -- final publication fence
        from .migration_bridge_cleanup import schedule_bridge_cleanup  # noqa: PLC0415 -- durable retirement scheduling

        with transaction.atomic():
            VirtualminMigration.objects.select_for_update().get(pk=migration.pk)
            account = VirtualminAccount.objects.select_for_update(no_key=True).get(pk=migration.account_id)
            servers = {
                server.pk: server
                for server in VirtualminServer.objects.select_for_update(no_key=True)
                .filter(pk__in=(migration.source_server_id, migration.target_server_id))
                .order_by("pk")
            }
            migration.source_server, migration.target_server = (
                servers[migration.source_server_id],
                servers[migration.target_server_id],
            )
            target = migration.target_server
            if (
                account.server_id != target.pk
                or destination_refusal(target)
                or not component_network_current(migration)
            ):
                raise ValueError("Committed target or admitted network changed before component completion")
            hostname = self._locked_account_name(account, source_id=target.pk)
            if (hostname.fqdn if hostname else "") != migration.pre_migration_snapshot["component_account_name"]:
                raise ValueError("The admitted optional hostname changed before component completion")
            if hostname is not None and (managed is None or not routing_is_current_locked(hostname, managed)):
                raise MigrationDeferredError(
                    timezone.now() + timedelta(seconds=TTL_POLL_SECONDS), "Component DNS generation changed"
                )
            self._move(migration, token, "repointing", dns_converged_at=timezone.now())
            self._finish(migration, token, "completed")
            transaction.on_commit(lambda: schedule_bridge_cleanup(migration.pk), robust=True)

    def _compensate(self, migration: VirtualminMigration, token: UUID) -> None:
        if _forward_only(migration):
            raise ValueError(
                "A sealed component source requires forward reconciliation; never reopen or remove either copy"
            )
        state = migration.barrier_state
        for issued, completed, action in (
            ("component_bridge_source_prepare_issued", "component_bridge_source_removed", "remove"),
            ("component_bridge_origin_issued", "component_bridge_origin_removed", "origin_remove"),
        ):
            if state.get(issued) and not state.get(completed):
                run_bridge_operation(migration, token, action)
                self._state(migration, token, **{completed: True})
        if migration.restore_issued and not migration.barrier_state.get("component_target_removed"):
            run_target_operation(migration, token, "target_remove")
            retired = retire_removed_node_name(migration.account, migration.target_server)
            if retired.is_err():
                raise ValueError("Target optional-name private cleanup is unproven: " + retired.unwrap_err())
            self._state(migration, token, component_target_removed=True)
        if state.get("component_source_hold_issued") and not migration.barrier_state.get("component_source_released"):
            run_source_operation(migration, token, "source_release")
            self._state(migration, token, component_source_released=True)
        self._finish(migration, token, "rolled_back", migration.error_detail)

    def execute(self, migration: VirtualminMigration, lease_token: UUID) -> Result[VirtualminMigration, str]:
        handlers = {
            "pending": self._begin,
            "quiescing": self._quiesce,
            "backing_up": self._backup,
            "fetching": self._transfer,
            "pushing": self._transfer,
            "restoring": self._restore_with_notification_policy,
            "verifying": self._verify,
            "activating": self._activate,
            "bridging": self._bridge,
            "repointing": self._repoint,
            "compensating": self._compensate,
        }
        try:
            self._assert_contract(migration)
            if migration.resume_after is not None:
                self._move(migration, lease_token, migration.status, resume_after=None)
            while migration.status in handlers and not migration.parked_phase:
                if not migration.renew_lease(lease_token, self.lease_ttl):
                    raise MigrationLeaseLostError("Component worker lease expired or ownership changed")
                migration.refresh_from_db()
                if migration.cancel_requested and not _forward_only(migration):
                    if migration.status == "pending":
                        self._finish(
                            migration, lease_token, "failed", "Component migration cancelled before source holds"
                        )
                        break
                    if migration.status in PRE_COMMIT_STATUSES:
                        self._move(migration, lease_token, "compensating", error_detail="Component migration cancelled")
                phase = migration.status
                handlers[phase](migration, lease_token)
                if phase in PRE_COMMIT_STATUSES and migration.status not in {phase, *_TERMINAL_STATUSES}:
                    raise MigrationDeferredError(
                        timezone.now() + timedelta(seconds=1), "Continue the component migration checkpoint"
                    )
        except MigrationDeferredError as deferral:
            self._defer(migration, lease_token, deferral)
        except Exception as error:
            logger.exception("🔥 [ComponentMigration] Native checkpoint needs review: %s", migration.pk)
            migration.refresh_from_db()
            if not migration.renew_lease(lease_token, self.lease_ttl):
                return Err("Component worker lease lost; current owner must reconcile its native receipts")
            if migration.status == "compensating":
                self._park_compensation(migration, lease_token, str(error))
            else:
                self._move(migration, lease_token, migration.status, parked_phase=migration.status)
                self._finish(migration, lease_token, "needs_review", str(error))
        return Ok(migration)


def resolve_component_migration(
    migration: VirtualminMigration, *, actor: User | None, note: str
) -> Result[VirtualminMigration, str]:
    if actor is None or not actor.is_active or not can_deploy_nodes(actor) or not note.strip():
        return Err("An active deployment operator and an explicit native receipt review are required")
    engine, token = ComponentMigrationWorker(), uuid4()
    if not migration.acquire_lease(token, engine.lease_ttl):
        return Err("A worker currently owns this component migration; retry shortly")
    try:
        migration.refresh_from_db()
        engine._assert_contract(migration)
        if migration.status not in {"needs_review", "compensating"}:
            return Err("Only an interrupted component migration can be resolved manually")
        if migration.cutover_committed_at is not None:
            phase = migration.parked_phase if migration.parked_phase in _FORWARD_PHASES else "activating"
        else:
            phase = "verifying" if _forward_only(migration) else "compensating"
        with transaction.atomic():
            engine._move(
                migration,
                token,
                phase,
                parked_phase="",
                error_detail="Native component receipts reviewed: " + note.strip(),
            )
            engine._audit(migration, "keep_target" if _forward_only(migration) else "keep_source", actor=actor)
            migration.transition(token, phase, phase, lease_token=None, worker_lease_expires_at=None)
            transaction.on_commit(lambda: engine._enqueue(migration.pk))
        return Ok(migration)
    except ValueError as error:
        return Err(str(error))
    finally:
        migration.refresh_from_db()
        migration.transition(token, migration.status, migration.status, lease_token=None, worker_lease_expires_at=None)
