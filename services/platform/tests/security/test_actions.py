"""Issued action identities never turn uncertain remote application into a blind retry."""

import json
from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch
from uuid import UUID, uuid4, uuid5

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import InterfaceError
from django.db.models import ProtectedError
from django.test import TestCase, override_settings

from apps.audit.models import AuditEvent
from apps.common import crowdsec_transport as gateway
from apps.security import (
    action_repos,
    action_services,
    action_tasks,
    action_transport,
    replication,
    services,
    transport,
)
from apps.security.addresses import address_bounds
from apps.security.models import (
    SecurityActionRequest,
    SecurityActionTarget,
    SecurityAllowlist,
    SecurityDecision,
    SecurityDecisionSuppression,
    SecurityManagedDecision,
    SecurityReplication,
    SecuritySource,
    SecuritySyncState,
)
from apps.users.models import User
from tests.security.action_fixtures import ActionFixture, ActionPeer, approve_replication, prepare_replication


def source_config(source: SecuritySource) -> services.SourceConfiguration:
    return services.SourceConfiguration(
        kind=source.kind,
        transport=source.transport,
        hostname=source.hostname,
        port=source.port,
        host_keys=source.host_keys,
        installation_id=source.installation_id,
        configuration_digest=source.configuration_digest,
        sync_enabled=source.sync_enabled,
        virtualmin_server_id=source.virtualmin_server_id,
    )


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True)
class SecurityActionTests(ActionFixture, TestCase):
    def test_real_gateway_schema_adapter_and_canonical_digest_bind_the_issued_target(self) -> None:
        target = self.issue().targets.get()
        self.assertEqual(target.payload_digest, gateway.canonical_action_digest(target.operation, target.payload))

        def peer(endpoint, raw):
            request = json.loads(raw)
            self.assertEqual(request["request_id"], str(target.request_id))
            self.assertEqual(request["payload"], target.payload)
            return {
                **{key: value for key, value in request.items() if key != "payload"},
                "result": self.receipt(target),
            }

        with patch("apps.common.crowdsec_transport.remote_rpc", side_effect=peer):
            result = action_transport.send_request(
                transport.capture_connection(self.source), target.operation, target.payload, target.request_id
            )
        self.assertEqual(result["status"], "succeeded")

    def test_issuance_is_persisted_and_idempotency_never_renews_portal_expiry(self) -> None:
        key = uuid4()
        request = self.issue(idempotency_key=key)
        target = request.targets.get()
        self.assertEqual(target.expires_at, request.created_at + timedelta(minutes=5))
        with patch("django.utils.timezone.now", return_value=self.now + timedelta(minutes=1)):
            self.assertEqual(self.issue(idempotency_key=key).pk, request.pk)
        target.refresh_from_db()
        self.assertEqual(target.expires_at, request.created_at + timedelta(minutes=5))
        self.assertEqual(SecurityActionTarget.objects.count(), 1)
        with self.assertRaises(ValidationError):
            action_services.issue_ban(
                actor=self.admin,
                reason="Different payload",
                idempotency_key=key,
                source_ids=[self.source.pk],
                scope="ip",
                value="198.51.100.8",
                duration_seconds=3600,
            )

    def test_only_admin_can_create_and_simulation_refuses_new_bans(self) -> None:
        support = User.objects.create_user(email="actions-support@example.test", staff_role="support")
        with self.assertRaises(PermissionDenied):
            action_services.issue_ban(
                actor=support,
                reason="Attack",
                idempotency_key=uuid4(),
                source_ids=[self.source.pk],
                scope="ip",
                value="198.51.100.8",
                duration_seconds=120,
            )
        state = SecuritySyncState.objects.get(source=self.source)
        state.health["simulation"] = True
        state.save(update_fields=["health"])
        with self.assertRaises(ValidationError):
            self.issue()

    def test_timeout_after_dispatch_stays_unknown_and_next_work_only_reads_receipt(self) -> None:
        target = self.issue().targets.get()
        with patch(
            "apps.security.action_transport.send_request", side_effect=TimeoutError("after remote application")
        ) as call:
            action_tasks.run_target(str(target.pk))
        target.refresh_from_db()
        self.assertEqual(target.state, "unknown")
        self.assertIsNotNone(target.dispatched_at)
        with patch(
            "apps.security.action_transport.send_request", return_value={"status": "unknown", "evidence": "no_receipt"}
        ) as call:
            action_tasks.run_target(str(target.pk))
        self.assertEqual(call.call_args.args[1], "receipt_get")
        target.refresh_from_db()
        self.assertEqual(target.state, "unknown")
        self.assertEqual(SecurityActionRequest.objects.get(pk=target.action_id).status, "unknown")

    def test_duplicate_claims_and_reconfiguration_fence_a_prepared_dispatch(self) -> None:
        target = self.issue().targets.get()
        first = action_repos.claim_target(target.pk)
        self.assertIsNotNone(first)
        self.assertIsNone(action_repos.claim_target(target.pk))
        first = action_repos.consume_target(target.pk, first.token)
        self.assertIsNotNone(first)
        services.reconfigure_source(self.source.pk, replace(self.config, hostname="changed.example.test"), self.admin)
        self.assertFalse(action_repos.mark_dispatched(first))
        target.refresh_from_db()
        self.assertEqual(target.state, "superseded")
        self.assertEqual(SecurityActionRequest.objects.get(pk=target.action_id).status, "superseded")

    def test_elapsed_undispatched_batch_is_expired_without_claiming_verified_completion(self) -> None:
        target = self.issue().targets.get()
        with (
            patch("django.utils.timezone.now", return_value=self.now + timedelta(minutes=6)),
            patch("apps.security.action_transport.send_request") as rpc,
        ):
            action_tasks.run_target(str(target.pk))
        rpc.assert_not_called()
        self.assertEqual(SecurityActionRequest.objects.get(pk=target.action_id).status, "expired")

    def test_mixed_verified_and_unapplied_targets_are_partial(self) -> None:
        prepare_replication(self)
        request = action_services.issue_ban(
            actor=self.admin,
            reason="Confirmed multi-host attack",
            idempotency_key=uuid4(),
            source_ids=[self.source.pk, self.target.pk],
            scope="ip",
            value="198.51.100.8",
            duration_seconds=120,
        )
        verified = request.targets.get(source=self.source)
        skipped = request.targets.get(source=self.target)
        with patch("apps.security.action_transport.send_request", return_value=self.receipt(verified)):
            action_tasks.run_target(str(verified.pk))
        services.retire_source(self.target.pk, self.admin)
        action_tasks.run_target(str(skipped.pk))
        request.refresh_from_db()
        self.assertEqual(request.status, "partial")

    def test_dispatch_claims_before_enqueue_and_rolled_back_dispatch_never_publishes(self) -> None:
        target = self.issue().targets.get()
        with patch("apps.security.action_tasks.async_task") as queue:
            with self.captureOnCommitCallbacks(execute=False) as callbacks:
                self.assertEqual(action_tasks.dispatch_actions()["queued"], 1)
                self.assertEqual(action_tasks.dispatch_actions()["queued"], 0)
            queue.assert_not_called()
            self.assertEqual(len(callbacks), 1)
            callbacks[0]()
            queue.assert_called_once()
        target.refresh_from_db()
        self.assertEqual(target.claim_phase, "queued")

    @override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=False)
    def test_disabled_mutation_facility_rejects_new_staff_issuance(self) -> None:
        with self.assertRaises(ValidationError):
            self.issue()
        self.assertFalse(SecurityActionRequest.objects.exists())

    def test_queue_connection_failure_invalidates_the_undispatched_claim(self) -> None:
        target = self.issue().targets.get()
        claim = action_repos.claim_target(target.pk)
        self.assertIsNotNone(claim)
        with patch("apps.security.action_tasks.async_task", side_effect=InterfaceError("fixture queue disconnected")):
            action_tasks._enqueue(claim)
        target.refresh_from_db()
        self.assertIsNone(target.claim_token)
        self.assertIsNone(target.dispatched_at)
        with patch("apps.security.action_transport.send_request") as rpc:
            result = action_tasks.execute_claim(str(target.pk), str(claim.token))
        self.assertEqual(result["state"], "superseded")
        rpc.assert_not_called()

    def test_disabling_mutations_keeps_existing_unknown_receipt_reads_available(self) -> None:
        target = self.issue().targets.get()
        with patch("apps.security.action_transport.send_request", side_effect=TimeoutError("after application")):
            action_tasks.run_target(str(target.pk))
        with (
            override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=False),
            patch(
                "apps.security.action_transport.send_request",
                return_value={"status": "unknown", "evidence": "no_receipt"},
            ) as rpc,
        ):
            action_tasks.run_target(str(target.pk))
        self.assertEqual(rpc.call_count, 1)
        self.assertEqual(rpc.call_args.args[1], "receipt_get")

    def test_positive_readonly_late_create_evidence_allows_only_same_revoke_replay(self) -> None:
        prepare_replication(self)
        request = action_services.issue_revoke(
            actor=self.admin,
            reason="Remove confirmed false positive",
            idempotency_key=uuid4(),
            decision_id=self.decision.pk,
        )
        target = request.targets.get()
        uncertain = self.receipt(target, status="unknown", evidence="mutation_uncertain")
        with patch("apps.security.action_transport.send_request", return_value=uncertain):
            action_tasks.run_target(str(target.pk))
        with patch("apps.security.action_transport.send_request", side_effect=[uncertain, self.receipt(target)]) as rpc:
            action_tasks.run_target(str(target.pk))
        self.assertEqual([call.args[1] for call in rpc.call_args_list], ["receipt_get", "revoke"])
        self.assertEqual(rpc.call_args_list[1].args[3], target.request_id)
        self.assertEqual(rpc.call_args_list[1].args[2], target.payload)
        target.refresh_from_db()
        self.assertEqual(target.state, "succeeded")

    def test_revoke_replay_keeps_unknown_if_enrollment_changes_after_receipt_read(self) -> None:
        prepare_replication(self)
        target = action_services.issue_revoke(
            actor=self.admin, reason="Remove false positive", idempotency_key=uuid4(), decision_id=self.decision.pk
        ).targets.get()
        uncertain = self.receipt(target, status="unknown", evidence="mutation_uncertain")
        with patch("apps.security.action_transport.send_request", return_value=uncertain):
            action_tasks.run_target(str(target.pk))

        def changed(*args):
            services.reconfigure_source(
                self.source.pk, replace(self.config, hostname="reviewed-new.example.test"), self.admin
            )
            return uncertain

        with patch("apps.security.action_transport.send_request", side_effect=changed) as rpc:
            action_tasks.run_target(str(target.pk))
        self.assertEqual(rpc.call_count, 1)
        target.refresh_from_db()
        self.assertEqual(target.state, "unknown")

    def test_allowlist_replacement_rejects_stale_staff_forms_but_replayed_identity_is_stable(self) -> None:
        key = uuid4()
        first = action_services.replace_allowlist(
            actor=self.admin,
            reason="Protect support network",
            idempotency_key=key,
            source_id=self.source.pk,
            cidrs=["198.51.100.8/32"],
            expected_revision=0,
        )
        second = action_services.replace_allowlist(
            actor=self.admin,
            reason="Protect current network",
            idempotency_key=uuid4(),
            source_id=self.source.pk,
            cidrs=["203.0.113.8/32"],
            expected_revision=1,
        )
        with self.assertRaises(ValidationError):
            action_services.replace_allowlist(
                actor=self.admin,
                reason="Stale browser form",
                idempotency_key=uuid4(),
                source_id=self.source.pk,
                cidrs=[],
                expected_revision=0,
            )
        replay = action_services.replace_allowlist(
            actor=self.admin,
            reason="Protect support network",
            idempotency_key=key,
            source_id=self.source.pk,
            cidrs=["198.51.100.8/32"],
            expected_revision=0,
        )
        self.assertEqual(replay.pk, first.pk)
        self.assertEqual(second.targets.get().revision, 2)

    def test_observed_late_allowlist_overlap_can_be_repaired_without_replaying_any_create(self) -> None:
        target = action_services.replace_allowlist(
            actor=self.admin,
            reason="Protect customer address",
            idempotency_key=uuid4(),
            source_id=self.source.pk,
            cidrs=["198.51.100.8/32"],
        ).targets.get()
        uncertain = self.receipt(target, status="unknown", evidence="mutation_uncertain")
        with patch("apps.security.action_transport.send_request", return_value=uncertain):
            action_tasks.run_target(str(target.pk))
        with patch("apps.security.action_transport.send_request", side_effect=[uncertain, self.receipt(target)]) as rpc:
            action_tasks.run_target(str(target.pk))
        self.assertEqual([call.args[1] for call in rpc.call_args_list], ["receipt_get", "allowlist_replace"])
        self.assertEqual(rpc.call_args_list[1].args[3], target.request_id)

    def test_newer_desired_allowlist_does_not_erase_an_uncertain_predecessor(self) -> None:
        target = action_services.replace_allowlist(
            actor=self.admin,
            reason="Protect first address",
            idempotency_key=uuid4(),
            source_id=self.source.pk,
            cidrs=["198.51.100.8/32"],
        ).targets.get()
        with patch("apps.security.action_transport.send_request", side_effect=TimeoutError("after application")):
            action_tasks.run_target(str(target.pk))
        action_services.replace_allowlist(
            actor=self.admin,
            reason="Protect new address",
            idempotency_key=uuid4(),
            source_id=self.source.pk,
            cidrs=["203.0.113.8/32"],
        )
        uncertain = self.receipt(target, status="unknown", evidence="mutation_uncertain")
        with patch("apps.security.action_transport.send_request", return_value=uncertain) as rpc:
            action_tasks.run_target(str(target.pk))
        self.assertEqual(rpc.call_count, 1)
        target.refresh_from_db()
        self.assertEqual(target.state, "unknown")


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True, PRAHO_CROWDSEC_REPLICATION_ENABLED=True)
class InaccessibleReplicaRevokeTests(ActionFixture, TestCase):
    """A replica host that can no longer be reached never blocks or falsely completes a revoke."""

    def replicated(self) -> SecurityActionRequest:
        prepare_replication(self)
        approve_replication(self)
        created = replication.replicate_decision(self.decision.pk)
        self.assertEqual(len(created), 1)
        return created[0]

    def revoke(self) -> SecurityActionRequest:
        return action_services.issue_revoke(
            actor=self.admin, reason="Confirmed false positive", idempotency_key=uuid4(), decision_id=self.decision.pk
        )

    def run_all(self, action: SecurityActionRequest) -> None:
        with patch("apps.security.action_transport.send_request", side_effect=ActionPeer(self)):
            for target in action.targets.all():
                action_tasks.run_target(str(target.pk))
        action.refresh_from_db()

    def test_retired_replica_target_after_key_rotation_still_revokes_reachable_targets(self) -> None:
        self.replicated()
        services.retire_source(self.target.pk, self.admin)
        self.key.write_bytes(b"rotated gateway identity")
        services.reconfigure_source(self.source.pk, self.config, self.admin)
        action = self.revoke()
        live = action.targets.get(source=self.source)
        self.assertEqual(live.state, "issued")
        unreachable = action.targets.get(source=self.target)
        self.assertEqual(unreachable.state, "unverifiable")
        self.assertEqual(unreachable.evidence, {"local": "unverifiable", "evidence": "target_retired"})
        replica = SecurityReplication.objects.get()
        self.assertEqual(replica.revision, 2)
        self.assertEqual(replica.revoke_target_id, unreachable.pk)

    def test_drifted_live_replica_binding_is_recorded_unverifiable_not_refused(self) -> None:
        self.replicated()
        self.key.write_bytes(b"rotated gateway identity")
        services.reconfigure_source(self.source.pk, self.config, self.admin)
        action = self.revoke()
        self.assertEqual(action.targets.get(source=self.source).state, "issued")
        drifted = action.targets.get(source=self.target)
        self.assertEqual(drifted.state, "unverifiable")
        self.assertEqual(drifted.evidence["evidence"], "binding_changed")
        self.assertEqual(SecurityReplication.objects.get().revision, 2)

    def test_unexpired_retired_replica_keeps_revoke_unverified_until_its_expiry(self) -> None:
        self.replicated()
        services.retire_source(self.target.pk, self.admin)
        action = self.revoke()
        self.run_all(action)
        self.assertEqual(action.status, "unverified")
        replica = SecurityReplication.objects.get()
        with patch("django.utils.timezone.now", return_value=replica.expires_at - timedelta(seconds=1)):
            action_tasks.dispatch_actions()
        action.refresh_from_db()
        self.assertEqual(action.status, "unverified")
        with patch("django.utils.timezone.now", return_value=replica.expires_at):
            action_tasks.dispatch_actions()
        action.refresh_from_db()
        self.assertEqual(action.status, "complete")

    def test_a_revoke_with_every_host_retired_is_unverified_and_settles_through_the_dispatcher(self) -> None:
        self.replicated()
        services.retire_source(self.target.pk, self.admin)
        services.retire_source(self.source.pk, self.admin)
        action = self.revoke()
        self.assertEqual(set(action.targets.values_list("state", flat=True)), {"unverifiable"})
        action.refresh_from_db()
        self.assertEqual(action.status, "unverified")
        last = max(action.targets.values_list("expires_at", flat=True))
        with patch("django.utils.timezone.now", return_value=last - timedelta(seconds=1)):
            action_tasks.dispatch_actions()
        action.refresh_from_db()
        self.assertEqual(action.status, "unverified")
        with patch("django.utils.timezone.now", return_value=last):
            action_tasks.dispatch_actions()
        action.refresh_from_db()
        self.assertEqual(action.status, "complete")

    def test_expired_replica_needs_no_revoke_target_and_success_is_complete(self) -> None:
        created = self.replicated()
        with patch("apps.security.action_transport.send_request", side_effect=ActionPeer(self)):
            action_tasks.run_target(str(created.targets.get().pk))
        with patch("django.utils.timezone.now", return_value=self.now + timedelta(minutes=6)):
            action = self.revoke()
            self.assertEqual(list(action.targets.values_list("source_id", flat=True)), [self.source.pk])
            self.run_all(action)
        self.assertEqual(action.status, "complete")
        self.assertEqual(SecurityReplication.objects.get().revision, 2)

    def test_reachable_replica_expiring_before_dispatch_still_completes_the_revoke(self) -> None:
        self.replicated()
        action = self.revoke()
        replica = SecurityReplication.objects.get()
        with patch("django.utils.timezone.now", return_value=replica.expires_at):
            self.run_all(action)
        self.assertEqual(SecurityActionTarget.objects.get(pk=replica.revoke_target_id).state, "expired")
        self.assertEqual(action.status, "complete")

    def test_requests_still_waiting_on_an_unexpired_replica_never_starve_the_settle_sweep(self) -> None:
        self.replicated()
        services.retire_source(self.target.pk, self.admin)
        settled = self.revoke()
        self.run_all(settled)
        expiry = SecurityReplication.objects.get().expires_at
        for index in range(25):
            blocked = SecurityActionRequest.objects.create(
                pk=UUID(int=index + 1),
                kind="revoke",
                idempotency_key=uuid4(),
                payload={},
                payload_digest="0" * 64,
                reason="Waiting on a node copy",
                status="unverified",
            )
            for lapse in (expiry - timedelta(minutes=1), expiry + timedelta(hours=4)):
                SecurityActionTarget.objects.create(
                    action=blocked,
                    source=self.target,
                    operation="revoke",
                    payload={},
                    payload_digest="0" * 64,
                    source_generation=1,
                    connection_identity="",
                    provenance_id=uuid4(),
                    expires_at=lapse,
                    state="unverifiable",
                )
        self.assertLess(SecurityActionRequest.objects.filter(status="unverified").order_by("pk").first().pk, settled.pk)
        with patch("django.utils.timezone.now", return_value=expiry):
            action_tasks.dispatch_actions()
        settled.refresh_from_db()
        self.assertEqual(settled.status, "complete")
        self.assertEqual(SecurityActionRequest.objects.filter(status="unverified").count(), 25)


class ActionRequestParentTests(TestCase):
    def test_a_child_request_links_to_its_parent_and_the_parent_cannot_be_deleted_under_it(self) -> None:
        def request(kind: str) -> SecurityActionRequest:
            return SecurityActionRequest.objects.create(
                kind=kind, idempotency_key=uuid4(), payload={}, payload_digest="0" * 64, reason="Linked intent"
            )

        parent = request("revoke")
        child = request("allowlist")
        child.parent = parent
        child.save(update_fields=["parent", "updated_at"])
        self.assertEqual(list(parent.children.all()), [child])
        self.assertIsNone(parent.parent)
        with self.assertRaises(ProtectedError):
            parent.delete()


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True, PRAHO_CROWDSEC_REPLICATION_ENABLED=True)
class RevokeAndAllowlistTests(ActionFixture, TestCase):
    """One audited staff intent revokes a decision and allowlists its address on that decision's sources."""

    def setUp(self) -> None:
        super().setUp()
        prepare_replication(self)
        approve_replication(self)
        self.assertEqual(len(replication.replicate_decision(self.decision.pk)), 1)

    def combined(
        self,
        *,
        key: UUID | None = None,
        actor: User | None = None,
        reason: str = "Confirmed false positive",
        decision_id: UUID | None = None,
    ) -> SecurityActionRequest:
        return action_services.revoke_and_allowlist(
            actor=actor or self.admin,
            reason=reason,
            idempotency_key=key or uuid4(),
            decision_id=decision_id or self.decision.pk,
        )

    def local_decision(self, value: str, *, scope: str = "ip", **changes: object) -> SecurityDecision:
        bounds = address_bounds(scope, value)
        fields = {
            "source": self.source,
            "remote_id": 700 + SecurityDecision.objects.count(),
            "source_created_at": self.now,
            "expires_at": self.now + timedelta(hours=4),
            "scenario": "crowdsecurity/ssh-bf",
            "type": "ban",
            "scope": scope,
            "value": value,
            "origin": "crowdsec",
            "address_family": bounds.address_family,
            "network_start": bounds.network_start,
            "network_end": bounds.network_end,
            **changes,
        }
        return SecurityDecision.objects.create(**fields)

    def rows(self) -> tuple[int, int, int, int]:
        return (
            SecurityActionRequest.objects.count(),
            SecurityDecisionSuppression.objects.count(),
            SecurityAllowlist.objects.count(),
            AuditEvent.objects.count(),
        )

    def allowlisted(self, source: SecuritySource) -> list[str]:
        desired = SecurityAllowlist.objects.filter(source=source).first()
        return desired.cidrs if desired else []

    def test_only_admin_can_issue_and_a_refusal_writes_nothing(self) -> None:
        before = self.rows()
        for role in ("support", "manager"):
            actor = User.objects.create_user(email=f"combined-{role}@example.test", staff_role=role)
            with self.assertRaises(PermissionDenied):
                self.combined(actor=actor)
        self.assertEqual(self.rows(), before)

    def test_children_allowlist_the_address_on_the_origin_and_its_live_replica(self) -> None:
        key = uuid4()
        parent = self.combined(key=key)
        self.assertEqual(parent.kind, "revoke")
        self.assertEqual(parent.idempotency_key, key)
        self.assertEqual(parent.payload["payload"]["mode"], "revoke_and_allowlist")
        children = list(parent.children.order_by("payload__payload__source"))
        self.assertEqual({child.kind for child in children}, {"allowlist"})
        self.assertEqual(
            {child.payload["payload"]["source"] for child in children}, {str(self.source.pk), str(self.target.pk)}
        )
        for child in children:
            self.assertEqual(child.idempotency_key, uuid5(key, f"allowlist:{child.payload['payload']['source']}"))
            self.assertEqual(child.targets.get().operation, "allowlist_replace")
        self.assertEqual(self.allowlisted(self.source), ["198.51.100.8/32"])
        self.assertEqual(self.allowlisted(self.target), ["198.51.100.8/32"])
        self.assertTrue(SecurityDecisionSuppression.objects.filter(decision=self.decision, action=parent).exists())

    def test_a_retired_replica_is_not_a_recipient(self) -> None:
        services.retire_source(self.target.pk, self.admin)
        parent = self.combined()
        self.assertEqual([child.payload["payload"]["source"] for child in parent.children.all()], [str(self.source.pk)])
        self.assertEqual(parent.targets.get(source=self.target).state, "unverifiable")

    def test_a_retired_origin_is_not_a_recipient(self) -> None:
        services.retire_source(self.source.pk, self.admin)
        parent = self.combined()
        self.assertEqual([child.payload["payload"]["source"] for child in parent.children.all()], [str(self.target.pk)])

    def test_no_live_recipient_refuses_and_writes_nothing(self) -> None:
        services.retire_source(self.source.pk, self.admin)
        services.retire_source(self.target.pk, self.admin)
        before = self.rows()
        with self.assertRaises(ValidationError):
            self.combined()
        self.assertEqual(self.rows(), before)

    def test_replay_returns_the_same_parent_even_after_the_list_or_recipients_changed(self) -> None:
        key = uuid4()
        parent = self.combined(key=key)
        action_services.replace_allowlist(
            actor=self.admin,
            reason="Narrow the staff list",
            idempotency_key=uuid4(),
            source_id=self.source.pk,
            cidrs=[],
        )
        services.retire_source(self.target.pk, self.admin)
        before = self.rows()
        self.assertEqual(self.combined(key=key).pk, parent.pk)
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.allowlisted(self.source), [])

    def test_replay_after_the_decision_ended_or_expired_returns_the_original(self) -> None:
        key = uuid4()
        parent = self.combined(key=key)
        SecurityDecision.objects.filter(pk=self.decision.pk).update(ended_at=self.now)
        self.assertEqual(self.combined(key=key).pk, parent.pk)
        SecurityDecision.objects.filter(pk=self.decision.pk).update(ended_at=None, expires_at=self.now)
        self.assertEqual(self.combined(key=key).pk, parent.pk)

    def test_a_different_actor_reason_decision_or_mode_under_the_same_key_is_refused(self) -> None:
        key = uuid4()
        self.combined(key=key)
        other_admin = User.objects.create_user(email="combined-other@example.test", staff_role="admin")
        other = self.local_decision("203.0.113.9")
        for changes in ({"actor": other_admin}, {"reason": "A different explanation"}, {"decision_id": other.pk}):
            with self.assertRaises(ValidationError):
                self.combined(key=key, **changes)
        with self.assertRaises(ValidationError):
            action_services.issue_revoke(
                actor=self.admin, reason="Confirmed false positive", idempotency_key=key, decision_id=self.decision.pk
            )
        plain = uuid4()
        action_services.issue_revoke(
            actor=self.admin, reason="Confirmed false positive", idempotency_key=plain, decision_id=other.pk
        )
        with self.assertRaises(ValidationError):
            self.combined(key=plain, decision_id=other.pk)
        self.assertEqual(SecurityActionRequest.objects.filter(kind="revoke").count(), 2)

    def test_plain_revoke_payload_and_digest_are_unchanged_by_the_mode_binding(self) -> None:
        action = action_services.issue_revoke(
            actor=self.admin, reason="Confirmed false positive", idempotency_key=uuid4(), decision_id=self.decision.pk
        )
        self.assertEqual(
            action.payload["payload"],
            {"decision": str(self.decision.pk), "requested_decision": str(self.decision.pk)},
        )

    def test_range_expired_ended_and_unresolved_decisions_are_refused(self) -> None:
        candidates = [
            self.local_decision("203.0.113.0/24", scope="range"),
            self.local_decision("203.0.113.10", expires_at=self.now - timedelta(seconds=1)),
            self.local_decision("203.0.113.11", ended_at=self.now),
        ]
        before = self.rows()
        for candidate in candidates:
            with self.assertRaises(ValidationError):
                self.combined(decision_id=candidate.pk)
        self.assertEqual(self.rows(), before)

    def test_unresolved_replica_mapping_is_refused(self) -> None:
        admitted = SecurityReplication.objects.get()
        clicked = self.local_decision("198.51.100.8", source=self.target, remote_id=90)
        SecurityManagedDecision.objects.create(
            source=self.target,
            remote_id=90,
            provenance_id=admitted.provenance_id,
            issuing_target=admitted.create_target,
        )
        SecurityReplication.objects.filter(pk=admitted.pk).update(decision=None)
        before = self.rows()
        with self.assertRaises(ValidationError):
            self.combined(decision_id=clicked.pk)
        self.assertEqual(self.rows(), before)

    def test_a_decision_ending_during_the_lock_wait_is_refused(self) -> None:
        original = action_services._lock_revoke_sources

        def ended_while_waiting(decision: SecurityDecision) -> dict[UUID, SecuritySource]:
            SecurityDecision.objects.filter(pk=self.decision.pk).update(ended_at=self.now)
            return original(decision)

        before = self.rows()
        with (
            patch("apps.security.action_services._lock_revoke_sources", side_effect=ended_while_waiting),
            self.assertRaises(ValidationError),
        ):
            self.combined()
        self.assertEqual(self.rows(), before)

    def test_ipv6_gets_a_host_prefix_and_an_ipv4_mapped_address_becomes_ipv4(self) -> None:
        for value, expected in (("2001:db8::8", "2001:db8::8/128"), ("::ffff:198.51.100.77", "198.51.100.77/32")):
            self.combined(decision_id=self.local_decision(value).pk)
            self.assertIn(expected, self.allowlisted(self.source))

    def test_an_existing_entry_at_capacity_succeeds_but_a_real_overflow_rolls_everything_back(self) -> None:
        full = [f"10.0.{index // 256}.{index % 256}/32" for index in range(action_services.MAX_CIDRS - 1)]
        for source in (self.source, self.target):
            action_services.replace_allowlist(
                actor=self.admin,
                reason="Fill",
                idempotency_key=uuid4(),
                source_id=source.pk,
                cidrs=[*full, "198.51.100.8/32"],
            )
        parent = self.combined()
        self.assertEqual(parent.children.count(), 2)
        overflow = self.local_decision("203.0.113.12")
        before = self.rows()
        with self.assertRaises(ValidationError):
            self.combined(decision_id=overflow.pk)
        self.assertEqual(self.rows(), before)
        self.assertFalse(SecurityDecisionSuppression.objects.filter(decision=overflow).exists())

    def test_clicking_a_replica_allowlists_the_original_sources_and_records_both_ids(self) -> None:
        admitted = SecurityReplication.objects.get()
        clicked = self.local_decision("198.51.100.8", source=self.target, remote_id=90, origin="cscli")
        SecurityManagedDecision.objects.create(
            source=self.target,
            remote_id=90,
            provenance_id=admitted.provenance_id,
            issuing_target=admitted.create_target,
        )
        parent = self.combined(decision_id=clicked.pk)
        self.assertEqual(parent.decision_id, self.decision.pk)
        self.assertEqual(parent.payload["payload"]["requested_decision"], str(clicked.pk))
        self.assertEqual(
            {child.payload["payload"]["source"] for child in parent.children.all()},
            {str(self.source.pk), str(self.target.pk)},
        )

    def test_a_replica_mapping_published_during_the_lock_wait_is_followed_to_the_original(self) -> None:
        admitted = SecurityReplication.objects.get()
        clicked = self.local_decision("198.51.100.8", source=self.target, remote_id=90, origin="cscli")
        SecurityManagedDecision.objects.create(
            source=self.target,
            remote_id=90,
            provenance_id=admitted.provenance_id,
            issuing_target=admitted.create_target,
        )
        resolve = action_services._original_decision
        reads: list[UUID] = []

        def stale_before_the_lock(decision: SecurityDecision) -> SecurityDecision | None:
            # The first, unlocked read predates the receipt that published the replica mapping.
            reads.append(decision.pk)
            return decision if len(reads) == 1 else resolve(decision)

        with patch("apps.security.action_services._original_decision", side_effect=stale_before_the_lock):
            parent = self.combined(decision_id=clicked.pk)
        self.assertEqual(parent.decision_id, self.decision.pk)
        self.assertEqual(
            {child.payload["payload"]["source"] for child in parent.children.all()},
            {str(self.source.pk), str(self.target.pk)},
        )

    def test_a_retired_unreachable_origin_does_not_block_protecting_its_live_replica(self) -> None:
        services.retire_source(self.source.pk, self.admin)
        self.key.write_bytes(b"rotated gateway identity")
        target = SecuritySource.objects.get(pk=self.target.pk)
        services.reconfigure_source(target.pk, source_config(target), self.admin)
        parent = self.combined()
        origin = parent.targets.get(source=self.source)
        self.assertEqual(origin.state, "unverifiable")
        self.assertEqual(origin.evidence["evidence"], "target_retired")
        self.assertEqual([child.payload["payload"]["source"] for child in parent.children.all()], [str(self.target.pk)])


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True, PRAHO_CROWDSEC_REPLICATION_ENABLED=True)
class UnreconciledCopyAndReplayTests(ActionFixture, TestCase):
    """A copy mirrored before its receipt is refused for now, and a replay keys on what staff submitted."""

    def setUp(self) -> None:
        super().setUp()
        prepare_replication(self)
        approve_replication(self)
        self.created = replication.replicate_decision(self.decision.pk)[0]
        self.replica = SecurityReplication.objects.get()

    def mirrored_copy(self, remote_id: int = 90) -> SecurityDecision:
        bounds = address_bounds("ip", "198.51.100.8")
        return SecurityDecision.objects.create(
            source=self.target,
            remote_id=remote_id,
            source_created_at=self.now,
            expires_at=self.replica.expires_at,
            scenario="cscli/manual",
            type="ban",
            scope="ip",
            value="198.51.100.8",
            origin="cscli",
            address_family=bounds.address_family,
            network_start=bounds.network_start,
            network_end=bounds.network_end,
        )

    def publish_mapping(self, decision: SecurityDecision) -> None:
        SecurityManagedDecision.objects.create(
            source=decision.source,
            remote_id=decision.remote_id,
            provenance_id=self.replica.provenance_id,
            issuing_target=self.created.targets.get(),
        )

    def test_a_copy_mirrored_before_its_receipt_is_refused_by_both_revoke_paths(self) -> None:
        SecurityActionTarget.objects.filter(action=self.created).update(state="dispatching", dispatched_at=self.now)
        copy = self.mirrored_copy()
        before = SecurityActionRequest.objects.count()
        for issue in (action_services.revoke_and_allowlist, action_services.issue_revoke):
            with self.subTest(issue=issue.__name__), self.assertRaises(ValidationError) as refused:
                issue(actor=self.admin, reason="Revoke a copy", idempotency_key=uuid4(), decision_id=copy.pk)
            self.assertIn("not reconciled yet", " ".join(refused.exception.messages))
        self.assertEqual(SecurityActionRequest.objects.count(), before)
        SecurityActionTarget.objects.filter(action=self.created).update(state="succeeded")
        self.publish_mapping(copy)
        parent = action_services.revoke_and_allowlist(
            actor=self.admin, reason="Revoke a copy", idempotency_key=uuid4(), decision_id=copy.pk
        )
        self.assertEqual(parent.decision_id, self.decision.pk)
        self.assertEqual(parent.children.count(), 2)

    def test_an_identical_resubmission_survives_a_mapping_published_after_submission(self) -> None:
        native = self.mirrored_copy(remote_id=91)
        for issue in (action_services.issue_revoke, action_services.revoke_and_allowlist):
            with self.subTest(issue=issue.__name__):
                SecurityManagedDecision.objects.filter(source=self.target, remote_id=91).delete()
                key = uuid4()
                first = issue(actor=self.admin, reason="Revoke this one", idempotency_key=key, decision_id=native.pk)
                self.assertEqual(first.decision_id, native.pk)
                self.publish_mapping(native)
                again = issue(actor=self.admin, reason="Revoke this one", idempotency_key=key, decision_id=native.pk)
                self.assertEqual(again.pk, first.pk)

    def test_an_identical_resubmission_survives_the_original_summary_expiring(self) -> None:
        copy = self.mirrored_copy()
        self.publish_mapping(copy)
        key = uuid4()
        parent = action_services.revoke_and_allowlist(
            actor=self.admin, reason="Revoke a copy", idempotency_key=key, decision_id=copy.pk
        )
        SecurityReplication.objects.update(decision=None)
        again = action_services.revoke_and_allowlist(
            actor=self.admin, reason="Revoke a copy", idempotency_key=key, decision_id=copy.pk
        )
        self.assertEqual(again.pk, parent.pk)

    def test_a_plain_revoke_follows_a_mapping_published_during_its_lock_wait(self) -> None:
        copy = self.mirrored_copy()
        self.publish_mapping(copy)
        resolve = action_services._original_decision
        reads: list[UUID] = []

        def stale_before_the_lock(decision: SecurityDecision) -> SecurityDecision | None:
            # The first, unlocked read predates the receipt that published the replica mapping.
            reads.append(decision.pk)
            return decision if len(reads) == 1 else resolve(decision)

        with patch("apps.security.action_services._original_decision", side_effect=stale_before_the_lock):
            action = action_services.issue_revoke(
                actor=self.admin, reason="Revoke a copy", idempotency_key=uuid4(), decision_id=copy.pk
            )
        self.assertEqual(action.decision_id, self.decision.pk)
        self.assertEqual(set(action.targets.values_list("source_id", flat=True)), {self.source.pk, self.target.pk})
