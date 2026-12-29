"""Imported component workers never fall through whole-domain migration callbacks."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.utils import timezone

from apps.infrastructure.dns_agreement import Agreement
from apps.provisioning.virtualmin_migration_models import MigrationBridge, VirtualminMigration
from apps.provisioning.virtualmin_migration_service import VirtualminMigrationService, resolve_migration
from apps.settings.services import SettingsService
from tests.factories.node_security_factories import answer_tenant_verification, tenant_node
from tests.provisioning.acme_fakes import issue_chain
from tests.provisioning.test_component_migration_admission import ComponentAdmissionTestBase

# Captured before any test patches it: the real settings read, for the test that drives a setting end to end.
REAL_GET_SETTING = SettingsService.get_setting


class ComponentWorkerTests(ComponentAdmissionTestBase):
    def setUp(self):
        super().setUp()
        # A clean target passes the tenant check; it answers for the pinned native account (the target's domain id).
        self.pinned = {"domain_id": "987654321", "owner": self.account.virtualmin_username, "sites": ["987654321"]}
        self.tenant_node = answer_tenant_verification(self, **self.pinned)
        # These tests cover the converge path; the setting's own default (off) is covered on its own below.
        self.auto_converge = self.enterContext(
            patch("apps.provisioning.component_migration_worker.component_auto_converge_enabled", return_value=True)
        )
        self.migration = self.start(self.approve(self.review()))
        self.token = uuid4()
        self.assertTrue(self.migration.acquire_lease(self.token, timedelta(minutes=5)))
        self.events.clear()

    def phase(self, status, **fields):
        # fsm-bypass: establish the persisted checkpoint left by an independent prior worker.
        VirtualminMigration.objects.filter(pk=self.migration.pk).update(status=status, **fields)
        self.migration.refresh_from_db()

    def worker(self):
        from apps.provisioning.component_migration_worker import ComponentMigrationWorker  # noqa: PLC0415

        return ComponentMigrationWorker()

    def test_approved_imported_dispatch_runs_component_hold_and_checkpoints_before_backup(self):
        with (
            patch("apps.provisioning.component_migration_worker.run_source_operation") as native,
            patch("apps.provisioning.virtualmin_tasks.schedule_migration_wake") as wake,
        ):
            result = VirtualminMigrationService().execute(self.migration, self.token)
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "backing_up")
        self.assertTrue(self.migration.barrier_state["component_source_hold_issued"])
        self.assertEqual([call.args[2] for call in native.call_args_list], ["source_hold", "source_verify"])
        self.assertTrue(wake.called)
        self.assertEqual(self.events, [])
        self.assertFalse(self.migration.restore_issued)
        self.assertIsNone(self.migration.source_disabled_at)

    def test_a_failed_sftp_fence_rolls_back_before_any_source_hold(self):
        from apps.common.types import Err, Retriability  # noqa: PLC0415
        from apps.provisioning import sftp_push  # noqa: PLC0415

        unknown = Err("Node helper outcome unknown (deadline)", retriability=Retriability.UNKNOWN)
        with (
            patch.object(sftp_push, "fence_account_sftp", return_value=unknown),
            patch("apps.provisioning.component_migration_worker.run_source_operation") as native,
            patch("apps.provisioning.virtualmin_tasks.schedule_migration_wake"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            result = VirtualminMigrationService().execute(self.migration, self.token)
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "rolled_back")
        self.assertIn("SFTP fence", self.migration.error_detail)
        native.assert_not_called()
        self.assertNotIn("component_source_hold_issued", self.migration.barrier_state)
        self.assertNotIn(self.migration.account_id, sftp_push._excluded_accounts(self.migration.source_server))

    def test_component_backup_persists_only_the_published_selected_receipt(self):
        self.phase("backing_up", barrier_state={"component_source_hold_issued": True})
        exported = {
            "path": f"/var/lib/praho-transfer/components/{self.migration.pk}/{self.migration.archive_name}",
            "sha256": "a" * 64,
            "bytes": 1234,
            "files": 5,
            "databases": [],
        }
        with patch(
            "apps.provisioning.component_migration_worker.run_source_operation", return_value={"export": exported}
        ):
            self.worker()._backup(self.migration, self.token)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "fetching")
        self.assertEqual(self.migration.archive_sha256, "a" * 64)
        self.assertEqual(self.migration.barrier_state["component_export"], exported)
        self.assertIsNone(self.migration.source_disabled_at)
        self.assertEqual(self.events, [])

    def test_target_restore_records_native_identity_before_exact_restore(self):
        self.phase("restoring", archive_sha256="a" * 64)
        checkpoints = []

        def native(migration, _token, action):
            current = VirtualminMigration.objects.get(pk=migration.pk)
            self.assertTrue(current.restore_issued)
            checkpoints.append(action)
            if action == "target_restore":
                self.assertEqual(current.barrier_state["target_domain_id"], "987654321")
                return {"target_domain_id": "987654321", "target_receipt_sha256": "b" * 64}
            return {"target_domain_id": "987654321"}

        with patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native):
            self.worker()._restore(self.migration, self.token)
        self.migration.refresh_from_db()
        self.assertEqual(checkpoints, ["target_prepare", "target_restore"])
        self.assertEqual(self.migration.status, "verifying")
        self.assertEqual(self.migration.barrier_state["component_target_receipt_sha256"], "b" * 64)
        self.assertEqual(self.events, [])

    def test_seal_intent_cancellation_resumes_forward_without_rechecking_precommit_holds(self):
        self.phase("verifying", cancel_requested=True, barrier_state={"component_source_seal_intent": True})
        with (
            patch("apps.provisioning.component_migration_worker.commit_component_cutover") as commit,
            patch("apps.provisioning.component_migration_worker.run_source_operation") as source,
            patch("apps.provisioning.component_migration_worker.run_target_operation") as target,
        ):
            self.worker()._verify(self.migration, self.token)
        self.assertEqual(commit.call_args.args[1:], (self.migration, self.token))
        self.assertEqual(commit.call_count, 1)
        source.assert_not_called()
        target.assert_not_called()

    def test_compensation_removes_prepared_bridge_then_target_then_source_holds(self):
        self.phase(
            "compensating",
            restore_issued=True,
            barrier_state={
                "component_source_hold_issued": True,
                "component_bridge_source_prepare_issued": True,
                "component_bridge_origin_issued": True,
                "target_domain_id": "987654321",
            },
        )
        actions = []
        with (
            patch(
                "apps.provisioning.component_migration_worker.run_bridge_operation",
                side_effect=lambda _m, _t, action: actions.append(action),
            ),
            patch(
                "apps.provisioning.component_migration_worker.run_target_operation",
                side_effect=lambda _m, _t, action: actions.append(action),
            ),
            patch(
                "apps.provisioning.component_migration_worker.run_source_operation",
                side_effect=lambda _m, _t, action: actions.append(action),
            ),
            patch("apps.provisioning.component_migration_worker.retire_removed_node_name") as retire,
        ):
            from apps.common.types import Ok  # noqa: PLC0415

            retire.return_value = Ok(None)
            self.worker()._compensate(self.migration, self.token)
        self.assertEqual(actions, ["remove", "origin_remove", "target_remove", "source_release"])
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "rolled_back")
        self.account.refresh_from_db()
        self.assertEqual(self.account.server_id, self.server.pk)
        self.assertEqual(self.events, [])

    def test_sealed_precommit_row_cannot_transition_to_compensation(self):
        self.phase("verifying", barrier_state={"component_source_seal_intent": True})
        self.assertFalse(self.migration.transition(self.token, "verifying", "compensating"))
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "verifying")

    def test_uncommitted_sealed_review_resolves_forward_and_never_marks_source_kept(self):
        self.phase(
            "needs_review",
            barrier_state={"component_source_seal_intent": True},
            parked_phase="verifying",
            lease_token=None,
            worker_lease_expires_at=None,
        )
        with self.captureOnCommitCallbacks(execute=True):
            result = resolve_migration(self.migration, resolved_by=self.staff, note="Review exact native receipts")
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "verifying")
        self.assertEqual(self.migration.parked_phase, "")
        self.assertIsNone(self.migration.cutover_committed_at)
        self.enqueue.assert_called_once()

    def test_unknown_review_cannot_use_the_sealed_component_forward_edge(self):
        self.phase("needs_review", contract="unrecognised", barrier_state={"component_source_seal_intent": True})
        self.assertFalse(self.migration.transition(self.token, "needs_review", "verifying"))

    def test_unsealed_component_review_can_only_resolve_via_native_compensation(self):
        self.phase("needs_review", parked_phase="restoring", lease_token=None, worker_lease_expires_at=None)
        with self.captureOnCommitCallbacks(execute=True):
            result = resolve_migration(self.migration, resolved_by=self.staff, note="Keep the original source")
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "compensating")
        self.assertEqual(self.migration.parked_phase, "")
        self.assertEqual(self.events, [])

    def test_activation_never_replays_original_policy_when_current_service_has_changed(self):
        self.phase(
            "activating",
            cutover_committed_at=timezone.now(),
            barrier_state={
                "target_domain_id": "987654321",
                "component_target_activation_enabled": True,
                "component_target_activation_issued": True,
                "component_source_sealed": True,
                "component_target_sealed": True,
            },
        )
        self.account.server = self.target
        self.account.save(update_fields=["server"])
        # fsm-bypass: billing changed the independent Service while activation was interrupted.
        type(self.account.service).objects.filter(pk=self.account.service_id).update(status="suspended")
        self.migration.refresh_from_db()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        with patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native):
            self.worker()._activate(self.migration, self.token)
        self.migration.refresh_from_db()
        self.assertEqual(actions, [("target_activate", True), ("target_policy", False)])
        self.assertEqual(self.migration.status, "bridging")
        self.assertTrue(self.migration.barrier_state["component_target_activation_complete"])
        self.assertFalse(self.migration.barrier_state["target_activation"]["enabled"])

    def test_the_activation_check_holds_no_row_lock_and_a_restore_during_it_stops_the_activation(self):
        from django.db import connection  # noqa: PLC0415

        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        self.phase(
            "activating",
            cutover_committed_at=timezone.now(),
            barrier_state={
                "target_domain_id": "987654321",
                "component_source_sealed": True,
                "component_target_sealed": True,
            },
        )
        self.account.server = self.target
        self.account.save(update_fields=["server"])
        self.migration.refresh_from_db()
        baseline = len(connection.atomic_blocks)
        depths = []
        order = []

        def native(_migration, _token, action, *, enabled=None):
            order.append(action)
            return {"target_domain_id": "987654321", "phase": "active"}

        def restore_starts_during_the_check(_server, request, **_options):
            depths.append(len(connection.atomic_blocks))
            type(self.account).objects.filter(pk=self.account.pk).update(restore_hold="restore")
            return {
                "schema": 2, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": self.account.virtualmin_username, "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": [], "error": "", "verified": True,
                "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            patch(
                "apps.provisioning.hosting_node_transport.run_tenant_verification",
                side_effect=restore_starts_during_the_check,
            ),
            self.assertRaisesMessage(ValueError, "no longer owns"),
        ):
            self.worker()._activate(self.migration, self.token)
        # The pinned read-only check, then the converge: neither runs inside a transaction.
        self.assertEqual(depths, [baseline, baseline])
        # The node step and its checkpoint stand; nothing is applied or recorded for an account a restore now holds.
        self.assertEqual(order, ["target_activate"])
        self.migration.refresh_from_db()
        self.assertIs(self.migration.barrier_state["component_target_activation_native_complete"], True)
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def _activating(self):
        self.phase(
            "activating",
            cutover_committed_at=timezone.now(),
            barrier_state={
                "target_domain_id": "987654321",
                "component_source_sealed": True,
                "component_target_sealed": True,
            },
        )
        self.account.server = self.target
        self.account.save(update_fields=["server"])
        self.migration.refresh_from_db()

    def test_a_held_account_is_activated_disabled_and_enabled_only_once_its_check_passes(self):
        self._activating()
        type(self.account).objects.filter(pk=self.account.pk).update(tenant_hold_reason="drift")
        self.migration.refresh_from_db()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        with patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native), tenant_node(**self.pinned):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(actions[0], ("target_activate", False))
        self.assertIn(("target_policy", True), actions[1:])

    def test_an_activation_the_node_could_not_check_yet_is_contained_and_deferred_never_held(self):
        from apps.provisioning.virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415

        self._activating()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            tenant_node(**self.pinned, verified=False, error="Lock busy: /var/lib/praho/tenant/lock"),
            self.assertRaises(MigrationDeferredError),
        ):
            self.worker()._activate(self.migration, self.token)
        # Activated disabled first, and kept off meanwhile; the checkpoint stands for the resumed activation.
        self.assertEqual(actions, [("target_activate", False), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")
        self.migration.refresh_from_db()
        self.assertIs(self.migration.barrier_state["component_target_activation_native_complete"], True)

    def test_an_activation_the_node_could_not_check_yet_is_held_for_review_when_it_cannot_be_switched_off(self):
        self._activating()

        def native(_migration, _token, action, *, enabled=None):
            if action == "target_policy":
                raise RuntimeError("no answer")
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            tenant_node(**self.pinned, verified=False, error="Lock busy: /var/lib/praho/tenant/lock"),
            self.assertRaises(ValueError),
        ):
            self.worker()._activate(self.migration, self.token)
        self.account.refresh_from_db()
        self.assertTrue(self.account.tenant_hold_reason)

    def test_a_refusal_after_the_worker_lost_the_account_imposes_nothing(self):
        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        self._activating()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append(action)
            return {"target_domain_id": "987654321", "phase": "active"}

        def restore_starts_during_a_refusing_check(_server, request, **_options):
            type(self.account).objects.filter(pk=self.account.pk).update(restore_hold="restore")
            return {
                "schema": 2, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": self.account.virtualmin_username, "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": ["987654321:htaccess"], "error": "", "verified": False,
                "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            patch(
                "apps.provisioning.hosting_node_transport.run_tenant_verification",
                side_effect=restore_starts_during_a_refusing_check,
            ),
            self.assertRaisesMessage(ValueError, "no longer owns"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(actions, ["target_activate"])
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def _node(self, answers, calls):
        """A node whose tenant verify answers in turn: a pinned check (converge=False), then the converge."""
        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        def answer(_server, request, **options):
            mode = "converge" if options.get("converge", True) else "check"
            calls.append(mode)
            receipt = {
                "schema": 2, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "uid": 1001, "gid": 2001, "home": "/home/tenant", "error": "",
                "verified": True, "drift": [], "node": dict.fromkeys(TENANT_CONTROLS, "pass"), **self.pinned,
            }
            receipt.update(answers.get(mode, {}))
            return receipt

        return patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=answer)

    def _node_in_turn(self, answers, calls):
        """A node whose tenant verify gives each answer in turn (a pass once they run out), recording each mode."""
        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        pending = list(answers)
        self.verify_depths = []

        def answer(_server, request, **options):
            from django.db import connection  # noqa: PLC0415

            calls.append("converge" if options.get("converge", True) else "check")
            self.verify_depths.append(len(connection.atomic_blocks))
            receipt = {
                "schema": 2, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "uid": 1001, "gid": 2001, "home": "/home/tenant", "error": "",
                "verified": True, "drift": [], "node": dict.fromkeys(TENANT_CONTROLS, "pass"), **self.pinned,
            }
            receipt.update(pending.pop(0) if pending else {})
            return receipt

        return patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=answer)

    def test_what_the_enable_restores_is_converged_once_on_the_enabled_target_and_completes(self):
        # Virtualmin's enable puts back the wide override its disable saved: the node converges the enabled account once,
        # pinned, and the activation counts only on that verify.
        self._activating()
        order, calls = [], []
        restored = {"verified": False, "drift": ["987654321:htaccess"]}
        with self._recording(order), self._node_in_turn([{}, {}, restored], calls):
            self.worker()._activate(self.migration, self.token)
        # Pinned check, converge, enable, served check (drift), then the pinned check and converge on the enabled target.
        self.assertEqual(calls, ["check", "converge", "check", "check", "converge"])
        self.assertEqual(order, [("target_activate", False), ("target_policy", True)])
        self.assertEqual(self.verify_depths, [self.verify_depths[0]] * 5)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "bridging")
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def test_what_the_enable_restores_and_a_converge_cannot_repair_is_contained_and_held(self):
        self._activating()
        order, calls = [], []
        restored = {"verified": False, "drift": ["987654321:htaccess"]}
        with (
            self._recording(order),
            self._node_in_turn([{}, {}, restored, restored, restored], calls),
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "converge", "check", "check", "converge"])
        # Switched on after the verify, converged once as it serves, and switched off again when drift remains.
        self.assertEqual(order, [("target_activate", False), ("target_policy", True), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertTrue(self.account.tenant_hold_reason)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "activating")
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_a_served_refusal_that_is_not_repairable_drift_is_contained_without_a_converge(self):
        self._activating()
        order, calls = [], []
        broken = {"verified": False, "drift": ["987654321:htaccess"], "error": "Account still drifts: htaccess"}
        with (
            self._recording(order),
            self._node_in_turn([{}, {}, broken], calls),
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "converge", "check"])
        self.assertEqual(order[-1], ("target_policy", False))

    def test_the_served_check_runs_with_no_row_locked_and_the_enable_is_committed_before_it(self):
        from django.db import connection  # noqa: PLC0415

        self._activating()
        baseline = len(connection.atomic_blocks)
        order, calls = [], []

        def enabled_before_the_served_check(_migration, _token, action, *, enabled=None):
            order.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch(
                "apps.provisioning.component_migration_worker.run_target_operation",
                side_effect=enabled_before_the_served_check,
            ),
            self._node_in_turn([], calls),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "converge", "check"])
        # The pinned check, the converge and the served check: none runs inside a transaction.
        self.assertEqual(self.verify_depths, [baseline, baseline, baseline])
        self.assertEqual(order, [("target_activate", False), ("target_policy", True)])
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "bridging")
        self.assertTrue(self.migration.barrier_state["component_target_activation_complete"])

    def _changed_during_the_served_check(self, change):
        """Wrap the worker's tenant check so `change` runs right after the served (read-only, post-enable) check."""
        from apps.provisioning.component_migration_worker import ComponentMigrationWorker  # noqa: PLC0415

        original = ComponentMigrationWorker._target_tenancy_refusal
        seen = []

        def then_changed(migration, **options):
            refusal = original(migration, **options)
            seen.append(options.get("converge", False))
            if seen == [True, False]:
                change()
            return refusal

        return patch.object(ComponentMigrationWorker, "_target_tenancy_refusal", staticmethod(then_changed))

    def test_a_hold_that_arrives_during_the_served_check_is_caught_and_contained(self):
        self._activating()
        order, calls = [], []

        def held():
            type(self.account).objects.filter(pk=self.account.pk).update(
                tenant_hold_reason="newer drift", tenant_hold_generation=5
            )

        with (
            self._recording(order),
            self._node_in_turn([], calls),
            self._changed_during_the_served_check(held),
            self.assertRaisesMessage(ValueError, "newer drift"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order, [("target_activate", False), ("target_policy", True), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual((self.account.tenant_hold_reason, self.account.tenant_hold_generation), ("newer drift", 5))
        self.assertEqual(self.account.status, "suspended")
        self.migration.refresh_from_db()
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_a_hold_raised_and_released_during_the_served_check_is_judged_again(self):
        from apps.provisioning.virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415

        self._activating()
        order, calls = [], []

        def held_and_released():
            type(self.account).objects.filter(pk=self.account.pk).update(tenant_hold_generation=9)

        with (
            self._recording(order),
            self._node_in_turn([], calls),
            self._changed_during_the_served_check(held_and_released),
            self.assertRaises(MigrationDeferredError),
        ):
            self.worker()._activate(self.migration, self.token)
        # The served verdict predates whatever judged the account meanwhile: switched off and checked again.
        self.assertEqual(order[-1], ("target_policy", False))
        self.migration.refresh_from_db()
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_a_pin_that_changes_during_the_served_check_voids_its_verdict(self):
        self._activating()
        order, calls = [], []

        def repinned():
            migration = type(self.migration).objects.get(pk=self.migration.pk)
            type(self.migration).objects.filter(pk=self.migration.pk).update(
                barrier_state={**migration.barrier_state, "target_domain_id": "111"}
            )

        with (
            self._recording(order),
            self._node_in_turn([], calls),
            self._changed_during_the_served_check(repinned),
            self.assertRaisesMessage(ValueError, "pinned identity changed"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order[-1], ("target_policy", False))
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertTrue(self.account.tenant_hold_reason)

    def test_a_restore_that_starts_during_the_served_check_stops_the_activation(self):
        self._activating()
        order, calls = [], []

        def restore():
            type(self.account).objects.filter(pk=self.account.pk).update(restore_hold="restore")

        with (
            self._recording(order),
            self._node_in_turn([], calls),
            self._changed_during_the_served_check(restore),
            self.assertRaisesMessage(ValueError, "no longer owns"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.migration.refresh_from_db()
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_a_policy_change_during_the_served_check_is_applied_before_the_activation_counts(self):
        from apps.provisioning.migration_enabled_state import EnabledPolicy  # noqa: PLC0415

        self._activating()
        order, calls = [], []
        suspended = []
        real = __import__("apps.provisioning.component_migration_worker", fromlist=["current_policy"]).current_policy

        def policy(account):
            if suspended:
                return EnabledPolicy(enabled=False, service_status="suspended", domain_hold=None)
            return real(account)

        with (
            self._recording(order),
            self._node_in_turn([], calls),
            patch("apps.provisioning.component_migration_worker.current_policy", side_effect=policy),
            self._changed_during_the_served_check(lambda: suspended.append(True)),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order, [("target_activate", False), ("target_policy", True), ("target_policy", False)])
        self.migration.refresh_from_db()
        self.assertTrue(self.migration.barrier_state["component_target_activation_complete"])

    def test_an_enable_whose_reply_is_lost_is_switched_off_and_held(self):
        # The node enabled the site, but its reply never arrived: it may serve, so it is contained like a refusal.
        self._activating()
        order, calls = [], []

        def lost_after_enabling(_migration, _token, action, *, enabled=None):
            order.append((action, enabled))
            if action == "target_policy" and enabled:
                raise RuntimeError("Component action reply lost")
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=lost_after_enabling),
            self._node_in_turn([], calls),
            self.assertRaisesMessage(ValueError, "Component action reply lost"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order, [("target_activate", False), ("target_policy", True), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertTrue(self.account.tenant_hold_reason)
        self.migration.refresh_from_db()
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_an_enable_followed_by_a_policy_that_keeps_changing_is_switched_off_and_deferred(self):
        from apps.provisioning.virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415

        self._activating()
        order, calls = [], []

        def enabled_then_deferred(_migration, _token, action, *, enabled=None):
            order.append((action, enabled))
            if action == "target_policy" and enabled:
                raise MigrationDeferredError(timezone.now(), "Hosting policy changed during component activation")
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=enabled_then_deferred),
            self._node_in_turn([], calls),
            self.assertRaises(MigrationDeferredError),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order[-1], ("target_policy", False))
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")
        self.assertEqual(self.account.status, "suspended")

    def test_an_enabled_target_the_node_could_not_judge_yet_is_switched_off_and_deferred(self):
        from apps.provisioning.virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415

        self._activating()
        order, calls = [], []
        busy = {"verified": False, "error": "Busy: a native operation still holds x", "drift": []}
        with (
            self._recording(order),
            self._node_in_turn([{}, {}, busy], calls),
            self.assertRaises(MigrationDeferredError),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order, [("target_activate", False), ("target_policy", True), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")
        self.migration.refresh_from_db()
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def _recording(self, order):
        def native(_migration, _token, action, *, enabled=None):
            order.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        return patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native)

    def test_activation_converges_repairable_drift_and_enables_only_after_the_verify(self):
        # Activated disabled; the restored account drifts, the node repairs it, and only then is it switched on.
        self._activating()
        order, calls = [], []
        drift = {"verified": False, "drift": ["987654321:htaccess"]}
        with self._recording(order), self._node_in_turn([drift], calls):
            self.worker()._activate(self.migration, self.token)
        # The pinned check, the converge, and the read-only check of what serves after the enable.
        self.assertEqual(calls, ["check", "converge", "check"])
        self.assertEqual(order, [("target_activate", False), ("target_policy", True)])
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "bridging")
        state = self.migration.barrier_state
        self.assertIs(state["component_target_activation_enabled"], False)
        self.assertIs(state["component_target_activation_intended"], True)
        self.assertTrue(state["component_target_activation_complete"])
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def test_with_auto_converge_off_drift_goes_to_containment_and_review_without_a_converge(self):
        self.auto_converge.return_value = False
        self._activating()
        order, calls = [], []
        drift = {"verified": False, "drift": ["987654321:htaccess"]}
        with (
            self._recording(order),
            self._node_in_turn([drift], calls),
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            self.worker()._activate(self.migration, self.token)
        # Only the read-only check: never a converge.
        self.assertEqual(calls, ["check"])
        self.assertEqual(order, [("target_activate", False), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertTrue(self.account.tenant_hold_reason)
        self.migration.refresh_from_db()
        self.assertIs(self.migration.barrier_state["component_target_auto_converge"], False)
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_with_auto_converge_off_a_clean_target_completes(self):
        self.auto_converge.return_value = False
        self._activating()
        order, calls = [], []
        with self._recording(order), self._node_in_turn([], calls):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "check"])
        self.assertEqual(order, [("target_activate", False), ("target_policy", True)])
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "bridging")

    def test_with_auto_converge_on_drift_converges_and_the_decision_is_recorded(self):
        self._activating()
        order, calls = [], []
        with self._recording(order), self._node_in_turn([{"verified": False, "drift": ["987654321:htaccess"]}], calls):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "converge", "check"])
        self.migration.refresh_from_db()
        self.assertIs(self.migration.barrier_state["component_target_auto_converge"], True)

    def test_a_resumed_activation_keeps_the_auto_converge_decision_it_recorded(self):
        # Recorded off when the activation was issued; the setting turned on since: the resume still never converges.
        self._activating()
        self.phase(
            "activating",
            barrier_state={
                **self.migration.barrier_state,
                "component_target_activation_issued": True,
                "component_target_activation_enabled": False,
                "component_target_activation_intended": True,
                "component_target_activation_native_complete": True,
                "component_target_auto_converge": False,
            },
        )
        order, calls = [], []
        drift = {"verified": False, "drift": ["987654321:htaccess"]}
        with (
            self._recording(order),
            self._node_in_turn([drift], calls),
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check"])

    def test_a_converge_that_leaves_drift_is_contained_and_held_for_review(self):
        self._activating()
        order, calls = [], []
        drift = {"verified": False, "drift": ["987654321:htaccess"]}
        with (
            self._recording(order),
            self._node({"check": drift, "converge": drift}, calls),
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "converge"])
        # Never switched on: activated disabled, and the containment keeps it off.
        self.assertEqual(order, [("target_activate", False), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertTrue(self.account.tenant_hold_reason)
        self.migration.refresh_from_db()
        state = self.migration.barrier_state
        self.assertIs(state["component_target_activation_native_complete"], True)
        self.assertNotIn("component_target_activation_complete", state)

    def test_only_bound_drift_on_the_pinned_account_lets_the_converge_run(self):
        # An unknown account, a malformed receipt or a broken node baseline is no evidence about the pinned account:
        # each stops before any write, and the target stays off.
        for name, answer in (
            ("unknown account", {"verified": False, "error": "Unknown account", "domain_id": "", "sites": [], "drift": []}),
            ("malformed", {"verified": False, "drift": ["987654321:htaccess"], "unexpected": 1}),
            ("baseline broken", {"verified": False, "drift": ["987654321:htaccess"], "node": {}}),
            ("no home", {"verified": False, "drift": ["987654321:htaccess"], "home": ""}),
            ("blank drift", {"verified": False, "drift": ["   "]}),
            ("restored htaccess content", {"verified": False, "drift": ["htaccess_content"]}),
        ):
            with self.subTest(name=name):
                self._activating()
                order, calls = [], []
                with (
                    self._recording(order),
                    self._node({"check": answer}, calls),
                    self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
                ):
                    self.worker()._activate(self.migration, self.token)
                self.assertEqual(calls, ["check"])
                self.assertNotIn(("target_policy", True), order)

    def test_a_hold_that_arrives_after_the_verify_stops_the_enable(self):
        from apps.provisioning.component_migration_worker import ComponentMigrationWorker  # noqa: PLC0415

        self._activating()
        order, calls = [], []
        original = ComponentMigrationWorker._target_tenancy_refusal

        def then_held(migration, **options):
            refusal = original(migration, **options)
            type(self.account).objects.filter(pk=self.account.pk).update(tenant_hold_reason="newer drift")
            return refusal

        with (
            self._recording(order),
            self._node({}, calls),
            patch.object(ComponentMigrationWorker, "_target_tenancy_refusal", staticmethod(then_held)),
            self.assertRaisesMessage(ValueError, "A tenant hold arrived before the target was enabled: newer drift"),
        ):
            self.worker()._activate(self.migration, self.token)
        self.assertNotIn(("target_policy", True), order)
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "newer drift")
        # The row records the disabled target it is, so the ordinary reconcile enables it only through the gated
        # unsuspend: the same containment as every other refusal.
        self.assertEqual(self.account.status, "suspended")
        self.assertIn("newer drift", self.account.status_message)
        self.assertEqual(order[-1], ("target_policy", False))
        self.migration.refresh_from_db()
        self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_a_late_hold_whose_target_cannot_be_switched_off_says_so_and_keeps_the_hold(self):
        from apps.provisioning.component_migration_worker import ComponentMigrationWorker  # noqa: PLC0415

        # Any hold, including one a deferred check recorded because its target could not be switched off.
        for reason in ("newer drift", "Tenant check deferred on the target: Lock busy"):
            with self.subTest(reason=reason):
                self._activating()
                order, calls = [], []
                original = ComponentMigrationWorker._target_tenancy_refusal

                def then_held(migration, _reason=reason, _original=original, **options):
                    refusal = _original(migration, **options)
                    type(self.account).objects.filter(pk=self.account.pk).update(
                        tenant_hold_reason=_reason, tenant_hold_generation=7, status="active"
                    )
                    return refusal

                def native(_migration, _token, action, *, enabled=None, _order=order):
                    _order.append((action, enabled))
                    if action == "target_policy":
                        raise RuntimeError("no answer")
                    return {"target_domain_id": "987654321", "phase": "active"}

                with (
                    patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
                    self._node({}, calls),
                    patch.object(ComponentMigrationWorker, "_target_tenancy_refusal", staticmethod(then_held)),
                    self.assertRaisesMessage(ValueError, f"{reason} (the target could not be switched off)"),
                ):
                    self.worker()._activate(self.migration, self.token)
                self.assertEqual(order[-1], ("target_policy", False))
                self.account.refresh_from_db()
                # The hold that arrived is left exactly as it was set, and the row is not recorded as contained.
                self.assertEqual((self.account.tenant_hold_reason, self.account.tenant_hold_generation), (reason, 7))
                self.assertNotEqual(self.account.status, "suspended")
                self.migration.refresh_from_db()
                self.assertNotIn("component_target_activation_complete", self.migration.barrier_state)

    def test_a_resumed_activation_replays_its_checkpoint_without_the_node_step(self):
        # A worker stopped after the node activated: the resumed one converges and enables, never activating again.
        self._activating()
        self.phase(
            "activating",
            barrier_state={
                **self.migration.barrier_state,
                "component_target_activation_issued": True,
                "component_target_activation_enabled": False,
                "component_target_activation_intended": True,
                "component_target_activation_native_complete": True,
            },
        )
        order, calls = [], []
        with self._recording(order), self._node({}, calls):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(calls, ["check", "converge", "check"])
        self.assertEqual(order, [("target_policy", True)])
        self.migration.refresh_from_db()
        self.assertTrue(self.migration.barrier_state["component_target_activation_complete"])

    def test_a_decision_issued_before_disabled_first_is_kept_on_resume(self):
        self._activating()
        self.phase(
            "activating",
            barrier_state={
                **self.migration.barrier_state,
                "component_target_activation_issued": True,
                "component_target_activation_enabled": True,
            },
        )
        order, calls = [], []
        with self._recording(order), self._node({}, calls):
            self.worker()._activate(self.migration, self.token)
        self.assertEqual(order[0], ("target_activate", True))

    def test_a_receipt_for_another_native_account_is_refused_before_any_converge(self):
        self._activating()
        order, calls = [], []
        other = {"domain_id": "111", "sites": ["111"], "verified": False, "drift": ["111:htaccess"]}
        with (
            self._recording(order),
            self._node({"check": other}, calls),
            self.assertRaisesMessage(ValueError, "names another native account"),
        ):
            self.worker()._activate(self.migration, self.token)
        # Only the read-only check ran: nothing was converged on the account the node named.
        self.assertEqual(calls, ["check"])
        self.assertEqual(order, [("target_activate", False), ("target_policy", False)])
        self.account.refresh_from_db()
        self.assertTrue(self.account.tenant_hold_reason)
    def test_a_bridge_or_repoint_never_enables_a_drifted_target(self):
        # Bridge and repoint converge the current policy; an enabled one is judged read-only before target_policy.
        self.committed()
        self.migration.refresh_from_db()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            tenant_node(**self.pinned, verified=False, drift=["987654321:htaccess"], error="") as node,
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            self.worker()._bridge(self.migration, self.token)
        # Never enabled; the target, which may already serve, is switched off and the account held.
        self.assertEqual(actions, [("target_policy", False)])
        self.assertEqual(node.call_args.kwargs, {"converge": False})
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertIn("Tenant baseline not verified", self.account.status_message)

    def test_a_bridge_the_node_could_not_check_yet_is_deferred_without_switching_anything(self):
        from apps.provisioning.virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415

        self.committed()
        self.migration.refresh_from_db()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            tenant_node(**self.pinned, verified=False, error="Lock busy: /var/lib/praho/tenant/lock"),
            self.assertRaises(MigrationDeferredError),
        ):
            self.worker()._bridge(self.migration, self.token)
        self.assertEqual(actions, [])

    def test_a_hold_that_arrives_during_the_workers_check_is_applied_instead_of_the_enable(self):
        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        self.committed()
        self.migration.refresh_from_db()
        actions = []

        def native(_migration, _token, action, *, enabled=None):
            actions.append((action, enabled))
            return {"target_domain_id": "987654321", "phase": "active"}

        def suspend_while_checking(_server, request, **_options):
            type(self.account.service).objects.filter(pk=self.account.service_id).update(status="suspended")
            return {
                "schema": 2, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": "tenant", "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": [], "error": "", "verified": True,
                "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=native),
            patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=suspend_while_checking),
            self.assertRaises(ValueError),  # the bridge goes on to its certificate, absent in this fixture
        ):
            self.worker()._bridge(self.migration, self.token)
        self.assertNotIn(("target_policy", True), actions)
        self.assertIn(("target_policy", False), actions)

    def test_completed_component_cleanup_dispatch_never_enters_whole_source_deletion(self):
        self.phase("completed", cutover_committed_at=timezone.now())
        bridge = MigrationBridge.objects.create(
            migration=self.migration, source_server=self.server, target_server=self.target, domain=self.account.domain
        )
        cleanup = MagicMock(return_value={"action": "torn_down"})
        with (
            patch("apps.provisioning.migration_bridge_cleanup._claim", return_value=(bridge, "claimed")),
            patch("apps.provisioning.migration_bridge_cleanup._guard") as whole_guard,
            patch("apps.provisioning.migration_bridge_cleanup._release"),
            patch.dict(
                "sys.modules",
                {"apps.provisioning.component_bridge_cleanup": SimpleNamespace(cleanup_component_bridge=cleanup)},
            ),
        ):
            from apps.provisioning.migration_bridge_cleanup import cleanup_bridge  # noqa: PLC0415

            self.assertEqual(cleanup_bridge(str(self.migration.pk)), {"action": "torn_down"})
        whole_guard.assert_not_called()
        self.assertEqual(cleanup.call_args.args[0], bridge)

    def committed(self, phase="activating"):
        self.phase(
            phase,
            archive_sha256="a" * 64,
            cutover_committed_at=timezone.now(),
            barrier_state={
                "target_domain_id": "987654321",
                "component_target_receipt_sha256": "b" * 64,
                "component_source_seal_intent": True,
                "component_source_sealed": True,
                "component_target_sealed": True,
                "component_bridge_origin_certificate": "public certificate fixture at native transport boundary",
            },
        )
        self.account.server = self.target
        self.account.save(update_fields=["server"])
        return MigrationBridge.objects.create(
            migration=self.migration,
            source_server=self.server,
            target_server=self.target,
            domain=self.account.domain,
            evidence={"component_source_retained": True},
        )

    def test_committed_worker_activates_bridges_routes_and_completes_without_a_platform_hostname(self):
        bridge = self.committed()
        self.assertEqual(self.migration.pre_migration_snapshot["component_account_name"], "")
        route = {"operation_id": str(self.migration.pk), "action": "source_route", "phase": "routed"}
        frontend = {self.account.domain: {"agreed": True, "ttl": 0}}
        with (
            patch(
                "apps.provisioning.component_migration_worker.run_target_operation",
                return_value={"target_domain_id": "987654321", "phase": "active"},
            ) as target,
            patch("apps.provisioning.component_migration_worker.run_bridge_operation") as native_bridge,
            patch("apps.provisioning.component_migration_worker.run_source_operation", return_value=route) as source,
            patch("apps.provisioning.component_migration_worker.observe_frontends", return_value=(frontend, [])),
            patch("apps.provisioning.migration_bridge_cleanup.schedule_bridge_cleanup") as schedule,
            self.captureOnCommitCallbacks(execute=True),
        ):
            result = self.worker().execute(self.migration, self.token)
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.account.refresh_from_db()
        bridge.refresh_from_db()
        self.assertEqual(self.migration.status, "completed")
        self.assertEqual(self.account.server_id, self.target.pk)
        self.assertEqual(bridge.status, "active")
        self.assertEqual(bridge.evidence["routing"], frontend)
        self.assertEqual(self.migration.barrier_state["component_routing"], route)
        self.assertIsNotNone(self.migration.dns_converged_at)
        self.assertEqual(
            [call.args[2] for call in target.call_args_list],
            ["target_activate", "target_policy", "target_policy", "target_policy"],
        )
        self.assertEqual([call.args[2] for call in native_bridge.call_args_list], ["install", "verify"])
        self.assertEqual([call.args[2] for call in source.call_args_list], ["source_route"])
        schedule.assert_called_once_with(self.migration.pk)
        self.assertEqual(self.events, [])
        self.assertFalse(hasattr(self.migration.component_source_obligation, "release"))

    def test_bridge_verify_failure_keeps_target_and_parks_forward_without_compensation(self):
        self.committed("bridging")
        self.phase(
            "bridging", barrier_state={**self.migration.barrier_state, "component_target_activation_complete": True}
        )

        def native_bridge(_migration, _token, action, **_options):
            if action == "verify":
                raise TimeoutError("Lost public source bridge proof")

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation"),
            patch("apps.provisioning.component_migration_worker.run_bridge_operation", side_effect=native_bridge),
            patch("apps.provisioning.component_migration_worker.run_source_operation") as source,
        ):
            self.worker().execute(self.migration, self.token)
        self.migration.refresh_from_db()
        self.account.refresh_from_db()
        self.assertEqual(self.migration.status, "needs_review")
        self.assertEqual(self.migration.parked_phase, "bridging")
        self.assertEqual(self.account.server_id, self.target.pk)
        self.assertTrue(self.migration.barrier_state["component_source_sealed"])
        source.assert_not_called()
        self.assertEqual(self.events, [])

    def test_customer_dns_wait_keeps_active_bridge_and_durable_retry(self):
        bridge = self.committed("repointing")
        bridge.activate()
        bridge.save()
        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation"),
            patch(
                "apps.provisioning.component_migration_worker.run_source_operation", return_value={"phase": "routed"}
            ),
            patch(
                "apps.provisioning.component_migration_worker.observe_frontends",
                return_value=(
                    {self.account.domain: {"agreed": False, "ttl": 300}},
                    ["Old customer DNS still reaches source"],
                ),
            ),
            patch("apps.provisioning.virtualmin_tasks.schedule_migration_wake") as wake,
        ):
            self.worker().execute(self.migration, self.token)
        self.migration.refresh_from_db()
        bridge.refresh_from_db()
        self.assertEqual(self.migration.status, "repointing")
        self.assertEqual(self.migration.parked_phase, "")
        self.assertIsNotNone(self.migration.resume_after)
        self.assertEqual(bridge.status, "active")
        self.assertFalse(bridge.evidence["routing"][self.account.domain]["agreed"])
        wake.assert_called_once()

    def test_lost_restore_response_parks_without_removing_target_or_reopening_source(self):
        self.phase("restoring", archive_sha256="a" * 64, barrier_state={"component_source_hold_issued": True})

        def target(_migration, _token, action):
            if action == "target_prepare":
                return {"target_domain_id": "987654321"}
            raise TimeoutError("Lost component restore response")

        with (
            patch("apps.provisioning.component_migration_worker.run_target_operation", side_effect=target) as native,
            patch("apps.provisioning.component_migration_worker.run_source_operation") as source,
        ):
            self.worker().execute(self.migration, self.token)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "needs_review")
        self.assertEqual(self.migration.parked_phase, "restoring")
        self.assertTrue(self.migration.restore_issued)
        self.assertEqual(self.migration.barrier_state["target_domain_id"], "987654321")
        self.assertEqual([call.args[2] for call in native.call_args_list], ["target_prepare", "target_restore"])
        source.assert_not_called()
        self.account.refresh_from_db()
        self.assertEqual(self.account.server_id, self.server.pk)

    def test_bridge_preparation_preserves_public_receipts_and_frontend_cache_bounds_without_account_name(self):
        self.phase(
            "verifying",
            archive_sha256="a" * 64,
            barrier_state={"target_domain_id": "987654321", "component_target_receipt_sha256": "b" * 64},
        )
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.account.domain)]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(self.account.domain)]), False)
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
        )
        certificate = issue_chain(csr, 30)
        manifest = {
            "identity": str(self.migration.pk),
            "domain": self.account.domain,
            "source": "192.0.2.10",
            "target": "192.0.2.20",
            "account_name": "",
            "origin": "bridge-" + self.migration.pk.hex + ".invalid",
            "vhosts": [
                {
                    "name": self.account.domain,
                    "names": [self.account.domain, "www." + self.account.domain],
                    "port": 80,
                    "neutral": False,
                    "bindings": ["*"],
                    "verify_names": [self.account.domain, "www." + self.account.domain],
                }
            ],
        }
        actions = []

        def native(migration, _token, action, **options):
            current = VirtualminMigration.objects.get(pk=migration.pk)
            actions.append(action)
            self.assertTrue(current.barrier_state["component_bridge_source_prepare_issued"])
            if action == "prepare":
                return manifest
            self.assertTrue(current.barrier_state["component_bridge_origin_issued"])
            self.assertEqual(current.barrier_state["component_bridge_manifest"], manifest)
            if action == "origin_install":
                self.assertEqual(options["manifest"], manifest)
                return certificate
            self.assertEqual(options["origin_certificate"], certificate)
            self.assertEqual(current.barrier_state["component_bridge_origin_certificate"], certificate)
            return None

        with (
            patch("apps.provisioning.component_migration_worker.run_bridge_operation", side_effect=native),
            patch("apps.provisioning.migration_routing.routing_agreement", return_value=Agreement(True, ttl=600)),
        ):
            self.worker()._prepare_bridge(self.migration, self.token)
        self.migration.refresh_from_db()
        state = self.migration.barrier_state
        self.assertEqual(actions, ["prepare", "origin_install", "origin_verify"])
        self.assertTrue(state["component_bridge_verified"])
        self.assertEqual(state["component_bridge_origin_certificate"], certificate)
        self.assertEqual(state["dns_names"], sorted((self.account.domain, "www." + self.account.domain)))
        self.assertTrue(all(row["ttl"] == 600 for row in state["frontend_dns_before"].values()))
        self.assertNotIn("PRIVATE KEY", str(state))

    def test_changed_held_target_receipt_cannot_prepare_or_seal_bridge(self):
        self.phase("verifying", archive_sha256="a" * 64, barrier_state={"component_target_receipt_sha256": "b" * 64})
        with (
            patch("apps.provisioning.component_migration_worker.run_source_operation"),
            patch(
                "apps.provisioning.component_migration_worker.run_target_operation",
                return_value={"target_receipt_sha256": "c" * 64},
            ),
            patch("apps.provisioning.component_migration_worker.run_bridge_operation") as bridge,
            patch("apps.provisioning.component_migration_worker.commit_component_cutover") as commit,
            self.assertRaisesRegex(ValueError, "changed"),
        ):
            self.worker()._verify(self.migration, self.token)
        bridge.assert_not_called()
        commit.assert_not_called()


class ComponentContractApprovedUnderEarlierWebminTests(ComponentAdmissionTestBase):
    """An approval stored before a Webmin requalification keeps its recorded version and must still finish."""

    def setUp(self):
        super().setUp()
        self.facts["source"]["webmin"] = "2.670"
        # The target answers its tenant verify for the pinned native account (the target's domain id).
        answer_tenant_verification(
            self, domain_id="987654321", owner=self.account.virtualmin_username, sites=["987654321"]
        )
        # The deployment that approved this contract qualified 2.670.
        with patch("apps.provisioning.component_migration_manifest.QUALIFIED_NATIVE_VERSION", ("2.670", "8.3.0")):
            self.migration = self.start(self.approve(self.review()))
        self.token = uuid4()
        self.assertTrue(self.migration.acquire_lease(self.token, timedelta(minutes=5)))
        self.events.clear()

    def phase(self, status, **fields):
        # fsm-bypass: establish the persisted checkpoint left by an independent prior worker.
        VirtualminMigration.objects.filter(pk=self.migration.pk).update(status=status, **fields)
        self.migration.refresh_from_db()

    def worker(self):
        from apps.provisioning.component_migration_worker import ComponentMigrationWorker  # noqa: PLC0415

        return ComponentMigrationWorker()

    def test_held_source_rolls_back_through_native_release(self):
        self.phase(
            "compensating",
            restore_issued=True,
            archive_sha256="a" * 64,
            barrier_state={"component_source_hold_issued": True, "target_domain_id": "987654321"},
        )
        from apps.provisioning.component_migration_transport import (  # noqa: PLC0415
            source_operation_refusal,
            source_operation_variables,
        )
        from apps.provisioning.component_target_transport import (  # noqa: PLC0415
            target_operation_refusal,
            target_operation_variables,
        )

        self.assertIsNone(
            source_operation_refusal(
                self.server, source_operation_variables(self.migration, self.token, "source_release")
            )
        )
        self.assertIsNone(
            target_operation_refusal(
                self.target, target_operation_variables(self.migration, self.token, "target_remove")
            )
        )
        actions = []
        with (
            patch(
                "apps.provisioning.component_migration_worker.run_target_operation",
                side_effect=lambda _m, _t, action: actions.append(action),
            ),
            patch(
                "apps.provisioning.component_migration_worker.run_source_operation",
                side_effect=lambda _m, _t, action: actions.append(action),
            ),
        ):
            result = self.worker().execute(self.migration, self.token)
        self.assertTrue(result.is_ok(), result)
        self.assertEqual(actions, ["target_remove", "source_release"])
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "rolled_back")
        self.account.refresh_from_db()
        self.assertEqual(self.account.server_id, self.server.pk)

    def test_held_source_resolves_manually_to_compensation(self):
        self.phase(
            "needs_review",
            parked_phase="restoring",
            barrier_state={"component_source_hold_issued": True},
            lease_token=None,
            worker_lease_expires_at=None,
        )
        with self.captureOnCommitCallbacks(execute=True):
            result = resolve_migration(self.migration, resolved_by=self.staff, note="Keep the original source")
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "compensating")

    def test_committed_contract_completes(self):
        self.phase(
            "activating",
            archive_sha256="a" * 64,
            cutover_committed_at=timezone.now(),
            barrier_state={
                "target_domain_id": "987654321",
                "component_target_receipt_sha256": "b" * 64,
                "component_source_hold_issued": True,
                "component_source_seal_intent": True,
                "component_source_sealed": True,
                "component_target_sealed": True,
                "component_bridge_origin_certificate": "public certificate fixture at native transport boundary",
            },
        )
        self.account.server = self.target
        self.account.save(update_fields=["server"])
        MigrationBridge.objects.create(
            migration=self.migration,
            source_server=self.server,
            target_server=self.target,
            domain=self.account.domain,
            evidence={"component_source_retained": True},
        )
        route = {"operation_id": str(self.migration.pk), "action": "source_route", "phase": "routed"}
        frontend = {self.account.domain: {"agreed": True, "ttl": 0}}
        with (
            patch(
                "apps.provisioning.component_migration_worker.run_target_operation",
                return_value={"target_domain_id": "987654321", "phase": "active"},
            ),
            patch("apps.provisioning.component_migration_worker.run_bridge_operation"),
            patch("apps.provisioning.component_migration_worker.run_source_operation", return_value=route),
            patch("apps.provisioning.component_migration_worker.observe_frontends", return_value=(frontend, [])),
            patch("apps.provisioning.migration_bridge_cleanup.schedule_bridge_cleanup"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            result = self.worker().execute(self.migration, self.token)
        self.assertTrue(result.is_ok(), result)
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.status, "completed", self.migration.error_detail)


class ComponentAutoConvergeSettingTests(ComponentAdmissionTestBase):
    """The setting itself, written through SettingsService, decides what a new activation records (default off)."""

    KEY = "provisioning.component_auto_converge_enabled"

    def setUp(self):
        super().setUp()
        # The migration base answers settings from a dict; this key alone is read through the real SettingsService.
        real_get_setting = SettingsService.get_setting.side_effect
        self.enterContext(
            patch(
                "apps.settings.services.SettingsService.get_setting",
                side_effect=lambda key, default=None: (
                    REAL_GET_SETTING(key, default) if key == self.KEY else real_get_setting(key, default)
                ),
            )
        )
        self.migration = self.start(self.approve(self.review()))
        self.token = uuid4()
        self.assertTrue(self.migration.acquire_lease(self.token, timedelta(minutes=5)))

    def record_decision(self) -> object:
        from apps.provisioning.component_migration_worker import ComponentMigrationWorker  # noqa: PLC0415

        ComponentMigrationWorker()._record_activation_decision(self.migration, self.token)
        self.migration.refresh_from_db()
        return self.migration.barrier_state["component_target_auto_converge"]

    def test_an_activation_records_auto_converge_off_by_default(self):
        self.assertIs(self.record_decision(), False)

    def test_an_activation_records_auto_converge_on_when_the_setting_is_enabled(self):
        result = SettingsService.update_setting(
            key="provisioning.component_auto_converge_enabled", value=True, reason="effect test"
        )
        self.assertTrue(result.is_ok(), result)
        self.assertIs(self.record_decision(), True)

    def test_turning_the_setting_off_again_is_what_a_new_activation_records(self):
        SettingsService.update_setting(key="provisioning.component_auto_converge_enabled", value=True, reason="on")
        SettingsService.update_setting(key="provisioning.component_auto_converge_enabled", value=False, reason="off")
        self.assertIs(self.record_decision(), False)
