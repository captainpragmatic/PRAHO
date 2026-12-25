"""Billing convergence takes its own lease without replaying component activation."""

from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.utils import timezone

from apps.provisioning.component_target_transport import target_operation_refusal, target_operation_variables
from apps.provisioning.migration_enabled_state import reconcile_committed_target
from apps.provisioning.tenant_verification import TENANT_VERIFY_TIMEOUT
from apps.provisioning.virtualmin_migration_models import VirtualminMigration
from tests.factories.node_security_factories import tenant_node
from tests.provisioning.test_component_migration_admission import ComponentAdmissionTestBase


class ComponentCurrentPolicyTests(ComponentAdmissionTestBase):
    def setUp(self):
        super().setUp()
        self.migration = self.start(self.approve(self.review()))
        # fsm-bypass: independently completed native activation, waiting for customer DNS.
        VirtualminMigration.objects.filter(pk=self.migration.pk).update(
            status="repointing",
            cutover_committed_at=timezone.now(),
            archive_sha256="a" * 64,
            barrier_state={
                "component_source_sealed": True,
                "component_target_sealed": True,
                "component_target_receipt_sha256": "b" * 64,
                "component_target_activation_complete": True,
                "target_domain_id": "987654321",
                "target_activation": {
                    "complete": True,
                    "server_id": str(self.target.pk),
                    "domain_id": "987654321",
                    "owner": self.account.virtualmin_username,
                },
            },
        )
        # The committed target's tenant receipt answers for its own native account.
        self.pinned = {"domain_id": "987654321", "owner": self.account.virtualmin_username, "sites": ["987654321"]}
        self.account.server = self.target
        self.account.save(update_fields=["server"])
        type(self.service).objects.filter(pk=self.service.pk).update(status="suspended")
        self.remote = {"enabled": True}
        self.enterContext(
            patch("apps.provisioning.migration_enabled_state._target", side_effect=lambda _migration: dict(self.remote))
        )

        def native(migration, token, action, *, enabled):
            self.assertEqual(action, "target_policy")
            values = target_operation_variables(migration, token, action, enabled=enabled)
            self.assertIsNone(target_operation_refusal(self.target, values))
            self.remote["enabled"] = enabled
            return {"phase": "active", "target_domain_id": "987654321"}

        self.native = self.enterContext(
            patch("apps.provisioning.component_target_transport.run_target_operation", side_effect=native)
        )

    def test_current_policy_claims_and_releases_its_own_lease_with_default_task_budget(self):
        result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600)
        self.assertEqual(result, {"success": True, "action": "migration_policy", "enabled": False})
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.migration.refresh_from_db()
        self.assertIsNone(self.migration.lease_token)
        self.assertEqual(self.migration.status, "repointing")
        self.native.assert_called_once()

    def test_active_worker_lease_keeps_policy_writer_out_of_native_operations(self):
        token = uuid4()
        self.assertTrue(self.migration.acquire_lease(token, timedelta(minutes=5)))
        result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600)
        self.assertEqual(result, {"success": True, "action": "operation_active"})
        self.native.assert_not_called()
        self.migration.refresh_from_db()
        self.assertEqual(self.migration.lease_token, token)

    def test_current_policy_can_converge_a_proven_target_parked_for_routing_review(self):
        # fsm-bypass: public DNS uncertainty parks only the completed target's routing phase.
        VirtualminMigration.objects.filter(pk=self.migration.pk).update(
            status="needs_review", parked_phase="repointing"
        )
        self.assertTrue(reconcile_committed_target(str(self.service.pk), task_budget_seconds=600)["success"])
        self.native.assert_called_once()

    def test_uncertain_activation_has_no_background_enable_permission(self):
        # fsm-bypass: activation itself has not completed and cannot be bypassed.
        VirtualminMigration.objects.filter(pk=self.migration.pk).update(
            status="needs_review", parked_phase="activating"
        )
        self.assertIsNone(reconcile_committed_target(str(self.service.pk), task_budget_seconds=600))
        self.native.assert_not_called()

    def test_a_hold_released_between_the_policy_reads_is_decided_again_never_enabled_unchecked(self):
        from apps.provisioning import migration_enabled_state  # noqa: PLC0415

        real = migration_enabled_state.current_policy
        reads = []

        def release_after_first_read(account):
            policy = real(account)
            reads.append(policy.enabled)
            # The admission's read decides whether to check: the hold is released right after it.
            if len(reads) == 1:
                type(self.service).objects.filter(pk=self.service.pk).update(status="active")
            return policy

        leases = []

        def follow_up(_service_id):
            # Queued only once this reconcile released its component lease, so the follow-up can take it.
            leases.append(type(self.migration).objects.get(pk=self.migration.pk).lease_token)

        with (
            patch.object(migration_enabled_state, "current_policy", side_effect=release_after_first_read),
            tenant_node(**self.pinned, verified=False, drift=["987654321:htaccess"], error="") as node,
            patch("apps.provisioning.virtualmin_migration_service._reconcile_after_migration", side_effect=follow_up),
        ):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertEqual(result["action"], "migration_policy_deferred")
        self.assertEqual(leases, [None])
        node.assert_not_called()
        self.native.assert_not_called()
        self.migration.refresh_from_db()
        self.assertIsNone(self.migration.lease_token)

    def test_a_refusal_during_a_brief_hold_is_never_taken_for_a_verification(self):
        # Enabled, held during a refused check, then enabled again: the refusal is not a pass.
        from apps.provisioning import migration_enabled_state  # noqa: PLC0415
        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        real = migration_enabled_state.current_policy
        reads = []

        def release_again_after_the_helper_reads(account):
            policy = real(account)
            reads.append(policy.enabled)
            # Admission reads first, then the check's answer is applied with a fresh read: released right after it.
            if len(reads) == 2:
                type(self.service).objects.filter(pk=self.service.pk).update(status="active")
            return policy

        def hold_while_refusing(_server, request, **_options):
            type(self.service).objects.filter(pk=self.service.pk).update(status="suspended")
            return {
                "schema": 1, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": "tenant", "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": ["987654321:htaccess"], "error": "",
                "verified": False, "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with (
            patch.object(migration_enabled_state, "current_policy", side_effect=release_again_after_the_helper_reads),
            patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=hold_while_refusing),
        ):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertEqual(result["action"], "migration_policy_deferred")
        self.assertNotIn(True, [call.kwargs.get("enabled") for call in self.native.call_args_list])
        # The target, enabled before the brief hold, is switched off rather than left serving refused.
        self.assertFalse(self.remote["enabled"])

    def test_the_tenant_check_holds_no_row_lock_and_a_writer_during_it_is_honoured(self):
        # The check can take minutes; a lifecycle writer is not blocked behind it, and what it did is re-read before
        # anything is applied.
        from django.db import connection  # noqa: PLC0415

        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        self.remote["enabled"] = False
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        baseline = len(connection.atomic_blocks)
        depths = []

        def restore_starts_during_the_check(_server, request, **_options):
            depths.append(len(connection.atomic_blocks))
            type(self.account).objects.filter(pk=self.account.pk).update(restore_hold="restore")
            return {
                "schema": 1, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": "tenant", "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": [], "error": "",
                "verified": True, "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with patch(
            "apps.provisioning.hosting_node_transport.run_tenant_verification",
            side_effect=restore_starts_during_the_check,
        ):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertEqual(depths, [baseline])
        self.assertEqual(result, {"success": True, "action": "operation_active"})
        self.native.assert_not_called()
        self.assertFalse(self.remote["enabled"])

    def test_a_pass_never_enables_over_a_refusal_committed_before_it_is_applied(self):
        from apps.provisioning import migration_enabled_state  # noqa: PLC0415

        self.remote["enabled"] = False
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        real = migration_enabled_state._check_target_tenancy

        def refusal_lands_after_the_pass(migration, account):
            checked = real(migration, account)
            type(self.account).objects.filter(pk=self.account.pk).update(tenant_hold_reason="newer refusal")
            return checked

        with (
            tenant_node(**self.pinned),
            patch.object(migration_enabled_state, "_check_target_tenancy", side_effect=refusal_lands_after_the_pass),
            patch("apps.provisioning.virtualmin_tasks.schedule") as recheck,
        ):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertEqual(result["action"], "migration_policy_deferred")
        self.assertFalse(self.remote["enabled"])
        recheck.assert_called_once()

    def test_an_enabled_targets_identity_failure_is_a_structured_result(self):
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        with patch("apps.provisioning.migration_enabled_state._target", side_effect=ValueError("identity changed")):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertEqual(result, {"success": False, "action": "migration_policy", "error": "identity changed"})
        self.migration.refresh_from_db()
        self.assertIsNone(self.migration.lease_token)

    def test_a_migration_that_completes_during_a_refusing_check_still_holds_the_account(self):
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        real = {}

        def complete_while_refusing(_server, request, **_options):
            type(self.migration).objects.filter(pk=self.migration.pk).update(status="completed")
            real.update(request)
            from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

            return {
                "schema": 1, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": "tenant", "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": ["987654321:htaccess"], "error": "",
                "verified": False, "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with (
            patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=complete_while_refusing),
            patch("apps.provisioning.virtualmin_migration_service._reconcile_after_migration") as follow_up,
        ):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertIs(result["success"], False)
        self.account.refresh_from_db()
        self.assertTrue(self.account.tenant_hold_reason)
        # Handed to the ordinary reconcile, whose contain branch disables a held active account.
        follow_up.assert_called_once_with(str(self.service.pk))

    def test_a_hold_that_arrives_during_a_refused_check_keeps_the_tenant_hold(self):
        # The lifecycle hold rewrites the account's status message; the tenant hold is not its to clear, so the
        # release that follows still verifies before it enables anything.
        from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS  # noqa: PLC0415

        type(self.service).objects.filter(pk=self.service.pk).update(status="active")

        def hold_while_refusing(_server, request, **_options):
            type(self.service).objects.filter(pk=self.service.pk).update(status="suspended")
            return {
                "schema": 1, "identity": request["identity"], "operation": request["operation"],
                "domain": request["domain"], "domain_id": "987654321", "owner": "tenant", "uid": 1001, "gid": 2001,
                "home": "/home/tenant", "sites": ["987654321"], "drift": ["987654321:htaccess"], "error": "",
                "verified": False, "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            }

        with patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=hold_while_refusing):
            reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.account.refresh_from_db()
        self.assertTrue(self.account.tenant_hold_reason)
        self.assertFalse(self.remote["enabled"])

    def test_a_target_the_node_could_not_judge_yet_is_left_as_it_is_and_checked_again(self):
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        with (
            tenant_node(**self.pinned, verified=False, error="Busy: a native operation still holds x"),
            patch("apps.provisioning.virtualmin_tasks.schedule") as scheduled,
            self.captureOnCommitCallbacks(execute=True),
        ):
            result = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertIs(result.get("retriable"), True)
        # Nothing else would look again, so the check is asked for once more, shortly.
        scheduled.assert_called_once()
        self.assertEqual(scheduled.call_args.args, (
            "apps.provisioning.virtualmin_tasks.reconcile_virtualmin_service_state", str(self.service.pk)
        ))
        self.native.assert_not_called()
        self.assertTrue(self.remote["enabled"])
        self.account.refresh_from_db()
        self.assertNotEqual(self.account.status, "suspended")

    def test_a_receipt_for_another_native_account_never_enables_the_committed_target(self):
        reconcile_committed_target(str(self.service.pk), task_budget_seconds=600)
        self.assertFalse(self.remote["enabled"])
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        with tenant_node():  # a valid, verified receipt, for native account 1001
            refused = reconcile_committed_target(str(self.service.pk), task_budget_seconds=600 + TENANT_VERIFY_TIMEOUT)
        self.assertFalse(refused["success"])
        self.assertIn("names another native account", refused["error"])
        self.assertFalse(self.remote["enabled"])

    def test_a_released_hold_never_enables_a_target_that_drifted_meanwhile(self):
        # The service was held (target disabled); the hold is released after the target drifted. Every enable is
        # judged read-only first, as at activation, and a refusal keeps it off and releases the lease.
        reconcile_committed_target(str(self.service.pk), task_budget_seconds=600)
        self.assertFalse(self.remote["enabled"])
        type(self.service).objects.filter(pk=self.service.pk).update(status="active")
        budget = 600 + TENANT_VERIFY_TIMEOUT
        with tenant_node(**self.pinned, verified=False, drift=["987654321:htaccess"], error="") as node:
            refused = reconcile_committed_target(str(self.service.pk), task_budget_seconds=budget)
        self.assertFalse(refused["success"])
        self.assertIn("drifts from the tenant baseline", refused["error"])
        self.assertEqual(node.call_args.kwargs, {"converge": False})
        self.assertFalse(self.remote["enabled"])
        self.migration.refresh_from_db()
        self.assertIsNone(self.migration.lease_token)
        # Once the node verifies, the same reconcile enables it.
        with tenant_node(**self.pinned):
            enabled = reconcile_committed_target(str(self.service.pk), task_budget_seconds=budget)
        self.assertEqual(enabled, {"success": True, "action": "migration_policy", "enabled": True})
        self.assertTrue(self.remote["enabled"])
