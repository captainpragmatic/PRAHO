"""The tenant baseline's lifecycle gate (ADR-0078): an account serves only once its node shows it converged.

Every path that makes an account serve asks the node to converge and verify it, and accepts only a receipt bound to
this node's identity, this account's domain and this operation. A refusal, a mismatch, a timeout or a transport fault
leaves the job in attention (or the migration in review) and the account inactive.
"""

from __future__ import annotations

import uuid
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils import timezone

from apps.common.types import Err, Ok, Retriability
from apps.provisioning.models import Service
from apps.provisioning.node_security_profiles import BASE_PROFILE, LAB_PROFILE, TENANT_PROFILE
from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS
from apps.provisioning.tenant_verification import receipt_refusal, verify_account_tenancy
from apps.provisioning.virtualmin_backup_service import VirtualminBackupService
from apps.provisioning.virtualmin_gateway import VirtualminAPIError, VirtualminResponse
from apps.provisioning.virtualmin_migration_service import VirtualminMigrationService
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob, VirtualminServer
from apps.provisioning.virtualmin_recovery_service import VirtualminRecoveryService
from apps.provisioning.virtualmin_security import connection_identity
from apps.provisioning.virtualmin_service import (
    VirtualminAccountCreationData,
    VirtualminProvisioningService,
    contain_unverified_domain,
)
from apps.provisioning.virtualmin_tasks import reconcile_virtualmin_service_state, retry_virtualmin_job
from tests.factories.node_security_factories import attest_verified_destination, tenant_node
from tests.mocks.virtualmin_mock import MockVirtualminGateway
from tests.provisioning.test_virtualmin_tasks import VirtualminTaskTestBase

REFUSED = {"verified": False, "drift": ["1001:php"], "error": ""}
# The node could not judge the account yet: retried, never a refusal.
BUSY = {"verified": False, "error": "Busy: a native operation still holds x"}
GATEWAY = "apps.provisioning.virtualmin_service.VirtualminGateway"


class TenantReceiptTests(VirtualminTaskTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.tenant_node.stop()  # these tests drive the transport and each answer themselves

    def receipt(self, **fields: object) -> dict[str, object]:
        return {
            "schema": 2,
            "identity": connection_identity(self.server),
            "operation": "op-1",
            "domain": self.account.domain,
            "domain_id": "1001",
            "owner": "tenant",
            "uid": 1001,
            "gid": 2001,
            "home": "/home/tenant",
            "sites": ["1001"],
            "drift": [],
            "error": "",
            "verified": True,
            "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            **fields,
        }

    def refusal(self, receipt: dict[str, object], profile: str = TENANT_PROFILE) -> str | None:
        return receipt_refusal(
            receipt,
            identity=connection_identity(self.server),
            domain=self.account.domain,
            operation="op-1",
            profile=profile,
        )

    def test_a_node_that_could_not_judge_the_account_yet_is_retried_never_refused(self) -> None:
        from apps.provisioning.tenant_verification import is_transient_receipt  # noqa: PLC0415

        for error in ("Lock busy: /var/lib/praho/tenant/lock", "Busy: a native operation still holds x",
                      "Held by a component move: a component fence is being changed"):
            with self.subTest(error=error):
                self.assertTrue(is_transient_receipt(self.receipt(verified=False, error=error)))
                with tenant_node(verified=False, error=error):
                    result = verify_account_tenancy(self.server, self.account.domain, "op-1")
                self.assertIs(result.retriability, Retriability.RETRIABLE)
        self.assertFalse(is_transient_receipt(self.receipt(verified=False, error="Account still drifts: shell")))
        # The receipt the program prints when its locks stay busy past its deadline: no account fields at all.
        lock_busy = {"domain_id": "", "owner": "", "uid": -1, "gid": -1, "home": "", "sites": []}
        with tenant_node(verified=False, error="Lock busy: /var/lib/praho/tenant/lock", **lock_busy):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIs(result.retriability, Retriability.RETRIABLE)

    def test_a_pinned_verify_refuses_a_receipt_for_another_native_account(self) -> None:
        from apps.provisioning.tenant_verification import IDENTITY_MISMATCH, set_tenant_hold  # noqa: PLC0415

        set_tenant_hold(self.account.pk, "drift")
        for answer in ({"domain_id": "2002", "sites": ["2002"]}, {"owner": "someone-else"}):
            with self.subTest(answer=answer), tenant_node(**answer):
                result = verify_account_tenancy(self.server, self.account.domain, "op-1", expect=("1001", "tenant"))
            self.assertTrue(result.is_err())
            self.assertTrue(result.unwrap_err().startswith(IDENTITY_MISMATCH), result.unwrap_err())
            self.assertIs(result.retriability, Retriability.NOT_RETRIABLE)
        # A refused pin never releases the hold the pinned account carries.
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "drift")
        with tenant_node():
            self.assertTrue(verify_account_tenancy(self.server, self.account.domain, "op-1", expect=("1001", "tenant")).is_ok())

    def test_only_a_bound_drift_receipt_for_the_pinned_account_is_repairable(self) -> None:
        from apps.provisioning.tenant_verification import REPAIRABLE_DRIFT  # noqa: PLC0415

        drift = {"verified": False, "drift": ["1001:htaccess"]}
        with tenant_node(**drift):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1", converge=False, expect=("1001", "tenant"))
        self.assertTrue(result.unwrap_err().startswith(REPAIRABLE_DRIFT), result.unwrap_err())
        for name, answer in (
            ("baseline broken", {**drift, "node": {**dict.fromkeys(TENANT_CONTROLS, "pass"), "dispatcher": "fail"}}),
            ("an error too", {**drift, "error": "Account still drifts: shell"}),
            ("another operation", {**drift, "operation": "op-2"}),
            # Restored .htaccess content a converge cannot repair: refused before any write.
            ("htaccess content", {**drift, "drift": ["htaccess_content"]}),
            ("htaccess content beside", {**drift, "drift": ["1001:php_pool", "htaccess_content"]}),
        ):
            with self.subTest(name=name), tenant_node(**answer):
                result = verify_account_tenancy(
                    self.server, self.account.domain, "op-1", converge=False, expect=("1001", "tenant")
                )
            self.assertFalse(result.unwrap_err().startswith(REPAIRABLE_DRIFT), result.unwrap_err())
        # A converge never reports drift as repairable: its own drift is the refusal.
        with tenant_node(**drift):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1", expect=("1001", "tenant"))
        self.assertFalse(result.unwrap_err().startswith(REPAIRABLE_DRIFT))

    def test_a_receipt_from_a_program_that_cannot_tell_htaccess_content_apart_never_converges_htaccess(self) -> None:
        # Programs before schema 2 report restored .htaccess content as plain "htaccess", the name a wide vhost
        # override also has: from them "htaccess" is not repairable. Other drift still is.
        from apps.provisioning.tenant_verification import REPAIRABLE_DRIFT  # noqa: PLC0415

        cases = (
            (1, ["1001:htaccess"], False),
            (1, ["htaccess", "1001:php_pool"], False),
            (1, ["1001:php_pool"], True),
            (2, ["1001:htaccess"], True),
        )
        for schema, drift, repairable in cases:
            with self.subTest(schema=schema, drift=drift), tenant_node(schema=schema, verified=False, drift=drift):
                result = verify_account_tenancy(
                    self.server, self.account.domain, "op-1", converge=False, expect=("1001", "tenant")
                )
            self.assertIs(result.unwrap_err().startswith(REPAIRABLE_DRIFT), repairable, result.unwrap_err())

    def test_a_pinned_verify_judges_a_busy_answer_as_busy_not_as_another_account(self) -> None:
        # A busy receipt names no account (empty id): it is retried, never read as a different one.
        busy = {"domain_id": "", "owner": "", "uid": -1, "gid": -1, "home": "", "sites": []}
        with tenant_node(verified=False, error="Busy: a native operation still holds x", **busy):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1", expect=("1001", "tenant"))
        self.assertIs(result.retriability, Retriability.RETRIABLE)

    def test_a_pinned_verify_defers_a_busy_answer_whose_owner_could_not_be_read(self) -> None:
        # The node names the account by id, but its record could not be re-read after the busy attempt: no owner.
        busy = {"owner": "", "uid": -1, "gid": -1, "home": "", "sites": []}
        with tenant_node(verified=False, error="Busy: a native operation still holds x", **busy):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1", expect=("1001", "tenant"))
        self.assertIs(result.retriability, Retriability.RETRIABLE, result.unwrap_err())
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")
        # The same busy answer for another account id is still another account.
        with tenant_node(verified=False, error="Busy: a native operation still holds x", domain_id="2002", **busy):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1", expect=("1001", "tenant"))
        self.assertIs(result.retriability, Retriability.NOT_RETRIABLE)

    def test_a_pass_never_releases_a_refusal_recorded_while_it_ran(self) -> None:
        from apps.provisioning.tenant_verification import set_tenant_hold  # noqa: PLC0415

        set_tenant_hold(self.account.pk, "older")

        def newer_refusal_meanwhile(_server, request, **_options):
            set_tenant_hold(self.account.pk, "newer")
            return self.receipt(operation=request["operation"])

        with patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=newer_refusal_meanwhile):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIs(result.retriability, Retriability.RETRIABLE)
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "newer")

    def test_a_pass_never_releases_a_newer_refusal_with_the_same_reason(self) -> None:
        from apps.provisioning.tenant_verification import set_tenant_hold  # noqa: PLC0415

        set_tenant_hold(self.account.pk, "drift")

        def same_refusal_again(_server, request, **_options):
            set_tenant_hold(self.account.pk, "drift")
            return self.receipt(operation=request["operation"])

        with patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=same_refusal_again):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIs(result.retriability, Retriability.RETRIABLE)
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "drift")

    def test_a_hold_and_its_audit_event_commit_together(self) -> None:
        from apps.provisioning.tenant_verification import set_tenant_hold  # noqa: PLC0415

        with (
            patch("apps.audit.services.AuditService.log_simple_event", side_effect=RuntimeError("audit down")),
            self.assertRaises(RuntimeError),
        ):
            set_tenant_hold(self.account.pk, "drift")
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def test_a_busy_account_never_hides_a_broken_baseline_a_foreign_receipt_or_seen_drift(self) -> None:
        busy = "Busy: a native operation still holds x"
        broken = dict.fromkeys(TENANT_CONTROLS, "pass") | {"dispatcher": "fail"}
        for case, fields in (
            ("broken baseline", {"node": broken}),
            ("another operation", {"operation": "op-other"}),
            ("drift seen", {"drift": ["1001:php"]}),
        ):
            with self.subTest(case=case), tenant_node(verified=False, error=busy, **fields):
                result = verify_account_tenancy(self.server, self.account.domain, "op-1")
            self.assertIs(result.retriability, Retriability.NOT_RETRIABLE, case)

    def test_the_node_wide_baseline_must_still_hold_between_inspections(self) -> None:
        # A verified account on a node whose own baseline broke since its last inspection still waits.
        for control, verdict in (("dispatcher", "fail"), ("cgi", "fail"), ("update_safety", "fail"), ("kernel", "skipped")):
            with self.subTest(control=control):
                receipt = self.receipt(node={**dict.fromkeys(TENANT_CONTROLS, "pass"), control: verdict})
                self.assertIn("no longer holds", self.refusal(receipt) or "")
        # Only the lab profile may skip the kernel tier.
        skipped = self.receipt(node={**dict.fromkeys(TENANT_CONTROLS, "pass"), "kernel": "skipped"})
        self.assertIsNone(self.refusal(skipped, profile=LAB_PROFILE))
        # An unknown control set or verdict, or a verdict that is not a string, is not a receipt.
        for node in (
            {},
            {**dict.fromkeys(TENANT_CONTROLS, "pass"), "extra": "pass"},
            dict.fromkeys(TENANT_CONTROLS, "ok"),
            {**dict.fromkeys(TENANT_CONTROLS, "pass"), "cgi": ["pass"]},
            {**dict.fromkeys(TENANT_CONTROLS, "pass"), "cgi": {"pass": 1}},
        ):
            with self.subTest(node=sorted(node)[:2]):
                self.assertIn("unsupported", self.refusal(self.receipt(node=node)) or "")

    def test_only_a_receipt_bound_to_this_node_account_and_operation_verifies(self) -> None:
        self.assertIsNone(self.refusal(self.receipt()))
        for field, value in (("identity", "cd" * 32), ("domain", "other.example.com"), ("operation", "op-2")):
            with self.subTest(mismatch=field):
                self.assertIsNotNone(self.refusal(self.receipt(**{field: value})))

    def test_an_unverified_or_malformed_receipt_never_verifies(self) -> None:
        extra = {**self.receipt(), "trusted": True}
        missing = {key: value for key, value in self.receipt().items() if key != "drift"}
        for name, receipt in (
            ("refused", self.receipt(verified=False, error="Account lacks required hosting features")),
            ("truthy, not true", self.receipt(verified="true")),
            ("schema", self.receipt(schema=3)),
            ("schema zero", self.receipt(schema=0)),
            ("extra key", extra),
            ("missing key", missing),
            ("no domain id", self.receipt(domain_id="")),
            ("verified with drift", self.receipt(drift=["1001:php"])),
            ("boolean schema", self.receipt(schema=True)),
            ("null drift", self.receipt(drift=None)),
            ("boolean error", self.receipt(error=False)),
            ("null sites", self.receipt(sites=None)),
            ("numeric drift on a refusal", self.receipt(verified=False, drift=1)),
            ("no owner", self.receipt(owner="")),
            ("negative uid", self.receipt(uid=-1)),
            ("root uid", self.receipt(uid=0)),
            ("root gid", self.receipt(gid=0)),
            ("no hosting scope", self.receipt(sites=[])),
            ("scope without the account", self.receipt(sites=["1002"])),
        ):
            with self.subTest(receipt=name):
                self.assertIsNotNone(self.refusal(receipt))

    def test_the_request_names_this_nodes_identity_domain_and_operation(self) -> None:
        with tenant_node() as node:
            self.assertTrue(verify_account_tenancy(self.server, self.account.domain, "op-1").is_ok())
        (_server, request), _ = node.call_args
        self.assertEqual(
            request, {"domain": self.account.domain, "operation": "op-1", "identity": connection_identity(self.server)}
        )

    def test_a_timeout_or_transport_fault_is_unknown_and_never_verified(self) -> None:
        target = "apps.provisioning.hosting_node_transport.run_tenant_verification"
        for fault in (ValidationError("Native hosting policy operation did not complete"), RuntimeError("ssh reset")):
            with self.subTest(fault=type(fault).__name__), patch(target, side_effect=fault):
                result = verify_account_tenancy(self.server, self.account.domain, "op-1")
            self.assertTrue(result.is_err())
            self.assertIs(result.retriability, Retriability.UNKNOWN)

    def test_the_transport_bounds_the_call_with_a_hard_timeout(self) -> None:
        from apps.provisioning import hosting_node_transport  # noqa: PLC0415

        with patch.object(hosting_node_transport, "_run", return_value={}) as run:
            hosting_node_transport.run_tenant_verification(
                self.server, {"domain": "d", "operation": "o", "identity": "i"}
            )
        self.assertEqual(run.call_args.args[1:4][0], "virtualmin_tenant_verify.yml")
        self.assertEqual(run.call_args.kwargs["timeout"], hosting_node_transport.TENANT_VERIFY_TIMEOUT)
        self.assertGreater(hosting_node_transport.TENANT_VERIFY_TIMEOUT, 180)

    def test_a_read_only_check_runs_the_playbook_that_records_nothing(self) -> None:
        from apps.provisioning import hosting_node_transport  # noqa: PLC0415

        with patch.object(hosting_node_transport, "_run", return_value={}) as run:
            hosting_node_transport.run_tenant_verification(
                self.server, {"domain": "d", "operation": "o", "identity": "i"}, converge=False
            )
        self.assertEqual(run.call_args.args[1], "virtualmin_tenant_check.yml")
        self.assertEqual(run.call_args.args[2]["tenant_action"], "check")
        playbook = (Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/virtualmin_tenant_check.yml").read_text()
        self.assertNotIn("praho-etckeeper-commit", playbook)
        self.assertIn("check-account", playbook)
        self.assertNotIn("- verify", playbook)

    def test_a_running_hosting_policy_execution_fences_verification_into_attention(self) -> None:
        # The transport refuses before any SSH: the result is "not completed", never verified.
        with (
            patch("apps.provisioning.hosting_node_execution.hosting_transport_allowed", return_value=False),
            patch("apps.infrastructure.ansible_service.AnsibleService.run_playbook") as ssh,
        ):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIs(result.retriability, Retriability.UNKNOWN)
        self.assertIn("did not complete", result.unwrap_err())
        ssh.assert_not_called()

    def test_only_the_verify_action_of_the_playbook_is_allowed(self) -> None:
        from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415
        from apps.infrastructure.imported_backup_transport import transport_allows  # noqa: PLC0415

        self.assertIn("virtualmin_tenant_verify.yml", AnsibleService.ALLOWED_PLAYBOOKS)
        self.assertTrue(transport_allows("virtualmin_tenant_verify.yml", {"tenant_action": "verify"}))
        self.assertFalse(transport_allows("virtualmin_tenant_verify.yml", {"tenant_action": "converge"}))
        # Each playbook takes only its own action: the recorded one never runs a check, the check never converges.
        self.assertFalse(transport_allows("virtualmin_tenant_verify.yml", {"tenant_action": "check"}))
        self.assertIn("virtualmin_tenant_check.yml", AnsibleService.ALLOWED_PLAYBOOKS)
        self.assertTrue(transport_allows("virtualmin_tenant_check.yml", {"tenant_action": "check"}))
        self.assertFalse(transport_allows("virtualmin_tenant_check.yml", {"tenant_action": "verify"}))

    def test_the_node_row_is_read_afresh_so_a_newly_selected_profile_is_asked(self) -> None:
        stale = VirtualminServer.objects.get(pk=self.server.pk)
        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version=BASE_PROFILE)
        with tenant_node() as node:
            verify_account_tenancy(VirtualminServer.objects.get(pk=self.server.pk), self.account.domain, "op-1")
        node.assert_not_called()
        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version=stale.security_policy_version)
        loaded_as_base = VirtualminServer.objects.get(pk=self.server.pk)
        loaded_as_base.security_policy_version = BASE_PROFILE  # the caller's copy is stale; the row says tenant
        with tenant_node() as node:
            verify_account_tenancy(loaded_as_base, self.account.domain, "op-1")
        node.assert_called_once()

    def test_a_credential_rotated_during_the_call_voids_the_receipt(self) -> None:
        def rotate(_server: object, request: dict[str, str]) -> dict[str, object]:
            self.server.set_api_password("rotated-mid-call")
            self.server.save()
            return self.receipt(identity=request["identity"])

        with patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=rotate):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIs(result.retriability, Retriability.UNKNOWN)
        self.assertIn("another node or credential", result.unwrap_err())

    def test_unreadable_identity_inputs_are_never_verified(self) -> None:
        with (
            patch(
                "apps.provisioning.tenant_verification.connection_identity",
                side_effect=ValidationError("Configured SSH identity or trust cannot be read."),
            ),
            tenant_node() as node,
        ):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIs(result.retriability, Retriability.UNKNOWN)
        node.assert_not_called()

    def test_every_worker_that_runs_the_gate_budgets_for_it(self) -> None:
        from apps.provisioning import (  # noqa: PLC0415
            migration_enabled_state,
            virtualmin_pair_restore,
            virtualmin_tasks,
        )
        from apps.provisioning.tenant_verification import TENANT_VERIFY_TIMEOUT  # noqa: PLC0415

        # The node waits up to 180 s for an idle account before it converges.
        self.assertGreater(TENANT_VERIFY_TIMEOUT, 180)
        with patch.object(virtualmin_tasks, "async_task", return_value="t") as enqueue:
            virtualmin_tasks.unsuspend_virtualmin_account_async(str(self.account.pk))
            virtualmin_tasks.reconcile_virtualmin_service_state_async(str(self.service.pk))
        # Both may enable a held account, which is checked while disabled and again after the enable.
        for call in enqueue.call_args_list:
            self.assertEqual(
                call.kwargs["timeout"], virtualmin_tasks.get_task_soft_time_limit() + 2 * TENANT_VERIFY_TIMEOUT
            )
        self.assertGreaterEqual(virtualmin_pair_restore.PAIR_VERIFY_MARGIN_SECONDS, 300 + TENANT_VERIFY_TIMEOUT)
        self.assertGreaterEqual(migration_enabled_state._MIN_POLICY_TASK_SECONDS, 600)
        # The reconcile's default budget covers an enabled committed target's policy and its verify call.
        self.assertGreaterEqual(
            virtualmin_tasks.get_task_soft_time_limit(), migration_enabled_state._MIN_POLICY_TASK_SECONDS
        )
        self.assertEqual(
            virtualmin_tasks.VERIFIED_OPERATIONS, frozenset({"create_domain", "unsuspend_domain", "restore_domain"})
        )

    def test_a_base_profile_node_has_no_tenant_program_to_ask(self) -> None:
        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version=BASE_PROFILE)
        self.server.refresh_from_db()
        with tenant_node() as node:
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertEqual(result.unwrap(), {"verified": True, "skipped": "profile"})
        node.assert_not_called()


class TenantLifecycleGateTests(VirtualminTaskTestBase):
    """One revert test per path: a refused check keeps the account from serving."""

    def test_a_fresh_create_parks_for_review_and_stays_inactive(self) -> None:
        service = Service.objects.create(
            customer=self.customer,
            service_plan=self.plan,
            currency=self.currency,
            service_name="new.example.com",
            domain="new.example.com",
            username="newuser",
            billing_cycle="monthly",
            price=Decimal("10.00"),
            status="active",
        )
        data = VirtualminAccountCreationData(
            service=service, domain="new.example.com", template="Default Settings", server=self.server
        )
        gateway = MockVirtualminGateway()
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            result = VirtualminProvisioningService(self.server).create_virtualmin_account(data)
        self.assertTrue(result.is_err())
        job = VirtualminProvisioningJob.objects.get(account__domain="new.example.com", operation="create_domain")
        self.assertEqual(job.status, "attention")
        self.assertIn("did not converge", job.status_message)
        self.assertNotEqual(job.account.status, "active")
        # The created domain is kept for the operator, never deleted or re-created, and does not serve meanwhile.
        self.assertEqual(len(gateway.get_calls("create-domain")), 1)
        self.assertEqual(len(gateway.get_calls("delete-domain")), 0)
        self.assertFalse(gateway.domain_state_of("new.example.com").enabled)
        self.assertIs(job.result["re_disabled"], True)

    def test_a_fresh_create_the_node_could_not_judge_yet_is_contained_and_retried_never_held(self) -> None:
        service = Service.objects.create(
            customer=self.customer, service_plan=self.plan, currency=self.currency, service_name="busy.example.com",
            domain="busy.example.com", username="busyuser", billing_cycle="monthly", price=Decimal("10.00"),
            status="active",
        )
        data = VirtualminAccountCreationData(
            service=service, domain="busy.example.com", template="Default Settings", server=self.server
        )
        gateway = MockVirtualminGateway()
        with patch(GATEWAY, return_value=gateway), tenant_node(**BUSY):
            result = VirtualminProvisioningService(self.server).create_virtualmin_account(data)
        self.assertIs(result.retriability, Retriability.RETRIABLE)
        job = VirtualminProvisioningJob.objects.get(account__domain="busy.example.com", operation="create_domain")
        self.assertEqual(job.status, "failed")
        self.assertIsNotNone(job.next_retry_at)
        self.assertEqual(job.account.tenant_hold_reason, "")
        self.assertFalse(gateway.domain_state_of("busy.example.com").enabled)
        self.assertEqual(len(gateway.get_calls("delete-domain")), 0)

    def test_only_an_explicit_disable_counts_as_contained(self) -> None:
        # A bare JSON answer with no success marker is ambiguous: the domain is left for an operator, never recorded
        # as contained.
        def answer(data: dict[str, object]) -> SimpleNamespace:
            response = VirtualminResponse(
                success=True, data=data, raw_response="{}", http_status=200, execution_time=0.0,
                program="disable-domain", server_hostname=self.server.hostname,
            )
            return SimpleNamespace(call=lambda *_args, **_kwargs: Ok(response))

        for data, contained in (({}, False), ({"status": "success"}, True)):
            with self.subTest(data=data), patch(GATEWAY, return_value=answer(data)):
                self.assertIs(contain_unverified_domain(self.server, "new.example.com"), contained)

    def test_the_same_create_activates_once_the_node_verifies(self) -> None:
        service = Service.objects.create(
            customer=self.customer,
            service_plan=self.plan,
            currency=self.currency,
            service_name="ok.example.com",
            domain="ok.example.com",
            username="okuser",
            billing_cycle="monthly",
            price=Decimal("10.00"),
            status="active",
        )
        data = VirtualminAccountCreationData(
            service=service, domain="ok.example.com", template="Default Settings", server=self.server
        )
        with patch(GATEWAY, return_value=MockVirtualminGateway()), tenant_node():
            result = VirtualminProvisioningService(self.server).create_virtualmin_account(data)
        self.assertEqual(result.unwrap().status, "active")

    def test_a_lost_response_adoption_parks_for_review_and_stays_inactive(self) -> None:
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        job = self._failed_job(status="pending", retry_count=1, claimed_at=timezone.now())
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            result = retry_virtualmin_job(str(job.id))
        self.assertFalse(result["success"])
        job.refresh_from_db()
        self.account.refresh_from_db()
        self.assertEqual(job.status, "attention")
        self.assertNotEqual(self.account.status, "active")
        self.assertEqual(len(gateway.get_calls("create-domain")), 0)
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        self.assertIs(job.result["re_disabled"], True)

    def test_a_busy_create_verified_on_retry_waits_disabled_for_the_gated_enable(self) -> None:
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        job = self._failed_job(status="pending", retry_count=1, claimed_at=timezone.now())
        with patch(GATEWAY, return_value=gateway), tenant_node(**BUSY):
            retry_virtualmin_job(str(job.id))
        job.refresh_from_db()
        self.assertIs(job.result.get("tenant_deferred"), True)
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        VirtualminProvisioningJob.objects.filter(pk=job.pk).update(status="pending", claimed_at=timezone.now())
        real_complete = VirtualminProvisioningJob.mark_completed
        seen_at_completion = []

        def complete(job_row, *args, **kwargs):
            # Completion lets fulfilment act: the account must already be recorded as not serving.
            seen_at_completion.append(VirtualminAccount.objects.get(pk=self.account.pk).status)
            return real_complete(job_row, *args, **kwargs)

        with (
            patch(GATEWAY, return_value=gateway),
            tenant_node(),
            patch.object(VirtualminProvisioningJob, "mark_completed", autospec=True, side_effect=complete),
            patch("apps.provisioning.virtualmin_tasks.reconcile_virtualmin_service_state_async") as reconcile,
        ):
            retry_virtualmin_job(str(job.id))
        self.assertEqual(seen_at_completion, ["suspended"])
        # Verified now, but the domain is still the one the busy attempt disabled: recorded so, and enabled
        # only through the reconcile's gated unsuspend.
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        reconcile.assert_called_once_with(str(self.account.service_id))

    def test_a_busy_adoption_whose_disable_fails_is_held_for_review_not_retried(self) -> None:
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        job = self._failed_job(status="pending", retry_count=1, claimed_at=timezone.now())

        def refused_disable(_params: dict[str, object]) -> dict[str, object]:
            raise VirtualminAPIError("disable not accepted", "test", "disable-domain")

        with (
            patch.object(gateway, "_handle_disable_domain", side_effect=refused_disable),
            patch(GATEWAY, return_value=gateway),
            tenant_node(**BUSY),
        ):
            retry_virtualmin_job(str(job.id))
        job.refresh_from_db()
        self.account.refresh_from_db()
        self.assertEqual(job.status, "attention")
        self.assertTrue(self.account.tenant_hold_reason)

    def test_an_adoption_the_node_could_not_judge_yet_is_contained_and_retried_never_held(self) -> None:
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        job = self._failed_job(status="pending", retry_count=1, claimed_at=timezone.now())
        with patch(GATEWAY, return_value=gateway), tenant_node(**BUSY):
            self.assertFalse(retry_virtualmin_job(str(job.id))["success"])
        job.refresh_from_db()
        self.account.refresh_from_db()
        self.assertEqual(job.status, "failed")
        self.assertIsNotNone(job.next_retry_at)
        self.assertEqual(self.account.tenant_hold_reason, "")
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)

    def test_a_create_or_adoption_whose_limits_fail_parks_without_serving(self) -> None:
        limits = "apps.provisioning.hosting_limit_execution.ensure_managed_limits"
        service = Service.objects.create(
            customer=self.customer, service_plan=self.plan, currency=self.currency, service_name="lim.example.com",
            domain="lim.example.com", username="limuser", billing_cycle="monthly", price=Decimal("10.00"),
            status="active",
        )
        data = VirtualminAccountCreationData(
            service=service, domain="lim.example.com", template="Default Settings", server=self.server
        )
        created = MockVirtualminGateway()
        with patch(GATEWAY, return_value=created), patch(limits, return_value=Err("quota uncertain")), tenant_node():
            self.assertTrue(VirtualminProvisioningService(self.server).create_virtualmin_account(data).is_err())
        job = VirtualminProvisioningJob.objects.get(account__domain="lim.example.com", operation="create_domain")
        self.assertFalse(created.domain_state_of("lim.example.com").enabled)
        self.assertIs(job.result["re_disabled"], True)
        adopted = MockVirtualminGateway()
        adopted.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        retry = self._failed_job(status="pending", retry_count=1, claimed_at=timezone.now())
        with patch(GATEWAY, return_value=adopted), patch(limits, return_value=Err("quota uncertain")), tenant_node():
            self.assertFalse(retry_virtualmin_job(str(retry.id))["success"])
        retry.refresh_from_db()
        self.assertFalse(adopted.domain_state_of(self.account.domain).enabled)
        self.assertIs(retry.result["re_disabled"], True)

    def test_a_restore_whose_limits_fail_does_not_serve(self) -> None:
        listing = Ok([{"domain": self.account.domain, "username": self.account.virtualmin_username}])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        with (
            patch(GATEWAY, return_value=gateway),
            patch("apps.provisioning.virtualmin_migration_service.list_migration_domains", return_value=listing),
            patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Err("quota uncertain")),
        ):
            refused = VirtualminBackupService(self.server)._verify_restored_domain(self.server, self.account)
        self.assertTrue(refused.is_err())
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        # Recorded as what the node now shows, and held, so recovery goes through the verified enable.
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        self.assertTrue(self.account.tenant_hold_reason)

    def test_a_direct_gated_job_persists_a_budget_that_covers_its_verification(self) -> None:
        # A synchronous reconcile or a direct create has no enqueue snapshot; the job it records must still allow for
        # the tenant check, since a retry and the stale-claim sweep read that persisted budget.
        from apps.provisioning.tenant_verification import TENANT_VERIFY_TIMEOUT  # noqa: PLC0415
        from apps.provisioning.virtualmin_tasks import get_task_soft_time_limit  # noqa: PLC0415

        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        with patch(GATEWAY, return_value=gateway), tenant_node():
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_ok())
        unsuspend = VirtualminProvisioningJob.objects.get(account=self.account, operation="unsuspend_domain")
        self.assertEqual(
            unsuspend.parameters["task_budget_seconds"], get_task_soft_time_limit() + 2 * TENANT_VERIFY_TIMEOUT
        )
        # An explicit enqueue snapshot is kept as it is, and an ungated operation gets no allowance.
        self.assertEqual(
            VirtualminProvisioningService(self.server, task_budget_seconds=777)._job_parameters({}, verified=True),
            {"task_budget_seconds": 777},
        )
        self.assertEqual(
            VirtualminProvisioningService(self.server)._job_parameters({}, soft_limit=True),
            {"task_budget_seconds": get_task_soft_time_limit()},
        )

    def test_a_held_account_is_verified_while_disabled_and_never_enabled_while_refused(self) -> None:
        self.account.status = "suspended"
        self.account.tenant_hold_reason = "drift"
        self.account.save(update_fields=["status", "tenant_hold_reason"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            refused = VirtualminProvisioningService(self.server).unsuspend_account(self.account)
        self.assertTrue(refused.is_err())
        self.assertEqual(gateway.get_calls("enable-domain"), [])
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        job = VirtualminProvisioningJob.objects.get(account=self.account, operation="unsuspend_domain")
        self.assertEqual(job.status, "attention")
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        # Verified while disabled, then enabled and checked again: back online.
        VirtualminProvisioningJob.objects.filter(pk=job.pk).delete()
        with patch(GATEWAY, return_value=gateway), tenant_node():
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_ok())
        self.assertTrue(gateway.domain_state_of(self.account.domain).enabled)

    def test_a_hold_that_arrives_during_the_held_check_stops_the_enable(self) -> None:
        self.account.status = "suspended"
        self.account.tenant_hold_reason = "drift"
        self.account.save(update_fields=["status", "tenant_hold_reason"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)

        def suspend_while_checking(_server: object, request: dict[str, str]) -> dict[str, object]:
            Service.objects.filter(pk=self.service.pk).update(status="suspended")
            return self.receipt_for(request)

        with (
            patch(GATEWAY, return_value=gateway),
            patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=suspend_while_checking),
        ):
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_err())
        self.assertEqual(gateway.get_calls("enable-domain"), [])

    def receipt_for(self, request: dict[str, str]) -> dict[str, object]:
        return {
            "schema": 2, "identity": request["identity"], "operation": request["operation"],
            "domain": request["domain"], "domain_id": "1001", "owner": "tenant", "uid": 1001, "gid": 2001,
            "home": "/home/tenant", "sites": ["1001"], "drift": [], "error": "", "verified": True,
            "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
        }

    def test_an_enable_waits_for_review_and_the_account_stays_suspended(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            reconcile_virtualmin_service_state(str(self.service.id))
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "suspended")
        job = VirtualminProvisioningJob.objects.get(account=self.account, operation="unsuspend_domain")
        self.assertEqual(job.status, "attention")

    def test_a_refused_enable_is_disabled_again_on_the_node(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            reconcile_virtualmin_service_state(str(self.service.id))
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        job = VirtualminProvisioningJob.objects.get(account=self.account, operation="unsuspend_domain")
        self.assertIs(job.result["re_disabled"], True)

    def _refused_unsuspend(self, gateway: MockVirtualminGateway) -> None:
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_err())
        VirtualminProvisioningJob.objects.filter(account=self.account).delete()
        self.account.refresh_from_db()

    def test_an_ordinary_unsuspend_its_node_refuses_holds_the_account_for_the_next_enable(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        self._refused_unsuspend(gateway)
        self.assertTrue(self.account.tenant_hold_reason)
        self.assertEqual(self.account.status, "suspended")
        # The next enable is verified while still disabled, so a refusing node never sees it enabled again.
        enables = len(gateway.get_calls("enable-domain"))
        self._refused_unsuspend(gateway)
        self.assertEqual(len(gateway.get_calls("enable-domain")), enables)
        # Only a passing check releases it.
        with patch(GATEWAY, return_value=gateway), tenant_node():
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_ok())
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")
        self.assertTrue(gateway.domain_state_of(self.account.domain).enabled)

    def test_only_the_accounts_own_node_releases_its_hold(self) -> None:
        from apps.provisioning.tenant_verification import _clear_tenant_hold  # noqa: PLC0415

        other = VirtualminServer.objects.create(
            name="vm-other", hostname="other.example.com", api_username="praho-acl", status="active"
        )
        VirtualminAccount.objects.filter(pk=self.account.pk).update(tenant_hold_reason="drift")
        _clear_tenant_hold(other, self.account.domain)
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "drift")
        with tenant_node():
            self.assertTrue(verify_account_tenancy(self.server, self.account.domain, "op-2").is_ok())
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def test_a_restore_onto_another_node_leaves_the_accounts_own_hold_and_status(self) -> None:
        other = VirtualminServer.objects.create(
            name="vm-other", hostname="other.example.com", api_username="praho-acl", status="active"
        )
        self.account.status = "active"
        self.account.save(update_fields=["status"])
        with patch("apps.provisioning.virtualmin_service.contain_unverified_domain", return_value=True):
            VirtualminBackupService._hold_restored(other, self.account, "drift")
        self.account.refresh_from_db()
        self.assertEqual((self.account.status, self.account.tenant_hold_reason), ("active", ""))

    def test_a_refused_enable_whose_disable_failed_is_recorded_serving_and_contained_next(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)

        def refused_disable(_params: dict[str, object]) -> dict[str, object]:
            raise VirtualminAPIError("disable not accepted", "test", "disable-domain")

        with (
            patch.object(gateway, "_handle_disable_domain", side_effect=refused_disable),
            patch(GATEWAY, return_value=gateway),
            tenant_node(**REFUSED),
        ):
            VirtualminProvisioningService(self.server).unsuspend_account(self.account)
        self.assertTrue(gateway.domain_state_of(self.account.domain).enabled)
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "active")
        self.assertTrue(self.account.tenant_hold_reason)
        # The reconcile's contain branch now disables it.
        VirtualminProvisioningJob.objects.filter(account=self.account).delete()
        with patch(GATEWAY, return_value=gateway):
            reconcile_virtualmin_service_state(str(self.service.id))
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)

    def test_an_enable_the_node_could_not_check_yet_is_undone_but_never_held(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        with patch(GATEWAY, return_value=gateway), tenant_node(verified=False, error="Busy: a native operation x"):
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_err())
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def test_a_suspend_never_erases_a_tenant_hold(self) -> None:
        # Held but still serving (its containment did not take), then suspended by billing: the suspend writes its
        # own reason, and the hold is not its to clear.
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="active", tenant_hold_reason="drift")
        self.account.refresh_from_db()
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=True)
        with patch(GATEWAY, return_value=gateway):
            suspended = VirtualminProvisioningService(self.server).suspend_account(self.account, "billing")
        self.assertTrue(suspended.is_ok(), suspended)
        VirtualminProvisioningJob.objects.filter(account=self.account).delete()
        self.account.refresh_from_db()
        self.assertEqual(self.account.status_message, "billing")
        self.assertEqual(self.account.tenant_hold_reason, "drift")
        # So the next unsuspend still verifies while disabled, and a refusing node never sees it enabled.
        self._refused_unsuspend(gateway)
        self.assertEqual(gateway.get_calls("enable-domain"), [])

    def test_an_ambiguous_disable_after_a_refused_enable_is_not_recorded_as_contained(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        real = gateway._handle_disable_domain

        def bare(params: dict[str, object]) -> dict[str, object]:
            real(params)
            return {}  # a JSON answer with no success marker

        with (
            patch.object(gateway, "_handle_disable_domain", side_effect=bare),
            patch(GATEWAY, return_value=gateway),
            tenant_node(**REFUSED),
        ):
            reconcile_virtualmin_service_state(str(self.service.id))
        job = VirtualminProvisioningJob.objects.get(account=self.account, operation="unsuspend_domain")
        self.assertIs(job.result["re_disabled"], False)

    def test_a_retried_enable_is_gated_and_contained_like_the_first(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        job = self._failed_job(operation="unsuspend_domain", status="pending", retry_count=1, claimed_at=timezone.now())
        with patch(GATEWAY, return_value=gateway), tenant_node(**REFUSED):
            result = retry_virtualmin_job(str(job.id))
        self.assertFalse(result["success"])
        job.refresh_from_db()
        self.account.refresh_from_db()
        self.assertEqual(job.status, "attention")
        self.assertEqual(self.account.status, "suspended")
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        self.assertEqual(len(gateway.get_calls("enable-domain")), 1)

    def test_a_restore_the_node_could_not_judge_yet_waits_disabled_and_is_rechecked_never_held(self) -> None:
        listing = Ok([{"domain": self.account.domain, "username": self.account.virtualmin_username}])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        with (
            patch(GATEWAY, return_value=gateway),
            patch("apps.provisioning.virtualmin_migration_service.list_migration_domains", return_value=listing),
            patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
            patch("apps.provisioning.virtualmin_tasks.schedule") as recheck,
            tenant_node(**BUSY),
        ):
            restored = VirtualminBackupService(self.server)._verify_restored_domain(self.server, self.account)
        self.assertTrue(restored.is_ok(), restored)
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        self.account.refresh_from_db()
        self.assertEqual((self.account.status, self.account.tenant_hold_reason), ("suspended", ""))
        recheck.assert_called_once()

    def test_a_busy_restore_onto_another_node_stays_for_review(self) -> None:
        other = VirtualminServer.objects.create(
            name="vm-copy", hostname="copy.example.com", api_username="praho-acl", status="active"
        )
        listing = Ok([{"domain": self.account.domain, "username": self.account.virtualmin_username}])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        with (
            patch(GATEWAY, return_value=gateway),
            patch("apps.provisioning.virtualmin_migration_service.list_migration_domains", return_value=listing),
            patch("apps.provisioning.tenant_verification.verify_account_tenancy",
                  return_value=Err("busy", retriability=Retriability.RETRIABLE)) as checked,
            patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
            patch("apps.provisioning.virtualmin_service.contain_unverified_domain", return_value=True),
            patch("apps.provisioning.virtualmin_tasks.schedule") as recheck,
        ):
            restored = VirtualminBackupService(self.server)._verify_restored_domain(other, self.account)
        # The account lives elsewhere: a reconcile of it would check the wrong node, so an operator decides.
        checked.assert_called_once()
        self.assertTrue(restored.is_err())
        recheck.assert_not_called()

    def test_an_import_or_recovery_the_node_could_not_judge_yet_waits_and_holds_nothing(self) -> None:
        from apps.provisioning.virtualmin_migration_service import MigrationDeferredError  # noqa: PLC0415

        migration = SimpleNamespace(
            pk=uuid.uuid4(), account=self.account, account_id=self.account.pk, target_server=self.server,
            target_server_id=self.server.pk, cutover_committed_at=timezone.now(), contract="cutover",
        )
        for name, service, module in (
            ("migration", VirtualminMigrationService(), "virtualmin_migration_service"),
            ("recovery", VirtualminRecoveryService(), "virtualmin_recovery_service"),
        ):
            with (
                self.subTest(path=name),
                patch(f"apps.provisioning.{module}.destination_refusal", return_value=None, create=True),
                patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
                patch.object(type(service), "_move", autospec=True) as moved,
                tenant_node(**BUSY),
                self.assertRaises(MigrationDeferredError),
            ):
                service._activate(migration, uuid.uuid4())
            moved.assert_not_called()
            self.account.refresh_from_db()
            self.assertEqual(self.account.tenant_hold_reason, "", name)

    def test_an_enable_is_budgeted_for_both_of_its_checks(self) -> None:
        from apps.provisioning.tenant_verification import TENANT_VERIFY_TIMEOUT  # noqa: PLC0415
        from apps.provisioning.virtualmin_tasks import get_task_soft_time_limit  # noqa: PLC0415

        # A held account is checked while disabled and again after the enable.
        self.account.status = "suspended"
        self.account.tenant_hold_reason = "drift"
        self.account.save(update_fields=["status", "tenant_hold_reason"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)
        with patch(GATEWAY, return_value=gateway), tenant_node():
            self.assertTrue(VirtualminProvisioningService(self.server).unsuspend_account(self.account).is_ok())
        job = VirtualminProvisioningJob.objects.get(account=self.account, operation="unsuspend_domain")
        self.assertEqual(job.parameters["task_budget_seconds"], get_task_soft_time_limit() + 2 * TENANT_VERIFY_TIMEOUT)

    def test_a_restore_is_never_verified_without_the_node_receipt(self) -> None:
        listing = Ok([{"domain": self.account.domain, "username": self.account.virtualmin_username}])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        with (
            patch(GATEWAY, return_value=gateway),
            patch("apps.provisioning.virtualmin_migration_service.list_migration_domains", return_value=listing),
            patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
        ):
            with tenant_node(**REFUSED):
                refused = VirtualminBackupService(self.server)._verify_restored_domain(self.server, self.account)
            with tenant_node(operation="restore-stale"):
                replayed = VirtualminBackupService(self.server)._verify_restored_domain(self.server, self.account)
            with tenant_node():
                verified = VirtualminBackupService(self.server)._verify_restored_domain(self.server, self.account)
        self.assertIs(refused.retriability, Retriability.UNKNOWN)
        self.assertIn("did not converge", refused.unwrap_err())
        # The restored content is kept for review but stops serving.
        self.assertFalse(gateway.domain_state_of(self.account.domain).enabled)
        self.assertIn("another operation", replayed.unwrap_err())
        self.assertTrue(verified.is_ok())

    def test_a_legacy_import_refused_on_its_target_never_holds_the_source_account(self) -> None:
        migration = SimpleNamespace(
            pk=uuid.uuid4(),
            account=self.account,
            account_id=self.account.pk,
            target_server=self.server,
            target_server_id=uuid.uuid4(),  # the account still lives on its source
            cutover_committed_at=None,
            contract="legacy",
        )
        service = VirtualminMigrationService()
        with (
            patch("apps.provisioning.virtualmin_migration_service.destination_refusal", return_value=None, create=True),
            patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
            patch.object(type(service), "_move", autospec=True),
            tenant_node(**REFUSED),
            self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
        ):
            service._activate(migration, uuid.uuid4())
        self.account.refresh_from_db()
        self.assertEqual(self.account.tenant_hold_reason, "")

    def test_an_unverified_enable_left_serving_is_held_even_when_the_node_was_only_busy(self) -> None:
        self.account.status = "suspended"
        self.account.save(update_fields=["status"])
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, enabled=False)

        def refused_disable(_params: dict[str, object]) -> dict[str, object]:
            raise VirtualminAPIError("disable not accepted", "test", "disable-domain")

        with (
            patch.object(gateway, "_handle_disable_domain", side_effect=refused_disable),
            patch(GATEWAY, return_value=gateway),
            tenant_node(verified=False, error="Busy: a native operation x"),
        ):
            VirtualminProvisioningService(self.server).unsuspend_account(self.account)
        self.account.refresh_from_db()
        self.assertEqual(self.account.status, "active")
        self.assertTrue(self.account.tenant_hold_reason)

    def test_a_migration_import_recovery_or_component_target_never_activates_unverified(self) -> None:
        migration = SimpleNamespace(
            pk=uuid.uuid4(),
            account=self.account,
            account_id=self.account.pk,
            target_server=self.server,
            target_server_id=self.server.pk,
            cutover_committed_at=timezone.now(),
            contract="cutover",
        )
        for name, service, module in (
            ("migration", VirtualminMigrationService(), "virtualmin_migration_service"),
            ("recovery", VirtualminRecoveryService(), "virtualmin_recovery_service"),
        ):
            with (
                self.subTest(path=name),
                patch(f"apps.provisioning.{module}.destination_refusal", return_value=None, create=True),
                patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
                patch.object(type(service), "_move", autospec=True) as moved,
                tenant_node(**REFUSED),
                self.assertRaisesMessage(ValueError, "Tenant baseline not verified on the target"),
            ):
                service._activate(migration, uuid.uuid4())
            moved.assert_not_called()
            # The committed account carries the refusal, so its next enable verifies first.
            self.account.refresh_from_db()
            self.assertTrue(self.account.tenant_hold_reason, name)
            VirtualminAccount.objects.filter(pk=self.account.pk).update(tenant_hold_reason="")


class TenantNodeAttestationTests(VirtualminTaskTestBase):
    def test_a_reattested_node_binds_its_new_identity(self) -> None:
        before = connection_identity(self.server)
        self.server.set_api_password("rotated")
        self.server.save()
        attest_verified_destination(self.server)
        with tenant_node(identity=before):
            result = verify_account_tenancy(self.server, self.account.domain, "op-1")
        self.assertIn("another node or credential", result.unwrap_err())


class RecoverySeedFieldTests(VirtualminTaskTestBase):
    """The root-only seed field exists only where the tenant program declared it (ADR-0078)."""

    def params(self) -> dict[str, str]:
        from apps.provisioning.virtualmin_service import create_domain_params, declares_seed_field  # noqa: PLC0415

        return create_domain_params(
            domain="seed.example.com",
            username="seed",
            password="".join(("Seed-", "fixture", "42!")),  # joined at runtime: a fixture value, not a credential
            template="Default",
            recovery_seed="PRAHO=abc|CID=7",
            disk_quota_mb=None,
            bandwidth_quota_mb=None,
            seed_field=declares_seed_field(self.server),
        )

    def test_a_tenant_node_gets_the_field_and_a_neutral_description(self) -> None:
        params = self.params()
        self.assertEqual(params["field-praho_seed"], "PRAHO=abc|CID=7")
        self.assertEqual(params["desc"], "Hosting account")

    def test_a_base_profile_node_never_gets_an_undeclared_field(self) -> None:
        from apps.provisioning.virtualmin_node_capability import new_destination_refusal  # noqa: PLC0415

        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version=BASE_PROFILE)
        self.server.refresh_from_db()
        # It takes no new accounts at all; a migration admitted before it went base keeps the old description seed.
        self.assertIsNotNone(new_destination_refusal(self.server))
        params = self.params()
        self.assertNotIn("field-praho_seed", params)
        self.assertEqual(params["desc"], "PRAHO=abc|CID=7")
