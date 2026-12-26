"""Restore fails closed at every gate: authorization, ownership, force, ambiguity.

The transport-based restore (#431) replaced the stubbed component machinery.
These tests pin the real gates: a backup restores only onto its own account,
force can never override foreign or unverifiable ownership, a live domain
gets a safety backup before any destructive dispatch, and ambiguous remote
outcomes surface as UNKNOWN-retriability errors (parked for attention at the
job layer) with the pushed archive retained for reconciliation.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

from django.test import TestCase
from django.utils import timezone

from apps.common.types import Err, Ok, Retriability, retriability_of
from apps.provisioning.virtualmin_backup_service import RestoreConfig, VirtualminBackupService
from apps.provisioning.virtualmin_gateway import (
    RateLimitOutcome,
    VirtualminAPIError,
    VirtualminConfig,
    VirtualminGateway,
    VirtualminResponse,
    VirtualminUnreachableError,
)
from apps.provisioning.virtualmin_migration_models import StagedArchiveCleanup
from apps.provisioning.virtualmin_models import VirtualminServer
from tests.factories.node_security_factories import (
    answer_tenant_verification,
    attest_verified_destination,
    verified_destination_server,
)


def _listing_row(domain: str, username: str, enabled: bool | None) -> dict[str, Any]:
    return {"domain": domain, "username": username, "enabled": enabled, "attributes": {}}


def _restore_response(*, success: bool, raw: str) -> Ok[VirtualminResponse]:
    return Ok(
        VirtualminResponse(
            success=success,
            data={"status": "success"} if success else {"error": "guesswork"},
            raw_response=raw,
            http_status=200,
            execution_time=0.1,
            program="restore-domain",
            server_hostname="vm.example.com",
        )
    )


class RestoreFailClosedTests(TestCase):
    """The real restore workflow refuses everything it cannot prove safe."""

    def setUp(self) -> None:
        answer_tenant_verification(self)  # a converged tenant node answers lifecycle verify calls (ADR-0078)
        self.server = verified_destination_server(
            hostname="vm.example.com", api_username="praho-api"
        )
        self.service = VirtualminBackupService(self.server)
        # A verified destination inspects the web archive first; that inspection has its own tests.
        inspection = patch("apps.provisioning.virtualmin_restore_policy.inspect_web_archive", return_value=None)
        inspection.start()
        self.addCleanup(inspection.stop)
        self.account = MagicMock()
        self.account.quota_managed = False
        self.account.domain = "example.com"
        self.account.service_id = 42
        self.account.virtualmin_username = "owner"
        self.account.server_id = self.server.pk  # restored on its own node
        self.config = RestoreConfig(backup_id="bk-1")
        self.metadata = {
            "archive_name": "virtualmin_backup_" + "a" * 32 + ".tar.gz",
            "checksum_sha256": "b" * 64,
            "praho_service_id": "42",
            "domain": "example.com",
        }
        download_patch = patch.object(
            self.service, "_download_backup_to_spool", return_value=Ok(("/spool/x.tar.gz", self.metadata))
        )
        download_patch.start()
        self.addCleanup(download_patch.stop)
        release_patch = patch("apps.provisioning.spool.release_spool_reservation")
        release_patch.start()
        self.addCleanup(release_patch.stop)
        self.gateway = MagicMock()
        gateway_patch = patch(
            "apps.provisioning.virtualmin_backup_service.VirtualminGateway", return_value=self.gateway
        )
        gateway_patch.start()
        self.addCleanup(gateway_patch.stop)
        self.listing = patch(
            "apps.provisioning.virtualmin_migration_service.list_migration_domains",
            return_value=Ok([]),
        )
        self.listing_mock = self.listing.start()
        self.addCleanup(self.listing.stop)
        self.push_patch = patch.object(self.service, "_push_archive_to_target", return_value=Ok(None))
        self.push = self.push_patch.start()
        self.addCleanup(self.push_patch.stop)
        self.cleanup_patch = patch.object(self.service, "_cleanup_remote_archive")
        self.remote_cleanup = self.cleanup_patch.start()
        self.addCleanup(self.cleanup_patch.stop)
        self.gateway.call.return_value = _restore_response(
            success=True, raw=json.dumps({"status": "success"})
        )

    def test_wrong_service_authorization_is_refused(self) -> None:
        self.metadata["praho_service_id"] = "999"
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("does not belong", result.unwrap_err())
        self.push.assert_not_called()

    def test_wrong_domain_binding_is_refused(self) -> None:
        self.metadata["domain"] = "other.com"
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("does not match", result.unwrap_err())
        self.push.assert_not_called()

    def test_foreign_owner_refused_regardless_of_force(self) -> None:
        self.listing_mock.return_value = Ok([_listing_row("example.com", "intruder", True)])
        self.config.force_restore = True
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("foreign ownership", result.unwrap_err())
        self.push.assert_not_called()

    def test_unverifiable_state_refused_regardless_of_force(self) -> None:
        self.listing_mock.return_value = Ok([_listing_row("example.com", "owner", None)])
        self.config.force_restore = True
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("unverifiable", result.unwrap_err())
        self.push.assert_not_called()

    def test_live_domain_requires_force(self) -> None:
        self.listing_mock.return_value = Ok([_listing_row("example.com", "owner", True)])
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("force restore", result.unwrap_err())
        self.push.assert_not_called()

    def test_forced_restore_takes_safety_backup_first_and_aborts_on_its_failure(self) -> None:
        self.listing_mock.return_value = Ok([_listing_row("example.com", "owner", True)])
        self.config.force_restore = True
        with patch.object(
            VirtualminBackupService, "backup_domain", return_value=Err("no space")
        ) as safety:
            result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("safety backup failed", result.unwrap_err())
        safety.assert_called_once()
        self.push.assert_not_called()

    def test_safety_backup_id_is_persisted_before_destructive_dispatch(self) -> None:
        self.listing_mock.return_value = Ok([_listing_row("example.com", "owner", True)])
        self.config.force_restore = True
        notes: list[dict[str, Any]] = []
        order: list[str] = []
        self.push.side_effect = lambda *a, **k: order.append("push") or Ok(None)
        with patch.object(
            VirtualminBackupService,
            "backup_domain",
            return_value=Ok({"backup_id": "safety-1"}),
        ):
            result = self.service.restore_domain(
                account=self.account,
                config=self.config,
                note_sink=lambda note: (notes.append(note), order.append("note"), 1)[2],
            )
        self.assertTrue(result.is_ok(), result)
        self.assertEqual(notes, [{"safety_backup_id": "safety-1"}])
        self.assertEqual(order, ["note", "push"])
        self.assertEqual(result.unwrap()["safety_backup_id"], "safety-1")

    def test_an_unrecorded_safety_backup_id_stops_the_restore_before_the_push(self) -> None:
        self.listing_mock.return_value = Ok([_listing_row("example.com", "owner", True)])
        self.config.force_restore = True
        with patch.object(VirtualminBackupService, "backup_domain", return_value=Ok({"backup_id": "safety-1"})):
            result = self.service.restore_domain(account=self.account, config=self.config, note_sink=lambda note: 0)
        self.assertTrue(result.is_err())
        self.assertIn("not recorded", result.unwrap_err())
        self.push.assert_not_called()

    def test_retriable_download_error_propagates_not_parked_unknown(self) -> None:
        """C1: a RETRIABLE download failure must reach the caller RETRIABLE, not UNKNOWN."""
        with patch.object(
            self.service,
            "_download_backup_to_spool",
            return_value=Err("Transfer spool capacity is reserved; retry later", retriability=Retriability.RETRIABLE),
        ):
            result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.RETRIABLE)

    def test_ambiguous_restore_is_unknown_retriability_and_retains_archive(self) -> None:
        self.gateway.call.return_value = _restore_response(success=False, raw="")
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.UNKNOWN)
        # Uncertain outcome: the pushed archive stays for reconciliation.
        self.remote_cleanup.assert_not_called()

    def test_explicit_rejection_is_definite_and_cleans_the_pushed_archive(self) -> None:
        raw = json.dumps({"status": "error", "error": "disk full"})
        self.gateway.call.return_value = _restore_response(success=False, raw=raw)
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("disk full", result.unwrap_err())
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE)
        self.remote_cleanup.assert_called_once()

    def test_unverified_restore_surfaces_as_uncertain(self) -> None:
        # restore-domain succeeds but the domain never shows on the listing.
        calls = {"n": 0}

        def listing_side_effect(gateway: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            return Ok([])

        self.listing_mock.side_effect = listing_side_effect
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("could not be verified", result.unwrap_err())
        self.assertIs(retriability_of(result), Retriability.UNKNOWN)
        self.remote_cleanup.assert_not_called()

    def test_deterministic_refusals_are_not_retriable(self) -> None:
        """C1: a fail-closed refusal must be NOT_RETRIABLE, not UNKNOWN (which would park attention)."""
        self.listing_mock.return_value = Ok([_listing_row("example.com", "owner", True)])
        result = self.service.restore_domain(account=self.account, config=self.config)  # force not set
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE)

    def test_appeared_domain_during_transfer_is_refused(self) -> None:
        """W1: a domain absent at gate-1 but present at the re-gate has no safety backup — refuse."""
        gate_calls = {"n": 0}

        def listing_side_effect(gateway, **kwargs):
            gate_calls["n"] += 1
            # gate-1 sees nothing; the re-gate (after push) sees a live owned domain.
            return Ok([]) if gate_calls["n"] == 1 else Ok([_listing_row("example.com", "owner", True)])

        self.listing_mock.side_effect = listing_side_effect
        self.config.force_restore = True
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("appeared during the transfer", result.unwrap_err())
        # Nothing destructive ran, so the pushed archive is cleaned (determinate).
        self.remote_cleanup.assert_called_once()

    def test_malformed_manifest_archive_name_is_refused(self) -> None:
        """Bot P1: a tampered S3 manifest archive name must never build a spool path."""
        tampered = json.dumps({"archive_name": "../../etc/passwd.tar.gz", "checksum_sha256": "a" * 64}).encode()
        body = type("B", (), {"read": staticmethod(lambda: tampered)})()
        with (
            patch.object(self.service, "_get_s3_client") as s3,
            patch.object(self.service, "_get_backup_bucket", return_value="b"),
        ):
            s3.return_value.get_object.return_value = {"Body": body}
            # setUp patches the instance method; call the REAL one via the class.
            # Validation runs right after the manifest read, before any path build.
            result = VirtualminBackupService._download_backup_to_spool(self.service, "bk-1")
        self.assertTrue(result.is_err())
        self.assertIn("malformed", result.unwrap_err())

    def test_component_selective_restore_is_refused_honestly(self) -> None:
        self.config.restore_email = False
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("all components", result.unwrap_err())

    # ---- #428: what a push left on the target -------------------------------------------------
    def _sink(self) -> tuple[list[dict[str, Any]], Any]:
        notes: list[dict[str, Any]] = []

        def sink(note: dict[str, Any]) -> int:
            notes.append(note)
            return 1

        return notes, sink

    def _real_cleanup(self) -> None:
        self.remote_cleanup.side_effect = lambda server, name: VirtualminBackupService._cleanup_remote_archive(
            self.service, server, name
        )

    def test_a_failed_push_removes_what_reached_the_target(self) -> None:
        self.push.return_value = Err("Backup archive push failed: copy died", retriability=Retriability.NOT_RETRIABLE)
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("copy died", result.unwrap_err())
        self.push.assert_called_once()
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_a_push_that_raises_still_removes_what_reached_the_target(self) -> None:
        self.push.side_effect = RuntimeError("ssh died mid-copy")
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.assertIn("ssh died mid-copy", result.unwrap_err())
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE)
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_the_removal_is_checked_on_the_target_and_a_failure_is_recorded_on_the_job(self) -> None:
        self._real_cleanup()
        self.push.return_value = Err("Backup archive push failed: copy died", retriability=Retriability.NOT_RETRIABLE)
        notes, sink = self._sink()
        with patch.object(
            VirtualminBackupService, "remove_staged_archive", autospec=True, return_value=Err("node unreachable")
        ) as remove:
            result = self.service.restore_domain(account=self.account, config=self.config, note_sink=sink)
        self.assertIn("copy died", result.unwrap_err())
        removal_service, name = remove.call_args.args
        self.assertEqual((removal_service.server, name), (self.server, self.metadata["archive_name"]))
        self.assertEqual(remove.call_args.kwargs, {}, "a published name is never deferred or writer-checked")
        self.assertIn({"staged_archive_left": [self.metadata["archive_name"]]}, notes)

    def test_a_cleanup_exception_never_replaces_the_restore_outcome(self) -> None:
        self._real_cleanup()
        raw = json.dumps({"status": "error", "error": "disk full"})
        self.gateway.call.return_value = _restore_response(success=False, raw=raw)
        notes, sink = self._sink()
        with patch.object(VirtualminBackupService, "remove_staged_archive", side_effect=RuntimeError("boom")):
            result = self.service.restore_domain(account=self.account, config=self.config, note_sink=sink)
        self.assertIn("disk full", result.unwrap_err())
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE)
        self.assertIn({"staged_archive_left": [self.metadata["archive_name"]]}, notes)

    def test_a_timed_out_push_is_recorded_even_when_the_removal_found_nothing(self) -> None:
        """A delayed copy can rename the archive into place after the removal (#428 v2.2 W4)."""
        self.push.side_effect = lambda *args, **kwargs: VirtualminBackupService._push_archive_to_target(
            self.service, *args, **kwargs
        )
        timed_out = Ok(SimpleNamespace(success=False, stdout="", stderr="Playbook timed out after 1s", return_code=-1))
        self.remote_cleanup.return_value = True
        notes, sink = self._sink()
        with patch("apps.infrastructure.ansible_service.AnsibleService") as ansible:
            ansible.return_value.run_server_playbook.return_value = timed_out
            result = self.service.restore_domain(account=self.account, config=self.config, note_sink=sink)
        self.assertIn("timed out", result.unwrap_err())
        self.remote_cleanup.assert_called_once()
        self.assertIn({"staged_archive_left": [self.metadata["archive_name"]]}, notes)

    def test_any_cleanup_record_of_the_pushed_name_is_dropped_before_the_push(self) -> None:
        StagedArchiveCleanup.objects.create(
            server=self.server, archive_name=self.metadata["archive_name"], due_at=timezone.now()
        )
        rows_at_push: list[int] = []
        self.push.side_effect = lambda *args, **kwargs: rows_at_push.append(StagedArchiveCleanup.objects.count()) or Ok(None)
        self.service.restore_domain(account=self.account, config=self.config)
        self.assertEqual(rows_at_push, [0])

    def test_a_tls_error_after_restore_domain_was_sent_keeps_the_archive_as_uncertain(self) -> None:
        """NOT_RETRIABLE from the gateway does not prove restore-domain never ran (#428 v2.2 W3)."""
        error = VirtualminAPIError("SSL error connecting to vm: EOF", "vm.example.com", retriability=Retriability.NOT_RETRIABLE)
        self.gateway.call.return_value = Err(error, retriability=Retriability.NOT_RETRIABLE)
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.assertIs(retriability_of(result), Retriability.UNKNOWN)
        self.remote_cleanup.assert_not_called()

    # ---- a gateway refusal before sending is a definite failure -----------------------------
    def _refusal(self, **state: Any) -> Any:
        """The Err a real gateway returns for restore-domain on a node it refuses before sending."""
        node = verified_destination_server(
            hostname=f"refusing-{uuid4().hex[:8]}.example.com",
            api_username="praho-api",
            **state,
        )
        refused = VirtualminGateway(VirtualminConfig(server=node)).call("restore-domain", {"domain": "example.com"})
        self.assertTrue(refused.is_err())
        return refused

    def test_a_hardening_fence_refusal_is_a_definite_restore_failure(self) -> None:
        refused = self._refusal(security_operation=uuid4())
        self.assertIn("fenced", str(refused.unwrap_err()))
        self.gateway.call.return_value = refused
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE, "never parked for attention")
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_a_health_refusal_is_a_definite_restore_failure(self) -> None:
        refused = self._refusal(status="disabled")
        self.assertIn("not active", str(refused.unwrap_err()))
        self.gateway.call.return_value = refused
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE, "never parked for attention")
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_a_credential_resolution_failure_after_the_push_is_a_definite_restore_failure(self) -> None:
        refused = self._refusal(status="active")  # no API password stored: credential resolution fails
        self.assertIn("No usable Virtualmin credential", str(refused.unwrap_err()))
        self.gateway.call.return_value = refused
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE, "never parked for attention")
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_a_takeover_during_a_failed_push_never_removes_the_pushed_archive(self) -> None:
        """The failed push is definite, but the name is shared with the new owner's push (#428 review P1)."""
        owned = {"now": True}

        def push_then_lose_the_job(*args: Any, **kwargs: Any) -> Any:
            owned["now"] = False
            return Err("Backup archive push failed: copy died", retriability=Retriability.NOT_RETRIABLE)

        self.push.side_effect = push_then_lose_the_job
        notes, sink = self._sink()
        result = self.service.restore_domain(
            account=self.account, config=self.config, ownership=lambda: owned["now"], note_sink=sink
        )
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.remote_cleanup.assert_not_called()
        self.assertIn({"staged_archive_left": [self.metadata["archive_name"]]}, notes)

    # ---- in-loop refusals before the request is sent (#428 review P2) ---------------------------
    def _reachable_gateway(self) -> VirtualminGateway:
        node = VirtualminServer.objects.create(
            hostname=f"inloop-{uuid4().hex[:8]}.example.com",
            api_username="praho-api",
            status="active",
        )
        node.set_api_password("test_password")
        node.save()
        attest_verified_destination(node)
        return VirtualminGateway(VirtualminConfig(server=node))

    def test_a_first_attempt_rate_backend_refusal_is_a_definite_restore_failure(self) -> None:
        gateway = self._reachable_gateway()
        with (
            patch.object(gateway, "_check_qps_limit", return_value=RateLimitOutcome.BACKEND_ERROR),
            patch("apps.provisioning.virtualmin_gateway.safe_request") as sent,
        ):
            refused = gateway.call("restore-domain", {"domain": "example.com"})
        sent.assert_not_called()
        self.assertIn("rate-limit backend", str(refused.unwrap_err()))
        self.gateway.call.return_value = refused
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE, "never parked for attention")
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_a_refusal_after_an_attempt_that_reached_the_network_stays_uncertain(self) -> None:
        gateway = self._reachable_gateway()
        unreachable = VirtualminUnreachableError("Connection timeout", "inloop", retriability=Retriability.RETRIABLE)
        with (
            patch.object(gateway, "_check_qps_limit", side_effect=[RateLimitOutcome.ALLOWED, RateLimitOutcome.BACKEND_ERROR]),
            patch("apps.provisioning.virtualmin_gateway.safe_request", side_effect=[unreachable]) as sent,
            patch("apps.provisioning.virtualmin_gateway.time.sleep"),
        ):
            refused = gateway.call("restore-domain", {"domain": "example.com"})
        self.assertEqual(sent.call_count, 1, "the first attempt reached the network")
        self.assertIn("rate-limit backend", str(refused.unwrap_err()))
        self.assertIs(getattr(refused.unwrap_err(), "dispatched", True), True)

    def test_two_local_refusals_in_a_row_stay_not_sent(self) -> None:
        gateway = self._reachable_gateway()
        with (
            patch.object(
                gateway, "_check_qps_limit", side_effect=[RateLimitOutcome.EXHAUSTED, RateLimitOutcome.BACKEND_ERROR]
            ),
            patch("apps.provisioning.virtualmin_gateway.safe_request") as sent,
            patch("apps.provisioning.virtualmin_gateway.time.sleep"),
        ):
            refused = gateway.call("restore-domain", {"domain": "example.com"})
        sent.assert_not_called()
        self.assertIn("rate-limit backend", str(refused.unwrap_err()))
        self.assertIs(getattr(refused.unwrap_err(), "dispatched", True), False)
        self.gateway.call.return_value = refused
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE, "never parked for attention")
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_an_unreachable_node_before_sending_is_a_definite_retriable_failure(self) -> None:
        """Never sent is settled: the archive is removed and the job must not park for attention."""
        unreachable = VirtualminUnreachableError("Connection error to vm: refused", "vm.example.com")
        self.gateway.call.return_value = Err(unreachable, retriability=unreachable.retriability)
        result = self.service.restore_domain(account=self.account, config=self.config)
        self.assertTrue(result.is_err())
        self.push.assert_called_once()
        self.assertIs(retriability_of(result), Retriability.RETRIABLE)
        self.remote_cleanup.assert_called_once_with(self.server, self.metadata["archive_name"])

    def test_an_uncertain_restore_records_the_archive_it_keeps(self) -> None:
        error = VirtualminAPIError("SSL error connecting to vm: EOF", "vm.example.com", retriability=Retriability.NOT_RETRIABLE)
        cases = {
            "tls error after sending": {"call": Err(error, retriability=Retriability.NOT_RETRIABLE)},
            "verification failed": {"call": _restore_response(success=True, raw=json.dumps({"status": "success"}))},
        }
        for label, case in cases.items():
            with self.subTest(label):
                self.remote_cleanup.reset_mock()
                self.gateway.call.return_value = case["call"]
                notes, sink = self._sink()
                with patch.object(
                    VirtualminBackupService, "_verify_restored_domain", return_value=Err("listing failed")
                ):
                    result = self.service.restore_domain(account=self.account, config=self.config, note_sink=sink)
                self.assertIs(retriability_of(result), Retriability.UNKNOWN)
                self.remote_cleanup.assert_not_called()
                self.assertIn({"staged_archive_left": [self.metadata["archive_name"]]}, notes)

    def test_an_unconfirmed_sftp_fence_dispatches_nothing(self) -> None:
        from apps.provisioning import sftp_push  # noqa: PLC0415

        for answer, expected in (
            (Err("unknown", retriability=Retriability.UNKNOWN), Retriability.UNKNOWN),
            (Err("refused", retriability=Retriability.NOT_RETRIABLE), Retriability.NOT_RETRIABLE),
        ):
            with self.subTest(expected=expected), patch.object(sftp_push, "fence_account_sftp", return_value=answer):
                result = self.service.restore_domain(account=self.account, config=self.config)
                self.assertIs(retriability_of(result), expected)
                self.assertIn("SFTP fence", result.unwrap_err())
            self.assertNotIn("restore-domain", [call.args[0] for call in self.gateway.call.call_args_list])

    def test_a_confirmed_sftp_fence_lets_the_restore_run(self) -> None:
        from apps.provisioning import sftp_push  # noqa: PLC0415

        with patch.object(sftp_push, "fence_account_sftp", return_value=Ok(None)) as fence:
            self.service.restore_domain(account=self.account, config=self.config)
        fence.assert_called_once()
        self.assertIn("restore-domain", [call.args[0] for call in self.gateway.call.call_args_list])
