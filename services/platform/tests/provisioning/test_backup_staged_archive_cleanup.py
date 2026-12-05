"""#428: no unpublished backup archive is left on a node after a failure.

A standalone backup records its archive name before ``backup-domain`` is sent and drops the record
before the archive is verified or published. When the outcome is certain (an explicit rejection,
a request never sent, a failed fetch stage) the archive is removed at once; when it is not, the
record waits for the sweep, which removes it only once the node proves no writer holds it.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

from django.db import DatabaseError
from django.test import SimpleTestCase
from django.utils import timezone

from apps.common.types import Err, Ok, Result, Retriability, retriability_of
from apps.provisioning.virtualmin_backup_service import (
    STAGED_ARCHIVE_MARGIN,
    BackupConfig,
    VirtualminBackupService,
)
from apps.provisioning.virtualmin_gateway import (
    VirtualminAPIError,
    VirtualminConfig,
    VirtualminGateway,
    VirtualminUnreachableError,
)
from apps.provisioning.virtualmin_migration_models import SpoolReservation, StagedArchiveCleanup
from apps.provisioning.virtualmin_models import VirtualminServer
from tests.provisioning.test_virtualmin_backup_transport import ARCHIVE_BYTES, BackupNodeFixture, _response

ARCHIVE = "virtualmin_backup_" + "b" * 32 + ".tar.gz"


class RemoveStagedArchiveTests(SimpleTestCase):
    """The checked removal asks the node to refuse while a writer may hold the archive."""

    def setUp(self) -> None:
        self.ansible = MagicMock()
        patcher = patch("apps.infrastructure.ansible_service.AnsibleService", return_value=self.ansible)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.service = VirtualminBackupService(MagicMock(hostname="vm1.example.com"))

    def _run(self, **outcome: Any) -> None:
        self.ansible.run_server_playbook.return_value = Ok(SimpleNamespace(**outcome))

    def test_existing_callers_send_no_writer_check(self) -> None:
        self._run(success=True, stdout="", return_code=0)
        self.assertTrue(self.service.remove_staged_archive(ARCHIVE).is_ok())
        variables = self.ansible.run_server_playbook.call_args.args[2]
        self.assertEqual(variables, {"archive_name": ARCHIVE})

    def test_writer_check_is_requested_on_the_node(self) -> None:
        self._run(success=True, stdout="", return_code=0)
        self.assertTrue(self.service.remove_staged_archive(ARCHIVE, refuse_while_writing=True).is_ok())
        variables = self.ansible.run_server_playbook.call_args.args[2]
        self.assertEqual(variables, {"archive_name": ARCHIVE, "refuse_while_writing": True})

    def test_a_busy_node_is_a_retriable_refusal(self) -> None:
        self._run(success=False, stdout='"msg": "PRAHO_ARCHIVE_BUSY backup_running 901"', return_code=2)
        removed = self.service.remove_staged_archive(ARCHIVE, refuse_while_writing=True)
        self.assertTrue(removed.is_err())
        self.assertIs(retriability_of(removed), Retriability.RETRIABLE)
        self.assertIn("still in use", removed.unwrap_err())

    def test_any_other_playbook_failure_stays_uncertain(self) -> None:
        self._run(success=False, stdout="fatal: unreachable", return_code=4)
        removed = self.service.remove_staged_archive(ARCHIVE, refuse_while_writing=True)
        self.assertIs(retriability_of(removed), Retriability.UNKNOWN)

    def test_a_transport_error_keeps_its_retriability(self) -> None:
        self.ansible.run_server_playbook.return_value = Err("no route", retriability=Retriability.RETRIABLE)
        removed = self.service.remove_staged_archive(ARCHIVE, refuse_while_writing=True)
        self.assertIs(retriability_of(removed), Retriability.RETRIABLE)


CLEANUP = "virtualmin_remote_cleanup.yml"
FETCH = "virtualmin_backup_fetch.yml"
CLEANED = Ok(SimpleNamespace(success=True, stdout="", return_code=0))


class StagedArchiveLifecycleTests(BackupNodeFixture):
    """A standalone backup's archive is recorded before dispatch and never stranded after it."""

    def setUp(self) -> None:
        super().setUp()
        # As in BackupTransportTests: transport is isolated after native source capture.
        capture = patch.object(self.svc, "_capture_owner_shadow", return_value=Ok(None))
        capture.start()
        self.addCleanup(capture.stop)
        self.played: list[tuple[str, dict[str, Any]]] = []
        self.cleanup_result: Any = CLEANED
        self.fetch: Any = self._good_fetch
        self.backup_reply: Any = _response("backup-domain")
        self.rows_at_dispatch: list[str] | None = None
        self.gateway.call.side_effect = self._gateway_call

    # ---- fakes ----------------------------------------------------------------------------------
    def _gateway_call(self, program: str, params: dict[str, Any], **kwargs: Any) -> Any:
        if program != "backup-domain":
            return _response(program)
        self.rows_at_dispatch = list(StagedArchiveCleanup.objects.values_list("archive_name", flat=True))
        reply = self.backup_reply
        return reply() if callable(reply) else reply

    def _fake_fetch(self, deployment: Any, playbook: str, variables: dict[str, Any], **kwargs: Any) -> Any:
        self.played.append((playbook, dict(variables)))
        if playbook == CLEANUP:
            return self.cleanup_result
        self.assertEqual(playbook, FETCH)
        return self.fetch(variables)

    def _good_fetch(self, variables: dict[str, Any]) -> Any:
        archive = Path(variables["spool_dir"]) / variables["archive_name"]
        archive.write_bytes(ARCHIVE_BYTES)
        sha = hashlib.sha256(ARCHIVE_BYTES).hexdigest()
        return Ok(SimpleNamespace(success=True, stdout=f"BACKUP_SHA256={sha}\n", return_code=0))

    # ---- helpers --------------------------------------------------------------------------------
    def _dispatched(self) -> str:
        """The archive name backup-domain was sent; fails unless dispatch was actually reached."""
        sent = [call for call in self.gateway.call.call_args_list if call.args[0] == "backup-domain"]
        self.assertEqual(len(sent), 1, "backup-domain was never dispatched")
        return Path(sent[0].args[1]["dest"]).name

    def _cleanup_calls(self) -> list[dict[str, Any]]:
        return [variables for playbook, variables in self.played if playbook == CLEANUP]

    def _backup(self, config: BackupConfig | None = None) -> Result[dict[str, Any], str]:
        return self.svc.backup_domain(account=self.account, config=config or BackupConfig())

    def _assert_removed_at_once(self, name: str) -> None:
        self.assertEqual(self._cleanup_calls(), [{"archive_name": name, "refuse_while_writing": True}])
        self.assertFalse(StagedArchiveCleanup.objects.exists())

    def _assert_deferred(self, name: str, *, within: timedelta) -> StagedArchiveCleanup:
        row = StagedArchiveCleanup.objects.get()
        self.assertEqual((row.server_id, row.archive_name), (self.server.pk, name))
        self.assertLessEqual(row.due_at, timezone.now() + within)
        self.assertGreater(row.due_at, timezone.now() + within - timedelta(minutes=2))
        return row

    # ---- arm and disarm -------------------------------------------------------------------------
    def test_the_name_is_recorded_before_dispatch_and_dropped_before_publication(self) -> None:
        published_rows: list[int] = []
        self.s3.put_object.side_effect = lambda **kwargs: published_rows.append(StagedArchiveCleanup.objects.count())
        result = self._backup()
        self.assertTrue(result.is_ok(), result)
        name = self._dispatched()
        self.assertEqual(self.rows_at_dispatch, [name])
        self.assertEqual(published_rows, [0, 0])
        self.assertEqual(self._cleanup_calls(), [])

    def test_a_record_that_cannot_be_written_sends_nothing(self) -> None:
        with patch.object(StagedArchiveCleanup.objects, "update_or_create", side_effect=DatabaseError("down")):
            result = self._backup()
        self.assertTrue(result.is_err())
        self.assertEqual([c for c in self.gateway.call.call_args_list if c.args[0] == "backup-domain"], [])
        self.s3.put_object.assert_not_called()

    def test_the_backup_call_carries_the_deadline_the_record_was_armed_with(self) -> None:
        with patch("time.perf_counter", return_value=1000.0):
            result = self._backup()
        self.assertTrue(result.is_ok(), result)
        self._dispatched()
        sent = next(c for c in self.gateway.call.call_args_list if c.args[0] == "backup-domain")
        self.assertEqual(sent.kwargs["deadline"], 1000.0 + sent.kwargs["timeout_seconds"])

    def test_a_dispatcher_stalled_past_its_deadline_sends_nothing(self) -> None:
        gateway = VirtualminGateway(VirtualminConfig(server=self.server))
        with patch.object(gateway, "_make_request") as request:
            result = gateway.call("backup-domain", {"domain": self.account.domain}, deadline=time.perf_counter() - 1)
        self.assertTrue(result.is_err())
        request.assert_not_called()

    # ---- certain outcomes: removed at once ------------------------------------------------------
    def test_an_explicit_rejection_removes_the_archive_at_once(self) -> None:
        raw = json.dumps({"status": "error", "error": "disk full"})
        self.backup_reply = _response("backup-domain", success=False, raw=raw)
        result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIn("disk full", result.unwrap_err())
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE)
        self._assert_removed_at_once(self._dispatched())

    def test_a_config_backup_rejection_removes_the_archive_too(self) -> None:
        raw = json.dumps({"status": "error", "error": "disk full"})
        self.backup_reply = _response("backup-domain", success=False, raw=raw)
        result = self._backup(BackupConfig(backup_type="config_only"))
        self.assertTrue(result.is_err())
        self._assert_removed_at_once(self._dispatched())

    def test_a_request_never_sent_removes_the_archive_at_once(self) -> None:
        refused = VirtualminUnreachableError("Connection error to vm1: refused", "vm1.example.com")
        self.backup_reply = Err(refused, retriability=refused.retriability)
        result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.RETRIABLE, "never sent is a settled outcome")
        self._assert_removed_at_once(self._dispatched())

    def test_a_gateway_refusal_before_sending_removes_the_archive_at_once(self) -> None:
        fenced = VirtualminServer.objects.create(
            hostname="fenced.example.com", api_username="praho-api", legacy_security_admission=True,
            security_operation=uuid4(),
        )
        refused = VirtualminGateway(VirtualminConfig(server=fenced)).call("backup-domain", {"domain": "x.example.com"})
        self.assertIn("fenced", str(refused.unwrap_err()))
        self.backup_reply = refused
        result = self._backup()
        self.assertTrue(result.is_err())
        self._assert_removed_at_once(self._dispatched())

    def test_a_rejection_whose_removal_fails_keeps_a_durable_record(self) -> None:
        raw = json.dumps({"status": "error", "error": "disk full"})
        self.backup_reply = _response("backup-domain", success=False, raw=raw)
        self.cleanup_result = Ok(SimpleNamespace(success=False, stdout="PRAHO_ARCHIVE_BUSY backup_running 9", return_code=2))
        result = self._backup()
        self.assertTrue(result.is_err())
        name = self._dispatched()
        self.assertEqual(len(self._cleanup_calls()), 1)
        row = self._assert_deferred(name, within=timedelta(minutes=15))
        self.assertIn("still in use", row.last_error)

    # ---- uncertain outcomes: deferred to the sweep ----------------------------------------------
    def test_an_unanswered_backup_defers_removal_and_stays_unknown(self) -> None:
        self.backup_reply = _response("backup-domain", success=False, raw="")
        result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.UNKNOWN)
        name = self._dispatched()
        self.assertEqual(self._cleanup_calls(), [])
        self._assert_deferred(name, within=timedelta(minutes=5))

    def test_a_tls_error_during_the_backup_call_defers_removal(self) -> None:
        """NOT_RETRIABLE from the gateway does not prove the writer finished (v2.1 C1)."""
        error = VirtualminAPIError("SSL error connecting to vm1: EOF", "vm1.example.com", retriability=Retriability.NOT_RETRIABLE)
        self.backup_reply = Err(error, retriability=Retriability.NOT_RETRIABLE)
        result = self._backup()
        self.assertTrue(result.is_err())
        name = self._dispatched()
        self.assertEqual(self._cleanup_calls(), [])
        self._assert_deferred(name, within=timedelta(minutes=5))

    # ---- fetch stage: the writer has finished, so the archive goes at once ----------------------
    def test_a_spool_that_is_not_private_removes_the_node_archive(self) -> None:
        Path(self.spool.name).chmod(0o755)
        result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIn("private", result.unwrap_err())
        self._assert_removed_at_once(self._dispatched())

    def test_a_full_spool_removes_the_node_archive_and_stays_retriable(self) -> None:
        refused = Err("Transfer spool capacity is reserved; retry later", retriability=Retriability.RETRIABLE)
        with patch("apps.provisioning.spool.acquire_spool_reservation", return_value=refused):
            result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.RETRIABLE)
        self._assert_removed_at_once(self._dispatched())

    def test_a_fetch_that_raises_removes_the_node_archive(self) -> None:
        def explode(variables: dict[str, Any]) -> Any:
            raise RuntimeError("ssh died")

        self.fetch = explode
        result = self._backup()
        self.assertTrue(result.is_err())
        self._assert_removed_at_once(self._dispatched())
        self.assertFalse(SpoolReservation.objects.exists())

    def test_a_fetch_without_checksum_evidence_removes_the_node_archive(self) -> None:
        self.fetch = lambda variables: Ok(SimpleNamespace(success=True, stdout="no evidence", return_code=0))
        result = self._backup()
        self.assertTrue(result.is_err())
        self._assert_removed_at_once(self._dispatched())

    def test_a_failed_fetch_whose_cleanup_also_fails_is_recorded(self) -> None:
        self.fetch = lambda variables: Ok(SimpleNamespace(success=False, stdout="", return_code=-1))
        self.cleanup_result = Ok(SimpleNamespace(success=False, stdout="fatal: unreachable", return_code=4))
        result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIn("fetch failed", result.unwrap_err())
        name = self._dispatched()
        self.assertEqual(len(self._cleanup_calls()), 1)
        self._assert_deferred(name, within=timedelta(minutes=15))
        self.s3.put_object.assert_not_called()

    # ---- publication fence ----------------------------------------------------------------------
    def test_a_name_claimed_by_the_cleanup_during_the_fetch_is_never_published(self) -> None:
        def claimed_fetch(variables: dict[str, Any]) -> Any:
            StagedArchiveCleanup.objects.filter(archive_name=variables["archive_name"]).update(
                claim_token=uuid4(), claimed_at=timezone.now()
            )
            return self._good_fetch(variables)

        self.fetch = claimed_fetch
        result = self._backup()
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.NOT_RETRIABLE)
        self._dispatched()
        self.s3.put_object.assert_not_called()

    def test_a_name_once_claimed_is_never_published_even_after_the_claim_was_released(self) -> None:
        def released_fetch(variables: dict[str, Any]) -> Any:
            StagedArchiveCleanup.objects.filter(archive_name=variables["archive_name"]).update(
                claim_token=None, claimed_at=timezone.now()
            )
            return self._good_fetch(variables)

        self.fetch = released_fetch
        result = self._backup()
        self.assertTrue(result.is_err())
        self.s3.put_object.assert_not_called()

    def test_a_name_whose_record_vanished_is_never_published(self) -> None:
        """A finished cleanup deletes the row: zero rows disarmed means the archive may be gone."""

        def cleaned_fetch(variables: dict[str, Any]) -> Any:
            StagedArchiveCleanup.objects.filter(archive_name=variables["archive_name"]).delete()
            return self._good_fetch(variables)

        self.fetch = cleaned_fetch
        result = self._backup()
        self.assertTrue(result.is_err())
        self.s3.put_object.assert_not_called()

    def test_a_name_claimed_before_the_fetch_is_not_fetched(self) -> None:
        def claimed_reply() -> Any:
            StagedArchiveCleanup.objects.update(claim_token=uuid4(), claimed_at=timezone.now())
            return _response("backup-domain")

        self.backup_reply = claimed_reply
        result = self._backup()
        self.assertTrue(result.is_err())
        self._dispatched()
        self.assertEqual([playbook for playbook, _ in self.played], [])
        self.assertTrue(StagedArchiveCleanup.objects.exists(), "the claimed record stays with the sweep")

    def test_one_transfer_budget_bounds_the_whole_backup(self) -> None:
        """Successive reads of the setting differ; the record, the reservation and the fetch use one value."""
        reads = iter(range(1000, 100000, 1000))
        seen: dict[str, Any] = {}

        def integer_setting(key: str, default: Any = None) -> Any:
            return next(reads) if key == "provisioning.migration_transfer_timeout_seconds" else default

        def dispatched() -> Any:
            row = StagedArchiveCleanup.objects.get()
            seen["armed_budget"] = row.due_at - timezone.now()
            return _response("backup-domain")

        def watched_fetch(variables: dict[str, Any]) -> Any:
            seen["due_at_fetch"] = StagedArchiveCleanup.objects.get().due_at
            seen["fetch_started"] = timezone.now()
            return self._good_fetch(variables)

        original_fake = self._fake_fetch

        def runner(deployment: Any, playbook: str, variables: dict[str, Any], **kwargs: Any) -> Any:
            if playbook == FETCH:
                seen["fetch_timeout"] = kwargs["timeout_seconds"]
            return original_fake(deployment, playbook, variables, **kwargs)

        from apps.provisioning import spool  # noqa: PLC0415

        reserve = spool.acquire_spool_reservation

        def reservation(*args: Any) -> Any:
            seen["reservation_ttl"] = args[4]
            return reserve(*args)

        self.backup_reply = dispatched
        self.fetch = watched_fetch
        self.ansible.run_playbook.side_effect = runner
        with (
            patch("apps.settings.services.SettingsService.get_integer_setting", side_effect=integer_setting),
            patch("apps.provisioning.spool.acquire_spool_reservation", side_effect=reservation),
        ):
            self.assertTrue(self._backup().is_ok())
        budget = seen["fetch_timeout"]
        backup_timeout = 1800
        armed = seen["armed_budget"].total_seconds() - backup_timeout - STAGED_ARCHIVE_MARGIN.total_seconds()
        self.assertAlmostEqual(armed, budget, delta=5)
        self.assertEqual(seen["reservation_ttl"], budget + 300)
        self.assertGreater(seen["due_at_fetch"], seen["fetch_started"] + timedelta(seconds=budget))


class TransferTimeoutEffectTests(BackupNodeFixture):
    """provisioning.migration_transfer_timeout_seconds bounds the fetch and the armed record's due time."""

    def setUp(self) -> None:
        super().setUp()
        self.backups = VirtualminBackupService(self.server)
        self.settings = {"provisioning.migration_transfer_timeout_seconds": 4321}
        integer = patch(
            "apps.settings.services.SettingsService.get_integer_setting",
            side_effect=lambda key, default=None: self.settings.get(key, default),
        )
        integer.start()
        self.addCleanup(integer.stop)
        self.fetch_timeouts: list[int] = []

    def _fake_fetch(self, deployment: Any, playbook: str, variables: dict[str, Any], **kwargs: Any) -> Any:
        self.assertEqual(playbook, FETCH)
        self.fetch_timeouts.append(kwargs["timeout_seconds"])
        Path(variables["spool_dir"], variables["archive_name"]).write_bytes(ARCHIVE_BYTES)
        sha = hashlib.sha256(ARCHIVE_BYTES).hexdigest()
        return Ok(SimpleNamespace(success=True, stdout=f"BACKUP_SHA256={sha}\n", return_code=0))

    def test_the_setting_bounds_the_fetch_and_pushes_the_armed_due_time_past_it(self) -> None:
        name = f"virtualmin_backup_{uuid4().hex}.tar.gz"
        StagedArchiveCleanup.objects.create(server=self.server, archive_name=name, due_at=timezone.now())
        self.backups._armed_archive = name
        started = timezone.now()
        fetched = self.backups._fetch_archive_to_spool({"archive_name": name, "disk_usage_mb": 1})
        self.assertTrue(fetched.is_ok(), fetched)
        self.assertEqual(self.fetch_timeouts, [4321])
        self.assertGreater(StagedArchiveCleanup.objects.get().due_at, started + timedelta(seconds=4321))
