"""#428: the sweep removes deferred staged archives only once the node proves no writer holds them.

A record is claimed with a token by a conditional UPDATE (due and unclaimed, or its lease expired)
committed before the task is queued. Each claim gets one delivery: the task's first UPDATE sets
``started_at`` only while the token is still the row's. The sweep never re-creates a row: it
writes only through conditional updates and deletes keyed on its token.
"""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, call, patch
from uuid import uuid4

from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from apps.common.types import Ok
from apps.provisioning import staged_archive_cleanup as sweep
from apps.provisioning import virtualmin_tasks
from apps.provisioning.virtualmin_backup_service import VirtualminBackupService
from apps.provisioning.virtualmin_migration_models import StagedArchiveCleanup
from apps.provisioning.virtualmin_models import VirtualminServer
from tests.provisioning.test_virtualmin_backup_transport import BackupNodeFixture

CLEANED = Ok(SimpleNamespace(success=True, stdout="", return_code=0))
BUSY = Ok(SimpleNamespace(success=False, stdout="PRAHO_ARCHIVE_BUSY backup_running 77", return_code=2))


def _name() -> str:
    return f"virtualmin_backup_{uuid4().hex}.tar.gz"


class SweepFixture(BackupNodeFixture):
    """A managed node whose playbook runner answers the cleanup playbook only."""

    def setUp(self) -> None:
        super().setUp()
        self.cleanups: list[dict[str, Any]] = []
        self.cleanup_result: Any = CLEANED
        self.during_cleanup: Any = None
        queue = patch("apps.provisioning.staged_archive_cleanup.async_task", create=True)
        self.async_task = queue.start()
        self.addCleanup(queue.stop)

    def _fake_fetch(self, deployment: Any, playbook: str, variables: dict[str, Any], **kwargs: Any) -> Any:
        self.assertEqual(playbook, "virtualmin_remote_cleanup.yml")
        self.cleanups.append(dict(variables))
        if self.during_cleanup is not None:
            self.during_cleanup()
        return self.cleanup_result

    def row(self, *, due_in: timedelta = -timedelta(minutes=1), **fields: Any) -> StagedArchiveCleanup:
        return StagedArchiveCleanup.objects.create(
            server=self.server, archive_name=_name(), due_at=timezone.now() + due_in, **fields
        )

    def claimed(self, row: StagedArchiveCleanup) -> str:
        self.async_task.reset_mock()
        self.assertEqual(sweep.reclaim_staged_archives(), 1)
        row.refresh_from_db()
        self.assertIsNotNone(row.claim_token)
        return str(row.claim_token)


class ReclaimTests(SweepFixture):
    def test_only_due_rows_are_claimed_oldest_first_and_queued_after_the_claim(self) -> None:
        early = self.row(due_in=-timedelta(hours=2))
        late = self.row(due_in=-timedelta(minutes=1))
        future = self.row(due_in=timedelta(minutes=10))
        self.assertEqual(sweep.reclaim_staged_archives(), 2)
        for row in (early, late, future):
            row.refresh_from_db()
        self.assertIsNone(future.claim_token)
        self.assertIsNone(future.claimed_at)
        for row in (early, late):
            self.assertIsNotNone(row.claim_token)
            self.assertIsNotNone(row.claimed_at)
            self.assertIsNone(row.started_at)
        self.assertEqual(
            self.async_task.call_args_list,
            [
                call(sweep.TASK, str(early.pk), str(early.claim_token), timeout=sweep.TASK_TIMEOUT),
                call(sweep.TASK, str(late.pk), str(late.claim_token), timeout=sweep.TASK_TIMEOUT),
            ],
        )
        self.assertLess(timedelta(seconds=sweep.TASK_TIMEOUT), sweep.LEASE_TTL)

    def test_at_most_five_rows_per_pass(self) -> None:
        for _ in range(7):
            self.row()
        self.assertEqual(sweep.reclaim_staged_archives(), 5)
        self.assertEqual(StagedArchiveCleanup.objects.filter(claim_token__isnull=False).count(), 5)

    def test_a_live_lease_is_left_alone_and_an_expired_one_is_reclaimed_with_a_new_token(self) -> None:
        old = uuid4()
        live = self.row(claim_token=uuid4(), claimed_at=timezone.now() - timedelta(minutes=5))
        expired = self.row(
            claim_token=old, claimed_at=timezone.now() - sweep.LEASE_TTL - timedelta(minutes=1),
            started_at=timezone.now() - sweep.LEASE_TTL,
        )
        live_token = live.claim_token
        self.assertEqual(sweep.reclaim_staged_archives(), 1)
        live.refresh_from_db()
        expired.refresh_from_db()
        self.assertEqual(live.claim_token, live_token)
        self.assertNotIn(expired.claim_token, (None, old))
        self.assertIsNone(expired.started_at, "a new token must be able to start")

    def test_a_node_under_maintenance_is_not_claimed(self) -> None:
        row = self.row()
        with patch("apps.infrastructure.node_maintenance_gate.maintenance_refusal", return_value="hardening"):
            self.assertEqual(sweep.reclaim_staged_archives(), 0)
        row.refresh_from_db()
        self.assertIsNone(row.claim_token)
        self.async_task.assert_not_called()


    def test_rows_on_blocked_nodes_cannot_starve_an_eligible_row(self) -> None:
        blocked = VirtualminServer.objects.create(
            name="vm-blocked", hostname="blocked.example.com", api_username="praho-acl", api_port=10000, status="active"
        )
        for minutes in range(5):
            StagedArchiveCleanup.objects.create(
                server=blocked, archive_name=_name(), due_at=timezone.now() - timedelta(hours=1, minutes=minutes)
            )
        eligible = self.row(due_in=-timedelta(minutes=1))
        with patch(
            "apps.infrastructure.node_maintenance_gate.maintenance_refusal",
            side_effect=lambda node_id, **kwargs: "maintenance" if node_id == blocked.pk else None,
        ):
            self.assertEqual(sweep.reclaim_staged_archives(), 1)
        eligible.refresh_from_db()
        self.assertIsNotNone(eligible.claim_token)
        self.assertFalse(StagedArchiveCleanup.objects.filter(server=blocked, claim_token__isnull=False).exists())


class CleanupTaskTests(SweepFixture):
    def test_the_node_is_asked_to_refuse_while_writing_and_success_drops_the_row(self) -> None:
        row = self.row()
        token = self.claimed(row)
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "cleaned"})
        self.assertEqual(self.cleanups, [{"archive_name": row.archive_name, "refuse_while_writing": True}])
        self.assertFalse(StagedArchiveCleanup.objects.filter(pk=row.pk).exists())

    def test_a_busy_node_keeps_the_row_and_never_unmarks_the_claim(self) -> None:
        self.cleanup_result = BUSY
        row = self.row()
        token = self.claimed(row)
        before = timezone.now()
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "retrying"})
        row.refresh_from_db()
        self.assertIsNone(row.claim_token)
        self.assertIsNotNone(row.claimed_at, "a name once claimed is never published")
        self.assertIsNone(row.started_at)
        self.assertEqual(row.attempts, 1)
        self.assertIn("still in use", row.last_error)
        self.assertGreaterEqual(row.due_at, before + sweep.RETRY_DELAY - timedelta(seconds=5))
        self.assertLessEqual(row.due_at, timezone.now() + sweep.RETRY_DELAY)

    def test_a_long_busy_node_backs_off_to_daily_and_logs_without_dropping(self) -> None:
        self.cleanup_result = BUSY
        row = self.row(attempts=sweep.BACKOFF_AFTER - 1)
        token = self.claimed(row)
        with self.assertLogs("apps.provisioning.staged_archive_cleanup", level="ERROR"):
            sweep.cleanup_staged_archive(str(row.pk), token)
        row.refresh_from_db()
        self.assertEqual(row.attempts, sweep.BACKOFF_AFTER)
        self.assertGreater(row.due_at, timezone.now() + timedelta(hours=23))

    def test_a_destroyed_node_drops_the_row_without_a_remote_call(self) -> None:
        row = self.row()
        token = self.claimed(row)
        self.server.node_deployment.status = "destroyed"
        self.server.node_deployment.save(update_fields=["status"])
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "dropped"})
        self.assertEqual(self.cleanups, [])
        self.assertFalse(StagedArchiveCleanup.objects.filter(pk=row.pk).exists())

    def test_an_imported_node_without_a_deployment_keeps_trying_over_its_own_transport(self) -> None:
        deployment = self.server.node_deployment
        deployment.virtualmin_server = None
        deployment.save(update_fields=["virtualmin_server"])
        row = self.row()
        token = self.claimed(row)
        removal = Ok(None)
        with patch.object(VirtualminBackupService, "remove_staged_archive", return_value=removal) as remove:
            self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "cleaned"})
        remove.assert_called_once_with(row.archive_name, refuse_while_writing=True)

    def test_a_delivery_that_starts_after_its_lease_expired_does_nothing(self) -> None:
        row = self.row()
        token = self.claimed(row)
        StagedArchiveCleanup.objects.filter(pk=row.pk).update(
            claimed_at=timezone.now() - sweep.LEASE_TTL - timedelta(minutes=1)
        )
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "stale"})
        self.assertEqual(self.cleanups, [])
        row.refresh_from_db()
        self.assertEqual((row.attempts, row.started_at), (0, None))

    def test_a_delivery_that_starts_in_time_renews_its_lease(self) -> None:
        row = self.row()
        token = self.claimed(row)
        StagedArchiveCleanup.objects.filter(pk=row.pk).update(
            claimed_at=timezone.now() - sweep.LEASE_TTL + timedelta(minutes=1)
        )
        later = timezone.now() + timedelta(minutes=5)
        rotated: list[int] = []

        def reclaim_mid_run() -> None:
            with patch("django.utils.timezone.now", return_value=later):
                rotated.append(sweep.reclaim_staged_archives())

        self.during_cleanup = reclaim_mid_run
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "cleaned"})
        self.assertEqual(rotated, [0], "a running delivery's lease was renewed when it started")

    def test_a_duplicate_delivery_does_nothing(self) -> None:
        row = self.row()
        token = self.claimed(row)
        self.cleanup_result = BUSY
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "retrying"})
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "stale"})
        self.assertEqual(len(self.cleanups), 1)
        row.refresh_from_db()
        self.assertEqual(row.attempts, 1)

    def test_a_stale_token_does_nothing(self) -> None:
        row = self.row()
        self.claimed(row)
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), str(uuid4())), {"action": "stale"})
        self.assertEqual(self.cleanups, [])
        self.assertTrue(StagedArchiveCleanup.objects.filter(pk=row.pk).exists())

    def test_a_stale_completion_cannot_delete_a_reclaimed_row(self) -> None:
        row = self.row()
        token = self.claimed(row)
        fresh = uuid4()
        self.during_cleanup = lambda: StagedArchiveCleanup.objects.filter(pk=row.pk).update(
            claim_token=fresh, started_at=None
        )
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "stale"})
        row.refresh_from_db()
        self.assertEqual(row.claim_token, fresh)

    def test_a_record_deleted_during_the_removal_is_never_recreated(self) -> None:
        self.cleanup_result = BUSY
        row = self.row()
        token = self.claimed(row)
        self.during_cleanup = lambda: StagedArchiveCleanup.objects.filter(pk=row.pk).delete()
        sweep.cleanup_staged_archive(str(row.pk), token)
        self.assertFalse(StagedArchiveCleanup.objects.exists())

    def test_a_removal_that_raises_keeps_the_row(self) -> None:
        row = self.row()
        token = self.claimed(row)
        with patch.object(VirtualminBackupService, "remove_staged_archive", side_effect=RuntimeError("ssh died")):
            self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), token), {"action": "retrying"})
        row.refresh_from_db()
        self.assertIn("ssh died", row.last_error)


class ReclaimHookTests(TestCase):
    def test_the_stalled_operation_reclaim_runs_the_sweep_after_job_takeover(self) -> None:
        order = MagicMock()
        with (
            patch.object(virtualmin_tasks, "_reclaim_backup_restore_jobs", side_effect=lambda counts: order.takeover()),
            patch.object(sweep, "reclaim_staged_archives", side_effect=lambda: (order.sweep(), 0)[1]),
        ):
            virtualmin_tasks.reclaim_stalled_virtualmin_operations()
        self.assertEqual(order.mock_calls, [call.takeover(), call.sweep()])

    def test_a_sweep_that_raises_never_blocks_the_takeover_or_the_rest_of_the_reclaim(self) -> None:
        order = MagicMock()
        with (
            patch.object(virtualmin_tasks, "_reclaim_backup_restore_jobs", side_effect=lambda counts: order.takeover()),
            patch.object(sweep, "reclaim_staged_archives", side_effect=RuntimeError("db gone")),
            patch.object(virtualmin_tasks, "_sweep_spool_orphans", side_effect=lambda counts: order.orphans()),
            self.assertLogs("apps.provisioning.virtualmin_tasks", level="ERROR"),
        ):
            counts = virtualmin_tasks.reclaim_stalled_virtualmin_operations()
        self.assertIn("jobs_taken_over", counts)
        self.assertEqual(order.mock_calls, [call.takeover(), call.orphans()])


class PublicationFenceInterleavingTests(TransactionTestCase):
    """Committed steps in a fixed order: the claim and the disarm can never both succeed (v2.2 C1)."""

    def setUp(self) -> None:
        self.server = VirtualminServer.objects.create(
            name="vm-fence", hostname="fence.example.com", api_username="praho-acl", api_port=10000, status="active"
        )
        self.service = VirtualminBackupService(self.server)
        self.name = _name()
        StagedArchiveCleanup.objects.create(
            server=self.server, archive_name=self.name, due_at=timezone.now() - timedelta(minutes=1)
        )
        queue = patch("apps.provisioning.staged_archive_cleanup.async_task", create=True)
        self.async_task = queue.start()
        self.addCleanup(queue.stop)
        removal = patch.object(VirtualminBackupService, "remove_staged_archive")
        self.remove = removal.start()
        self.addCleanup(removal.stop)

    def _token(self) -> str:
        return str(StagedArchiveCleanup.objects.get(archive_name=self.name).claim_token)

    def test_claim_then_disarm_is_refused(self) -> None:
        self.assertEqual(sweep.reclaim_staged_archives(), 1)
        self.assertFalse(self.service._disarm_staged(self.name))
        self.assertTrue(StagedArchiveCleanup.objects.filter(archive_name=self.name).exists())

    def test_disarm_then_claim_finds_nothing(self) -> None:
        self.assertTrue(self.service._disarm_staged(self.name))
        self.assertEqual(sweep.reclaim_staged_archives(), 0)
        self.async_task.assert_not_called()

    def test_a_completed_cleanup_then_disarm_is_refused(self) -> None:
        self.remove.return_value = Ok(None)
        self.assertEqual(sweep.reclaim_staged_archives(), 1)
        row = StagedArchiveCleanup.objects.get(archive_name=self.name)
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), self._token()), {"action": "cleaned"})
        self.assertFalse(self.service._disarm_staged(self.name))

    def test_a_released_failed_attempt_still_refuses_the_disarm(self) -> None:
        from apps.common.types import Err, Retriability  # noqa: PLC0415

        self.remove.return_value = Err("busy", retriability=Retriability.RETRIABLE)
        self.assertEqual(sweep.reclaim_staged_archives(), 1)
        row = StagedArchiveCleanup.objects.get(archive_name=self.name)
        self.assertEqual(sweep.cleanup_staged_archive(str(row.pk), self._token()), {"action": "retrying"})
        self.assertFalse(self.service._disarm_staged(self.name))

    def test_two_deliveries_of_one_claim_proceed_once(self) -> None:
        self.remove.return_value = Ok(None)
        self.assertEqual(sweep.reclaim_staged_archives(), 1)
        row = StagedArchiveCleanup.objects.get(archive_name=self.name)
        token = self._token()
        outcomes = [sweep.cleanup_staged_archive(str(row.pk), token) for _ in range(2)]
        self.assertEqual(outcomes, [{"action": "cleaned"}, {"action": "stale"}])
        self.assertEqual(self.remove.call_count, 1)
