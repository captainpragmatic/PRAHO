"""The overage acceptance harness against the canary's real models: schedules, audit trail, held-INSERT proof (#776)."""

import importlib.util
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.conf import settings
from django.test import TestCase, override_settings
from django.utils import timezone
from django_q.models import Schedule

from apps.audit.models import AuditEvent, audit_mutation_allowed
from apps.provisioning.database_overage_models import DatabaseOverageEpisode, EpisodeState
from apps.provisioning.database_overage_service import audit_episode
from apps.provisioning.virtualmin_tasks import setup_virtualmin_scheduled_tasks
from tests.provisioning.database_overage_fixtures import make_overage_account

HARNESS = Path(settings.BASE_DIR).parents[1] / "tests/virtualmin_lab/native/overage_acceptance.py"


def _harness():
    spec = importlib.util.spec_from_file_location("overage_acceptance_schedules", HARNESS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@override_settings(Q_CLUSTER={**settings.Q_CLUSTER, "name": "native-acceptance"})
class OverageAcceptanceScheduleTests(TestCase):
    def test_the_real_schedules_run_on_the_native_worker_after_setup(self) -> None:
        harness = _harness()
        setup_virtualmin_scheduled_tasks()  # As make native-virtualmin-schedules does: praho-cluster and NULL.
        run = harness.Run
        self.assertFalse(run._schedules_ready())
        relabelled = run._relabel_schedules()
        self.assertIn("database-overages", relabelled)
        self.assertIn("virtualmin-usage-sync", relabelled)
        self.assertTrue(run._schedules_ready())
        self.assertFalse(Schedule.objects.exclude(cluster="native-acceptance").exists())

    def test_setup_refuses_until_the_schedules_exist(self) -> None:
        with self.assertRaisesRegex(ValueError, "native-virtualmin-schedules"):
            _harness().Run._relabel_schedules()


class OverageAcceptanceProofTests(TestCase):
    def episode(self, label: str = "acceptance") -> DatabaseOverageEpisode:
        fixture = make_overage_account(label)
        now = timezone.now()
        return DatabaseOverageEpisode.objects.create(
            account=fixture.account,
            service=fixture.service,
            service_id_snapshot=fixture.service.pk,
            customer_id_snapshot=fixture.customer.pk,
            owner_scope=fixture.usage.owner_scope,
            server_id=fixture.server.pk,
            domain_id=fixture.usage.domain_id,
            domain=fixture.account.domain,
            opened_at=now - timedelta(days=2),
            deadline_at=now - timedelta(days=1),
        )

    def test_the_first_hold_request_comes_from_the_audit_trail_not_the_refreshed_verification(self) -> None:
        harness = _harness()
        episode = self.episode()
        self.assertIsNone(harness.Run._first_hold_request(episode.pk))
        audit_episode(episode, "database_overage_hold_requested", "first")
        audit_episode(episode, "database_overage_hold_requested", "second")
        first, second = AuditEvent.objects.filter(object_id=str(episode.pk)).order_by("timestamp")
        with audit_mutation_allowed("test: place the hold requests around the deadline"):
            AuditEvent.objects.filter(pk=first.pk).update(timestamp=episode.deadline_at + timedelta(minutes=5))
            AuditEvent.objects.filter(pk=second.pk).update(timestamp=episode.deadline_at - timedelta(hours=1))
        found = harness.Run._first_hold_request(episode.pk)
        self.assertEqual(found, (episode.deadline_at - timedelta(hours=1)).isoformat())
        self.assertIsNone(harness.Run._first_hold_request(self.episode("other").pk))  # Another episode's trail is not it.


class OverageAcceptanceHeldInsertTests(TestCase):
    def run_at(self, directory: str, generation: int, tenant_results: list[dict]) -> object:
        harness = _harness()
        run = object.__new__(harness.Run)
        run.evidence = harness.logic.EvidenceLog(Path(directory))
        run.episode = SimpleNamespace(
            pk="0b0e9c1e-0000-4000-8000-000000000001",
            state=EpisodeState.HELD,
            verified_at=timezone.now(),
            hold_generation=generation,
        )
        run.observe = mock.Mock()
        run.tenant = mock.Mock(side_effect=[{"results": [result]} for result in tenant_results])
        return run

    def test_an_insert_that_worked_while_held_fails_every_later_generation(self) -> None:
        worked = {"rc": 0, "stdout": "", "stderr": ""}
        with tempfile.TemporaryDirectory() as directory:
            run = self.run_at(directory, 1, [worked, worked, worked, worked])
            with self.assertRaisesRegex(ValueError, "could still INSERT"):
                run.do_tenant_checks()
            self.assertIsNotNone(run.evidence.result("insert-failure"))
            later = self.run_at(directory, 2, [])  # A re-hold must not give the run a clean slate.
            with self.assertRaisesRegex(ValueError, "INSERT worked"):
                later.do_tenant_checks()
            later.tenant.assert_not_called()
