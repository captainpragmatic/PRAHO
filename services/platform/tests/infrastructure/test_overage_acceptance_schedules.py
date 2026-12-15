"""The overage acceptance harness against the canary's real models: schedules, audit trail, held-INSERT proof (#776)."""

import contextlib
import importlib.util
import io
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from uuid import uuid4

from django.conf import settings
from django.test import TestCase
from django.utils import timezone
from django_q.models import Schedule

from apps.audit.models import AuditEvent, audit_mutation_allowed
from apps.infrastructure.models import NodeDeployment
from apps.infrastructure.native_lab import native_run_lock
from apps.notifications.models import EmailLog
from apps.provisioning.database_overage_models import (
    DatabaseOverageEpisode,
    DatabaseOverageNotice,
    EpisodeState,
    NoticeKind,
)
from apps.provisioning.database_overage_service import audit_episode
from apps.provisioning.virtualmin_tasks import setup_virtualmin_scheduled_tasks
from tests.helpers.fsm_helpers import force_status
from tests.helpers.native_authority import make_authority
from tests.provisioning.database_overage_fixtures import make_overage_account

HARNESS = Path(settings.BASE_DIR).parents[1] / "tests/virtualmin_lab/native/overage_acceptance.py"


def _harness():
    spec = importlib.util.spec_from_file_location("overage_acceptance_schedules", HARNESS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class OverageAcceptanceScheduleTests(TestCase):
    def test_the_overage_run_needs_the_schedules_the_native_worker_runs(self) -> None:
        run = _harness().Run
        self.assertFalse(run._schedules_ready())
        setup_virtualmin_scheduled_tasks()  # As make native-virtualmin-schedules does.
        self.assertTrue(run._schedules_ready())
        Schedule.objects.filter(name="database-overages").update(cluster="another-cluster")
        self.assertFalse(run._schedules_ready())  # Installed, but no native worker would run it.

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


class OverageAcceptanceReholdTests(TestCase):
    """Production sends one day-14 notice per episode; a later re-hold must not make the run wait for another."""

    def test_the_day_fourteen_notice_counts_in_the_hold_it_was_sent_for(self) -> None:
        harness = _harness()
        fixture = make_overage_account("rehold")
        now = timezone.now()
        episode = DatabaseOverageEpisode.objects.create(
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
        # Generation 1 was held and its day-14 notice accepted; a drift reconciliation then re-held as generation 2.
        force_status(episode, EpisodeState.HELD, field_name="state")
        DatabaseOverageEpisode.objects.filter(pk=episode.pk).update(hold_generation=2, verified_at=now)
        log = EmailLog.objects.create(to_addr="rehold@example.test", subject="Held", template_key="database_overage_day14")
        notice = DatabaseOverageNotice.objects.create(
            episode=episode, kind=NoticeKind.DAY14, recipient_hash="x", hold_generation=1, email_log=log, accepted_at=now
        )
        with tempfile.TemporaryDirectory() as directory:
            run = object.__new__(harness.Run)
            run.evidence = harness.logic.EvidenceLog(Path(directory))
            run.evidence.record("account", {"account_id": str(fixture.account.pk), "domain": fixture.account.domain})
            run.evidence.record("grow-start", {"started_at": (now - timedelta(days=3)).isoformat()})
            run.evidence.record("grow", {"completed_at": (now - timedelta(days=3)).isoformat()})
            sink = {"episode_id": str(episode.pk), "notice_id": str(notice.pk), "hold_generation": 1}
            run.evidence.record("verify-day14", sink)
            observed = run.observe()
            self.assertTrue(observed.day14_accepted)
            self.assertTrue(observed.day14_sink)
            # Sink evidence for another generation than the notice's is not this notice's.
            run.evidence.record("verify-day14", {**sink, "hold_generation": 2})
            self.assertFalse(run.observe().day14_sink)
            # A notice that reports no hold, or a hold the episode never reached, is not accepted.
            for generation in (0, 3):
                DatabaseOverageNotice.objects.filter(pk=notice.pk).update(hold_generation=generation)
                self.assertFalse(run.observe().day14_accepted)


class OverageAcceptanceAccountTests(TestCase):
    """An account that isn't active must stop the run or make it wait, never record success and loop."""

    def run_for(self, directory: str, status: str) -> object:
        harness = _harness()
        run_id = uuid4()
        fixture = make_overage_account("account-" + status)
        domain, username = "ovr-" + run_id.hex[:12] + ".example.com", "ovr" + run_id.hex[:10]
        fixture.customer.name = "Native overage acceptance " + str(run_id)
        fixture.customer.save(update_fields=["name"])
        fixture.service.username, fixture.service.domain = username, domain
        fixture.service.save(update_fields=["username", "domain"])
        type(fixture.account).objects.filter(pk=fixture.account.pk).update(domain=domain, status=status)
        run = object.__new__(harness.Run)
        run.evidence = harness.logic.EvidenceLog(Path(directory))
        run.authority = SimpleNamespace(manifest={"run": str(run_id), "platform_fixture": {"deployment_id": 1}})
        self.server = fixture.server
        return run

    def do_account(self, run: object) -> None:
        deployments = mock.Mock()
        deployments.filter.return_value.first.return_value = SimpleNamespace(virtualmin_server_id=self.server.pk)
        with (
            mock.patch.object(NodeDeployment, "objects", deployments),
            mock.patch("apps.provisioning.hosting_node_policy.managed_quota_refusal", return_value=None),
            mock.patch("apps.provisioning.database_overage_service.allowance_bytes", return_value=1 << 30),
        ):
            run.do_account()

    def test_a_suspended_account_fails_the_run(self) -> None:
        for status in ("suspended", "terminated", "error"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                run = self.run_for(directory, status)
                with self.assertRaisesRegex(ValueError, status):
                    self.do_account(run)
                self.assertIsNone(run.evidence.result("account"))

    def test_an_account_still_provisioning_waits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            run = self.run_for(directory, "provisioning")
            with self.assertRaises(sys.modules[type(run).__module__].Waiting):
                self.do_account(run)
            self.assertIsNone(run.evidence.result("account"))

    def test_an_active_account_is_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            run = self.run_for(directory, "active")
            self.do_account(run)
            self.assertEqual(run.evidence.result("account")["allowance_bytes"], 1 << 30)


class OverageAcceptanceControllerLockTests(TestCase):
    """One controller per native VM: a second advance must not interleave its evidence writes with the first."""

    def main(self, harness: object, authority: object, directory: str, advance: mock.Mock) -> tuple[int, str]:
        argv = ["overage_acceptance.py", "advance", "--manifest", str(authority.path)]
        argv += ["--smtp-manifest", str(Path(directory) / "smtp.json"), "--run-dir", str(Path(directory) / "run")]
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"NATIVE_VM_MANIFEST": str(authority.path)}),
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(harness.logic, "require_native_canary"),
            mock.patch.object(harness, "advance", advance),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exited,
        ):
            harness.main()
        return exited.exception.code, stderr.getvalue()

    def test_a_second_controller_is_refused_before_it_builds_a_run(self) -> None:
        harness = _harness()
        with tempfile.TemporaryDirectory() as directory:
            authority = make_authority(Path(directory))
            advance = mock.Mock(return_value=0)
            with native_run_lock(authority):
                code, stderr = self.main(harness, authority, directory, advance)
            self.assertEqual(code, 1)
            self.assertIn("Another controller", stderr)
            advance.assert_not_called()
            self.assertFalse((Path(directory) / "run").exists())

    def test_the_run_advances_while_holding_the_lock(self) -> None:
        harness = _harness()
        with tempfile.TemporaryDirectory() as directory:
            authority = make_authority(Path(directory))

            def held(*_args: object, **_kwargs: object) -> int:
                with self.assertRaisesRegex(ValueError, "Another controller"), native_run_lock(authority):
                    pass
                return 0

            advance = mock.Mock(side_effect=held)
            code, _stderr = self.main(harness, authority, directory, advance)
            self.assertEqual(code, 0)
            advance.assert_called_once()
