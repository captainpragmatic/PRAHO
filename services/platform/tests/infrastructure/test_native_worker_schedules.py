"""Every schedule the native lab installs is run by the native worker (make native-worker), as django-q decides it."""

import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock
from uuid import uuid4

from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone
from django_q import scheduler as q_scheduler
from django_q.conf import Conf
from django_q.models import Schedule

from apps.provisioning.virtualmin_tasks import setup_virtualmin_scheduled_tasks
from tests.helpers.native_authority import make_authority, native_settings


class NativeWorkerScheduleTests(TestCase):
    def test_the_native_worker_runs_every_schedule_the_native_lab_installs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cluster = native_settings(make_authority(Path(directory)))["Q_CLUSTER"]
        # make native-virtualmin-schedules and make native-billing-schedules
        call_command("setup_scheduled_tasks", "--virtualmin-only", stdout=mock.Mock())
        call_command("setup_scheduled_tasks", "--billing-only", stdout=mock.Mock())
        installed = set(Schedule.objects.values_list("name", flat=True))
        self.assertIn("database-overages", installed)
        self.assertIn("virtualmin-usage-sync", installed)
        Schedule.objects.update(next_run=timezone.now() - timedelta(minutes=1))
        # The worker's own scheduler pass, with the native cluster's django-q configuration.
        with (
            mock.patch.object(Conf, "PREFIX", cluster["name"]),
            mock.patch.object(Conf, "CLUSTER_NAME", cluster.get("cluster_name", cluster["name"])),
            mock.patch.object(q_scheduler, "async_task", side_effect=lambda *a, **k: uuid4().hex) as enqueue,
            mock.patch.object(q_scheduler.logger, "exception") as failed,
        ):
            q_scheduler.scheduler(broker=mock.Mock())
        failed.assert_not_called()  # The pass stops at its first error; a swallowed one would hide schedules.
        run = {call.kwargs["q_options"]["group"] for call in enqueue.call_args_list}
        self.assertEqual(sorted(installed - run), [])

    def test_reinstalling_the_schedules_repairs_a_stale_cluster_label(self) -> None:
        # A row left on another cluster by an older install would never run; setup must put it back.
        names = ("database-overages", "hosting-warning-deliveries")
        setup_virtualmin_scheduled_tasks()
        Schedule.objects.filter(name__in=names).update(cluster="another-cluster")
        setup_virtualmin_scheduled_tasks()
        clusters = dict(Schedule.objects.filter(name__in=names).values_list("name", "cluster"))
        self.assertEqual(clusters, dict.fromkeys(names))  # Unnamed, as the production catalog pins them.
