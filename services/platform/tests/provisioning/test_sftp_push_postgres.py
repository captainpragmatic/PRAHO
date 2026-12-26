"""Real PostgreSQL proof that SFTP generations are allocated under the node's lock (#787, plan D7)."""

from __future__ import annotations

from unittest import skipUnless
from unittest.mock import patch

from django.db import connection, transaction
from django.test import TransactionTestCase

from apps.provisioning import sftp_push
from apps.provisioning.sftp_allowlist_models import SftpNodeState
from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker
from tests.provisioning.sftp_fixtures import make_server

STATES = "provisioning_sftp_node_states"


@skipUnless(connection.vendor == "postgresql", "Independent row-lock proof requires PostgreSQL")
class SftpPushPostgreSQLTests(TransactionTestCase):
    def setUp(self) -> None:
        patcher = patch("apps.provisioning.virtualmin_security.connection_identity", return_value="identity")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = make_server()
        SftpNodeState.objects.create(server=self.server)  # the row exists: the race is over its lock

    def test_a_concurrent_push_waits_for_the_lock_and_allocates_above_the_holder(self) -> None:
        main = backend_pid()
        held = transaction.atomic()
        held.__enter__()
        try:
            first = sftp_push.build_push(self.server)
            with database_worker(lambda: sftp_push.build_push(self.server)) as (pid, pending):
                wait_for_blocker(pid, main, pending, table=STATES)
                held.__exit__(None, None, None)
                second = pending.result(timeout=30)
        except BaseException:
            if connection.in_atomic_block:
                held.__exit__(None, None, None)
            raise
        self.assertEqual((first.generation, second.generation), (1, 2))
        self.assertEqual(SftpNodeState.objects.get(server=self.server).in_flight_generation, 2)

    def test_a_change_waits_for_a_running_build_and_is_left_unacknowledged_by_it(self) -> None:
        main = backend_pid()
        held = transaction.atomic()
        held.__enter__()
        try:
            plan = sftp_push.build_push(self.server)
            with database_worker(lambda: sftp_push.sftp_access_changed(self.server.pk)) as (pid, pending):
                wait_for_blocker(pid, main, pending, table=STATES, operation="UPDATE")
                held.__exit__(None, None, None)
                pending.result(timeout=30)
        except BaseException:
            if connection.in_atomic_block:
                held.__exit__(None, None, None)
            raise
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual((plan.revision, state.desired_revision), (0, 1))
