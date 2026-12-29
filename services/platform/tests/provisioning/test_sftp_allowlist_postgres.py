"""Real PostgreSQL races for the SFTP allowlist chokepoint (#787): the cap and the expiry sweep."""

from __future__ import annotations

from datetime import timedelta
from unittest import skipUnless

from django.db import connection, transaction
from django.test import TransactionTestCase
from django.utils import timezone

from apps.provisioning import sftp_allowlist
from apps.provisioning.sftp_allowlist_models import SftpAllowedNetwork
from tests.common.postgres_locking import backend_pid, database_worker, wait_for_blocker
from tests.provisioning.sftp_fixtures import make_account, make_server

ACCOUNTS = "provisioning_virtualmin_accounts"


@skipUnless(connection.vendor == "postgresql", "Independent row-lock proof requires PostgreSQL")
class SftpAllowlistPostgreSQLTests(TransactionTestCase):
    def setUp(self) -> None:
        self.account = make_account(make_server())

    def test_a_concurrent_tenth_and_eleventh_add_admit_exactly_one(self) -> None:
        for n in range(9):
            sftp_allowlist.add_network(self.account.pk, f"8.8.{n}.1").unwrap()
        main = backend_pid()
        held = transaction.atomic()
        held.__enter__()
        try:
            self.assertTrue(sftp_allowlist.add_network(self.account.pk, "8.8.100.1").is_ok())
            with database_worker(lambda: sftp_allowlist.add_network(self.account.pk, "8.8.101.1")) as (pid, pending):
                wait_for_blocker(pid, main, pending, table=ACCOUNTS)
                # Commit the tenth; only then can the worker read and judge the rows.
                held.__exit__(None, None, None)
                result = pending.result(timeout=30)
        except BaseException:
            if connection.in_atomic_block:
                held.__exit__(None, None, None)
            raise
        self.assertTrue(result.is_err(), result)
        self.assertEqual(SftpAllowedNetwork.objects.filter(account=self.account).count(), 10)

    def test_an_extension_waits_for_a_running_sweep_and_then_finds_nothing_to_extend(self) -> None:
        entry = sftp_allowlist.add_network(self.account.pk, "8.8.8.8", now=timezone.now() - timedelta(days=91)).unwrap()
        main = backend_pid()
        held = transaction.atomic()
        held.__enter__()
        try:
            self.assertEqual(sftp_allowlist.sweep_expired(self.account.pk), 1)
            with database_worker(lambda: sftp_allowlist.extend_network(self.account.pk, entry.pk)) as (pid, pending):
                wait_for_blocker(pid, main, pending, table=ACCOUNTS)
                held.__exit__(None, None, None)
                result = pending.result(timeout=30)
        except BaseException:
            if connection.in_atomic_block:
                held.__exit__(None, None, None)
            raise
        self.assertTrue(result.is_err(), result)
        self.assertFalse(SftpAllowedNetwork.objects.exists())
