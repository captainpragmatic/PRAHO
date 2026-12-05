"""#428: no unpublished backup archive is left on a node after a failure.

A standalone backup records its archive name before ``backup-domain`` is sent and drops the record
before the archive is verified or published. When the outcome is certain (an explicit rejection,
a request never sent, a failed fetch stage) the archive is removed at once; when it is not, the
record waits for the sweep, which removes it only once the node proves no writer holds it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from apps.common.types import Err, Ok, Retriability, retriability_of
from apps.provisioning.virtualmin_backup_service import VirtualminBackupService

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
