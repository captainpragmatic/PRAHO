"""Every playbook run carries one run id into the node's etckeeper commits and the Platform log (#777, ADR-0077)."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

import paramiko
from django.test import SimpleTestCase, override_settings

from apps.common.types import Ok
from apps.infrastructure.ansible_service import AnsibleService
from apps.provisioning.virtualmin_models import VirtualminServer

RUN_ID = re.compile(r"^[0-9a-f]{32}$")
MODULE = "apps.infrastructure.ansible_service"


def variables_of(command: list[str]) -> dict[str, Any]:
    """The last `-e @file` before the playbook is the run's own variables file."""
    files = [command[index + 1] for index, part in enumerate(command) if part == "-e"]
    return json.loads(Path(files[-1].removeprefix("@")).read_text())


class ManagedRunIdTests(SimpleTestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.known_hosts = Path(directory.name) / "known_hosts"
        self.known_hosts.write_text("")
        self.service = object.__new__(AnsibleService)
        self.service.timeout = 30
        self.service._ansible_path = "/usr/bin/ansible-playbook"
        self.service._ssh_manager = MagicMock()
        self.service._ssh_manager.get_private_key_file.side_effect = lambda *_args, **_kwargs: Ok(
            Path(directory.name) / "key"
        )
        self.deployment = MagicMock(
            ipv4_address="203.0.113.10",
            ssh_port=9876,
            ssh_host_keys="ssh-ed25519 AAAA",
            virtualmin_server_id=None,
            hostname="node",
        )
        self.deployment.panel_type.panel_type = "virtualmin"
        self.runs: list[tuple[str, dict[str, Any]]] = []

        def execute(command: list[str], **_options: Any) -> subprocess.CompletedProcess[str]:
            self.runs.append((Path(command[-1]).name, variables_of(command)))
            return subprocess.CompletedProcess(command, 0, "", "")

        for target, value in (
            ("subprocess.run", MagicMock(side_effect=execute)),
            ("recover_connection_port", MagicMock(return_value=9876)),
            ("trusted_node_known_hosts", MagicMock(return_value=self.known_hosts)),
            ("verify_idle_ssh", MagicMock()),
            ("persist_verified_ssh_port", MagicMock()),
            ("node_admin_allowed_cidrs", MagicMock(return_value=["192.0.2.0/24"])),
        ):
            self.enterContext(patch(f"{MODULE}.{target}", value))
        self.enterContext(patch.object(AnsibleService, "_wait_for_ssh", return_value=Ok(True)))
        self.enterContext(patch.object(AnsibleService, "_generate_inventory", return_value=Path("praho-inventory")))
        # A caller's (or a vars builder's) praho_run_id never reaches the node: the transport owns it.
        self.enterContext(
            patch.object(
                AnsibleService,
                "_build_vars",
                return_value={
                    "praho_run_id": "caller-chosen",
                    # As extra-vars these would outrank the playbooks' own chooser set_fact (#910).
                    "praho_etckeeper_run_id": "caller-chosen",
                    "praho_etckeeper_run_generated": True,
                },
            )
        )

    def test_a_run_and_its_nested_firewall_and_ssh_runs_share_one_fresh_id(self) -> None:
        with self.assertLogs(MODULE, "INFO") as logs:
            result = self.service.run_playbook(self.deployment, "common_base.yml", operator_public_keys=("ssh-ed25519 AAAA",))
        self.assertTrue(result.is_ok(), result)
        self.assertEqual([name for name, _ in self.runs], ["virtualmin_firewall.yml", "ssh-hardening.yml", "common_base.yml"])
        ids = {variables["praho_run_id"] for _, variables in self.runs}
        self.assertEqual(len(ids), 1)
        for _, variables in self.runs:
            self.assertNotIn("praho_etckeeper_run_id", variables)
            self.assertNotIn("praho_etckeeper_run_generated", variables)
        run_id = ids.pop()
        self.assertRegex(run_id, RUN_ID)
        self.assertIn(f"Running: common_base.yml on 203.0.113.10 (run {run_id})", "\n".join(logs.output))

        self.runs.clear()
        self.assertTrue(self.service.run_playbook(self.deployment, "virtualmin_harden.yml", operator_public_keys=("ssh-ed25519 AAAA",)).is_ok())
        later = {variables["praho_run_id"] for _, variables in self.runs}
        self.assertEqual(len(later), 1)
        self.assertNotIn(run_id, later)


class ImportedRunIdTests(SimpleTestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        key = Path(directory.name) / "private-key"
        key.write_text("fixture identity, never used by a real SSH process")
        key.chmod(0o600)
        trust = Path(directory.name) / "known_hosts"
        host_key = paramiko.RSAKey.generate(2048)
        trust.write_text(f"[imported.example.test]:9876 {host_key.get_name()} {host_key.get_base64()}\n")
        self.server = cast(
            VirtualminServer, SimpleNamespace(hostname="imported.example.test", ssh_port=9876, node_deployment=None)
        )
        self.service = object.__new__(AnsibleService)
        self.service.timeout = 30
        self.service._ansible_path = "/usr/bin/ansible-playbook"
        self.service._ssh_manager = MagicMock()
        self.enterContext(
            override_settings(VIRTUALMIN_IMPORTED_SSH_PRIVATE_KEY_PATH=str(key), PRAHO_SSH_KNOWN_HOSTS_PATH=str(trust))
        )

    def test_an_imported_run_gets_its_own_id_over_any_caller_value(self) -> None:
        seen: list[dict[str, Any]] = []

        def execute(command: list[str], **_options: Any) -> subprocess.CompletedProcess[str]:
            seen.append(variables_of(command))
            return subprocess.CompletedProcess(command, 0, "BACKUP_SHA256=" + "a" * 64, "")

        with (
            patch(f"{MODULE}.subprocess.run", side_effect=execute),
            self.assertLogs(MODULE, "INFO") as logs,
        ):
            first = self.service.run_server_playbook(
                self.server,
                "virtualmin_backup_fetch.yml",
                {
                    "archive_name": "fixture",
                    "praho_run_id": "caller-chosen",
                    "praho_etckeeper_run_id": "caller-chosen",
                    "praho_etckeeper_run_generated": True,
                },
            )
            second = self.service.run_server_playbook(self.server, "virtualmin_backup_fetch.yml", {"archive_name": "fixture"})
        self.assertTrue(first.is_ok() and second.is_ok())
        ids = [variables["praho_run_id"] for variables in seen]
        for run_id in ids:
            self.assertRegex(run_id, RUN_ID)
        self.assertNotEqual(ids[0], ids[1])
        self.assertEqual(seen[0]["archive_name"], "fixture")
        for variables in seen:
            self.assertNotIn("praho_etckeeper_run_id", variables)
            self.assertNotIn("praho_etckeeper_run_generated", variables)
        self.assertIn(f"Running: virtualmin_backup_fetch.yml on imported.example.test (run {ids[0]})", "\n".join(logs.output))
