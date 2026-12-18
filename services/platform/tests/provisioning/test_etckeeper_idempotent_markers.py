"""Marker files under /etc render the same on every run, so a repeat run records no etckeeper commit (#777)."""

from __future__ import annotations

import base64
from typing import Any

from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from django.test import SimpleTestCase

from tests.provisioning.test_virtualmin_transfer_playbooks import task_named

MARKERS = (
    ("virtualmin.yml", "Create PRAHO tracking file"),
    ("virtualmin_backup.yml", "Create backup configuration marker"),
    ("blesta.yml", "Save Blesta database credentials"),
    ("blesta.yml", "Create Blesta installation marker"),
    ("blesta_backup.yml", "Create backup configuration marker"),
    ("blesta_harden.yml", "Create hardening marker"),
)
VARIABLES: dict[str, Any] = {
    "deployment_id": "fixture",
    "virtualmin_version": "8.3.0",
    "webmin_version": "2.520",
    "backup_storage": "local",
    "backup_schedule_dest": "/backup/%Y-%m-%d",
    "backup_local_path": "/backup",
    "backup_s3_bucket": "bucket",
    "backup_retention_days": 7,
    "backup_schedule": "0 2 * * *",
    "blesta_db_name": "blesta",
    "blesta_db_user": "blesta",
    "blesta_db_password": "fixture-password",
    "blesta_install_dir": "/var/www/blesta",
    "inventory_hostname": "panel.example.test",
}


def render(template: str, variables: dict[str, Any]) -> str:
    """Ansible's own templating: its escapes and undefined handling differ from plain Jinja."""
    return str(Templar(loader=DataLoader(), variables=variables).template(trust_as_template(template)))


def at(timestamp: str, **extra: Any) -> dict[str, Any]:
    return {**VARIABLES, "ansible_date_time": {"iso8601": timestamp}, **extra}


class IdempotentMarkerTests(SimpleTestCase):
    def test_markers_do_not_change_with_the_clock(self) -> None:
        for playbook, title in MARKERS:
            with self.subTest(playbook=playbook, task=title):
                content = task_named(playbook, title)["ansible.builtin.copy"]["content"]
                first = render(content, at("2026-12-18T10:00:00Z", praho_install_record={"skipped": True}))
                recorded = {"content": base64.b64encode(first.encode()).decode()}
                again = render(content, at("2026-12-19T03:00:00Z", praho_install_record=recorded))
                self.assertEqual(first, again)

    def test_the_tracking_file_keeps_the_first_installation_date(self) -> None:
        content = task_named("virtualmin.yml", "Create PRAHO tracking file")["ansible.builtin.copy"]["content"]
        first = render(content, at("2026-12-18T10:00:00Z", praho_install_record={"skipped": True}))
        self.assertIn("INSTALL_DATE=2026-12-18T10:00:00Z\n", first)
        upgraded = render(
            content,
            at(
                "2027-01-05T03:00:00Z",
                virtualmin_version="8.4.0",
                praho_install_record={"content": base64.b64encode(first.encode()).decode()},
            ),
        )
        self.assertIn("INSTALL_DATE=2026-12-18T10:00:00Z\n", upgraded)
        self.assertIn("VIRTUALMIN_VERSION=8.4.0\n", upgraded)

    def test_the_tracking_file_is_read_only_when_it_exists(self) -> None:
        read = task_named("virtualmin.yml", "Read the recorded first installation date")
        self.assertEqual(read["ansible.builtin.slurp"]["src"], "/etc/praho-virtualmin-install")
        self.assertEqual(read["when"], "praho_install_record_file.stat.exists")
        self.assertEqual(read["register"], "praho_install_record")
