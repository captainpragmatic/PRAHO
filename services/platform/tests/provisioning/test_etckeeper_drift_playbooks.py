"""The playbook callers of the read-only /etc drift explainer (#777, ADR-0077).

Hardening's check mode names the commits behind what changed since its last completed run. The explainer reads only,
so it may run inside a dry run, and the play's etckeeper after-step stays its last task.
"""

from __future__ import annotations

import base64
from typing import Any

from django.test import SimpleTestCase
from jinja2 import ChainableUndefined, Environment

from tests.provisioning.test_etckeeper_playbook_hooks import AFTER, every_task, names
from tests.provisioning.test_virtualmin_transfer_playbooks import load

EXPLAINER = "files/praho-etckeeper-explain.py"
READ = "Read which /etc commits touched files since the last completed hardening run"
REPORT = "Report the /etc commits behind the drift"


def render(template: str, **variables: Any) -> str:
    """Ansible-like rendering: an absent variable's attributes are undefined, and default() replaces them."""
    environment = Environment(undefined=ChainableUndefined, autoescape=False)  # noqa: S701 -- argv, not HTML
    environment.filters["b64encode"] = lambda value: base64.b64encode(str(value).encode()).decode()
    return environment.from_string(template).render(**variables)


class HardeningCheckModeAttributionTests(SimpleTestCase):
    def setUp(self) -> None:
        self.tasks = load("virtualmin_harden.yml")[0]["tasks"]
        self.read = next(task for task in self.tasks if task.get("name") == READ)
        self.report = next(task for task in self.tasks if task.get("name") == REPORT)

    def test_the_explainer_runs_only_in_check_mode_and_can_never_fail_or_change_the_play(self) -> None:
        self.assertEqual(self.read["when"], "ansible_check_mode")
        self.assertIs(self.read["check_mode"], False)
        self.assertIs(self.read["changed_when"], False)
        self.assertIs(self.read["failed_when"], False)
        self.assertIs(self.read["ignore_errors"], True)
        self.assertIs(self.read["no_log"], True)
        # Its own budget, above the explainer's internal 10 seconds: a hung git never holds the dry run.
        self.assertEqual(self.read["timeout"], 15)
        self.assertEqual(self.read["register"], "etc_drift_attribution")
        script = self.read["ansible.builtin.script"]
        self.assertEqual(script["executable"], "/usr/bin/python3")
        self.assertTrue(script["cmd"].startswith(f"{EXPLAINER} explain "))
        self.assertIn("--journal-playbook virtualmin_harden.yml", script["cmd"])
        self.assertIn("--format text", script["cmd"])

    def test_the_result_is_printed_once_as_a_debug_line_in_check_mode(self) -> None:
        self.assertEqual(self.report["when"], "ansible_check_mode")
        message = self.report["ansible.builtin.debug"]["msg"]
        self.assertTrue(message.startswith("Drift attribution: "))
        self.assertEqual(
            render(message, etc_drift_attribution={"stdout": "since x: a.conf (uncommitted)\n"}),
            "Drift attribution: since x: a.conf (uncommitted)",
        )
        self.assertEqual(render(message), "Drift attribution: unavailable")
        # A failed or timed-out explainer leaves empty output, or none.
        for failed in ({"stdout": "", "rc": 1}, {"msg": "The task exceeded the timeout", "failed": True}):
            with self.subTest(failed=failed):
                self.assertEqual(render(message, etc_drift_attribution=failed), "Drift attribution: unavailable")

    def test_the_tenant_report_reaches_the_explainer_or_nothing_does_on_a_base_profile(self) -> None:
        command = self.read["ansible.builtin.script"]["cmd"]
        raw = '{"schema":1,"controls":{},"accounts":{"drift":[]}}'
        rendered = render(command, tenant_report={"stdout": raw})
        self.assertIn(f"--tenant-b64={base64.b64encode(raw.encode()).decode()}", rendered)
        # A base profile skips the tenant baseline: its report is a skipped result, or was never registered.
        for variables in ({"tenant_report": {"skipped": True}}, {}):
            with self.subTest(variables=variables):
                self.assertRegex(render(command, **variables), r"--tenant-b64=(\s|$)")

    def test_the_after_step_stays_the_last_task_and_the_explainer_comes_just_before_it(self) -> None:
        listed = names(self.tasks)
        self.assertEqual(listed[-1], AFTER)
        self.assertEqual(listed[-3:-1], [READ, REPORT])
        self.assertEqual(sum(1 for task in every_task("virtualmin_harden.yml") if task.get("name") == READ), 1)
