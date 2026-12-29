"""The playbook callers of the read-only /etc drift explainer (#777, ADR-0077).

Hardening's check mode names the commits behind what changed since its last completed run, and the security
inspection returns them to Platform as one bounded marker. The explainer only reads, so it may run inside a dry run
and inside the read-only inspection. It can never fail either play: the inspection serves every Security action,
including the reconciliation of a held hardening attempt. Templates are rendered by Ansible's own templar.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from django.test import SimpleTestCase

from apps.provisioning.virtualmin_security_attribution import parse_attribution
from tests.provisioning.test_etckeeper_playbook_hooks import AFTER, every_task, names
from tests.provisioning.test_virtualmin_transfer_playbooks import PLAYBOOKS, load

EXPLAINER = "files/praho-etckeeper-explain.py"
READ = "Read which /etc commits touched files since the last completed hardening run"
REPORT = "Report the /etc commits behind the drift"
HEAD = "a" * 40
SINCE = "b" * 40


def templar(variables: dict[str, Any]) -> Templar:
    return Templar(loader=DataLoader(), variables=variables)


def render(template: str, **variables: Any) -> str:
    return str(templar(variables).template(trust_as_template(template)))


def holds(conditions: list[str] | str, **variables: Any) -> bool:
    """Every condition evaluated on its own, as Ansible would: none may error, whatever was registered."""
    listed = [conditions] if isinstance(conditions, str) else conditions
    results = [templar(variables).evaluate_conditional(trust_as_template(condition)) for condition in listed]
    return all(results)


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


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
        self.assertIs(self.read["ignore_unreachable"], True)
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
            render(message, etc_drift_attribution={"stdout": "since x: a.conf (uncommitted)\n", "rc": 0}),
            "Drift attribution: since x: a.conf (uncommitted)",
        )
        self.assertEqual(render(message), "Drift attribution: unavailable")
        # Only a run that returned 0 printed attribution. Over SSH the script's stderr arrives in its stdout, so a
        # crash, a timeout or a lost connection may leave output that is not attribution.
        failures = (
            {"stdout": "", "rc": 1},
            {"stdout": "Traceback (most recent call last):\n  File \"explain.py\"\n", "rc": 1},
            {"stdout": "since x: a.conf", "msg": "The task exceeded the timeout", "failed": True},
            {"stdout": "since x: a.conf", "rc": 0, "failed": True},
            {"stdout": "since x: a.conf", "rc": 0, "msg": "Failed to connect", "unreachable": True},
            {"stdout": "since x: a.conf"},
            {"stdout": "   \n", "rc": 0},
        )
        for failed in failures:
            with self.subTest(failed=failed):
                self.assertEqual(render(message, etc_drift_attribution=failed), "Drift attribution: unavailable")

    def test_the_tenant_report_reaches_the_explainer_or_nothing_does_on_a_base_profile(self) -> None:
        command = self.read["ansible.builtin.script"]["cmd"]
        raw = '{"schema":1,"controls":{},"accounts":{"drift":[]}}'
        self.assertIn(f"--tenant-b64={b64(raw)}", render(command, tenant_report={"stdout": raw}))
        # A base profile skips the tenant baseline: its report is a skipped result, or was never registered.
        for variables in ({"tenant_report": {"skipped": True}}, {}):
            with self.subTest(variables=variables):
                self.assertRegex(render(command, **variables), r"--tenant-b64=(\s|$)")

    def test_the_after_step_stays_the_last_task_and_the_explainer_comes_just_before_it(self) -> None:
        listed = names(self.tasks)
        self.assertEqual(listed[-1], AFTER)
        self.assertEqual(listed[-3:-1], [READ, REPORT])
        self.assertEqual(sum(1 for task in every_task("virtualmin_harden.yml") if task.get("name") == READ), 1)


ASKED = "security_attribution | default(false) | bool"
INSPECTOR = "Read bounded native security observations"
EVIDENCE = "Return bounded technical evidence"
TENANT_ROW = 'PRAHO_TENANT_V1 {"accounts":{"checked":1,"dirty":0,"drift":["12:php_pool"],"failed":0},"schema":1}'


# Another PRAHO row that sorts before the tenant row, as on a CrowdSec node: only the tenant row may be picked.
CROWDSEC_ROW = 'PRAHO_CROWDSEC_V1 {"bouncer":"active"}'


def inspection(*rows: str) -> str:
    """The inspector's stdout: compact JSON with the tenant row, when there is one, among the services."""
    return json.dumps({"schema": 1, "identity": "i", "services": sorted(["apache2", "postfix", CROWDSEC_ROW, *rows])})


class SecurityInspectionAttributionTests(SimpleTestCase):
    def setUp(self) -> None:
        self.play = load("virtualmin_security_read.yml")[0]
        (self.head,) = self.play["pre_tasks"]
        self.tasks = self.play["tasks"]
        self.explain, self.marker = self.tasks[-2:]

    def test_the_inspection_itself_is_unchanged_and_returns_one_marker_of_each_kind(self) -> None:
        self.assertEqual(names(self.tasks[:2]), [INSPECTOR, EVIDENCE])
        text = (PLAYBOOKS / "virtualmin_security_read.yml").read_text()
        self.assertEqual(text.count("PRAHO_SECURITY_INSPECTION="), 1)
        self.assertEqual(text.count("PRAHO_ETC_ATTRIBUTION="), 1)
        self.assertNotIn("when", self.tasks[0])
        # The inspector itself still fails the play on any error or lost connection.
        for key in ("ignore_errors", "ignore_unreachable", "failed_when"):
            self.assertNotIn(key, self.tasks[0])

    def test_both_explainer_runs_are_asked_for_bounded_and_can_never_fail_the_inspection(self) -> None:
        for task, register, budget in ((self.head, "etc_observation_head", 10), (self.explain, "etc_attribution", 15)):
            with self.subTest(task=task["name"]):
                self.assertEqual(task["when"], ASKED)
                self.assertEqual(task["register"], register)
                self.assertEqual(task["timeout"], budget)
                self.assertIs(task["changed_when"], False)
                self.assertIs(task["failed_when"], False)
                self.assertIs(task["ignore_errors"], True)
                # A lost connection during an optional read is not a failed inspection.
                self.assertIs(task["ignore_unreachable"], True)
                self.assertIs(task["no_log"], True)
                self.assertEqual(task["ansible.builtin.script"]["executable"], "/usr/bin/python3")
        self.assertEqual(self.head["ansible.builtin.script"]["cmd"], f"{EXPLAINER} head")
        self.assertTrue(self.explain["ansible.builtin.script"]["cmd"].startswith(f"{EXPLAINER} explain "))

    def test_the_explainer_gets_the_observation_head_the_clean_boundary_and_only_the_tenant_row(self) -> None:
        command = self.explain["ansible.builtin.script"]["cmd"]
        rendered = render(
            command,
            etc_observation_head={"stdout": HEAD + "\n", "rc": 0},
            security_attribution_since=SINCE,
            security_observations={"stdout": inspection(TENANT_ROW)},
        )
        self.assertIn(f"--expect-head={HEAD}", rendered)
        self.assertIn(f"--since-head={SINCE}", rendered)
        self.assertIn(f"--tenant-b64={b64(TENANT_ROW)}", rendered)
        self.assertIn("--journal-playbook virtualmin_harden.yml", rendered)
        # The whole inspection never goes on the command line: it can exceed a single argument's limit.
        self.assertLess(len(rendered), 1024)

    def test_a_missing_head_boundary_or_tenant_row_passes_nothing_in_its_place(self) -> None:
        command = self.explain["ansible.builtin.script"]["cmd"]
        cases = (
            {"etc_observation_head": {"skipped": True}, "security_observations": {"stdout": inspection()}},
            {"etc_observation_head": {"stdout": "absent\n", "rc": 0}, "security_observations": {"stdout": inspection()}},
            {"etc_observation_head": {"msg": "timeout", "failed": True}, "security_observations": {"stdout": "{}"}},
            {"security_observations": {"stdout": inspection()}, "security_attribution_since": "; reboot"},
        )
        for variables in cases:
            with self.subTest(variables=variables):
                rendered = render(command, **variables)
                for option in ("--expect-head", "--since-head", "--tenant-b64"):
                    self.assertRegex(rendered, rf"{option}=(\s|$)")

    def test_the_marker_is_returned_only_for_a_completed_requested_explanation(self) -> None:
        conditions = self.marker["when"]
        reported = '{"schema":1,"absent":true}\n'
        cases = (
            ({}, False),
            ({"security_attribution": False, "etc_attribution": {"skipped": True}}, False),
            ({"security_attribution": True, "etc_attribution": {"rc": 0, "stdout": reported}}, True),
            ({"security_attribution": True, "etc_attribution": {"rc": 1, "stdout": ""}}, False),
            # A crashed explainer may leave partial output: only a clean exit returns a marker.
            ({"security_attribution": True, "etc_attribution": {"rc": 1, "stdout": '{"schema":1'}}, False),
            ({"security_attribution": True, "etc_attribution": {"rc": 0, "stdout": "\n"}}, False),
            ({"security_attribution": True, "etc_attribution": {"msg": "timeout", "failed": True}}, False),
            ({"security_attribution": True}, False),
        )
        for variables, expected in cases:
            with self.subTest(variables=variables):
                self.assertIs(holds(conditions, **variables), expected)

    def test_the_marker_carries_the_explainers_answer_to_platforms_parser(self) -> None:
        reported = {"schema": 1, "absent": False, "error": "timeout"}
        message = render(
            self.marker["ansible.builtin.debug"]["msg"],
            etc_attribution={"rc": 0, "stdout": json.dumps(reported) + "\n"},
        )
        self.assertTrue(message.startswith("PRAHO_ETC_ATTRIBUTION="))
        self.assertEqual(parse_attribution(f'ok: [node] => {{"msg": "{message}"}}'), reported)
