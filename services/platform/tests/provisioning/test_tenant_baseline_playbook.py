"""Static guarantees of the tenant baseline playbooks that a container lab cannot exercise (ADR-0078)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from django.conf import settings
from django.test import SimpleTestCase

PLAYBOOKS = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks"
KERNEL_GUARD = "tenant_real_host"


def _tasks(entries: list[dict[str, Any]], guards: tuple[str, ...] = ()) -> list[tuple[dict[str, Any], tuple[str, ...]]]:
    """Every task with the `when` conditions of the blocks around it."""
    found: list[tuple[dict[str, Any], tuple[str, ...]]] = []
    for entry in entries:
        when = entry.get("when")
        conditions = guards + ((when,) if isinstance(when, str) else tuple(when or ()))
        for key in ("block", "rescue", "always"):
            if key in entry:
                found.extend(_tasks(entry[key], conditions))
        if not any(key in entry for key in ("block", "rescue", "always")):
            found.append((entry, conditions))
    return found


def _play_tasks(name: str) -> list[tuple[dict[str, Any], tuple[str, ...]]]:
    document = yaml.safe_load((PLAYBOOKS / name).read_text())
    if isinstance(document, list) and document and "hosts" in document[0]:
        return [item for play in document for key in ("pre_tasks", "tasks") for item in _tasks(play.get(key) or [])]
    return _tasks(document)


def _touches_kernel(task: dict[str, Any]) -> bool:
    text = yaml.safe_dump(task)
    return any(
        marker in text
        for marker in ("99-praho-kernel.conf", "hidepid", "ansible.posix.sysctl", "ansible.posix.mount", "group: proc")
    ) or (task.get("ansible.builtin.group") or {}).get("name") == "proc"


class KernelTierTests(SimpleTestCase):
    def test_every_kernel_global_task_runs_only_outside_a_container(self) -> None:
        kernel = [(task, guards) for task, guards in _play_tasks("virtualmin_tenant_baseline.yml") if _touches_kernel(task)]
        self.assertGreaterEqual(len(kernel), 6)
        for task, guards in kernel:
            with self.subTest(task=task.get("name")):
                self.assertIn(KERNEL_GUARD, guards)

    def test_the_container_check_fails_closed(self) -> None:
        (detect,) = [task for task, _ in _play_tasks("virtualmin_tenant_baseline.yml") if task.get("name") == "Detect a container"]
        self.assertEqual(detect["ansible.builtin.command"]["argv"], ["systemd-detect-virt", "--container"])
        # Any answer but a named container (0) or exactly "none" (1) stops the play instead of guessing.
        condition = " ".join(detect["failed_when"].split())
        self.assertIn("tenant_container.rc == 0 and (tenant_container.stdout | trim) not in ['', 'none']", condition)
        self.assertIn("tenant_container.rc == 1 and (tenant_container.stdout | trim) == 'none'", condition)
        (decide,) = [task for task, _ in _play_tasks("virtualmin_tenant_baseline.yml") if task.get("name") == "Record whether this node is a real host"]
        self.assertIn("== 'none'", decide["ansible.builtin.set_fact"]["tenant_real_host"])

    def test_unit_drop_in_directories_exist_before_the_drop_ins(self) -> None:
        names = [task.get("name") for task, _ in _play_tasks("virtualmin_tenant_baseline.yml")]
        self.assertLess(names.index("Create their unit drop-in directories"), names.index("Let logind and polkit keep seeing every process"))

    def test_the_final_assertion_requires_the_kernel_verdict_the_environment_calls_for(self) -> None:
        (final,) = [
            task for task, _ in _play_tasks("virtualmin_tenant_baseline.yml") if task.get("name") == "Require the kernel tier the environment calls for"
        ]
        self.assertEqual(final["ansible.builtin.assert"]["that"], ["(tenant_report.stdout | from_json).controls.kernel == ('pass' if tenant_real_host else 'skipped')"])

    def test_no_other_play_writes_a_kernel_global_setting(self) -> None:
        for name in ("virtualmin_harden.yml", "virtualmin.yml"):
            for task, _ in _play_tasks(name):
                with self.subTest(playbook=name, task=task.get("name")):
                    self.assertFalse(_touches_kernel(task))

    def test_the_network_drop_in_holds_only_namespaced_network_sysctls(self) -> None:
        (dropin,) = [
            task for task, _ in _play_tasks("virtualmin_harden.yml") if task.get("name") == "Install the network sysctl drop-in"
        ]
        self.assertEqual(dropin["ansible.builtin.copy"]["dest"], "/etc/sysctl.d/99-praho-net.conf")
        (cleanup,) = [
            task
            for task, _ in _play_tasks("virtualmin_harden.yml")
            if task.get("name") == "Remove the network sysctls earlier PRAHO versions wrote into /etc/sysctl.conf"
        ]
        names = cleanup["vars"]["praho_network_sysctls"]
        self.assertTrue(names)
        self.assertTrue(all(name.startswith("net.") for name in names))


class PhpDefaultsTests(SimpleTestCase):
    def test_php_defaults_are_a_drop_in_and_php_ini_only_returns_to_packaged_values(self) -> None:
        tasks = {task.get("name"): task for task, _ in _play_tasks("virtualmin.yml")}
        dropin = tasks["Set PHP defaults"]["ansible.builtin.copy"]
        self.assertTrue(dropin["dest"].endswith("/fpm/conf.d/99-praho.ini"))
        for setting in ("memory_limit", "upload_max_filesize", "post_max_size", "max_execution_time", "max_input_time"):
            self.assertIn(f"{setting} = ", dropin["content"])
        edits = [
            task
            for task, _ in _play_tasks("virtualmin.yml")
            if "php.ini" in str((task.get("ansible.builtin.lineinfile") or {}).get("path", ""))
        ]
        self.assertEqual([task["name"] for task in edits], ["Return php.ini to its packaged values"])
        self.assertIn("php_production_ini", edits[0]["ansible.builtin.lineinfile"]["line"])
