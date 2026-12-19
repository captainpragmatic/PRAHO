"""Static guarantees of the tenant baseline playbooks that a container lab cannot exercise (ADR-0078)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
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


def _play_tasks(name: str, directory: Path = PLAYBOOKS) -> list[tuple[dict[str, Any], tuple[str, ...]]]:
    document = yaml.safe_load((directory / name).read_text())
    if isinstance(document, list) and document and "hosts" in document[0]:
        found: list[tuple[dict[str, Any], tuple[str, ...]]] = []
        for play in document:
            found.extend(_tasks(play.get("pre_tasks") or []))
            # Roles run between pre_tasks and tasks.
            found.extend(({"ansible.builtin.import_role": {"name": role}}, ()) for role in play.get("roles") or [])
            found.extend(_tasks(play.get("tasks") or []))
            found.extend(_tasks(play.get("post_tasks") or []))
        return found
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
        (choice,) = [task for task, _ in _play_tasks("virtualmin_harden.yml") if task.get("name") == "Choose the network sysctls"]
        pairs = choice["ansible.builtin.set_fact"]["praho_network_sysctls"]
        self.assertTrue(pairs)
        self.assertTrue(all(pair.startswith("net.") and "=" in pair for pair in pairs))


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


PACKAGE_ENTRYPOINTS = (
    "common_base.yml",
    "virtualmin.yml",
    "virtualmin_harden.yml",
    "virtualmin_backup.yml",
    "virtualmin_usage.yml",
    "ssh-hardening.yml",
    "virtualmin_firewall.yml",
    "blesta.yml",
    "blesta_harden.yml",
    "blesta_backup.yml",
)
DEPLOY = Path(settings.BASE_DIR).parent.parent / "deploy/ansible"
# Operator playbooks that also run on hosting nodes (CrowdSec adoption, its SSH preparation).
DEPLOY_NODE_ENTRYPOINTS = ("crowdsec.yml", "ssh-hardening.yml")
ROLES = DEPLOY / "roles"


def _expand_entries(entries: list[dict[str, Any]], directory: Path) -> list[dict[str, Any]]:
    """Tasks in order, with task files and roles expanded in place (recursively)."""
    expanded: list[dict[str, Any]] = []
    for task in entries:
        role = task.get("ansible.builtin.import_role") or task.get("ansible.builtin.include_role")
        included = task.get("ansible.builtin.import_tasks") or task.get("ansible.builtin.include_tasks")
        if role:
            tasks_dir = ROLES / role["name"] / "tasks"
            path = tasks_dir / f"{role.get('tasks_from', 'main')}.yml"
            if not path.exists():
                path = tasks_dir / str(role.get("tasks_from", "main"))
            expanded.extend(_expand_entries([entry for entry, _ in _tasks(yaml.safe_load(path.read_text()))], tasks_dir))
        elif included:
            expanded.extend(_expand_entries([entry for entry, _ in _tasks(yaml.safe_load((directory / included).read_text()))], directory))
        else:
            expanded.append(task)
    return expanded


def _expanded(name: str, directory: Path = PLAYBOOKS) -> list[dict[str, Any]]:
    """The entrypoint's tasks in order, with imported task files and roles expanded in place."""
    return _expand_entries([task for task, _ in _play_tasks(name, directory)], directory)


def _mutates_packages(task: dict[str, Any]) -> bool:
    command = yaml.safe_dump(task.get("ansible.builtin.command") or task.get("ansible.builtin.shell") or "")
    return "ansible.builtin.apt" in task or "virtualmin-install.sh" in command or "apt-get" in command


class UpdateSafetyTests(SimpleTestCase):
    def test_every_package_change_runs_while_the_apt_timers_are_paused(self) -> None:
        entrypoints = [(name, PLAYBOOKS) for name in PACKAGE_ENTRYPOINTS] + [
            (name, DEPLOY / "playbooks") for name in DEPLOY_NODE_ENTRYPOINTS
        ]
        for name, directory in entrypoints:
            with self.subTest(playbook=name):
                tasks = _expanded(name, directory)
                names = [task.get("name") for task in tasks]
                pause = names.index("Pause the apt timers")
                resume = names.index("Resume the apt timers PRAHO paused")
                changes = [index for index, task in enumerate(tasks) if _mutates_packages(task)]
                self.assertTrue(changes)
                self.assertTrue(all(pause < index < resume for index in changes), [names[i] for i in changes])
                # The wait for a running apt job and the armed resume come before the first package change.
                self.assertLess(names.index("Wait for a running apt or unattended-upgrades job"), min(changes))

    def test_no_other_node_playbook_changes_packages(self) -> None:
        for path in sorted(PLAYBOOKS.glob("*.yml")):
            if path.name in PACKAGE_ENTRYPOINTS:
                continue
            document = yaml.safe_load(path.read_text())
            if not (isinstance(document, list) and document and "hosts" in document[0]):
                continue
            with self.subTest(playbook=path.name):
                self.assertFalse([task.get("name") for task in _expanded(path.name) if _mutates_packages(task)])

    def test_every_apt_task_waits_for_the_lock(self) -> None:
        entrypoints = [(name, PLAYBOOKS) for name in PACKAGE_ENTRYPOINTS] + [
            (name, DEPLOY / "playbooks") for name in DEPLOY_NODE_ENTRYPOINTS
        ]
        for name, directory in entrypoints:
            for task in _expanded(name, directory):
                if "ansible.builtin.apt" in task:
                    with self.subTest(playbook=name, task=task.get("name")):
                        self.assertEqual(task["ansible.builtin.apt"].get("lock_timeout"), 600)

    def run_resume(self, state: Path, *, exit_code: int, fatal: bool) -> subprocess.CompletedProcess[str]:
        """The role's resume tasks, executed by Ansible against a stand-in program."""
        program = state / "praho-apt-pause"
        program.write_text(f"#!/bin/sh\necho 'resume refused' >&2\nexit {exit_code}\n")
        program.chmod(0o700)
        play = state / "play.yml"
        play.write_text(
            yaml.safe_dump(
                [
                    {
                        "hosts": "localhost",
                        "connection": "local",
                        "gather_facts": False,
                        "tasks": [
                            {
                                "ansible.builtin.import_role": {"name": "apt-pause", "tasks_from": "resume"},
                                "vars": {"praho_apt_resume_fatal": fatal, "praho_apt_pause_program": str(program)},
                            }
                        ],
                    }
                ]
            )
        )
        (state / "ansible.cfg").write_text("[defaults]\n")
        env = {**os.environ, "ANSIBLE_ROLES_PATH": str(ROLES), "ANSIBLE_NOCOLOR": "1", "ANSIBLE_CONFIG": str(state / "ansible.cfg")}
        return subprocess.run(  # noqa: S603 -- fixed interpreter-adjacent ansible-playbook and a test playbook
            [
                str(Path(sys.executable).parent / "ansible-playbook"),
                "-i",
                "localhost,",
                "-e",
                f"ansible_python_interpreter={sys.executable}",
                str(play),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )

    def test_script_modules_go_only_through_the_locked_apply_modules_step(self) -> None:
        text = (PLAYBOOKS / "virtualmin_tenant_baseline.yml").read_text()
        self.assertIn("praho-tenant-policy, apply-modules]", text)
        # No separate marker write or a2dismod outside the lock, and the step runs before the report is read.
        self.assertNotIn("a2dismod", text)
        self.assertNotIn("dest: /var/lib/praho/tenant/apache-reload-pending", text)
        self.assertLess(text.index("apply-modules]"), text.index("name: Read the tenant baseline report"))

    def test_a_non_fatal_resume_failure_keeps_the_play_green_and_a_fatal_one_fails_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            failed = self.run_resume(state, exit_code=1, fatal=False)
            self.assertEqual(failed.returncode, 0, failed.stdout[-2000:])
            # Everywhere else a failed resume still fails the play.
            fatal = self.run_resume(state, exit_code=1, fatal=True)
            self.assertNotEqual(fatal.returncode, 0)
            resumed = self.run_resume(state, exit_code=0, fatal=True)
            self.assertEqual(resumed.returncode, 0, resumed.stdout[-2000:])

    def test_a_resume_failure_never_fails_the_ssh_handoff_and_is_left_as_a_marker(self) -> None:
        play = yaml.safe_load((PLAYBOOKS / "ssh-hardening.yml").read_text())[0]
        (resume,) = [task for task in play["post_tasks"] if task.get("name") == "Resume the apt timers"]
        self.assertIs(resume["vars"]["praho_apt_resume_fatal"], False)
        tasks = yaml.safe_load((ROLES / "apt-pause/tasks/resume.yml").read_text())
        self.assertIn("praho_apt_resume_fatal | default(true)", tasks[0]["failed_when"])
        # The marker is the locked program's own: no Ansible file step that could itself fail the handoff.
        self.assertEqual(len(tasks), 1)
        self.assertIn('failed_marker=$state_dir/resume-failed', (ROLES / "apt-pause/files/praho-apt-pause").read_text())
        # Every other entrypoint keeps a failed resume fatal.
        for name in PACKAGE_ENTRYPOINTS:
            if name == "ssh-hardening.yml":
                continue
            with self.subTest(playbook=name):
                self.assertNotIn("praho_apt_resume_fatal", (PLAYBOOKS / name).read_text())

    def test_a_crowdsec_preview_or_disabled_run_pauses_nothing(self) -> None:
        play = yaml.safe_load((DEPLOY / "playbooks/crowdsec.yml").read_text())[0]
        for key in ("pre_tasks", "post_tasks"):
            (bracket,) = play[key]
            self.assertIn("crowdsec_enabled", bracket["when"])
            self.assertIn("not (crowdsec_policy_preview", bracket["when"])

    def test_the_pause_program_owns_its_record_and_starts_only_the_two_apt_timers(self) -> None:
        program = (ROLES / "apt-pause/files/praho-apt-pause").read_text()
        self.assertIn("apt-daily.timer|apt-daily-upgrade.timer) systemctl start", program)
        # One lock for both modes, and a resume bound to the pause that armed it.
        self.assertIn("flock 9", program)
        self.assertIn('/usr/local/libexec/praho-apt-pause resume "$generation"', program)
        self.assertIn('[ "${content%%\n*}" != "$2" ]', program)
