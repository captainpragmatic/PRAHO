"""Static guarantees of the tenant baseline playbooks that a container lab cannot exercise (ADR-0078)."""

from __future__ import annotations

import os
import shutil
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


class RebootPersistenceTests(SimpleTestCase):
    """What a real reboot undid on a hardened Ubuntu 26.04 node."""

    def tasks(self) -> dict[str, dict[str, Any]]:
        return {task.get("name"): task for task, _ in _play_tasks("virtualmin_tenant_baseline.yml")}

    def test_the_crash_reporter_is_purged_and_masked_before_the_kernel_sysctls(self) -> None:
        tasks = self.tasks()
        purge = tasks["Purge the crash reporter"]["ansible.builtin.apt"]
        self.assertEqual((purge["name"], purge["state"], purge["purge"]), ("apport", "absent", True))
        mask = tasks["Mask the crash reporter's unit"]["ansible.builtin.file"]
        self.assertEqual((mask["src"], mask["dest"], mask["state"]), ("/dev/null", "/etc/systemd/system/apport.service", "link"))
        names = list(tasks)
        self.assertLess(names.index("Mask the crash reporter's unit"), names.index("Apply the kernel sysctls"))

    def render_home_override(self, distro: str) -> str:
        import re  # noqa: PLC0415

        import jinja2  # noqa: PLC0415

        task = self.tasks()["Keep /home at 0711 at every boot"]
        environment = jinja2.Environment(autoescape=False)  # noqa: S701 -- renders a config file, not HTML
        # Ansible's own `search` test.
        environment.tests["search"] = lambda value, pattern: re.search(pattern, value) is not None
        return environment.from_string(task["ansible.builtin.copy"]["content"]).render(
            tenant_home_distro_lines=distro.splitlines(), tenant_home_rule=task["vars"]["tenant_home_rule"]
        )

    def test_the_home_tmpfiles_override_keeps_0711_and_the_distributions_other_lines(self) -> None:
        task = self.tasks()["Keep /home at 0711 at every boot"]["ansible.builtin.copy"]
        self.assertEqual((task["dest"], task["owner"], task["mode"]), ("/etc/tmpfiles.d/home.conf", "root", "0644"))
        distro = (
            "#  SPDX-License-Identifier: LGPL-2.1-or-later\n#\n#  This file is part of systemd.\n"
            "\n# See tmpfiles.d(5) for details.\n\nQ /home 0755 - - -\nq /srv 0755 - - -\n"
            'z "/home" 0755 root root -\nd /home/ 0755 - - -\n'
            "z '/home' 0755 root root -\n"
            'd "/home backups" 0750 root root -\n'
        )
        rendered = [line for line in self.render_home_override(distro).splitlines() if line and not line.startswith("#")]
        # Every spelling of /home is replaced; a different directory whose quoted name starts with it is kept.
        self.assertEqual(rendered, ["Q /home 0711 root root -", "q /srv 0755 - - -", 'd "/home backups" 0750 root root -'])
        # The distribution file is read whenever it exists, and a failed read stops the run.
        read = self.tasks()["Read the distribution's tmpfiles rule for /home"]
        self.assertNotIn("failed_when", read)
        self.assertEqual(read["when"], "tenant_home_tmpfiles_distro_file.stat.exists")
        # A node without the distribution file still gets the /home line.
        rendered = [line for line in self.render_home_override("").splitlines() if line and not line.startswith("#")]
        self.assertEqual(rendered, ["Q /home 0711 root root -"])

    def test_a_control_that_does_not_converge_explains_itself_from_the_deployment_log(self) -> None:
        assertion = self.tasks()["Require the tenant controls this play converges"]["ansible.builtin.assert"]
        self.assertIn("tenant_node_report.stdout", assertion["fail_msg"])
        # The failing controls and the drift lead, inside the bounded part the deployment keeps.
        lead = assertion["fail_msg"].split("check-node:")[0]
        self.assertIn("failing:", lead)
        self.assertIn("accounts.drift", lead)
        self.assertIn("tenant_report.stdout", assertion["fail_msg"])

    def test_hardening_never_changes_var_log(self) -> None:
        # rsyslog creates its files in /var/log as syslog (Ubuntu: root:syslog 0775); PRAHO leaves it as it is.
        for task, _ in _play_tasks("virtualmin_tenant_baseline.yml"):
            text = yaml.safe_dump(task)
            with self.subTest(task=task.get("name")):
                self.assertNotIn("path: /var/log\n", text)
                self.assertNotIn("/var/log, mode", text)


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
                                "vars": {
                                    "praho_apt_resume_fatal": fatal,
                                    "praho_apt_pause_program": str(program),
                                    "praho_apt_pause_stack": ["1700000000000000001"],
                                },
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
        # The marker is the locked program's own: no Ansible file step that could itself fail the handoff. The only
        # other step forgets the released hold.
        self.assertEqual([task["name"] for task in tasks][1:], ["Forget the hold this run released"])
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
        self.assertIn("apt-daily.timer|apt-daily-upgrade.timer)\n        case \"$(timer_state \"$timer\")\" in", program)
        self.assertIn('managed) systemctl start "$timer" || failures="$failures $timer" ;;', program)
        # One lock for both modes, and a resume bound to the pause that armed it.
        self.assertIn("flock 9", program)
        self.assertIn('/usr/local/libexec/praho-apt-pause resume "$generation"', program)
        # The role releases only its own run's hold.
        tasks = yaml.safe_load((ROLES / "apt-pause/tasks/resume.yml").read_text())
        self.assertEqual(tasks[0]["ansible.builtin.command"]["argv"][2], "{{ praho_apt_pause_stack | last }}")

    def test_nested_pauses_in_one_run_are_released_innermost_first(self) -> None:
        # harden imports ssh-hardening: two holds in one run. Each resume releases its own, never the outer one.
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            log = state / "calls"
            program = state / "praho-apt-pause"
            program.write_text(f'#!/bin/sh\necho "$*" >> {log}\n')
            program.chmod(0o700)
            resume = {"ansible.builtin.import_role": {"name": "apt-pause", "tasks_from": "resume"}}
            play = state / "play.yml"
            play.write_text(
                yaml.safe_dump(
                    [
                        {
                            "hosts": "localhost",
                            "connection": "local",
                            "gather_facts": False,
                            "vars": {"praho_apt_pause_program": str(program), "praho_apt_pause_stack": ["111", "222"]},
                            "tasks": [resume, resume, resume],
                        }
                    ]
                )
            )
            (state / "ansible.cfg").write_text("[defaults]\n")
            env = {**os.environ, "ANSIBLE_ROLES_PATH": str(ROLES), "ANSIBLE_NOCOLOR": "1", "ANSIBLE_CONFIG": str(state / "ansible.cfg")}
            result = subprocess.run(  # noqa: S603 -- fixed ansible-playbook and a test playbook
                [str(Path(sys.executable).parent / "ansible-playbook"), "-i", "localhost,", "-e",
                 f"ansible_python_interpreter={sys.executable}", str(play)],
                env=env, capture_output=True, text=True, check=False, timeout=300,
            )
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])
            # The third resume has nothing left to release.
            self.assertEqual(log.read_text().splitlines(), ["resume 222", "resume 111"])

    def run_pause_program(self, root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
        """The real program against stand-in systemd tools whose timer states live in ROOT/units."""
        program = root / "praho-apt-pause"
        program.write_text(
            (ROLES / "apt-pause/files/praho-apt-pause").read_text().replace(
                "state_dir=/var/lib/praho/apt-pause", f"state_dir={root}/state"
            )
        )
        program.chmod(0o700)
        return subprocess.run(  # noqa: S603 -- a copy of the program under test and stand-in tools
            ["/bin/sh", str(program), *arguments],
            env={
                **os.environ,
                "PATH": f"{root}/bin:/usr/bin:/bin",
                "UNITS": str(root / "units"),
                "PRAHO_APT_PAUSE_RUN": str(root / "run"),
            },
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def pause_fixture(self, root: Path, **units: str) -> None:
        """units: name -> 'loaded active', 'loaded inactive' or 'masked inactive'."""
        (root / "state").mkdir()
        (root / "units").mkdir()
        (root / "bin").mkdir()
        for name, spec in units.items():
            (root / "units" / name).write_text(spec)
        tools = {
            "flock": "exit 0",
            "date": 'n=$(cat "$UNITS/../counter" 2>/dev/null || echo 1700000000000000000); n=$((n+1)); '
            'echo $n > "$UNITS/../counter"; echo $n',
            "systemd-run": '[ -e "$UNITS/../run-fails" ] && exit 1; for a; do case "$a" in --unit=*) u=${a#--unit=};; esac; done; '
            'echo "loaded active" > "$UNITS/$u.timer"',
            "systemctl": """case "$1" in
  show) for f; do :; done; [ -e "$UNITS/../show-fails" ] && exit 1; f="$UNITS/$f"; [ -f "$f" ] && cut -d' ' -f1 "$f" || echo not-found ;;
  is-enabled) f="$UNITS/$2"; [ "$(cut -d' ' -f1 "$f" 2>/dev/null)" = masked ] && echo masked || echo enabled ;;
  is-active) [ "$2" = --quiet ] && u=$3 || u=$2; s=$(cut -d' ' -f2 "$UNITS/$u" 2>/dev/null || echo inactive);
    [ "$2" = --quiet ] || echo "$s"; [ "$s" = active ] ;;
  start) [ -e "$UNITS/../start-fails" ] && exit 1; l=$(cut -d' ' -f1 "$UNITS/$2"); [ "$l" = loaded ] && echo "loaded active" > "$UNITS/$2" ;;
  stop) [ -f "$UNITS/$2" ] && { l=$(cut -d' ' -f1 "$UNITS/$2"); echo "$l inactive" > "$UNITS/$2"; }; exit 0 ;;
  list-units) for f in "$UNITS"/praho-apt-resume-*; do [ -e "$f" ] && echo "${f##*/} loaded active waiting"; done ;;
esac""",
        }
        for name, body in tools.items():
            tool = root / "bin" / name
            tool.write_text("#!/bin/sh\n" + body + "\n")
            tool.chmod(0o755)

    def state(self, root: Path, unit: str) -> str:
        return (root / "units" / unit).read_text().split()[1]

    def test_overlapping_runs_keep_the_timers_paused_until_the_last_one_releases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pause_fixture(root, **{"apt-daily.timer": "loaded active", "apt-daily-upgrade.timer": "loaded active"})
            first = self.run_pause_program(root, "pause", "3h")
            second = self.run_pause_program(root, "pause", "3h")
            self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
            generation_a, generation_b = first.stdout.strip(), second.stdout.strip()
            self.assertNotEqual(generation_a, generation_b)
            # The first run finishes while the second still installs packages: nothing comes back yet.
            self.assertEqual(self.run_pause_program(root, "resume", generation_a).returncode, 0)
            self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "inactive")
            # The record now names the live hold, whose own resume is armed.
            self.assertEqual((root / "state/timers").read_text().splitlines()[0], generation_b)
            self.assertEqual(self.state(root, f"praho-apt-resume-{generation_b}.timer"), "active")
            # The last hold releases: exactly what was running comes back, and the pause is forgotten.
            self.assertEqual(self.run_pause_program(root, "resume", generation_b).returncode, 0)
            self.assertEqual(self.state(root, "apt-daily.timer"), "active")
            self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")
            self.assertFalse((root / "state/timers").exists())

    def test_a_masked_or_missing_timer_is_left_alone_and_never_fails_the_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pause_fixture(root, **{"apt-daily.timer": "masked inactive", "apt-daily-upgrade.timer": "loaded active"})
            paused = self.run_pause_program(root, "pause", "3h")
            self.assertEqual(paused.returncode, 0, paused.stderr)
            self.assertNotIn("apt-daily.timer", (root / "state/timers").read_text())
            self.assertEqual(self.state(root, "apt-daily.timer"), "inactive")
            self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "inactive")
            self.assertEqual(self.run_pause_program(root, "resume", paused.stdout.strip()).returncode, 0)
            # The masked timer stays as the operator left it; the other comes back.
            self.assertEqual((root / "units/apt-daily.timer").read_text().split()[0], "masked")
            self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.pause_fixture(root, **{"apt-daily-upgrade.timer": "loaded active"})  # apt-daily.timer not installed
            paused = self.run_pause_program(root, "pause", "3h")
            self.assertEqual(paused.returncode, 0, paused.stderr)
            self.assertEqual(self.run_pause_program(root, "resume", paused.stdout.strip()).returncode, 0)
            self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")

    def two_running_timers(self) -> Path:
        """Reboots, failed restores, unreadable states and timers masked after recording (ADR-0078)."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        self.pause_fixture(root, **{"apt-daily.timer": "loaded active", "apt-daily-upgrade.timer": "loaded active"})
        return root

    def test_a_hold_from_before_a_reboot_never_keeps_the_timers_off_afterwards(self) -> None:
        root = self.two_running_timers()
        stale = self.run_pause_program(root, "pause", "3h").stdout.strip()
        # A reboot: transient resume timers and /run are gone; the timers start again as enabled; the record stays.
        shutil.rmtree(root / "run")
        (root / f"units/praho-apt-resume-{stale}.timer").unlink()
        for timer in ("apt-daily.timer", "apt-daily-upgrade.timer"):
            (root / "units" / timer).write_text("loaded active")
        run = self.run_pause_program(root, "pause", "3h").stdout.strip()
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "inactive")
        self.assertEqual(self.run_pause_program(root, "resume", run).returncode, 0)
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")
        self.assertFalse((root / "state/timers").exists())

    @staticmethod
    def armed_retries(root: Path, generation: str) -> list[str]:
        return [
            unit.name
            for unit in (root / "units").glob(f"praho-apt-resume-{generation}-retry-*.timer")
            if unit.read_text().split()[1] == "active"
        ]

    def test_a_last_release_that_cannot_restore_keeps_a_resume_armed(self) -> None:
        root = self.two_running_timers()
        first = self.run_pause_program(root, "pause", "3h").stdout.strip()
        (root / "start-fails").write_text("")
        failed = self.run_pause_program(root, "resume", first)
        self.assertNotEqual(failed.returncode, 0)
        self.assertTrue((root / "state/timers").exists())
        self.assertTrue((root / "state/resume-failed").exists())
        self.assertEqual(len(self.armed_retries(root, first)), 1, "no resume stays armed after a failed restore")
        # A second failed retry arms the next one.
        self.assertNotEqual(self.run_pause_program(root, "resume", first).returncode, 0)
        self.assertEqual(len(self.armed_retries(root, first)), 2)
        # A newer run holds the pause when the retry finally can restore: the retry never releases that newer hold.
        (root / "start-fails").unlink()
        second = self.run_pause_program(root, "pause", "3h").stdout.strip()
        self.assertEqual(self.run_pause_program(root, "resume", first).returncode, 0)
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "inactive")
        self.assertEqual(self.run_pause_program(root, "resume", second).returncode, 0)
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")
        self.assertFalse((root / "state/resume-failed").exists())

    def test_a_retry_that_cannot_be_armed_leaves_no_hold_behind(self) -> None:
        # A hold with no live recovery timer would keep every later run from restoring the timers.
        root = self.two_running_timers()
        generation = self.run_pause_program(root, "pause", "3h").stdout.strip()
        (root / "start-fails").write_text("")
        (root / "run-fails").write_text("")
        self.assertNotEqual(self.run_pause_program(root, "resume", generation).returncode, 0)
        self.assertFalse((root / f"run/holders/{generation}").exists())
        self.assertTrue((root / "state/timers").exists())
        self.assertTrue((root / "state/resume-failed").exists())
        # The next ordinary package run brings the timers back.
        (root / "start-fails").unlink()
        (root / "run-fails").unlink()
        later = self.run_pause_program(root, "pause", "3h").stdout.strip()
        self.assertEqual(self.run_pause_program(root, "resume", later).returncode, 0)
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")
        self.assertFalse((root / "state/resume-failed").exists())

    def test_an_unreadable_timer_during_a_restore_is_a_failure_that_keeps_its_retry(self) -> None:
        root = self.two_running_timers()
        generation = self.run_pause_program(root, "pause", "3h").stdout.strip()
        (root / "show-fails").write_text("")
        self.assertNotEqual(self.run_pause_program(root, "resume", generation).returncode, 0)
        self.assertTrue((root / "state/resume-failed").exists())
        self.assertTrue((root / "state/timers").exists())
        self.assertEqual(len(self.armed_retries(root, generation)), 1)
        (root / "show-fails").unlink()
        self.assertEqual(self.run_pause_program(root, "resume", generation).returncode, 0)
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")

    def test_an_unreadable_timer_state_stops_the_pause_instead_of_dropping_the_timer(self) -> None:
        root = self.two_running_timers()
        (root / "show-fails").write_text("")
        paused = self.run_pause_program(root, "pause", "3h")
        self.assertNotEqual(paused.returncode, 0)
        self.assertFalse((root / "state/timers").exists())
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")

    def test_a_timer_masked_after_it_was_recorded_does_not_fail_the_restore(self) -> None:
        root = self.two_running_timers()
        generation = self.run_pause_program(root, "pause", "3h").stdout.strip()
        (root / "units/apt-daily.timer").write_text("masked inactive")
        self.assertEqual(self.run_pause_program(root, "resume", generation).returncode, 0)
        self.assertEqual(self.state(root, "apt-daily-upgrade.timer"), "active")
        self.assertFalse((root / "state/resume-failed").exists())

    def test_a_dry_run_remembers_no_generation_and_a_real_run_requires_one(self) -> None:
        tasks = yaml.safe_load((ROLES / "apt-pause/tasks/pause.yml").read_text())
        (remember,) = [task for task in tasks if task.get("name") == "Remember this run's apt pause generation"]
        self.assertEqual(remember["when"], "praho_apt_pause is not skipped")
        self.assertIn("is not match('^[0-9]{1,30}$')", remember["failed_when"])


class BaselineScopeTests(SimpleTestCase):
    def test_hardening_imports_the_tenant_baseline_only_for_the_tenant_profiles(self) -> None:
        from apps.provisioning.node_security_profiles import _TENANT_PROFILES  # noqa: PLC0415

        play = yaml.safe_load((PLAYBOOKS / "virtualmin_harden.yml").read_text())[0]
        (task,) = [task for task in play["tasks"] if task.get("ansible.builtin.import_tasks") == "virtualmin_tenant_baseline.yml"]
        condition = task["when"]
        # A node not yet registered gets the default profile, which is the tenant one.
        self.assertEqual(condition, "security_policy_version | default(praho_profile_tenant) in praho_profiles_tenant")
        shared = yaml.safe_load((PLAYBOOKS / "vars/node_security_profiles.yml").read_text())
        self.assertEqual(shared["praho_profile_tenant"], "virtualmin-web-only-v3")
        self.assertEqual(set(shared["praho_profiles_tenant"]), set(_TENANT_PROFILES))
        self.assertIn("vars/node_security_profiles.yml", play["vars_files"])


class ConvergeAllScopeTests(SimpleTestCase):
    def test_one_accounts_failed_repair_never_stops_the_node_wide_steps(self) -> None:
        tasks = yaml.safe_load((PLAYBOOKS / "virtualmin_tenant_baseline.yml").read_text())
        (step,) = [task for task in tasks if task.get("name") == "Bring every existing account to the tenant baseline"]
        self.assertEqual(step["failed_when"], "tenant_accounts.rc not in [0, 1]")
        names = [task.get("name") for task in tasks]
        # The steps a failed account must not skip all come after it.
        for later in ("Remove the CGI runners", "Read the tenant baseline report"):
            self.assertLess(names.index(step["name"]), names.index(later))
