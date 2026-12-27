"""The Virtualmin dispatcher's /etc history line (#777, ADR-0077): it only drops a marker for the panel runner.

Virtualmin waits for its post-change command, so the line must never wait, never fail the hook and never change what
the rest of the dispatcher does. The runner and the commit are tested in tests/deploy/test_etckeeper_panel.py.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml
from django.test import SimpleTestCase

PLAYBOOKS = Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks"
FILES = PLAYBOOKS / "files"
HOOK = FILES / "praho-usage-hook"
QUEUE = "/var/lib/praho-etckeeper/panel"
# The dispatcher the tenant baseline shipped (ADR-0078), still installed on nodes not yet re-hardened.
TENANT_BASELINE_DISPATCHER = r"""#!/bin/sh
# Virtualmin invokes this fixed root-owned dispatcher with no arguments.
set -eu
if ! /usr/bin/perl /usr/local/libexec/praho-usage-metadata.pl reconcile-hook; then
    printf '%s\n' 'PRAHO usage reconciliation could not be queued' >&2
fi
# Tenant baseline (ADR-0078): only record which account changed; a root path unit repairs it.
if [ -x /usr/local/libexec/praho-tenant-policy ] && ! /usr/bin/perl /usr/local/libexec/praho-tenant-policy mark-dirty; then
    printf '%s\n' 'PRAHO tenant repair could not be queued' >&2
fi
if [ -s /var/lib/praho/usage/previous-hook ]; then
    previous_hook=$(cat /var/lib/praho/usage/previous-hook)
    /bin/sh -c "$previous_hook"
fi
"""


class DispatcherPanelLineTests(SimpleTestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.queue = self.root / "panel"
        (self.queue / "pending").mkdir(parents=True)
        (self.root / "usage").mkdir()
        telemetry = self.root / "telemetry.sh"
        telemetry.write_text("#!/bin/sh\nexit 0\n")
        self.hook = self.root / "hook.sh"
        self.hook.write_text(
            HOOK.read_text()
            .replace("/usr/bin/perl /usr/local/libexec/praho-usage-metadata.pl", f"/bin/sh {shlex.quote(str(telemetry))}")
            .replace("/usr/local/libexec/praho-tenant-policy", str(self.root / "no-tenant-policy"))
            .replace("/var/lib/praho/usage", str(self.root / "usage"))
            .replace(QUEUE, str(self.queue))
        )

    def failing(self, *commands: str) -> str:
        """A PATH on which these commands fail, independent of the test's privileges."""
        fake = self.root / "fake-bin"
        fake.mkdir(exist_ok=True)
        for command in commands:
            (fake / command).write_text("#!/bin/sh\nexit 1\n")
            (fake / command).chmod(0o755)
        return f"{fake}:{os.environ['PATH']}"

    def previous_hook(self) -> tuple[Path, Path]:
        ran, umask_file = self.root / "previous-ran", self.root / "previous-umask"
        (self.root / "usage/previous-hook").write_text(
            f"umask > {shlex.quote(str(umask_file))}; printf ran > {shlex.quote(str(ran))}"
        )
        return ran, umask_file

    def run_hook(self, **env: str) -> subprocess.CompletedProcess[str]:
        environment = {key: value for key, value in os.environ.items() if not key.startswith("VIRTUALSERVER_")}
        return subprocess.run(  # noqa: S603 -- the shipped dispatcher with its paths moved into the test directory
            ["/bin/sh", str(self.hook)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={**environment, **env},
        )

    def markers(self) -> list[Path]:
        return sorted((self.queue / "pending").iterdir())

    def test_a_panel_change_drops_one_marker_with_the_hooks_raw_action_and_domain(self) -> None:
        result = self.run_hook(VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        [marker] = self.markers()
        self.assertRegex(marker.name, r"\A[0-9]{1,12}-[0-9]{1,10}\Z")
        self.assertEqual(marker.read_text(), "CREATE_DOMAIN\nexample.com\n")
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual([path.name for path in self.queue.iterdir()], ["pending"], "nothing half written is left")

    def test_missing_hook_values_still_drop_a_marker_the_helper_calls_unknown(self) -> None:
        self.assertEqual(self.run_hook().returncode, 0)
        [marker] = self.markers()
        self.assertEqual(marker.read_text(), "\n\n")

    def test_without_the_queue_nothing_is_written_and_nothing_is_said(self) -> None:
        (self.queue / "pending").rmdir()
        result = self.run_hook(VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(list(self.queue.iterdir()), [])

    def test_a_failed_queue_and_a_failed_cleanup_never_fail_the_hook_or_skip_the_previous_one(self) -> None:
        ran, umask_file = self.previous_hook()
        result = self.run_hook(
            VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com", PATH=self.failing("mv", "rm")
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PRAHO /etc history commit could not be queued", result.stderr)
        self.assertEqual(self.markers(), [])
        self.assertTrue(ran.exists())
        # The marker's private umask never leaks into the operator's own hook.
        current = os.umask(0)
        os.umask(current)
        self.assertEqual(int(umask_file.read_text().strip(), 8), current)

    def test_a_failed_clock_read_queues_nothing_rather_than_a_marker_without_its_time(self) -> None:
        ran, _ = self.previous_hook()
        result = self.run_hook(
            VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com", PATH=self.failing("date")
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PRAHO /etc history commit could not be queued", result.stderr)
        self.assertEqual(self.markers(), [])
        self.assertEqual([path.name for path in self.queue.iterdir()], ["pending"])
        self.assertTrue(ran.exists())

    def test_the_change_is_queued_only_after_the_previous_hook_finished_writing(self) -> None:
        # The runner commits as soon as a marker appears: a marker queued while the operator's hook still writes /etc
        # would split that change across two commits.
        seen = self.root / "seen-by-previous-hook"
        (self.root / "usage/previous-hook").write_text(
            f"ls -A {shlex.quote(str(self.queue / 'pending'))} > {shlex.quote(str(seen))}"
        )
        result = self.run_hook(VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(seen.read_text(), "")
        self.assertEqual(len(self.markers()), 1)

    def test_a_failing_previous_hook_keeps_its_exit_status_and_the_change_is_still_queued(self) -> None:
        (self.root / "usage/previous-hook").write_text("exit 7")
        result = self.run_hook(VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com")
        self.assertEqual(result.returncode, 7)
        self.assertEqual(len(self.markers()), 1)

    def test_an_unreadable_previous_hook_fails_the_hook_as_before_but_the_change_is_still_queued(self) -> None:
        ran, _ = self.previous_hook()
        result = self.run_hook(
            VIRTUALSERVER_ACTION="CREATE_DOMAIN", VIRTUALSERVER_DOM="example.com", PATH=self.failing("cat")
        )
        # As before this change: the hook fails with the read's status, and no half-read command runs.
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(ran.exists())
        self.assertEqual(len(self.markers()), 1)

    def test_the_line_comes_after_the_tenant_line_and_the_previous_hook(self) -> None:
        text = HOOK.read_text()
        self.assertLess(text.index("mark-dirty"), text.index(QUEUE))
        self.assertLess(text.index("previous-hook"), text.index(QUEUE))


class DispatcherPinTests(SimpleTestCase):
    def test_the_tenant_program_pins_the_shipped_dispatcher(self) -> None:
        source = (FILES / "praho-tenant-policy.pl").read_text()
        self.assertIn(f"my $dispatcher_sha256 = '{hashlib.sha256(HOOK.read_bytes()).hexdigest()}';", source)

    def test_component_moves_accept_the_new_dispatcher_and_the_one_nodes_still_run(self) -> None:
        source = (FILES / "praho-component-usage.py").read_text()
        digest = hashlib.sha256(HOOK.read_bytes()).hexdigest()
        previous = hashlib.sha256(TENANT_BASELINE_DISPATCHER.encode()).hexdigest()
        self.assertIn(f'WRAPPER_SHA256 = "{digest}"', source)
        self.assertIn(f'TENANT_BASELINE_WRAPPER_SHA256 = "{previous}"', source)
        self.assertRegex(
            source, r"frozenset\(\s*\{WRAPPER_SHA256, TENANT_BASELINE_WRAPPER_SHA256, PREVIOUS_WRAPPER_SHA256\}\s*\)"
        )


def tasks_named(tasks: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {task["name"]: task for task in tasks}


class DispatcherInstallTests(SimpleTestCase):
    """A tenant node gets a new dispatcher only with its matching tenant program, through the tenant baseline."""

    def test_a_standalone_usage_run_keeps_a_tenant_nodes_installed_dispatcher(self) -> None:
        tasks = tasks_named(yaml.safe_load((PLAYBOOKS / "virtualmin_usage_tasks.yml").read_text()))
        programs = tasks["Install fixed usage programs"]
        self.assertNotIn("praho-usage-hook", programs["loop"])
        probe = tasks["Read whether the tenant baseline program is installed"]["ansible.builtin.stat"]
        self.assertEqual(probe["path"], "/usr/local/libexec/praho-tenant-policy")
        installed = tasks["Read whether a usage dispatcher is installed"]["ansible.builtin.stat"]
        self.assertEqual(installed["path"], "/usr/local/libexec/praho-usage-hook")
        # A kept dispatcher keeps its bytes but never its drifted mode; a link in its place fails the run.
        kept = tasks["Keep the usage dispatcher root-only and executable"]
        self.assertEqual(
            kept["ansible.builtin.file"],
            {
                "path": "/usr/local/libexec/praho-usage-hook", "state": "file", "follow": False,
                "owner": "root", "group": "root", "mode": "0700",
            },
        )
        self.assertEqual(kept["when"], "usage_dispatcher.stat.exists")
        dispatcher = tasks["Install the usage dispatcher"]
        self.assertEqual(dispatcher["ansible.builtin.copy"]["src"], "files/praho-usage-hook")
        # Through the tenant baseline, on a node with no tenant program, or where no dispatcher is installed at all.
        self.assertEqual(
            dispatcher["when"].split(),
            [
                "praho_usage_dispatcher_with_tenant_policy", "|", "default(false)", "|", "bool",
                "or", "not", "usage_tenant_policy.stat.exists",
                "or", "not", "usage_dispatcher.stat.exists",
            ],
        )

    def test_the_tenant_baseline_installs_the_dispatcher_with_its_program(self) -> None:
        tasks = tasks_named(yaml.safe_load((PLAYBOOKS / "virtualmin_tenant_baseline.yml").read_text()))
        usage = tasks["Install and verify the usage dispatcher"]
        self.assertEqual(usage["ansible.builtin.import_tasks"], "virtualmin_usage_tasks.yml")
        self.assertIs(usage["vars"]["praho_usage_dispatcher_with_tenant_policy"], True)
        self.assertIn("Install the tenant baseline program", tasks)

    def test_every_other_importer_of_the_usage_tasks_is_a_standalone_run(self) -> None:
        importers = sorted(
            path.name
            for path in PLAYBOOKS.glob("*.yml")
            if re.search(r"import_tasks: virtualmin_usage_tasks\.yml", path.read_text())
        )
        self.assertEqual(importers, ["virtualmin.yml", "virtualmin_tenant_baseline.yml", "virtualmin_usage.yml"])
        for name in ("virtualmin.yml", "virtualmin_usage.yml"):
            self.assertNotIn("praho_usage_dispatcher_with_tenant_policy", (PLAYBOOKS / name).read_text())
