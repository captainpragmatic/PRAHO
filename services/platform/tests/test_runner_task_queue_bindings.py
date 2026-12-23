"""The runner binds every app module's django-q task names before a test can patch them."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from django.test import SimpleTestCase

from tests.task_queue_bindings import task_binding_modules

PLATFORM = Path(__file__).resolve().parents[1]

# Run in a fresh process: this one has imported the modules long ago.
PROBE = """
import sys
from unittest import TestSuite
from unittest.mock import patch

import django

django.setup()
import django_q.tasks

real = django_q.tasks.async_task
from tests import runner

if sys.argv[1] == "parent":
    runner.MediaIsolatedRunner().setup_test_environment()
elif sys.argv[1] in ("worker", "postgres-worker"):
    # The worker runner each configured runner's parallel suite really uses.
    chosen = runner.MediaIsolatedRunner if sys.argv[1] == "worker" else runner.PostgreSQLSafeRunner
    chosen.parallel_test_suite.runner_class().run(TestSuite())
with patch("django_q.tasks.async_task"):
    # A test that patched the queue is the first to import a lazily imported task module.
    from apps.provisioning import hosting_limit_tasks
print(hosting_limit_tasks.async_task is real)
"""


# Independently of the scan: import every app module and see which ones hold django-q's own task functions.
# Every source file by path, so namespace packages (no __init__.py) are visited too.
CENSUS = """
import importlib
import inspect
from pathlib import Path

import django

django.setup()
import apps
import django_q.tasks

real = {
    id(value)
    for value in vars(django_q.tasks).values()
    if inspect.isfunction(value) and value.__module__ == django_q.tasks.__name__
}
root = Path(next(iter(apps.__path__)))
for path in sorted(root.rglob("*.py")):
    relative = path.relative_to(root.parent).with_suffix("")
    if "migrations" in relative.parts:
        continue
    parts = relative.parts[:-1] if relative.name == "__init__" else relative.parts
    name = ".".join(parts)
    module = importlib.import_module(name)
    print("visited", name)
    if any(id(value) in real for value in vars(module).values()):
        print(name)
"""


class TaskQueueBindingTests(SimpleTestCase):
    def fresh(self, script: str, *args: str) -> list[str]:
        environment = {**os.environ, "DJANGO_SETTINGS_MODULE": "config.settings.test", "PYTHONPATH": str(PLATFORM)}
        done = subprocess.run(  # noqa: S603 -- this interpreter, a fixed script
            [sys.executable, "-c", script, *args], cwd=PLATFORM, env=environment, capture_output=True, text=True,
            timeout=300, check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        return done.stdout.strip().splitlines()

    def probe(self, where: str) -> str:
        return self.fresh(PROBE, where)[-1]

    def test_a_lazily_imported_task_module_keeps_the_real_queue_after_the_runner_set_up(self) -> None:
        # Without the runner, the first import inside the patch keeps the mock: the hazard this guards against.
        self.assertEqual(self.probe("none"), "False")
        for where in ("parent", "worker", "postgres-worker"):
            with self.subTest(where=where):
                self.assertEqual(self.probe(where), "True")

    def test_the_scan_finds_every_module_that_holds_a_task_function(self) -> None:
        # A new module that binds django_q.tasks names in a way the scan misses fails here.
        lines = self.fresh(CENSUS)
        held = sorted(line for line in lines if line.startswith("apps."))
        self.assertTrue(held)
        # A command under a namespace package (no __init__.py) is visited too.
        self.assertIn("visited apps.billing.management.commands.validate_vat_numbers", lines)
        self.assertEqual(sorted(set(held) - set(task_binding_modules())), [])

    def test_every_module_that_binds_task_names_is_covered(self) -> None:
        names = task_binding_modules()
        self.assertIn("apps.provisioning.hosting_limit_tasks", names)
        self.assertIn("apps.provisioning.virtualmin_tasks", names)
        # Bound inside a module-level try block.
        self.assertIn("apps.billing.efactura.tasks", names)
        self.assertFalse([name for name in names if ".migrations." in name])
