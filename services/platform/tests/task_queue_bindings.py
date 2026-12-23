"""Bind every app module's django-q task names before any test can patch them.

A module that does `from django_q.tasks import async_task` keeps whatever object that name held when it was
first imported. Many app modules are imported lazily, at function level, so the first import can happen inside
a test that has patched `django_q.tasks.async_task`: the module then keeps that test's mock for the rest of the
process, and every later test that relies on the real queue sees nothing queued. Importing them all once, before
the first test, binds the real functions whatever order the tests run in.

Found when four QuotaOutboxSweepReviewTests failed in every parallel run of the provisioning and audit suites,
yet passed alone: apps.provisioning.hosting_limit_tasks held a leaked MagicMock as async_task. Regression tests:
tests.test_runner_task_queue_bindings (a lazily imported module keeps the real queue after the runner's setup,
and the scan finds every module that holds a task function).
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

_bound = False


def _binds_at_import(tree: ast.Module) -> bool:
    """A `from django_q.tasks import ...` that runs at import: module or class level, under any try/if/with."""
    pending: list[ast.AST] = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.ImportFrom) and node.module == "django_q.tasks":
            return True
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            continue  # runs only when called
        pending.extend(ast.iter_child_nodes(node))
    return False


def task_binding_modules() -> list[str]:
    """Dotted names of the app modules that bind django-q task names at import time."""
    import apps  # noqa: PLC0415 -- the platform's own package, after django.setup()

    root = Path(next(iter(apps.__path__)))
    names = []
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root.parent).with_suffix("")
        if "migrations" in relative.parts or not _binds_at_import(ast.parse(path.read_text(encoding="utf-8"))):
            continue
        # A package's __init__.py is the package itself; importing it by "<pkg>.__init__" would load a second copy.
        names.append(".".join(relative.parts[:-1] if relative.name == "__init__" else relative.parts))
    return names


def bind_task_queue_names() -> None:
    """Import them once per process; call only after django.setup()."""
    global _bound  # noqa: PLW0603 -- one import pass per process
    if _bound:
        return
    for name in task_binding_modules():
        importlib.import_module(name)
    _bound = True
