"""Bind every app module's django-q task names before any test can patch them.

A module that does `from django_q.tasks import async_task` keeps whatever object that name held when it was
first imported. Many app modules are imported lazily, at function level, so the first import can happen inside
a test that has patched `django_q.tasks.async_task`: the module then keeps that test's mock for the rest of the
process, and every later test that relies on the real queue sees nothing queued. Importing them all once, before
the first test, binds the real functions whatever order the tests run in.
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path

_BINDS_TASK_NAMES = re.compile(r"^from django_q\.tasks import ", re.MULTILINE)
_bound = False


def task_binding_modules() -> list[str]:
    """Dotted names of the app modules that bind django-q task names at import time."""
    import apps  # noqa: PLC0415 -- the platform's own package, after django.setup()

    root = Path(next(iter(apps.__path__)))
    names = []
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root.parent)
        if "migrations" in relative.parts or not _BINDS_TASK_NAMES.search(path.read_text(encoding="utf-8")):
            continue
        names.append(".".join(relative.with_suffix("").parts))
    return names


def bind_task_queue_names() -> None:
    """Import them once per process; call only after django.setup()."""
    global _bound  # noqa: PLW0603 -- one import pass per process
    if _bound:
        return
    for name in task_binding_modules():
        importlib.import_module(name)
    _bound = True
