"""The SFTP invalidation inventory (#787, plan 3.5): every write that can change who may log in asks for a push.

A function in apps/provisioning that writes an account's status, server, tenant hold or restore hold (by assignment
to an account variable or through `.update(...)` on an account queryset) must also call `sftp_account_changed` or
`sftp_access_changed`, unless it is listed below with its reason. The 5-minute reconcile is the backstop; this
keeps revocations immediate and makes a new writer a decision, not an accident.
"""

from __future__ import annotations

import ast
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

FIELDS = frozenset({"status", "server", "server_id", "tenant_hold_reason", "restore_hold"})
HOOKS = frozenset({"sftp_account_changed", "sftp_access_changed"})
ROOT = Path(settings.BASE_DIR) / "apps" / "provisioning"

# (file, function): why this write needs no push of its own.
ALLOWED: dict[tuple[str, str], str] = {
    (
        "component_migration_service.py",
        "_review_scope",
    ): "binds the locked source row in memory for review; never saved",
    ("hosting_limit_execution.py", "ensure_managed_limits"): "stages the target node in memory; the caller saves it",
    ("virtualmin_migration_service.py", "start_migration"): "swaps in the locked row of the same server; no change",
    ("virtualmin_service.py", "_retry_create_domain"): "stages the target in memory; the create it runs pushes",
}


def _writes(function: ast.AST) -> list[int]:
    lines = []
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            lines.extend(
                node.lineno
                for target in node.targets
                if isinstance(target, ast.Attribute)
                and target.attr in FIELDS
                and isinstance(target.value, ast.Name)
                and "account" in target.value.id
            )
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "update"
            and {keyword.arg for keyword in node.keywords} & FIELDS
            and "account" in ast.unparse(node.func.value).lower()
        ):
            lines.append(node.lineno)
    return lines


def _calls_hook(function: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id in HOOKS)
            or (isinstance(node.func, ast.Attribute) and node.func.attr in HOOKS)
        )
        for node in ast.walk(function)
    )


def inventory() -> tuple[list[str], set[tuple[str, str]]]:
    missing, seen = [], set()
    for path in sorted(ROOT.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) or not _writes(node):
                continue
            key = (path.name, node.name)
            seen.add(key)
            if key not in ALLOWED and not _calls_hook(node):
                missing.append(f"{path.name}:{node.name} (lines {_writes(node)})")
    return missing, seen


class SftpAccessWriterInventoryTests(SimpleTestCase):
    def test_every_access_changing_write_requests_a_push(self) -> None:
        missing, _seen = inventory()
        self.assertEqual(missing, [], "Call sftp_account_changed after these writes, or list them with a reason")

    def test_every_allowlist_entry_is_still_a_writer(self) -> None:
        _missing, seen = inventory()
        self.assertEqual(sorted(set(ALLOWED) - seen), [], "Remove allowlist entries that no longer write")

    def test_the_scanner_finds_each_kind_of_write(self) -> None:
        source = (
            "def a(account):\n    account.status = 'x'\n"
            "def b(account_id):\n    VirtualminAccount.objects.filter(pk=account_id).update(restore_hold='')\n"
            "def c(account):\n    account.server = s\n    sftp_account_changed(account)\n"
        )
        functions = {node.name: node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}
        self.assertEqual([bool(_writes(functions[name])) for name in "abc"], [True, True, True])
        self.assertEqual([_calls_hook(functions[name]) for name in "abc"], [False, False, True])
