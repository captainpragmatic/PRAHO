#!/usr/bin/env python3
"""Reject clock reads that pick the wrong calendar day (#778, ADR-0071).

Both services store UTC and keep fiscal dates on the operator's calendar (TIME_ZONE). Two kinds
of call get that wrong:

- everywhere in ``services/*/apps``: the UTC calendar day of ``timezone.now()`` (``.date()``,
  ``.year``, ``.month``, ``.day``), a naive ``datetime.now()``, and the clocks Python itself
  deprecates or makes naive (``datetime.today``, ``date.today``, ``utcnow``, ``utcfromtimestamp``);
- in billing and ``common/tax_service.py``: ``localdate``/``localtime``/``make_aware`` without an
  explicit zone. They follow Django's *activated* zone, so activating a viewer's zone would move
  a tax point. Fiscal code names the zone, or uses ``apps.common.utils.operator_today()`` /
  ``operator_local_date()``.

Names are resolved through the module's imports, including aliases and imports inside
functions, and a name rebound locally (a parameter, an assignment) is not mistaken for the
import. Function bodies are scanned: that is where the clock is read. An assignment's value is
read before its own targets bind (`date = date.today()` reads the import).

Known limits: bindings are tracked per scope in statement order, not per control-flow path.

- A scope that imports a name and also assigns it (a function doing `from django.utils import
  timezone` and later `timezone = clock`) resolves every read to the import, so
  `timezone.now().date()` there is flagged even after the rebinding. That false positive fails
  loudly; rename the variable.
- A binding on a path that never runs still counts: `for date in []:` or an untaken `if` branch
  that assigns `date` hides a later `date.today()`.
- Unbinding is not tracked: after `del date`, or after an `except ... as date:` block clears the
  alias, a later `date.today()` is still read as the local.

The last two are known misses; flow-sensitive binding is out of scope for this lint.

The allowlist names a qualified function, a rule and the exact number of calls it excuses, so a
second unsafe call in an excused function still fails, and an entry that no longer matches fails
as stale.
"""

from __future__ import annotations

import argparse
import ast
import sys
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN_ROOTS = ("services/platform/apps", "services/portal/apps")
EXEMPT_PATH_PARTS = frozenset({"tests", "migrations", "__pycache__"})
FISCAL_PREFIXES = ("services/platform/apps/billing/",)
FISCAL_FILES = frozenset({"services/platform/apps/common/tax_service.py"})
DEFAULT_ALLOWLIST = REPO_ROOT / "scripts" / "fiscal_dates_allowlist.txt"

_TZ = "django.utils.timezone"
_TZ_NOW = f"{_TZ}.now"
_ZONE_FUNCTIONS = {f"{_TZ}.localdate": 1, f"{_TZ}.localtime": 1, f"{_TZ}.make_aware": 1}
_NAIVE_NOW = frozenset({"datetime.datetime.now"})
_BANNED_CLOCKS = frozenset(
    {
        "datetime.datetime.today",
        "datetime.date.today",
        "datetime.datetime.utcnow",
        "datetime.datetime.utcfromtimestamp",
    }
)
_CALENDAR_ATTRS = frozenset({"year", "month", "day"})

RULE_MESSAGES = {
    "now-date": "timezone.now().date() is the UTC day; use operator_today() or operator_local_date()",
    "now-calendar-attr": "timezone.now().year/.month/.day is the UTC calendar; use operator_today()",
    "naive-datetime-now": "datetime.now() without a zone is naive; pass UTC or use timezone.now()",
    "banned-clock": "naive or deprecated clock; use timezone.now() or datetime.fromtimestamp(x, tz=UTC)",
    "fiscal-localdate": "localdate() without a zone follows the activated zone; use operator_today()/operator_local_date()",
    "fiscal-localtime": "localtime() without a zone follows the activated zone; pass get_default_timezone()",
    "fiscal-make-aware": "make_aware() without a zone follows the activated zone; pass get_default_timezone()",
}


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    function: str
    rule: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.file, self.function, self.rule)

    def render(self) -> str:
        return f"{self.file}:{self.line}: [{self.rule}] in {self.function}: {RULE_MESSAGES[self.rule]}"


@dataclass(frozen=True)
class AllowEntry:
    file: str
    function: str
    rule: str
    count: int
    reason: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.file, self.function, self.rule)


def stable_path(path: Path) -> str:
    value = path.as_posix()
    marker = value.find("services/")
    return value[marker:] if marker >= 0 else value


def is_fiscal_path(file: str) -> bool:
    return file in FISCAL_FILES or file.startswith(FISCAL_PREFIXES)


# ---------------------------------------------------------------------------------------------
# Scope-aware name resolution
# ---------------------------------------------------------------------------------------------

_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _target_names(target: ast.AST) -> list[str]:
    """Names a target binds; a name only read in it (`d[timezone.now()] = x`) is not rebound."""
    return [node.id for node in ast.walk(target) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)]


def _parameter_names(arguments: ast.arguments) -> list[str]:
    names = [arg.arg for arg in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]]
    names.extend(arg.arg for arg in (arguments.vararg, arguments.kwarg) if arg is not None)
    return names


def _scope_bindings(scope: ast.AST) -> dict[str, str | None]:
    """Names bound in `scope` itself (not in nested scopes): an import origin, or None (local)."""
    bindings: dict[str, str | None] = {}
    imported: dict[str, str] = {}

    if isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
        arguments = scope.args
        for arg in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
            bindings[arg.arg] = None
        for arg in (arguments.vararg, arguments.kwarg):
            if arg is not None:
                bindings[arg.arg] = None

    body = [scope.body] if isinstance(scope, ast.Lambda) else list(getattr(scope, "body", []))
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imported[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    imported[root] = root
            continue
        if isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                for alias in node.names:
                    imported[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            continue
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            bindings[node.name] = None
            stack.extend(node.decorator_list)
            continue  # its body is its own scope
        if isinstance(node, ast.Lambda | ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp):
            continue  # its own scope: a loop variable there does not rebind the name here
        if isinstance(node, ast.Assign):
            for target in node.targets:
                for name in _target_names(target):
                    bindings[name] = None
        elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.For | ast.AsyncFor):
            for name in _target_names(node.target):
                bindings[name] = None
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            for name in _target_names(node.optional_vars):
                bindings[name] = None
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bindings[node.name] = None
        elif isinstance(node, ast.NamedExpr):
            bindings[node.target.id] = None
        stack.extend(ast.iter_child_nodes(node))

    bindings.update(imported)  # an import in the same scope is what the name refers to
    return bindings


class _Scanner(ast.NodeVisitor):
    def __init__(self, file: str) -> None:
        self.file = file
        self.fiscal = is_fiscal_path(file)
        # (bindings, is_class): a class body's names are visible in that body only, not in its methods.
        self.scopes: list[tuple[dict[str, str | None], bool]] = []
        # Per scope, the names bound so far in statement order (parameters first). An assignment's
        # value only looks past its own target when that name has no earlier binding in the scope.
        self.seen: list[set[str]] = []
        self.names: list[str] = []
        self.violations: list[Violation] = []

    # -- scopes --------------------------------------------------------------------------------
    def visit_Module(self, node: ast.Module) -> None:
        self.scopes.append((_scope_bindings(node), False))
        self.seen.append(set())
        self.generic_visit(node)
        self.seen.pop()
        self.scopes.pop()

    def _visit_scope(self, node: ast.AST, name: str) -> None:
        for decorator in getattr(node, "decorator_list", []):
            self.visit(decorator)
        arguments = getattr(node, "args", None)
        if isinstance(arguments, ast.arguments):
            for default in [*arguments.defaults, *(d for d in arguments.kw_defaults if d is not None)]:
                self.visit(default)
        self.scopes.append((_scope_bindings(node), isinstance(node, ast.ClassDef)))
        self.seen.append(set(_parameter_names(arguments) if isinstance(arguments, ast.arguments) else ()))
        self.names.append(name)
        body = [node.body] if isinstance(node, ast.Lambda) else getattr(node, "body", [])
        for child in body:
            self.visit(child)
        self.names.pop()
        self.seen.pop()
        self.scopes.pop()
        if not isinstance(node, ast.Lambda):
            self._mark([name])

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_scope(node, node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_scope(node, node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for base in node.bases:
            self.visit(base)
        self._visit_scope(node, node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_scope(node, "<lambda>")

    def _visit_comprehension(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> None:
        """The first iterable is evaluated in the enclosing scope; everything else in the comprehension's."""
        first, *rest = node.generators
        self.visit(first.iter)
        targets: dict[str, str | None] = {
            name: None for generator in node.generators for name in _target_names(generator.target)
        }
        self.scopes.append((targets, False))
        self.seen.append(set(targets))
        self.visit(first.target)
        for condition in first.ifs:
            self.visit(condition)
        for generator in rest:
            self.visit(generator)
        results = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        for result in results:
            self.visit(result)
        self.seen.pop()
        self.scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node)

    # -- assignments ---------------------------------------------------------------------------
    def _visit_value_before_binding(self, targets: list[ast.expr], value: ast.expr) -> None:
        """Visit an assignment's value as Python evaluates it: before this statement's targets bind.

        `date = date.today()` reads the imported `date`, so the local binding the statement creates is
        hidden while its value is scanned. Imports are never hidden: they are what the name refers to.
        A name already bound earlier in the scope (a parameter, an earlier assignment, a loop or `with`
        target) stays visible: that earlier local is what the value reads.
        """
        scope, _is_class = self.scopes[-1]
        seen = self.seen[-1]
        names = {name for target in targets for name in _target_names(target)}
        hidden = {name: scope.pop(name) for name in names if name in scope and scope[name] is None and name not in seen}
        try:
            self.visit(value)
        finally:
            scope.update(hidden)
        self._mark(names)

    def _mark(self, names: Iterable[str]) -> None:
        if self.seen:
            self.seen[-1].update(names)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._visit_value_before_binding(node.targets, node.value)
        for target in node.targets:
            self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is not None:
            self._visit_value_before_binding([node.target], node.value)
        self.visit(node.target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._visit_value_before_binding([node.target], node.value)
        self.visit(node.target)

    def _visit_loop(self, node: ast.For | ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._mark(_target_names(node.target))
        for child in [node.target, *node.body, *node.orelse]:
            self.visit(child)

    def visit_For(self, node: ast.For) -> None:
        self._visit_loop(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_loop(node)

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._mark(_target_names(item.optional_vars))
                self.visit(item.optional_vars)
        for child in node.body:
            self.visit(child)

    def visit_With(self, node: ast.With) -> None:
        self._visit_with(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_with(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._mark([node.name])
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._mark([node.target.id])

    def visit_Import(self, node: ast.Import) -> None:
        self._mark(alias.asname or alias.name.split(".")[0] for alias in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self._mark(alias.asname or alias.name for alias in node.names)

    # -- resolution ----------------------------------------------------------------------------
    def _lookup(self, name: str) -> str | None:
        for depth, (scope, is_class) in enumerate(reversed(self.scopes)):
            if is_class and depth > 0:
                continue  # Python skips enclosing class scopes when resolving a name in a function
            if name in scope:
                return scope[name]
        return None

    def _resolve(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._lookup(node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _add(self, node: ast.AST, rule: str) -> None:
        function = ".".join(self.names) or "<module>"
        self.violations.append(Violation(self.file, getattr(node, "lineno", 0), function, rule))

    # -- rules ---------------------------------------------------------------------------------
    def _is_tz_now_call(self, node: ast.AST) -> bool:
        return isinstance(node, ast.Call) and self._resolve(node.func) == _TZ_NOW

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if self._is_tz_now_call(node.value):
            if node.attr == "date":
                self._add(node, "now-date")
            elif node.attr in _CALENDAR_ATTRS:
                self._add(node, "now-calendar-attr")
        self.generic_visit(node)

    @staticmethod
    def _argument(node: ast.Call, position: int, keyword: str) -> ast.expr | None:
        if len(node.args) > position:
            return node.args[position]
        for kw in node.keywords:
            if kw.arg == keyword:
                return kw.value
        return None

    @staticmethod
    def _missing_or_none(value: ast.expr | None) -> bool:
        return value is None or (isinstance(value, ast.Constant) and value.value is None)

    def visit_Call(self, node: ast.Call) -> None:
        target = self._resolve(node.func)
        if target in _NAIVE_NOW:
            if self._missing_or_none(self._argument(node, 0, "tz")):
                self._add(node, "naive-datetime-now")
        elif target in _BANNED_CLOCKS:
            self._add(node, "banned-clock")
        elif self.fiscal and target in _ZONE_FUNCTIONS:
            zone = self._argument(node, _ZONE_FUNCTIONS[target], "timezone")
            if self._missing_or_none(zone):
                rule = {"localdate": "fiscal-localdate", "localtime": "fiscal-localtime"}.get(
                    target.rsplit(".", 1)[1], "fiscal-make-aware"
                )
                self._add(node, rule)
        self.generic_visit(node)


def scan_source(source: str, path: Path) -> list[Violation]:
    scanner = _Scanner(stable_path(path))
    scanner.visit(ast.parse(source, filename=str(path)))
    return sorted(scanner.violations, key=lambda v: (v.line, v.rule))


def iter_source_files(root: Path = REPO_ROOT) -> list[Path]:
    files: list[Path] = []
    for scan_root in SCAN_ROOTS:
        base = root / scan_root
        if not base.is_dir():
            continue
        files.extend(
            path
            for path in sorted(base.rglob("*.py"))
            if not EXEMPT_PATH_PARTS.intersection(path.relative_to(base).parts)
        )
    return files


def scan_tree(root: Path = REPO_ROOT) -> list[Violation]:
    violations: list[Violation] = []
    for path in iter_source_files(root):
        violations.extend(scan_source(path.read_text(encoding="utf-8"), path.relative_to(root)))
    return violations


# ---------------------------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------------------------


def parse_allowlist(text: str) -> list[AllowEntry]:
    entries: list[AllowEntry] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        spec, _, reason = line.partition("#")
        parts = [part.strip() for part in spec.strip().split("::")]
        if len(parts) != 4 or not parts[3].isdigit() or int(parts[3]) < 1 or not reason.strip():
            raise ValueError(f"allowlist line {number}: expected 'path::Qualified.function::rule::count  # reason'")
        if parts[2] not in RULE_MESSAGES:
            raise ValueError(f"allowlist line {number}: unknown rule {parts[2]!r}")
        entries.append(AllowEntry(parts[0], parts[1], parts[2], int(parts[3]), reason.strip()))
    return entries


def apply_allowlist(violations: list[Violation], entries: list[AllowEntry]) -> list[str]:
    """Return the error lines left once each entry has excused exactly its stated count."""
    counts = Counter(violation.key for violation in violations)
    allowed = {entry.key: entry for entry in entries}
    errors = [violation.render() for violation in violations if violation.key not in allowed]
    for key, entry in allowed.items():
        found = counts.get(key, 0)
        if found == 0:
            errors.append(f"stale allowlist entry (matches nothing): {'::'.join(key)}")
        elif found != entry.count:
            errors.append(
                f"allowlist entry {'::'.join(key)} excuses {entry.count} call(s) but {found} were found; "
                "fix the new call instead of raising the count"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    args = parser.parse_args(argv)

    entries = parse_allowlist(args.allowlist.read_text(encoding="utf-8")) if args.allowlist.exists() else []
    errors = apply_allowlist(scan_tree(), entries)
    if errors:
        print("🔥 [Fiscal dates] Wrong-calendar clock reads (ADR-0071):")
        for line in errors:
            print(f"  {line}")
        return 1
    print("✅ [Fiscal dates] No wrong-calendar clock reads")
    return 0


if __name__ == "__main__":
    sys.exit(main())
