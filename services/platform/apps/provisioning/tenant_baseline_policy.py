"""Verify the tenant isolation baseline a node reports through `praho-tenant-policy check` (ADR-0078).

The node emits exactly one `PRAHO_TENANT_V1 {json}` row in the services section. The row carries
one verdict per fixed control and the account-level drift, dirty and failed-repair state. A node
qualifies only when every control passes and no account is drifted, dirty or failed. The kernel
tier alone may be `skipped`, and only under the lab profile, which never confers production
destination authority.
"""

from __future__ import annotations

import json
from typing import NoReturn, cast

from django.core.exceptions import ValidationError
from django.utils.translation import gettext
from django.utils.translation import gettext_lazy as _

from .node_security_profiles import is_lab_profile

TENANT_ROW = "PRAHO_TENANT_V1"
TENANT_SCHEMA = 1
TENANT_CONTROLS = frozenset(
    {
        "templates",
        "shell",
        "gecos",
        "cgi",
        "htaccess",
        "php_pool",
        "files",
        "logs",
        "suid",
        "kernel",
        "update_safety",
        "dispatcher",
    }
)
VERDICTS = frozenset({"pass", "fail", "skipped"})
MAX_DRIFT_ENTRIES = 16
MAX_DRIFT_ENTRY_LENGTH = 64
MAX_NAMED = 3


def _tenant_fail(detail: str) -> NoReturn:
    raise ValidationError(
        _("The node's tenant isolation baseline is incomplete (%(detail)s)."),
        params={"detail": detail[:300]},
    )


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        _tenant_fail("malformed account counts")
    return value


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """A repeated key could hide a failing verdict behind a later passing one."""
    keys = [key for key, _value in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def parse_tenant_row(services: list[str]) -> dict[str, object]:
    rows = [row for row in services if row.split(" ", 1)[0] == TENANT_ROW]
    if len(rows) != 1:
        _tenant_fail("missing tenant report" if not rows else "duplicate tenant reports")
    try:
        report = json.loads(rows[0].partition(" ")[2], object_pairs_hook=_unique_keys)
    except ValueError:
        _tenant_fail("malformed tenant report")
    if not isinstance(report, dict) or set(report) != {"schema", "controls", "accounts"}:
        _tenant_fail("unsupported tenant report")
    if type(report["schema"]) is not int or report["schema"] != TENANT_SCHEMA:
        _tenant_fail("unsupported tenant report schema")
    controls = report["controls"]
    if not isinstance(controls, dict) or set(controls) != TENANT_CONTROLS:
        _tenant_fail("unreviewed tenant control set")
    if any(not isinstance(verdict, str) or verdict not in VERDICTS for verdict in controls.values()):
        _tenant_fail("unreviewed tenant control verdict")
    accounts = report["accounts"]
    if not isinstance(accounts, dict) or set(accounts) != {"checked", "drift", "dirty", "failed"}:
        _tenant_fail("unsupported tenant account summary")
    for key in ("checked", "dirty", "failed"):
        _count(accounts[key])
    drift = accounts["drift"]
    if (
        not isinstance(drift, list)
        or len(drift) > MAX_DRIFT_ENTRIES
        or any(not isinstance(entry, str) or not entry or len(entry) > MAX_DRIFT_ENTRY_LENGTH for entry in drift)
    ):
        _tenant_fail("malformed tenant drift")
    return report


def tenant_findings(services: list[str], policy_version: str) -> list[str]:
    """Each control or account state that prevents qualification, named for the Security page."""
    report = parse_tenant_row(services)
    # parse_tenant_row checked these shapes.
    controls = cast("dict[str, str]", report["controls"])
    accounts = cast("dict[str, object]", report["accounts"])
    findings: list[str] = []
    for name in sorted(TENANT_CONTROLS):
        verdict = controls[name]
        if verdict == "pass" or (name == "kernel" and verdict == "skipped" and is_lab_profile(policy_version)):
            continue
        findings.append(f"{name}: {verdict}")
    # Labels are translated where they are raised (str-forced, never lazy); control names and verdicts are the
    # report's own identifiers. Nothing here is stored or digested.
    drift = cast("list[str]", accounts["drift"])
    if drift:
        named = ", ".join(repr(entry) for entry in drift[:MAX_NAMED])
        findings.append(str(gettext("drifted accounts: %(names)s") % {"names": named}))
    if accounts["dirty"]:
        findings.append(str(gettext("accounts awaiting repair: %(count)s") % {"count": accounts["dirty"]}))
    if accounts["failed"]:
        findings.append(str(gettext("accounts whose repair failed: %(count)s") % {"count": accounts["failed"]}))
    return findings


def verify_tenant_baseline(services: list[str], policy_version: str) -> None:
    if findings := tenant_findings(services, policy_version):
        _tenant_fail("; ".join(findings[:MAX_NAMED]))
