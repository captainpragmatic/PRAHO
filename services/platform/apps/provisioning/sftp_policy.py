"""Customer SFTP evidence (#787, ADR-0073): the node's listener, allowlist table and pinned helper key.

The inspector reports only static facts: file digests, unit states, the table's shape (never its
members), a bounded summary of the include (never its entries), the root key records that run the
helper, and the listener's static sshd settings. This module judges them exactly. Preflight accepts
a clean absence and validates whatever exists; final verification requires all of it. A profile
without customer SFTP may show none of it.
"""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any, NoReturn

from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

from .node_security_profiles import has_customer_sftp

PORT = "2222"
INPUT_HOOK = "NFT input chain: inet:praho_sftp:input"
NFT_TAG = "PRAHO_SFTP_NFT"
NODE_TAG = "PRAHO_SFTP_V1"
ERROR_TAG = "PRAHO_SFTP_ERROR"
MAX_FAILURE_DETAIL = 300

# Node path -> the shipped file it must be, byte for byte.
SHIPPED_FILES = {
    "/etc/ssh/sshd_config_sftp": "praho-sshd-config-sftp",
    "/etc/systemd/system/sshd-sftp.service": "sshd-sftp.service",
    "/etc/systemd/system/praho-sftp-firewall.service": "praho-sftp-firewall.service",
    "/etc/systemd/system/praho-sftp-check.service": "praho-sftp-check.service",
    "/etc/systemd/system/praho-sftp-check.timer": "praho-sftp-check.timer",
    "/usr/local/sbin/praho-sftp-allow": "praho-sftp-allow.py",
    "/usr/local/lib/praho/sftp/table.nft": "praho-sftp-table.nft",
}
# Until the migration fence turns it on (commit 4), the listener is installed disabled and stopped.
UNIT_STATES = {
    "sshd-sftp.service": ["disabled", "inactive"],
    "praho-sftp-firewall.service": ["enabled", "active"],
    "praho-sftp-check.timer": ["enabled", "active"],
}
# `sshd -T` of the listener's static configuration (its include replaced by an empty file).
STATIC_LISTENER = {
    "allowagentforwarding": ["no"],
    "allowstreamlocalforwarding": ["no"],
    "allowtcpforwarding": ["no"],
    "allowusers": ["praho-sftp-nobody@127.0.0.255/32"],
    "authenticationmethods": ["password"],
    "chrootdirectory": ["/home"],
    "denyusers": ["root", "praho-*"],
    "forcecommand": ["internal-sftp -d /%u"],
    "gatewayports": ["no"],
    "hostkey": ["/etc/ssh/ssh_host_ed25519_key"],
    "kbdinteractiveauthentication": ["no"],
    "maxauthtries": ["3"],
    "passwordauthentication": ["yes"],
    "permitemptypasswords": ["no"],
    "permitrootlogin": ["no"],
    "permittty": ["no"],
    "permittunnel": ["no"],
    "permituserrc": ["no"],
    "port": [PORT],
    "pubkeyauthentication": ["no"],
    "subsystem": ["sftp internal-sftp"],
    "usepam": ["no"],
    "x11forwarding": ["no"],
}

_SCOPE = {"family": "inet", "table": "praho_sftp"}


def _port(value: int) -> dict[str, object]:
    return {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": value}}


def _source(protocol: str, name: str) -> dict[str, object]:
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "saddr"}}, "right": f"@{name}"}}


# The node helper's TABLE_CONTRACT (a test keeps them equal), as the inspector reports it.
TABLE_CONTRACT: list[dict[str, object]] = [
    {"table": {"family": "inet", "name": "praho_sftp"}},
    {"set": {**_SCOPE, "name": "allowed4", "type": "ipv4_addr", "flags": ["interval"]}},
    {"set": {**_SCOPE, "name": "allowed6", "type": "ipv6_addr", "flags": ["interval"]}},
    {"chain": {**_SCOPE, "name": "input", "type": "filter", "hook": "input", "prio": -5, "policy": "accept"}},
    {"rule": {**_SCOPE, "chain": "input", "expr": [_port(2222), _source("ip", "allowed4"), {"return": None}]}},
    {"rule": {**_SCOPE, "chain": "input", "expr": [_port(2222), _source("ip6", "allowed6"), {"return": None}]}},
    {"rule": {**_SCOPE, "chain": "input", "expr": [_port(2222), {"reject": {"type": "tcp reset"}}]}},
]
_KIND_ORDER = {"table": 0, "set": 1, "chain": 2, "rule": 3}


def _fail(detail: str) -> NoReturn:
    raise ValidationError(
        _("Customer SFTP evidence is incomplete or unreviewed (%(detail)s)."),
        params={"detail": detail[:MAX_FAILURE_DETAIL]},
    )


@cache
def shipped_digests() -> dict[str, str]:
    root = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files"
    return {node: hashlib.sha256((root / name).read_bytes()).hexdigest() for node, name in SHIPPED_FILES.items()}


def _rows(lines: list[str], tag: str) -> list[Any]:
    found = []
    for line in lines:
        if line.startswith(tag + " "):
            try:
                found.append(json.loads(line[len(tag) + 1 :]))
            except ValueError:
                _fail(f"malformed {tag} fact")
    return found


def _rank(entry: object) -> int:
    if isinstance(entry, dict) and len(entry) == 1:
        return _KIND_ORDER.get(next(iter(entry)), len(_KIND_ORDER))
    return len(_KIND_ORDER)


def verify_sftp_network(firewall: list[str], policy_version: str, *, required: bool) -> None:
    """The praho_sftp table, object by object; rules keep their order."""
    entries = _rows(firewall, NFT_TAG)
    if not has_customer_sftp(policy_version):
        if entries or INPUT_HOOK in firewall:
            _fail("an SFTP allowlist table on a profile without customer SFTP")
        return
    if not entries:
        if required:
            _fail("the SFTP allowlist table is missing")
        return
    if sorted(entries, key=_rank) != TABLE_CONTRACT:
        _fail("the SFTP allowlist table differs from the reviewed one")


def verify_sftp_node(
    services: list[str], policy_version: str, *, required: bool, expected_helper_line: str = ""
) -> None:
    """Digests, unit states, the table check, the listener's static settings and the pinned helper key.

    `expected_helper_line` is the reviewed `restrict,from=...,command=... <key>` record; given, exactly one
    root record may run the helper, and it must be that one.
    """
    summaries = _rows(services, NODE_TAG)
    errors = _rows(services, ERROR_TAG)
    if not has_customer_sftp(policy_version):
        if summaries or errors:
            _fail("customer SFTP artefacts on a profile without customer SFTP")
        return
    if errors:
        _fail("the node could not report its customer SFTP state")
    if not summaries:
        if required:
            _fail("the customer SFTP state is missing")
        return
    if len(summaries) != 1 or not isinstance(summaries[0], dict):
        _fail("more than one customer SFTP state")
    summary: dict[str, Any] = summaries[0]
    _verify_static(summary)
    _verify_helper_keys(summary.get("helper_keys"), expected_helper_line)


def _verify_static(summary: dict[str, Any]) -> None:
    if summary.get("files") != shipped_digests():
        _fail("an SFTP listener file differs from the shipped one")
    if summary.get("units") != UNIT_STATES:
        _fail("the SFTP units are not in their reviewed states: " + json.dumps(summary.get("units"), sort_keys=True))
    if summary.get("table_reviewed") is not True:
        _fail("the loaded SFTP allowlist table is not the reviewed one")
    listener = summary.get("listener")
    if listener != STATIC_LISTENER:
        observed = listener if isinstance(listener, dict) else {}
        differing = sorted(
            key for key in set(observed) | set(STATIC_LISTENER) if observed.get(key) != STATIC_LISTENER.get(key)
        )
        _fail(
            "the SFTP listener's static settings differ from the reviewed ones: "
            + ", ".join(f"{key}={observed.get(key)!r}" for key in differing)
        )


def _verify_helper_keys(records: object, expected_helper_line: str) -> None:
    if not isinstance(records, list) or not all(isinstance(record, dict) for record in records):
        _fail("the SFTP helper key records are missing")
    if expected_helper_line:
        from .sftp_keys import fingerprint  # noqa: PLC0415 -- light module, imported only for v4

        options, _, key = expected_helper_line.partition(" ")
        expected = {"options": options, "fingerprint": fingerprint(key)}
        if [{name: record.get(name) for name in expected} for record in records] != [expected]:
            _fail("the SFTP helper key is not pinned exactly once with its reviewed options")
    elif len(records) > 1:
        _fail("more than one root key record runs the SFTP helper")
