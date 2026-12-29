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
FILES_TAG = "PRAHO_SFTP_FILES"
UNITS_TAG = "PRAHO_SFTP_UNITS"
LISTENER_TAG = "PRAHO_SFTP_LISTENER"
STATE_TAG = "PRAHO_SFTP_STATE"
KEY_TAG = "PRAHO_SFTP_KEY"
LEFTOVER_TAG = "PRAHO_SFTP_LEFTOVER"
LOADED_TAG = "PRAHO_SFTP_LOADED"
# The include exists in its canonical form and equals the applied state, the live sets equal its union, and
# nothing is drifted or half-applied.
REQUIRED_STATE = {
    "include_present": True,
    "include_canonical": True,
    "include_matches": True,
    "sets_match": True,
    "modes": True,
    "drift": False,
    "pending": False,
}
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
# The listener is enabled; praho-sftp-allow starts it only after a clean apply, so a node hardened before its first
# push reports it inactive (LISTENER_STATES). Drift that stopped it fails the allowlist state instead.
UNIT_STATES = {
    "sshd-sftp.service": ["enabled", "active"],
    "praho-sftp-firewall.service": ["enabled", "active"],
    "praho-sftp-check.timer": ["enabled", "active"],
}
LISTENER_STATES = (["enabled", "active"], ["enabled", "inactive"])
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


def _shipped(name: str) -> Path:
    return Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files" / name


@cache
def shipped_digests() -> dict[str, str]:
    return {node: hashlib.sha256(_shipped(name).read_bytes()).hexdigest() for node, name in SHIPPED_FILES.items()}


UNIT_DIR = "/etc/systemd/system/"
LISTENER_UNIT = "sshd-sftp.service"
EXEC_KEYS = ("ExecStartPre", "ExecStart", "ExecReload")


def fact_digest(value: object) -> str:
    """The inspector's digest of a fact a drop-in could fill with anything (praho-node-security-inspect `_sftp_fact`)."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@cache
def listener_commands() -> dict[str, list[str]]:
    """The shipped listener unit's commands, each as `systemctl show` reports it (`path ; argv[] ; ignore_errors`)."""
    lines = _shipped(SHIPPED_FILES[UNIT_DIR + LISTENER_UNIT]).read_text().splitlines()
    return {
        key: [
            f"path={argv.split(maxsplit=1)[0]} ; argv[]={argv} ; ignore_errors=no"
            for argv in (line.split("=", 1)[1] for line in lines if line.startswith(key + "="))
        ]
        for key in EXEC_KEYS
    }


@cache
def loaded_units() -> dict[str, dict[str, object]]:
    """What systemd must run for each shipped unit: its file alone, with no drop-in loaded or on disk and no edit
    awaiting a reload.

    A drop-in changes no file's digest and no unit's state, yet changes what runs. The listener must also keep the
    control-group kill, so a stop for drift ends every session, and run exactly its shipped unit's commands.
    """
    units: dict[str, dict[str, object]] = {
        node.removeprefix(UNIT_DIR): {
            "fragment": fact_digest(node),
            "dropins": fact_digest(""),
            "reload": "no",
            "dropin_files": 0,
        }
        for node in SHIPPED_FILES
        if node.startswith(UNIT_DIR)
    }
    units[LISTENER_UNIT] |= {"kill": "control-group", "exec": fact_digest(listener_commands())}
    return units


def _loaded_differences(loaded: dict[str, Any]) -> list[str]:
    """Each unit systemd runs otherwise than shipped, with the facts that differ."""
    expected = loaded_units()
    differences = []
    for unit in sorted(set(loaded) | set(expected)):
        found, wanted = loaded.get(unit), expected.get(unit)
        if not isinstance(found, dict) or wanted is None:
            differences.append(unit)
        elif found != wanted:
            keys = sorted(key for key in set(found) | set(wanted) if found.get(key) != wanted.get(key))
            differences.append(f"{unit} ({', '.join(keys)})")
    return differences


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


def _single(services: list[str], tag: str) -> Any:
    found = _rows(services, tag)
    if len(found) != 1 or not isinstance(found[0], dict):
        _fail(f"the {tag} fact is missing or repeated")
    return found[0]


def verify_sftp_node(
    services: list[str], policy_version: str, *, required: bool, expected_helper_line: str = ""
) -> None:
    """Digests, unit states, the include and sets against the applied state, the listener's static settings and the
    pinned helper key.

    Preflight (`required=False`) accepts a clean absence (no rows); anything reported is judged in full. Final
    verification also requires the reviewed helper record (`expected_helper_line`) exactly once among root's keys.
    """
    reported = any(line == NODE_TAG or line.startswith(("PRAHO_SFTP_", ERROR_TAG)) for line in services)
    if not has_customer_sftp(policy_version):
        if reported:
            left = [name for row in _rows(services, LEFTOVER_TAG) if isinstance(row, list) for name in row]
            _fail(
                "customer SFTP artefacts on a profile without customer SFTP"
                + (": " + ", ".join(map(str, left)) if left else "")
            )
        return
    if _rows(services, ERROR_TAG):
        _fail("the node could not report its customer SFTP state")
    if not reported:
        if required:
            _fail("the customer SFTP state is missing")
        return
    if services.count(NODE_TAG) != 1:
        _fail("the customer SFTP state is incomplete")
    _verify_static(services)
    _verify_helper_keys(_rows(services, KEY_TAG), expected_helper_line)


def _verify_static(services: list[str]) -> None:
    if _single(services, FILES_TAG) != shipped_digests():
        _fail("an SFTP listener file differs from the shipped one")
    if differences := _loaded_differences(_single(services, LOADED_TAG)):
        _fail("systemd does not run the shipped SFTP units: " + "; ".join(differences))
    units = _single(services, UNITS_TAG)
    listener_units = units.get("sshd-sftp.service") if isinstance(units, dict) else None
    if listener_units in LISTENER_STATES:
        units = {**units, "sshd-sftp.service": UNIT_STATES["sshd-sftp.service"]}
    if units != UNIT_STATES:
        _fail("the SFTP units are not in their reviewed states: " + json.dumps(units, sort_keys=True))
    state = _single(services, STATE_TAG)
    for name, wanted in REQUIRED_STATE.items():
        if state.get(name) is not wanted:
            _fail(f"the SFTP allowlist state is not clean ({name})")
    listener = _single(services, LISTENER_TAG)
    if listener != STATIC_LISTENER:
        differing = sorted(
            key for key in set(listener) | set(STATIC_LISTENER) if listener.get(key) != STATIC_LISTENER.get(key)
        )
        _fail(
            "the SFTP listener's static settings differ from the reviewed ones: "
            + ", ".join(f"{key}={listener.get(key)!r}" for key in differing)
        )


def _verify_helper_keys(records: list[Any], expected_helper_line: str) -> None:
    if not all(isinstance(record, dict) for record in records):
        _fail("malformed SFTP helper key records")
    if any(record.get("fingerprint") == "unparsable" for record in records):
        _fail("a root key record cannot be parsed")
    helpers = [record for record in records if record.get("helper") is True]
    if expected_helper_line:
        from .sftp_keys import fingerprint  # noqa: PLC0415 -- light module, imported only for v4

        options, _, key = expected_helper_line.partition(" ")
        expected = fingerprint(key)
        # The key appears once, as the one helper record, with the reviewed options byte for byte.
        same_key = [record for record in records if record.get("fingerprint") == expected]
        wanted = {
            "fingerprint": expected,
            "helper": True,
            "options_sha256": hashlib.sha256(options.encode()).hexdigest(),
        }
        if same_key != [wanted] or helpers != [wanted]:
            _fail("the SFTP helper key is not pinned exactly once with its reviewed options")
    else:
        if len(helpers) > 1:
            _fail("more than one root key record runs the SFTP helper")
        # The pinned key used for anything else is a conflict the deployment checker refuses too.
        for helper in helpers:
            if sum(record.get("fingerprint") == helper.get("fingerprint") for record in records) != 1:
                _fail("the SFTP helper key is also another root key record")
