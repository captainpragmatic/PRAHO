#!/usr/bin/python3 -I
"""Apply Platform's full customer SFTP allowlist on a node (#787, ADR-0073).

Installed root 0700 at /usr/local/sbin/praho-sftp-allow. Platform reaches it only through one root
authorized_keys record pinned to `restrict,from="<Platform egress>",command="/usr/local/sbin/praho-sftp-allow"`,
and sends one JSON request on stdin. Local root units call it with arguments:

  check [--include]   the minute timer and the listener's start/reload pre-step
  check --table       whether the loaded table is exactly the reviewed one
  boot                the firewall loader, before the listener starts

Two layers are built from the same applied state: the `inet praho_sftp` nftables sets (the union of
every allowed network) and an sshd include of `AllowUsers <user>@<cidr>` lines, one token per line,
so an address one account allowed cannot be used to log in as another. Runtime state lives under
/var/lib/praho/sftp, never /etc. Every change is recorded as a pending transition, with the
accounts whose sessions it may have to end, before anything live changes.

Output for a request: exactly one line `SFTP_ALLOW_RESULT=<base64 JSON>`. Exit 0 means the result is
trustworthy; any other exit means the outcome is uncertain.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

SCHEMA = 1
MAX_REQUEST = 1024 * 1024
MAX_ACCOUNTS = 5000
MAX_NETWORKS = 10
MIN_UID = 1000
MAX_UID = 2**31
USER = re.compile(r"[a-z0-9_][a-z0-9_-]{0,31}")
DOMAIN_ID = re.compile(r"[0-9]{1,30}")
INCLUDE_LINE = re.compile(r"AllowUsers (?P<user>[a-z0-9_][a-z0-9_-]{0,31})@(?P<cidr>[0-9a-f.:]{2,39}/[0-9]{1,3})")
TABLE = "praho_sftp"
SETS = {4: "allowed4", 6: "allowed6"}
UNIT = "sshd-sftp.service"
CGROUP = "0::/system.slice/sshd-sftp.service"
CGROUP_UNIT = "/system.slice/sshd-sftp.service"


def listener_cgroup() -> str:
    """The listener unit's exact cgroup under this node's systemd: `CGROUP` on a host; below the container's own root
    when a container shares the host's cgroup namespace (the lab), whatever cgroup driver made that root.

    The root comes from PID 1, systemd itself, which keeps itself in `<root>/init.scope`; another container's
    identically named unit sits under another root and never matches.
    """
    try:
        own = (PROC / "1" / "cgroup").read_text().strip().splitlines()[0]
    except (OSError, IndexError):
        return CGROUP
    if not own.startswith("0::/"):
        return CGROUP
    root = own[3:].rstrip("/").removesuffix("/init.scope")
    return "0::" + root + CGROUP_UNIT


def in_listener(cgroup: str) -> bool:
    return cgroup == listener_cgroup()


PORT = "2222"
INCLUDE_MODE = 0o600
TEREDO = ipaddress.ip_network("2001::/32")
SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
FIELDS = {
    "apply": {"mode", "schema", "generation", "accounts"},
    "read": {"mode", "schema"},
    "drop-user": {"mode", "schema", "user", "uid"},
    "check": {"mode", "schema"},
}
ACCOUNT_FIELDS = {"domain_id", "user", "uid", "home", "networks"}
NETWORK_FIELDS = {"cidr", "expires_at"}


def _port(value: int) -> dict[str, object]:
    return {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": value}}


def _source(protocol: str, name: str) -> dict[str, object]:
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "saddr"}}, "right": f"@{name}"}}


_SCOPE = {"family": "inet", "table": "praho_sftp"}
# `nft -j -t list table inet praho_sftp` with handles and metainfo dropped: every object, field and rule
# expression, in order. Anything else (another port, verdict, priority, set type or an added rule) is drift.
TABLE_CONTRACT: list[dict[str, object]] = [
    {"table": {"family": "inet", "name": "praho_sftp"}},
    {"set": {**_SCOPE, "name": "allowed4", "type": "ipv4_addr", "flags": ["interval"]}},
    {"set": {**_SCOPE, "name": "allowed6", "type": "ipv6_addr", "flags": ["interval"]}},
    {"chain": {**_SCOPE, "name": "input", "type": "filter", "hook": "input", "prio": -5, "policy": "accept"}},
    {"rule": {**_SCOPE, "chain": "input", "expr": [_port(2222), _source("ip", "allowed4"), {"return": None}]}},
    {"rule": {**_SCOPE, "chain": "input", "expr": [_port(2222), _source("ip6", "allowed6"), {"return": None}]}},
    {"rule": {**_SCOPE, "chain": "input", "expr": [_port(2222), {"reject": {"type": "tcp reset"}}]}},
]


class RefusedError(Exception):
    """A definite refusal: nothing changed."""


class UncertainError(Exception):
    """Something may have changed; the caller must treat the outcome as unknown."""


def _relocatable() -> bool:
    # Tests relocate paths and commands; the root helper never honours that.
    return os.geteuid() != 0


ROOT = (
    Path(os.environ["PRAHO_SFTP_TEST_ROOT"]) if _relocatable() and "PRAHO_SFTP_TEST_ROOT" in os.environ else Path("/")
)
BIN = os.environ.get("PRAHO_SFTP_TEST_BIN", "") if _relocatable() else ""


def path(absolute: str) -> Path:
    return ROOT / absolute.lstrip("/")


STATE = path("/var/lib/praho/sftp")
INCLUDE = STATE / "allow-users.conf"
APPLIED = STATE / "applied.json"
PENDING = STATE / "pending.json"
DRIFT = STATE / "drift"
POLICY = path("/etc/praho-sftp/policy.json")
SSHD_CONFIG = path("/etc/ssh/sshd_config_sftp")
TABLE_FILE = path("/usr/local/lib/praho/sftp/table.nft")
DOMAINS = path("/etc/webmin/virtual-server/domains")
HOME = path("/home")
HOME_MODE = 0o711
PROC = path("/proc")
LOCK = path("/run/praho/sftp-allow.lock")


def command(name: str) -> str:
    return (
        str(Path(BIN) / name)
        if BIN
        else {"nft": "/usr/sbin/nft", "sshd": "/usr/sbin/sshd"}.get(name, f"/usr/bin/{name}")
    )


def run(argv: list[str], *, stdin: str = "", timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- fixed argv, validated values, no shell
        argv,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
    )


# ---- strict input --------------------------------------------------------------------------------


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RefusedError("duplicate_key")
        result[key] = value
    return result


def decode(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > MAX_REQUEST:
        raise RefusedError("request_size")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise RefusedError("request_malformed") from error
    if not isinstance(value, dict) or value.get("mode") not in FIELDS or set(value) != FIELDS[value["mode"]]:
        raise RefusedError("request_fields")
    if type(value["schema"]) is not int or value["schema"] != SCHEMA:
        raise RefusedError("request_schema")
    return value


def _constant(_: str) -> None:
    raise RefusedError("request_malformed")


def _integer(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise RefusedError("request_bounds")
    return value


def _string(value: object, pattern: re.Pattern[str]) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise RefusedError("request_bounds")
    return value


# ---- policy, identity and networks ---------------------------------------------------------------


def policy() -> dict[str, bool]:
    """The playbook's policy. One that cannot be read is not a disabled listener: it is uncertain."""
    try:
        raw = json.loads(POLICY.read_text(), object_pairs_hook=_pairs)
    except (OSError, ValueError, RecursionError, RefusedError) as error:
        raise UncertainError("policy_unreadable") from error
    if (
        not isinstance(raw, dict)
        or set(raw) != {"allow_private", "listener"}
        or any(type(value) is not bool for value in raw.values())
    ):
        raise UncertainError("policy_shape")
    return {"allow_private": raw["allow_private"], "listener": raw["listener"]}


def network_refusal(text: object, *, allow_private: bool) -> str | None:  # noqa: PLR0911 -- one named reason per class
    """The canonical form only; refused classes are named explicitly (is_global is True for multicast)."""
    if type(text) is not str:
        return "network_type"
    if "%" in text or len(text) > 43:  # noqa: PLR2004 -- a scope id is outside the include grammar; 43 is the longest
        return "network_malformed"
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        return "network_malformed"
    if network.with_prefixlen != text:
        return "network_not_canonical"
    low, high = (24, 32) if network.version == 4 else (48, 128)  # noqa: PLR2004 -- the published limits
    if not low <= network.prefixlen <= high:
        return "network_width"
    if (
        network.is_multicast
        or network.is_reserved
        or network.is_unspecified
        or network.is_link_local
        or network.is_loopback
    ):
        return "network_class"
    if isinstance(network, ipaddress.IPv6Network) and (
        network.network_address.ipv4_mapped is not None
        or network.subnet_of(TEREDO)
        or network.subnet_of(SIX_TO_FOUR)
        or network.is_site_local
    ):
        return "network_class"
    if not allow_private and (network.is_private or not network.is_global):
        return "network_private"
    return None


def domain_fields(domain_id: str) -> dict[str, str]:
    file = DOMAINS / domain_id
    if file.is_symlink() or not file.is_file():
        raise RefusedError("identity_missing")
    fields: dict[str, str] = {}
    for line in file.read_text(errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key] = value
    return fields


def identity_refusal(account: dict[str, Any]) -> str | None:
    """An exact top-level Virtualmin owner, matched against both Virtualmin and NSS."""
    user, uid, home = account["user"], account["uid"], account["home"]
    if user == "root" or user.startswith("praho-") or uid < MIN_UID or home != f"/home/{user}":
        return "identity_reserved"
    try:
        fields = domain_fields(account["domain_id"])
    except RefusedError as refusal:
        return str(refusal)
    if (
        fields.get("id") != account["domain_id"]
        or fields.get("user") != user
        or fields.get("home") != home
        or fields.get("unix") != "1"
        or fields.get("parent")
        or fields.get("alias")
    ):
        return "identity_changed"
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return "identity_missing"
    if entry.pw_uid != uid or entry.pw_dir != home:
        return "identity_changed"
    return None


def _account_networks(
    networks: list[object], *, allow_private: bool, now: float
) -> tuple[list[dict[str, Any]], str | None]:
    """All of an account's networks, or the first reason to reject the whole list."""
    kept: list[dict[str, Any]] = []
    cidrs: set[str] = set()
    for network in networks:
        if type(network) is not dict or set(network) != NETWORK_FIELDS:
            return [], "network_fields"
        if type(network["expires_at"]) is not int or network["expires_at"] < 0:
            return [], "network_expiry"
        if reason := network_refusal(network["cidr"], allow_private=allow_private):
            return [], reason
        if network["cidr"] in cidrs:
            return [], "network_duplicate"
        cidrs.add(network["cidr"])
        if network["expires_at"] > now:
            kept.append({"cidr": network["cidr"], "expires_at": network["expires_at"]})
    return kept, None


def accept(request: dict[str, Any], *, allow_private: bool, now: float) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Validate every account; a bad member rejects that account's whole list and nobody else's."""
    accounts = request["accounts"]
    if type(accounts) is not list or len(accounts) > MAX_ACCOUNTS:
        raise RefusedError("request_bounds")
    accepted: dict[str, Any] = {}
    omitted: list[dict[str, str]] = []
    seen: set[str] = set()
    for account in accounts:
        if type(account) is not dict or set(account) != ACCOUNT_FIELDS:
            raise RefusedError("request_fields")
        user = _string(account["user"], USER)
        _string(account["domain_id"], DOMAIN_ID)
        _integer(account["uid"], 0, MAX_UID)
        if type(account["home"]) is not str or len(account["home"]) > 64:  # noqa: PLR2004 -- /home/ plus a username
            raise RefusedError("request_bounds")
        if user in seen:
            raise RefusedError("request_duplicate_user")
        seen.add(user)
        networks = account["networks"]
        if type(networks) is not list:
            raise RefusedError("request_fields")
        if reason := identity_refusal(account):
            omitted.append({"user": user, "reason": reason})
            continue
        if len(networks) > MAX_NETWORKS:
            omitted.append({"user": user, "reason": "network_count"})
            continue
        kept, reason = _account_networks(networks, allow_private=allow_private, now=now)
        if reason:
            omitted.append({"user": user, "reason": reason})
            continue
        accepted[user] = {
            "domain_id": account["domain_id"],
            "uid": account["uid"],
            "home": account["home"],
            "networks": sorted(kept, key=lambda item: item["cidr"]),
        }
    return accepted, omitted


# ---- state ---------------------------------------------------------------------------------------


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def write_atomic(target: Path, content: str, mode: int = 0o600) -> None:
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    replaced = False
    try:
        with os.fdopen(descriptor, "w") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, target)
        replaced = True
    finally:
        if not replaced:  # whatever stopped the write, even an interrupt, leaves no partial file behind
            Path(temporary).unlink(missing_ok=True)
    directory = os.open(target.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def load(file: Path) -> dict[str, Any] | None:
    try:
        return json.loads(file.read_text(), object_pairs_hook=_pairs)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RefusedError) as error:
        raise UncertainError(f"state_unreadable:{file.name}") from error


EMPTY = {"generation": 0, "digest": "", "accounts": {}, "cleanup": "done", "cleanup_users": {}}


def applied_state() -> dict[str, Any]:
    return load(APPLIED) or dict(EMPTY)


@contextmanager
def locked() -> Iterator[None]:
    LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with LOCK.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


# ---- the two live layers -------------------------------------------------------------------------


def include_text(accounts: dict[str, Any]) -> str:
    lines = [
        f"AllowUsers {user}@{network['cidr']}" for user in sorted(accounts) for network in accounts[user]["networks"]
    ]
    return "".join(line + "\n" for line in lines)


def union(accounts: dict[str, Any]) -> dict[int, list[str]]:
    networks = [ipaddress.ip_network(network["cidr"]) for entry in accounts.values() for network in entry["networks"]]
    return {
        version: [str(item) for item in ipaddress.collapse_addresses(n for n in networks if n.version == version)]
        for version in (4, 6)
    }


def nft_script(accounts: dict[str, Any]) -> str:
    merged = union(accounts)
    lines = []
    for version, name in SETS.items():
        lines.append(f"flush set inet {TABLE} {name}")
        if merged[version]:
            lines.append(f"add element inet {TABLE} {name} {{ {', '.join(merged[version])} }}")
    return "\n".join(lines) + "\n"


def live_union() -> dict[int, list[str]]:
    found: dict[int, list[str]] = {}
    for version, name in SETS.items():
        result = run([command("nft"), "-j", "list", "set", "inet", TABLE, name])
        if result.returncode:
            raise UncertainError("table_missing")
        members: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in json.loads(result.stdout).get("nftables", []):
            for element in entry.get("set", {}).get("elem", []):
                members.extend(_element_networks(element))
        found[version] = [str(item) for item in ipaddress.collapse_addresses(members)]
    return found


def _element_networks(element: object) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """One set element as networks: an address, a prefix, or a range the kernel merged; anything else is drift."""
    try:
        if isinstance(element, str):
            return [ipaddress.ip_network(element)]
        if isinstance(element, dict) and set(element) == {"prefix"} and set(element["prefix"]) == {"addr", "len"}:
            return [ipaddress.ip_network(f"{element['prefix']['addr']}/{element['prefix']['len']}")]
        if isinstance(element, dict) and set(element) == {"range"} and len(element["range"]) == 2:  # noqa: PLR2004 -- first and last address
            first, last = (ipaddress.ip_address(item) for item in element["range"])
            return list(ipaddress.summarize_address_range(first, last))
    except (TypeError, ValueError) as error:
        raise UncertainError("set_element_shape") from error
    raise UncertainError("set_element_shape")


def include_refusal(text: str) -> str | None:
    """Every line must be exactly the canonical generated form."""
    for line in text.splitlines():
        match = INCLUDE_LINE.fullmatch(line)
        if match is None:
            return "include_line"
        try:
            if ipaddress.ip_network(match["cidr"], strict=True).with_prefixlen != match["cidr"]:
                return "include_line"
        except ValueError:
            return "include_line"
    return None


def apply_live(accounts: dict[str, Any], listener: bool, *, may_start: bool = True, validate: bool = True) -> str:
    """Write both layers, check the sshd include first, and bring the listener to its intended state.

    Without `may_start` (the minute check) a running listener is reloaded but a stopped one stays stopped:
    only a Platform push clears recorded drift and starts it.
    """
    text = include_text(accounts)
    staged = INCLUDE.with_name(INCLUDE.name + ".new")
    write_atomic(staged, text)
    if validate and SSHD_CONFIG.is_file():
        config = SSHD_CONFIG.read_text().replace(str(Path("/var/lib/praho/sftp/allow-users.conf")), str(staged))
        candidate = STATE / ".sshd_config_check"
        write_atomic(candidate, config)
        if run([command("sshd"), "-t", "-f", str(candidate)]).returncode:
            raise RefusedError("sshd_config_invalid")
    if run([command("nft"), "-f", "-"], stdin=nft_script(accounts)).returncode:
        raise UncertainError("nft_apply_failed")
    os.replace(staged, INCLUDE)
    if not listener:
        return "disabled"
    # The allowlist is published either way; the listener runs only while the chroot and the table hold.
    if reasons := [reason for reason in (home_refusal(accounts), table_refusal()) if reason]:
        hold_listener(reasons)
        return "drift"
    active = run([command("systemctl"), "is-active", "--quiet", UNIT]).returncode == 0
    if not may_start and not active:
        if not listener_stopped():
            raise UncertainError("listener_state_unknown")  # not confirmed down: it may need this reload
        return "stopped"
    DRIFT.unlink(missing_ok=True)
    if not active:
        run([command("systemctl"), "reset-failed", UNIT])  # an earlier refused start must not hold the start limit
    if run([command("systemctl"), "reload" if active else "start", UNIT]).returncode:
        raise UncertainError("listener_not_started")
    # A reload re-executes sshd, which closes and reopens its socket: give it a few seconds to come back.
    for _ in range(25):
        listening = run([command("ss"), "-Htln", "sport", "=", f":{PORT}"])
        if listening.returncode == 0 and listening.stdout.strip():
            return "active"
        time.sleep(0.2)
    raise UncertainError("listener_not_listening")


def listener_stopped() -> bool:
    """Only systemd's own answer that the unit is down counts; a failed or odd query is not a stop."""
    shown = run([command("systemctl"), "show", "--property=ActiveState", "--value", UNIT])
    return shown.returncode == 0 and shown.stdout.strip() in {"inactive", "failed"}


def hold_listener(reasons: list[str]) -> None:
    """Stop the listener, then record why; a stop that is not confirmed, or a record not kept, is uncertain.

    The stop comes first so that a full or read-only state filesystem cannot keep the listener running.
    """
    try:
        run([command("systemctl"), "stop", UNIT])
        stopped = listener_stopped()
    except (OSError, subprocess.SubprocessError):
        stopped = False  # a hung or missing systemctl is no stop; the drift is still recorded below
    try:
        write_atomic(DRIFT, ",".join(reasons) + "\n")
    except OSError as error:
        raise UncertainError("drift_not_recorded") from error
    if not stopped:
        raise UncertainError("listener_not_stopped")


def verify_live(accounts: dict[str, Any]) -> None:
    if live_union() != union(accounts):
        raise UncertainError("readback_union")
    if INCLUDE.read_text() != include_text(accounts):
        raise UncertainError("readback_include")


# ---- sessions ------------------------------------------------------------------------------------


def _processes() -> dict[int, tuple[int, int, str]]:
    """pid -> (parent pid, real uid, cgroup), for every process this root helper can read."""
    found: dict[int, tuple[int, int, str]] = {}
    for entry in PROC.iterdir() if PROC.is_dir() else []:
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text()
            cgroup = (entry / "cgroup").read_text().strip()
        except OSError:
            continue
        parent = re.search(r"^PPid:\s+(\d+)", status, re.MULTILINE)
        uid = re.search(r"^Uid:\s+(\d+)", status, re.MULTILINE)
        if parent and uid:
            found[int(entry.name)] = (int(parent[1]), int(uid[1]), cgroup)
    return found


def _main_pid(processes: dict[int, tuple[int, int, str]]) -> int:
    """The listener daemon as systemd knows it (0 when stopped); a pid that is not in its cgroup is uncertain."""
    shown = run([command("systemctl"), "show", "--property=MainPID", "--value", UNIT])
    value = shown.stdout.strip()
    if shown.returncode or not value.isdigit():
        raise UncertainError("listener_pid_unknown")
    main = int(value)
    if main and not in_listener(processes.get(main, (0, 0, ""))[2]):
        raise UncertainError("listener_pid_mismatch")
    return main


def connections() -> dict[int, set[int]]:
    """Each connection in the listener's cgroup and the uids of its subtree.

    A connection is a child of the daemon, or any process of the cgroup whose parent is outside it: a
    session orphaned by a crashed daemon or an interrupted cleanup is still a session.
    """
    processes = _processes()
    main = _main_pid(processes)
    children: dict[int, list[int]] = {}
    roots: list[int] = []
    for pid, (parent, _, cgroup) in processes.items():
        if not in_listener(cgroup) or pid == main:
            continue
        children.setdefault(parent, []).append(pid)
        if parent == main or not in_listener(processes.get(parent, (0, 0, ""))[2]):
            roots.append(pid)
    result: dict[int, set[int]] = {}
    for connection in roots:
        uids, stack = set(), [connection]
        while stack:
            pid = stack.pop()
            uids.add(processes[pid][1])
            stack.extend(children.get(pid, []))
        result[connection] = uids
    return result


def _subtree(connection: int) -> list[int]:
    processes = _processes()
    order, stack = [], [connection]
    while stack:
        pid = stack.pop()
        if pid in processes and in_listener(processes[pid][2]):
            order.append(pid)
            stack.extend(child for child, (parent, _, _) in processes.items() if parent == pid)
    return order


def end_connections(*, uids: set[int], preauth: bool) -> None:
    """Kill only listener connections: those holding one of `uids`, and with `preauth` every unauthenticated one."""
    for connection, held in connections().items():
        if held & uids or (preauth and not any(uid >= MIN_UID for uid in held)):
            for pid in _subtree(connection):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    continue


def surviving(uids: set[int]) -> bool:
    return any(held & uids for held in connections().values())


def cleanup(state: dict[str, Any], *, preauth: bool) -> None:
    """Finish a recorded cleanup: nothing of the listed accounts may outlive it."""
    uids = _uids(state)
    if state.get("cleanup") != "pending":
        return
    for _ in range(5):
        end_connections(uids=uids, preauth=preauth)
        if not surviving(uids):
            state["cleanup"] = "done"
            write_atomic(APPLIED, canonical(state))
            return
        time.sleep(0.2)
    raise UncertainError("session_survived")


def _uids(state: dict[str, Any]) -> set[int]:
    """Every uid a recorded cleanup covers; an earlier record kept one uid per user."""
    found: set[int] = set()
    for uids in state.get("cleanup_users", {}).values():
        found.update(uids if isinstance(uids, list) else [uids])
    return {int(uid) for uid in found}


def grants(accounts: dict[str, Any]) -> dict[str, set[str]]:
    return {user: {network["cidr"] for network in entry["networks"]} for user, entry in accounts.items()}


def _identities(user: str, *entries: dict[str, Any] | None) -> list[int]:
    """Every uid that may hold this username's sessions: the recorded ones and whoever NSS names now.

    AllowUsers matches the name, so a recreated account under the same name could log in on the old grants.
    """
    uids = {entry["uid"] for entry in entries if entry is not None}
    with suppress(KeyError):
        uids.add(pwd.getpwnam(user).pw_uid)
    return sorted(uid for uid in uids if uid >= MIN_UID)


def recover(listener: bool, *, may_start: bool = True) -> None:
    """An unpromoted transition is undone before anything else: the applied state back, its sessions ended."""
    pending = load(PENDING)
    current = applied_state()
    if pending is not None:
        apply_live(current["accounts"], listener, may_start=may_start)
        exposed = _uids(pending)
        end_connections(uids=exposed, preauth=True)
        if surviving(exposed):
            raise UncertainError("session_survived")
        PENDING.unlink()
    cleanup(current, preauth=True)


def transition(  # noqa: PLR0913 -- one transition record
    new_accounts: dict[str, Any],
    *,
    generation: int,
    request_digest: str,
    listener: bool,
    reason: str,
    omitted: list[dict[str, str]],
    may_start: bool = True,
) -> dict[str, Any]:
    """Record, publish, verify, promote, then end the sessions the change takes away.

    An account changes when its grants or its uid change; a uid change takes everything from the old
    identity, so it is cleaned up like a removal.
    """
    current = applied_state()
    before, after = current["accounts"], new_accounts
    old, new = grants(before), grants(after)
    changed, shrunk = {}, {}
    for user in sorted(set(old) | set(new)):
        replaced = user in before and user in after and before[user]["uid"] != after[user]["uid"]
        if old.get(user, set()) == new.get(user, set()) and not replaced:
            continue
        identities = _identities(user, before.get(user), after.get(user))
        changed[user] = identities
        if replaced or not new.get(user, set()) >= old.get(user, set()):
            shrunk[user] = identities
    write_atomic(PENDING, canonical({"generation": generation, "cleanup_users": changed}))
    state_listener = apply_live(new_accounts, listener, may_start=may_start)
    verify_live(new_accounts)
    state = {
        "generation": generation,
        "digest": request_digest,
        "accounts": new_accounts,
        "omitted": omitted,
        "cleanup": "pending" if shrunk else "done",
        "cleanup_users": shrunk,
        "reason": reason,
    }
    write_atomic(APPLIED, canonical(state))
    PENDING.unlink(missing_ok=True)
    cleanup(state, preauth=bool(shrunk))
    state["listener"] = state_listener
    return state


# ---- modes ---------------------------------------------------------------------------------------


def receipt(state: dict[str, Any], **extra: object) -> dict[str, Any]:
    return {
        "status": "ok",
        "generation": state["generation"],
        "applied_generation": state["generation"],
        "digest": state["digest"],
        "users": {
            user: [network["cidr"] for network in entry["networks"]]
            for user, entry in sorted(state["accounts"].items())
        },
        "cleanup": state.get("cleanup", "done"),
        **extra,
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    generation = _integer(request["generation"], 1, 2**62)
    settings = policy()
    recover(settings["listener"])
    current = applied_state()
    request_digest = digest({"generation": generation, "accounts": request["accounts"]})
    if generation < current["generation"]:
        return {"status": "stale_generation", "applied_generation": current["generation"]}
    if generation == current["generation"]:
        if request_digest != current["digest"]:
            return {"status": "generation_conflict", "applied_generation": current["generation"]}
        # A lost reply is retried with the same payload: it gets the original report back.
        return receipt(current, omitted=current.get("omitted", []), listener=listener_state(settings["listener"]))
    accounts, omitted = accept(request, allow_private=settings["allow_private"], now=time.time())
    state = transition(
        accounts,
        generation=generation,
        request_digest=request_digest,
        listener=settings["listener"],
        reason="push",
        omitted=omitted,
    )
    return receipt(state, omitted=omitted, listener=state["listener"])


def listener_state(enabled: bool) -> str:
    if not enabled:
        return "disabled"
    return "active" if run([command("systemctl"), "is-active", "--quiet", UNIT]).returncode == 0 else "stopped"


def read() -> dict[str, Any]:
    state = applied_state()
    live = live_union()
    return {
        **receipt(state),
        "live_union": {str(version): members for version, members in live.items()},
        # The migration barrier's question: do the loaded sets hold exactly what the applied users grant?
        "union_matches": live == union(state["accounts"]),
        "include_digest": hashlib.sha256(INCLUDE.read_bytes() if INCLUDE.exists() else b"").hexdigest(),
        "listener": listener_state(policy()["listener"]),
    }


def drop_user(request: dict[str, Any]) -> dict[str, Any]:
    user = _string(request["user"], USER)
    uid = _integer(request["uid"], MIN_UID, MAX_UID)
    recorded = applied_state()["accounts"].get(user, {}).get("uid")
    try:
        known = pwd.getpwnam(user).pw_uid
    except KeyError:
        known = None
    if uid not in {known, recorded}:
        raise RefusedError("drop_identity")
    end_connections(uids={uid}, preauth=True)
    if surviving({uid}):
        raise UncertainError("session_survived")
    return {"status": "ok", "user": user, "dropped": True}


def owner_of(path: Path) -> int:
    return path.lstat().st_uid


def _home_root_open() -> bool:
    """/home itself must be root's own directory (never a link), 0711 as the tenant baseline sets it."""
    try:
        root = HOME.lstat()
    except OSError:
        return True
    return (
        not stat.S_ISDIR(root.st_mode)
        or stat.S_IMODE(root.st_mode) != HOME_MODE
        or (root.st_uid, root.st_gid) != (os.geteuid(), os.getegid())
    )


def home_refusal(accounts: dict[str, Any]) -> str | None:
    """The shared /home chroot holds only because no home is open to other tenants.

    A customer chrooted at /home enters its own home but cannot list the others' names (_home_root_open). A
    root-owned service home (the CrowdSec gateway's, whose integrity contract requires root:root parents) may be
    traversable by others, never listable or writable: its principal still has to reach its keys.
    """
    if _home_root_open():
        return "home_root"
    for entry in HOME.iterdir():
        if entry.is_symlink():
            return f"home_symlink:{entry.name}"
        status = entry.lstat()
        others = status.st_mode & stat.S_IRWXO
        if others and not (status.st_uid == 0 and others == stat.S_IXOTH):
            return f"home_mode:{entry.name}"
    for user, account in accounts.items():
        try:
            owner = owner_of(HOME / user)
        except OSError:
            return f"home_missing:{user}"
        if owner != account["uid"]:
            return f"home_owner:{user}"
    return None


KIND_ORDER = {"table": 0, "set": 1, "chain": 2, "rule": 3}


def table_projection(entries: list[object]) -> list[object]:
    """The listing without what changes on every load or between nft releases: handles, the version banner, and
    the order of object kinds (1.1 lists the chain before the sets). Rules keep their order; it is the policy."""
    return sorted(_projected_entries(entries), key=_kind_rank)  # stable: rules keep their order


def _kind_rank(entry: object) -> int:
    return KIND_ORDER.get(next(iter(entry)), len(KIND_ORDER)) if isinstance(entry, dict) and entry else len(KIND_ORDER)


def _projected_entries(entries: list[object]) -> list[object]:
    projected: list[object] = []
    for entry in entries:
        if not isinstance(entry, dict) or len(entry) != 1:
            return [entry]
        ((kind, body),) = entry.items()
        if kind == "metainfo":
            continue
        projected.append(
            {kind: {key: value for key, value in body.items() if key != "handle"}} if isinstance(body, dict) else entry
        )
    return projected


def table_refusal() -> str | None:
    result = run([command("nft"), "-j", "-t", "list", "table", "inet", TABLE])
    if result.returncode:
        return "table_missing"
    try:
        entries = json.loads(result.stdout)["nftables"]
    except (ValueError, KeyError, TypeError):
        return "table_unreadable"
    if not isinstance(entries, list) or table_projection(entries) != TABLE_CONTRACT:
        return "table_shape"
    return None


def include_check() -> int:
    """The listener's start and reload pre-step. Lock-free and read-only: apply runs it while holding the lock,
    and the include it reads is only ever replaced whole by a rename."""
    reason = None
    if DRIFT.exists():
        reason = "drift_recorded"
    elif (
        not INCLUDE.is_file()
        or stat.S_IMODE(INCLUDE.stat().st_mode) != INCLUDE_MODE
        or INCLUDE.stat().st_uid != os.geteuid()
    ):
        reason = "include_missing"
    else:
        reason = include_refusal(INCLUDE.read_text())
    if reason:
        print(f"praho-sftp-allow: {reason}", file=sys.stderr)
        return 1
    return 0


def _local_review() -> list[str]:
    """Undo, revoke and compare; the reasons the listener must stop, if any."""
    settings = policy()
    recover(settings["listener"], may_start=False)
    current = applied_state()
    now = time.time()
    kept: dict[str, Any] = {}
    for user, account in current["accounts"].items():
        if identity_refusal({**account, "user": user}):
            continue  # a changed or vanished owner loses its access here, without waiting for Platform
        networks = [network for network in account["networks"] if network["expires_at"] > now]
        kept[user] = {**account, "networks": networks}
    if kept != current["accounts"]:
        transition(
            kept,
            generation=current["generation"],
            request_digest=current["digest"],
            listener=settings["listener"],
            reason="local_revoke",
            omitted=current.get("omitted", []),
            may_start=False,
        )
    reasons = [
        reason
        for reason in (
            table_refusal(),
            include_refusal(INCLUDE.read_text()) if INCLUDE.is_file() else "include_missing",
            home_refusal(kept),
            None if settings["listener"] or listener_stopped() else "listener_not_enabled",
        )
        if reason
    ]
    if not reasons:
        verify_live(kept)
    return reasons


def check() -> int:
    """The minute check: identities, expiry, homes, both layers. It never repairs; anything it cannot
    finish or confirm stops the listener, whatever the policy file says."""
    try:
        reasons = _local_review()
    except (RefusedError, UncertainError, OSError, subprocess.SubprocessError, ValueError) as error:
        reasons = [f"check_failed:{error}"]
    if not reasons:
        return 0
    print("praho-sftp-allow: drift " + ",".join(reasons), file=sys.stderr)
    try:
        hold_listener(reasons)
    except (UncertainError, OSError, subprocess.SubprocessError) as error:
        print(f"praho-sftp-allow: listener stop unconfirmed {error}", file=sys.stderr)
        return 75
    return 1


def _unexpired(accounts: dict[str, Any], now: float) -> dict[str, Any]:
    return {
        user: {**entry, "networks": [n for n in entry["networks"] if n["expires_at"] > now]}
        for user, entry in accounts.items()
    }


def _owed(*records: dict[str, Any]) -> dict[str, list[int]]:
    """Cleanup records merged: every uid any of them owes, per user (an earlier record kept one uid per user)."""
    merged: dict[str, set[int]] = {}
    for record in records:
        for user, uids in record.items():
            merged.setdefault(user, set()).update(int(uid) for uid in (uids if isinstance(uids, list) else [uids]))
    return {user: sorted(uids) for user, uids in sorted(merged.items())}


def _confirmed_stopped() -> bool:
    try:
        return listener_stopped()
    except (OSError, subprocess.SubprocessError):
        return False  # an unanswered query is no stop


def boot() -> int:
    """Load the table, then the last applied sets with expired networks gone, and end what that took away.

    At boot the listener has not started, and a restart of this unit restarts the listener too (Requires=). Run under
    a listener systemd does not confirm stopped, boot never assumes no session exists:

    - one snapshot is recorded before anything is published or can fail: the applied list without expired networks,
      and every cleanup owed (a pending cleanup's users, an unpromoted transition's, the expired networks' owners);
    - if that took anything away, the running sshd may still serve the wider list, so boot stops it (confirmed) and
      records drift, as the minute check does; only a Platform push starts it again;
    - then the owed sessions are ended. A cleanup it cannot finish stays recorded and the unit fails.
    """
    if TABLE_FILE.is_file() and run([command("nft"), "-f", str(TABLE_FILE)]).returncode:
        print("praho-sftp-allow: table_load_failed", file=sys.stderr)
        return 1
    try:
        with locked():
            pending = load(PENDING)
            current = applied_state()
            published = _unexpired(current["accounts"], time.time())
            expired = {
                user: _identities(user, current["accounts"][user])
                for user in published
                if published[user] != current["accounts"][user]
            }
            users = _owed(
                current.get("cleanup_users", {}) if current.get("cleanup") == "pending" else {},
                (pending or {}).get("cleanup_users", {}),
                expired,
            )
            state = {
                **current,
                "accounts": published,
                "cleanup": "pending" if users else "done",
                "cleanup_users": users,
            }
            if state != current:
                write_atomic(APPLIED, canonical(state))
            # Its configuration is the unit's own start check, not the table's: a drifted one must not block the table.
            apply_live(published, listener=False, validate=False)
            PENDING.unlink(missing_ok=True)  # its sets are undone and its users recorded above
            if (pending is not None or expired) and not _confirmed_stopped():
                hold_listener(["boot_took_access_away"])
            cleanup(state, preauth=True)
    except (RefusedError, UncertainError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"praho-sftp-allow: boot {error}", file=sys.stderr)
        return 1
    return 0


def emit(result: dict[str, Any]) -> None:
    print("SFTP_ALLOW_RESULT=" + base64.b64encode(canonical(result).encode()).decode())


def table_check() -> int:
    """The play's own check: the loaded table is the reviewed one and holds the applied lists. Read-only."""
    with locked():
        reason = table_refusal()
        if reason is None:
            now = time.time()
            current = applied_state()
            expected = {
                user: {**entry, "networks": [n for n in entry["networks"] if n["expires_at"] > now]}
                for user, entry in current["accounts"].items()
            }
            try:
                reason = None if live_union() == union(expected) else "set_members"
            except UncertainError as error:
                reason = str(error)
    if reason:
        print(f"praho-sftp-allow: {reason}", file=sys.stderr)
        return 1
    return 0


def locked_check() -> int:
    with locked():
        return check()


LOCAL_COMMANDS = {
    ("check", "--include"): include_check,
    ("check", "--table"): table_check,
    ("check",): locked_check,
    ("boot",): boot,
}


def main(argv: list[str]) -> int:
    if local := LOCAL_COMMANDS.get(tuple(argv[1:])):
        return local()
    if len(argv) != 1:
        print("praho-sftp-allow: unexpected arguments", file=sys.stderr)
        return 64
    try:
        request = decode(sys.stdin.buffer.read(MAX_REQUEST + 1))
        with locked():
            if request["mode"] == "apply":
                emit(apply(request))
            elif request["mode"] == "read":
                emit(read())
            elif request["mode"] == "drop-user":
                emit(drop_user(request))
            else:
                outcome = check()
                if outcome == 75:  # noqa: PLR2004 -- the uncertain exit
                    raise UncertainError("listener_stop_unconfirmed")
                emit({"status": "ok" if outcome == 0 else "drift"})
    except RefusedError as refusal:
        emit({"status": "refused", "reason": str(refusal)})
    except (UncertainError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"praho-sftp-allow: uncertain {type(error).__name__}: {error}", file=sys.stderr)
        return 75
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
