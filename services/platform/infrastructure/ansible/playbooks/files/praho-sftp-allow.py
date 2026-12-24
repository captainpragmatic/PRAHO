#!/usr/bin/python3 -I
"""Apply Platform's full customer SFTP allowlist on a node (#787, ADR-0073).

Installed root 0700 at /usr/local/sbin/praho-sftp-allow. Platform reaches it only through one root
authorized_keys record pinned to `restrict,from="<Platform egress>",command="/usr/local/sbin/praho-sftp-allow"`,
and sends one JSON request on stdin. Local root units call it with arguments:

  check [--include]   the minute timer and the listener's start/reload pre-step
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
from contextlib import contextmanager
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
    try:
        raw = json.loads(POLICY.read_text(), object_pairs_hook=_pairs)
    except (OSError, ValueError, RefusedError):
        return {"allow_private": False, "listener": False}
    return {key: raw.get(key) is True for key in ("allow_private", "listener")}


def network_refusal(text: object, *, allow_private: bool) -> str | None:  # noqa: PLR0911 -- one named reason per class
    """The canonical form only; refused classes are named explicitly (is_global is True for multicast)."""
    if type(text) is not str:
        return "network_type"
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
    try:
        with os.fdopen(descriptor, "w") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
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
                if isinstance(element, dict) and "prefix" in element:
                    prefix = element["prefix"]
                    members.append(ipaddress.ip_network(f"{prefix['addr']}/{prefix['len']}"))
                elif isinstance(element, str):
                    members.append(ipaddress.ip_network(element))
        found[version] = [str(item) for item in ipaddress.collapse_addresses(members)]
    return found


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


def apply_live(accounts: dict[str, Any], listener: bool) -> str:
    """Write both layers, check the sshd include first, and bring the listener to its intended state."""
    text = include_text(accounts)
    staged = INCLUDE.with_name(INCLUDE.name + ".new")
    write_atomic(staged, text)
    if SSHD_CONFIG.is_file():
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
    active = run([command("systemctl"), "is-active", "--quiet", UNIT]).returncode == 0
    DRIFT.unlink(missing_ok=True)
    if run([command("systemctl"), "reload" if active else "start", UNIT]).returncode:
        raise UncertainError("listener_not_started")
    listening = run([command("ss"), "-Htln", "sport", "=", f":{PORT}"])
    if listening.returncode or not listening.stdout.strip():
        raise UncertainError("listener_not_listening")
    return "active"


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


def _main_pid(processes: dict[int, tuple[int, int, str]]) -> int | None:
    """The listener's daemon: the one process of its cgroup whose parent is outside it."""
    roots = [
        pid
        for pid, (parent, _, cgroup) in processes.items()
        if cgroup == CGROUP and processes.get(parent, (0, 0, ""))[2] != CGROUP
    ]
    return roots[0] if len(roots) == 1 else None


def connections() -> dict[int, set[int]]:
    """Each connection (a direct child of the listener, in its cgroup) and the uids of its subtree."""
    processes = _processes()
    main = _main_pid(processes)
    if main is None:
        return {}
    children: dict[int, list[int]] = {}
    for pid, (parent, _, cgroup) in processes.items():
        if cgroup == CGROUP:
            children.setdefault(parent, []).append(pid)
    result: dict[int, set[int]] = {}
    for connection in children.get(main, []):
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
        if pid in processes and processes[pid][2] == CGROUP:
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
    uids = {int(uid) for uid in state.get("cleanup_users", {}).values()}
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


def grants(accounts: dict[str, Any]) -> dict[str, set[str]]:
    return {user: {network["cidr"] for network in entry["networks"]} for user, entry in accounts.items()}


def recover(listener: bool) -> None:
    """An unpromoted transition is undone before anything else: the applied state back, its sessions ended."""
    pending = load(PENDING)
    current = applied_state()
    if pending is not None:
        apply_live(current["accounts"], listener)
        exposed = {int(uid) for uid in pending.get("cleanup_users", {}).values()}
        end_connections(uids=exposed, preauth=True)
        if surviving(exposed):
            raise UncertainError("session_survived")
        PENDING.unlink()
    cleanup(current, preauth=True)


def transition(
    new_accounts: dict[str, Any], *, generation: int, request_digest: str, listener: bool, reason: str
) -> dict[str, Any]:
    """Record, publish, verify, promote, then end the sessions the change takes away."""
    current = applied_state()
    old, new = grants(current["accounts"]), grants(new_accounts)
    changed = {user for user in set(old) | set(new) if old.get(user, set()) != new.get(user, set())}
    shrunk = {user for user in changed if not new.get(user, set()) >= old.get(user, set())}
    uid_of = {user: entry["uid"] for user, entry in {**current["accounts"], **new_accounts}.items()}
    write_atomic(
        PENDING,
        canonical({"generation": generation, "cleanup_users": {user: uid_of[user] for user in sorted(changed)}}),
    )
    state_listener = apply_live(new_accounts, listener)
    verify_live(new_accounts)
    state = {
        "generation": generation,
        "digest": request_digest,
        "accounts": new_accounts,
        "cleanup": "pending" if shrunk else "done",
        "cleanup_users": {user: uid_of[user] for user in sorted(shrunk)},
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
        return receipt(current, omitted=[], listener=listener_state(settings["listener"]))
    accounts, omitted = accept(request, allow_private=settings["allow_private"], now=time.time())
    state = transition(
        accounts, generation=generation, request_digest=request_digest, listener=settings["listener"], reason="push"
    )
    return receipt(state, omitted=omitted, listener=state["listener"])


def listener_state(enabled: bool) -> str:
    if not enabled:
        return "disabled"
    return "active" if run([command("systemctl"), "is-active", "--quiet", UNIT]).returncode == 0 else "stopped"


def read() -> dict[str, Any]:
    state = applied_state()
    return {
        **receipt(state),
        "live_union": {str(version): members for version, members in live_union().items()},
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


def home_refusal(accounts: dict[str, Any]) -> str | None:
    """The shared /home chroot holds only because no home is open to other tenants."""
    for entry in HOME.iterdir() if HOME.is_dir() else []:
        if entry.is_symlink():
            return f"home_symlink:{entry.name}"
        mode = entry.lstat().st_mode
        if mode & stat.S_IRWXO:
            return f"home_mode:{entry.name}"
    for user, account in accounts.items():
        home = HOME / user
        try:
            owner = home.lstat().st_uid
        except OSError:
            return f"home_missing:{user}"
        if owner != account["uid"]:
            return f"home_owner:{user}"
    return None


def table_refusal() -> str | None:
    result = run([command("nft"), "-j", "-t", "list", "table", "inet", TABLE])
    if result.returncode:
        return "table_missing"
    try:
        entries = json.loads(result.stdout)["nftables"]
    except (ValueError, KeyError, TypeError):
        return "table_unreadable"
    chains = [entry["chain"] for entry in entries if "chain" in entry]
    rules = [entry["rule"] for entry in entries if "rule" in entry]
    sets = sorted(entry["set"]["name"] for entry in entries if "set" in entry)
    if sets != sorted(SETS.values()) or len(chains) != 1 or chains[0].get("hook") != "input" or len(rules) != 3:  # noqa: PLR2004 -- the two returns and the reject
        return "table_shape"
    return None


def check(*, include_only: bool) -> int:
    """The minute check: identities, expiry, homes, both layers. Drift stops the listener; it never repairs."""
    if include_only:
        if (
            not INCLUDE.is_file()
            or stat.S_IMODE(INCLUDE.stat().st_mode) != INCLUDE_MODE
            or INCLUDE.stat().st_uid != os.geteuid()
        ):
            print("praho-sftp-allow: include_missing", file=sys.stderr)
            return 1
        if reason := include_refusal(INCLUDE.read_text()):
            print(f"praho-sftp-allow: {reason}", file=sys.stderr)
            return 1
        return 0
    settings = policy()
    recover(settings["listener"])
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
        )
    reasons = [
        reason
        for reason in (
            table_refusal(),
            include_refusal(INCLUDE.read_text()) if INCLUDE.is_file() else "include_missing",
            home_refusal(kept),
        )
        if reason
    ]
    if not reasons:
        try:
            verify_live(kept)
        except UncertainError as drift:
            reasons.append(str(drift))
    if reasons:
        write_atomic(DRIFT, ",".join(reasons) + "\n")
        if settings["listener"]:
            run([command("systemctl"), "stop", UNIT])
        print("praho-sftp-allow: drift " + ",".join(reasons), file=sys.stderr)
        return 1
    return 0


def boot() -> int:
    """Before the listener starts: the table, then the last applied sets, expired networks already gone."""
    if TABLE_FILE.is_file() and run([command("nft"), "-f", str(TABLE_FILE)]).returncode:
        print("praho-sftp-allow: table_load_failed", file=sys.stderr)
        return 1
    try:
        with locked():
            settings = policy()
            pending = load(PENDING)
            current = applied_state()
            now = time.time()
            accounts = {
                user: {**entry, "networks": [n for n in entry["networks"] if n["expires_at"] > now]}
                for user, entry in current["accounts"].items()
            }
            # The listener has not started yet, so no session can exist: undo the pending transition by loading the applied state.
            apply_live(accounts, listener=False)
            if pending is not None:
                PENDING.unlink()
            if accounts != current["accounts"]:
                write_atomic(
                    APPLIED, canonical({**current, "accounts": accounts, "cleanup": "done", "cleanup_users": {}})
                )
    except (RefusedError, UncertainError, OSError) as error:
        print(f"praho-sftp-allow: boot {error}", file=sys.stderr)
        return 1
    del settings
    return 0


def emit(result: dict[str, Any]) -> None:
    print("SFTP_ALLOW_RESULT=" + base64.b64encode(canonical(result).encode()).decode())


def main(argv: list[str]) -> int:
    if argv[1:2] == ["check"] and argv[2:] in ([], ["--include"]):
        with locked():
            return check(include_only=argv[2:] == ["--include"])
    if argv[1:] == ["boot"]:
        return boot()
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
                emit({"status": "ok" if check(include_only=False) == 0 else "drift"})
    except RefusedError as refusal:
        emit({"status": "refused", "reason": str(refusal)})
    except (UncertainError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"praho-sftp-allow: uncertain {type(error).__name__}", file=sys.stderr)
        return 75
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
