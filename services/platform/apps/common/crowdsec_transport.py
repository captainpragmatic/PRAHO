"""Bounded CrowdSec RPCs through one enrolled forced-command identity."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import queue
import re
import socket
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import NoReturn, cast
from uuid import UUID

import paramiko

from apps.common.ssh import configure_strict_host_key_checking

RPC_TIMEOUT = 30.0
MAX_REQUEST = 65536
MAX_RESPONSE = 8 * 1024 * 1024
MAX_DECISIONS = 10000
MAX_ALERTS = 1000
CHUNK_SIZE = 65536
SHA256_LENGTH = 64
MAX_TIMESTAMP = 64
WIRE_FIELDS = {"protocol", "request_id", "installation_id", "configuration_digest", "operation"}
MAX_PENDING_RPCS = 16
ACTION_OPERATIONS = {"ban_put", "revoke", "allowlist_replace"}
MAX_STAFF_NETWORKS = 256
ACTION_EVIDENCE = {
    "succeeded": {"decision_present", "decision_absent", "allowlist_matches"},
    "unknown": {"mutation_uncertain", "pending_create", "operation_pending", "reconciliation_unavailable"},
    "superseded": {"revoked", "expired", "newer_revision", "decision_absent"},
    "rejected": {
        "simulation",
        "protected_overlap",
        "allowlisted_overlap",
        "clock_unqualified",
        "scenario_not_approved",
        "source_loop",
        "immutable_conflict",
        "revision_conflict",
        "allowlist_conflict",
        "expired",
        "capacity",
    },
}
_PENDING = threading.BoundedSemaphore(MAX_PENDING_RPCS)


# Logged as the only description of a failure: never stderr, never a remote message.
RPC_FAILURE_CATEGORIES = frozenset(
    {
        "destination_forbidden",
        "resolve",
        "connect",
        "host_key",
        "auth",
        "deadline",
        "exit_status",
        "protocol",
        "oversize",
    }
)
# Loopback and unspecified destinations, in every family; IPv4-mapped and IPv4-compatible IPv6
# forms are reduced to IPv4 before this check.
_FORBIDDEN_DESTINATIONS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
)
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")
_STAGING_LOOPBACK = ipaddress.ip_address("127.0.0.1")


class CrowdSecRPCError(RuntimeError):
    """No response is committed unless a complete matching success was verified."""

    def __init__(self, message: str = "CrowdSec RPC failed", *, category: str = "protocol") -> None:
        super().__init__(message)
        self.category = category if category in RPC_FAILURE_CATEGORIES else "protocol"
        self.stderr_bytes = 0


@dataclass(frozen=True)
class Endpoint:
    hostname: str
    port: int
    host_keys: str
    private_key_path: str
    # Set only by enrolment for the staging Portal reading its own host at the literal 127.0.0.1.
    loopback_allowed: bool = False


def _fail(category: str = "protocol") -> NoReturn:
    raise CrowdSecRPCError("CrowdSec RPC failed", category=category)


def destination_forbidden(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether an address is loopback or unspecified, including its IPv6 spellings of IPv4."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        elif address in _IPV4_COMPATIBLE and address not in _FORBIDDEN_DESTINATIONS[2:]:
            address = ipaddress.IPv4Address(int(address))
    return any(address in network for network in _FORBIDDEN_DESTINATIONS if network.version == address.version)


def connect_validated(endpoint: Endpoint, *, deadline: float) -> socket.socket:
    """Resolve once, refuse any forbidden answer, and connect to a validated address.

    The returned socket is handed to paramiko, so the name is never resolved a second time: a
    rebinding resolver cannot swap a validated public answer for loopback.
    """
    try:
        answers = socket.getaddrinfo(endpoint.hostname, endpoint.port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise CrowdSecRPCError(category="resolve") from error
    candidates = []
    for family, kind, protocol, _canonical, sockaddr in answers:
        address = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
        if destination_forbidden(address) and not (
            endpoint.loopback_allowed and endpoint.hostname == str(_STAGING_LOOPBACK) and address == _STAGING_LOOPBACK
        ):
            raise CrowdSecRPCError(category="destination_forbidden")
        candidates.append((family, kind, protocol, sockaddr))
    if not candidates:
        _fail("resolve")
    failure: OSError | None = None
    for family, kind, protocol, sockaddr in candidates:
        connection = socket.socket(family, kind, protocol)
        try:
            connection.settimeout(max(0.01, deadline - time.monotonic()))
            connection.connect(sockaddr)
        except OSError as error:
            connection.close()
            failure = error
            continue
        return connection
    raise CrowdSecRPCError(category="connect") from failure


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail()
        result[key] = value
    return result


def _decode(raw: bytes, limit: int) -> dict[str, object]:
    if not raw or len(raw) > limit:
        _fail()
    try:
        value: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=lambda _: _fail())
    except (UnicodeError, ValueError, RecursionError) as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error
    if not isinstance(value, dict):
        _fail()
    return cast("dict[str, object]", value)


def _request(raw: bytes) -> dict[str, object]:
    request = _decode(raw, MAX_REQUEST)
    if set(request) != WIRE_FIELDS | {"payload"} or type(request["protocol"]) is not int or request["protocol"] != 1:
        _fail()
    try:
        for field in ("request_id", "installation_id"):
            value = request[field]
            if not isinstance(value, str) or str(UUID(value)) != value:
                _fail()
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error
    digest = request["configuration_digest"]
    if (
        not isinstance(digest, str)
        or len(digest) != SHA256_LENGTH
        or any(value not in "0123456789abcdef" for value in digest)
    ):
        _fail()
    payload = request["payload"]
    if not isinstance(payload, dict):
        _fail()
    _request_payload(request["operation"], payload)
    return request


def _request_payload(operation: object, payload: dict[str, object]) -> None:
    if operation == "snapshot":
        if (
            set(payload) != {"after_alert_id"}
            or type(payload["after_alert_id"]) is not int
            or not 0 <= payload["after_alert_id"] < 2**63
        ):
            _fail()
    elif operation == "health":
        if payload:
            _fail()
    elif operation == "receipt_get":
        if set(payload) != {"request_id"} or not isinstance(payload["request_id"], str):
            _fail()
        try:
            if str(UUID(payload["request_id"])) != payload["request_id"]:
                _fail()
        except ValueError as error:
            raise CrowdSecRPCError("CrowdSec RPC failed") from error
    elif isinstance(operation, str) and operation in ACTION_OPERATIONS:
        _action_payload(operation, payload)
    else:
        _fail()


def canonical_action_digest(operation: str, payload: dict[str, object]) -> str:
    """Bind action identity independently from a later host configuration upgrade."""
    _action_payload(operation, payload)
    encoded = json.dumps(
        {"operation": operation, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _action_uuid(value: object) -> None:
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            _fail()
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error


def _action_time(value: object) -> None:
    _timestamp(value)
    timestamp = cast("str", value)
    try:
        if datetime.fromisoformat(timestamp).astimezone(UTC).isoformat() != timestamp:
            _fail()
    except (ValueError, OverflowError) as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error


def _action_address(scope: object, value: object, *, allow_mapped: bool = False) -> None:
    if not isinstance(scope, str) or scope not in {"ip", "range"} or not isinstance(value, str) or "%" in value:
        _fail()
    try:
        if scope == "range":
            canonical = str(ipaddress.ip_network(value, strict=True))
        else:
            address = ipaddress.ip_address(value)
            if not allow_mapped and isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
                _fail()
            canonical = str(address)
        if canonical != value:
            _fail()
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error


def _staff_payload(payload: dict[str, object]) -> None:
    if set(payload) != {"revision", "cidrs"}:
        _fail()
    values = payload["cidrs"]
    if not isinstance(values, list) or len(values) > MAX_STAFF_NETWORKS:
        _fail()
    if any(not isinstance(value, str) or "%" in value for value in values):
        _fail()
    try:
        networks = [ipaddress.ip_network(cast("str", value), strict=True) for value in values]
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error
    if values != sorted({str(network) for network in networks}) or any(network.prefixlen == 0 for network in networks):
        _fail()


def _action_payload(operation: str, payload: dict[str, object]) -> None:
    if type(payload.get("revision")) is not int or not 0 < cast("int", payload["revision"]) < 2**63:
        _fail()
    if operation == "allowlist_replace":
        _staff_payload(payload)
        return
    _action_uuid(payload.get("provenance_id"))
    if operation == "revoke":
        if set(payload) != {"revision", "provenance_id", "decision"}:
            _fail()
        decision = payload["decision"]
        if decision is not None:
            _summary_rows([decision], alerts=False)
            mapping = cast("dict[str, object]", decision)
            _action_address(mapping["scope"], mapping["value"], allow_mapped=True)
            _action_time(mapping["created_at"])
            _action_time(mapping["expires_at"])
        return
    if operation != "ban_put" or set(payload) != {
        "revision",
        "provenance_id",
        "kind",
        "scope",
        "value",
        "expires_at",
        "source",
    }:
        _fail()
    _action_address(payload["scope"], payload["value"])
    _action_time(payload["expires_at"])
    source = payload["source"]
    if payload["kind"] == "manual":
        if source is not None:
            _fail()
    elif payload["kind"] == "replica":
        _replica_source(source)
    else:
        _fail()


def _replica_source(source: object) -> None:
    if not isinstance(source, dict) or set(source) != {
        "installation_id",
        "decision_id",
        "scenario",
        "configuration_digest",
    }:
        _fail()
    _action_uuid(source["installation_id"])
    if type(source["decision_id"]) is not int or not 0 < source["decision_id"] < 2**63:
        _fail()
    _label(source["scenario"])
    digest = source["configuration_digest"]
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        _fail()


def _validate_action_result(result: dict[str, object], request: dict[str, object]) -> None:
    if set(result) != {
        "status",
        "evidence",
        "request_id",
        "operation",
        "payload_digest",
        "provenance_id",
        "revision",
        "decision_ids",
        "expires_at",
        "observed_at",
    }:
        _fail()
    status, evidence = result["status"], result["evidence"]
    if (
        not isinstance(status, str)
        or status not in ACTION_EVIDENCE
        or not isinstance(evidence, str)
        or evidence not in ACTION_EVIDENCE[status]
    ):
        _fail()
    operation = result["operation"]
    if not isinstance(operation, str) or operation not in ACTION_OPERATIONS:
        _fail()
    _action_uuid(result["request_id"])
    if result["provenance_id"] is not None:
        _action_uuid(result["provenance_id"])
    if (operation == "allowlist_replace") != (result["provenance_id"] is None):
        _fail()
    if type(result["revision"]) is not int or not 0 < result["revision"] < 2**63:
        _fail()
    digest = result["payload_digest"]
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        _fail()
    _action_identifiers(result["decision_ids"])
    _action_time(result["observed_at"])
    if result["expires_at"] is not None:
        _action_time(result["expires_at"])
    _action_result_binding(result, request, operation)


def _action_identifiers(identifiers: object) -> None:
    if not isinstance(identifiers, list) or len(identifiers) > MAX_DECISIONS:
        _fail()
    if any(type(value) is not int or not 0 < value < 2**63 for value in identifiers):
        _fail()
    if identifiers != sorted(set(identifiers)):
        _fail()


def _action_result_binding(result: dict[str, object], request: dict[str, object], operation: str) -> None:
    payload = cast("dict[str, object]", request["payload"])
    if request["operation"] == "receipt_get":
        if result["request_id"] != payload["request_id"]:
            _fail()
    elif (
        result["request_id"] != request["request_id"]
        or operation != request["operation"]
        or result["revision"] != payload["revision"]
        or result["provenance_id"] != payload.get("provenance_id")
        or result["payload_digest"] != canonical_action_digest(operation, payload)
    ):
        _fail()
    if (
        request["operation"] == "ban_put"
        and result["expires_at"] is not None
        and datetime.fromisoformat(cast("str", result["expires_at"]))
        > datetime.fromisoformat(cast("str", payload["expires_at"]))
    ):
        _fail()


def _validate_snapshot(result: dict[str, object], request: dict[str, object]) -> None:
    if set(result) != {"decisions", "alerts", "alert_watermark", "has_more", "observed_at"}:
        _fail()
    decisions, alerts = result["decisions"], result["alerts"]
    if (
        not isinstance(decisions, list)
        or not isinstance(alerts, list)
        or len(decisions) > MAX_DECISIONS
        or len(alerts) > MAX_ALERTS
    ):
        _fail()
    if type(result["has_more"]) is not bool or type(result["alert_watermark"]) is not int:
        _fail()
    value = result["observed_at"]
    try:
        if not isinstance(value, str) or datetime.fromisoformat(value).tzinfo is None:
            _fail()
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error
    last = cast("dict[str, int]", request["payload"])["after_alert_id"]
    _summary_rows(decisions, alerts=False)
    ids = _summary_rows(alerts, alerts=True)
    if ids and ids[0] <= last:
        _fail()
    last = ids[-1] if ids else last
    if not last <= result["alert_watermark"] < 2**63:
        _fail()
    if result["has_more"] and (len(alerts) != MAX_ALERTS or result["alert_watermark"] != last):
        _fail()


def _summary_rows(rows: list[object], *, alerts: bool) -> list[int]:
    fields = (
        {"id", "created_at", "scenario", "event_count", "scope", "value", "simulated"}
        if alerts
        else {"id", "created_at", "expires_at", "scenario", "type", "scope", "value", "origin", "simulated"}
    )
    ids = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != fields or type(row["id"]) is not int or not 0 < row["id"] < 2**63:
            _fail()
        if type(row["simulated"]) is not bool:
            _fail()
        _timestamp(row["created_at"])
        _label(row["scenario"])
        if not alerts:
            _timestamp(row["expires_at"])
            _label(row["origin"])
            _label(row["type"])
        elif type(row["event_count"]) is not int or not 0 <= row["event_count"] < 2**63:
            _fail()
        _summary_address(row["scope"], row["value"], nullable=alerts)
        ids.append(row["id"])
    if ids != sorted(set(ids)):
        _fail()
    return ids


def _summary_address(scope: object, value: object, *, nullable: bool) -> None:
    if nullable and scope is None and value is None:
        return
    try:
        if scope == "ip":
            if not isinstance(value, str) or str(ipaddress.ip_address(value)) != value:
                _fail()
        elif scope == "range":
            if not isinstance(value, str) or str(ipaddress.ip_network(value, strict=True)) != value:
                _fail()
        else:
            _fail()
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error


def _label(value: object) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_./:+-]{1,200}", value):
        _fail()


def _timestamp(value: object) -> None:
    try:
        if not isinstance(value, str) or len(value) > MAX_TIMESTAMP or datetime.fromisoformat(value).tzinfo is None:
            _fail()
    except ValueError as error:
        raise CrowdSecRPCError("CrowdSec RPC failed") from error


def _validate_health(result: dict[str, object]) -> None:
    if set(result) != {"observed_at", "simulation", "engine", "bouncer", "firewall", "clock", "configuration"}:
        _fail()
    _timestamp(result["observed_at"])
    if type(result["simulation"]) is not bool:
        _fail()
    for name in ("engine", "bouncer"):
        value = result[name]
        if not isinstance(value, dict) or set(value) != {"active", "version"} or type(value["active"]) is not bool:
            _fail()
        version = value["version"]
        if version is not None and (
            not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+(?:[+.-][A-Za-z0-9_.-]+)?", version)
        ):
            _fail()
    firewall = result["firewall"]
    if not isinstance(firewall, dict) or set(firewall) != {"qualified", "ban_sets_empty"}:
        _fail()
    if type(firewall["qualified"]) is not bool or (
        firewall["ban_sets_empty"] is not None and type(firewall["ban_sets_empty"]) is not bool
    ):
        _fail()
    configuration = result["configuration"]
    if (
        not isinstance(configuration, dict)
        or set(configuration) != {"qualified"}
        or type(configuration["qualified"]) is not bool
    ):
        _fail()
    _validate_clock(result["clock"])


def _validate_clock(clock: object) -> None:
    if not isinstance(clock, dict) or set(clock) != {
        "synchronized",
        "qualified",
        "offset_seconds",
        "maximum_error_seconds",
        "estimated_error_seconds",
    }:
        _fail()
    if type(clock["qualified"]) is not bool or type(clock["synchronized"]) is not bool:
        _fail()
    readings = [clock[field] for field in ("offset_seconds", "maximum_error_seconds", "estimated_error_seconds")]
    if any(value is not None and (type(value) not in (int, float) or not math.isfinite(value)) for value in readings):
        _fail()
    if clock["qualified"] and (not clock["synchronized"] or any(value is None or abs(value) > 1 for value in readings)):
        _fail()


def parse_response(raw: bytes, request_raw: bytes) -> dict[str, object]:
    request = _request(request_raw)
    response = _decode(raw, MAX_RESPONSE)
    if set(response) != WIRE_FIELDS | {"result"} or any(response[field] != request[field] for field in WIRE_FIELDS):
        _fail()
    if type(response["protocol"]) is not int:
        _fail()
    result = response["result"]
    if not isinstance(result, dict):
        _fail()
    if request["operation"] == "snapshot":
        _validate_snapshot(result, request)
    elif request["operation"] == "receipt_get":
        if result != {"status": "unknown", "evidence": "no_receipt"}:
            _validate_action_result(result, request)
    elif request["operation"] in ACTION_OPERATIONS:
        _validate_action_result(result, request)
    else:
        _validate_health(result)
    return response


def _remote(client: paramiko.SSHClient, endpoint: Endpoint, raw: bytes, deadline: float) -> bytes:
    if not endpoint.host_keys or not endpoint.private_key_path:
        _fail()
    configure_strict_host_key_checking(
        client, host_keys=endpoint.host_keys, hostnames=(endpoint.hostname,), port=endpoint.port
    )
    validated = connect_validated(endpoint, deadline=deadline)
    client.connect(
        hostname=endpoint.hostname,
        port=endpoint.port,
        sock=validated,
        username="praho-crowdsec",
        key_filename=endpoint.private_key_path,
        allow_agent=False,
        look_for_keys=False,
        timeout=max(0.01, deadline - time.monotonic()),
        auth_timeout=max(0.01, deadline - time.monotonic()),
        banner_timeout=max(0.01, deadline - time.monotonic()),
    )
    transport = client.get_transport()
    if transport is None:
        _fail()
    channel = transport.open_session(timeout=max(0.01, deadline - time.monotonic()))
    try:
        channel.settimeout(max(0.01, deadline - time.monotonic()))
        channel.invoke_shell()  # ForceCommand executes without PTY or an arbitrary exec request.
        channel.sendall(raw)
        channel.shutdown_write()
        output = bytearray()
        error_bytes = 0
        while time.monotonic() < deadline:
            if channel.recv_ready():
                output.extend(channel.recv(min(CHUNK_SIZE, MAX_RESPONSE + 1 - len(output))))
                if len(output) > MAX_RESPONSE:
                    _fail("oversize")
                continue
            if channel.recv_stderr_ready():
                error_bytes += len(channel.recv_stderr(CHUNK_SIZE))
                if error_bytes > MAX_REQUEST:
                    _fail("oversize")
                continue
            if channel.exit_status_ready() and getattr(channel, "eof_received", False):
                if channel.recv_exit_status() != 0:
                    failure = CrowdSecRPCError(category="exit_status")
                    failure.stderr_bytes = error_bytes  # a count only; the bytes are never kept
                    raise failure
                return bytes(output)
            if channel.closed:
                _fail("exit_status")
            time.sleep(0.01)
        _fail("deadline")
    finally:
        channel.close()


def remote_rpc(endpoint: Endpoint, raw: bytes) -> dict[str, object]:
    """The caller has a wall deadline even if DNS, SSH handshake or a remote stalls."""
    _request(raw)
    if not _PENDING.acquire(blocking=False):
        _fail()
    client = paramiko.SSHClient()
    completed: queue.Queue[bytes | Exception] = queue.Queue(maxsize=1)
    deadline = time.monotonic() + RPC_TIMEOUT

    def run() -> None:
        try:
            completed.put(_remote(client, endpoint, raw, deadline))
        except (OSError, EOFError, ValueError, paramiko.SSHException, CrowdSecRPCError) as error:
            completed.put(error)
        finally:
            client.close()
            _PENDING.release()

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        result = completed.get(timeout=RPC_TIMEOUT)
        if isinstance(result, CrowdSecRPCError):
            raise result
        if isinstance(result, Exception):
            raise CrowdSecRPCError(category=_failure_category(result)) from result
        return parse_response(result, raw)
    except queue.Empty as error:
        raise CrowdSecRPCError("CrowdSec RPC deadline exceeded", category="deadline") from error
    finally:
        client.close()


def _failure_category(error: BaseException) -> str:
    if isinstance(error, paramiko.BadHostKeyException) or (
        isinstance(error, paramiko.SSHException) and "known_hosts" in str(error)
    ):
        return "host_key"
    if isinstance(error, paramiko.AuthenticationException):
        return "auth"
    if isinstance(error, TimeoutError):
        return "deadline"
    if isinstance(error, paramiko.SSHException | EOFError | ValueError):
        return "protocol"
    return "connect"
