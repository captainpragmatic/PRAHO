"""Bounded RPCs to a node's forced-command root helpers (#787, ADR-0073).

One request per connection: Platform logs in as root with the helper's own key, which the node
pins to `restrict,from="<Platform egress>",command="<helper>"`, writes one JSON object on stdin and
reads one `<PREFIX>=<base64 JSON>` line back. The node's host key is the one enrolled on its
managed deployment, checked strictly. Nothing else runs: there is no shell and no exec request,
and stderr is counted, never kept.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import socket
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import paramiko

from apps.common.ssh import configure_strict_host_key_checking
from apps.common.types import Err, Ok, Result, Retriability

from .node_security_profiles import lab_qualification_enabled

if TYPE_CHECKING:
    from .virtualmin_models import VirtualminServer

MAX_REQUEST = 1024 * 1024
MAX_RESPONSE = 4 * 1024 * 1024
MAX_STDERR = 65536
CHUNK = 65536
PRODUCTION_SSH_PORT = 9876


def _endpoint(server: VirtualminServer) -> Result[tuple[str, int, str], str]:
    deployment = getattr(server, "node_deployment", None)
    if deployment is None:
        return Err("Node helpers need a managed node deployment", retriability=Retriability.NOT_RETRIABLE)
    address = str(deployment.ipv4_address or "")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return Err("The node has no valid address", retriability=Retriability.NOT_RETRIABLE)
    port = int(deployment.ssh_port or 0)
    lab = lab_qualification_enabled()
    if (parsed.is_loopback or parsed.is_unspecified) and not lab:
        return Err("A node helper cannot be reached on a loopback address", retriability=Retriability.NOT_RETRIABLE)
    if port != PRODUCTION_SSH_PORT and not (lab and 0 < port <= 65535):  # noqa: PLR2004 -- the TCP port range
        return Err(
            "A node helper is reached only on the administrative SSH port", retriability=Retriability.NOT_RETRIABLE
        )
    if not deployment.ssh_host_keys:
        return Err("The node has no enrolled host key", retriability=Retriability.NOT_RETRIABLE)
    return Ok((address, port, str(deployment.ssh_host_keys)))


def _exchange(  # noqa: PLR0913 -- one bounded exchange, every input explicit
    address: str, port: int, host_keys: str, key_path: str, raw: bytes, deadline: float
) -> bytes:
    """One exchange under one absolute deadline.

    Paramiko's shell request and sendall can wait without a timeout, so a watchdog closes the client at the
    deadline; whatever was waiting then fails, and the failure is reported as the deadline.
    """
    client = paramiko.SSHClient()
    expired = threading.Event()

    def expire() -> None:
        expired.set()
        client.close()

    watchdog = threading.Timer(max(0.01, deadline - time.monotonic()), expire)
    watchdog.daemon = True
    watchdog.start()

    def remaining() -> float:
        """Time left; none left, or the watchdog already fired (perhaps before a transport existed), ends it."""
        left = deadline - time.monotonic()
        if expired.is_set() or left <= 0:
            raise TimeoutError("deadline")
        return left

    try:
        return _converse(client, address, port, host_keys, key_path, raw, remaining)
    except paramiko.BadHostKeyException:
        raise
    except Exception as error:
        # The watchdog's close can surface as any error in whatever paramiko was doing (an AuthenticationException
        # mid-authentication, an AttributeError mid key load); after it fired, every failure is the deadline.
        if expired.is_set():
            raise TimeoutError("deadline") from error
        raise
    finally:
        watchdog.cancel()
        client.close()


def _converse(  # noqa: PLR0913 -- the exchange's inputs, unchanged
    client: paramiko.SSHClient,
    address: str,
    port: int,
    host_keys: str,
    key_path: str,
    raw: bytes,
    remaining: Callable[[], float],
) -> bytes:
    configure_strict_host_key_checking(client, host_keys=host_keys, hostnames=(address,), port=port)
    connection = socket.create_connection((address, port), timeout=remaining())
    client.connect(
        hostname=address,
        port=port,
        sock=connection,
        username="root",
        key_filename=key_path,
        allow_agent=False,
        look_for_keys=False,
        timeout=remaining(),
        auth_timeout=remaining(),
        banner_timeout=remaining(),
    )
    transport = client.get_transport()
    if transport is None:
        raise paramiko.SSHException("no transport")
    channel = transport.open_session(timeout=remaining())
    try:
        channel.settimeout(remaining())
        channel.invoke_shell()  # The pinned command= runs; no exec request, no command line.
        remaining()  # a shell acknowledged after the deadline gets no request
        channel.sendall(raw)
        remaining()
        channel.shutdown_write()
        output = bytearray()
        stderr = 0
        while True:
            remaining()
            if channel.recv_ready():
                output.extend(channel.recv(min(CHUNK, MAX_RESPONSE + 1 - len(output))))
                if len(output) > MAX_RESPONSE:
                    raise ValueError("oversize")
                continue
            if channel.recv_stderr_ready():
                stderr += len(channel.recv_stderr(CHUNK))
                if stderr > MAX_STDERR:
                    raise ValueError("oversize")
                continue
            if channel.exit_status_ready() and getattr(channel, "eof_received", False):
                if channel.recv_exit_status() != 0:
                    raise ValueError("exit_status")
                return bytes(output)
            if channel.closed:
                raise ValueError("closed")
            time.sleep(0.01)
    finally:
        channel.close()


def helper_rpc(  # noqa: PLR0911 -- each refusal and uncertain outcome is named separately
    server: VirtualminServer,
    *,
    key_path: str,
    payload: dict[str, Any],
    result_prefix: str,
    deadline_seconds: float = 30.0,
) -> Result[dict[str, Any], str]:
    """Send one request; any failure after the request may have reached the node is UNKNOWN."""
    endpoint = _endpoint(server)
    if endpoint.is_err():
        return Err(endpoint.unwrap_err(), retriability=Retriability.NOT_RETRIABLE)
    if not key_path:
        return Err("The node helper key is not configured", retriability=Retriability.NOT_RETRIABLE)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > MAX_REQUEST:
        return Err("The node helper request is too large", retriability=Retriability.NOT_RETRIABLE)
    address, port, host_keys = endpoint.unwrap()
    deadline = time.monotonic() + deadline_seconds
    try:
        output = _exchange(address, port, host_keys, key_path, raw, deadline)
    except paramiko.BadHostKeyException:
        return Err("The node presented an unexpected host key", retriability=Retriability.NOT_RETRIABLE)
    except paramiko.AuthenticationException:
        # Refused before the forced command ran: nothing reached the helper.
        return Err("The node refused the helper key", retriability=Retriability.RETRIABLE)
    except (OSError, EOFError, ValueError, TimeoutError, paramiko.SSHException) as error:
        category = (
            str(error) if str(error) in {"oversize", "exit_status", "closed", "deadline"} else type(error).__name__
        )
        return Err(f"Node helper outcome unknown ({category})", retriability=Retriability.UNKNOWN)
    lines = [
        line for line in output.decode("utf-8", errors="replace").splitlines() if line.startswith(result_prefix + "=")
    ]
    if len(lines) != 1:
        return Err("The node helper returned no single result", retriability=Retriability.UNKNOWN)
    try:
        result = json.loads(base64.b64decode(lines[0].split("=", 1)[1], validate=True))
    except (ValueError, binascii.Error, UnicodeError):
        return Err("The node helper returned an unreadable result", retriability=Retriability.UNKNOWN)
    if not isinstance(result, dict) or not isinstance(result.get("status"), str):
        return Err("The node helper returned an unreadable result", retriability=Retriability.UNKNOWN)
    return Ok(result)
