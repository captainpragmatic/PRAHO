"""Platform's client for a node's forced-command helpers (#787, ADR-0073)."""

from __future__ import annotations

import base64
import json
import threading
import time
from typing import Any
from unittest.mock import MagicMock, patch

import paramiko
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.common.types import Retriability
from apps.provisioning import node_helper_transport as transport
from apps.provisioning.virtualmin_models import VirtualminServer
from tests.infrastructure.test_server_lifetimes import make_deployment

HOST_KEYS = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"N" * 32).decode()


def _line(result: dict[str, Any], prefix: str = "SFTP_ALLOW_RESULT") -> bytes:
    return f"{prefix}={base64.b64encode(json.dumps(result).encode()).decode()}\n".encode()


class FakeChannel:
    def __init__(
        self, output: bytes, *, status: int = 0, stderr: bytes = b"", hang: bool = False, stall: str = ""
    ) -> None:
        self.output, self.status, self.stderr, self.hang, self.stall = output, status, stderr, hang, stall
        self.released = threading.Event()  # set when the client is closed, as paramiko wakes its waiters
        self.sent = b""
        self.eof_received = not hang
        self.closed = False
        self.shell = False

    def settimeout(self, _: float) -> None:
        return None

    def _wait(self, stage: str) -> None:
        # paramiko's own wait here has no timeout; only closing the transport releases it.
        if self.stall == stage:
            self.released.wait(timeout=5)  # bounded, so a missing watchdog fails instead of hanging
            raise paramiko.SSHException("Channel closed.")

    def invoke_shell(self) -> None:
        self._wait("shell")
        self.shell = True

    def sendall(self, raw: bytes) -> None:
        self._wait("send")
        self.sent += raw

    def shutdown_write(self) -> None:
        return None

    def recv_ready(self) -> bool:
        return bool(self.output)

    def recv(self, size: int) -> bytes:
        chunk, self.output = self.output[:size], self.output[size:]
        return chunk

    def recv_stderr_ready(self) -> bool:
        return bool(self.stderr)

    def recv_stderr(self, size: int) -> bytes:
        chunk, self.stderr = self.stderr[:size], self.stderr[size:]
        return chunk

    def exit_status_ready(self) -> bool:
        return not self.hang

    def recv_exit_status(self) -> int:
        return self.status

    def close(self) -> None:
        self.closed = True


class HelperTransportTests(TestCase):
    def setUp(self) -> None:
        self.server = VirtualminServer.objects.create(
            hostname="node.example.test", api_username="praho-api", last_health_check=timezone.now()
        )
        self.deployment = make_deployment(
            virtualmin_server=self.server, ipv4_address="198.51.100.20", ssh_port=9876, ssh_host_keys=HOST_KEYS
        )
        self.server.refresh_from_db()

    def call(
        self, channel: FakeChannel | Exception, *, connect: Any = None, socket_delay: float = 0, **kwargs: Any
    ) -> Any:
        client = MagicMock()
        if isinstance(channel, Exception):
            client.connect.side_effect = channel
        else:
            client.get_transport.return_value.open_session.return_value = channel
            client.close.side_effect = channel.released.set
            if connect is not None:
                client.connect.side_effect = lambda **_: connect(channel)

        def create_connection(*_: Any, **__: Any) -> MagicMock:
            time.sleep(socket_delay)
            return MagicMock()

        with (
            patch.object(transport.paramiko, "SSHClient", return_value=client),
            patch.object(transport.socket, "create_connection", side_effect=create_connection),
            patch.object(transport, "configure_strict_host_key_checking") as pin,
        ):
            result = transport.helper_rpc(
                self.server,
                key_path="/etc/praho/sftp-allow",
                payload={"mode": "read", "schema": 1},
                result_prefix="SFTP_ALLOW_RESULT",
                **kwargs,
            )
        return result, client, pin

    def test_one_request_on_stdin_and_one_result_line_back_against_the_enrolled_host_key(self) -> None:
        channel = FakeChannel(b"noise\n" + _line({"status": "ok", "applied_generation": 4}))
        result, client, pin = self.call(channel)
        self.assertEqual(result.unwrap(), {"status": "ok", "applied_generation": 4})
        self.assertTrue(channel.shell)
        self.assertEqual(json.loads(channel.sent), {"mode": "read", "schema": 1})
        pin.assert_called_once_with(client, host_keys=HOST_KEYS, hostnames=("198.51.100.20",), port=9876)
        self.assertEqual(client.connect.call_args.kwargs["username"], "root")
        self.assertIs(client.connect.call_args.kwargs["look_for_keys"], False)

    def test_an_unexpected_host_key_is_refused(self) -> None:
        result, _, _ = self.call(paramiko.BadHostKeyException("node", MagicMock(), MagicMock()))
        self.assertEqual(result.unwrap_err(), "The node presented an unexpected host key")

    def test_a_refused_key_is_retriable_because_nothing_ran(self) -> None:
        result, _, _ = self.call(paramiko.AuthenticationException("no"))
        self.assertEqual(result.retriability, Retriability.RETRIABLE)

    def test_a_stalled_shell_request_or_send_ends_at_the_deadline(self) -> None:
        for stage in ("shell", "send"):
            with self.subTest(stage=stage):
                started = time.monotonic()
                result, client, _ = self.call(FakeChannel(b"", stall=stage), deadline_seconds=0.2)
                self.assertLess(time.monotonic() - started, 2)
                self.assertEqual(result.retriability, Retriability.UNKNOWN)
                self.assertIn("deadline", result.unwrap_err())
                client.close.assert_called()

    def test_a_deadline_spent_before_the_connection_issues_no_shell_request(self) -> None:
        channel = FakeChannel(_line({"status": "ok"}))
        result, client, _ = self.call(channel, socket_delay=0.3, deadline_seconds=0.1)
        self.assertIn("deadline", result.unwrap_err())
        self.assertEqual(result.retriability, Retriability.UNKNOWN)
        client.connect.assert_not_called()
        self.assertFalse(channel.shell)

    def test_an_authentication_cut_short_by_the_deadline_is_not_a_refused_key(self) -> None:
        def stalled_auth(channel: FakeChannel) -> None:
            channel.released.wait(timeout=5)
            raise paramiko.AuthenticationException("Authentication timeout.")

        result, _, _ = self.call(FakeChannel(b""), connect=stalled_auth, deadline_seconds=0.2)
        self.assertEqual(result.retriability, Retriability.UNKNOWN)
        self.assertIn("deadline", result.unwrap_err())

    def test_a_failure_after_sending_is_unknown(self) -> None:
        for channel, category in (
            (FakeChannel(_line({"status": "ok"}), status=75), "exit_status"),
            (FakeChannel(b"x" * (transport.MAX_RESPONSE + 10)), "oversize"),
            (FakeChannel(b"", hang=True), "deadline"),
            (FakeChannel(b"no result line\n"), None),
        ):
            with self.subTest(category=category):
                result, _, _ = self.call(channel, deadline_seconds=0.05)
                self.assertEqual(result.retriability, Retriability.UNKNOWN)
                if category:
                    self.assertIn(category, result.unwrap_err())

    def test_a_manual_server_has_no_helper_transport(self) -> None:
        manual = VirtualminServer.objects.create(hostname="manual.example.test", api_username="praho-api")
        result = transport.helper_rpc(manual, key_path="/k", payload={}, result_prefix="X")
        self.assertEqual(result.retriability, Retriability.NOT_RETRIABLE)

    def test_production_reaches_only_the_administrative_port_and_never_loopback(self) -> None:
        for fields in ({"ssh_port": 2522}, {"ipv4_address": "127.0.0.1"}):
            with self.subTest(fields=fields):
                type(self.deployment).objects.filter(pk=self.deployment.pk).update(**fields)
                self.server.refresh_from_db()
                result = transport.helper_rpc(self.server, key_path="/k", payload={}, result_prefix="X")
                self.assertEqual(result.retriability, Retriability.NOT_RETRIABLE)
                type(self.deployment).objects.filter(pk=self.deployment.pk).update(ssh_port=9876, ipv4_address="198.51.100.20")

    @override_settings(VIRTUALMIN_LAB_QUALIFICATION=True)
    def test_the_lab_reaches_its_published_loopback_port(self) -> None:
        type(self.deployment).objects.filter(pk=self.deployment.pk).update(ssh_port=2622, ipv4_address="127.0.0.1")
        self.server.refresh_from_db()
        result, _, pin = self.call(FakeChannel(_line({"status": "ok"})))
        self.assertTrue(result.is_ok())
        self.assertEqual(pin.call_args.kwargs["port"], 2622)
