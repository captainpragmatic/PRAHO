"""Staging reads its own host only through the SSH gateway on 127.0.0.1; production never reaches loopback.

The enrolment gate refuses loopback and non-canonical numeric spellings before any key handling. The
connect-time check resolves once, refuses any forbidden answer, and hands the validated socket to
paramiko so the name is never resolved again.
"""

from __future__ import annotations

import logging
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import ClassVar
from unittest.mock import MagicMock, patch
from uuid import uuid4

from django.core.exceptions import ValidationError
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import SimpleTestCase, TestCase, TransactionTestCase, override_settings

from apps.common import crowdsec_transport as gateway
from apps.security import repos, tasks, transport
from apps.security.models import SecuritySource
from tests.provisioning.test_node_security_policy import OPERATOR_KEY

STAGING = {"ENVIRONMENT": "staging", "PRAHO_CROWDSEC_LOCAL_SOURCE_ENABLED": True}
FORBIDDEN_SPELLINGS = [
    "127.0.0.1",
    "127.1",
    "127.0.0.2",
    "2130706433",
    "0x7f000001",
    "0177.0.0.1",
    "LOCALHOST",
    "localhost",
    "foo.LocalHost",
    "::1",
    "::ffff:127.0.0.1",
    "::FFFF:7F00:1",
    "::127.0.0.1",
    "0.0.0.0",
    "::",
    "0.1.2.3",
]


class LoopbackEnrolmentGateTests(TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory(prefix="praho-loopback-gate-")
        self.addCleanup(directory.cleanup)
        key = Path(directory.name) / "gateway-key"
        key.write_bytes(b"fixture private identity")
        configured = override_settings(PRAHO_CROWDSEC_SSH_PRIVATE_KEY_PATH=str(key))
        configured.enable()
        self.addCleanup(configured.disable)

    def source(self, hostname: str, *, kind: str = "portal", transport_name: str = "ssh") -> SecuritySource:
        return SecuritySource(
            kind=kind,
            transport=transport_name,
            hostname=hostname,
            port=9876,
            host_keys=OPERATOR_KEY,
            installation_id=uuid4(),
            configuration_digest="a" * 64,
        )

    def assert_refused(self, source: SecuritySource, code: str) -> None:
        with self.assertRaises(ValidationError) as raised:
            transport.bind_connection(source)
        self.assertEqual(raised.exception.code, code)

    def test_every_loopback_or_unspecified_spelling_is_refused_outside_staging(self) -> None:
        for settings_values in ({}, {"PRAHO_CROWDSEC_LOCAL_SOURCE_ENABLED": True, "ENVIRONMENT": "production"}):
            for hostname in FORBIDDEN_SPELLINGS:
                with self.subTest(hostname=hostname, settings=settings_values), override_settings(**settings_values):
                    with self.assertRaises(ValidationError) as raised:
                        transport.bind_connection(self.source(hostname))
                    self.assertIn(raised.exception.code, {"loopback_source", "noncanonical_address"})

    def test_the_gate_refuses_before_any_key_or_host_key_handling(self) -> None:
        with override_settings(PRAHO_CROWDSEC_SSH_PRIVATE_KEY_PATH=""):
            source = self.source("127.0.0.1")
            source.host_keys = ""
            self.assert_refused(source, "loopback_source")

    @override_settings(**STAGING)
    def test_staging_admits_only_the_canonical_portal_loopback_address(self) -> None:
        connection_for = transport.bind_connection(self.source("127.0.0.1"))
        self.assertIsNotNone(connection_for.endpoint)
        assert connection_for.endpoint is not None
        self.assertTrue(connection_for.endpoint.loopback_allowed)
        self.assertEqual((connection_for.endpoint.hostname, connection_for.endpoint.port), ("127.0.0.1", 9876))
        for hostname in [name for name in FORBIDDEN_SPELLINGS if name != "127.0.0.1"]:
            with self.subTest(hostname=hostname), self.assertRaises(ValidationError):
                transport.bind_connection(self.source(hostname))
        self.assert_refused(self.source("127.0.0.1", kind="node"), "loopback_source")
        with override_settings(PRAHO_CROWDSEC_LOCAL_SOURCE_ENABLED=False):
            self.assert_refused(self.source("127.0.0.1"), "loopback_source")

    @override_settings(**STAGING)
    def test_public_sources_never_get_loopback_authority(self) -> None:
        connection_for = transport.bind_connection(self.source("portal.example.test"))
        assert connection_for.endpoint is not None
        self.assertFalse(connection_for.endpoint.loopback_allowed)

    @override_settings(**STAGING)
    def test_the_removed_local_transport_is_refused_even_in_staging(self) -> None:
        local = self.source("localhost", transport_name="local")
        local.port, local.host_keys = 0, ""
        self.assert_refused(local, "unsupported_transport")


def _answer(address: str, port: int = 9876) -> tuple[object, ...]:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
    return (family, socket.SOCK_STREAM, 6, "", sockaddr)


class ConnectTimeDestinationTests(SimpleTestCase):
    def endpoint(self, hostname: str, *, loopback_allowed: bool = False) -> gateway.Endpoint:
        return gateway.Endpoint(hostname, 9876, OPERATOR_KEY, "/nonexistent", loopback_allowed=loopback_allowed)

    def connect(self, endpoint: gateway.Endpoint, answers: list[tuple[object, ...]]) -> tuple[MagicMock, MagicMock]:
        resolver = MagicMock(return_value=answers)
        opened = MagicMock()
        with patch.object(gateway.socket, "getaddrinfo", resolver), patch.object(gateway.socket, "socket", opened):
            gateway.connect_validated(endpoint, deadline=gateway.time.monotonic() + 5)
        return resolver, opened

    def assert_forbidden(self, endpoint: gateway.Endpoint, answers: list[tuple[object, ...]]) -> None:
        opened = MagicMock()
        with (
            patch.object(gateway.socket, "getaddrinfo", MagicMock(return_value=answers)),
            patch.object(gateway.socket, "socket", opened),
            self.assertRaises(gateway.CrowdSecRPCError) as raised,
        ):
            gateway.connect_validated(endpoint, deadline=gateway.time.monotonic() + 5)
        self.assertEqual(raised.exception.category, "destination_forbidden")
        opened.assert_not_called()

    def test_a_name_resolving_to_any_forbidden_address_is_refused_without_connecting(self) -> None:
        for address in ("127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "::127.0.0.1"):
            with self.subTest(address=address):
                self.assert_forbidden(self.endpoint("portal.example.test"), [_answer(address)])

    def test_a_mixed_answer_is_refused_even_when_the_first_address_is_public(self) -> None:
        self.assert_forbidden(self.endpoint("portal.example.test"), [_answer("203.0.113.7"), _answer("::1")])

    def test_one_resolution_is_used_and_never_repeated(self) -> None:
        """A rebinding resolver would answer loopback the second time; the second lookup never happens."""
        resolver = MagicMock(side_effect=[[_answer("203.0.113.7")], [_answer("127.0.0.1")]])
        opened = MagicMock()
        with patch.object(gateway.socket, "getaddrinfo", resolver), patch.object(gateway.socket, "socket", opened):
            gateway.connect_validated(self.endpoint("portal.example.test"), deadline=gateway.time.monotonic() + 5)
        self.assertEqual(resolver.call_count, 1)
        opened.return_value.connect.assert_called_once_with(("203.0.113.7", 9876))

    def test_staging_authority_covers_only_the_literal_loopback_address(self) -> None:
        _, opened = self.connect(self.endpoint("127.0.0.1", loopback_allowed=True), [_answer("127.0.0.1")])
        opened.return_value.connect.assert_called_once_with(("127.0.0.1", 9876))
        self.assert_forbidden(self.endpoint("127.0.0.1", loopback_allowed=True), [_answer("127.0.0.2")])
        self.assert_forbidden(self.endpoint("staging.example.test", loopback_allowed=True), [_answer("127.0.0.1")])

    def test_paramiko_receives_the_validated_socket_and_never_resolves(self) -> None:
        validated = MagicMock()
        client = MagicMock()
        client.get_transport.return_value = None
        with (
            patch.object(gateway, "connect_validated", return_value=validated) as connected,
            patch.object(gateway, "configure_strict_host_key_checking"),
            self.assertRaises(gateway.CrowdSecRPCError),
        ):
            gateway._remote(client, self.endpoint("portal.example.test"), b"{}", gateway.time.monotonic() + 5)
        connected.assert_called_once()
        self.assertIs(client.connect.call_args.kwargs["sock"], validated)
        self.assertEqual(client.connect.call_args.kwargs["hostname"], "portal.example.test")


@override_settings(DISABLE_AUDIT_SIGNALS=True)
class FailureCategoryLoggingTests(TestCase):
    def test_sync_failure_logs_only_its_category(self) -> None:
        source = SecuritySource.objects.create(
            kind="portal",
            transport="ssh",
            hostname="portal.example.test",
            host_keys=OPERATOR_KEY,
            installation_id=uuid4(),
            configuration_digest="a" * 64,
        )
        claim = MagicMock(connection=MagicMock(), alert_cursor=0, token=uuid4())
        secret_stderr = "sudo: password for praho-crowdsec: hunter2"
        error = gateway.CrowdSecRPCError(secret_stderr, category="auth")
        with (
            patch.object(repos, "consume_claim", return_value=claim),
            patch.object(transport, "fetch", side_effect=error),
            patch.object(repos, "fail_claim") as failed,
            self.assertLogs("apps.security.tasks", level=logging.WARNING) as logs,
        ):
            result = tasks.sync_source(str(source.pk), str(claim.token))
        self.assertEqual(result, {"state": "unavailable"})
        failed.assert_called_once()
        self.assertEqual(len(logs.records), 1)
        message = logs.records[0].getMessage()
        self.assertIn(str(source.pk), message)
        self.assertIn("auth", message)
        self.assertNotIn("hunter2", message)

    def test_an_rpc_error_keeps_a_closed_category(self) -> None:
        self.assertEqual(gateway.CrowdSecRPCError("x", category="nonsense").category, "protocol")
        self.assertEqual(gateway.CrowdSecRPCError("x").category, "protocol")
        for category in gateway.RPC_FAILURE_CATEGORIES:
            with self.subTest(category=category):
                self.assertEqual(gateway.CrowdSecRPCError("x", category=category).category, category)


class LocalTransportMigrationTests(TransactionTestCase):
    """0005 refuses an active local source, keeps retired history, and the database refuses new local rows."""

    before: ClassVar[list[tuple[str, str]]] = [("security", "0004_customer_ip_erasure_guard")]
    after: ClassVar[list[tuple[str, str]]] = [("security", "0005_ssh_only_transport")]

    def tearDown(self) -> None:
        SecuritySource.objects.filter(transport="local").delete()
        MigrationExecutor(connection).migrate(MigrationExecutor(connection).loader.graph.leaf_nodes())

    def _old_source(self, **values: object) -> object:
        executor = MigrationExecutor(connection)
        executor.migrate(self.before)
        model = executor.loader.project_state(self.before).apps.get_model("security", "SecuritySource")
        return model.objects.create(
            kind="portal",
            hostname="localhost",
            port=0,
            installation_id=uuid4(),
            configuration_digest="a" * 64,
            **values,
        ).pk

    def test_an_empty_or_ssh_only_database_migrates(self) -> None:
        self._old_source(transport="ssh")
        MigrationExecutor(connection).migrate(self.after)

    def test_an_active_local_source_stops_the_migration_and_names_the_in_place_fix(self) -> None:
        """Retiring is not a way out: a retired installation's identity can never be enrolled again."""
        self._old_source(transport="local")
        with self.assertRaises(RuntimeError) as stopped:
            MigrationExecutor(connection).migrate(self.after)
        message = str(stopped.exception)
        self.assertIn("local transport", message)
        self.assertIn("reconfigure", message)
        self.assertIn("127.0.0.1", message)
        self.assertNotIn("Retire", message)

    def test_a_retired_local_source_is_kept_as_history(self) -> None:
        """Retired sources cannot be reconfigured, so their history migrates unchanged instead of blocking."""
        from django.utils import timezone  # noqa: PLC0415 -- local to the cases that need it

        retired = self._old_source(transport="local", retired_at=timezone.now())
        MigrationExecutor(connection).migrate(self.after)
        self.assertEqual(SecuritySource.objects.get(pk=retired).transport, "local")

    def test_the_database_refuses_an_active_local_source(self) -> None:
        from django.db import IntegrityError, transaction  # noqa: PLC0415 -- local to the cases that need it

        with self.assertRaises(IntegrityError), transaction.atomic():
            SecuritySource.objects.create(
                kind="portal",
                transport="local",
                hostname="localhost",
                port=0,
                installation_id=uuid4(),
                configuration_digest="a" * 64,
            )
