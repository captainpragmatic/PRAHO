"""
Retriability annotations on the Virtualmin connection-test paths.

test_connection wraps an inner call() Result — its Err must PROPAGATE the
inner retriability, not blanket-assert RETRIABLE (a validation error is
permanent; forcing RETRIABLE invites a retry loop the moment a consumer
wires up retries). Unexpected exceptions carry no signal, so they must
stay UNKNOWN — the fail-closed default the tri-state design mandates.
"""

from decimal import Decimal
from typing import Any
from unittest.mock import MagicMock, patch

import requests
from django.test import TestCase
from django.utils import timezone

from apps.billing.currency_models import Currency
from apps.common.types import Err, Retriability
from apps.customers.models import Customer
from apps.provisioning.service_models import Service, ServicePlan
from apps.provisioning.virtualmin_gateway import (
    VirtualminAPIError,
    VirtualminConfig,
    VirtualminGateway,
    VirtualminTransientError,
)
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob, VirtualminServer
from apps.provisioning.virtualmin_node_capability import destination_refusal
from apps.provisioning.virtualmin_service import (
    VirtualminAccountCreationData,
    VirtualminProvisioningService,
    VirtualminServerManagementService,
)
from tests.factories.node_security_factories import attest_verified_destination, verified_destination_server
from tests.mocks.virtualmin_mock import MockVirtualminGateway


def _gateway() -> VirtualminGateway:
    server = VirtualminServer(hostname="test.example.com")
    return VirtualminGateway(VirtualminConfig(server=server))


# Gateway calls read the rate limits from settings, so these tests need the database.
class GatewayTestConnectionRetriabilityTests(TestCase):
    def test_ssl_error_is_terminal_not_transient(self) -> None:
        """requests.SSLError subclasses ConnectionError, so it must be caught
        first — a TLS/cert failure is PERMANENT (NOT_RETRIABLE), not a transient
        UNKNOWN that a read-only call would replay forever."""
        gateway = _gateway()
        with patch.object(gateway, "_execute_http_request", side_effect=requests.exceptions.SSLError("bad cert")):
            result = gateway.call("list-domains")
        assert isinstance(result, Err)
        self.assertNotIsInstance(result.unwrap_err(), VirtualminTransientError)
        self.assertEqual(result.retriability, Retriability.NOT_RETRIABLE)

    def test_failed_call_propagates_inner_retriability(self) -> None:
        """An inner Err with UNKNOWN retriability must not be upgraded to RETRIABLE."""
        gateway = _gateway()
        inner = Err(VirtualminAPIError("Validation error: bad program"))

        with patch.object(gateway, "call", return_value=inner):
            result = gateway.test_connection()

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.UNKNOWN)

    def test_failed_call_keeps_explicit_retriable_signal(self) -> None:
        gateway = _gateway()
        inner = Err(VirtualminAPIError("Server unreachable"), retriability=Retriability.RETRIABLE)

        with patch.object(gateway, "call", return_value=inner):
            result = gateway.test_connection()

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.RETRIABLE)

    def test_unexpected_exception_is_unknown(self) -> None:
        gateway = _gateway()

        with patch.object(gateway, "call", side_effect=RuntimeError("boom")):
            result = gateway.test_connection()

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.UNKNOWN)

    def test_get_server_info_preserves_inner_retriability(self) -> None:
        gateway = _gateway()
        inner = Err(VirtualminAPIError("rate limited"), retriability=Retriability.RETRIABLE)

        with patch.object(gateway, "call", return_value=inner):
            result = gateway.get_server_info()

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.RETRIABLE)

    def test_list_domains_preserves_inner_retriability(self) -> None:
        gateway = _gateway()
        inner = Err(VirtualminAPIError("bad request"), retriability=Retriability.NOT_RETRIABLE)

        with patch.object(gateway, "call", return_value=inner):
            result = gateway.list_domains()

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.NOT_RETRIABLE)


# Creation now reads provisioning settings, so these tests need the database.
class ServiceTestServerConnectionRetriabilityTests(TestCase):
    def test_gateway_setup_failure_is_unknown(self) -> None:
        """_get_gateway failures (no server, credential errors) are not transient."""
        service = VirtualminProvisioningService()

        with patch.object(service, "_get_gateway", side_effect=RuntimeError("No server specified")):
            result = service.test_server_connection(VirtualminServer(hostname="x.example.com"))

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.UNKNOWN)

    def test_failed_creation_preserves_inner_retriability(self) -> None:
        service = VirtualminProvisioningService()
        customer = Customer.objects.create(name="Retry owner", primary_email="retry-owner@example.com", status="active")
        currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        plan = ServicePlan.objects.create(name="Retry hosting", plan_type="shared_hosting", price_monthly=Decimal("10"))
        hosting = Service.objects.create(
            customer=customer,
            currency=currency,
            service_plan=plan,
            service_name="Retry hosting",
            domain="retry.example.com",
            username="retryuser",
            billing_cycle="monthly",
            price=Decimal("10"),
            status="active",
        )
        server = VirtualminServer.objects.create(
            name="Retry node",
            hostname="retry-node.example.com",
            api_username="api",
            status="active",
            max_domains=100,
            current_domains=0,
            last_health_check=timezone.now(),
        )
        server.set_api_password("retry-fixture-password")
        server.save()
        attest_verified_destination(server)
        self.assertIsNone(destination_refusal(server))
        creation_data = VirtualminAccountCreationData(
            service=hosting,
            domain="retry.example.com",
            username="retryuser",
            password="StrongPassword123!",
            server=server,
        )
        gateway = MockVirtualminGateway()
        actual_call = gateway.call
        inner = Err("connect timeout", retriability=Retriability.RETRIABLE)

        def external_call(program: str, *args: Any, **kwargs: Any) -> Any:
            return inner if program == "create-domain" else actual_call(program, *args, **kwargs)

        with (
            patch("apps.provisioning.virtualmin_service.VirtualminGateway", return_value=gateway),
            patch.object(gateway, "call", side_effect=external_call),
        ):
            result = service.create_virtualmin_account(creation_data)

        assert isinstance(result, Err)
        self.assertEqual(result.unwrap_err(), "connect timeout")
        self.assertEqual(result.retriability, Retriability.RETRIABLE)
        account = VirtualminAccount.objects.get(service=hosting)
        self.assertEqual(account.status, "error")
        self.assertEqual(VirtualminProvisioningJob.objects.get(account=account).status, "failed")

    def test_failed_preflight_preserves_inner_retriability(self) -> None:
        customer = Customer.objects.create(name="Retry customer")
        currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        plan = ServicePlan.objects.create(name="Retry plan", price_monthly=Decimal("10.00"))
        hosting = Service.objects.create(
            customer=customer,
            service_plan=plan,
            currency=currency,
            service_name="Retry hosting",
            domain="retry.example.com",
            username="retryuser",
            price=Decimal("10.00"),
            status="active",
        )
        # A verified destination; the connectivity failure must not bypass destination checks.
        server = verified_destination_server(
            name="Retry node", hostname="retry-node.example.com", status="active"
        )
        self.assertIsNone(destination_refusal(server))
        service = VirtualminProvisioningService(server)
        creation_data = VirtualminAccountCreationData(
            service=hosting,
            domain="retry.example.com",
            username="retryuser",
            password="StrongPassword123!",
            server=server,
        )
        inner = Err("connect timeout", retriability=Retriability.RETRIABLE)

        with patch.object(VirtualminGateway, "test_connection", return_value=inner) as connection:
            result = service.create_virtualmin_account(creation_data)

        assert isinstance(result, Err)
        self.assertEqual(
            result.unwrap_err(), "Pre-flight validation failed: Server health check failed: connect timeout"
        )
        self.assertEqual(result.retriability, Retriability.RETRIABLE)
        connection.assert_called_once()
        account = VirtualminAccount.objects.get(service=hosting)
        self.assertEqual(account.status, "error")
        self.assertEqual(VirtualminProvisioningJob.objects.get(account=account).status, "failed")

    def test_server_statistics_preserves_gateway_retriability(self) -> None:
        server = MagicMock()
        server.hostname = "stats.example.com"
        gateway = MagicMock()
        gateway.get_server_info.return_value = Err("rate limited", retriability=Retriability.RETRIABLE)

        with (
            # The migration guard runs a real query; MagicMock servers cannot satisfy it.
            patch("apps.provisioning.virtualmin_drain_service.server_has_active_migration", return_value=False),
            patch("apps.provisioning.virtualmin_service.VirtualminProvisioningService") as service_cls,
        ):
            service_cls.return_value._get_gateway.return_value = gateway
            result = VirtualminServerManagementService().update_server_statistics(server)

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.RETRIABLE)

    def test_domain_conflict_check_fails_closed_with_gateway_retriability(self) -> None:
        service = VirtualminProvisioningService()
        account = MagicMock()
        account.domain = "example.com"
        account.virtualmin_username = "owner"
        gateway = MagicMock()
        gateway.list_domains_with_owners.return_value = Err(
            "cannot inspect domains", retriability=Retriability.RETRIABLE
        )

        result = service._check_domain_conflicts(account, gateway)

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.RETRIABLE)

    def test_template_check_fails_closed_with_gateway_retriability(self) -> None:
        service = VirtualminProvisioningService()
        account = MagicMock()
        account.template_name = "Default"
        gateway = MagicMock()
        gateway.list_templates.return_value = Err("bad ACL", retriability=Retriability.NOT_RETRIABLE)

        result = service._check_template_availability(account, gateway)

        assert isinstance(result, Err)
        self.assertEqual(result.retriability, Retriability.NOT_RETRIABLE)
