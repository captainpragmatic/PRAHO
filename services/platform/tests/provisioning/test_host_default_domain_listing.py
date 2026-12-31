"""Virtualmin's own host-default domain is not a customer domain.

The installer creates it for the node's hostname to carry the panel certificate (#436): a top-level server owned by
Virtualmin's reserved `_hostname` user, named the node's FQDN. The node side leaves it out of tenant checks
(praho-tenant-policy.pl `tenant_host_default`) and quota probes (praho_hosting_node.py). Platform's views and counts
must too: the server page, the server statistics and the account sync. It is recognised only by all three markers,
never by its name or owner alone, so a row that matches partly stays a customer domain (fails closed).
"""

from __future__ import annotations

from typing import Any

from django.test import SimpleTestCase
from django.urls import reverse

from apps.provisioning.models import Service
from apps.provisioning.virtualmin_gateway import is_customer_domain_row
from apps.provisioning.virtualmin_models import VirtualminAccount
from apps.provisioning.virtualmin_service import VirtualminServerManagementService
from tests.provisioning.test_account_name_listing import _recorded_row
from tests.provisioning.test_cov_provisioning_services_creation import VirtualminServiceCoverageCase
from tests.provisioning.test_cov_virtualmin_views_servers import VirtualminViewsFixture

NODE = "node-01.example.net"


def _host_default_row(name: str) -> dict[str, Any]:
    """As the 8.3 listing records it: a top-level server owned by `_hostname`, named the node's FQDN."""
    row = _recorded_row(name, "_hostname")
    row["values"]["type"] = ["Top-level server"]
    return row


def _enabled(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for row in rows:
        row["values"]["status"] = ["Enabled"]
        row["values"].pop("disabled", None)
    return rows


class HostDefaultRowTests(SimpleTestCase):
    def setUp(self) -> None:
        self.row = {"domain": NODE, "username": "_hostname", "type": "Top-level server"}

    def test_the_host_default_domain_of_this_node_is_not_a_customer_domain(self) -> None:
        self.assertFalse(is_customer_domain_row(self.row, server_hostname=NODE))
        # The hostname is compared without case.
        self.assertFalse(is_customer_domain_row(self.row, server_hostname=NODE.upper()))
        self.assertFalse(is_customer_domain_row({**self.row, "domain": NODE.upper()}, server_hostname=NODE))

    def test_a_row_that_matches_only_partly_stays_a_customer_domain(self) -> None:
        for row in (
            {**self.row, "domain": "shop.example.com"},  # `_hostname` owning another name
            {**self.row, "domain": f"www.{NODE}"},
            {**self.row, "username": "customer"},  # a customer whose domain is the node's name
            {**self.row, "username": "_hostname2"},
            {**self.row, "type": ""},  # an untyped row proves nothing
        ):
            with self.subTest(row=row):
                self.assertTrue(is_customer_domain_row(row, server_hostname=NODE))

    def test_without_the_servers_hostname_nothing_changes(self) -> None:
        self.assertTrue(is_customer_domain_row(self.row))
        self.assertTrue(is_customer_domain_row(self.row, server_hostname=""))


class ServerPageTests(VirtualminViewsFixture):
    def test_the_server_page_leaves_the_host_default_domain_out(self) -> None:
        self.payload["data"] = [
            _recorded_row(self.account.domain, self.account.virtualmin_username),
            _host_default_row(self.server.hostname.upper()),
            _host_default_row("parked.example.com"),  # `_hostname` owning another name is still listed
        ]
        response = self.client.get(reverse("provisioning:virtualmin_server_detail", args=[self.server.pk]))
        self.assertEqual(
            [row["domain"] for row in response.context["actual_domains"]], [self.account.domain, "parked.example.com"]
        )
        self.assertIsNone(response.context["domains_error"])


class StatisticsTests(VirtualminServiceCoverageCase):
    def test_server_statistics_do_not_count_the_host_default_domain(self) -> None:
        self.payloads["list-domains"] = {
            "status": "success",
            "data": [
                _recorded_row("one.example.com", "one"),
                _recorded_row("two.example.com", "two"),
                _host_default_row(self.server.hostname),
                _host_default_row("parked.example.com"),
            ],
        }
        result = VirtualminServerManagementService().update_server_statistics(self.server)
        self.assertEqual(result.unwrap()["domain_count"], 3)
        self.server.refresh_from_db()
        self.assertEqual(self.server.current_domains, 3)


class AccountSyncTests(VirtualminViewsFixture):
    def test_the_sync_neither_counts_nor_reports_nor_imports_the_host_default_domain(self) -> None:
        # A service whose username is `_hostname` (the model does not forbid it) would otherwise get an account
        # for the node's own panel domain.
        Service.objects.create(
            customer=self.service.customer,
            service_plan=self.service.service_plan,
            currency=self.service.currency,
            service_name="Hand-entered",
            domain="hand.example.com",
            username="_hostname",
            price=self.service.price,
            status="active",
        )
        self.payload["data"] = _enabled(
            [
                _recorded_row(self.account.domain, self.account.virtualmin_username),
                _host_default_row(self.server.hostname),
            ]
        )
        with self.assertLogs("apps.provisioning.virtualmin_views", level="INFO") as logs:
            response = self.client.post(reverse("provisioning:virtualmin_accounts_sync"), follow=True)

        self.assertFalse(VirtualminAccount.objects.filter(virtualmin_username="_hostname").exists())
        self.assertFalse(VirtualminAccount.objects.filter(domain=self.server.hostname).exists())
        self.assertNotIn("_hostname", self.messages(response))
        completed = next(line for line in logs.output if "[AccountSync] Completed" in line)
        self.assertIn("'accounts_found': 1,", completed)
        # The customer's own account is still synced.
        self.account.refresh_from_db()
        self.assertEqual(self.account.domains, [self.account.domain])
        self.assertIn("'accounts_updated': 1,", completed)

    def test_without_a_service_only_a_hostname_owned_row_with_another_name_is_reported(self) -> None:
        self.payload["data"] = _enabled(
            [_host_default_row(self.server.hostname), _host_default_row("parked.example.com")]
        )
        response = self.client.post(reverse("provisioning:virtualmin_accounts_sync"), follow=True)
        shown = self.messages(response)
        self.assertIn("1 unassigned account(s)", shown)
        self.assertIn("_hostname (parked.example.com", shown)
        self.assertNotIn(self.server.hostname, shown)
