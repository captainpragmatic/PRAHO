"""Shared rows for the customer SFTP allowlist tests (#787)."""

from __future__ import annotations

from decimal import Decimal
from itertools import count

from apps.billing.models import Currency
from apps.customers.models import Customer
from apps.provisioning.models import Service, ServicePlan
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminServer

_serial = count(1)


def make_server(profile: str = "virtualmin-web-only-v4", **fields: object) -> VirtualminServer:
    n = next(_serial)
    server = VirtualminServer.objects.create(
        name=f"sftp-node-{n}", hostname=f"sftp-node-{n}.example.test", api_username="api", status="active", **fields
    )
    VirtualminServer.objects.filter(pk=server.pk).update(security_policy_version=profile)
    server.refresh_from_db()
    return server


def make_account(server: VirtualminServer, domain: str | None = None, **fields: object) -> VirtualminAccount:
    n = next(_serial)
    domain = domain or f"sftp{n}.example.test"
    customer = Customer.objects.create(name=domain, customer_type="individual", primary_email=f"owner@{domain}")
    currency, _created = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
    plan = ServicePlan.objects.create(name=f"plan {domain}", plan_type="shared_hosting", price_monthly=Decimal("10"))
    service = Service.objects.create(
        customer=customer,
        currency=currency,
        service_plan=plan,
        service_name=domain,
        domain=domain,
        username=f"sftpuser{n}",
        billing_cycle="monthly",
        price=Decimal("10"),
        status="active",
    )
    values: dict[str, object] = {"status": "active", **fields}
    return VirtualminAccount.objects.create(
        domain=domain, server=server, virtualmin_username=domain.split(".", 1)[0], service=service, **values
    )
