"""The service page facts the customer detail API returns (#787 PR 2, commit 1).

The page shows each fact once, from the API: the renewal date (the subscription's current period
end), the price for the actual billing cycle with its VAT, the money due now, why a service is
suspended, a scheduled end, and one row per domain. The portal computes none of them.
"""

from __future__ import annotations

import json
from datetime import timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import patch

from django.utils import timezone

from apps.billing.currency_models import Currency
from apps.billing.invoice_models import Invoice, InvoiceLine
from apps.billing.metering_models import BillingCycle
from apps.billing.payment_models import Payment
from apps.billing.proforma_models import ProformaInvoice, ProformaLine
from apps.billing.subscription_models import Subscription
from apps.common.financial_arithmetic import calculate_line_totals
from apps.common.utils import operator_local_date
from apps.customers.models import Customer
from apps.domains.models import Domain
from apps.products.models import Product
from apps.provisioning import sftp_allowlist
from apps.provisioning.relationship_models import ServiceDomain
from apps.provisioning.service_models import Service
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminServer
from apps.users.models import CustomerMembership, User
from tests.helpers.service_domains import ServiceDomainsFixture

SECRET_SHAPED = ("fingerprint", "sftp", "password", "allowed_network", "mysql")


def keys(value: Any) -> list[str]:
    """Every key in a JSON-like value, at any depth."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.append(str(key))
            found.extend(keys(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(keys(item))
    return found


class ServicePageFactsTests(ServiceDomainsFixture):
    def setUp(self) -> None:
        self.currency = Currency.objects.get(code="RON")
        self.product = Product.objects.create(slug="page-facts", name="Page facts", product_type="hosting")
        self.number = 0

    def _detail(self) -> dict[str, Any]:
        response = self.portal_post(f"/api/services/{self.service.pk}/", self._body())
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["data"]

    def _service(self) -> dict[str, Any]:
        return self._detail()["service"]

    def _subscription(self, **values: Any) -> Subscription:
        period_end = values.pop("current_period_end", timezone.now() + timedelta(days=20))
        defaults: dict[str, Any] = {
            "customer": self.customer,
            "product": self.product,
            "currency": self.currency,
            "service": self.service,
            "subscription_number": "SUB-PAGE-FACTS",
            "status": "active",
            "billing_cycle": "monthly",
            "unit_price_cents": 1000,
            "quantity": 1,
            "current_period_start": period_end - timedelta(days=30),
            "current_period_end": period_end,
            # The next invoice is generated before the paid period ends: a different date on purpose.
            "next_billing_date": period_end - timedelta(days=7),
        }
        defaults.update(values)
        return Subscription.objects.create(**defaults)

    def _invoice(self, *, services: list[Service], status: str, due_in_days: int, total_cents: int = 10_000) -> Invoice:
        self.number += 1
        invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number=f"INV-787-{self.number:03d}",
            status="draft",
            subtotal_cents=total_cents,
            total_cents=total_cents,
        )
        for service in services:
            InvoiceLine.objects.create(
                invoice=invoice,
                kind="service",
                service=service,
                description=f"Hosting {service.pk}",
                unit_price_cents=total_cents // len(services),
                line_total_cents=total_cents // len(services),
            )
        now = timezone.now()
        # The state the issuing path leaves: issued, with a due date (overdue once it has passed).
        Invoice.objects.filter(pk=invoice.pk).update(
            status=status, issued_at=now - timedelta(days=40), due_at=now + timedelta(days=due_in_days)
        )
        invoice.refresh_from_db()
        self.assertEqual(invoice.status, status)
        return invoice

    def test_the_renewal_date_is_the_end_of_the_paid_period_not_the_next_invoice(self) -> None:
        subscription = self._subscription()
        service = self._service()
        self.assertEqual(service["renews_on"], operator_local_date(subscription.current_period_end).isoformat())
        self.assertNotEqual(service["renews_on"], service["next_billing_date"])

    def test_a_service_without_a_subscription_has_no_renewal_date(self) -> None:
        self.assertIsNone(self._service()["renews_on"])

    def test_only_a_subscription_that_will_renew_has_a_renewal_date(self) -> None:
        # The recurring billing's own rule: only these renew, so only these get "Renews <date>" on the page.
        subscription = self._subscription()
        ended = timezone.now()
        stops = {
            "cancelled now": ({"status": "cancelled", "ended_at": ended}, {}),
            "a scheduled cancellation that took effect": (
                {"status": "cancelled", "cancel_at_period_end": True, "ended_at": ended},
                {},
            ),
            "a scheduled cancellation": ({"cancel_at_period_end": True}, {}),
            "expired": ({"status": "expired", "ended_at": ended}, {}),
            "paused": ({"status": "paused"}, {}),
            "past due": ({"status": "past_due"}, {}),
            "not activated yet": ({"status": "pending"}, {}),
            "auto-renew off": ({}, {"auto_renew": False}),
            "a terminated service": ({}, {"status": "terminated"}),
        }
        renewing = {"status": "active", "cancel_at_period_end": False, "ended_at": None}
        for case, (values, service_values) in stops.items():
            with self.subTest(case=case):
                Subscription.objects.filter(pk=subscription.pk).update(**{**renewing, **values})
                Service.objects.filter(pk=self.service.pk).update(
                    **{"auto_renew": True, "status": "active", **service_values}
                )
                self.assertIsNone(self._service()["renews_on"])
        Service.objects.filter(pk=self.service.pk).update(auto_renew=True, status="active")
        for status in ("active", "trialing"):
            with self.subTest(status=status):
                Subscription.objects.filter(pk=subscription.pk).update(**{**renewing, "status": status})
                self.assertEqual(
                    self._service()["renews_on"], operator_local_date(subscription.current_period_end).isoformat()
                )
        Service.objects.filter(pk=self.service.pk).update(status="suspended")
        self.assertIsNotNone(self._service()["renews_on"])  # a suspended service still renews

    def test_the_price_is_for_the_actual_billing_cycle_with_its_vat_and_total(self) -> None:
        Service.objects.filter(pk=self.service.pk).update(billing_cycle="quarterly", price=Decimal("30.00"))
        with patch("apps.api.services.serializers.preview_customer_vat_rate", return_value=Decimal("0.21")):
            price = self._service()["cycle_price"]
        self.assertEqual(
            price,
            {"net_cents": 3000, "vat_cents": 630, "total_cents": 3630, "currency": "RON", "cycle": "quarterly"},
        )

    def test_a_half_cent_of_vat_rounds_the_way_invoice_lines_round_it(self) -> None:
        Service.objects.filter(pk=self.service.pk).update(price=Decimal("10.50"))
        with patch("apps.api.services.serializers.preview_customer_vat_rate", return_value=Decimal("0.21")):
            price = self._service()["cycle_price"]
        expected = calculate_line_totals(1050, Decimal("0.21"))
        self.assertEqual((price["vat_cents"], price["total_cents"]), (expected.tax_cents, expected.line_total_cents))
        self.assertEqual((price["vat_cents"], price["total_cents"]), (220, 1270))  # 220.5 to even

    def test_the_amount_due_is_each_overdue_invoice_for_this_service_at_its_remaining_balance(self) -> None:
        partly_paid = self._invoice(services=[self.service], status="issued", due_in_days=-5)
        Payment.objects.create(
            customer=self.customer,
            invoice=partly_paid,
            currency=self.currency,
            status="succeeded",
            payment_method="bank_transfer",
            amount_cents=4_000,
        )
        shared = self._invoice(services=[self.service, self.other_service], status="overdue", due_in_days=-30)
        self._invoice(services=[self.other_service], status="overdue", due_in_days=-30)  # another service's
        self._invoice(services=[self.service], status="issued", due_in_days=10)  # not due yet
        self._invoice(services=[self.service], status="paid", due_in_days=-30)

        due = self._service()["amount_due"]

        self.assertEqual(
            sorted(due["documents"], key=lambda item: item["number"]),
            [
                {
                    "kind": "invoice",
                    "number": partly_paid.number,
                    "remaining_cents": 6_000,
                    "currency": "RON",
                    "due_on": operator_local_date(partly_paid.due_at).isoformat(),
                },
                {
                    "kind": "invoice",
                    "number": shared.number,
                    "remaining_cents": 10_000,
                    "currency": "RON",
                    "due_on": operator_local_date(shared.due_at).isoformat(),
                },
            ],
        )
        self.assertIsNone(due["pause_on"])

    def test_billing_facts_are_only_for_owners_and_billing_members(self) -> None:
        self._invoice(services=[self.service, self.other_service], status="overdue", due_in_days=-30)
        for role, visible in (("owner", True), ("billing", True), ("tech", False), ("viewer", False)):
            with self.subTest(role=role):
                member = User.objects.create_user(email=f"page-facts-{role}@example.com")
                CustomerMembership.objects.create(user=member, customer=self.customer, role=role, is_active=True)
                response = self.portal_post(
                    f"/api/services/{self.service.pk}/", {"customer_id": self.customer.pk, "user_id": member.pk}
                )
                self.assertEqual(response.status_code, 200, response.content)
                due = response.json()["data"]["service"]["amount_due"]
                self.assertIs(due is not None, visible)
                if not visible:
                    self.assertNotIn("INV-787", response.content.decode())

    def test_the_pause_date_comes_only_from_a_running_grace_period(self) -> None:
        self._invoice(services=[self.service], status="overdue", due_in_days=-3)
        grace_end = timezone.now() + timedelta(days=4)
        self._subscription(status="past_due", grace_period_ends_at=grace_end)
        self.assertEqual(self._service()["amount_due"]["pause_on"], operator_local_date(grace_end).isoformat())

    def _proforma(self, number: str, total_cents: int, *, status: str = "sent") -> ProformaInvoice:
        proforma = ProformaInvoice.objects.create(
            customer=self.customer, currency=self.currency, number=number, total_cents=total_cents
        )
        ProformaLine.objects.create(proforma=proforma, kind="service", service=self.service, description=number)
        ProformaInvoice.objects.filter(pk=proforma.pk).update(status=status)  # the state its own flow leaves
        return proforma

    def test_a_renewal_grace_without_an_invoice_names_the_unpaid_renewal_and_the_pause_date(self) -> None:
        grace_end = timezone.now() + timedelta(days=5)
        subscription = self._subscription(status="past_due", grace_period_ends_at=grace_end)
        renewal = self._proforma("PRO-787-001", 1_210)
        BillingCycle.objects.create(
            subscription=subscription,
            period_start=subscription.current_period_start,
            period_end=subscription.current_period_end,
            collection_status="past_due",
            proforma=renewal,
        )
        self._proforma("PRO-787-UPGRADE", 9_999, status="accepted")  # a cancelled plan change's, never a renewal
        BillingCycle.objects.create(  # the next renewal, prepared early: not due yet
            subscription=subscription,
            period_start=subscription.current_period_end,
            period_end=subscription.current_period_end + timedelta(days=30),
            collection_status="prepared",
            proforma=self._proforma("PRO-787-NEXT", 1_210),
        )
        due = self._service()["amount_due"]
        self.assertEqual(
            due,
            {
                "documents": [
                    {
                        "kind": "proforma",
                        "number": "PRO-787-001",
                        "remaining_cents": 1_210,
                        "currency": "RON",
                        "due_on": None,
                    }
                ],
                "pause_on": operator_local_date(grace_end).isoformat(),
            },
        )

    def test_an_expired_grace_promises_no_pause_date_but_keeps_the_overdue_invoice(self) -> None:
        overdue = self._invoice(services=[self.service], status="overdue", due_in_days=-20)
        subscription = self._subscription(status="past_due", grace_period_ends_at=timezone.now() - timedelta(hours=1))
        BillingCycle.objects.create(
            subscription=subscription,
            period_start=subscription.current_period_start,
            period_end=subscription.current_period_end,
            collection_status="past_due",
            proforma=self._proforma("PRO-787-002", 1_210),
        )
        due = self._service()["amount_due"]
        self.assertIsNone(due["pause_on"])
        self.assertEqual([document["number"] for document in due["documents"]], [overdue.number])

    def test_an_overdue_usage_invoice_counts_although_its_lines_name_no_service(self) -> None:
        subscription = self._subscription()
        usage = self._invoice(services=[self.service], status="issued", due_in_days=-2)
        InvoiceLine.objects.filter(invoice=usage).update(service=None)  # usage lines name no service
        BillingCycle.objects.create(
            subscription=subscription,
            period_start=subscription.current_period_start,
            period_end=subscription.current_period_end,
            usage_invoice=usage,
        )
        due = self._service()["amount_due"]
        self.assertEqual([document["number"] for document in due["documents"]], [usage.number])

    def test_nothing_due_reads_as_none(self) -> None:
        self._invoice(services=[self.service], status="paid", due_in_days=-30)
        self.assertIsNone(self._service()["amount_due"])

    def test_a_suspension_says_when_and_why_without_the_staff_text(self) -> None:
        since = timezone.now() - timedelta(days=2)
        cases = [
            ("payment_overdue", "unpaid"),
            ("customer_suspended", "account"),
            ("staff_account_suspend", "policy"),
            ("Order ORD-9 cancelled by staff note", "other"),
        ]
        for stored, reason in cases:
            with self.subTest(stored=stored):
                Service.objects.filter(pk=self.service.pk).update(
                    status="suspended", suspended_at=since, suspension_reason=stored
                )
                detail = self._detail()
                self.assertEqual(
                    detail["service"]["suspension"],
                    {"since": operator_local_date(since).isoformat(), "reason": reason},
                )
                self.assertNotIn("suspension_reason", detail["service"])
                if reason == "other":
                    self.assertNotIn("ORD-9", str(detail))

    def test_an_active_service_has_no_suspension(self) -> None:
        self.assertIsNone(self._service()["suspension"])

    def test_a_scheduled_cancellation_gives_the_end_date(self) -> None:
        subscription = self._subscription(cancel_at_period_end=True)
        self.assertEqual(self._service()["ends_on"], operator_local_date(subscription.current_period_end).isoformat())

    def test_no_scheduled_cancellation_means_no_end_date(self) -> None:
        self._subscription()
        self.assertIsNone(self._service()["ends_on"])

    def test_a_transferred_service_shows_none_of_the_previous_customers_dates(self) -> None:
        previous = Customer.objects.create(name="Previous owner", primary_email="previous@example.com")
        self._subscription(customer=previous, cancel_at_period_end=True)
        Domain.objects.filter(pk=self.primary.domain_id).update(
            customer=previous, expires_at=timezone.now() + timedelta(days=10)
        )
        with patch("apps.api.services.serializers.primary_dns_status", return_value=("wp8-example.com", None)):
            service = self._service()
        self.assertIsNone(service["renews_on"])
        self.assertIsNone(service["ends_on"])
        rows = {row["name"]: row for row in service["domains"]}
        self.assertIsNone(rows["wp8-example.com"]["registration_expires_on"])

    def test_one_row_per_domain_and_only_the_primary_has_an_observed_dns_state(self) -> None:
        addon_domain = Domain.objects.create(
            name="wp8-addon.com",
            customer=self.customer,
            tld=self.primary.domain.tld,
            registrar=self.primary.domain.registrar,
            status="active",
            expires_at=timezone.now() + timedelta(days=30),
        )
        ServiceDomain.objects.create(service=self.service, domain=addon_domain, domain_type="addon")
        Domain.objects.filter(pk=self.primary.domain_id).update(expires_at=timezone.now() + timedelta(days=200))
        observed = ("wp8-example.com", {"state": "healthy", "stale": False})
        with patch("apps.api.services.serializers.primary_dns_status", return_value=observed):
            rows = {row["name"]: row for row in self._service()["domains"]}

        self.assertEqual(rows["wp8-example.com"]["dns"], "connected")
        self.assertTrue(rows["wp8-example.com"]["is_primary"])
        self.assertIsNone(rows["wp8-example.com"]["registration_expires_on"])
        self.assertEqual(rows["wp8-addon.com"]["dns"], "unknown")
        self.assertFalse(rows["wp8-addon.com"]["is_primary"])
        self.assertEqual(
            rows["wp8-addon.com"]["registration_expires_on"],
            operator_local_date(addon_domain.expires_at).isoformat(),
        )
        self.assertEqual(rows["blog.wp8-example.com"]["dns"], "unknown")
        for row in rows.values():
            self.assertNotIn("ssl", " ".join(row))

    def test_the_primary_row_comes_first_even_when_an_addon_was_bound_earlier(self) -> None:
        self.service.domains.all().delete()
        tld, registrar = self.primary.domain.tld, self.primary.domain.registrar
        early = Domain.objects.create(
            name="wp8-early-addon.com", customer=self.customer, tld=tld, registrar=registrar, status="active"
        )
        ServiceDomain.objects.create(service=self.service, domain=early, domain_type="addon")
        ServiceDomain.objects.create(service=self.service, domain=self.primary.domain)
        observed = ("wp8-example.com", {"state": "healthy", "stale": False})
        with patch("apps.api.services.serializers.primary_dns_status", return_value=observed):
            names = [row["name"] for row in self._service()["domains"]]
        self.assertEqual(names, ["wp8-example.com", "wp8-early-addon.com"])

    def test_a_registration_expiry_belongs_to_its_registered_name_only(self) -> None:
        self.service.domains.all().delete()
        tld, registrar = self.primary.domain.tld, self.primary.domain.registrar
        soon = timezone.now() + timedelta(days=12)
        Domain.objects.filter(pk=self.primary.domain_id).update(expires_at=soon)  # wp8-example.com, unbound now
        parent = Domain.objects.create(
            name="wp8-parent.com",
            customer=self.customer,
            tld=tld,
            registrar=registrar,
            status="active",
            expires_at=soon,
        )
        ServiceDomain.objects.create(service=self.service, domain=parent, domain_type="subdomain", subdomain="shop")
        other = Customer.objects.create(name="Someone else", primary_email="else@example.com")
        foreign = Domain.objects.create(
            name="wp8-foreign.com", customer=other, tld=tld, registrar=registrar, status="active", expires_at=soon
        )
        ServiceDomain.objects.create(service=self.service, domain=foreign, domain_type="addon")
        with patch("apps.api.services.serializers.primary_dns_status", return_value=("wp8-example.com", None)):
            rows = {row["name"]: row for row in self._service()["domains"]}
        self.assertEqual(rows["wp8-example.com"]["registration_expires_on"], operator_local_date(soon).isoformat())
        self.assertIsNone(rows["shop.wp8-parent.com"]["registration_expires_on"])
        self.assertIsNone(rows["wp8-foreign.com"]["registration_expires_on"])

    def test_a_provisioned_primary_without_a_domain_binding_still_has_its_row(self) -> None:
        self.service.domains.all().delete()
        observed = ("wp8-plain.com", {"state": "healthy", "stale": False})
        with patch("apps.api.services.serializers.primary_dns_status", return_value=observed):
            domains = self._service()["domains"]
        self.assertEqual(
            domains,
            [
                {
                    "name": "wp8-plain.com",
                    "domain_type": "primary",
                    "is_primary": True,
                    "dns": "connected",
                    "registration_expires_on": None,
                }
            ],
        )

    def test_a_primary_binding_for_another_name_never_gets_the_accounts_observation(self) -> None:
        observed = ("wp8-real.com", {"state": "healthy", "stale": False})
        with patch("apps.api.services.serializers.primary_dns_status", return_value=observed):
            domains = self._service()["domains"]
        self.assertEqual(domains[0]["name"], "wp8-real.com")
        self.assertEqual(domains[0]["dns"], "connected")
        mismatched = next(row for row in domains if row["name"] == "wp8-example.com")
        self.assertEqual((mismatched["is_primary"], mismatched["dns"]), (False, "unknown"))

    def test_the_primary_dns_state_keeps_unknown_stale_and_problem_apart(self) -> None:
        for observed, shown in (
            ({"state": "broken", "stale": False}, "problem"),
            ({"state": "unknown", "stale": False}, "unknown"),
            ({"state": "unknown", "stale": True}, "stale"),
            ({"state": "not_applicable", "stale": True}, "not_applicable"),
            (None, "not_applicable"),
        ):
            with (
                self.subTest(observed=observed),
                patch("apps.api.services.serializers.primary_dns_status", return_value=("wp8-example.com", observed)),
            ):
                rows = {row["name"]: row for row in self._service()["domains"]}
                self.assertEqual(rows["wp8-example.com"]["dns"], shown)

    def test_the_hardcoded_uptime_is_gone_from_both_usage_answers(self) -> None:
        self.assertNotIn("uptime_percentage", self._detail()["usage_trends"])
        response = self.portal_post(f"/api/services/{self.service.pk}/usage/", self._body())
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn("uptime_percentage", str(response.json()))

    def test_no_file_access_or_database_fact_is_in_the_detail(self) -> None:
        self._subscription()
        server = VirtualminServer.objects.create(name="Facts node", hostname="facts-node.internal")
        account = VirtualminAccount.objects.create(
            service=self.service,
            domain="wp8-example.com",
            virtualmin_username="sentinel-vm-user",
            server=server,
            status="active",
            provisioned_at=timezone.now(),
        )
        self.assertTrue(sftp_allowlist.add_network(account.pk, "1.2.3.4").is_ok())
        detail = self._detail()
        text = json.dumps(detail)
        offending = [key for key in keys(detail) if any(part in key.lower() for part in SECRET_SHAPED)]
        self.assertEqual(offending, [])
        # The legacy public "username" (the service's own) and the database count stay; the account's native
        # login, its allowed addresses and the node never appear.
        for sentinel in ("sentinel-vm-user", "1.2.3.4", "facts-node.internal"):
            self.assertNotIn(sentinel, text)
