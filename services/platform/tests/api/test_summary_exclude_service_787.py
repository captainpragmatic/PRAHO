"""The account summaries leave out the service page's own conditions when asked (#787).

The service page shows its suspension, its warnings and its overdue invoices in its attention region,
so the account banner beside it must not repeat them. Every condition still shows exactly once: what
the page does not show (another service's, a shared invoice) stays in the banner.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.utils import timezone

from apps.billing.currency_models import Currency
from apps.billing.invoice_models import Invoice, InvoiceLine
from apps.billing.metering_models import BillingCycle
from apps.billing.subscription_models import Subscription
from apps.products.models import Product
from apps.provisioning.service_models import Service
from tests.helpers.service_domains import ServiceDomainsFixture


class SummaryExcludeServiceTests(ServiceDomainsFixture):
    def setUp(self) -> None:
        self.currency = Currency.objects.get(code="RON")
        self.number = 0
        self.second = Service.objects.create(
            customer=self.customer,
            service_plan=self.service.service_plan,
            currency=self.currency,
            service_name="Second hosting",
            username="domains-second",
            price=self.service.price,
            status="active",
        )

    def _summary(self, path: str, **extra: Any) -> tuple[int, dict[str, Any]]:
        response = self.portal_post(path, {**self._body(), **extra})
        return response.status_code, response.json()

    def _services(self, **extra: Any) -> dict[str, Any]:
        status, body = self._summary("/api/services/summary/", **extra)
        self.assertEqual(status, 200, body)
        return body["data"]["summary"]

    def _billing(self, **extra: Any) -> dict[str, Any]:
        status, body = self._summary("/api/billing/summary/", **extra)
        self.assertEqual(status, 200, body)
        return body["summary"]

    def _invoice(self, *services: Service | None, status: str = "overdue") -> Invoice:
        self.number += 1
        invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number=f"INV-787X-{self.number:03d}",
            status="draft",
            subtotal_cents=10_000,
            total_cents=10_000,
        )
        for service in services:
            InvoiceLine.objects.create(
                invoice=invoice,
                kind="service",
                service=service,
                description="Hosting",
                unit_price_cents=10_000 // len(services),
                line_total_cents=10_000 // len(services),
            )
        now = timezone.now()
        Invoice.objects.filter(pk=invoice.pk).update(
            status=status, issued_at=now - timedelta(days=40), due_at=now - timedelta(days=10)
        )
        invoice.refresh_from_db()
        self.assertEqual(invoice.status, status)
        return invoice

    def test_the_pages_own_suspension_leaves_the_banner_and_another_services_stays(self) -> None:
        Service.objects.filter(pk__in=[self.service.pk, self.second.pk]).update(status="suspended")
        self.assertEqual(self._services()["suspended_services"], 2)
        excluded = self._services(exclude_service_id=self.service.pk)
        self.assertEqual(excluded["suspended_services"], 1)
        self.assertEqual(excluded["total_services"], 2)  # the totals still count every service

    def test_expiring_soon_is_not_shown_on_the_page_so_it_stays_in_the_banner(self) -> None:
        Service.objects.filter(pk=self.service.pk).update(expires_at=timezone.now() + timedelta(days=5))
        self.assertEqual(self._services(exclude_service_id=self.service.pk)["expiring_soon"], 1)

    def test_an_overdue_invoice_only_for_this_service_leaves_the_banner(self) -> None:
        self._invoice(self.service)
        self.assertEqual(self._billing()["overdue_invoices"], 1)
        self.assertEqual(self._billing(exclude_service_id=self.service.pk)["overdue_invoices"], 0)

    def test_a_shared_invoice_and_another_services_invoice_stay_in_the_banner(self) -> None:
        self._invoice(self.service, self.second)
        self._invoice(self.second)
        self.assertEqual(self._billing(exclude_service_id=self.service.pk)["overdue_invoices"], 2)

    def test_an_invoice_with_an_unattributed_line_stays_in_the_banner(self) -> None:
        self._invoice(self.service, None)
        self.assertEqual(self._billing(exclude_service_id=self.service.pk)["overdue_invoices"], 1)

    def test_this_services_overdue_usage_invoice_leaves_the_banner(self) -> None:
        product = Product.objects.create(slug="summary-787", name="Summary", product_type="hosting")
        end = timezone.now() + timedelta(days=20)
        subscription = Subscription.objects.create(
            customer=self.customer,
            product=product,
            currency=self.currency,
            service=self.service,
            subscription_number="SUB-SUMMARY-787",
            status="active",
            billing_cycle="monthly",
            unit_price_cents=1000,
            quantity=1,
            current_period_start=end - timedelta(days=30),
            current_period_end=end,
            next_billing_date=end - timedelta(days=7),
        )
        usage = self._invoice(None)  # usage lines name no service
        BillingCycle.objects.create(
            subscription=subscription,
            period_start=subscription.current_period_start,
            period_end=subscription.current_period_end,
            usage_invoice=usage,
        )
        self.assertEqual(self._billing()["overdue_invoices"], 1)
        self.assertEqual(self._billing(exclude_service_id=self.service.pk)["overdue_invoices"], 0)
        # The same usage invoice is still counted on another service's page.
        self.assertEqual(self._billing(exclude_service_id=self.second.pk)["overdue_invoices"], 1)

    def test_only_the_customers_own_service_can_be_excluded(self) -> None:
        for path in ("/api/services/summary/", "/api/billing/summary/"):
            with self.subTest(path=path):
                foreign, body = self._summary(path, exclude_service_id=self.other_service.pk)
                self.assertEqual(foreign, 404, body)
                missing, _ = self._summary(path, exclude_service_id=999_999)
                self.assertEqual(missing, 404)
                for malformed in ("x", True, -1, [self.service.pk], "²", "9" * 5000, 10**30):
                    with self.subTest(malformed=malformed):
                        status, _ = self._summary(path, exclude_service_id=malformed)
                        self.assertEqual(status, 400)
