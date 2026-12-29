"""The customer services API reports each service's renewal from its subscription (ADR-0039, #787).

The renewal is the subscription's next billing date, read through the reverse one-to-one. The
list and summary endpoints load it with the services, so a page of services costs the same
number of queries whatever its length.
"""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import patch

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIRequestFactory

from apps.api.services.serializers import ServiceListSerializer
from apps.api.services.views import customer_service_detail_api, customer_services_api, customer_services_summary_api
from apps.billing.currency_models import Currency
from apps.billing.subscription_models import Subscription
from apps.common.utils import operator_local_date
from apps.customers.models import Customer
from apps.products.models import Product
from apps.provisioning.service_models import Service, ServicePlan

AUTH = "apps.api.secure_auth.get_authenticated_customer"


class ServicesApiRenewalDateTests(TestCase):
    def setUp(self) -> None:
        self.customer = Customer.objects.create(name="Renewal customer", primary_email="r@example.com")
        self.plan = ServicePlan.objects.create(name="Plan", price_monthly=Decimal("10.00"))
        self.currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        self.product = Product.objects.create(slug="renewal-api", name="Renewal API", product_type="hosting")
        self.factory = APIRequestFactory()

    def _service(self, index: int, *, renews_in_days: int | None) -> Service:
        service = Service.objects.create(
            customer=self.customer,
            service_plan=self.plan,
            currency_id="RON",
            service_name=f"Hosting {index}",
            username=f"renew{index}",
            domain=f"renew{index}.example.com",
            price=Decimal("10.00"),
            status="active",
            activated_at=timezone.now() - timedelta(days=420),
        )
        if renews_in_days is not None:
            renews = timezone.now() + timedelta(days=renews_in_days)
            Subscription.objects.create(
                customer=self.customer,
                product=self.product,
                currency=self.currency,
                service=service,
                subscription_number=f"SUB-RENEW-{index}",
                status="active",
                billing_cycle="monthly",
                unit_price_cents=1000,
                quantity=1,
                current_period_start=renews - timedelta(days=30),
                current_period_end=renews,
                next_billing_date=renews,
            )
        return service

    def _post(self, view: Any, path: str, **kwargs: int) -> Any:
        request = self.factory.post(path, {}, format="json")
        with patch(AUTH, return_value=(self.customer, None)):
            return view(request, **kwargs)

    def _list_queries(self) -> int:
        with CaptureQueriesContext(connection) as captured:
            response = self._post(customer_services_api, "/api/services/")
        self.assertEqual(response.status_code, 200)
        return len(captured)

    def test_list_reports_each_subscription_date_and_none_without_one(self) -> None:
        with_subscription = self._service(1, renews_in_days=9)
        without_subscription = self._service(2, renews_in_days=None)

        response = self._post(customer_services_api, "/api/services/")

        self.assertEqual(response.status_code, 200)
        by_id = {row["id"]: row for row in response.data["data"]["services"]}
        expected = operator_local_date(with_subscription.subscription.next_billing_date).isoformat()
        self.assertEqual(by_id[with_subscription.id]["next_billing_date"], expected)
        self.assertIsNone(by_id[without_subscription.id]["next_billing_date"])

    def test_detail_reports_the_subscription_date(self) -> None:
        service = self._service(1, renews_in_days=20)

        response = self._post(customer_service_detail_api, "/api/services/1/", service_id=service.id)

        self.assertEqual(response.status_code, 200)
        expected = operator_local_date(service.subscription.next_billing_date).isoformat()
        self.assertEqual(response.data["data"]["service"]["next_billing_date"], expected)

    def test_list_query_count_does_not_grow_with_the_number_of_services(self) -> None:
        self._service(1, renews_in_days=5)
        one = self._list_queries()
        for index in range(2, 6):
            self._service(index, renews_in_days=5 + index)

        self.assertEqual(self._list_queries(), one)

    def test_summary_query_count_does_not_grow_with_the_number_of_services(self) -> None:
        self._service(1, renews_in_days=5)

        def summary_queries() -> int:
            with CaptureQueriesContext(connection) as captured:
                response = self._post(customer_services_summary_api, "/api/services/summary/")
            self.assertEqual(response.status_code, 200)
            return len(captured)

        one = summary_queries()
        for index in range(2, 6):
            self._service(index, renews_in_days=5 + index)

        self.assertEqual(summary_queries(), one)

    def test_a_batch_loaded_without_the_join_still_reads_subscriptions_in_one_query(self) -> None:
        def batch_queries() -> int:
            queryset = Service.objects.filter(customer=self.customer).select_related(
                "customer", "service_plan", "currency", "hosting_limits"
            )
            with CaptureQueriesContext(connection) as captured:
                rows = ServiceListSerializer(queryset, many=True).data
            self.assertTrue(all(row["next_billing_date"] for row in rows))
            return len(captured)

        self._service(1, renews_in_days=5)
        one = batch_queries()
        for index in range(2, 6):
            self._service(index, renews_in_days=5 + index)

        self.assertEqual(batch_queries(), one)
