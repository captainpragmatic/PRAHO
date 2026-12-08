"""The order edit page refreshes its financial summary from a partial, not a whole page (#206).

orders-items.js re-parsed the full order page with DOMParser to lift `#financial-summary` out of it.
The page carries nonce'd style elements whose nonce belongs to that other response, so every refresh
reported style-src-elem violations under the strict CSP. The summary request now gets only the partial.
"""

from django.test import TestCase
from django.urls import reverse

from apps.billing.models import Currency
from apps.customers.models import Customer
from apps.orders.models import Order
from apps.users.models import User


class OrderFinancialSummaryRefreshTests(TestCase):
    def setUp(self) -> None:
        currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        customer = Customer.objects.create(name="Summary", primary_email="summary@example.test")
        self.order = Order.objects.create(customer=customer, currency=currency, order_number="SUMMARY-1")
        staff = User.objects.create_user(email="summary-staff@example.test", is_staff=True, staff_role="admin")
        self.client.force_login(staff)
        self.url = reverse("orders:order_detail", kwargs={"pk": self.order.pk})

    def test_the_summary_refresh_gets_only_the_summary(self) -> None:
        response = self.client.get(
            self.url, HTTP_HX_REQUEST="true", HTTP_HX_TARGET="financial-summary", HTTP_X_REQUESTED_WITH="XMLHttpRequest"
        )

        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertEqual(html.count('id="financial-summary"'), 1)
        self.assertNotIn("<style", html)
        self.assertNotIn("<html", html)

    def test_the_page_itself_is_unchanged(self) -> None:
        response = self.client.get(self.url)

        self.assertContains(response, 'id="financial-summary"', count=1)
        self.assertContains(response, "<html")
