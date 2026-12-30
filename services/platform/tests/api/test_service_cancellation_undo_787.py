"""A customer undoes a cancellation scheduled for the end of the paid period, and nothing wider (#787)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.utils import timezone

from apps.billing.currency_models import Currency
from apps.billing.subscription_models import Subscription
from apps.products.models import Product
from apps.provisioning.service_models import Service
from apps.users.models import CustomerMembership, PortalSession, User
from tests.helpers.portal_session import BoundSessionMixin, bound_fields, fresh_session
from tests.helpers.service_domains import ServiceDomainsFixture


class UndoScheduledCancellationTests(BoundSessionMixin, ServiceDomainsFixture):
    def setUp(self) -> None:
        self.currency = Currency.objects.get(code="RON")
        self.product = Product.objects.create(slug="undo-787", name="Undo", product_type="hosting")
        self.path = f"/api/services/{self.service.pk}/cancellation/undo/"

    def _subscription(self, **values: Any) -> Subscription:
        end = values.pop("current_period_end", timezone.now() + timedelta(days=20))
        defaults: dict[str, Any] = {
            "customer": self.customer,
            "product": self.product,
            "currency": self.currency,
            "service": self.service,
            "subscription_number": "SUB-UNDO-787",
            "status": "active",
            "billing_cycle": "monthly",
            "unit_price_cents": 1000,
            "quantity": 1,
            "current_period_start": end - timedelta(days=30),
            "current_period_end": end,
            "next_billing_date": end - timedelta(days=7),
            "next_proforma_at": end - timedelta(days=7),  # the renewal schedule a cancellation keeps
            "cancel_at_period_end": True,
            "cancelled_at": timezone.now(),
            "cancellation_reason": "too_expensive",
        }
        defaults.update(values)
        subscription = Subscription.objects.create(**defaults)
        Service.objects.filter(pk=self.service.pk).update(auto_renew=False)
        return subscription

    def _member(self, role: str) -> User:
        user = User.objects.create_user(email=f"undo-{role}@example.com")
        CustomerMembership.objects.create(user=user, customer=self.customer, role=role, is_active=True)
        return user

    def test_a_scheduled_cancellation_is_undone_and_the_service_renews_again(self) -> None:
        subscription = self._subscription()
        response = self.portal_post(self.path, self._body())
        self.assertEqual(response.status_code, 200, response.content)
        subscription.refresh_from_db()
        self.assertFalse(subscription.cancel_at_period_end)
        self.assertIsNone(subscription.cancelled_at)
        self.assertEqual(subscription.status, "active")
        self.service.refresh_from_db()
        self.assertTrue(self.service.auto_renew)
        detail = self.portal_post(f"/api/services/{self.service.pk}/", self._body()).json()["data"]["service"]
        self.assertIsNone(detail["ends_on"])
        self.assertEqual(response.json()["data"]["renews_on"], detail["renews_on"])

    def test_an_immediate_cancellation_is_refused_and_stays_cancelled(self) -> None:
        subscription = self._subscription(status="cancelled", cancel_at_period_end=False, ended_at=timezone.now())
        response = self.portal_post(self.path, self._body())
        self.assertEqual(response.status_code, 409, response.content)
        subscription.refresh_from_db()
        self.assertEqual(subscription.status, "cancelled")

    def test_a_cancellation_turned_immediate_after_it_was_scheduled_is_refused(self) -> None:
        # Scheduled, then cancelled now before the undo arrived: the flag remains, the status is final.
        subscription = self._subscription(status="cancelled", ended_at=timezone.now())
        response = self.portal_post(self.path, self._body())
        self.assertEqual(response.status_code, 409, response.content)
        subscription.refresh_from_db()
        self.assertEqual(subscription.status, "cancelled")
        self.assertTrue(subscription.cancel_at_period_end)

    def test_an_ended_period_or_an_expired_service_is_refused(self) -> None:
        cases = {
            "period ended": {"current_period_end": timezone.now() - timedelta(hours=1)},
            "past due": {"status": "past_due"},
        }
        for case, values in cases.items():
            with self.subTest(case=case):
                Subscription.objects.filter(service=self.service).delete()
                subscription = self._subscription(**values)
                response = self.portal_post(self.path, self._body())
                self.assertEqual(response.status_code, 409, response.content)
                subscription.refresh_from_db()
                self.assertTrue(subscription.cancel_at_period_end)
        Subscription.objects.filter(service=self.service).delete()
        subscription = self._subscription()
        Service.objects.filter(pk=self.service.pk).update(status="expired")
        response = self.portal_post(self.path, self._body())
        self.assertEqual(response.status_code, 409, response.content)
        self.service.refresh_from_db()
        self.assertEqual(self.service.status, "expired")  # never restored by the undo

    def test_only_the_current_owners_billing_members_can_undo(self) -> None:
        self._subscription()
        for role in ("tech", "viewer"):
            with self.subTest(role=role):
                user = self._member(role)
                response = self.portal_post(self.path, {"customer_id": self.customer.pk, "user_id": user.pk})
                self.assertEqual(response.status_code, 403, response.content)
        foreign = self.portal_post(f"/api/services/{self.other_service.pk}/cancellation/undo/", self._body())
        self.assertEqual(foreign.status_code, 404)
        self.assertTrue(Subscription.objects.get(service=self.service).cancel_at_period_end)
        billing = self._member("billing")
        response = self.portal_post(self.path, {"customer_id": self.customer.pk, "user_id": billing.pk})
        self.assertEqual(response.status_code, 200, response.content)

    def test_a_transferred_service_cannot_reach_the_previous_customers_subscription(self) -> None:
        self._subscription()
        other = self.other_service.customer
        Subscription.objects.filter(service=self.service).update(customer=other)
        response = self.portal_post(self.path, self._body())
        self.assertEqual(response.status_code, 409, response.content)
        self.assertTrue(Subscription.objects.get(service=self.service).cancel_at_period_end)

    def test_a_member_whose_billing_role_is_gone_cannot_undo(self) -> None:
        # The decorator saw the role; the undo checks it again under its locks.
        from apps.billing.subscription_service import SubscriptionService  # noqa: PLC0415

        subscription = self._subscription()
        billing = self._member("billing")
        CustomerMembership.objects.filter(user=billing, customer=self.customer).update(role="viewer")
        result = SubscriptionService.undo_scheduled_cancellation(
            customer_id=self.customer.pk, service_id=self.service.pk, user=billing
        )
        self.assertTrue(result.is_err())
        subscription.refresh_from_db()
        self.assertTrue(subscription.cancel_at_period_end)

    def test_the_undo_needs_a_recent_identity_check(self) -> None:
        subscription = self._subscription()
        session = fresh_session(self.user)
        PortalSession.objects.filter(pk=session.pk).update(reauth_at=timezone.now() - timedelta(seconds=301))
        stale = self.portal_post(self.path, {**self._body(), **bound_fields(session)})
        self.assertEqual(stale.status_code, 403, stale.content)
        self.assertEqual(stale.json(), {"success": False, "code": "reauth_required"})
        subscription.refresh_from_db()
        self.assertTrue(subscription.cancel_at_period_end)
        PortalSession.objects.filter(pk=session.pk).update(reauth_at=timezone.now())
        fresh = self.portal_post(self.path, {**self._body(), **bound_fields(session)})
        self.assertEqual(fresh.status_code, 200, fresh.content)
        subscription.refresh_from_db()
        self.assertFalse(subscription.cancel_at_period_end)
