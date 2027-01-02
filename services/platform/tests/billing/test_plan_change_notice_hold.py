"""A plan-change phase with no customer contact ends as before, and its notice is held once (#934)."""

from __future__ import annotations

from django.core import mail
from django.test import TransactionTestCase, override_settings

from apps.audit.models import AuditEvent
from apps.billing.plan_change_notice_models import PlanChangeNotice
from apps.billing.plan_change_notices import process_plan_change_notice, publish_plan_change_notice
from apps.billing.plan_change_operations import reconcile_plan_change_operation
from apps.billing.proforma_service import send_proforma_email
from apps.customers.customer_models import Customer
from apps.notifications.models import EmailTemplate
from apps.notifications.tasks import send_email_task
from tests.billing.test_plan_change_operations import PlanOperationFixture


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class PlanChangeNoticeHoldTests(PlanOperationFixture, TransactionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.customer.primary_email = "plan-owner@example.test"
        self.customer.save(update_fields=["primary_email"])
        for locale in ("en", "ro"):
            for phase in ("scheduled", "completed", "attention"):
                EmailTemplate.objects.create(
                    key=f"plan_change_{phase}",
                    locale=locale,
                    category="service",
                    is_active=True,
                    subject="Hosting plan {{ target_plan_name }}",
                    body_html="<p>{{ target_plan_name }}</p>",
                    body_text="{{ target_plan_name }}",
                )

    def completed_notice(self) -> PlanChangeNotice:
        change = self.paid_change()
        self.apply(change)
        completed = reconcile_plan_change_operation(change.pk)
        self.assertEqual(completed.status, "completed")
        return publish_plan_change_notice(completed, "completed")

    def holds(self) -> object:
        return AuditEvent.objects.filter(action="notice_held")

    def test_a_missing_contact_ends_the_phase_as_before_and_holds_once(self) -> None:
        notice = self.completed_notice()
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="")

        self.assertFalse(process_plan_change_notice(notice.pk))

        notice.refresh_from_db()
        self.assertEqual(
            (notice.state, notice.refusal_reason, notice.email_log_id),
            ("suppressed", "plan_change_recipient_missing", None),
        )
        held = self.holds().filter(object_id=str(notice.change_id), metadata__template_key="plan_change_completed")
        self.assertEqual(held.count(), 1)
        self.assertFalse(process_plan_change_notice(notice.pk))
        self.assertEqual(held.count(), 1)

    def test_the_dispatch_time_refusal_writes_no_hold(self) -> None:
        notice = self.completed_notice()
        self.assertTrue(process_plan_change_notice(notice.pk))
        notice.refresh_from_db()
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="")

        self.assertFalse(send_email_task(str(notice.email_log_id))["success"])

        self.assertEqual(mail.outbox, [])
        self.assertFalse(self.holds().exists())

    def test_a_plan_change_proforma_publishes_its_phase_as_before(self) -> None:
        change = self.confirm(self.quote())
        Customer.objects.filter(pk=self.customer.pk).update(primary_email="")

        self.assertTrue(send_proforma_email(change.proforma))

        self.assertTrue(PlanChangeNotice.objects.filter(change=change, phase="proforma").exists())
        self.assertFalse(self.holds().filter(object_id=str(change.proforma_id)).exists())
