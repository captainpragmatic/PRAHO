"""Lifting an erased person's block: mail queued before it is cancelled first, and the lift is recorded (#934).

`lift_erased_block` is the only way the block goes: staff through a POST view, or the person proving the mailbox.
With no block it writes nothing. A marketing opt-out stays. The event names the acting user and the reason and no
address; a failed audit write keeps the block.
"""

from __future__ import annotations

import json
from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from apps.audit.models import AuditEvent
from apps.audit.services import AuditService, GDPRDeletionService
from apps.customers.models import Customer
from apps.notifications.models import EmailLog, EmailSuppression
from apps.notifications.services import EmailService, EmailSuppressionService
from apps.users.models import User

ERASED = "erased.person@example.test"


class LiftErasedBlockTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        enqueue = patch("django_q.tasks.async_task", return_value="task-1")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        self.staff = User.objects.create_user(
            email="staff@example.test", password="staff-pass-123", is_staff=True, staff_role="admin"
        )

    def erase(self) -> None:
        person = User.objects.create_user(email=ERASED, password="x-pass-123")
        request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(request).is_ok())
        self.assertTrue(EmailSuppression.erased_among([ERASED]))

    def released(self) -> list[AuditEvent]:
        return list(AuditEvent.objects.filter(action="erased_address_released"))

    def test_no_block_writes_nothing(self) -> None:
        EmailSuppression.suppress(ERASED, "hard_bounce")
        self.assertFalse(EmailSuppressionService.lift_erased_block(ERASED, actor=self.staff, reason="staff"))
        self.assertEqual(EmailSuppression.objects.get().reason, "hard_bounce")
        self.assertEqual(self.released(), [])

    def test_mail_queued_before_the_lift_is_cancelled_and_the_opt_out_stays(self) -> None:
        self.erase()
        EmailSuppression.suppress(ERASED, "unsubscribe")
        # A message the sweep could not see (stored in a transaction open while the block landed, limit L2).
        queued = EmailLog.objects.create(
            to_addr=ERASED, envelope=json.dumps({"to": [ERASED]}), subject="Invoice", body_text="Body", status="queued"
        )

        lifted = EmailSuppressionService.lift_erased_block(
            f"Person <{ERASED.upper()}>", actor=self.staff, reason="staff"
        )

        self.assertTrue(lifted)
        row = EmailLog.objects.get(pk=queued.pk)
        self.assertEqual(row.status, "failed")
        self.assertIs(row.provider_response.get("erased"), True)
        self.assertFalse(EmailSuppression.erased_among([ERASED]))
        self.assertIsNotNone(EmailSuppression.objects.get().marketing_opt_out_at)
        (event,) = self.released()
        self.assertEqual((event.user_id, event.metadata.get("reason")), (self.staff.pk, "staff"))
        self.assertEqual((event.category, event.severity, event.requires_review), ("privacy", "high", True))
        self.assertNotIn("@", f"{event.description} {event.metadata} {event.old_values} {event.new_values}")
        # The block is gone; the opt-out still stops ordinary mail, not essential mail.
        self.assertTrue(EmailService.send_email(to=[ERASED], subject="Hello", body_text="Body", essential=True).success)
        self.assertFalse(EmailService.send_email(to=[ERASED], subject="News", body_text="Body").success)

    def test_a_failed_audit_write_keeps_the_block(self) -> None:
        self.erase()
        with (
            patch.object(AuditService, "log_simple_event", side_effect=RuntimeError("audit store down")),
            self.assertRaises(RuntimeError),
        ):
            EmailSuppressionService.lift_erased_block(ERASED, actor=self.staff, reason="staff")
        self.assertTrue(EmailSuppression.erased_among([ERASED]))

    def test_the_staff_view_needs_staff_and_post(self) -> None:
        self.erase()
        url = reverse("customers:lift_erased_address")
        customer_user = User.objects.create_user(email="customer@example.test", password="customer-pass-123")
        self.client.force_login(customer_user)
        self.client.post(url, {"address": ERASED})
        self.assertTrue(EmailSuppression.erased_among([ERASED]), "a customer cannot lift it")
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(url, {"address": ERASED}).status_code, 405)
        self.assertTrue(EmailSuppression.erased_among([ERASED]))
        response = self.client.post(url, {"address": ERASED, "next": "https://elsewhere.example/"})
        self.assertRedirects(response, reverse("customers:list"), fetch_redirect_response=False)
        self.assertFalse(EmailSuppression.erased_among([ERASED]))
        self.assertEqual(self.released()[0].user_id, self.staff.pk)

    def test_from_the_page_only_the_offer_is_replaced_so_the_form_keeps_its_values(self) -> None:
        self.erase()
        self.client.force_login(self.staff)
        data = {
            "user_action": "skip",
            "first_name": "Returning",
            "last_name": "Person",
            "email": ERASED,
            "phone": "+40721123456",
            "customer_type": "company",
            "company_name": "Returning Person SRL",
            "address_line1": "Str. 1",
            "city": "Cluj-Napoca",
            "county": "Cluj",
            "postal_code": "400001",
            "country": "Romania",
            "payment_terms": 30,
            "credit_limit": 0,
            "preferred_currency": "RON",
            "data_processing_consent": True,
        }
        page = self.client.post(reverse("customers:create"), data)
        self.assertEqual(page.status_code, 200)
        self.assertEqual(list(page.context["form"].errors), ["email"], "refused for the address alone")
        self.assertEqual(page.context["erased_address"], ERASED)
        content = page.content.decode()
        # Saved again as it stands, the form must not switch to creating an account staff did not ask for.
        self.assertIn("x-data=\"{ userAction: 'skip' }\"", content)
        self.assertIn('id="erased-address-lift"', content)
        self.assertIn('hx-target="#erased-address-lift"', content)
        self.assertNotIn('hx-target="body"', content.split('id="erased-address-lift"', 1)[1].split("</form>", 1)[0])

        response = self.client.post(
            reverse("customers:lift_erased_address"),
            {"address": ERASED, "next": reverse("customers:create")},
            HTTP_HX_REQUEST="true",
        )

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "customers/partials/erased_address_lifted.html")
        self.assertContains(response, 'id="erased-address-lift"')
        self.assertContains(response, "no longer applies")
        self.assertFalse(EmailSuppression.erased_among([ERASED]))
        # Saving the same form again now creates the customer with the contact.
        self.client.post(reverse("customers:create"), data)
        self.assertEqual(Customer.objects.get(company_name="Returning Person SRL").primary_email, ERASED)

    def test_only_an_administrator_may_lift_it(self) -> None:
        self.erase()
        support = User.objects.create_user(
            email="support@example.test", password="support-pass-123", is_staff=True, staff_role="support"
        )
        self.client.force_login(support)
        url = reverse("customers:lift_erased_address")
        for headers in ({}, {"HTTP_HX_REQUEST": "true"}):
            with self.subTest(htmx=bool(headers)):
                response = self.client.post(url, {"address": ERASED, "next": reverse("customers:list")}, **headers)
                self.assertEqual(response.status_code, 403)
                self.assertNotIn(b"no block to lift", response.content)
        self.assertTrue(EmailSuppression.erased_among([ERASED]))
        self.assertEqual(self.released(), [])

    def test_other_staff_keep_the_plain_field_error_with_no_offer(self) -> None:
        self.erase()
        support = User.objects.create_user(
            email="support@example.test", password="support-pass-123", is_staff=True, staff_role="support"
        )
        self.client.force_login(support)
        data = {
            "user_action": "skip",
            "first_name": "Returning",
            "last_name": "Person",
            "email": ERASED,
            "phone": "+40721123456",
            "customer_type": "company",
            "company_name": "Returning Person SRL",
            "address_line1": "Str. 1",
            "city": "Cluj-Napoca",
            "county": "Cluj",
            "postal_code": "400001",
            "country": "Romania",
            "payment_terms": 30,
            "credit_limit": 0,
            "preferred_currency": "RON",
            "data_processing_consent": True,
        }
        page = self.client.post(reverse("customers:create"), data)
        self.assertEqual(page.status_code, 200)
        self.assertTrue(page.context["form"].has_error("email", code="erased_address"))
        self.assertEqual(page.context["erased_address"], "")
        self.assertNotContains(page, 'id="erased-address-lift"')
        self.assertNotContains(page, reverse("customers:lift_erased_address"))


class LiftCallersGuardTests(TestCase):
    def test_only_lift_erased_block_lifts_an_erased_block(self) -> None:
        import re  # noqa: PLC0415
        from pathlib import Path  # noqa: PLC0415

        apps = Path(__file__).resolve().parents[2] / "apps"
        callers = sorted(
            str(path.relative_to(apps))
            for path in apps.rglob("*.py")
            if re.search(r"\.lift_block\([^)]*erased=True", path.read_text())
        )
        self.assertEqual(callers, ["notifications/services.py"])
