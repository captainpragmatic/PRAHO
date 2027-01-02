"""Confirming a registration proves the mailbox, so an erased person's block on it is lifted (#934).

The lift runs in the account's savepoint: if creating the account fails, the block, the mail it cancelled and the
lift's event are as they were, and the failure is still recorded.
"""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.customers.models import Customer
from apps.notifications.models import EmailSuppression
from apps.users import registration_confirmation
from apps.users.models import User
from tests.users.test_pending_registration import PASSWORD, PublishedTermsMixin, pending

RETURNING = "returning.person@example.test"


class RegistrationLiftsBlockTests(PublishedTermsMixin, TestCase):
    def setUp(self) -> None:
        super().setUp()
        person = User.objects.create_user(email=RETURNING, password="x-pass-123")
        request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(request).is_ok())
        self.assertTrue(EmailSuppression.erased_among([RETURNING]))
        self.row = pending(RETURNING, sent_at=timezone.now())

    def confirm(self) -> object:
        return registration_confirmation.confirm(
            str(self.row.pk), self.row.token(), PASSWORD, accepts_marketing=False, **self.accepted_terms
        )

    def test_a_confirmed_registration_lifts_the_block_and_the_contact_is_accepted(self) -> None:
        result = self.confirm()
        self.assertTrue(result.is_ok(), result)
        user, customer = result.unwrap()
        self.assertFalse(EmailSuppression.erased_among([RETURNING]))
        self.assertEqual(Customer.objects.get(pk=customer.pk).primary_email, RETURNING)
        (event,) = AuditEvent.objects.filter(action="erased_address_released")
        self.assertEqual((event.user_id, event.metadata.get("reason")), (user.pk, "registration_confirmed"))
        self.assertNotIn("@", f"{event.description} {event.metadata}")

    def test_a_failed_creation_keeps_the_block_and_records_the_failure(self) -> None:
        with patch("apps.users.services.CustomerAddress.objects.create", side_effect=RuntimeError("store down")):
            self.assertEqual(self.confirm().unwrap_err().code, "unavailable")
        self.assertTrue(EmailSuppression.erased_among([RETURNING]))
        self.assertFalse(AuditEvent.objects.filter(action="erased_address_released").exists())
        self.assertTrue(AuditEvent.objects.filter(action="registration_system_error").exists())
        self.assertFalse(User.objects.filter(email=RETURNING).exists())
