"""Setting a password through an emailed link proves the mailbox, so an erased person's block on it is lifted (#934).

This is how an invited person first gets in. Web and API; an address with no block writes nothing.
"""

from __future__ import annotations

from django.contrib.auth.tokens import default_token_generator
from django.test import TestCase
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from apps.api.users.serializers import PasswordResetConfirmSerializer
from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.notifications.models import EmailSuppression
from apps.users.models import User

RETURNING = "invited.again@example.test"
NEW_PASSWORD = "A-fresh-password-9271!"


class PasswordSetLiftsBlockTests(TestCase):
    def setUp(self) -> None:
        person = User.objects.create_user(email=RETURNING, password="x-pass-123")
        request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(request).is_ok())
        self.assertTrue(EmailSuppression.erased_among([RETURNING]))
        # Invited again: the account is created with no mailbox check (limit L3).
        self.user = User.objects.create_user(email=RETURNING, password="x-pass-123")

    def released(self) -> list[AuditEvent]:
        return list(AuditEvent.objects.filter(action="erased_address_released"))

    def test_the_web_password_set_lifts_the_block(self) -> None:
        token = default_token_generator.make_token(self.user)
        uidb64 = urlsafe_base64_encode(force_bytes(self.user.pk))
        response = self.client.get(reverse("users:password_reset_confirm", kwargs={"uidb64": uidb64, "token": token}))
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            response["Location"], {"new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD}
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(EmailSuppression.erased_among([RETURNING]))
        (event,) = self.released()
        self.assertEqual((event.user_id, event.metadata.get("reason")), (self.user.pk, "password_set"))

    def test_the_api_password_set_lifts_the_block(self) -> None:
        serializer = PasswordResetConfirmSerializer(
            data={
                "uid": urlsafe_base64_encode(force_bytes(self.user.pk)),
                "token": default_token_generator.make_token(self.user),
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            }
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)
        serializer.save()
        self.assertFalse(EmailSuppression.erased_among([RETURNING]))
        (event,) = self.released()
        self.assertEqual(event.user_id, self.user.pk)

    def test_an_address_with_no_block_writes_nothing(self) -> None:
        other = User.objects.create_user(email="never.erased@example.test", password="x-pass-123")
        serializer = PasswordResetConfirmSerializer(
            data={
                "uid": urlsafe_base64_encode(force_bytes(other.pk)),
                "token": default_token_generator.make_token(other),
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            }
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)
        serializer.save()
        self.assertEqual(self.released(), [])
        self.assertTrue(EmailSuppression.erased_among([RETURNING]))
