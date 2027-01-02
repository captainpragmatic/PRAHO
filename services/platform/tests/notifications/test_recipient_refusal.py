"""Every recipient list is checked before a message is stored (#934).

To, CC and BCC each drop an entry that is empty, an erasure placeholder, not exactly one mailbox, or suppressed.
An erased address is a live block, so essential mail is refused too. With no To left nothing is stored, and a
template send refuses before it makes an unsubscribe token for the address.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase

from apps.audit.person_events import is_anonymized_placeholder
from apps.audit.services import GDPRDeletionService
from apps.notifications.legacy import delivery_envelope
from apps.notifications.models import EmailLog, EmailSuppression, UnsubscribeToken
from apps.notifications.services import EmailService

ERASED = "erased.person@example.ro"
LIVE = "live.person@example.ro"
PLACEHOLDER = "anonymized_0a1b2c3d@example.com"
QUOTED_PLACEHOLDER = '"anonymized_0a1b2c3d"@example.com'


class RecipientRefusalTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        enqueue = patch("django_q.tasks.async_task", return_value="task-1")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        EmailSuppression.suppress(ERASED, EmailSuppression.ERASED)

    def send(self, **overrides: Any) -> Any:
        arguments: dict[str, Any] = {"to": [LIVE], "subject": "Notice", "body_text": "Body", "async_send": True}
        arguments.update(overrides)
        return EmailService.send_email(**arguments)

    def stored_envelope(self) -> dict[str, list[str]]:
        row = EmailLog.objects.get()
        envelope = delivery_envelope(row)
        return {"to": envelope["to"], "cc": envelope["cc"], "bcc": envelope["bcc"]}

    def test_an_erased_to_is_refused_and_nothing_is_stored(self) -> None:
        for to in ([ERASED], [f"Erased Person <{ERASED.upper()}>"], [f"  {ERASED}  "]):
            with self.subTest(to=to):
                result = self.send(to=to)
                self.assertFalse(result.success)
                self.assertEqual(result.error, "All recipients are suppressed")
                self.assertFalse(EmailLog.objects.exists())

    def test_essential_mail_is_refused_too(self) -> None:
        self.assertFalse(self.send(to=[ERASED], essential=True).success)
        self.assertFalse(EmailLog.objects.exists())
        EmailSuppression.suppress(LIVE, "unsubscribe")  # an opt-out alone still lets essential mail through
        self.assertTrue(self.send(to=[LIVE], essential=True).success)

    def test_an_erased_cc_or_bcc_is_dropped_and_the_rest_is_sent(self) -> None:
        for field in ("cc", "bcc"):
            with self.subTest(field=field):
                EmailLog.objects.all().delete()
                result = self.send(**{field: ["copy@example.ro", f"Erased <{ERASED}>"]})
                self.assertTrue(result.success, result.error)
                envelope = self.stored_envelope()
                self.assertEqual(envelope["to"], [LIVE])
                self.assertEqual(envelope[field], ["copy@example.ro"])

    def test_a_suppressed_cc_or_bcc_is_dropped_like_a_to(self) -> None:
        EmailSuppression.suppress("bounced@example.ro", "hard_bounce")
        self.assertTrue(self.send(cc=["bounced@example.ro"], bcc=["bounced@example.ro"]).success)
        envelope = self.stored_envelope()
        self.assertEqual((envelope["cc"], envelope["bcc"]), ([], []))

    def test_an_erased_secondary_to_is_dropped(self) -> None:
        self.assertTrue(self.send(to=[LIVE, ERASED]).success)
        self.assertEqual(self.stored_envelope()["to"], [LIVE])

    def test_empty_placeholder_and_multi_mailbox_entries_are_dropped(self) -> None:
        self.assertTrue(is_anonymized_placeholder(PLACEHOLDER))
        self.assertTrue(is_anonymized_placeholder(f"Anonymized User <{PLACEHOLDER.upper()}>"))
        self.assertFalse(is_anonymized_placeholder(LIVE))
        for to in ([""], ["   "], [PLACEHOLDER], [f"{LIVE}, other@example.ro"], ["not-an-address"]):
            with self.subTest(to=to):
                self.assertFalse(self.send(to=to).success)
                self.assertFalse(EmailLog.objects.exists())
        self.assertTrue(self.send(cc=["", PLACEHOLDER, f"{LIVE}, other@example.ro"]).success)
        self.assertEqual(self.stored_envelope()["cc"], [])

    def test_a_quoted_form_of_an_erased_address_or_the_placeholder_is_refused(self) -> None:
        self.assertTrue(is_anonymized_placeholder(QUOTED_PLACEHOLDER))
        for to in (['"erased.person"@example.ro'], [QUOTED_PLACEHOLDER]):
            with self.subTest(to=to):
                self.assertFalse(self.send(to=to).success)
                self.assertFalse(EmailLog.objects.exists())
        self.assertTrue(self.send(bcc=['"erased.person"@example.ro']).success)
        self.assertEqual(self.stored_envelope()["bcc"], [])

    def test_a_copy_the_worker_could_not_send_is_dropped_and_the_message_can_be_rebuilt(self) -> None:
        for bad in ("invalid@-", "a@b", "copy@example.ro, <>"):
            with self.subTest(bad=bad):
                EmailLog.objects.all().delete()
                self.assertTrue(self.send(cc=[bad, "copy@example.ro"]).success)
                self.assertEqual(self.stored_envelope()["cc"], ["copy@example.ro"])  # the envelope reads back

    def test_the_placeholder_erasure_writes_is_the_one_refused(self) -> None:
        written = GDPRDeletionService.ANONYMIZATION_MAP["email"]()
        self.assertTrue(is_anonymized_placeholder(written))
        self.assertFalse(self.send(to=[written]).success)


class TemplateRecipientRefusalTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        call_command("setup_email_templates", verbosity=0)
        enqueue = patch("django_q.tasks.async_task", return_value="task-1")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        EmailSuppression.suppress(ERASED, EmailSuppression.ERASED)

    def send(self, recipient: str, **overrides: Any) -> Any:
        return EmailService.send_template_email(
            template_key="customer_welcome", recipient=recipient, context={"customer_name": "Acme"}, **overrides
        )

    def test_an_erased_recipient_gets_no_token_and_nothing_is_stored(self) -> None:
        for recipient in (ERASED, f"Person <{ERASED}>", PLACEHOLDER):
            with self.subTest(recipient=recipient):
                result = self.send(recipient)
                self.assertFalse(result.success)
                self.assertEqual(result.error, "All recipients are suppressed")
                self.assertFalse(UnsubscribeToken.objects.exists())
                self.assertFalse(EmailLog.objects.exists())

    def test_a_live_recipient_still_gets_its_token_and_the_message(self) -> None:
        result = self.send(LIVE, bcc=[ERASED])
        self.assertTrue(result.success, result.error)
        self.assertEqual(UnsubscribeToken.objects.count(), 1)
        self.assertEqual(delivery_envelope(EmailLog.objects.get())["bcc"], [])
