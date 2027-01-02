"""A stored message to an erased address is refused and scrubbed when it is dispatched (#934).

The entry check runs when a message is written; a message stored before the block landed is still in the
table. The worker checks the stored To, CC and BCC first after its claim (before attachments are made again)
and once more right before the provider call; the synchronous send does the same. A refused message ends as
the erasure sweep leaves one: failed for good, its claim cleared, its content wiped. A caller that lost its
claim sends nothing and leaves the row to its owner.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from freezegun import freeze_time

from apps.audit.services import GDPRDeletionService
from apps.notifications import attachments as sources
from apps.notifications import delivery
from apps.notifications.attachments import AttachmentRef
from apps.notifications.delivery import emails_naming, refuse_erased_dispatch, scrub_erased_emails
from apps.notifications.models import EmailAttachment, EmailLog, EmailSuppression
from apps.notifications.services import EmailRateLimiter, EmailService
from apps.notifications.tasks import send_email_task
from apps.users.models import User

ERASED = "erased.person@example.ro"
LIVE = "live.person@example.ro"
DOCUMENT = {"bytes": b"%PDF-1.4 original"}


def _test_source(source_id: str) -> tuple[str, bytes, str]:
    return f"doc-{source_id}.pdf", DOCUMENT["bytes"], "application/pdf"


def _block(address: str = ERASED) -> None:
    EmailSuppression.suppress(address, EmailSuppression.ERASED)


def _erase(address: str) -> None:
    """The person with this address is erased through the real path: the sweep scrubs what names them."""
    person = User.objects.create_user(email=address, password="x-pass-123")
    request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
    result = GDPRDeletionService.process_deletion_request(request)
    assert result.is_ok(), result


class ErasedDispatchCase(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        DOCUMENT["bytes"] = b"%PDF-1.4 original"
        registered = patch.dict(sources.ATTACHMENT_SOURCES, {"test_document": _test_source})
        registered.start()
        self.addCleanup(registered.stop)
        enqueue = patch("django_q.tasks.async_task", return_value="task-1")
        enqueue.start()
        self.addCleanup(enqueue.stop)

    def store(self, **overrides: Any) -> str:
        """A message stored before any block: the entry check lets it through."""
        arguments: dict[str, Any] = {
            "to": [ERASED],
            "subject": "Invoice INV-1 for Erased Person",
            "body_text": "Dear Erased Person",
            "async_send": True,
        }
        arguments.update(overrides)
        with self.captureOnCommitCallbacks(execute=True):
            result = EmailService.send_email(**arguments)
        self.assertTrue(result.success, result.error)
        return str(result.email_log_id)

    def assert_scrubbed(self, email_log_id: str) -> None:
        row = EmailLog.objects.get(pk=email_log_id)
        self.assertEqual(row.status, "failed")
        self.assertIs(row.provider_response.get("permanent_failure"), True)
        self.assertIs(row.provider_response.get("erased"), True)
        self.assertEqual(row.to_addr, GDPRDeletionService.ERASED_EMAIL_ADDRESS)
        self.assertEqual(row.subject, GDPRDeletionService.ERASED_EMAIL_SUBJECT)
        self.assertEqual((row.body_text, row.body_html), ("", ""))
        self.assertIsNone(row.envelope)
        self.assertIsNone(row.recipient_hashes)
        self.assertIsNone(row.claim_token)
        self.assertIsNone(row.next_attempt_at)


class WorkerRefusalTests(ErasedDispatchCase):
    def test_a_stored_message_is_refused_before_its_attachments_are_made_again(self) -> None:
        email_log_id = self.store(attachments=[AttachmentRef("test_document", "7")])
        _block()
        DOCUMENT["bytes"] = b"%PDF-1.4 changed"  # rebuilding would refuse it for another reason
        with patch("django_q.tasks.schedule") as schedule:
            result = send_email_task(email_log_id)
        self.assertEqual(result, {"success": False, "error": "Recipient erased", "retry_scheduled": False})
        self.assert_scrubbed(email_log_id)
        self.assertNotIn("final_error", EmailLog.objects.get(pk=email_log_id).provider_response)
        self.assertEqual(EmailAttachment.objects.get(email_log_id=email_log_id).filename, "erased")
        schedule.assert_not_called()
        self.assertEqual(mail.outbox, [])

    def test_a_block_that_lands_after_the_first_check_is_caught_before_the_provider_call(self) -> None:
        email_log_id = self.store(to=[LIVE], cc=[ERASED])

        def lands_now(email_log_id: str, token: Any) -> bool:
            _block()
            return True

        with patch("apps.billing.plan_change_delivery.plan_change_dispatch_allowed", side_effect=lands_now):
            result = send_email_task(email_log_id)
        self.assertEqual(result["error"], "Recipient erased")
        self.assert_scrubbed(email_log_id)
        self.assertEqual(mail.outbox, [])

    def test_an_erased_cc_or_bcc_refuses_the_whole_message(self) -> None:
        for field in ("cc", "bcc"):
            with self.subTest(field=field):
                EmailSuppression.objects.all().delete()
                cache.clear()
                email_log_id = self.store(to=[LIVE], **{field: [f"Erased <{ERASED.upper()}>"]})
                _block()
                send_email_task(email_log_id)
                self.assert_scrubbed(email_log_id)
        self.assertEqual(mail.outbox, [])

    def test_an_erasure_that_completes_after_the_claim_renewal_stops_the_send(self) -> None:
        email_log_id = self.store(to=[LIVE])

        def erased_meanwhile(email_log_id: str, token: Any) -> bool:
            _erase(LIVE)  # the sweep scrubs the claimed row: its recipients are no longer readable
            row = EmailLog.objects.get(pk=email_log_id)
            assert (row.status, row.claim_token) == ("failed", None), (row.status, row.claim_token)
            return True

        with patch("apps.billing.plan_change_delivery.plan_change_dispatch_allowed", side_effect=erased_meanwhile):
            result = send_email_task(email_log_id)
        self.assertEqual(result["error"], "Recipient erased")
        self.assertEqual(mail.outbox, [])

    def test_an_erasure_between_reading_the_row_and_the_block_lookup_stops_the_send(self) -> None:
        email_log_id = self.store(to=[LIVE])
        read = delivery._stored_recipients
        erased: list[bool] = []

        def recipients_then_erasure(row: EmailLog) -> list[str]:
            found = read(row)  # read from the row while it was still this worker's
            if not erased:
                _erase(LIVE)  # the erasure commits its block and its sweep before the lookup
                erased.append(True)
            return found

        with patch.object(delivery, "_stored_recipients", side_effect=recipients_then_erasure):
            result = send_email_task(email_log_id)
        self.assertEqual(erased, [True])
        self.assertEqual(result["error"], "Recipient erased")
        self.assertEqual(mail.outbox, [])

    def test_a_claim_taken_over_before_the_provider_call_is_reported_as_lost(self) -> None:
        email_log_id = self.store(to=[LIVE])
        replacement = uuid4()

        def taken_over(email_log_id: str, token: Any) -> bool:
            EmailLog.objects.filter(pk=email_log_id).update(claim_token=replacement)
            return True

        with patch("apps.billing.plan_change_delivery.plan_change_dispatch_allowed", side_effect=taken_over):
            result = send_email_task(email_log_id)
        self.assertEqual(result, {"success": False, "error": "Claim lost before sending", "retry_scheduled": False})
        row = EmailLog.objects.get(pk=email_log_id)
        self.assertEqual((row.status, row.claim_token), ("sending", replacement), "left to its new owner")
        self.assertEqual(mail.outbox, [])

    def test_an_erased_copy_beside_an_invalid_legacy_copy_is_still_found(self) -> None:
        email_log_id = self.store(to=[LIVE], bcc=[ERASED])
        row = EmailLog.objects.get(pk=email_log_id)
        row.envelope = json.dumps({"to": [LIVE], "cc": ["invalid@-"], "bcc": [ERASED]})  # written before entry checks
        row.save(update_fields=["envelope"])
        _block()
        self.assertEqual(send_email_task(email_log_id)["error"], "Recipient erased")
        self.assert_scrubbed(email_log_id)

    def test_a_message_with_no_erased_recipient_is_sent_as_before(self) -> None:
        email_log_id = self.store(to=[LIVE], cc=["copy@example.ro"])
        _block()
        self.assertTrue(send_email_task(email_log_id)["success"])
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(EmailLog.objects.get(pk=email_log_id).status, "sent")

    def test_an_unreadable_envelope_falls_back_to_the_stored_to_address(self) -> None:
        email_log_id = self.store()
        EmailLog.objects.filter(pk=email_log_id).update(envelope="aes:v1:bm90LXJlYWRhYmxl")
        _block()
        self.assertEqual(send_email_task(email_log_id)["error"], "Recipient erased")
        self.assert_scrubbed(email_log_id)


class ClaimTests(ErasedDispatchCase):
    def _claimed(self) -> tuple[str, Any]:
        email_log_id = self.store()
        token = uuid4()
        EmailLog.objects.filter(pk=email_log_id).update(status="sending", claim_token=token)
        return email_log_id, token

    def test_no_erased_recipient_refuses_nothing_and_writes_nothing(self) -> None:
        email_log_id, token = self._claimed()
        before = EmailLog.objects.filter(pk=email_log_id).values().get()
        self.assertIsNone(refuse_erased_dispatch(email_log_id, token))
        self.assertEqual(EmailLog.objects.filter(pk=email_log_id).values().get(), before)

    def test_a_caller_that_lost_its_claim_sends_nothing_and_leaves_the_row(self) -> None:
        email_log_id, token = self._claimed()
        _block()
        before = EmailLog.objects.filter(pk=email_log_id).values().get()
        for stale in (uuid4(), None):
            with self.subTest(stale=stale):
                self.assertEqual(refuse_erased_dispatch(email_log_id, stale), "Claim lost before sending")
                self.assertEqual(EmailLog.objects.filter(pk=email_log_id).values().get(), before)
        self.assertEqual(refuse_erased_dispatch(email_log_id, token), "Recipient erased")
        self.assert_scrubbed(email_log_id)
        self.assertEqual(refuse_erased_dispatch(email_log_id, token), "Recipient erased", "a scrubbed row says why")

    def test_a_lost_claim_with_no_erased_recipient_is_not_reported_as_an_erasure(self) -> None:
        email_log_id, _token = self._claimed()
        self.assertEqual(refuse_erased_dispatch(email_log_id, uuid4()), "Claim lost before sending")
        self.assertEqual(refuse_erased_dispatch(str(uuid4()), uuid4()), "Claim lost before sending")


@override_settings(EMAIL_RATE_LIMIT={"MAX_PER_MINUTE": 50})
class SynchronousRefusalTests(ErasedDispatchCase):
    def send_now(self, **overrides: Any) -> Any:
        arguments: dict[str, Any] = {"to": [LIVE], "subject": "Now", "body_text": "Body", "async_send": False}
        arguments.update(overrides)
        return EmailService.send_email(**arguments)

    def test_a_block_that_lands_after_entry_is_refused_at_the_first_check(self) -> None:
        def lands_now(*args: Any, **kwargs: Any) -> tuple[bool, int]:
            _block(LIVE)
            return True, 50

        with patch.object(EmailRateLimiter, "check_rate_limit", side_effect=lands_now):
            result = self.send_now()
        self.assertFalse(result.success)
        self.assertEqual(result.error, "Recipient erased")
        self.assert_scrubbed(result.email_log_id)
        self.assertEqual(mail.outbox, [])

    def test_an_erasure_that_completes_before_the_provider_call_stops_the_send(self) -> None:
        def erased_meanwhile(email_log_id: str, token: Any) -> bool:
            _erase(LIVE)
            return True

        with patch("apps.billing.plan_change_delivery.plan_change_dispatch_allowed", side_effect=erased_meanwhile):
            result = self.send_now()
        self.assertEqual(result.error, "Recipient erased")
        self.assertEqual(mail.outbox, [])

    @freeze_time("2027-01-02 10:00:30")
    def test_a_claim_taken_over_before_the_provider_call_is_reported_as_lost(self) -> None:
        replacement = uuid4()

        def taken_over(email_log_id: str, token: Any) -> bool:
            EmailLog.objects.filter(pk=email_log_id).update(claim_token=replacement)
            return True

        _allowed, remaining = EmailRateLimiter.check_rate_limit()
        with patch("apps.billing.plan_change_delivery.plan_change_dispatch_allowed", side_effect=taken_over):
            result = self.send_now()
        self.assertEqual(result.error, "Claim lost before sending")
        row = EmailLog.objects.get(pk=result.email_log_id)
        self.assertEqual((row.status, row.claim_token), ("sending", replacement))
        self.assertEqual(EmailRateLimiter.check_rate_limit(), (True, remaining), "the reservation is given back")
        self.assertEqual(mail.outbox, [])

    @freeze_time("2027-01-02 10:00:30")
    def test_a_block_before_the_provider_call_is_refused_and_the_reservation_released(self) -> None:
        def lands_now(email_log_id: str, token: Any) -> bool:
            _block()
            return True

        _allowed, remaining = EmailRateLimiter.check_rate_limit()
        with patch("apps.billing.plan_change_delivery.plan_change_dispatch_allowed", side_effect=lands_now):
            result = self.send_now(bcc=[ERASED])
        self.assertEqual(result.error, "Recipient erased")
        self.assert_scrubbed(result.email_log_id)
        self.assertEqual(EmailRateLimiter.check_rate_limit(), (True, remaining), "the reservation is given back")
        self.assertEqual(mail.outbox, [])


class SharedSweepFunctionTests(ErasedDispatchCase):
    def test_emails_naming_finds_to_cc_and_bcc_and_the_undelivered_subset(self) -> None:
        to = self.store()
        cc = self.store(to=[LIVE], cc=[f"Person <{ERASED}>"])
        bcc = self.store(to=[LIVE], bcc=[ERASED.upper()])
        other = self.store(to=[LIVE])
        EmailLog.objects.filter(pk=to).update(status="sent")
        self.assertEqual(set(emails_naming([ERASED])), {*map(_pk, (to, cc, bcc))})
        self.assertEqual(set(emails_naming([ERASED], undelivered_only=True)), {*map(_pk, (cc, bcc))})
        self.assertNotIn(_pk(other), emails_naming([ERASED]))
        self.assertEqual(emails_naming([]), [])

    def test_scrub_erased_emails_cancels_undelivered_and_wipes_delivered(self) -> None:
        queued = self.store()
        sent = self.store()
        EmailLog.objects.filter(pk=sent).update(status="sent", provider_id="provider-1")
        scrub_erased_emails([_pk(queued), _pk(sent)])
        self.assert_scrubbed(queued)
        delivered = EmailLog.objects.get(pk=sent)
        self.assertEqual((delivered.status, delivered.provider_id), ("sent", "provider-1"))
        self.assertEqual(delivered.provider_response, {"erased": True})
        self.assertEqual(delivered.to_addr, GDPRDeletionService.ERASED_EMAIL_ADDRESS)
        self.assertEqual(delivered.body_text, "")


def _pk(email_log_id: str) -> Any:
    return EmailLog.objects.get(pk=email_log_id).pk
