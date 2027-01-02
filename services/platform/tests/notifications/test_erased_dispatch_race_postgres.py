"""A message stored while the block lands is refused at its next dispatch (#934, limit L2).

A sender inside its own transaction passes the entry check and stores the message; until that transaction
commits, no other connection sees the row, so nothing that runs alongside it (the erasure's sweep included)
can find it. The block lands and commits meanwhile. The message reaches the table afterwards, and the worker's
dispatch check refuses and scrubs it: nothing is sent.
"""

from __future__ import annotations

import threading
from typing import Any
from unittest import skipUnless
from unittest.mock import patch

from django.core import mail
from django.core.cache import cache
from django.db import close_old_connections, connection, connections, transaction
from django.test import TransactionTestCase

from apps.notifications.delivery import emails_naming
from apps.notifications.models import EmailLog, EmailSuppression
from apps.notifications.services import EmailService
from apps.notifications.tasks import send_email_task

ADDRESS = "racing.person@example.ro"


@skipUnless(connection.vendor == "postgresql", "Requires two PostgreSQL connections")
class BlockLandsWhileStoringTests(TransactionTestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        self.enqueued: list[str] = []
        enqueue = patch(
            "django_q.tasks.async_task",
            side_effect=lambda *args, **kwargs: self.enqueued.append(kwargs["email_log_id"]) or "task-1",
        )
        enqueue.start()
        self.addCleanup(enqueue.stop)

    def test_the_message_stored_in_the_open_transaction_is_refused_at_dispatch(self) -> None:
        stored, release = threading.Event(), threading.Event()
        results: dict[str, Any] = {}
        errors: list[BaseException] = []

        def sender() -> None:
            close_old_connections()
            try:
                with transaction.atomic():
                    results["send"] = EmailService.send_email(
                        to=[ADDRESS], subject="Invoice", body_text="Body", async_send=True
                    )
                    stored.set()
                    if not release.wait(20):
                        raise AssertionError("The sender was not released")
            except BaseException as error:  # Reported by the main thread
                errors.append(error)
            finally:
                stored.set()
                connections.close_all()

        thread = threading.Thread(target=sender)
        thread.start()
        try:
            self.assertTrue(stored.wait(10), errors)
            self.assertFalse(errors, errors)
            self.assertTrue(results["send"].success, "the entry check let the message through")
            # The block lands and commits while the sender's row is not visible to anyone else.
            EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
            self.assertTrue(EmailSuppression.erased_among([ADDRESS]))
            self.assertEqual(emails_naming([ADDRESS]), [], "a sweep running now finds nothing")
            self.assertFalse(EmailLog.objects.exists())
        finally:
            release.set()
            thread.join(20)
        self.assertFalse(thread.is_alive(), "The sender did not finish")
        if errors:
            raise errors[0]

        email_log_id = str(results["send"].email_log_id)
        self.assertEqual(self.enqueued, [email_log_id], "the stored message was queued once it committed")
        self.assertEqual(EmailLog.objects.get(pk=email_log_id).status, "queued")

        result = send_email_task(email_log_id)

        self.assertEqual(result["error"], "Recipient erased")
        row = EmailLog.objects.get(pk=email_log_id)
        self.assertEqual(row.status, "failed")
        self.assertIs(row.provider_response.get("erased"), True)
        self.assertIsNone(row.envelope)
        self.assertEqual(mail.outbox, [])
