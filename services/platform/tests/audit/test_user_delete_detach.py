"""A deleted user's audit events stay, without them, and still verify.

The integrity MAC covers the actor (v3). AuditEvent.user is DO_NOTHING and a pre_delete receiver detaches
the user's events, re-stamping each one that verified, so no delete path nulls the actor unsigned.
"""

from __future__ import annotations

import threading
import time
from typing import Any
from unittest.mock import patch

from django.db import IntegrityError, connection, transaction
from django.db.models.signals import pre_delete
from django.test import TestCase, TransactionTestCase

from apps.audit.models import AuditEvent, audit_mutation_allowed
from apps.audit.services import AuditIntegrityService, GDPRDeletionService
from apps.users.models import User


def _event(user: User, description: str = "acted") -> AuditEvent:
    event = AuditEvent.objects.create(
        user=user, action="login_success", category="authentication", severity="low", description=description
    )
    event.refresh_from_db()
    return event


class UserDeleteDetachTests(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_user(email="leaving@example.com", password="testpass123")

    def _assert_detached_and_verifying(self, events: list[AuditEvent]) -> None:
        for event in events:
            event.refresh_from_db()
            self.assertIsNone(event.user_id)
            self.assertIn("actor_deleted_at", event.metadata)
        self.assertEqual(AuditIntegrityService._verify_hash_chain(events), [])

    def test_deleting_the_user_instance_leaves_verifying_events(self) -> None:
        events = [_event(self.user, f"event {i}") for i in range(3)]
        self.assertTrue(all(e.user_id == self.user.pk for e in events))

        self.user.delete()

        self._assert_detached_and_verifying(events)

    def test_a_queryset_delete_leaves_verifying_events(self) -> None:
        other = User.objects.create_user(email="also-leaving@example.com", password="testpass123")
        events = [_event(self.user), _event(other)]

        User.objects.filter(pk__in=[self.user.pk, other.pk]).delete()

        self._assert_detached_and_verifying(events)

    def test_a_tampered_event_is_detached_but_not_re_signed(self) -> None:
        tampered = _event(self.user, "original")
        with audit_mutation_allowed("test tamper"):
            AuditEvent.objects.filter(pk=tampered.pk).update(description="rewritten by an attacker")

        self.user.delete()

        tampered.refresh_from_db()
        self.assertIsNone(tampered.user_id)
        self.assertEqual(tampered.description, "rewritten by an attacker")
        issues = AuditIntegrityService._verify_hash_chain([tampered])
        self.assertEqual([issue["type"] for issue in issues], ["hash_mismatch"])

    def test_the_gdpr_delete_leaves_every_remaining_event_verifying(self) -> None:
        staff = User.objects.create_user(email="staff@example.com", password="testpass123", is_staff=True)
        about_them = AuditEvent.objects.create(
            user=staff,
            action="login_success",
            category="authentication",
            severity="low",
            description=f"staff acted on {self.user.email}",
        )
        own = _event(self.user, "their own")
        self.assertTrue(AuditEvent.objects.filter(pk=own.pk).exists())

        result = GDPRDeletionService._delete_user_data(self.user)

        self.assertTrue(result.is_ok(), result)
        self.assertFalse(User.objects.filter(email="leaving@example.com").exists())
        remaining = list(AuditEvent.objects.filter(user__isnull=True))
        self.assertFalse(AuditEvent.objects.filter(user_id=self.user.pk).exists())
        self.assertEqual(AuditIntegrityService._verify_hash_chain(remaining), [])
        about_them.refresh_from_db()
        self.assertEqual(AuditIntegrityService._verify_hash_chain([about_them]), [])


class LateWriterBoundaryTests(TransactionTestCase):
    """An event naming the user written after the detach makes the delete fail: never a silent unsigned null."""

    def test_an_event_written_after_the_detach_fails_the_delete(self) -> None:
        user = User.objects.create_user(email="late@example.com", password="testpass123")
        user_pk = user.pk  # delete() clears the instance's pk even when the commit then fails

        def late_writer(sender: Any, instance: User, **kwargs: Any) -> None:
            AuditEvent.objects.create(
                user=instance, action="login_success", category="authentication", severity="low"
            )

        pre_delete.connect(late_writer, sender=User, dispatch_uid="test_late_audit_writer")
        try:
            with self.assertRaises(IntegrityError), transaction.atomic():
                user.delete()
        finally:
            pre_delete.disconnect(sender=User, dispatch_uid="test_late_audit_writer")

        self.assertTrue(User.objects.filter(pk=user_pk).exists())


class UserDeleteRaceTests(TransactionTestCase):
    """An ordinary delete racing a GDPR erasure of the same user: same lock order, so no deadlock."""

    def test_a_delete_racing_an_erasure_finishes_without_deadlock(self) -> None:
        if connection.vendor != "postgresql":
            self.skipTest("row locks need PostgreSQL")
        user = User.objects.create_user(email="raced@example.com", password="testpass123")
        user_pk = user.pk
        _event(user, "their own")
        staff = User.objects.create_user(email="raced-staff@example.com", password="testpass123")
        _event(staff, f"staff acted on {user.email}")
        user_locked, resume = threading.Event(), threading.Event()
        revoke = GDPRDeletionService._revoke_user_exports

        def hold_after_the_user_lock(target: User) -> None:
            revoke(target)  # takes the user's row lock
            user_locked.set()
            resume.wait(10)

        errors: list[BaseException] = []
        outcomes: dict[str, Any] = {}

        def erase() -> None:
            try:
                with patch.object(GDPRDeletionService, "_revoke_user_exports", side_effect=hold_after_the_user_lock):
                    outcomes["erasure"] = GDPRDeletionService._delete_user_data(User.objects.get(pk=user_pk))
            except BaseException as error:
                errors.append(error)
            finally:
                connection.close()

        def delete() -> None:
            try:
                outcomes["delete"] = User.objects.filter(pk=user_pk).delete()
            except BaseException as error:
                errors.append(error)
            finally:
                connection.close()

        eraser = threading.Thread(target=erase)
        eraser.start()
        self.assertTrue(user_locked.wait(10))
        deleter = threading.Thread(target=delete)
        deleter.start()
        time.sleep(0.5)  # The plain delete now waits on the user's row lock, not on the chain head
        resume.set()
        eraser.join(20)
        deleter.join(20)

        self.assertFalse(eraser.is_alive() or deleter.is_alive(), "both deletes finished")
        self.assertEqual(errors, [])
        self.assertTrue(outcomes["erasure"].is_ok(), outcomes["erasure"])
        self.assertFalse(User.objects.filter(pk=user_pk).exists())
        self.assertFalse(AuditEvent.objects.filter(user_id=user_pk).exists())
        self.assertEqual(AuditIntegrityService._verify_hash_chain(list(AuditEvent.objects.all())), [])
