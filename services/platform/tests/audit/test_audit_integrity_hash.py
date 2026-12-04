"""
Tests for audit event tamper detection (#217, keyed v2 tier of #313).

v1 history: `_verify_hash_chain` read metadata["integrity_hash"] and skipped the comparison
when it was absent — and nothing ever wrote it, so every integrity check reported compliant
regardless of how rows had been altered (#217).

v2: events are stamped with an HMAC-SHA256 over the evidence payload (old/new values and
metadata included), keyed via the audit-integrity derivation domains with key-id rotation.
Post-cutover, a missing or downgraded marker is COMPROMISED, not legacy.

v3 also covers who and where: user, address, user agent, request, session and the review flag.
v2 left them out because anonymization cleared them unsigned; every writer of them now re-stamps.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import timedelta
from unittest.mock import patch

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from apps.audit.models import AuditEvent, AuditIntegrityCheck, audit_mutation_allowed
from apps.audit.services import AuditIntegrityService
from apps.common.key_derivation import derive_key
from apps.users.models import User


class AuditEventIntegrityHashTestCase(TestCase):
    """#217: a created audit event carries a keyed MAC, and a mutated one is detected."""

    def setUp(self) -> None:
        self.user = User.objects.create_user(email="auditor@example.com", password="testpass123")
        self.content_type = ContentType.objects.get_for_model(User)

    def _event(self, description: str = "Original description", **overrides: object) -> AuditEvent:
        fields: dict[str, object] = {
            "user": self.user,
            "action": "login_success",
            "category": "authentication",
            "severity": "low",
            "content_type": self.content_type,
            "object_id": str(self.user.id),
            "description": description,
            "ip_address": "192.168.1.1",
        }
        fields.update(overrides)
        return AuditEvent.objects.create(**fields)

    def test_created_event_is_stamped_with_an_integrity_hash(self) -> None:
        """Nothing wrote integrity_hash before #217 — it appeared at exactly one line, the read."""
        event = self._event()

        event.refresh_from_db()
        self.assertIn("integrity_hash", event.metadata)
        self.assertEqual(event.metadata["integrity_hash_version"], AuditIntegrityService.HASH_VERSION)
        self.assertIn("integrity_key_id", event.metadata)
        # Recomputing the marker on the stamped row must match: the payload strips the
        # reserved marker keys, so the stamp is stable under its own presence.
        recomputed = AuditIntegrityService.integrity_stamp_marker(event)
        self.assertEqual(event.metadata["integrity_hash"], recomputed["integrity_hash"])

    def test_untampered_event_verifies_clean(self) -> None:
        event = self._event()
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(issues, [])

    def test_tampered_event_is_detected(self) -> None:
        """The whole point of #217: rewriting an audit row must be caught."""
        event = self._event()
        event.refresh_from_db()

        # Rewrite history the way an attacker would: straight to the column, no signal.
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(description="TAMPERED — this never happened")
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "hash_mismatch")
        self.assertEqual(issues[0]["severity"], "critical")

    def test_nested_metadata_tamper_is_detected(self) -> None:
        """v2 covers metadata: rewriting evidence inside the blob must change the MAC."""
        event = self._event()
        event.refresh_from_db()
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(
                metadata={**event.metadata, "amount_cents": 1}  # attacker shrinks the evidence
            )
        event.refresh_from_db()
        # Restore the marker keys the update just clobbered? No — the update above kept
        # them (spread), so only the covered payload changed.
        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "hash_mismatch")

    def test_old_new_values_tamper_is_detected(self) -> None:
        """v2 covers old_values/new_values — v1 did not, which left the evidence unprotected."""
        event = self._event()
        event.refresh_from_db()
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(new_values={"value": "laundered"})
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "hash_mismatch")

    def test_gdpr_anonymization_causes_no_false_positive(self) -> None:
        """The M1 kill-shot: v1 covered user_id and ip_address, and anonymization cleared them
        unsigned, so every anonymized row was a false CRITICAL. The real paths now re-stamp."""
        from apps.audit.person_events import capture_subject, remove_identity  # noqa: PLC0415
        from apps.audit.services import AuditRetentionService  # noqa: PLC0415

        anonymized = self._event(description="anonymized")
        identity_removed = self._event(description="identity removed")
        self.assertEqual(AuditRetentionService._anonymize_events([anonymized]), 1)
        with audit_mutation_allowed("gdpr_identity_removal"):
            self.assertTrue(
                remove_identity(identity_removed, capture_subject(self.user), removed_at=timezone.now().isoformat())
            )

        for event in (anonymized, identity_removed):
            event.refresh_from_db()
            self.assertIsNone(event.user_id)
            self.assertIsNone(event.ip_address)
        self.assertEqual(AuditIntegrityService._verify_hash_chain([anonymized, identity_removed]), [])

    def test_a_tampered_row_is_scrubbed_but_never_re_signed(self) -> None:
        """Anonymization and identity removal still remove the person, but do not launder the tampering."""
        from apps.audit.person_events import capture_subject, remove_identity  # noqa: PLC0415
        from apps.audit.services import AuditRetentionService  # noqa: PLC0415

        to_anonymize = self._event(description="to anonymize")
        to_scrub = self._event(description=f"note by {self.user.email}")
        with audit_mutation_allowed("test tamper"):
            AuditEvent.objects.filter(pk=to_anonymize.pk).update(severity="critical")
            AuditEvent.objects.filter(pk=to_scrub.pk).update(category="security_event")
        to_anonymize.refresh_from_db()
        to_scrub.refresh_from_db()

        self.assertEqual(AuditRetentionService._anonymize_events([to_anonymize]), 1)
        with audit_mutation_allowed("gdpr_identity_removal"):
            remove_identity(to_scrub, capture_subject(self.user), removed_at=timezone.now().isoformat())

        for event in (to_anonymize, to_scrub):
            event.refresh_from_db()
            self.assertIsNone(event.user_id)
            self.assertEqual(
                [issue["type"] for issue in AuditIntegrityService._verify_hash_chain([event])], ["hash_mismatch"]
            )
        self.assertNotIn(self.user.email, to_scrub.description)

    def test_rewriting_who_or_where_is_detected(self) -> None:
        """v3 covers the actor and network identity: re-attributing an action is tampering."""
        other = User.objects.create_user(email="framed@example.com", password="testpass123")
        rewrites = {
            "user": {"user": other},
            "user cleared": {"user": None},
            "ip_address": {"ip_address": "10.9.8.7"},
            "user_agent": {"user_agent": "curl/8"},
            "request_id": {"request_id": "forged-request"},
            "session_key": {"session_key": "s1:forged"},
            "requires_review": {"requires_review": True},
        }
        for label, values in rewrites.items():
            with self.subTest(label):
                event = self._event(user_agent="Mozilla/5.0", request_id="req-1", session_key="sess-1")
                with audit_mutation_allowed("test tamper"):
                    AuditEvent.objects.filter(pk=event.pk).update(**values)
                event.refresh_from_db()
                issues = AuditIntegrityService._verify_hash_chain([event])
                self.assertEqual([issue["type"] for issue in issues], ["hash_mismatch"])

    def test_text_appended_past_the_user_agent_cap_is_detected(self) -> None:
        event = self._event(user_agent="x" * 2000)
        event.refresh_from_db()
        with audit_mutation_allowed("test tamper"):
            AuditEvent.objects.filter(pk=event.pk).update(user_agent=event.user_agent + " appended")
        event.refresh_from_db()
        self.assertEqual(
            [issue["type"] for issue in AuditIntegrityService._verify_hash_chain([event])], ["hash_mismatch"]
        )

    def test_a_stored_session_digest_swapped_for_its_raw_key_is_detected(self) -> None:
        event = self._event(session_key="raw-session-key-value")
        event.refresh_from_db()
        self.assertNotEqual(event.session_key, "raw-session-key-value")  # stored digested
        with audit_mutation_allowed("test tamper"):
            AuditEvent.objects.filter(pk=event.pk).update(session_key="raw-session-key-value")
        event.refresh_from_db()
        self.assertEqual(
            [issue["type"] for issue in AuditIntegrityService._verify_hash_chain([event])], ["hash_mismatch"]
        )

    def test_a_malformed_marker_is_not_authentic_and_does_not_raise(self) -> None:
        # The key id is only a hint (outside the MAC): a malformed one falls back to trying every key.
        markers = {
            "list key id": ({"integrity_key_id": ["x"]}, True),
            "non-ascii hash": ({"integrity_hash": "é" * 64}, False),
            "short hash": ({"integrity_hash": "abc"}, False),
            "bool version": ({"integrity_hash_version": True}, False),
        }
        for label, (override, expected) in markers.items():
            with self.subTest(label):
                event = self._event()
                event.refresh_from_db()
                event.metadata = {**event.metadata, **override}
                self.assertIs(AuditIntegrityService._is_authentic(event), expected)

    def test_identity_values_verify_in_the_form_the_database_stores(self) -> None:
        """The stamp is computed on the instance before INSERT; the verifier reads the stored row."""
        shapes = {
            "blank address": {"ip_address": ""},
            "no address": {"ip_address": None},
            "non-canonical IPv6": {"ip_address": "2001:0DB8:0000:0000:0000:0000:0000:0001"},
            "IPv4-mapped": {"ip_address": "::ffff:192.0.2.1"},
            "review flag as int": {"requires_review": 1},
            "review flag as string": {"requires_review": "0"},
            "user id as string": {"user_id": str(self.user.pk)},
            "raw session key": {"session_key": "raw-session-key-value"},
            "long user agent": {"user_agent": "x" * 2000},
        }
        for label, values in shapes.items():
            with self.subTest(label):
                actor = {} if "user_id" in values else {"user": self.user}
                created = AuditEvent.objects.create(
                    action="login_success",
                    category="authentication",
                    severity="low",
                    content_type=self.content_type,
                    object_id=str(self.user.id),
                    description="created",
                    **actor,
                    **values,
                )
                bulk = AuditEvent(
                    action="login_success",
                    category="authentication",
                    severity="low",
                    content_type=self.content_type,
                    object_id=str(self.user.id),
                    description="bulk",
                    **actor,
                    **values,
                )
                AuditEvent.objects.bulk_create([bulk])
                for event in (created, bulk):
                    event.refresh_from_db()
                    self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])

    def test_hashed_era_event_with_a_stripped_hash_is_critical(self) -> None:
        """Deleting the hash must not buy an attacker a clean report.

        The version marker survives independently, so a row written after hashing began is
        still known to need one.
        """
        event = self._event()
        event.refresh_from_db()
        metadata = dict(event.metadata)
        del metadata["integrity_hash"]
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(metadata=metadata)
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "missing_integrity_hash")
        self.assertEqual(issues[0]["severity"], "critical")

    def test_stripped_marker_is_a_downgrade_attack_post_cutover(self) -> None:
        """Post-cutover (AUDIT_INTEGRITY_REQUIRE_V2, the default), a row with no marker at
        all is COMPROMISED — an attacker stripping both keys must not demote the row to an
        info-level legacy finding."""
        event = self._event()
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(metadata={})
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "integrity_marker_downgrade")
        self.assertEqual(issues[0]["severity"], "critical")

    @override_settings(AUDIT_INTEGRITY_REQUIRE_V2=False)
    def test_legacy_event_is_unverifiable_only_during_migration_window(self) -> None:
        """During the restamp window (setting disabled), unmarked rows report info-level —
        thousands of critical legacy findings would bury a real mismatch."""
        event = self._event()
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(metadata={})
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "unverifiable_legacy_event")
        self.assertEqual(issues[0]["severity"], "info")

    @override_settings(AUDIT_INTEGRITY_REQUIRE_V2=False)
    def test_v1_row_verifies_under_legacy_algorithm_during_migration_window(self) -> None:
        event = self._event()
        event.refresh_from_db()
        v1_metadata = {
            "integrity_hash": AuditIntegrityService._calculate_event_hash(event),
            "integrity_hash_version": 1,
        }
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(metadata=v1_metadata)
        event.refresh_from_db()

        self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])

    def test_v1_row_is_compromised_post_cutover(self) -> None:
        event = self._event()
        event.refresh_from_db()
        v1_metadata = {
            "integrity_hash": AuditIntegrityService._calculate_event_hash(event),
            "integrity_hash_version": 1,
        }
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=event.pk).update(metadata=v1_metadata)
        event.refresh_from_db()

        issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "integrity_marker_downgrade")

    def test_hash_survives_a_legitimate_metadata_read(self) -> None:
        """Non-regression: the MAC payload strips its own marker keys, so recomputation on
        the stamped row is stable."""
        event = self._event()
        event.refresh_from_db()
        original_hash = event.metadata["integrity_hash"]

        self.assertEqual(AuditIntegrityService.integrity_stamp_marker(event)["integrity_hash"], original_hash)

    def test_stamping_failure_still_marks_the_event_for_critical_follow_up(self) -> None:
        """#304 review: a stamping failure must not leave the row byte-identical to a legacy
        row — that demotes it to an info-level "unverifiable" finding, the exact
        low-visibility outcome #217 eliminates. The fallback lands the version marker alone,
        so verification reports missing_integrity_hash (critical)."""
        with patch.object(AuditIntegrityService, "integrity_stamp_marker", side_effect=RuntimeError("hash boom")):
            event = self._event(description="Stamping failed for this row")

        event.refresh_from_db()
        self.assertNotIn("integrity_hash", event.metadata)
        self.assertEqual(event.metadata["integrity_hash_version"], AuditIntegrityService.HASH_VERSION)

        issues = AuditIntegrityService._verify_hash_chain([event])
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "missing_integrity_hash")
        self.assertEqual(issues[0]["severity"], "critical")

    def test_one_malformed_row_does_not_abort_the_sweep(self) -> None:
        """#304 review: a per-event computation failure used to propagate and abort the whole
        verification run — every other event in the window silently went unverified. The bad
        row now yields its own critical finding and the sweep continues, still catching the
        tampered row after it."""
        broken = self._event(description="This row will fail verification computation")
        tampered = self._event(description="This row gets tampered")
        with audit_mutation_allowed("test fixture"):
            AuditEvent.objects.filter(pk=tampered.pk).update(description="Rewritten by an attacker")
        broken.refresh_from_db()
        tampered.refresh_from_db()

        real_mac = AuditIntegrityService._compute_event_mac.__func__

        def mac(event: AuditEvent, key: bytes, version: int | None = None) -> str:
            if event.pk == broken.pk:
                raise RuntimeError("verification boom")
            return real_mac(AuditIntegrityService, event, key, version)

        with patch.object(AuditIntegrityService, "_compute_event_mac", side_effect=mac):
            issues = AuditIntegrityService._verify_hash_chain([broken, tampered])

        kinds = {issue["type"] for issue in issues}
        self.assertIn("verification_error", kinds)
        self.assertIn("hash_mismatch", kinds)


class IntegrityKeyLifecycleTestCase(TestCase):
    """Key provisioning and rotation semantics (W11)."""

    def setUp(self) -> None:
        self.user = User.objects.create_user(email="keys@example.com", password="testpass123")
        self.content_type = ContentType.objects.get_for_model(User)
        # derive_key caches per-domain; every env change here must clear it, and the
        # cache must not leak test keys into other tests.
        derive_key.cache_clear()
        self.addCleanup(derive_key.cache_clear)

    def _event(self) -> AuditEvent:
        return AuditEvent.objects.create(
            user=self.user,
            action="login_success",
            category="authentication",
            severity="low",
            content_type=self.content_type,
            object_id=str(self.user.id),
            description="key lifecycle",
        )

    def test_unprovisioned_slots_collapse_to_one_key(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AUDIT_INTEGRITY_SECRET", None)
            os.environ.pop("AUDIT_INTEGRITY_SECRET_PREVIOUS", None)
            derive_key.cache_clear()
            keys = AuditIntegrityService._integrity_keys()
        self.assertEqual(len(keys), 1)

    def test_stamp_verifies_via_previous_key_after_rotation(self) -> None:
        """A row stamped under the old secret must verify after the secret rotates into the
        _PREVIOUS slot — rotation must not invalidate stamped history."""
        old_secret = "old-secret-material-0123456789abcdef"  # test key material
        new_secret = "new-secret-material-0123456789abcdef"  # test key material

        with patch.dict(os.environ, {"AUDIT_INTEGRITY_SECRET": old_secret}):
            os.environ.pop("AUDIT_INTEGRITY_SECRET_PREVIOUS", None)
            derive_key.cache_clear()
            event = self._event()
            event.refresh_from_db()
            self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])

        with patch.dict(
            os.environ,
            {"AUDIT_INTEGRITY_SECRET": new_secret, "AUDIT_INTEGRITY_SECRET_PREVIOUS": old_secret},
        ):
            derive_key.cache_clear()
            event.refresh_from_db()
            self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])

    def test_stamp_fails_verification_once_key_is_fully_retired(self) -> None:
        old_secret = "old-secret-material-0123456789abcdef"  # test key material
        new_secret = "new-secret-material-0123456789abcdef"  # test key material

        with patch.dict(os.environ, {"AUDIT_INTEGRITY_SECRET": old_secret}):
            os.environ.pop("AUDIT_INTEGRITY_SECRET_PREVIOUS", None)
            derive_key.cache_clear()
            event = self._event()
            event.refresh_from_db()

        with patch.dict(os.environ, {"AUDIT_INTEGRITY_SECRET": new_secret}):
            os.environ.pop("AUDIT_INTEGRITY_SECRET_PREVIOUS", None)
            derive_key.cache_clear()
            issues = AuditIntegrityService._verify_hash_chain([event])

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["type"], "hash_mismatch")
        self.assertIn("unrecognized key id", issues[0]["description"])


class VerifyAuditIntegrityHonestyTestCase(TestCase):
    """W3: the check never lies about its own health."""

    def setUp(self) -> None:
        self.user = User.objects.create_user(email="honesty@example.com", password="testpass123")
        self.content_type = ContentType.objects.get_for_model(User)

    def test_empty_window_is_a_warning_not_healthy(self) -> None:
        """Zero events means nothing was verified — "healthy" would be evidence-free."""
        window_start = timezone.now() + timedelta(days=300)
        window_end = window_start + timedelta(hours=1)

        result = AuditIntegrityService.verify_audit_integrity(window_start, window_end)

        check = result.unwrap()
        self.assertEqual(check.status, "warning")
        self.assertEqual(check.records_checked, 0)
        self.assertEqual(check.findings[0]["type"], "empty_verification_window")

    def test_crash_persists_an_error_status_row(self) -> None:
        """A verification crash must land a status="error" row (outside the failed
        transaction) so dashboards count failures instead of defaulting to healthy."""
        start = timezone.now() - timedelta(hours=1)
        end = timezone.now() + timedelta(hours=1)

        with patch.object(AuditIntegrityService, "_verify_hash_chain", side_effect=RuntimeError("checker crashed")):
            result = AuditIntegrityService.verify_audit_integrity(start, end)

        check = result.unwrap()
        self.assertEqual(check.status, "error")
        self.assertEqual(check.findings[0]["type"], "verification_error")
        # And it is really persisted, not just returned
        self.assertTrue(AuditIntegrityCheck.objects.filter(pk=check.pk, status="error").exists())


class AtomicCreateAndStampTestCase(TestCase):
    """#313 point 4: the stamp rides along on the INSERT instead of a second write.

    Before this, creation was create-then-UPDATE-metadata. That left a window in which the
    row existed with no marker: a verifier reading during it classified the row as legacy /
    unverifiable, and a crash between the two writes left it that way permanently.
    """

    def setUp(self) -> None:
        self.user = User.objects.create_user(email="atomic@example.com", password="testpass123")
        self.content_type = ContentType.objects.get_for_model(User)

    def _event(self, **overrides: object) -> AuditEvent:
        fields: dict[str, object] = {
            "user": self.user,
            "action": "login_success",
            "category": "authentication",
            "severity": "low",
            "content_type": self.content_type,
            "object_id": str(self.user.id),
            "description": "Atomically stamped event",
            "ip_address": "192.168.1.1",
        }
        fields.update(overrides)
        return AuditEvent.objects.create(**fields)

    def test_creation_issues_a_single_insert_and_no_update(self) -> None:
        """The whole point: one write, so no unstamped row is ever observable."""
        with CaptureQueriesContext(connection) as captured:
            self._event()

        statements = [q["sql"].strip().upper() for q in captured.captured_queries]
        self.assertEqual(len([s for s in statements if s.startswith("INSERT")]), 1)
        self.assertEqual([s for s in statements if s.startswith("UPDATE")], [])

    def test_row_is_stamped_and_verifying_as_soon_as_it_exists(self) -> None:
        event = self._event()

        event.refresh_from_db()
        self.assertIn("integrity_hash", event.metadata)
        self.assertEqual(event.metadata["integrity_hash_version"], AuditIntegrityService.HASH_VERSION)
        self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])

    def test_stamp_is_present_on_the_in_memory_instance(self) -> None:
        """Callers that keep the returned instance must see the same metadata as the DB row."""
        event = self._event()

        self.assertIn("integrity_hash", event.metadata)
        stored = AuditEvent.objects.get(pk=event.pk)
        self.assertEqual(event.metadata["integrity_hash"], stored.metadata["integrity_hash"])

    def test_stamping_failure_still_writes_the_row_marked_critical(self) -> None:
        """Fail-open on the event, fail-closed on the classification: a stamp failure must
        not lose the audit event, but must not let it pass as a benign legacy row either."""
        with patch.object(AuditIntegrityService, "integrity_stamp_marker", side_effect=RuntimeError("hsm down")):
            event = self._event(description="stamp failed but event survives")

        event.refresh_from_db()
        self.assertNotIn("integrity_hash", event.metadata)
        # The version marker alone is what makes the verifier call this critical rather than
        # demoting it to an info-level "unverifiable legacy" finding.
        self.assertEqual(event.metadata["integrity_hash_version"], AuditIntegrityService.HASH_VERSION)
        findings = AuditIntegrityService._verify_hash_chain([event])
        self.assertEqual(findings[0]["type"], "missing_integrity_hash")
        self.assertEqual(findings[0]["severity"], "critical")

    def test_explicit_timestamp_is_honoured(self) -> None:
        """timestamp moved from auto_now_add to a plain default, which is what makes the
        value available at pre_save. A caller-supplied timestamp is now respected rather
        than silently overwritten — several tests already assumed this."""
        backdated = timezone.now() - timedelta(days=30)

        event = self._event(timestamp=backdated)

        event.refresh_from_db()
        self.assertAlmostEqual(event.timestamp, backdated, delta=timedelta(seconds=1))
        # And the MAC covers the timestamp actually stored, so the row still verifies.
        self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])

    def test_omitted_timestamp_still_defaults_to_now(self) -> None:
        before = timezone.now()

        event = self._event()

        self.assertGreaterEqual(event.timestamp, before)
        self.assertLessEqual(event.timestamp, timezone.now())

    def test_update_does_not_restamp(self) -> None:
        """Re-hashing on update would launder a tampered row."""
        event = self._event()
        original = event.metadata["integrity_hash"]

        with audit_mutation_allowed("test"):
            event.description = "changed after the fact"
            event.save()

        event.refresh_from_db()
        self.assertEqual(event.metadata["integrity_hash"], original)
        # The row now fails verification, which is exactly the intent.
        findings = AuditIntegrityService._verify_hash_chain([event])
        self.assertEqual(findings[0]["type"], "hash_mismatch")


def make_v2_row(user: User) -> AuditEvent:
    """A row as v2 left it: stamped from the literal v2 payload, the exact pre-v3 format."""
    event = AuditEvent.objects.create(
        user=user,
        action="login_success",
        category="authentication",
        severity="low",
        description="written under v2",
        ip_address="192.168.1.1",
    )
    payload = {
        "version": 2,
        "id": str(event.id),
        "timestamp": event.timestamp.isoformat(),
        "action": "login_success",
        "actor_type": event.actor_type,
        "is_sensitive": False,
        "content_type_id": None,
        "object_id": "",
        "description": "written under v2",
        "old_values": {},
        "new_values": {},
        "category": "authentication",
        "severity": "low",
        "metadata": {},
    }
    key = derive_key("audit-integrity")
    mac = hmac.new(
        key, json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(), hashlib.sha256
    ).hexdigest()
    marker = {
        "integrity_hash": mac,
        "integrity_hash_version": 2,
        "integrity_key_id": hashlib.sha256(key).hexdigest()[:8],
    }
    with audit_mutation_allowed("test fixture"):
        AuditEvent.objects.filter(pk=event.pk).update(metadata=marker)
    event.refresh_from_db()
    return event


class AuditIntegrityV2UpgradeWindowTests(TestCase):
    """v2 rows written before v3 stay verifiable only in the upgrade window, and never vouch for identity.

    The v2 stamp is rebuilt here from a literal payload (the exact v2 format), not through the service's
    builder, so a change to the builder cannot hide a compatibility break.
    """

    def setUp(self) -> None:
        self.user = User.objects.create_user(email="v2row@example.com", password="testpass123")

    def _v2_row(self) -> AuditEvent:
        return make_v2_row(self.user)

    def test_a_v2_row_verifies_only_in_the_upgrade_window(self) -> None:
        event = self._v2_row()
        with override_settings(AUDIT_INTEGRITY_REQUIRE_V2=False):
            self.assertEqual(AuditIntegrityService._verify_hash_chain([event]), [])
            self.assertTrue(AuditIntegrityService._is_authentic(event))
        issues = AuditIntegrityService._verify_hash_chain([event])
        self.assertEqual([issue["type"] for issue in issues], ["integrity_marker_downgrade"])
        self.assertFalse(AuditIntegrityService._is_authentic(event))

    def test_a_v2_stamp_relabelled_as_v3_does_not_verify(self) -> None:
        event = self._v2_row()
        with audit_mutation_allowed("test tamper"):
            AuditEvent.objects.filter(pk=event.pk).update(metadata={**event.metadata, "integrity_hash_version": 3})
        event.refresh_from_db()
        issues = AuditIntegrityService._verify_hash_chain([event])
        self.assertEqual([issue["type"] for issue in issues], ["hash_mismatch"])
        self.assertFalse(AuditIntegrityService._is_authentic(event))

    def test_a_replayed_v2_stamp_cannot_launder_an_identity_rewrite(self) -> None:
        """A v2 MAC survives in chain links; replayed onto a row, it does not cover who acted."""
        event = self._v2_row()
        other = User.objects.create_user(email="framed@example.com", password="testpass123")
        with audit_mutation_allowed("test tamper"):
            AuditEvent.objects.filter(pk=event.pk).update(user=other)
        event.refresh_from_db()
        # Outside the upgrade window the replay is a downgrade, and nothing will re-sign the row.
        self.assertEqual(
            [issue["type"] for issue in AuditIntegrityService._verify_hash_chain([event])],
            ["integrity_marker_downgrade"],
        )
        self.assertFalse(AuditIntegrityService._is_authentic(event))
