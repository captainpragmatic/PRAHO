"""An erased person's address is blocked for good, on the suppression row that already exists (#934).

The block is one more suppression reason, ``erased``. It never expires, a later bounce or manual block never
replaces it, and the generic unsuppress never lifts it: only ``lift_block(..., erased=True)`` does, which a later
change calls when the person proves the mailbox is theirs. One normaliser gives every check the same key for the
shapes an address is written in.
"""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from apps.notifications.models import EmailLog, EmailSuppression, normalize_recipient, suppression_hash
from apps.notifications.services import EmailSuppressionService, suppress_after_soft_bounce

ADDRESS = "erased.person@example.ro"


def _row() -> EmailSuppression:
    return EmailSuppression.objects.get(email_hash=suppression_hash(ADDRESS))


def _later(days: int) -> object:
    return patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(days=days))


class ErasedBlockTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)

    def test_the_block_is_written_with_no_row_before_it(self) -> None:
        self.assertFalse(EmailSuppression.objects.exists())
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        row = _row()
        self.assertEqual(row.reason, "erased")
        self.assertIsNone(row.expires_at)
        self.assertIsNone(row.marketing_opt_out_at)
        self.assertEqual(row.email_encrypted, "")  # the address itself is not kept
        self.assertTrue(EmailSuppression.is_suppressed(ADDRESS, essential=True))

    def test_the_block_replaces_an_expiring_bounce_and_keeps_an_opt_out(self) -> None:
        for before in ("hard_bounce", "soft_bounce_threshold", "manual", "unsubscribe"):
            with self.subTest(before=before):
                EmailSuppression.objects.all().delete()
                EmailSuppression.suppress(ADDRESS, before, expires_days=30)
                opted_out = _row().marketing_opt_out_at is not None
                self.assertEqual(opted_out, before == "unsubscribe")
                EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
                row = _row()
                self.assertEqual(row.reason, "erased")
                self.assertIsNone(row.expires_at)
                self.assertEqual(row.marketing_opt_out_at is not None, opted_out)
                self.assertEqual(EmailSuppression.objects.count(), 1)

    def test_the_block_drops_a_stored_copy_of_the_address_readable_or_not(self) -> None:
        for stored in ("readable", "unreadable"):
            with self.subTest(stored=stored):
                EmailSuppression.objects.all().delete()
                row = EmailSuppression(
                    email_hash=suppression_hash(ADDRESS), reason="hard_bounce", email_encrypted=ADDRESS
                )
                row.save()
                EmailSuppression.suppress(ADDRESS, "unsubscribe")
                if stored == "unreadable":
                    EmailSuppression.objects.filter(pk=row.pk).update(email_encrypted="aes:v1:bm90LXJlYWRhYmxl")
                self.assertNotEqual(_row().email_encrypted, "")
                EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
                erased = _row()
                self.assertEqual((erased.reason, erased.email_encrypted), ("erased", ""))
                self.assertIsNotNone(erased.marketing_opt_out_at)

    def test_a_later_bounce_or_manual_block_leaves_the_block_as_it_is(self) -> None:
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        EmailSuppression.suppress(ADDRESS, "hard_bounce")
        EmailSuppression.suppress(ADDRESS, "complaint")
        EmailSuppressionService.suppress_email(ADDRESS, "manual", duration_days=7)
        EmailSuppression.suppress(ADDRESS, "unsubscribe")  # an opt-out is still recorded
        row = _row()
        self.assertEqual((row.reason, row.expires_at), ("erased", None))
        self.assertIsNotNone(row.marketing_opt_out_at)

    def test_the_soft_bounce_threshold_leaves_the_block_as_it_is(self) -> None:
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        now = timezone.now()
        for _ in range(3):
            EmailLog.objects.create(to_addr=ADDRESS, subject="x", status="soft_bounced", sent_at=now)
        suppress_after_soft_bounce(ADDRESS, now)
        self.assertEqual((_row().reason, _row().expires_at), ("erased", None))

    def test_expiry_and_the_generic_unsuppress_never_lift_it(self) -> None:
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        with _later(365 * 20):
            self.assertTrue(EmailSuppression.is_suppressed(ADDRESS))
            self.assertEqual(EmailSuppression.lift_block(suppression_hash(ADDRESS), expired_only=True)[0], False)
        self.assertFalse(EmailSuppressionService.unsuppress_email(ADDRESS))
        self.assertFalse(EmailSuppression.lift_block(suppression_hash(ADDRESS))[0])
        self.assertEqual(_row().reason, "erased")

    def test_only_an_erased_lift_lifts_it_and_it_lifts_nothing_else(self) -> None:
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        EmailSuppression.suppress(ADDRESS, "unsubscribe")
        lifted, row = EmailSuppression.lift_block(suppression_hash(ADDRESS), erased=True)
        self.assertTrue(lifted)
        assert row is not None
        self.assertEqual(row.reason, "")
        self.assertIsNotNone(row.marketing_opt_out_at)  # the opt-out stays
        EmailSuppression.suppress(ADDRESS, "hard_bounce")
        self.assertFalse(EmailSuppression.lift_block(suppression_hash(ADDRESS), erased=True)[0])
        self.assertEqual(_row().reason, "hard_bounce")

    def test_erased_among_is_a_plain_read(self) -> None:
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        EmailSuppression.suppress("expired.bounce@example.ro", "hard_bounce", expires_days=1)
        with _later(30), CaptureQueriesContext(connection) as queries:
            self.assertTrue(EmailSuppression.erased_among(["other@example.ro", f"Person <{ADDRESS.upper()}>"]))
            self.assertFalse(EmailSuppression.erased_among(["expired.bounce@example.ro"]))
        self.assertEqual(len(queries), 2)
        self.assertTrue(all(query["sql"].lstrip().upper().startswith("SELECT") for query in queries))
        self.assertNotIn("FOR UPDATE", " ".join(query["sql"] for query in queries).upper())
        self.assertEqual(EmailSuppression.objects.count(), 2)  # the expired block was not cleaned up here
        self.assertFalse(EmailSuppression.erased_among([]))


class AddressShapeTests(TestCase):
    def test_the_shapes_of_one_address_normalise_to_one_key(self) -> None:
        for shape in (
            ADDRESS,
            ADDRESS.upper(),
            f"  {ADDRESS}  ",
            f"Erased Person <{ADDRESS}>",
            f'"Person, Erased" <{ADDRESS}>',
            f"<{ADDRESS}>",
        ):
            with self.subTest(shape=shape):
                self.assertEqual(normalize_recipient(shape), ADDRESS)
                self.assertEqual(suppression_hash(shape), suppression_hash(ADDRESS))

    def test_a_quoted_local_part_is_the_address_the_backend_sends_to(self) -> None:
        # The SMTP backend sends `"erased.person"@example.ro` as erased.person@example.ro: one address, one key.
        for shape in ('"erased.person"@example.ro', 'Person <"Erased.Person"@Example.ro>'):
            with self.subTest(shape=shape):
                self.assertEqual(normalize_recipient(shape), ADDRESS)
        self.assertEqual(normalize_recipient('"a\\"b"@example.ro'), '"a\\"b"@example.ro')  # still needs its quotes
        EmailSuppression.suppress('"erased.person"@example.ro', EmailSuppression.ERASED)
        self.assertTrue(EmailSuppression.erased_among([ADDRESS]))

    def test_a_non_ascii_domain_and_its_idna_form_are_one_address(self) -> None:
        self.assertEqual(normalize_recipient("Ana@Ţară.ro"), "ana@xn--ar-kla59a.ro")
        self.assertEqual(normalize_recipient("ana@xn--ar-kla59a.ro"), "ana@xn--ar-kla59a.ro")
        EmailSuppression.suppress("ana@ţară.ro", EmailSuppression.ERASED)
        self.assertTrue(EmailSuppression.erased_among(["ana@xn--ar-kla59a.ro"]))

    def test_near_addresses_are_other_addresses(self) -> None:
        EmailSuppression.suppress(ADDRESS, EmailSuppression.ERASED)
        for other in (
            "erased.person+tag@example.ro",
            "someone.else@example.ro",
            "another.erased.person@example.ro",
            "erased.person@example.ro.attacker.test",
        ):
            with self.subTest(other=other):
                self.assertFalse(EmailSuppression.erased_among([other]))

    def test_an_entry_that_is_not_exactly_one_mailbox_normalises_to_nothing(self) -> None:
        for entry in (
            "",
            "   ",
            "not-an-address",
            "Name erased.person@example.ro",
            f"{ADDRESS}, other@example.ro",
            "@x.ro",
            f"{ADDRESS}, <>",
        ):
            with self.subTest(entry=entry):
                self.assertEqual(normalize_recipient(entry), "")
        self.assertFalse(EmailSuppression.erased_among(["", f"{ADDRESS}, other@example.ro"]))

    def test_a_plain_lower_case_address_hashes_as_before(self) -> None:
        import hashlib  # noqa: PLC0415

        self.assertEqual(suppression_hash(ADDRESS), hashlib.sha256(ADDRESS.encode()).hexdigest())
