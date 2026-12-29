"""The customer SFTP allowlist chokepoint (#787, ADR-0073): the network rule, the cap, expiry and audits."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.provisioning import sftp_allowlist
from apps.provisioning.sftp_allowlist_models import SftpAllowedNetwork, UncheckedNetworkWriteError
from apps.provisioning.sftp_networks import canonical_sftp_network
from tests.provisioning.sftp_fixtures import make_account, make_server


class NetworkRuleTests(TestCase):
    def test_refused_networks_each_name_their_reason(self) -> None:
        cases = {
            "": "network_malformed",
            "not-an-ip": "network_malformed",
            "203.0.113.0/23": "network_width",
            "2001:db8:1::/47": "network_width",
            "224.0.0.1": "network_class",
            "ff02::1": "network_class",
            "0.0.0.0": "network_class",
            "127.0.0.1": "network_class",
            "169.254.1.1": "network_class",
            "fe80::1": "network_class",
            "240.0.0.1": "network_class",
            "::ffff:203.0.113.5": "network_class",
            "2001:0:1::1": "network_class",
            "2002:cb00:7105::1": "network_class",
            "fec0::1": "network_class",
            "2606:4700:4700::1111%eth0/128": "network_malformed",
            "2606:4700:4700::1111%eth0": "network_malformed",
            "10.1.2.3": "network_private",
            "192.168.1.0/24": "network_private",
            "100.64.0.1": "network_private",
            "fd00::1": "network_private",
        }
        for raw, code in cases.items():
            with self.subTest(raw=raw), self.assertRaises(ValidationError) as caught:
                canonical_sftp_network(raw)
            self.assertEqual(caught.exception.code, code)

    def test_addresses_become_host_networks_for_ipv4_and_a_64_for_ipv6(self) -> None:
        self.assertEqual(canonical_sftp_network("8.8.8.8"), ("8.8.8.8/32", 4))
        self.assertEqual(canonical_sftp_network("2a01:4f8:1:2:3:4:5:6"), ("2a01:4f8:1:2::/64", 6))
        self.assertEqual(canonical_sftp_network(" 8.8.4.0/24 "), ("8.8.4.0/24", 4))
        self.assertEqual(canonical_sftp_network("8.8.4.7/24"), ("8.8.4.0/24", 4))

    @override_settings(SFTP_ALLOWLIST_ACCEPT_PRIVATE=True)
    def test_only_the_lab_setting_relaxes_the_private_class(self) -> None:
        self.assertEqual(canonical_sftp_network("172.20.0.5"), ("172.20.0.5/32", 4))
        with self.assertRaises(ValidationError):
            canonical_sftp_network("127.0.0.1")


class ChokepointTests(TestCase):
    def setUp(self) -> None:
        self.account = make_account(make_server())

    def add(self, raw: str, **kwargs: object) -> SftpAllowedNetwork:
        result = sftp_allowlist.add_network(self.account.pk, raw, **kwargs)
        self.assertTrue(result.is_ok(), result)
        return result.unwrap()

    def events(self, action: str) -> int:
        return AuditEvent.objects.filter(action=action, object_id=str(self.account.pk)).count()

    def test_an_add_is_canonical_expires_in_90_days_and_is_audited(self) -> None:
        now = timezone.now()
        entry = self.add("8.8.8.8", label="office", now=now)
        self.assertEqual((entry.network, entry.family, entry.label), ("8.8.8.8/32", 4, "office"))
        self.assertEqual(entry.expires_at, now + timedelta(days=90))
        self.assertEqual(self.events("sftp_network_added"), 1)

    def test_a_refused_network_writes_and_audits_nothing(self) -> None:
        result = sftp_allowlist.add_network(self.account.pk, "10.0.0.1")
        self.assertTrue(result.is_err())
        self.assertFalse(SftpAllowedNetwork.objects.exists())
        self.assertEqual(self.events("sftp_network_added"), 0)

    def test_a_duplicate_is_refused(self) -> None:
        self.add("8.8.8.8")
        self.assertTrue(sftp_allowlist.add_network(self.account.pk, "8.8.8.8/32").is_err())

    def test_at_most_ten_networks(self) -> None:
        for n in range(10):
            self.add(f"8.8.{n}.1")
        result = sftp_allowlist.add_network(self.account.pk, "8.8.200.1")
        self.assertTrue(result.is_err())
        self.assertIn("10", result.unwrap_err())

    def test_an_add_sweeps_the_accounts_expired_rows_first_and_audits_each(self) -> None:
        past = timezone.now() - timedelta(days=91)
        for n in range(10):
            sftp_allowlist.add_network(self.account.pk, f"8.8.{n}.1", now=past)
        self.add("8.8.200.1")
        self.assertEqual(SftpAllowedNetwork.objects.filter(account=self.account).count(), 1)
        self.assertEqual(self.events("sftp_network_expired"), 10)

    def test_a_re_add_at_the_expiry_boundary_before_the_sweep_is_a_fresh_entry(self) -> None:
        start = timezone.now() - timedelta(days=90)
        self.add("8.8.8.8", now=start)
        now = start + timedelta(days=90)  # expires_at == now: no longer valid
        entry = self.add("8.8.8.8", now=now)
        self.assertEqual(entry.expires_at, now + timedelta(days=90))
        self.assertEqual(self.events("sftp_network_expired"), 1)

    def test_the_clock_is_read_after_the_lock_so_a_wait_that_crosses_expiry_is_judged_now(self) -> None:
        start = timezone.now() - timedelta(days=90, seconds=-1)  # expires one second from now
        self.add("8.8.8.8", now=start)
        later = timezone.now() + timedelta(seconds=5)
        locked = sftp_allowlist._locked_account

        def lock_then_time_passes(account_id: object) -> object:
            account = locked(account_id)
            patcher.start()  # the clock moves on while this caller waited for the lock
            return account

        patcher = patch.object(sftp_allowlist.timezone, "now", return_value=later)
        self.addCleanup(patch.stopall)
        with patch.object(sftp_allowlist, "_locked_account", side_effect=lock_then_time_passes):
            entry = self.add("8.8.8.8")
        self.assertEqual(entry.expires_at, later + timedelta(days=90))

    def test_an_extension_reads_the_clock_after_the_lock(self) -> None:
        entry = self.add("8.8.8.8", now=timezone.now() - timedelta(days=90, seconds=-1))
        later = timezone.now() + timedelta(seconds=5)
        locked = sftp_allowlist._locked_account
        patcher = patch.object(sftp_allowlist.timezone, "now", return_value=later)
        self.addCleanup(patch.stopall)

        def lock_then_time_passes(account_id: object) -> object:
            account = locked(account_id)
            patcher.start()
            return account

        with patch.object(sftp_allowlist, "_locked_account", side_effect=lock_then_time_passes):
            extended = sftp_allowlist.extend_network(self.account.pk, entry.pk).unwrap()
        self.assertEqual(extended.expires_at, later + timedelta(days=90))

    def test_extending_gives_a_fresh_lifetime_and_is_audited(self) -> None:
        start = timezone.now() - timedelta(days=30)
        entry = self.add("8.8.8.8", now=start)
        now = timezone.now()
        extended = sftp_allowlist.extend_network(self.account.pk, entry.pk, now=now).unwrap()
        self.assertEqual(extended.expires_at, now + timedelta(days=90))
        self.assertEqual(self.events("sftp_network_extended"), 1)

    def test_renewing_an_expired_entry_rechecks_the_cap(self) -> None:
        past = timezone.now() - timedelta(days=91)
        stale = self.add("8.8.250.1", now=past)
        for n in range(10):  # written directly: an add would sweep the expired row first
            SftpAllowedNetwork(
                account=self.account, network=f"8.8.{n}.1/32", family=4, expires_at=timezone.now() + timedelta(days=1)
            ).save()
        result = sftp_allowlist.extend_network(self.account.pk, stale.pk)
        self.assertTrue(result.is_err())
        stale.refresh_from_db()
        self.assertLess(stale.expires_at, timezone.now())

    def test_removal_deletes_and_audits(self) -> None:
        entry = self.add("8.8.8.8")
        self.assertEqual(sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap(), "8.8.8.8/32")
        self.assertFalse(SftpAllowedNetwork.objects.exists())
        self.assertEqual(self.events("sftp_network_removed"), 1)

    def test_another_accounts_entry_cannot_be_extended_or_removed(self) -> None:
        other = make_account(self.account.server)
        entry = sftp_allowlist.add_network(other.pk, "8.8.8.8").unwrap()
        self.assertTrue(sftp_allowlist.remove_network(self.account.pk, entry.pk).is_err())
        self.assertTrue(sftp_allowlist.extend_network(self.account.pk, entry.pk).is_err())
        self.assertTrue(SftpAllowedNetwork.objects.filter(pk=entry.pk).exists())


class ModelGuardTests(TestCase):
    def setUp(self) -> None:
        self.entry = sftp_allowlist.add_network(make_account(make_server()).pk, "8.8.8.8").unwrap()

    def test_save_reapplies_the_rule(self) -> None:
        for network, family in (("10.0.0.1/32", 4), ("8.8.8.9", 4), ("8.8.8.8/32", 6)):
            self.entry.network, self.entry.family = network, family
            with self.subTest(network=network), self.assertRaises((UncheckedNetworkWriteError, ValidationError)):
                self.entry.save()

    def test_a_partial_save_of_the_rules_fields_is_refused(self) -> None:
        with self.assertRaises(UncheckedNetworkWriteError):
            self.entry.save(update_fields=["network"])

    def test_queryset_writes_cannot_skip_the_rule(self) -> None:
        for manager in (SftpAllowedNetwork.objects, SftpAllowedNetwork._base_manager, self.entry.account.sftp_networks):
            with self.subTest(manager=manager), self.assertRaises(UncheckedNetworkWriteError):
                manager.filter(pk=self.entry.pk).update(family=6)
            with self.subTest(manager=manager), self.assertRaises(UncheckedNetworkWriteError):
                manager.bulk_create([])
            with self.subTest(manager=manager), self.assertRaises(UncheckedNetworkWriteError):
                manager.bulk_update([self.entry], ["network"])

    def test_positional_save_arguments_are_refused_and_update_fields_may_be_any_iterable(self) -> None:
        self.entry.network, self.entry.family = "2606:4700::/48", 6
        with self.assertRaises(TypeError):
            self.entry.save(False, False, None, ["network"])
        self.entry.refresh_from_db()
        self.entry.label = "office"
        self.entry.save(update_fields=iter(["label", "updated_at"]))
        self.entry.refresh_from_db()
        self.assertEqual((self.entry.label, self.entry.family), ("office", 4))
