"""Platform's egress networks: the only source the node helper keys accept (#787, ADR-0073).

`infrastructure.platform_egress_cidrs` must stay a subset of the node admin allowlist, which is
what lets Platform reach port 9876 at all. Both settings are written only through the settings
chokepoint, which checks the pair under one lock order, single writes and change sets alike.
"""

from __future__ import annotations

from django.test import TestCase
from django.utils import timezone

from apps.provisioning import node_security_profiles as profiles
from apps.provisioning.virtualmin_models import VirtualminServer
from apps.settings.models import SystemSetting
from apps.settings.services import SettingsService

ADMIN = "infrastructure.node_admin_allowed_cidrs"
EGRESS = "infrastructure.platform_egress_cidrs"


def _baseline(key: str) -> str | None:
    row = SystemSetting.objects.filter(key=key).first()
    return row.updated_at.isoformat() if row else None


class PlatformEgressSettingTests(TestCase):
    def setUp(self) -> None:
        SettingsService.update_setting(ADMIN, ["198.51.100.0/24", "2001:db8:10::/48"]).unwrap()

    def test_an_egress_inside_the_admin_allowlist_is_stored(self) -> None:
        result = SettingsService.update_setting(EGRESS, ["198.51.100.7/32", "2001:db8:10:1::/64"])

        self.assertTrue(result.is_ok(), result)
        self.assertEqual(SettingsService.get_setting(EGRESS), ["198.51.100.7/32", "2001:db8:10:1::/64"])

    def test_an_egress_outside_the_admin_allowlist_is_refused(self) -> None:
        result = SettingsService.update_setting(EGRESS, ["198.51.100.7/32", "203.0.113.9/32"])

        self.assertTrue(result.is_err())
        self.assertEqual(result.unwrap_err().code, "egress_not_admin")
        self.assertFalse(SystemSetting.objects.filter(key=EGRESS).exists())

    def test_a_catch_all_egress_is_refused(self) -> None:
        # The catalog's specific-network rule refuses a /0 before the pair is judged.
        result = SettingsService.update_setting(EGRESS, ["0.0.0.0/0"])

        self.assertTrue(result.is_err())
        self.assertFalse(SystemSetting.objects.filter(key=EGRESS).exists())

    def test_an_admin_change_cannot_orphan_an_egress_network(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()

        result = SettingsService.update_setting(ADMIN, ["2001:db8:10::/48"])

        self.assertTrue(result.is_err())
        self.assertEqual(result.unwrap_err().code, "egress_not_admin")
        self.assertEqual(SettingsService.get_setting(ADMIN), ["198.51.100.0/24", "2001:db8:10::/48"])

    def test_an_empty_egress_is_refused_while_an_sftp_node_exists(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()
        VirtualminServer.objects.create(
            hostname="sftp.example.test",
            api_username="praho-api",
            last_health_check=timezone.now(),
            security_policy_version=profiles.SFTP_PROFILE,
        )

        result = SettingsService.update_setting(EGRESS, [])

        self.assertTrue(result.is_err())
        self.assertEqual(result.unwrap_err().code, "egress_required")

    def test_a_change_set_replacing_both_lists_is_judged_on_the_final_values(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()

        outcome = SettingsService.apply_change_set(
            {ADMIN: ["192.0.2.0/24"], EGRESS: ["192.0.2.5/32"]},
            {ADMIN: _baseline(ADMIN), EGRESS: _baseline(EGRESS)},
        )

        self.assertTrue(outcome.is_ok(), outcome)
        self.assertEqual(SettingsService.get_setting(ADMIN), ["192.0.2.0/24"])
        self.assertEqual(SettingsService.get_setting(EGRESS), ["192.0.2.5/32"])

    def test_a_change_set_that_orphans_egress_is_refused_whole(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()

        outcome = SettingsService.apply_change_set(
            {ADMIN: ["192.0.2.0/24"], EGRESS: ["198.51.100.7/32"]},
            {ADMIN: _baseline(ADMIN), EGRESS: _baseline(EGRESS)},
        )

        self.assertTrue(outcome.is_err())
        self.assertEqual(SettingsService.get_setting(ADMIN), ["198.51.100.0/24", "2001:db8:10::/48"])
