"""Platform's egress networks: the only source the node helper keys accept (#787, ADR-0073).

`infrastructure.platform_egress_cidrs` must stay a subset of the node admin allowlist, which is
what lets Platform reach port 9876 at all. Both settings are written only through the settings
chokepoint, which checks the pair under one lock order, single writes and change sets alike.
"""

from __future__ import annotations

import io
import json

from django.core.management import call_command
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

    def test_a_change_set_with_json_encoded_lists_is_judged_on_the_stored_values(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()
        for admin, egress in (
            ('["192.0.2.0/24"]', '["192.0.2.5/32"]'),
            (["192.0.2.0/25"], '["192.0.2.6/32"]'),
            ('["192.0.2.0/26"]', ["192.0.2.7/32"]),
        ):
            with self.subTest(admin=admin, egress=egress):
                outcome = SettingsService.apply_change_set(
                    {ADMIN: admin, EGRESS: egress}, {ADMIN: _baseline(ADMIN), EGRESS: _baseline(EGRESS)}
                )
                self.assertTrue(outcome.is_ok(), outcome)
                self.assertEqual(SettingsService.get_setting(EGRESS), [json.loads(egress)[0] if isinstance(egress, str) else egress[0]])

    def test_a_forced_reset_keeps_the_pair_while_an_sftp_node_needs_its_egress(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()
        VirtualminServer.objects.create(
            hostname="sftp-reset.example.test",
            api_username="praho-api",
            last_health_check=timezone.now(),
            security_policy_version=profiles.SFTP_PROFILE,
        )
        output = io.StringIO()
        call_command("setup_default_settings", category="node-deployment", force=True, stdout=output)
        self.assertEqual(SettingsService.get_setting(EGRESS), ["198.51.100.7/32"])
        self.assertEqual(SettingsService.get_setting(ADMIN), ["198.51.100.0/24", "2001:db8:10::/48"])
        self.assertIn("Kept", output.getvalue())

    def test_a_forced_reset_without_an_sftp_node_resets_both(self) -> None:
        SettingsService.update_setting(EGRESS, ["198.51.100.7/32"]).unwrap()
        call_command("setup_default_settings", category="node-deployment", force=True, stdout=io.StringIO())
        self.assertEqual((SettingsService.get_setting(ADMIN), SettingsService.get_setting(EGRESS)), ([], []))
