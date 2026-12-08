"""The E2E stack takes Stripe test keys only when the operator opts in (#206).

The default stack carries no provider credentials and never reads .env. `PRAHO_E2E_STRIPE=1` lets the
operator export Stripe TEST keys in the shell that starts the stack: only the Platform server receives
them, live keys are refused, and the seed writes them to the runtime settings. Without the switch the
seed clears whatever an earlier Stripe run stored, so the default stack never pays through Stripe.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase

from apps.common.e2e_fixtures import seed_stripe_test_mode
from apps.settings.services import SettingsService

ROOT = Path(__file__).resolve().parents[4]
_spec = importlib.util.spec_from_file_location("e2e_stack_stripe_under_test", ROOT / "scripts/e2e_stack.py")
assert _spec is not None and _spec.loader is not None
stack = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stack)

TEST_KEYS = {
    "STRIPE_PUBLISHABLE_KEY": "pk_test_operator",
    "STRIPE_SECRET_KEY": "sk_test_operator",
    "STRIPE_WEBHOOK_SECRET": "whsec_operator",
}


class StackEnvironmentTests(TestCase):
    def test_keys_reach_only_the_platform_and_only_when_opted_in(self) -> None:
        with patch.dict(stack.os.environ, TEST_KEYS, clear=False):
            for service in ("platform", "portal"):
                self.assertNotIn("STRIPE_SECRET_KEY", stack.environment(service))
                self.assertNotIn("PRAHO_E2E_STRIPE", stack.environment(service))
        with patch.dict(stack.os.environ, {**TEST_KEYS, "PRAHO_E2E_STRIPE": "1"}, clear=False):
            platform = stack.environment("platform")
            portal = stack.environment("portal")
        for name, value in TEST_KEYS.items():
            self.assertEqual(platform[name], value)
            self.assertNotIn(name, portal)
        self.assertEqual(platform["PRAHO_E2E_STRIPE"], "1")
        self.assertEqual(portal["PRAHO_E2E_STRIPE"], "1")

    def test_live_or_missing_keys_are_refused(self) -> None:
        for keys in (
            {**TEST_KEYS, "STRIPE_SECRET_KEY": "sk_live_operator"},
            {**TEST_KEYS, "STRIPE_PUBLISHABLE_KEY": "pk_live_operator"},
            {**TEST_KEYS, "STRIPE_SECRET_KEY": ""},
            {**TEST_KEYS, "STRIPE_WEBHOOK_SECRET": "not-a-webhook-secret"},
        ):
            with (
                self.subTest(keys=keys),
                patch.dict(stack.os.environ, {**keys, "PRAHO_E2E_STRIPE": "1"}, clear=False),
                self.assertRaisesRegex(RuntimeError, "Stripe"),
            ):
                stack.environment("platform")


class StripeMakeTargetsTests(TestCase):
    def test_the_opt_in_targets_set_the_switch_and_the_enforced_policy(self) -> None:
        env = {k: v for k, v in os.environ.items() if k not in {"MAKELEVEL", "MAKEFLAGS", "PRAHO_E2E_STRIPE"}}
        for target in ("dev-e2e-stripe-bg", "test-e2e-stripe"):
            with self.subTest(target=target):
                dry_run = subprocess.run(  # noqa: S603 -- a fixed make target printed, not executed
                    [shutil.which("make") or "make", "-n", target],
                    cwd=ROOT,
                    env=env | {"PWD": str(ROOT)},
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("PRAHO_E2E_STRIPE=1", dry_run)
                self.assertIn("phase3-target", dry_run)


class SeedStripeTestModeTests(TestCase):
    def test_opted_in_seed_stores_the_test_keys(self) -> None:
        with patch.dict("os.environ", {**TEST_KEYS, "PRAHO_E2E_STRIPE": "1"}, clear=False):
            seed_stripe_test_mode()
        self.assertIs(SettingsService.get_setting("integrations.stripe_enabled"), True)
        self.assertEqual(SettingsService.get_setting("integrations.stripe_publishable_key"), "pk_test_operator")
        self.assertEqual(SettingsService.get_setting("integrations.stripe_secret_key"), "sk_test_operator")

    def test_default_seed_clears_an_earlier_run(self) -> None:
        with patch.dict("os.environ", {**TEST_KEYS, "PRAHO_E2E_STRIPE": "1"}, clear=False):
            seed_stripe_test_mode()
        with patch.dict("os.environ", {"PRAHO_E2E_STRIPE": ""}, clear=False):
            seed_stripe_test_mode()
        self.assertIs(SettingsService.get_setting("integrations.stripe_enabled"), False)
        self.assertEqual(SettingsService.get_setting("integrations.stripe_secret_key"), "")
        self.assertEqual(SettingsService.get_setting("integrations.stripe_publishable_key"), "")

    def test_the_seed_refuses_a_live_key(self) -> None:
        with (
            patch.dict(
                "os.environ", {**TEST_KEYS, "STRIPE_SECRET_KEY": "sk_live_operator", "PRAHO_E2E_STRIPE": "1"}, clear=False
            ),
            self.assertRaisesRegex(Exception, "Stripe"),
        ):
            seed_stripe_test_mode()
