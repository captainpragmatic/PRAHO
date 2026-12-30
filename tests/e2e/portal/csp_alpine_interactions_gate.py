"""Alpine interaction lock-in gate under the enforced strict CSP (UNIT 0.3 Part B).

Proves that the strict policy (nonce-only script-src and style-src, no 'unsafe-eval',
script-src-attr and style-src-attr 'none') does not break Alpine-driven interactions.
The cookie-consent banner is the witness: its component is registered through
Alpine.data and driven by the @alpinejs/csp build, and x-show toggles it through the
CSSOM, which style-src-attr does not govern. Its assignment, nested state and
method-call expressions must all run with ZERO CSP violations.

Run via `make test-e2e-csp` (default CSP_PROFILE=phase3-target, the shipped policy;
phase2-target is still accepted). The filename is intentionally excluded from default
pytest discovery: the ordinary suite runs against whatever stack is up.
"""

import os

import pytest
from playwright.sync_api import Page

from tests.e2e.helpers import BASE_URL
from tests.e2e.helpers.auth import login_user, wait_for_alpine
from tests.e2e.helpers.constants import CUSTOMER_EMAIL, CUSTOMER_PASSWORD
from tests.e2e.helpers.csp import (
    install_csp_violation_capture,
    read_csp_violations,
)

STRICT_CSP_PROFILES = frozenset({"phase2-target", "phase3-target"})

# The banner must stay visible so we can drive it — opt out of auto-dismiss.
pytestmark = pytest.mark.no_auto_dismiss


def _require_strict_profile() -> str:
    expected = os.environ.get("EXPECTED_CSP_PROFILE")
    assert expected in STRICT_CSP_PROFILES, (
        "EXPECTED_CSP_PROFILE must be phase2-target or phase3-target. "
        "Run via `make test-e2e-csp CSP_PROFILE=<profile>`."
    )
    return expected


def test_cookie_consent_alpine_survives_strict_csp(page: Page) -> None:
    """Named component + assignment (both ways) + method call, zero CSP violations."""
    _require_strict_profile()
    install_csp_violation_capture(page)

    page.goto(f"{BASE_URL}/cookie-policy/", wait_until="domcontentloaded")

    # Named-component init: if the nonced inline <script> defining cookieConsent()
    # failed to execute under the strict policy, Alpine could not process
    # x-data="cookieConsent()" and this wait would time out — the core
    # inline-removal safety assertion.
    wait_for_alpine(page, "#cookie-consent-banner")

    banner = page.locator("#cookie-consent-banner")
    assert banner.is_visible(), (
        "Cookie banner (x-show=showBanner) did not render under the strict CSP"
    )

    save_btn = banner.locator('button[aria-label="Save cookie preferences"]')
    accept_all = banner.locator('button[aria-label="Accept all cookies"]')

    # Assignment expression -> true: @click="showPreferences = true" reveals panel.
    banner.locator('button[aria-label="Customize cookie preferences"]').click()
    save_btn.wait_for(state="visible", timeout=5000)

    # Assignment expression -> false: @click="showPreferences = false" restores view.
    banner.locator('button[aria-label="Close preferences"]').click()
    accept_all.wait_for(state="visible", timeout=5000)

    # Method-call expression: @click="acceptAll()" persists consent + hides banner.
    accept_all.click()
    page.wait_for_function("() => document.cookie.includes('cookie_consent')")
    consent = next(
        (c for c in page.context.cookies() if c["name"] == "cookie_consent"),
        None,
    )
    assert consent is not None and "accepted_all" in consent["value"], (
        "acceptAll() did not persist the consent cookie under the strict CSP"
    )

    # THE gate: zero CSP violations across the entire Alpine interaction.
    violations = read_csp_violations(page)
    assert violations == [], (
        f"Strict CSP was violated during the Alpine interaction: {violations!r}"
    )


def test_a_collapsible_section_opens_from_a_link_and_toggles_under_strict_csp(page: Page) -> None:
    """section_card open=False starts closed; its fragment opens it and focuses its heading; the toggle
    and the header divider follow the state; the usage meter's width is applied; zero CSP violations (#787)."""
    _require_strict_profile()
    install_csp_violation_capture(page)
    # The portal sends anonymous visitors to the login page; the styleguide is a DEBUG-only page behind it.
    assert login_user(page, CUSTOMER_EMAIL, CUSTOMER_PASSWORD), "customer login failed on the e2e stack"

    page.goto(f"{BASE_URL}/styleguide/", wait_until="domcontentloaded")
    card = page.locator("#styleguide-collapsible")
    body = card.locator("p", has_text="Starts closed")
    page.wait_for_function("() => window.Alpine !== undefined")
    body.wait_for(state="hidden", timeout=5000)

    # A link to the card opens it, scrolls to it and moves focus to its heading.
    page.locator('a[href="#styleguide-collapsible"]').click()
    body.wait_for(state="visible", timeout=5000)
    page.wait_for_function(
        "() => document.activeElement && document.activeElement.id === 'styleguide-collapsible-heading'"
    )
    header = card.locator("div.justify-between").first
    assert "border-b" in (header.get_attribute("class") or ""), "the open card lost its header divider"
    assert card.locator("button[aria-expanded]").get_attribute("aria-expanded") == "true"

    # The toggle closes it again, and the divider goes with the open state.
    card.locator("button[aria-expanded]").click()
    body.wait_for(state="hidden", timeout=5000)
    assert "border-b" not in (header.get_attribute("class") or ""), "a closed card kept its header divider"
    assert card.locator("button[aria-expanded]").get_attribute("aria-expanded") == "false"

    # Following the same link again reopens it: closing dropped the fragment, so the hash changes again.
    page.locator('a[href="#styleguide-collapsible"]').click()
    body.wait_for(state="visible", timeout=5000)
    page.wait_for_function(
        "() => document.activeElement && document.activeElement.id === 'styleguide-collapsible-heading'"
    )

    # A meter's server-computed width goes through the CSSOM, which style-src-attr does not govern.
    bar = page.locator("#styleguide-meters [data-width-pct='84']")
    page.wait_for_function(
        "() => document.querySelector(\"#styleguide-meters [data-width-pct='84']\").style.width === '84%'"
    )
    assert bar.count() == 1

    violations = read_csp_violations(page)
    assert violations == [], f"Strict CSP was violated by the section or meter: {violations!r}"
