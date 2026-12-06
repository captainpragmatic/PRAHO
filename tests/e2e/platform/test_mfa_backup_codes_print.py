"""The backup-code print popup is styled under the strict CSP (#206).

The popup is an about:blank window the page writes into, so it inherits the page's policy. Its layout
used to come from style attributes, which `style-src-attr 'none'` refuses: the codes printed as an
unstyled list. It now carries one style element with the page's nonce.

document.write() wipes event listeners, so the violation listener is attached when the page calls
the popup's print(), after the document is written and before the browser reports its violations.
"""

from collections.abc import Callable
from typing import Any

import pyotp
from playwright.sync_api import Browser, expect

from tests.e2e.helpers.constants import PLATFORM_BASE_URL, PLATFORM_LOGIN_URL

SETUP_PATH = "/auth/mfa/setup/totp/"

# Wrap window.open so the popup's print() (a no-op headless) attaches the violation listener instead.
HOOK_POPUP = """() => {
  const open = window.open;
  window.__popupViolations = [];
  window.open = function (...args) {
    const popup = open.apply(this, args);
    if (popup) {
      popup.print = () => {
        popup.document.addEventListener(
          'securitypolicyviolation',
          (event) => window.__popupViolations.push(event.violatedDirective),
          true,
        );
        window.__popupHooked = true;
      };
    }
    return popup;
  };
}"""


def test_printed_backup_codes_are_styled_without_violations(
    browser: Browser, e2e_scenario: Callable[[str], Any]
) -> None:
    accounts = e2e_scenario("staff_mfa")
    context = browser.new_context(viewport={"width": 1280, "height": 900})
    page = context.new_page()
    try:
        page.goto(f"{PLATFORM_BASE_URL}{PLATFORM_LOGIN_URL}")
        page.locator('input[name="email"]').fill(accounts["staff_email"])
        page.locator('input[name="password"]').fill(accounts["password"])
        page.locator('button[type="submit"]').click()
        page.wait_for_url(lambda url: PLATFORM_LOGIN_URL not in url)
        page.goto(f"{PLATFORM_BASE_URL}{SETUP_PATH}")
        secret = (page.locator("#secret-key").text_content() or "").strip()
        page.locator('input[name="token"]').fill(pyotp.TOTP(secret).now())
        page.locator('input[name="password"]').fill(accounts["password"])
        page.get_by_role("button", name="Verify & Enable MFA").click()
        expect(page.locator("#backup-codes-grid code")).to_have_count(8)
        shown = [code.strip() for code in page.locator("#backup-codes-grid code").all_text_contents()]

        page.evaluate(HOOK_POPUP)
        with context.expect_page() as popup_info:
            page.locator('[data-invoke="printCodes"]').click()
        popup = popup_info.value
        page.wait_for_function("() => window.__popupHooked === true")

        expect(popup.locator(".code")).to_have_count(8)
        assert [code.strip() for code in popup.locator(".code").all_text_contents()] == shown
        styles = popup.evaluate(
            """() => {
              const code = getComputedStyle(document.querySelector('.code'));
              const grid = getComputedStyle(document.querySelector('.codes'));
              return {
                border: code.borderTopStyle,
                font: code.fontFamily,
                grid: grid.display,
                columns: grid.gridTemplateColumns.split(' ').length,
                bodyPadding: getComputedStyle(document.body).paddingTop,
              };
            }"""
        )
        assert styles == {"border": "solid", "font": "monospace", "grid": "grid", "columns": 2, "bodyPadding": "20px"}

        # Let any queued report arrive, then prove the listener would have seen one.
        popup.wait_for_timeout(200)
        assert page.evaluate("() => window.__popupViolations") == []
        popup.evaluate(
            "() => { const p = document.createElement('p'); p.setAttribute('style', 'color: red'); document.body.append(p); }"
        )
        page.wait_for_function("() => window.__popupViolations.includes('style-src-attr')")
    finally:
        context.close()
