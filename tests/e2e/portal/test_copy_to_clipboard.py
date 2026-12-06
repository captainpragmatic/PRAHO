"""The order confirmation's copy buttons put exactly the shown value on the clipboard (#206).

Before the fix the value reached the component as an escapejs string literal inside `x-data`, and the
@alpinejs/csp parser kept escapejs's `\\u002D` as the text `u002D`: the copied reference read `ORDu002D...`.
"""

from playwright.sync_api import Page, expect

from tests.e2e.helpers import BASE_URL
from tests.e2e.helpers.csp import install_csp_violation_capture, read_csp_violations

FIXTURE_URL = f"{BASE_URL}/__e2e__/copy-to-clipboard/"
# Mirrors services/portal/apps/common/e2e_views.py COPY_FIXTURE_VALUES.
FIXTURE_IBAN = "RO49-AAAA \"quoted\" 'single' back\\slash & ăîșțâ"
FIXTURE_REFERENCE = 'ORD-2026-000123 & "ref" ț'


def read_clipboard(page: Page) -> str:
    return str(page.evaluate("() => navigator.clipboard.readText()"))


def test_copy_buttons_copy_values_with_escaping_hazards(page: Page) -> None:
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=BASE_URL)
    install_csp_violation_capture(page)
    page.goto(FIXTURE_URL)
    for box, expected, label in (
        ("#copy-iban", FIXTURE_IBAN, "Copy IBAN to clipboard"),
        ("#copy-reference", FIXTURE_REFERENCE, "Copy reference to clipboard"),
    ):
        expect(page.locator(f"{box} p")).to_have_text(expected)
        button = page.locator(f"{box} button")
        expect(button).to_have_attribute("title", label)
        button.click()
        expect(button).to_have_attribute("title", "Copied!")
        assert read_clipboard(page) == expected
        # The widget resets itself after two seconds.
        expect(button).to_have_attribute("title", label, timeout=5000)
    assert read_csp_violations(page) == []
