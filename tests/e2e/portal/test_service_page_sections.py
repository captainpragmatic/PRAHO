"""In a real browser, the customer's service page is one page of sections, not tabs (#787, replacing #821's tab test).

The journeys the tabs covered still hold: the usage details exist only for an active service and open by click and by
keyboard; every section is reachable without switching anything; a link to a section lands on it below the fixed
mobile header; and none of it breaks the strict CSP.
"""

from __future__ import annotations

from playwright.sync_api import Page, expect

from tests.e2e.helpers import BASE_URL
from tests.e2e.helpers.csp import ensure_csp_capture, read_csp_violations


def test_the_service_page_sections(monitored_customer_page: Page, e2e_baseline) -> None:
    page = monitored_customer_page
    ensure_csp_capture(page)
    own = e2e_baseline["customers"][0]
    page.goto(f"{BASE_URL}/services/{own['service_id']}/")
    expect(page.get_by_role("tablist")).to_have_count(0)
    for section in ("#website", "#billing", "#plan"):
        expect(page.locator(section)).to_be_visible()  # every fact on one page, nothing to switch

    details = page.locator('[data-testid="usage-details"]')  # the fixture's service is active
    summary = details.locator("summary")
    usage = page.locator("#service-usage-content")
    expect(usage).to_be_hidden()
    summary.click()
    expect(usage).to_be_visible()
    summary.focus()
    page.keyboard.press("Enter")
    expect(usage).to_be_hidden()
    page.keyboard.press("Space")
    expect(usage).to_be_visible()
    assert read_csp_violations(page) == []


def test_a_link_to_a_section_lands_below_the_mobile_header(monitored_customer_page: Page, e2e_baseline) -> None:
    page = monitored_customer_page
    page.set_viewport_size({"width": 390, "height": 844})
    own = e2e_baseline["customers"][0]
    page.goto(f"{BASE_URL}/services/{own['service_id']}/#plan")
    heading = page.locator("#plan-heading")
    expect(heading).to_be_visible()
    header_bottom = page.evaluate(
        "() => Math.max(0, ...[...document.querySelectorAll('header, nav')]"
        ".filter(el => getComputedStyle(el).position === 'fixed' || getComputedStyle(el).position === 'sticky')"
        ".map(el => el.getBoundingClientRect().bottom))"
    )
    assert heading.evaluate("el => el.getBoundingClientRect().top") >= header_bottom
