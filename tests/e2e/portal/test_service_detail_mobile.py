"""The service page stays readable on a phone: its full title, its sections in order, the usage swap (#787)."""

import re
from collections.abc import Callable
from typing import TypedDict

import pytest
from playwright.sync_api import Page, expect

from tests.e2e.helpers import BASE_URL, ComprehensivePageMonitor, ensure_fresh_session, login_user

pytestmark = pytest.mark.e2e


class ServiceScenario(TypedDict):
    email: str
    password: str
    service_id: str
    service_name: str


def test_service_detail_shows_the_full_name_on_mobile(
    page: Page,
    e2e_scenario: Callable[[str], ServiceScenario],
) -> None:
    owner = e2e_scenario("service_request")
    page.set_viewport_size({"width": 390, "height": 844})
    ensure_fresh_session(page)
    assert login_user(page, owner["email"], owner["password"]), "Owned service customer login failed"

    with ComprehensivePageMonitor(page, "service_detail_full_name_mobile"):
        response = page.goto(f"{BASE_URL}/services/{owner['service_id']}/")
        assert response is not None and response.status == 200
        heading = page.locator("#main-content h1")
        expect(heading).to_be_visible()
        # #787: the page title is the site's primary domain, the service name its fallback.
        expect(heading).to_have_text(
            re.compile(r"^request-[a-z0-9]+\.example$|^" + re.escape(owner["service_name"]) + "$")
        )
        expect(heading).to_have_js_property("scrollWidth", heading.evaluate("el => el.clientWidth"))
        assert heading.evaluate("el => el.getBoundingClientRect().right <= window.innerWidth")

        page.locator('[data-testid="usage-details"] summary').click()
        usage = page.locator("#service-usage-content")
        expect(usage).to_be_visible()
        period = page.get_by_role("combobox", name="Usage history period", exact=True)
        expect(period).to_be_visible()
        expect(period.locator("option")).to_have_text(["Last 7 days", "Last 30 days", "Last 90 days"])
        assert period.locator("option").evaluate_all("els => els.map(el => el.value)") == ["7d", "30d", "90d"]
        # A successful request alone cannot prove HTMX displayed its response.
        # Mark the original fragment and require its replacement in the DOM.
        page.locator("#service-usage-content > :first-child").evaluate(
            "el => el.setAttribute('data-before-usage-refresh', 'true')"
        )
        with page.expect_response(f"**/services/{owner['service_id']}/usage/?period=90d") as refreshed:
            period.select_option("90d")
        assert refreshed.value.status == 200
        expect(page.locator("[data-before-usage-refresh]")).to_have_count(0)
        expect(period).to_have_value("90d")
        expect(page.locator("#service-usage-content")).to_contain_text("No disk usage history is available yet.")
        # The sections reflow into one column on a phone, in the issue's order, inside the viewport.
        tops = [
            page.locator(selector).evaluate("el => el.getBoundingClientRect().top + window.scrollY")
            for selector in ('[data-testid="service-header"]', "#website", "#billing", "#plan")
        ]
        assert tops == sorted(tops), tops
        for selector in ("#website", "#billing", "#plan"):
            assert page.locator(selector).evaluate("el => el.getBoundingClientRect().right <= window.innerWidth")
        # The Manage menu opens inside the screen on a phone, whichever row its button wraps to.
        page.locator('[data-testid="service-manage"] summary').click()
        menu = page.locator('[data-testid="service-manage-menu"]')
        expect(menu).to_be_visible()
        left, right = menu.evaluate("el => [el.getBoundingClientRect().left, el.getBoundingClientRect().right]")
        assert left >= 0 and right <= page.evaluate("window.innerWidth"), (left, right)
