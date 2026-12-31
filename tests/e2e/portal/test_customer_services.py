"""Customer service reads, filters and action form against explicit fixtures.

Provisioning transitions are exercised by the real ORM workflow tests. Customer
requests and private staff decisions are covered in test_service_request_workflow.
Usage history is empty until source observations exist.
"""

import re
from datetime import date

from playwright.sync_api import Page, expect

from tests.e2e.helpers import BASE_URL
from tests.e2e.helpers.filter_tabs import click_tab
from tests.e2e.helpers.isolation import verify_isolation


def _detail(page: Page, baseline: dict) -> dict:
    own = baseline["customers"][0]
    response = page.goto(f"{BASE_URL}/services/{own['service_id']}/")
    assert response.status == 200
    # #787: the site's primary domain is the page title; the service name is only the fallback.
    expect(page.locator("#main-content h1")).to_contain_text("hosting-1-01.example")
    return own


def test_customer_service_detail_view(monitored_customer_page: Page, e2e_baseline) -> None:
    # #787: one page of sections replaces the tabs, and Manage holds the one request link.
    page = monitored_customer_page
    own = _detail(page, e2e_baseline)
    expect(page.get_by_role("tab")).to_have_count(0)
    for section in ("#website", "#billing", "#plan"):
        expect(page.locator(section)).to_be_visible()
    expect(page.locator("#website")).to_contain_text("hosting-1-01.example")
    request_link = page.locator(f'a[href="/services/{own["service_id"]}/request-action/"]')
    expect(request_link).to_have_count(1)
    page.locator('[data-testid="service-manage"] summary').click()
    expect(request_link).to_be_visible()
    page.locator('[data-testid="service-page"] > a').first.click()
    expect(page).to_have_url(f"{BASE_URL}/services/")


def test_customer_service_plans_page(monitored_customer_page: Page) -> None:
    page = monitored_customer_page
    page.goto(f"{BASE_URL}/services/plans/")
    expect(page.get_by_role("heading", name="Available Plans")).to_be_visible()
    expect(page.get_by_role("heading", name="E2E Hosting", exact=True)).to_be_visible()
    for label in ("Create Plan", "Edit Plan", "Delete Plan"):
        expect(page.get_by_role("button", name=label)).to_have_count(0)
        expect(page.get_by_role("link", name=label)).to_have_count(0)


def test_customer_service_request_action(monitored_customer_page: Page, e2e_baseline) -> None:
    """Supported action form offers four request types and requires cancellation reasons."""
    page = monitored_customer_page
    own = _detail(page, e2e_baseline)
    page.goto(f"{BASE_URL}/services/{own['service_id']}/request-action/")
    expect(page.get_by_role("heading", name="Request Service Action")).to_be_visible()
    expect(page.locator('input[name="action"]')).to_have_count(4)
    page.locator('label[for="action_cancel_request"]').click()
    expect(page.locator("#action_cancel_request")).to_be_checked()
    expect(page.locator("#reason")).to_have_attribute("required", "")
    assert page.locator("#reason").evaluate("el => !el.checkValidity()")
    page.locator("#reason").fill("Review cancellation terms before submitting this request.")
    assert page.locator("#reason").evaluate("el => el.checkValidity()")
    expect(page.get_by_role("button", name="Submit Request")).to_be_visible()
    page.get_by_role("link", name="Cancel", exact=True).click()
    expect(page).to_have_url(f"{BASE_URL}/services/{own['service_id']}/")


def test_customer_service_usage_chart(monitored_customer_page: Page, e2e_baseline) -> None:
    """Current measured usage is visible; history charts are an explicit empty state."""
    page = monitored_customer_page
    _detail(page, e2e_baseline)
    # #787: the Plan card's meter shows the reading at a glance; the breakdown opens beneath it.
    expect(page.locator("#meter-disk")).to_contain_text(re.compile(r"of 10 GB"))
    expect(page.locator("#meter-bandwidth")).to_contain_text(re.compile(r"of 100 GB"))
    page.locator('[data-testid="usage-details"] summary').click()
    usage = page.locator("#service-usage-content")
    expect(usage).to_be_visible()
    disk = usage.locator('[data-usage-resource="disk"]')
    bandwidth = usage.locator('[data-usage-resource="bandwidth"]')
    expect(disk).to_contain_text("0.1 GB")
    expect(disk).to_contain_text("of 10 GB used")
    expect(usage).to_contain_text("1.2% used")
    expect(bandwidth).to_contain_text("0.0 GB")
    expect(bandwidth).to_contain_text("of 100 GB used")
    expect(usage).to_contain_text("No disk usage history is available yet.")
    expect(usage.locator("polyline")).to_have_count(0)
    page.locator('[data-testid="usage-details"] summary').click()
    expect(usage).to_be_hidden()
    expect(page.get_by_role("heading", name="Service Health")).to_have_count(0)


def test_customer_services_dashboard_widget(monitored_customer_page: Page) -> None:
    page = monitored_customer_page
    page.goto(f"{BASE_URL}/dashboard/")
    link = page.locator('a[href="/services/"]:visible').first
    expect(link).to_be_visible()
    link.click()
    expect(page).to_have_url(f"{BASE_URL}/services/")
    expect(page.locator("tr[data-href]")).to_have_count(20)


def test_customer_services_mobile_responsiveness(monitored_customer_page: Page, e2e_baseline) -> None:
    page = monitored_customer_page
    page.set_viewport_size({"width": 375, "height": 812})
    page.goto(f"{BASE_URL}/services/?q=hosting-1-01.example")
    expect(page.locator("table")).to_be_hidden()
    page.locator("div[data-href]:visible").click()
    expect(page.locator("#main-content h1")).to_contain_text("hosting-1-01.example")
    expect(page).to_have_url(f"{BASE_URL}/services/{e2e_baseline['customers'][0]['service_id']}/")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def test_customer_services_access_control(page: Page, e2e_baseline) -> None:
    verify_isolation(page, e2e_baseline, "service")


def test_services_list_page_structure(monitored_customer_page: Page) -> None:
    page = monitored_customer_page
    page.goto(f"{BASE_URL}/services/")
    expect(page.get_by_role("heading", name="My Services", exact=True)).to_be_visible()
    expect(page.get_by_role("tab")).to_have_count(8)
    expect(page.locator("#list-filter-search")).to_be_visible()
    expect(page.locator("tr[data-href]")).to_have_count(20)


def test_services_tab_filtering(monitored_customer_page: Page) -> None:
    page = monitored_customer_page
    page.goto(f"{BASE_URL}/services/")
    click_tab(page, "active")
    expect(page.locator("#list-filter-active-tab")).to_have_value("active")
    expect(page.locator("tr[data-href]")).to_have_count(20)
    for row in page.locator("tr[data-href]").all():
        expect(row.locator("td").nth(3)).to_have_text("Active")
    click_tab(page, "suspended")
    expect(page.locator("#list-filter-active-tab")).to_have_value("suspended")
    expect(page.locator("tr[data-href]")).to_have_count(0)
    expect(page.get_by_role("heading", name="No Suspended services")).to_be_visible()
    click_tab(page, "")
    expect(page.locator("tr[data-href]")).to_have_count(20)


def test_services_search(monitored_customer_page: Page) -> None:
    page = monitored_customer_page
    page.goto(f"{BASE_URL}/services/")
    search = page.locator("#list-filter-search")
    for term, count in (("hosting-1-01.example", 1), ("ZZZNOEXISTING-SERVICE", 0), ("", 20)):
        search.fill(term)
        search.dispatch_event("keyup")
        expect(page.locator("tr[data-href]")).to_have_count(count)
        if count == 1:
            expect(page.locator("tr[data-href]")).to_contain_text("E2E Hosting 1-01")


def test_services_pagination(monitored_customer_page: Page) -> None:
    page = monitored_customer_page
    page.goto(f"{BASE_URL}/services/?page=1")
    first_page = page.locator("tr[data-href]").evaluate_all("rows => rows.map(row => row.dataset.href)")
    assert len(first_page) == 20
    page.locator('nav[aria-label*="agination"] a[href*="page=2"]').first.click()
    expect(page).to_have_url(re.compile(r"page=2"))
    second_page = page.locator("tr[data-href]").evaluate_all("rows => rows.map(row => row.dataset.href)")
    assert second_page
    assert not set(first_page) & set(second_page)


def test_service_detail_shows_actual_dates_not_calculating(monitored_customer_page: Page, e2e_baseline) -> None:
    page = monitored_customer_page
    own = _detail(page, e2e_baseline)
    day, month, year = map(int, own["service_renewal_date"].split("."))
    renewal = date(year, month, day)
    # #787: "Renews" is the paid period's end, which the fixture's subscription sets to the same day.
    spellings = {renewal.strftime(form) for form in ("%d.%m.%Y", "%b %d, %Y", "%Y-%m-%d", "%d/%m/%Y")}
    expect(page.locator('[data-testid="service-renews-on"]')).to_contain_text(
        re.compile("|".join(re.escape(text) for text in sorted(spellings)))
    )
    expect(page.locator("#main-content")).not_to_contain_text("Calculating")


def test_service_detail_domain_section_no_server_error(monitored_customer_page: Page, e2e_baseline) -> None:
    page = monitored_customer_page
    _detail(page, e2e_baseline)
    expect(page.locator('[data-testid="service-domains"]')).to_contain_text("hosting-1-01.example")
    expect(page.locator("#main-content")).not_to_contain_text("Server Error")
