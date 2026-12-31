"""The service page without tabs (#787): one home per fact, the attention order, and the banner beside it.

The page shows this service's suspension, overdue invoices, warnings and maintenance in its own attention
region, so the account banner on the same page leaves them out, on the first render and on every poll.
Every other condition (another service's, the account's) still shows in the banner.
"""

from __future__ import annotations

import re
import time
from typing import Any
from unittest.mock import MagicMock, patch

from django.contrib.messages import get_messages
from django.core.cache import cache
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.urls import resolve, reverse

from apps.api_client.services import PlatformAPIError
from apps.common.account_health import _build_account_health, _Summaries, get_account_health
from apps.common.localisation import DisplayLocalisation
from tests.services.test_maintenance_summary import window

SESSION = {
    "customer_id": 42,
    "user_id": 7,
    "user_memberships": [{"customer_id": 42, "role": "owner"}],
    "user_memberships_fetched_at": time.time(),
}


def service_payload(**changes: Any) -> dict[str, Any]:
    service: dict[str, Any] = {
        "id": 5,
        "status": "active",
        "service_name": "Business hosting",
        "domain": "example.com",
        "currency_code": "RON",
        "auto_renew": True,
        "plan_changes_enabled": True,
        "service_plan": {"name": "Business Hosting", "disk_space_gb": 10},
        "renews_on": "2026-11-12",
        "ends_on": None,
        "cycle_price": {
            "net_cents": 4900,
            "vat_cents": 1029,
            "total_cents": 5929,
            "currency": "RON",
            "cycle": "monthly",
        },
        "amount_due": None,
        "suspension": None,
        "created_at": "2026-03-03T10:00:00Z",
        "domains": [
            {"name": "example.com", "domain_type": "primary", "is_primary": True, "dns": "connected"},
            {"name": "shop.example.ro", "domain_type": "addon", "is_primary": False, "dns": "unknown"},
        ],
        "hosting_warnings": {
            "disk": {"availability": "fresh", "condition": None},
            "bandwidth": {"availability": "fresh", "condition": None},
        },
    }
    service.update(changes)
    return service


USAGE = {
    "current_usage": {"disk_usage_gb": 7.1, "disk_limit_gb": 10, "bandwidth_usage_gb": 21, "bandwidth_limit_gb": 100}
}


@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.messages.middleware.MessageMiddleware",
    ],
)
class ServicePageTests(SimpleTestCase):
    def setUp(self) -> None:
        session = self.client.session
        session.update(SESSION)
        session.save()

    def page(self, service: dict[str, Any], *, role: str = "owner", usage: dict[str, Any] | None = None) -> str:
        with (
            patch("apps.services.views.services_api") as api,
            patch("apps.services.views._get_user_role_for_customer", return_value=role),
        ):
            api.get_service_detail.return_value = service
            api.get_service_usage.return_value = usage or USAGE
            api.get_service_maintenance.return_value = {"windows": [], "last_completed": None}
            response = self.client.get(reverse("services:detail", kwargs={"service_id": 5}))
            api.get_service_domains.assert_not_called()  # the domain rows come with the detail
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_each_fact_has_one_home(self) -> None:
        html = self.page(service_payload())
        main = html[html.index('data-testid="service-page"') :]
        self.assertEqual(main.count('data-testid="service-renews-on"'), 1)
        self.assertEqual(main.count("59,29 RON"), 1)  # the total, the only large number
        self.assertEqual(main.count("Auto-renew"), 1)
        self.assertEqual(main.count('id="meter-disk"'), 1)
        self.assertEqual(main.count(reverse("services:request_action", kwargs={"service_id": 5})), 1)
        self.assertEqual(main.count("<h1"), 1)
        self.assertIn(">example.com</h1>", main)
        for dropped in ("Service Health", "Service Timeline", "Setup Fee", "Usage charts will be available soon"):
            self.assertNotIn(dropped, main)
        self.assertNotIn('x-data="tabs"', main)
        self.assertNotIn('role="tab"', main)

    def test_the_header_withholds_the_site_only_when_its_domain_is_known_not_to_connect(self) -> None:
        connected = self.page(service_payload())
        self.assertIn('href="https://example.com"', connected)
        self.assertNotIn('data-testid="visit-site-disabled"', connected)
        domains = [{"name": "example.com", "domain_type": "primary", "is_primary": True, "dns": "problem"}]
        waiting = self.page(service_payload(domains=domains))
        self.assertNotIn('href="https://example.com"', waiting)
        self.assertIn('data-testid="visit-site-disabled"', waiting)
        self.assertIn("connected yet)", waiting)
        # Not checked, not checked recently, or not monitored says nothing about the site: the link stays.
        for dns in ("not_applicable", "stale", "unknown"):
            with self.subTest(dns=dns):
                domains = [{"name": "example.com", "domain_type": "primary", "is_primary": True, "dns": dns}]
                html = self.page(service_payload(domains=domains))
                self.assertIn('href="https://example.com"', html)
                self.assertNotIn('data-testid="visit-site-disabled"', html)
                self.assertNotIn("connected yet)", html)
        nothing = self.page(service_payload(domains=[], domain=""))
        self.assertIn('data-testid="visit-site-disabled"', nothing)
        self.assertIn("(no domain yet)", nothing)

    def test_a_site_this_host_does_not_serve_yet_or_any_more_is_not_offered(self) -> None:
        # Platform reads "not_applicable" when the service has no hosting account, and still sends the domain row.
        domains = [{"name": "example.com", "domain_type": "primary", "is_primary": True, "dns": "not_applicable"}]
        for status in ("pending", "provisioning", "failed", "terminated", "expired"):
            with self.subTest(status=status):
                html = self.page(service_payload(status=status, domains=domains, hosting=None))
                self.assertNotIn('href="https://example.com"', html)
                self.assertNotIn("connected yet)", html)
        # A live account the DNS checks don't cover (an older one, with no hosting name yet) keeps the link.
        live = {"active": None, "suspended": {"since": None, "reason": "other"}}
        for status, suspension in live.items():
            with self.subTest(status=status):
                html = self.page(service_payload(status=status, domains=domains, hosting=None, suspension=suspension))
                self.assertIn('href="https://example.com"', html)

    def test_the_attention_rows_follow_the_banner_order(self) -> None:
        service = service_payload(
            status="suspended",
            suspension={"since": "2026-12-01", "reason": "unpaid"},
            amount_due={
                "documents": [{"kind": "invoice", "number": "INV-1", "remaining_cents": 5929, "currency": "RON"}],
                "pause_on": None,
            },
            hosting_warnings={
                "disk": {"availability": "fresh", "condition": 100},
                "bandwidth": {"availability": "fresh", "condition": 80},
            },
            domains=[{"name": "example.com", "domain_type": "primary", "is_primary": True, "dns": "problem"}],
        )
        html = self.page(service)
        region = html[html.index('id="attention"') :]
        order = [
            region.index("suspended because an invoice is unpaid"),
            region.index("is overdue for this service"),
            region.index("Disk allowance reached"),
            region.index("isn&#x27;t connected yet"),
        ]
        self.assertEqual(order, sorted(order))
        self.assertIn("59,29 RON is overdue", region)
        self.assertNotIn(
            "Monthly bandwidth usage is high", region[: region.index("</section>")]
        )  # 80% stays on the meter

    def test_pay_now_opens_the_document_owed_or_the_list_of_all_of_them(self) -> None:
        proforma = {"kind": "proforma", "number": "PRO-9", "remaining_cents": 1210, "currency": "RON"}
        invoice = {"kind": "invoice", "number": "INV-7", "remaining_cents": 5929, "currency": "RON"}
        cases = [
            ([proforma], reverse("billing:proforma_detail", kwargs={"proforma_number": "PRO-9"})),
            ([invoice], reverse("billing:invoice_detail", kwargs={"invoice_number": "INV-7"})),
            ([invoice, proforma], reverse("billing:invoices_list") + '"'),
        ]
        for documents, url in cases:
            with self.subTest(documents=[document["number"] for document in documents]):
                html = self.page(service_payload(amount_due={"documents": documents, "pause_on": None}))
                region = html[html.index('id="attention"') :]
                self.assertIn(f'href="{url}', region[: region.index("</section>")])
                self.assertNotIn("status=overdue", region[: region.index("</section>")])

    def test_a_stale_dns_reading_is_not_presented_as_connected(self) -> None:
        domains = [{"name": "example.com", "domain_type": "primary", "is_primary": True, "dns": "stale"}]
        html = self.page(service_payload(domains=domains, hosting={"account_name": "acme.hosting", "records": []}))
        self.assertIn("Not checked recently", html)
        self.assertNotIn("Connected", html[html.index('data-testid="service-domains"') :][:400])
        self.assertNotIn('data-testid="visit-site-disabled"', html)  # an old reading is no proof of a problem
        self.assertIn('data-testid="hosting-dns-instructions"', html)

    def test_a_last_known_warning_says_so_and_stays_off_the_meter(self) -> None:
        warnings = {
            "disk": {"availability": "stale", "condition": 100},
            "bandwidth": {"availability": "fresh", "condition": None},
        }
        html = self.page(service_payload(hosting_warnings=warnings))
        region = html[html.index('id="attention"') :]
        self.assertIn("Last known warning: Disk allowance reached", region[: region.index("</section>")])
        meter = html[html.index('id="meter-disk"') :]
        self.assertNotIn("Disk allowance reached", meter[: meter.index('id="meter-bandwidth"')])

    def test_a_reading_three_days_old_is_labelled_stale_with_its_date(self) -> None:
        from datetime import timedelta  # noqa: PLC0415

        from django.utils import timezone  # noqa: PLC0415

        from apps.common.localisation import format_localised_date  # noqa: PLC0415
        from apps.common.localisation_services import get_request_localisation  # noqa: PLC0415

        taken = (timezone.now() - timedelta(days=3)).replace(microsecond=0)
        current = {
            **USAGE["current_usage"],
            "usage_as_of": taken.isoformat(),
            "usage_age_hours": 72,
            "usage_state": "stale",
            "bandwidth_as_of": taken.isoformat(),
            "bandwidth_age_hours": 72,
            "bandwidth_state": "stale",
            "databases_used": 2,  # counted in the same reading as the disk
            "databases_limit": 5,
        }
        html = self.page(service_payload(), usage={"current_usage": current})
        shown = format_localised_date(taken, get_request_localisation(None), "datetime")
        self.assertNotEqual(shown, format_localised_date(taken, get_request_localisation(None), "time"))
        disk = html[html.index('id="meter-disk"') : html.index('id="meter-bandwidth"')]
        bandwidth = html[html.index('id="meter-bandwidth"') : html.index('id="meter-databases"')]
        databases = html[html.index('id="meter-databases"') :][:1200]
        self.assertIn("2 of 5 databases", databases)
        for name, meter in (("disk", disk), ("bandwidth", bandwidth), ("databases", databases)):
            with self.subTest(meter=name):
                self.assertIn("Stale reading", meter)
                self.assertIn(f">{shown}</time>", meter)
        fresh = {**current, "usage_as_of": timezone.now().isoformat(), "usage_age_hours": 0, "usage_state": "fresh"}
        calm = self.page(service_payload(), usage={"current_usage": fresh})
        self.assertNotIn("Stale reading", calm[calm.index('id="meter-disk"') : calm.index('id="meter-bandwidth"')])

    def test_the_manage_menu_stays_inside_a_phone_screen(self) -> None:
        menu = re.search(r'<div class="([^"]+)" data-testid="service-manage-menu">', self.page(service_payload()))
        self.assertIsNotNone(menu)
        assert menu is not None
        self.assertIn("left-0", menu.group(1).split())
        self.assertIn("max-w-[calc(100vw-2rem)]", menu.group(1).split())

    def test_a_calm_service_has_no_attention_region(self) -> None:
        self.assertNotIn('id="attention"', self.page(service_payload()))

    def test_a_service_being_set_up_says_so_and_has_no_usage_details(self) -> None:
        html = self.page(service_payload(status="provisioning", domains=[]))
        self.assertIn("still being set up", html)
        self.assertIn("Your domain appears here once the hosting is set up.", html)
        self.assertNotIn('data-testid="usage-details"', html)

    def test_usage_details_are_for_an_active_service_and_domain_rows_only_when_there_are_some(self) -> None:
        # The journeys the tabs covered (#821): usage only for an active service, domains only when some.
        suspended = self.page(service_payload(status="suspended", suspension={"since": None, "reason": "other"}))
        self.assertNotIn('data-testid="usage-details"', suspended)
        self.assertIn('data-testid="usage-details"', self.page(service_payload()))
        self.assertIn('data-domain="shop.example.ro"', self.page(service_payload()))
        self.assertIn("No domain yet.", self.page(service_payload(domains=[], domain="")))

    def test_a_registration_date_that_has_passed_reads_expired(self) -> None:
        domains = [
            {"name": "example.com", "is_primary": True, "dns": "connected", "registration_expires_on": "2020-01-02"},
            {"name": "example.org", "is_primary": False, "dns": "unknown", "registration_expires_on": "2999-01-02"},
        ]
        html = self.page(service_payload(domains=domains))
        self.assertIn("Registration expired on", html)
        self.assertIn("Registration expires on", html)

    def test_a_scheduled_end_is_in_the_header_and_the_renewal_says_it_will_not_renew(self) -> None:
        html = self.page(service_payload(ends_on="2026-11-30"))
        self.assertIn('data-testid="service-ends-on"', html)
        renews = html[html.index('data-testid="service-renews-on"') :]
        self.assertIn("a cancellation is scheduled", renews[: renews.index("</dd>")])

    def test_billing_links_and_plan_changes_follow_the_role(self) -> None:
        def main(html: str) -> str:
            return html[html.index('data-testid="service-page"') :]

        owner = main(self.page(service_payload()))
        self.assertIn(reverse("billing:invoices_list"), owner)
        self.assertIn(reverse("services:change_plan", kwargs={"service_id": 5}), owner)
        tech = main(self.page(service_payload(), role="tech"))
        self.assertNotIn(reverse("billing:invoices_list"), tech)
        self.assertNotIn(reverse("services:change_plan", kwargs={"service_id": 5}), tech)

    def test_the_footer_names_the_service_and_offers_one_ticket_about_it(self) -> None:
        html = self.page(service_payload())
        footer = html[html.index('data-testid="service-footer"') :]
        self.assertIn("Service #5", footer)
        self.assertIn(f"{reverse('tickets:create')}?service_id=5", footer)
        self.assertNotIn("mailto:", html[html.index('data-testid="service-page"') :])

    def test_cards_a_link_opens_keep_clear_of_the_fixed_mobile_header(self) -> None:
        html = self.page(service_payload())
        for card in ("website", "billing", "plan"):
            with self.subTest(card=card):
                tag = re.search(rf'<div id="{card}" class="([^"]+)"', html)
                self.assertIsNotNone(tag)
                assert tag is not None
                self.assertIn("scroll-mt-20", tag.group(1))


class BannerExclusionTests(SimpleTestCase):
    """The banner beside the page leaves the page's own conditions out, and only there."""

    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)

    def request(self, *, exclude: int | None = None, path: str = "/services/5/", role: str = "owner") -> Any:
        request = RequestFactory().get(path, HTTP_HX_REQUEST="true")
        request.customer_id = 42
        request.localisation = DisplayLocalisation("en", "RO", "Europe/Bucharest", "%d.%m.%Y")
        request.session = {
            "customer_id": 42,
            "user_id": 7,
            "user_memberships": [{"customer_id": 42, "role": role}],
            "user_memberships_fetched_at": time.time(),
        }
        if exclude is not None:
            request.account_health_exclude_service = exclude
        return request

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_the_page_asks_for_the_excluded_summaries_and_never_stores_them_for_the_dashboard(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        def answer(customer: int, user: int, *, exclude_service_id: int | None = None, billing: bool = True):
            suspended = 0 if exclude_service_id == 5 else 1
            return _Summaries({"overdue_invoices": 0}, {"suspended_services": suspended}, {}, True, True, True)

        read.side_effect = answer
        page = self.request(exclude=5)
        self.assertIsNone(get_account_health(page))
        read.assert_called_once_with(42, 7, exclude_service_id=5, billing=True)
        self.assertNotIn("account_health_data", page.session)  # the dashboard's entry stays account-wide
        # Back to the dashboard: the account-wide read shows the suspension the page showed itself.
        dashboard = self.request(path="/dashboard/")
        banner = get_account_health(dashboard)
        self.assertIsNotNone(banner)
        assert banner is not None
        self.assertIn("1 suspended service", banner.message)
        self.assertEqual(dashboard.session["account_health_data"]["services"], {"suspended_services": 1})
        # Back on the page: the trimmed result comes from its own cache, with no new read.
        read.reset_mock()
        self.assertIsNone(get_account_health(self.request(exclude=5)))
        read.assert_not_called()

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_an_account_with_no_tickets_still_gets_the_exclusion(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        # Platform's answer for no tickets is the empty shape, which reads like a failed read.
        read.return_value = _Summaries({"overdue_invoices": 0}, {"suspended_services": 0}, {}, True, True, False)
        self.assertIsNone(_build_account_health(self.request(exclude=5)))
        read.assert_called_once_with(42, 7, exclude_service_id=5, billing=True)

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_a_member_without_billing_access_gets_the_exclusion_without_an_invoice_read(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        read.return_value = _Summaries({}, {"suspended_services": 0}, {}, True, True, True)
        for role in ("tech", "viewer"):
            with self.subTest(role=role):
                cache.clear()
                read.reset_mock()
                self.assertIsNone(_build_account_health(self.request(exclude=5, role=role)))
                read.assert_called_once_with(42, 7, exclude_service_id=5, billing=False)

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_invoice_counts_cached_for_a_billing_member_are_not_read_after_a_downgrade(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        read.side_effect = lambda customer, user, *, exclude_service_id=None, billing=True: _Summaries(
            {"overdue_invoices": 2} if billing else {}, {"suspended_services": 0}, {}, True, True, True
        )
        owner_banner = _build_account_health(self.request(exclude=5))
        self.assertIsNotNone(owner_banner)
        viewer_banner = _build_account_health(self.request(exclude=5, role="viewer"))
        self.assertIsNone(viewer_banner)  # no overdue invoices from the owner's cached read

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_another_services_condition_stays_in_the_banner_on_the_page(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        # Two suspended services: Platform leaves this page's one out and still counts the other.
        read.return_value = _Summaries({"overdue_invoices": 0}, {"suspended_services": 1}, {}, True, True, True)
        banner = _build_account_health(self.request(exclude=5))
        self.assertIsNotNone(banner)
        assert banner is not None
        self.assertIn("1 suspended service", banner.message)

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_a_refused_exclusion_falls_back_to_the_account_wide_banner_not_to_nothing(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        # Platform answers 404 for a service that isn't the customer's: the excluded read fails.
        read.side_effect = lambda customer, user, *, exclude_service_id=None, billing=True: (
            _Summaries({}, {}, {}, False, False, True)
            if exclude_service_id is not None
            else _Summaries({"overdue_invoices": 0}, {"suspended_services": 2}, {"waiting": 0}, True, True, True)
        )
        banner = _build_account_health(self.request(exclude=999))
        self.assertIsNotNone(banner)
        assert banner is not None
        self.assertIn("2 suspended services", banner.message)

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_a_role_check_platform_cannot_answer_falls_back_to_the_account_wide_banner(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        # The page decides whether to read invoices from the member's role. When the role's refresh is
        # throttled or Platform is not answering, the banner beside the page is the account-wide one.
        read.return_value = _Summaries(
            {"overdue_invoices": 1}, {"suspended_services": 2}, {"waiting": 0}, True, True, True
        )
        for status in (429, 503):
            with self.subTest(status=status):
                cache.clear()
                read.reset_mock()
                request = self.request(exclude=5)
                request.session["user_memberships_fetched_at"] = 0  # the cached role has expired
                failure = PlatformAPIError("not now", status_code=status)
                with patch("apps.common.decorators.api_client.post", side_effect=failure) as post:
                    banner = get_account_health(request)
                post.assert_called()  # the role refresh really was asked for, and failed
                self.assertIsNotNone(banner)
                assert banner is not None
                self.assertIn("2 suspended services", banner.message)
                read.assert_called_once_with(42, 7)  # the account-wide read, not the excluded one

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch("apps.common.account_health._read_summaries")
    def test_a_role_check_that_fails_outright_keeps_an_owners_overdue_invoice(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        # Any other failure of the role's refresh reads as no memberships. On the service page the viewer is a
        # member, so no role is a failed read, never "no billing access": the banner stays account-wide.
        read.side_effect = lambda customer, user, *, exclude_service_id=None, billing=True: _Summaries(
            {"overdue_invoices": 1} if billing else {}, {"suspended_services": 0}, {"waiting": 0}, True, True, True
        )
        for failure in (PlatformAPIError("broken", status_code=500), RuntimeError("unexpected")):
            with self.subTest(failure=type(failure).__name__):
                cache.clear()
                read.reset_mock()
                request = self.request(exclude=5)
                request.session["user_memberships_fetched_at"] = 0  # the cached role has expired
                with patch("apps.common.decorators.api_client.post", side_effect=failure) as post:
                    banner = get_account_health(request)
                post.assert_called()
                self.assertIsNotNone(banner)
                assert banner is not None
                self.assertIn("1 overdue invoice", banner.message)
                read.assert_called_once_with(42, 7)  # no excluded read, so no invoice-less result is cached

    @patch(
        "apps.common.account_health._read_summaries",
        return_value=_Summaries({"overdue_invoices": 0}, {"suspended_services": 0}, {}, True, True, True),
    )
    @patch("apps.common.account_health._current_maintenance")
    def test_maintenance_only_for_this_service_leaves_the_banner_and_shared_maintenance_stays(
        self, maintenance: MagicMock, _read: MagicMock
    ) -> None:
        own = window(service_ids=[5])
        maintenance.return_value = {"windows": [own], "last_completed": None}
        self.assertIsNone(_build_account_health(self.request(exclude=5)))
        shared = window(service_ids=[5, 6])
        maintenance.return_value = {"windows": [shared], "last_completed": None}
        self.assertIsNotNone(_build_account_health(self.request(exclude=5)))
        maintenance.return_value = {"windows": [own], "last_completed": None}
        self.assertIsNotNone(_build_account_health(self.request()))  # elsewhere it stays in the banner

    @patch("apps.common.account_health._current_maintenance", return_value=None)
    @patch(
        "apps.common.account_health._read_summaries",
        return_value=_Summaries({"overdue_invoices": 0}, {"suspended_services": 0}, {}, True, True, True),
    )
    def test_the_poll_carries_the_service_so_the_exclusion_survives_a_refresh(
        self, read: MagicMock, _maintenance: MagicMock
    ) -> None:
        request = self.request()
        request.GET = {"exclude_service": "5"}
        response = resolve("/dashboard/account-status/").func(request)
        self.assertEqual(response.status_code, 200)
        read.assert_called_once_with(42, 7, exclude_service_id=5, billing=True)
        for forged in ("5 OR 1", "²", "9" * 5000, "-5"):
            with self.subTest(forged=forged[:12]):
                cache.clear()
                read.reset_mock()
                bad = self.request()
                bad.GET = {"exclude_service": forged}
                self.assertEqual(resolve("/dashboard/account-status/").func(bad).status_code, 200)
                read.assert_called_once_with(42, 7)  # the account-wide read

    @patch("apps.api_client.services.PlatformAPIClient._make_request")
    def test_the_page_renders_its_poll_with_the_service(self, transport: MagicMock) -> None:
        transport.return_value = {"success": True, "data": {"maintenance": {"windows": [], "last_completed": None}}}
        request = self.request(exclude=5)
        request.session.update({"account_health_data": None})
        html = render_to_string("base.html", request=request)
        self.assertIn('hx-get="/dashboard/account-status/?exclude_service=5"', html)


@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.messages.middleware.MessageMiddleware",
    ],
)
class UndoCancellationTests(SimpleTestCase):
    """Manage offers to keep a service whose cancellation is scheduled; owners and billing members only."""

    def setUp(self) -> None:
        session = self.client.session
        session.update(SESSION)
        session.save()
        self.url = reverse("services:cancellation_undo", kwargs={"service_id": 5})

    def call(self, method: str, *, role: str = "owner", ends_on: str | None = "2026-11-30", undo: Any = None):
        with (
            patch("apps.services.views.services_api") as api,
            patch("apps.services.views._get_user_role_for_customer", return_value=role),
        ):
            api.get_service_detail.return_value = service_payload(ends_on=ends_on)
            if isinstance(undo, Exception):
                api.undo_scheduled_cancellation.side_effect = undo
            else:
                api.undo_scheduled_cancellation.return_value = undo or {"renews_on": "2026-11-30"}
            response = getattr(self.client, method)(self.url)
        return response, api

    def test_manage_offers_it_only_for_a_scheduled_end_and_a_billing_role(self) -> None:
        page = ServicePageTests.page
        owner = page(self._page_case(), service_payload(ends_on="2026-11-30"))
        self.assertIn(self.url, owner)
        self.assertNotIn(self.url, page(self._page_case(), service_payload()))
        self.assertNotIn(self.url, page(self._page_case(), service_payload(ends_on="2026-11-30"), role="tech"))

    def _page_case(self) -> ServicePageTests:
        case = ServicePageTests()
        case.client = self.client
        return case

    def test_get_asks_for_confirmation_and_post_undoes_it(self) -> None:
        response, api = self.call("get")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Keep my service")
        # What undoing does: a discount the cancellation ended stays ended, and a renewal already due is billed now.
        self.assertContains(response, "A renewal discount that the cancellation ended does not come back.")
        self.assertContains(response, "its invoice may already exist, or it comes soon after you confirm.")
        self.assertContains(response, "If automatic payments are on, it can be paid soon after.")
        self.assertNotContains(response, "as before")
        self.assertNotContains(response, "a few days before the period ends")
        api.undo_scheduled_cancellation.assert_not_called()
        response, api = self.call("post")
        self.assertRedirects(
            response, reverse("services:detail", kwargs={"service_id": 5}), fetch_redirect_response=False
        )
        api.undo_scheduled_cancellation.assert_called_once_with(42, 7, 5)
        (message,) = [str(item) for item in get_messages(response.wsgi_request)]
        self.assertEqual(
            message,
            "The cancellation is undone, and the service renews. "
            "A renewal discount that the cancellation ended does not come back.",
        )

    def test_a_refusal_is_reported_and_nothing_else_happens(self) -> None:
        from apps.api_client.services import PlatformAPIError  # noqa: PLC0415

        response, _api = self.call("post", undo=PlatformAPIError("refused", status_code=409))
        self.assertRedirects(
            response, reverse("services:detail", kwargs={"service_id": 5}), fetch_redirect_response=False
        )

    def test_an_identity_check_returns_to_the_confirmation_page(self) -> None:
        from apps.api_client.services import StepUpRequiredError  # noqa: PLC0415

        response, _api = self.call("post", undo=StepUpRequiredError("reauth", status_code=403))
        self.assertRedirects(response, self.url, fetch_redirect_response=False)

    def test_throttling_keeps_its_retry_advice_and_changes_nothing(self) -> None:
        from apps.api_client.services import PlatformAPIError  # noqa: PLC0415

        throttled = PlatformAPIError("slow down", status_code=429, retry_after=30)
        response, _api = self.call("post", undo=throttled)
        self.assertEqual(response.status_code, 429)
        with (
            patch("apps.services.views.services_api") as api,
            patch("apps.services.views._get_user_role_for_customer", side_effect=throttled),
        ):
            response = self.client.post(self.url)
        self.assertEqual(response.status_code, 429)
        api.undo_scheduled_cancellation.assert_not_called()

    def test_other_roles_and_services_without_a_scheduled_end_never_reach_platform(self) -> None:
        for role in ("tech", "viewer"):
            with self.subTest(role=role):
                response, api = self.call("post", role=role)
                self.assertEqual(response.status_code, 302)
                api.undo_scheduled_cancellation.assert_not_called()
        response, api = self.call("post", ends_on=None)
        self.assertEqual(response.status_code, 302)
        api.undo_scheduled_cancellation.assert_not_called()
