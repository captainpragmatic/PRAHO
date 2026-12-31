"""The service page's File access section (#787, plan "Commit 7", D-1, D-2).

Owners and technical members get the section, loaded as its own partial; billing members get "Ask an account owner"
and a customer view gets its own line, both rendered on the server with no call. The password is never in the page:
Show asks for the identity check first, and only the return that carries the armed attempt reveals it, once.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from datetime import timedelta
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, unquote, urlsplit

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.api_client.services import PlatformAPIError, StepUpRequiredError
from apps.common import request_context
from apps.common.middleware import SecurityHeadersMiddleware
from apps.services import files_views, step_up_intents
from apps.services.services import ServicesAPIClient
from apps.users import customer_view_policy
from tests.services.test_service_page_787 import USAGE, service_payload

SESSION_ID = "6f1c2a0e-8a5b-4d0c-9a77-0d4b3c2e1f00"
SETTINGS = {
    "SESSION_ENGINE": "django.contrib.sessions.backends.cache",
    "CACHES": {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "files-787"}},
}
PASSWORD = "Sftp-Secret-9f3a"  # a test value that must never reach the page
FILES = {
    "access": "available",
    "host": "web1.example.test",
    "port": 2222,
    "username": "examplecom",
    "fingerprint": "SHA256:abc123",
    "networks": [
        {
            "id": "0b6f3a8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b",
            "network": "198.51.100.0/24",
            "label": "Office",
            "expires_at": "2027-03-01T00:00:00+00:00",
            "expired": False,
        }
    ],
    "apply": {"state": "applied"},
    "covered": {},
}
DETAIL = reverse("services:detail", kwargs={"service_id": 5})
SECTION = reverse("services:files_section", kwargs={"service_id": 5})
PASSWORD_URL = reverse("services:files_password", kwargs={"service_id": 5})
ADD_URL = reverse("services:files_network_add", kwargs={"service_id": 5})


def _with_session(request: Any, data: dict[str, object]) -> Any:
    """A RequestFactory request with a plain session, for views and policies that only read it."""
    request.session = data
    return request


def _step_up(*_args: object, **_kwargs: object) -> None:
    """What the API client does on Platform's reauth_required answer."""
    request_context.mark_step_up_required()
    raise StepUpRequiredError("reauth", status_code=403, response_data={"code": "reauth_required"})


class _SignedIn(TestCase):
    """A signed-in session through the real middleware stack, and the section's calls with Platform mocked."""

    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        self.sign_in("owner")

    def sign_in(self, role: str, **extra: object) -> None:
        now = timezone.now()
        session = self.client.session
        session.update(
            {
                "user_id": 42,
                "customer_id": 7,
                "active_customer_id": 7,
                "email": "user@example.com",
                "session_auth_hash": "stored",
                "portal_session_id": SESSION_ID,
                "authenticated_at": now.isoformat(),
                "session_created_at": now.isoformat(),
                "validated_at": now.isoformat(),
                "next_validate_at": (now + timedelta(minutes=10)).isoformat(),
                "user_memberships": [{"customer_id": 7, "customer_name": "Acme", "role": role}],
                "user_memberships_fetched_at": now.timestamp(),
                "selected_customer_role": role,
                **extra,
            }
        )
        session.save()

    def page(self, query: str = "") -> str:
        with patch("apps.services.views.services_api") as api:
            api.get_service_detail.return_value = service_payload()
            api.get_service_usage.return_value = USAGE
            api.get_service_maintenance.return_value = {"windows": [], "last_completed": None}
            response = self.client.get(DETAIL + query)
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def section(self, query: str = "", files: dict[str, Any] | None = None) -> tuple[HttpResponse, MagicMock]:
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.return_value = files or FILES
            response = self.client.get(SECTION + query)
        return response, api

    def reveal(self, data: dict[str, str] | None = None, *, side_effect: Any = None) -> tuple[HttpResponse, MagicMock]:
        with patch("apps.services.files_views.services_api") as api:
            if side_effect is not None:
                api.reveal_sftp_password.side_effect = side_effect
            else:
                api.reveal_sftp_password.return_value = PASSWORD
            response = self.client.post(PASSWORD_URL, data or {}, HTTP_HX_REQUEST="true", HTTP_HX_CURRENT_URL=DETAIL)
        return response, api

    def confirm(self, next_url: str) -> HttpResponse:
        with patch("apps.users.views.api_client") as platform:
            platform.get_mfa_status.return_value = {"success": True, "enabled": False}
            platform.confirm_identity.return_value = {"success": True, "step_up_at": "2026-12-30T10:00:00+00:00"}
            return self.client.post(f"/confirm-identity/?next={next_url}", {"password": "secret-1"})

    def ask_and_confirm(self) -> str:
        """Show, the identity check, and the return: the attempt the return carries."""
        response, _api = self.reveal(side_effect=_step_up)
        self.assertEqual(response.status_code, 200)
        target = response["HX-Redirect"]
        self.assertTrue(target.startswith("/confirm-identity/?next="))
        back = unquote(target.split("next=", 1)[1])
        self.assertTrue(back.startswith(f"{DETAIL}?section=file-access&attempt="), back)
        returned = self.confirm(target.split("next=", 1)[1])
        self.assertEqual(returned.status_code, 302)
        self.assertEqual(returned["Location"], back)
        return parse_qs(urlsplit(back).query)["attempt"][0]


@override_settings(**SETTINGS)
class FileAccessFlowTests(_SignedIn):
    """The role read, the confirm redirect, the return and the reveal."""

    def test_show_confirms_then_reveals_once_and_the_page_never_holds_the_password(self) -> None:
        attempt = self.ask_and_confirm()
        page = self.page(f"?section=file-access&attempt={attempt}")
        self.assertNotIn(PASSWORD, page)
        self.assertIn('data-open="true"', page[page.index('id="file-access"') - 5 :])
        self.assertIn(f"{SECTION}?attempt={attempt}", page)
        body, _api = self.section(f"?attempt={attempt}")
        html = body.content.decode()
        self.assertNotIn(PASSWORD, html)
        self.assertIn('data-testid="sftp-password-reveal"', html)
        self.assertIn("no-store", body["Cache-Control"])
        self.assertNotIn('data-testid="address-detection"', html)  # nothing re-renders over the reveal
        shown, api = self.reveal({"attempt": attempt})
        self.assertContains(shown, PASSWORD)
        self.assertIn("no-store", shown["Cache-Control"])
        api.reveal_sftp_password.assert_called_once_with(7, 42, 5)
        # The same return again, a reload, or the section without the attempt: nothing.
        again, api = self.reveal({"attempt": attempt})
        self.assertNotContains(again, PASSWORD)
        api.reveal_sftp_password.assert_not_called()
        for query in (f"?attempt={attempt}", ""):
            body, _api = self.section(query)
            self.assertNotContains(body, 'data-testid="sftp-password-reveal"')

    def test_back_cannot_bring_a_shown_password_back(self) -> None:
        """The page is never stored, so Back reloads it; and a shown password leaves the page when it is hidden."""
        with patch("apps.services.views.services_api") as api:
            api.get_service_detail.return_value = service_payload()
            api.get_service_usage.return_value = USAGE
            api.get_service_maintenance.return_value = {"windows": [], "last_completed": None}
            page = self.client.get(DETAIL)
        self.assertEqual(page.status_code, 200)
        self.assertIn("no-store", page["Cache-Control"])
        attempt = self.ask_and_confirm()
        self.section(f"?attempt={attempt}")
        shown, _api = self.reveal({"attempt": attempt})
        self.assertContains(shown, PASSWORD)
        self.assertRegex(shown.content.decode(), r'<div [^>]*data-clear-on-pagehide[^>]*data-testid="sftp-password"')

    @override_settings(CSRF_COOKIE_NAME="__Host-portal_csrftoken")
    def test_the_return_reveal_carries_its_csrf_token_whatever_the_cookie_is_called(self) -> None:
        attempt = self.ask_and_confirm()
        signed_in = self.client.cookies
        self.client = Client(enforce_csrf_checks=True)
        self.client.cookies = signed_in  # the same signed-in session
        body, _api = self.section(f"?attempt={attempt}")
        html = body.content.decode()
        (reveal,) = re.findall(r'<form[^>]*data-testid="sftp-password-reveal"[^>]*>(.*?)</form>', html, re.S)
        (token,) = re.findall(r'name="csrfmiddlewaretoken" value="([^"]+)"', reveal)
        self.assertIn(f'name="attempt" value="{attempt}"', reveal)
        with patch("apps.services.files_views.services_api") as api:
            api.reveal_sftp_password.return_value = PASSWORD
            shown = self.client.post(PASSWORD_URL, {"attempt": attempt, "csrfmiddlewaretoken": token})
        self.assertContains(shown, PASSWORD)

    def test_an_uncovered_address_is_named_with_one_way_to_allow_it(self) -> None:
        files = {**FILES, "covered": {"9.9.9.9": False, "2a01:4f8:1:2:3:4:5:6": True}}
        query = "?client_address=9.9.9.9&client_address=2a01:4f8:1:2:3:4:5:6"
        body, _api = self.section(query, files=files)
        html = body.content.decode()
        (row,) = re.findall(r'<form[^>]*data-testid="file-access-uncovered"[^>]*>(.*?)</form>', html, re.S)
        self.assertIn('name="address" value="9.9.9.9"', row)
        self.assertIn("You're on 9.9.9.9, which isn't allowed.", row)
        self.assertIn(' open data-testid="file-access-allow"', html)  # the allow step is already open
        covered = {**FILES, "covered": {"9.9.9.9": True}}
        body, _api = self.section("?client_address=9.9.9.9", files=covered)
        self.assertNotContains(body, 'data-testid="file-access-uncovered"')
        self.assertNotContains(body, ' open data-testid="file-access-allow"')

    def test_the_files_card_says_how_to_connect_and_what_the_key_is(self) -> None:
        body, _api = self.section()
        html = body.content.decode()
        self.assertIn('href="sftp://examplecom@web1.example.test:2222"', html)
        self.assertNotIn(PASSWORD, html)
        for testid in ("fingerprint-help", "filezilla-help"):
            self.assertIn(f'data-testid="{testid}"', html)
        self.assertIn("Accept it only if it matches.", html)
        self.assertIn("public_html/", html)

    @override_settings(
        PRAHO_ADDRESS_IPV4_DOMAIN="v4.native.test",
        PRAHO_ADDRESS_IPV6_DOMAIN="v6.native.test",
        IPWARE_TRUSTED_PROXY_LIST=["10.0.0.0/8"],
    )
    def test_the_answer_to_a_change_never_restarts_detection(self) -> None:
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.return_value = FILES
            api.add_sftp_network.side_effect = PlatformAPIError(
                "no", status_code=409, response_data={"error": "Already allowed"}
            )
            response = self.client.post(ADD_URL, {"network": "9.9.9.0/24"})
        self.assertContains(response, "Already allowed")
        self.assertNotContains(response, 'data-testid="address-detection"')
        body, _api = self.section()
        self.assertContains(body, 'data-testid="address-detection"')  # a plain load still detects

    def test_an_armed_intent_is_not_used_by_a_link_without_its_attempt(self) -> None:
        self.ask_and_confirm()
        body, _api = self.section("?section=file-access")
        self.assertNotContains(body, 'data-testid="sftp-password-reveal"')
        forged, api = self.reveal({"attempt": "not-the-attempt"})
        self.assertNotContains(forged, PASSWORD)
        api.reveal_sftp_password.assert_not_called()

    def test_a_confirm_for_something_else_never_arms_it(self) -> None:
        response, _api = self.reveal(side_effect=_step_up)
        self.assertIn("HX-Redirect", response)
        self.confirm("/billing/")
        self.assertNotIn(step_up_intents.SESSION_KEY, self.client.session)

    def test_an_intent_expires_with_the_window_and_a_company_switch_forgets_it(self) -> None:
        attempt = self.ask_and_confirm()
        session = self.client.session
        intent = session[step_up_intents.SESSION_KEY]
        session[step_up_intents.SESSION_KEY] = {**intent, "armed_at": time.time() - step_up_intents.WINDOW_SECONDS - 1}
        session.save()
        expired, api = self.reveal({"attempt": attempt})
        self.assertNotContains(expired, PASSWORD)
        api.reveal_sftp_password.assert_not_called()
        request = RequestFactory().get("/")
        _with_session(request, {step_up_intents.SESSION_KEY: intent})
        step_up_intents.forget(request)
        self.assertEqual(request.session, {})

    def test_a_click_inside_an_open_window_reveals_without_another_check(self) -> None:
        shown, api = self.reveal()
        self.assertContains(shown, PASSWORD)
        api.reveal_sftp_password.assert_called_once()

    def test_upload_website_files_opens_the_section_for_owners_and_technical_members(self) -> None:
        for role, offered in (("owner", True), ("tech", True), ("billing", False)):
            with self.subTest(role=role):
                self.sign_in(role)
                page = self.page()
                self.assertEqual('data-testid="upload-website-files"' in page, offered)
                if offered:
                    self.assertIn('<a href="#file-access"', page)

    def test_billing_members_get_ask_an_owner_and_no_call(self) -> None:
        self.sign_in("billing")
        page = self.page()
        self.assertIn("Ask an account owner for access.", page)
        self.assertNotIn(SECTION, page)
        body, api = self.section()
        self.assertContains(body, "Ask an account owner for access.")  # 200: HTMX swaps nothing else
        api.get_service_files.assert_not_called()
        shown, api = self.reveal()
        self.assertContains(shown, "Ask an account owner for access.")
        api.reveal_sftp_password.assert_not_called()

    def test_a_refusal_degrades_the_section_only(self) -> None:
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.side_effect = PlatformAPIError("no", status_code=403)
            response = self.client.get(SECTION)
        self.assertEqual(response.status_code, 200)  # never a redirect
        self.assertContains(response, "Ask an account owner for access.")
        with patch("apps.services.files_views._get_user_role_for_customer", side_effect=PlatformAPIError("down")):
            response = self.client.get(SECTION)
        self.assertContains(response, "be loaded right now")  # 200, or the Loading line would stay
        # During a poll the answer keeps the panel the poll selects, so the message is shown, not dropped.
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.side_effect = PlatformAPIError("busy", status_code=429)
            polled = self.client.get(SECTION + "?poll=2")
        html = polled.content.decode()
        self.assertIn('id="file-access-networks"', html)
        self.assertIn("Too many requests.", html[html.index('id="file-access-networks"') :])

    def test_a_refused_show_keeps_the_button_and_never_replays_the_attempt(self) -> None:
        refused, _api = self.reveal(
            side_effect=PlatformAPIError("no", status_code=409, response_data={"error": "not_ready"})
        )
        self.assertContains(refused, "still being set up")
        self.assertContains(refused, f'hx-post="{PASSWORD_URL}"')
        self.assertNotContains(refused, 'name="attempt"')
        self.assertNotContains(refused, "attempt")

    def test_show_before_any_allowed_address_says_to_allow_one_not_to_wait(self) -> None:
        refused, _api = self.reveal(
            side_effect=PlatformAPIError("no", status_code=409, response_data={"error": "allow_address_first"})
        )
        self.assertContains(refused, "Allow an address first.")
        self.assertNotContains(refused, "Try again")
        self.assertNotContains(refused, "allow_address_first")  # Platform's code is never shown as the message

    def test_the_section_is_closed_and_loads_on_opening_unless_the_page_opens_it(self) -> None:
        eager = 'hx-trigger="load" hx-swap="innerHTML" aria-live="polite"'
        for query in ("", "?section=other", "?section="):
            page = self.page(query)
            self.assertIn('hx-trigger="intersect once" hx-swap="innerHTML" aria-live="polite"', page)
            self.assertNotIn(eager, page)
            self.assertIn('data-open="false"', page[page.index('id="file-access"') :])
        self.assertIn(eager, self.page("?section=file-access"))

    def test_an_ineligible_account_shows_its_reason_and_no_login_facts(self) -> None:
        files = {"access": "unsupported", "networks": [], "apply": {"state": "unavailable"}}
        body, _api = self.section(files=files)
        html = body.content.decode()
        self.assertIn("available on this server.", html)
        for hidden in ("Username", "Show password", "Allow an address", "2222"):
            self.assertNotIn(hidden, html)

    def test_the_allow_step_comes_back_ticked_and_adds_nothing_by_itself(self) -> None:
        with patch("apps.services.files_views.services_api") as api:
            api.add_sftp_network.side_effect = _step_up
            response = self.client.post(
                ADD_URL,
                {"address": ["2a01:4f8:1:2:3:4:5:6"], "client_address": ["2a01:4f8:1:2:3:4:5:6"]},
                HTTP_HX_REQUEST="true",
                HTTP_HX_CURRENT_URL=DETAIL,
            )
        target = response["HX-Redirect"]
        intent = self.client.session[step_up_intents.SESSION_KEY]
        self.assertEqual(intent["kind"], "allow")
        self.assertEqual(intent["addresses"], ["2a01:4f8:1:2::/64"])
        self.confirm(target.split("next=", 1)[1])
        body, api = self.section(f"?attempt={intent['attempt']}")
        html = body.content.decode()
        (tag,) = [
            tag
            for tag in re.findall(r"<input[^>]*>", html)
            if 'type="checkbox"' in tag and 'value="2a01:4f8:1:2::/64"' in tag
        ]
        self.assertIn("checked", tag)
        self.assertIn(' open data-testid="file-access-allow"', html)
        api.add_sftp_network.assert_not_called()
        api.get_service_files.assert_called_once_with(7, 42, 5, ["2a01:4f8:1:2:3:4:5:6"])

    def test_a_typed_network_and_its_label_come_back_after_the_check(self) -> None:
        for name, addresses in (("typed only", []), ("typed and ticked", ["2a01:4f8:1:2:3:4:5:6"])):
            with self.subTest(case=name):
                with patch("apps.services.files_views.services_api") as api:
                    api.add_sftp_network.side_effect = _step_up
                    response = self.client.post(
                        ADD_URL,
                        {"address": addresses, "client_address": addresses, "network": "9.9.9.0/24", "label": "Home"},
                        HTTP_HX_REQUEST="true",
                        HTTP_HX_CURRENT_URL=DETAIL,
                    )
                intent = self.client.session[step_up_intents.SESSION_KEY]
                self.confirm(response["HX-Redirect"].split("next=", 1)[1])
                body, api = self.section(f"?attempt={intent['attempt']}")
                html = body.content.decode()
                (network,) = re.findall(r'<input[^>]*name="network"[^>]*>', html)
                self.assertIn('value="9.9.9.0/24"', network)
                (label,) = re.findall(r'<input[^>]*name="label"[^>]*>', html)
                self.assertIn('value="Home"', label)
                self.assertEqual(
                    bool(re.findall(r'<input[^>]*value="2a01:4f8:1:2::/64"[^>]*checked', html)), bool(addresses)
                )
                api.add_sftp_network.assert_not_called()

    def test_each_detected_address_has_its_own_checkbox_and_label(self) -> None:
        query = "?client_address=9.9.9.9&client_address=2a01:4f8:1:2:3:4:5:6"
        body, _api = self.section(query)
        html = body.content.decode()
        ids = re.findall(r'<input[^>]*name="address"[^>]*id="([^"]+)"|<input[^>]*id="([^"]+)"[^>]*name="address"', html)
        flat = [a or b for a, b in ids]
        self.assertEqual(len(flat), 2)
        self.assertEqual(len(set(flat)), 2)
        for html_id in flat:
            self.assertEqual(html.count(f'for="{html_id}"'), 1)

    def test_an_empty_list_says_so_without_promising_access_has_ended(self) -> None:
        files = {**FILES, "networks": [], "apply": {"state": "revoking"}}
        body, _api = self.section(files=files)
        self.assertContains(body, 'data-testid="file-access-revoking"')
        self.assertNotContains(body, "No address can connect yet")
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.return_value = files
            removed = self.client.post(
                reverse(
                    "services:files_network_remove", kwargs={"service_id": 5, "entry_id": FILES["networks"][0]["id"]}
                )
            )
        self.assertContains(removed, "may still connect")
        self.assertNotContains(removed, "end in a minute")

    def test_keeping_an_address_says_it_counts_90_days_from_today(self) -> None:
        """Platform sets the end to 90 days from now, not 90 days past the current end."""
        body, _api = self.section()
        self.assertContains(body, "Keep for 90 days from today")
        self.assertNotContains(body, "90 more days")
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.return_value = FILES
            kept = self.client.post(
                reverse(
                    "services:files_network_extend", kwargs={"service_id": 5, "entry_id": FILES["networks"][0]["id"]}
                )
            )
        self.assertContains(kept, "Kept for 90 days from today.")

    def test_an_ipv6_suggestion_says_it_allows_the_whole_network(self) -> None:
        scope = "An IPv6 address is allowed as its whole /64 network"
        query = "?client_address=9.9.9.9&client_address=2a01:4f8:1:2:3:4:5:6"
        for covered, shown in (
            ({"9.9.9.9": False, "2a01:4f8:1:2:3:4:5:6": False}, True),
            ({"9.9.9.9": False, "2a01:4f8:1:2:3:4:5:6": True}, False),  # only IPv4 is offered
        ):
            with self.subTest(covered=covered):
                body, _api = self.section(query, files={**FILES, "covered": covered})
                html = body.content.decode()
                (allow,) = re.findall(r'<details[^>]*data-testid="file-access-allow"[^>]*>(.*?)</details>', html, re.S)
                self.assertEqual(scope in allow, shown)  # the checkbox step says it on its own
                uncovered = re.findall(r'<form[^>]*data-testid="file-access-uncovered"[^>]*>(.*?)</form>', html, re.S)
                self.assertEqual(len(uncovered), 2 if shown else 1)
                for row in uncovered:
                    self.assertEqual(scope in row, "2a01:4f8:1:2::/64" in row)
        body, _api = self.section("?client_address=9.9.9.9", files={**FILES, "covered": {"9.9.9.9": False}})
        self.assertNotContains(body, scope)

    def test_allowing_sends_the_suggestion_and_the_typed_range(self) -> None:
        with patch("apps.services.files_views.services_api") as api:
            api.get_service_files.return_value = FILES
            response = self.client.post(
                ADD_URL, {"address": ["203.0.113.250", "10.0.0.1"], "network": "198.51.100.7", "label": "Home"}
            )
        self.assertContains(response, "Allowed.")
        # 203.0.113.0/24 is documentation space, so not public; a private address is never sent either.
        self.assertEqual(
            [call.args[3] for call in api.add_sftp_network.call_args_list],
            ["198.51.100.7"],
        )


class CustomerViewTests(SimpleTestCase):
    def test_a_customer_view_reaches_no_files_route(self) -> None:
        factory = RequestFactory()
        for path, method in (
            (SECTION, "get"),
            (PASSWORD_URL, "post"),
            (ADD_URL, "post"),
            (
                reverse(
                    "services:files_network_remove", kwargs={"service_id": 5, "entry_id": FILES["networks"][0]["id"]}
                ),
                "post",
            ),
        ):
            request = getattr(factory, method)(path)
            _with_session(request, {"customer_view": True, "user_id": 42})
            self.assertFalse(customer_view_policy.allowed(request), path)

    def test_the_page_renders_the_customer_view_line_and_no_loader(self) -> None:
        request = RequestFactory().get(DETAIL)
        _with_session(request, {"customer_view": True})
        self.assertEqual(files_views.page_mode(request, "owner"), "customer_view")
        _with_session(request, {})
        self.assertEqual(files_views.page_mode(request, "tech"), "load")
        self.assertEqual(files_views.page_mode(request, "billing"), "ask_owner")
        self.assertEqual(files_views.page_mode(request, None), "ask_owner")

    def test_the_section_view_refuses_a_customer_view_before_any_call(self) -> None:
        request = RequestFactory().get(SECTION)
        _with_session(request, {"customer_view": True, "customer_id": 7, "user_id": 42})
        with (
            patch("apps.services.files_views._get_user_role_for_customer") as role,
            patch("apps.services.files_views.services_api") as api,
        ):
            response = files_views.files_section(request, 5)
        self.assertContains(response, "customer view")
        role.assert_not_called()
        api.get_service_files.assert_not_called()


@override_settings(**SETTINGS)
class DetectionTests(_SignedIn):
    """Detection runs only with both names and a trusted proxy list, and never while a return completes."""

    def test_detection_needs_both_names_and_trust(self) -> None:
        cases = {
            "both and trust": (
                {
                    "PRAHO_ADDRESS_IPV4_DOMAIN": "v4.native.test",
                    "PRAHO_ADDRESS_IPV6_DOMAIN": "v6.native.test",
                    "IPWARE_TRUSTED_PROXY_LIST": ["10.0.0.0/8"],
                },
                True,
            ),
            "no trust": (
                {
                    "PRAHO_ADDRESS_IPV4_DOMAIN": "v4.native.test",
                    "PRAHO_ADDRESS_IPV6_DOMAIN": "v6.native.test",
                    "IPWARE_TRUSTED_PROXY_LIST": [],
                },
                False,
            ),
            "one name": (
                {
                    "PRAHO_ADDRESS_IPV4_DOMAIN": "v4.native.test",
                    "PRAHO_ADDRESS_IPV6_DOMAIN": "",
                    "IPWARE_TRUSTED_PROXY_LIST": ["10.0.0.0/8"],
                },
                False,
            ),
            "not a name": (
                {
                    "PRAHO_ADDRESS_IPV4_DOMAIN": "https://v4.native.test/",
                    "PRAHO_ADDRESS_IPV6_DOMAIN": "v6.native.test",
                    "IPWARE_TRUSTED_PROXY_LIST": ["10.0.0.0/8"],
                },
                False,
            ),
        }
        for name, (overrides, shown) in cases.items():
            with self.subTest(case=name), override_settings(**overrides):
                body, _api = self.section()
                html = body.content.decode()
                self.assertEqual('data-testid="address-detection"' in html, shown)
                unavailable, _api = self.section(files={"access": "held", "networks": [], "apply": {"state": "none"}})
                self.assertNotContains(unavailable, 'data-testid="address-detection"')
                if shown:
                    self.assertIn('data-v4-url="https://v4.native.test/"', html)
                    self.assertIn('data-v6-url="https://v6.native.test/"', html)
                    detected, _api = self.section("?detected=1")
                    self.assertNotContains(detected, 'data-testid="address-detection"')

    def test_detected_addresses_are_checked_and_offered(self) -> None:
        files = {**FILES, "covered": {"9.9.9.9": True, "2a01:4f8:1:2:3:4:5:6": False}}
        query = "?client_address=9.9.9.9&client_address=2a01:4f8:1:2:3:4:5:6&client_address=1.1.1.1"
        body, api = self.section(query, files=files)
        api.get_service_files.assert_called_once_with(7, 42, 5, ["9.9.9.9", "2a01:4f8:1:2:3:4:5:6"])  # two at most
        html = body.content.decode()
        self.assertIn("9.9.9.9 · already allowed", html)
        self.assertIn('value="2a01:4f8:1:2::/64"', html)

    def test_polling_is_bounded(self) -> None:
        files = {**FILES, "apply": {"state": "pending"}}
        body, _api = self.section("?poll=3", files=files)
        self.assertContains(body, 'data-testid="file-access-poll"')
        self.assertContains(body, "poll=4")
        self.assertContains(body, 'hx-select="#file-access-networks"')
        stopped, _api = self.section(f"?poll={files_views.MAX_FILE_POLLS}", files=files)
        self.assertNotContains(stopped, 'data-testid="file-access-poll"')
        self.assertContains(stopped, "Still applying.")


class AddressTests(SimpleTestCase):
    def test_canonical_addresses_and_suggestions(self) -> None:
        cases = {
            "9.9.9.9": ("9.9.9.9", "9.9.9.9"),
            "::ffff:9.9.9.9": ("9.9.9.9", "9.9.9.9"),
            "198.51.100.7": (None, None),  # documentation space is not public
            "2a01:04f8:0001:0002:0003:0004:0005:0006": ("2a01:4f8:1:2:3:4:5:6", "2a01:4f8:1:2::/64"),
            "2a01:4f8:1:2::/48": ("2a01:4f8:1::", "2a01:4f8:1::/64"),
            "10.0.0.1": (None, None),
            "127.0.0.1": (None, None),
            "fe80::1": (None, None),
            "2001:db8::1": (None, None),
            "not an address": (None, None),
            "1" * 80: (None, None),
        }
        for raw, (address, network) in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(files_views.canonical_client_address(raw), address)
                self.assertEqual(files_views.suggested_network(raw), network)

    def test_at_most_two_addresses_are_sent(self) -> None:
        self.assertEqual(files_views._client_addresses(["9.9.9.9", "9.9.9.9", "1.1.1.1"]), ["9.9.9.9"])


class ClientTests(SimpleTestCase):
    def call(self, method: str, *args: object, response: object = None) -> tuple[Any, MagicMock]:
        client = ServicesAPIClient()
        with patch.object(client, "_make_request", return_value=response) as make:
            result = getattr(client, method)(*args)
        return result, make

    def test_each_call_names_its_route_and_the_caller(self) -> None:
        files, make = self.call("get_service_files", 7, 42, 5, ["198.51.100.7"], response={"data": {"files": FILES}})
        self.assertEqual(files, FILES)
        self.assertEqual(make.call_args.args, ("POST", "/services/5/files/"))
        self.assertEqual(
            make.call_args.kwargs["data"], {"customer_id": 7, "user_id": 42, "client_addresses": ["198.51.100.7"]}
        )
        password, make = self.call("reveal_sftp_password", 7, 42, 5, response={"data": {"password": PASSWORD}})
        self.assertEqual(password, PASSWORD)
        self.assertEqual(make.call_args.args, ("POST", "/services/5/files/password/"))
        self.assertNotIn("idempotent", make.call_args.kwargs)  # a reveal is never retried
        entry = FILES["networks"][0]
        _added, make = self.call(
            "add_sftp_network", 7, 42, 5, "198.51.100.7", "Home", response={"data": {"network": entry}}
        )
        self.assertEqual(make.call_args.args, ("POST", "/services/5/files/networks/add/"))
        self.assertEqual(make.call_args.kwargs["data"]["network"], "198.51.100.7")
        _kept, make = self.call("extend_sftp_network", 7, 42, 5, entry["id"], response={"data": {"network": entry}})
        self.assertEqual(make.call_args.args, ("POST", f"/services/5/files/networks/{entry['id']}/extend/"))
        _removed, make = self.call(
            "remove_sftp_network", 7, 42, 5, entry["id"], response={"data": {"removed": "198.51.100.7"}}
        )
        self.assertEqual(make.call_args.args, ("POST", f"/services/5/files/networks/{entry['id']}/remove/"))

    def test_a_malformed_answer_is_an_error_never_partial_data(self) -> None:
        for method, args, response in (
            ("get_service_files", (7, 42, 5), {"data": {}}),
            ("get_service_files", (7, 42, 5), {"data": {"files": "x"}}),
            ("reveal_sftp_password", (7, 42, 5), {"data": {"password": ""}}),
            ("add_sftp_network", (7, 42, 5, "198.51.100.7"), {"data": {"network": None}}),
        ):
            with self.subTest(method=method, response=response), self.assertRaises(PlatformAPIError):
                self.call(method, *args, response=response)


class ContentSecurityPolicyTests(SimpleTestCase):
    def header(self) -> str:
        middleware = SecurityHeadersMiddleware(lambda _request: HttpResponse("ok"))
        request: Any = RequestFactory().get("/")
        request.csp_nonce = "n"
        return middleware(request)["Content-Security-Policy"]

    @override_settings(CSP_PROFILE="phase3-target", IPWARE_TRUSTED_PROXY_LIST=["10.0.0.0/8"])
    def test_connect_src_names_the_two_addresses_only_when_detection_is_on(self) -> None:
        with override_settings(PRAHO_ADDRESS_IPV4_DOMAIN="", PRAHO_ADDRESS_IPV6_DOMAIN=""):
            baseline = self.header()
        self.assertIn("connect-src 'self' https://api.stripe.com;", baseline)
        with override_settings(PRAHO_ADDRESS_IPV4_DOMAIN="v4.native.test", PRAHO_ADDRESS_IPV6_DOMAIN="v6.native.test"):
            configured = self.header()
        self.assertIn(
            "connect-src 'self' https://api.stripe.com https://v4.native.test https://v6.native.test;", configured
        )
        self.assertEqual(configured.replace(" https://v4.native.test https://v6.native.test", ""), baseline)
        with override_settings(
            PRAHO_ADDRESS_IPV4_DOMAIN="v4.native.test; script-src *", PRAHO_ADDRESS_IPV6_DOMAIN="v6.native.test"
        ):
            self.assertEqual(self.header(), baseline)  # a value that is not a name adds nothing

    @override_settings(CSP_PROFILE="current", PRAHO_ADDRESS_IPV4_DOMAIN="", PRAHO_ADDRESS_IPV6_DOMAIN="")
    def test_the_current_profile_stays_byte_exact_when_detection_is_off(self) -> None:
        self.assertEqual(self.header(), "; ".join(SecurityHeadersMiddleware._CURRENT_CSP_PARTS))


HARNESS = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const source = JSON.parse(fs.readFileSync(0, "utf8"));
const window = {addEventListener() {}};
vm.runInNewContext(source, {window, document: {addEventListener() {}}, Number, String, parseInt, Array, console});
const cases = JSON.parse(process.argv[1]);
process.stdout.write(JSON.stringify(cases.map(([text, family]) => window.prahoClientAddress(text, family))));
"""


COMPONENT_HARNESS = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const source = JSON.parse(fs.readFileSync(0, "utf8"));
let register = null;
const factories = {};
const window = {addEventListener() {}};
const timers = [];
const context = {
  window, Number, String, parseInt, Array, console, Promise,
  document: {
    addEventListener(name, callback) { if (name === "alpine:init") register = callback; },
    createElement() { return {}; },
  },
  setTimeout(callback) { timers.push(callback); return timers.length; },
  clearTimeout() {},
  AbortController: class { constructor() { this.signal = {aborted: false}; } abort() { this.signal.aborted = true; } },
};
context.Alpine = {data(name, factory) { factories[name] = factory; }};
vm.runInNewContext(source, context);
register.call(null);
async function run(answers) {
  const calls = [];
  const inputs = [];
  let aborted = 0;
  window.htmx = {ajax(verb, url, options) { calls.push([verb, url, options.target]); }};
  context.fetch = (url, options) => new Promise((resolve, reject) => {
    const answer = answers[url];
    if (answer === "slow") {
      const wait = setInterval(() => {
        if (options.signal.aborted) { clearInterval(wait); aborted += 1; reject(new Error("aborted")); }
      }, 1);
      return;
    }
    resolve({ok: true, text: () => Promise.resolve(answer)});
  });
  timers.length = 0;
  const form = {
    dataset: {v4Url: "https://v4/", v6Url: "https://v6/", detectedUrl: "/files/?detected=1"},
    appendChild(child) { inputs.push(child.value); },
  };
  factories.addressDetection().init.call({$el: form});
  if (answers["https://v4/"] === "slow") { setTimeout(() => {}, 0); for (const fire of timers.splice(0)) fire(); }
  await new Promise((done) => setImmediate(done));
  await new Promise((done) => setImmediate(done));
  await new Promise((done) => setTimeout(done, 20));
  return answers["https://v4/"] === "slow" ? {calls, inputs, aborted} : {calls, inputs};
}
(async () => {
  const out = {
    found: await run({"https://v4/": "9.9.9.9", "https://v6/": "2a01:4f8::1"}),
    nothing: await run({"https://v4/": "10.0.0.1", "https://v6/": ""}),
    slow: await run({"https://v4/": "slow", "https://v6/": "slow"}),
  };
  process.stdout.write(JSON.stringify(out));
})();
"""


PAGEHIDE_HARNESS = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const source = JSON.parse(fs.readFileSync(0, "utf8"));
const listeners = {};
const removed = [];
const selectors = [];
const window = {addEventListener(name, callback) { (listeners[name] = listeners[name] || []).push(callback); }};
const element = (name) => ({remove() { removed.push(name); }});
const document = {
  addEventListener() {},
  querySelectorAll(selector) { selectors.push(selector); return [element("password"), element("another")]; },
};
vm.runInNewContext(source, {window, document, Number, String, parseInt, Array, console});
const registered = (listeners.pagehide || []).length;
for (const callback of listeners.pagehide || []) callback({persisted: true});
process.stdout.write(JSON.stringify({registered, selectors, removed}));
"""


class PagehideTests(SimpleTestCase):
    def test_a_hidden_page_drops_every_shown_secret(self) -> None:
        """What the back-forward cache keeps of the page has no secret in it (#787: the SFTP password)."""
        node = shutil.which("node")
        if node is None:
            self.fail("Node.js is required to exercise the portal's pagehide cleanup.")
        source = (Path(settings.BASE_DIR) / "static/js/alpine-components.js").read_text(encoding="utf-8")
        result = subprocess.run(  # noqa: S603 -- fixed local harness; no shell or remote input
            [node, "-e", PAGEHIDE_HARNESS], input=json.dumps(source), text=True, capture_output=True, check=True
        )
        self.assertEqual(
            json.loads(result.stdout),
            {"registered": 1, "selectors": ["[data-clear-on-pagehide]"], "removed": ["password", "another"]},
        )


class BrowserAddressTests(SimpleTestCase):
    def test_the_browser_keeps_only_a_public_address_of_the_expected_family(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.fail("Node.js is required to exercise the portal's address check.")
        cases = [
            ["9.9.9.9", 4, "9.9.9.9"],
            ["9.9.9.9\n", 4, "9.9.9.9"],
            ["198.51.100.7", 4, ""],
            ["10.0.0.1", 4, ""],
            ["100.64.0.1", 4, ""],
            ["9.9.9.9", 6, ""],
            ["2a01:4f8:1:2:3:4:5:6", 6, "2a01:4f8:1:2:3:4:5:6"],
            ["2a01:4f8::1", 6, "2a01:4f8:0:0:0:0:0:1"],
            ["::ffff:9.9.9.9", 6, "9.9.9.9"],
            ["::ffff:10.0.0.1", 6, ""],
            ["2001:db8::1", 6, ""],
            ["fe80::1", 6, ""],
            ["2a01:4f8::1", 4, ""],
            ["<script>", 4, ""],
            ["1.2.3", 4, ""],
            ["01.2.3.4", 4, ""],
        ]
        source = (Path(settings.BASE_DIR) / "static/js/alpine-components.js").read_text(encoding="utf-8")
        result = subprocess.run(  # noqa: S603 -- fixed local harness; no shell or remote input
            [node, "-e", HARNESS, json.dumps([case[:2] for case in cases])],
            input=json.dumps(source),
            text=True,
            capture_output=True,
            check=True,
        )
        got = json.loads(result.stdout)
        self.assertEqual(got, [case[2] for case in cases])
        # Whatever the browser reports, the portal checks it again the same way.
        for (text, _family, expected), reported in zip(cases, got, strict=True):
            if reported:
                self.assertEqual(
                    files_views.canonical_client_address(reported), files_views.canonical_client_address(text)
                )
            else:
                self.assertEqual(expected, "")

    def test_the_component_reloads_with_what_it_found_and_never_waits_for_a_listener(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.fail("Node.js is required to exercise the portal's address check.")
        source = (Path(settings.BASE_DIR) / "static/js/alpine-components.js").read_text(encoding="utf-8")
        result = subprocess.run(  # noqa: S603 -- fixed local harness; no shell or remote input
            [node, "-e", COMPONENT_HARNESS], input=json.dumps(source), text=True, capture_output=True, check=True
        )
        outcome = json.loads(result.stdout)
        self.assertEqual(
            outcome["found"],
            {
                "calls": [["GET", "/files/?detected=1", "#file-access-body"]],
                "inputs": ["9.9.9.9", "2a01:4f8:0:0:0:0:0:1"],
            },
        )
        self.assertEqual(outcome["nothing"], {"calls": [], "inputs": []})  # nothing found: the section stays
        self.assertEqual(outcome["slow"], {"calls": [], "inputs": [], "aborted": 2})  # each lookup gives up

    def test_the_component_is_registered_for_the_csp_build(self) -> None:
        source = (Path(settings.BASE_DIR) / "static/js/alpine-components.js").read_text(encoding="utf-8")
        self.assertIn("Alpine.data('addressDetection'", source)
        component = source[
            source.index("Alpine.data('addressDetection'") : source.index("Alpine.data('justAddedHighlight'")
        ]
        self.assertNotRegex(component, r"credentials: '(include|same-origin)'")
        self.assertIn("credentials: 'omit'", component)
        template = (Path(settings.BASE_DIR) / "templates/services/partials/file_access.html").read_text()
        self.assertRegex(template, r'x-data="addressDetection"')
        self.assertIsNone(re.search(r'x-data="[^"]*[{(]', template))  # no inline expressions under the CSP build


class IntentTests(SimpleTestCase):
    """The one-shot intent: armed only by its own confirm, for the same company, and used once."""

    def request(self, customer_id: int = 7) -> Any:
        request = RequestFactory().get("/")
        request.session = {"customer_id": customer_id}
        return request

    def remembered(self) -> tuple[Any, str]:
        request = self.request()
        back = step_up_intents.remember(request, 5, "reveal")
        return request, parse_qs(urlsplit(back).query)["attempt"][0]

    def test_only_the_matching_attempt_for_the_same_company_arms_it(self) -> None:
        cases = {
            "another attempt": (7, "?section=file-access&attempt=other"),
            "not an attempt": (
                7,
                "?attempt=%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9",
            ),
            "no attempt": (7, "?section=file-access"),
            "two attempts": (7, "?attempt={a}&attempt={a}"),
            "another company": (8, "?attempt={a}"),
        }
        for name, (customer, query) in cases.items():
            with self.subTest(case=name):
                request, attempt = self.remembered()
                request.session["customer_id"] = customer
                step_up_intents.arm_from_next(request, DETAIL + query.format(a=attempt))
                self.assertNotIn(step_up_intents.SESSION_KEY, request.session)  # dropped, never armed later
        request, attempt = self.remembered()
        step_up_intents.arm_from_next(request, f"{DETAIL}?attempt={attempt}")
        self.assertIsNotNone(step_up_intents.armed(request, 5, "reveal"))

    def test_an_armed_intent_is_for_its_service_kind_and_company_and_is_taken_once(self) -> None:
        request, attempt = self.remembered()
        step_up_intents.arm_from_next(request, f"{DETAIL}?attempt={attempt}")
        self.assertIsNone(step_up_intents.take(request, 6, "reveal", attempt))
        self.assertIsNone(step_up_intents.take(request, 5, "allow", attempt))
        request.session["customer_id"] = 8
        self.assertIsNone(step_up_intents.take(request, 5, "reveal", attempt))
        request.session["customer_id"] = 7
        self.assertIsNotNone(step_up_intents.take(request, 5, "reveal", attempt))
        self.assertIsNone(step_up_intents.take(request, 5, "reveal", attempt))

    def test_an_unarmed_intent_is_never_taken(self) -> None:
        request, attempt = self.remembered()
        self.assertIsNone(step_up_intents.take(request, 5, "reveal", attempt))

    def test_a_malformed_attempt_is_a_mismatch_not_an_error(self) -> None:
        request, attempt = self.remembered()
        step_up_intents.arm_from_next(request, f"{DETAIL}?attempt={attempt}")
        for given in ("é" * 22, "", "x" * 200, attempt + "!"):
            with self.subTest(given=given):
                self.assertIsNone(step_up_intents.take(request, 5, "reveal", given))
        self.assertIsNotNone(step_up_intents.take(request, 5, "reveal", attempt))


class CompanySelectionTests(SimpleTestCase):
    """Both real ways of selecting another company forget a pending intent."""

    INTENT: ClassVar[dict[str, object]] = {
        "customer_id": "1",
        "service_id": 5,
        "kind": "reveal",
        "attempt": "a" * 22,
        "armed_at": None,
    }

    @patch("apps.users.views._get_user_customer_memberships")
    @patch("apps.users.views.api_client.post")
    def test_switching_company_forgets_it(self, post: MagicMock, memberships: MagicMock) -> None:
        from apps.users.views import switch_customer_view  # noqa: PLC0415
        from tests.users.test_customer_switch_invalidation import _authenticated_request  # noqa: PLC0415

        post.return_value = {"success": True, "data": {"has_access": True, "customer_name": "B", "role": "owner"}}
        memberships.return_value = [{"customer_id": "2", "customer_name": "B", "role": "owner"}]
        request: Any = _authenticated_request("POST", "/auth/switch-customer/", post_data={"customer_id": "2"})
        request.session[step_up_intents.SESSION_KEY] = dict(self.INTENT)
        switch_customer_view(request)
        self.assertNotIn(step_up_intents.SESSION_KEY, request.session)

    @patch("apps.users.views.CompanyCreationForm")
    @patch("apps.users.views.api_client.post")
    def test_creating_a_company_forgets_it(self, post: MagicMock, form_class: MagicMock) -> None:
        from apps.users.views import create_company_view  # noqa: PLC0415
        from tests.users.test_customer_switch_invalidation import _authenticated_request  # noqa: PLC0415

        form = form_class.return_value
        form.is_valid.return_value = True
        form.cleaned_data = {
            "company_name": "New SRL",
            "vat_number": "",
            "trade_registry_number": "",
            "industry": "",
            "street_address": "Str. Test 1",
            "city": "Bucharest",
            "state": "",
            "postal_code": "012345",
            "country": "România",
            "primary_email": "owner@new.ro",
            "primary_phone": "+40712345678",
            "website": "",
        }
        post.return_value = {"success": True, "customer_id": 99}
        request: Any = _authenticated_request("POST", "/auth/company/create/", post_data={})
        request.session[step_up_intents.SESSION_KEY] = dict(self.INTENT)
        create_company_view(request)
        self.assertNotIn(step_up_intents.SESSION_KEY, request.session)
