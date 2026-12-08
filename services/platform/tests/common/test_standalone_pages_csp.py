"""Standalone HTML pages built in Python stay styled under the CSP (#206).

The maintenance and second-factor 503 pages and the unsubscribe responses are hand-built HTML (they
must not depend on templates or the database). They were styled with style attributes, which
`style-src-attr 'none'` refuses. They now carry one style element with the request's nonce.
"""

from __future__ import annotations

import re
import uuid
from unittest.mock import patch

from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings

from apps.common.middleware import StoreUnavailableMiddleware
from apps.settings.services import SettingsService
from apps.users.mfa import MFAStoreUnavailable
from tests.common.test_maintenance_gate import middleware_with_gate

_STYLE_NONCE_RE = re.compile(r'<style nonce="([^"]+)">')


def assert_nonced_style_only(test: SimpleTestCase, html: str, nonce: str) -> None:
    test.assertNotIn("style=", html)
    test.assertEqual(_STYLE_NONCE_RE.findall(html), [nonce])


def _header_nonce(response: HttpResponse) -> str:
    match = re.search(r"'nonce-([^']+)'", response["Content-Security-Policy"])
    assert match is not None, response["Content-Security-Policy"]
    return match.group(1)


@override_settings(MIDDLEWARE=middleware_with_gate())
class MaintenancePageTests(TestCase):
    def test_maintenance_page_uses_the_request_nonce(self) -> None:
        SettingsService.update_setting("system.maintenance_mode", True)

        response = self.client.get("/app/")

        self.assertEqual(response.status_code, 503)
        assert_nonced_style_only(self, response.content.decode(), _header_nonce(response))


class StoreUnavailablePageTests(SimpleTestCase):
    def test_second_factor_unavailable_page_uses_the_request_nonce(self) -> None:
        request = RequestFactory().get("/auth/mfa/verify/")
        request.csp_nonce = "n0nce-value"

        response = StoreUnavailableMiddleware(lambda _r: HttpResponse()).process_exception(
            request, MFAStoreUnavailable()
        )

        assert response is not None
        self.assertEqual(response.status_code, 503)
        assert_nonced_style_only(self, response.content.decode(), "n0nce-value")


class UnsubscribePageTests(TestCase):
    def test_both_unsubscribe_answers_use_the_request_nonce(self) -> None:
        for succeeded in (True, False):
            with (
                self.subTest(succeeded=succeeded),
                patch(
                    "apps.notifications.webhooks.EmailPreferenceService.process_unsubscribe", return_value=succeeded
                ),
            ):
                response = self.client.get(f"/notifications/unsubscribe/{uuid.uuid4()}/")
                self.assertEqual(response.status_code, 200 if succeeded else 400)
                html = response.content.decode()
                self.assertNotIn("style=", html)
                self.assertEqual(_STYLE_NONCE_RE.findall(html), [_header_nonce(response)])
