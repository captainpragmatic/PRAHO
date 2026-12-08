"""CSP nonce plumbing: every inline <script>/<style> carries the request nonce.

Since #284 (scripts) and #206 (styles) the header is nonce-only, so a missing or
empty nonce attribute means the element does not run or apply. These tests lock in
that rendered nonces are real, unique per request, and the ones the header names.

NOTE: these tests prepend CSPNonceMiddleware and SecurityHeadersMiddleware
(production order: nonce before headers) so they exercise the real stack even if
config/settings/test.py's trimmed MIDDLEWARE list changes.
"""

from __future__ import annotations

from django.test import TestCase, modify_settings

LOGIN_URL = "/auth/login/"

PRODUCTION_CSP_MIDDLEWARE = modify_settings(
    MIDDLEWARE={
        "prepend": [
            "apps.common.middleware.CSPNonceMiddleware",
            "apps.common.middleware.SecurityHeadersMiddleware",
        ],
    }
)


@PRODUCTION_CSP_MIDDLEWARE
class CSPNonceRenderingTests(TestCase):
    """Rendered pages must carry a non-empty per-request nonce on inline tags."""

    def test_login_page_inline_script_carries_request_nonce(self) -> None:
        response = self.client.get(LOGIN_URL)
        self.assertEqual(response.status_code, 200)
        nonce = getattr(response.wsgi_request, "csp_nonce", "")
        self.assertTrue(nonce, "CSPNonceMiddleware must set a non-empty request.csp_nonce")
        self.assertIn(f'<script nonce="{nonce}">', response.content.decode())

    def test_login_page_inline_style_carries_request_nonce(self) -> None:
        response = self.client.get(LOGIN_URL)
        self.assertEqual(response.status_code, 200)
        nonce = response.wsgi_request.csp_nonce
        self.assertIn(f'<style nonce="{nonce}">', response.content.decode())

    def test_no_empty_nonce_attributes_render(self) -> None:
        response = self.client.get(LOGIN_URL)
        self.assertNotIn('nonce=""', response.content.decode())

    def test_nonce_is_unique_per_request(self) -> None:
        first = self.client.get(LOGIN_URL).wsgi_request.csp_nonce
        second = self.client.get(LOGIN_URL).wsgi_request.csp_nonce
        self.assertNotEqual(first, second)


@PRODUCTION_CSP_MIDDLEWARE
class CSPHeaderEnforcementTests(TestCase):
    """#284 fully landed: with a per-request nonce, script-src is nonce-ONLY (no
    'unsafe-inline', no 'unsafe-eval') + script-src-attr 'none'; the platform runs the
    @alpinejs/csp build. #206 did the same for styles: style-src is nonce-only and
    style-src-attr 'none' refuses style attributes.
    """

    def test_script_src_is_nonce_only_no_unsafe(self) -> None:
        response = self.client.get(LOGIN_URL)
        csp = response.get("Content-Security-Policy", "")
        nonce = response.wsgi_request.csp_nonce
        self.assertIn(f"script-src 'self' 'nonce-{nonce}';", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertIn("script-src-attr 'none'", csp)
        # #206: style-src carries the same nonce and style attributes are refused.
        self.assertIn(f"style-src 'self' 'nonce-{nonce}';", csp)
        self.assertIn("style-src-attr 'none'", csp)
        self.assertNotIn("'unsafe-inline'", csp)

    def test_header_carries_a_nonce_source(self) -> None:
        response = self.client.get(LOGIN_URL)
        csp = response.get("Content-Security-Policy", "")
        self.assertIn(f"'nonce-{response.wsgi_request.csp_nonce}'", csp)
