"""Platform CSP script-src contract.

#284 fully hardened the platform script CSP. script-src is nonce-based +
script-src-attr 'none' with NEITHER 'unsafe-inline' NOR 'unsafe-eval':
  - 'unsafe-inline' removed: every inline on*= handler is a delegated data-action
    (freeze guardrail at 0) and every fragment script is relocated/nonce'd.
  - 'unsafe-eval' removed: the platform runs the @alpinejs/csp build (directive
    expressions are parsed, not new Function()) and htmx allowEval=false, with every
    hx-on migrated. (Historically 'unsafe-eval' was load-bearing for standard Alpine —
    the CSP-build migration is what let it go.)
A request with no nonce (nonce middleware disabled) fails closed (#206): it gets
neither 'unsafe-inline' nor 'unsafe-eval', so inline scripts are refused.
"""
from unittest.mock import patch

from django.http import HttpRequest, HttpResponse
from django.test import SimpleTestCase, override_settings

from apps.common.localisation import LocalisationDefaults
from apps.common.middleware import CSPNonceMiddleware, SecurityHeadersMiddleware


def _served_csp(nonce: str = "testnonce1234567890") -> str:
    mw = SecurityHeadersMiddleware(lambda r: HttpResponse("ok"))
    request = HttpRequest()
    request.method = "GET"
    request.path = "/"
    if nonce:
        # Mirror CSPNonceMiddleware, which runs before SecurityHeadersMiddleware in prod.
        request.csp_nonce = nonce
    response = mw(request)
    return response.get("Content-Security-Policy", "")


def _script_src(csp: str) -> str:
    for directive in csp.split(";"):
        if directive.strip().startswith("script-src "):
            return directive.strip()
    return ""


class CSPScriptSrcContractTests(SimpleTestCase):
    """script-src is nonce-only — no 'unsafe-inline', no 'unsafe-eval' (#284)."""

    def test_csp_has_no_unsafe_eval(self) -> None:
        """#284: the platform runs the @alpinejs/csp build and htmx allowEval=false, so
        'unsafe-eval' is gone (a regression that re-adds it would relax the whole policy)."""
        self.assertNotIn("'unsafe-eval'", _served_csp())

    def test_script_src_is_nonce_based_without_unsafe_inline_or_eval(self) -> None:
        """#284 fully landed: script-src is nonce-only + script-src-attr 'none', with
        neither 'unsafe-inline' nor 'unsafe-eval'."""
        csp = _served_csp()
        script_src = _script_src(csp)
        self.assertIn("'nonce-testnonce1234567890'", script_src)
        self.assertNotIn("'unsafe-inline'", script_src)
        self.assertNotIn("'unsafe-eval'", script_src)
        self.assertIn("script-src-attr 'none'", csp)

    def test_missing_nonce_fails_closed(self) -> None:
        """#206: no request nonce (nonce middleware disabled) once served script
        'unsafe-inline'. It now serves no inline allowance at all: inline scripts are
        refused rather than every injected one allowed."""
        csp = _served_csp(nonce="")
        self.assertEqual(_script_src(csp), "script-src 'self'")
        self.assertIn("script-src-attr 'none'", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertNotIn("'nonce-", csp)

    def test_style_src_is_nonce_based_and_style_attributes_are_refused(self) -> None:
        """#206: no 'unsafe-inline' anywhere. Inline <style> needs the request nonce, and
        style="" attributes are refused outright (CSSOM writes are not governed)."""
        csp = _served_csp()
        directives = [part.strip() for part in csp.split(";")]
        self.assertIn("style-src 'self' 'nonce-testnonce1234567890'", directives)
        self.assertIn("style-src-attr 'none'", directives)
        self.assertNotIn("'unsafe-inline'", csp)

    def test_missing_nonce_refuses_inline_styles_too(self) -> None:
        directives = [part.strip() for part in _served_csp(nonce="").split(";")]
        self.assertIn("style-src 'self'", directives)
        self.assertIn("style-src-attr 'none'", directives)

    def test_csp_still_contains_self(self) -> None:
        """Sanity check: CSP should still have 'self' directive."""
        self.assertIn("'self'", _served_csp())

    def test_csp_keeps_hardened_directives(self) -> None:
        """The already-strict directives stay strict."""
        csp = _served_csp()
        self.assertIn("object-src 'none'", csp)
        self.assertNotIn("unpkg.com", csp)
        self.assertNotIn("cdn.tailwindcss.com", csp)

    def test_csp_drops_unused_google_fonts(self) -> None:
        """base.html loads only self-hosted assets — the Google Fonts allowlist was dead (#284)."""
        csp = _served_csp()
        self.assertNotIn("fonts.googleapis.com", csp)
        self.assertNotIn("fonts.gstatic.com", csp)


class CSPCandidateReportOnlyTests(SimpleTestCase):
    """#206 staging aid: with CSP_CANDIDATE_REPORT_ONLY (development and E2E only), the enforced policy
    keeps the old style allowance and the strict candidate is sent Report-Only beside it, so a browser
    run lists every inline style the candidate would refuse without breaking the page."""

    def _headers(self) -> dict[str, str]:
        mw = SecurityHeadersMiddleware(lambda r: HttpResponse("ok"))
        request = HttpRequest()
        request.method = "GET"
        request.path = "/"
        request.csp_nonce = "testnonce1234567890"
        response = mw(request)
        return {name: response.get(name, "") for name in ("Content-Security-Policy", "Content-Security-Policy-Report-Only")}

    @override_settings(CSP_CANDIDATE_REPORT_ONLY=True, DEBUG=True)
    def test_candidate_is_reported_beside_the_enforced_policy(self) -> None:
        headers = self._headers()
        self.assertEqual(headers["Content-Security-Policy-Report-Only"], _served_csp_strict())
        self.assertIn("style-src 'self' 'unsafe-inline';", headers["Content-Security-Policy"])
        self.assertNotIn("style-src-attr", headers["Content-Security-Policy"])
        # Scripts stay enforced strictly; only the style allowance is relaxed.
        self.assertIn("script-src 'self' 'nonce-testnonce1234567890'; script-src-attr 'none'", headers["Content-Security-Policy"])

    @override_settings(CSP_CANDIDATE_REPORT_ONLY=True, DEBUG=False)
    def test_candidate_switch_is_ignored_outside_debug(self) -> None:
        headers = self._headers()
        self.assertEqual(headers["Content-Security-Policy-Report-Only"], "")
        self.assertEqual(headers["Content-Security-Policy"], _served_csp_strict())


def _served_csp_strict() -> str:
    with override_settings(CSP_CANDIDATE_REPORT_ONLY=False):
        return _served_csp()


class CSPMiddlewareActiveInTestsTests(SimpleTestCase):
    """The CSP/nonce middleware must be exercised in the test settings so CI can
    catch a missing header or nonce — the guarantee is only real if it runs (#284)."""

    def test_response_carries_csp_header(self) -> None:
        # Keep this CSP-only test independent of runtime settings storage.
        with patch("apps.common.localisation_services.get_localisation_defaults", return_value=LocalisationDefaults()):
            response = self.client.get("/")
        self.assertIn("Content-Security-Policy", response)

    def test_request_receives_a_nonce(self) -> None:
        # CSPNonceMiddleware stamps request.csp_nonce; without it in MIDDLEWARE, templates
        # render nonce="" and the nonce contract is untested.
        request = HttpRequest()
        CSPNonceMiddleware(lambda r: HttpResponse("ok"))(request)
        self.assertTrue(getattr(request, "csp_nonce", ""))
