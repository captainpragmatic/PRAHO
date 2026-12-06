"""Unit tests for server-selected portal CSP policy profiles (#104 [M7], UNIT 0.1).

The CSP-hardening rollout selects a policy PROFILE (content) and a DISPOSITION
(enforced vs Report-Only) purely from server settings — never from request data.
The enforced default is now ``phase3-target`` (nonce-based, no 'unsafe-inline',
no 'unsafe-eval', ``script-src-attr 'none'``); ``current`` remains the byte-exact
legacy policy, served only when named explicitly. An unknown profile or a missing
request nonce fails closed (#206): it never falls back to ``current``.
"""

from __future__ import annotations

from django.conf import settings
from django.core.checks import Tags, run_checks
from django.core.checks import Warning as CheckWarning
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory, SimpleTestCase, override_settings

from apps.common.middleware import (
    CSPNonceMiddleware,
    SecurityHeadersMiddleware,
    _log_unknown_csp_profile,
)

CURRENT_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' "
    "https://js.stripe.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: https:; "
    "font-src 'self'; "
    "connect-src 'self' https://api.stripe.com; "
    "frame-src 'self' https://js.stripe.com https://*.stripe.com; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "base-uri 'self'; "
    "object-src 'none'; "
    "media-src 'self'"
)


def _noop_view(_request: HttpRequest) -> HttpResponse:
    return HttpResponse("ok")


class CSPPolicyProfileTests(SimpleTestCase):
    """CSP content and disposition are controlled only by Django settings."""

    def setUp(self) -> None:
        self.factory = RequestFactory()

    def _request_with_nonce(
        self,
        path: str = "/",
        **request_meta: str,
    ) -> tuple[HttpRequest, HttpResponse]:
        request = self.factory.get(path, **request_meta)
        middleware = CSPNonceMiddleware(
            SecurityHeadersMiddleware(_noop_view)
        )
        response = middleware(request)
        return request, response

    def _directive(self, csp: str, name: str) -> str:
        matching = [
            part
            for part in csp.split("; ")
            if part == name or part.startswith(f"{name} ")
        ]
        self.assertEqual(
            len(matching),
            1,
            f"Expected exactly one {name!r} directive, got {matching!r}",
        )
        return matching[0]

    @override_settings(
        CSP_PROFILE="current",
        CSP_REPORT_ONLY=False,
    )
    def test_current_profile_emits_byte_exact_policy(self) -> None:
        _request, response = self._request_with_nonce()

        self.assertEqual(
            response["Content-Security-Policy"],
            CURRENT_CSP,
        )
        self.assertNotIn(
            "Content-Security-Policy-Report-Only",
            response,
        )

    def test_settings_default_profile_is_phase3_target_enforced(self) -> None:
        """GUARD: the SHIPPED default must be the enforced phase3-target policy
        (UNIT 3d — no 'unsafe-inline' AND no 'unsafe-eval'). Two layers, because
        each alone has a hole:

        (1) ``DEFAULT_CSP_PROFILE`` is a SOURCE constant, so this assertion is
            env-independent — a revert of the default to ``current`` or
            ``phase2-target`` fails here even when ``CSP_PROFILE`` is exported
            in CI/shell. (Asserting the effective ``settings.CSP_PROFILE`` alone
            would be masked by such an override.)
        (2) That default profile must actually PRODUCE the enforced phase3
            header: nonce present, no 'unsafe-inline', no 'unsafe-eval',
            ``script-src-attr 'none'``, enforced disposition. Keyed off the
            constant so a revert trips this arm too."""
        self.assertEqual(
            settings.DEFAULT_CSP_PROFILE,
            "phase3-target",
            "The shipped CSP default was reverted away from phase3-target.",
        )

        with override_settings(
            CSP_PROFILE=settings.DEFAULT_CSP_PROFILE,
            CSP_REPORT_ONLY=False,
        ):
            request, response = self._request_with_nonce()

            self.assertIn(
                "Content-Security-Policy",
                response,
                "Default disposition must be enforced, not Report-Only.",
            )
            self.assertNotIn("Content-Security-Policy-Report-Only", response)

            csp = response["Content-Security-Policy"]
            script_src = self._directive(csp, "script-src")
            self.assertNotIn("'unsafe-inline'", script_src)
            self.assertNotIn("'unsafe-eval'", script_src)
            self.assertIn(f"'nonce-{request.csp_nonce}'", script_src)
            self.assertIn("script-src-attr 'none'", csp.split("; "))

    @override_settings(
        CSP_PROFILE="phase2-target",
        CSP_REPORT_ONLY=False,
    )
    def test_phase2_target_uses_nonce_and_keeps_unsafe_eval(self) -> None:
        request, response = self._request_with_nonce()
        csp = response["Content-Security-Policy"]
        script_src = self._directive(csp, "script-src")

        self.assertNotIn("'unsafe-inline'", script_src)
        self.assertIn(f"'nonce-{request.csp_nonce}'", script_src)
        self.assertIn("'unsafe-eval'", script_src)
        self.assertIn(
            "script-src-attr 'none'",
            csp.split("; "),
        )

    @override_settings(
        CSP_PROFILE="phase3-target",
        CSP_REPORT_ONLY=False,
    )
    def test_phase3_target_uses_nonce_without_unsafe_sources(self) -> None:
        request, response = self._request_with_nonce()
        csp = response["Content-Security-Policy"]
        script_src = self._directive(csp, "script-src")

        self.assertNotIn("'unsafe-inline'", script_src)
        self.assertNotIn("'unsafe-eval'", script_src)
        self.assertIn(f"'nonce-{request.csp_nonce}'", script_src)
        self.assertIn(
            "script-src-attr 'none'",
            csp.split("; "),
        )

    @override_settings(
        CSP_PROFILE="current",
        CSP_REPORT_ONLY=True,
    )
    def test_report_only_emits_no_enforced_csp_header(self) -> None:
        _request, response = self._request_with_nonce()

        self.assertNotIn("Content-Security-Policy", response)
        self.assertEqual(
            response["Content-Security-Policy-Report-Only"],
            CURRENT_CSP,
        )

    @override_settings(
        CSP_PROFILE="phase2-target",
        CSP_REPORT_ONLY=False,
    )
    def test_request_data_cannot_override_server_selected_profile(
        self,
    ) -> None:
        request, response = self._request_with_nonce(
            "/?csp_profile=phase3-target",
            HTTP_X_CSP_PROFILE="phase3-target",
        )
        csp = response["Content-Security-Policy"]
        script_src = self._directive(csp, "script-src")

        # phase2-target retains unsafe-eval; phase3-target would remove it.
        self.assertIn("'unsafe-eval'", script_src)
        self.assertNotIn("'unsafe-inline'", script_src)
        self.assertIn(f"'nonce-{request.csp_nonce}'", script_src)
        self.assertIn(
            "script-src-attr 'none'",
            csp.split("; "),
        )

    @override_settings(
        CSP_PROFILE="phase3-target",
        CSP_REPORT_ONLY=False,
    )
    def test_target_profile_without_nonce_fails_closed(
        self,
    ) -> None:
        """#206: a missing nonce once served ``current`` ('unsafe-inline'
        'unsafe-eval'). It now serves the profile with no inline allowance at
        all, so inline scripts are refused rather than all allowed."""
        request = self.factory.get("/")
        response = SecurityHeadersMiddleware(_noop_view)(request)

        csp = response["Content-Security-Policy"]
        self.assertNotIn("Content-Security-Policy-Report-Only", response)
        self.assertEqual(
            self._directive(csp, "script-src"),
            "script-src 'self' https://js.stripe.com",
        )
        self.assertIn("script-src-attr 'none'", csp.split("; "))
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertNotIn("'nonce-", csp)

    @override_settings(
        CSP_PROFILE="unknown-profile",
        CSP_REPORT_ONLY=False,
    )
    def test_unknown_profile_serves_phase3_target_and_logs(self) -> None:
        """#206: a mistyped profile once served ``current``. It now serves the
        shipped phase3-target policy and says so in the log."""
        _log_unknown_csp_profile.cache_clear()
        with self.assertLogs("apps.common.middleware", level="ERROR") as logs:
            request, response = self._request_with_nonce()

        csp = response["Content-Security-Policy"]
        self.assertEqual(
            self._directive(csp, "script-src"),
            f"script-src 'self' 'nonce-{request.csp_nonce}' https://js.stripe.com",
        )
        self.assertIn("script-src-attr 'none'", csp.split("; "))
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertTrue(
            any("unknown-profile" in line and "🔥" in line for line in logs.output),
            logs.output,
        )

    def test_strict_profiles_refuse_inline_styles(self) -> None:
        """#206: both hardened profiles carry the request nonce in style-src and refuse
        style attributes; 'unsafe-inline' appears nowhere in them (only the explicit
        legacy ``current`` profile keeps it)."""
        for profile in ("phase2-target", "phase3-target"):
            with self.subTest(profile=profile), override_settings(CSP_PROFILE=profile, CSP_REPORT_ONLY=False):
                request, response = self._request_with_nonce()
                csp = response["Content-Security-Policy"]
                self.assertEqual(self._directive(csp, "style-src"), f"style-src 'self' 'nonce-{request.csp_nonce}'")
                self.assertEqual(self._directive(csp, "style-src-attr"), "style-src-attr 'none'")
                self.assertNotIn("'unsafe-inline'", csp)

    def test_strict_profiles_name_their_image_hosts(self) -> None:
        """#206: no `https:` wildcard. An injected <img> could otherwise beacon to any host."""
        for profile in ("phase2-target", "phase3-target"):
            with self.subTest(profile=profile), override_settings(CSP_PROFILE=profile, CSP_REPORT_ONLY=False):
                _request, response = self._request_with_nonce()
                csp = response["Content-Security-Policy"]
                self.assertEqual(self._directive(csp, "img-src"), "img-src 'self' data: https://*.stripe.com")

    @override_settings(CSP_PROFILE="phase3-target", CSP_REPORT_ONLY=False)
    def test_missing_nonce_refuses_inline_styles_too(self) -> None:
        response = SecurityHeadersMiddleware(_noop_view)(self.factory.get("/"))
        csp = response["Content-Security-Policy"]
        self.assertEqual(self._directive(csp, "style-src"), "style-src 'self'")
        self.assertEqual(self._directive(csp, "style-src-attr"), "style-src-attr 'none'")
        self.assertNotIn("'unsafe-inline'", csp)

    @override_settings(CSP_PROFILE="phase3-target", CSP_REPORT_ONLY=False, DEBUG=True)
    def test_candidate_report_only_sends_the_strict_policy_beside_the_old_style_allowance(self) -> None:
        """#206 staging aid (development and E2E only): the strict candidate goes Report-Only, the
        enforced policy keeps the old style allowance, scripts stay strict in both."""
        with override_settings(CSP_CANDIDATE_REPORT_ONLY=False):
            request, strict_response = self._request_with_nonce()
        strict = strict_response["Content-Security-Policy"].replace(request.csp_nonce, "NONCE")
        with override_settings(CSP_CANDIDATE_REPORT_ONLY=True):
            request, response = self._request_with_nonce()
        candidate = response["Content-Security-Policy-Report-Only"].replace(request.csp_nonce, "NONCE")
        enforced = response["Content-Security-Policy"]

        self.assertEqual(candidate, strict)
        self.assertEqual(self._directive(enforced, "style-src"), "style-src 'self' 'unsafe-inline'")
        self.assertNotIn("style-src-attr", enforced)
        self.assertEqual(
            self._directive(enforced, "script-src"),
            f"script-src 'self' 'nonce-{request.csp_nonce}' https://js.stripe.com",
        )

    @override_settings(CSP_PROFILE="phase3-target", CSP_REPORT_ONLY=False, DEBUG=False, CSP_CANDIDATE_REPORT_ONLY=True)
    def test_candidate_switch_is_ignored_outside_debug(self) -> None:
        request, response = self._request_with_nonce()
        self.assertNotIn("Content-Security-Policy-Report-Only", response)
        self.assertEqual(
            self._directive(response["Content-Security-Policy"], "style-src"),
            f"style-src 'self' 'nonce-{request.csp_nonce}'",
        )

    def test_nonce_middleware_precedes_security_headers_middleware(self) -> None:
        """The fail-safe (no nonce -> emit 'current') means the qualification
        gate would SILENTLY degrade to the current policy if CSPNonceMiddleware
        stopped running before SecurityHeadersMiddleware. Pin the ordering so a
        future MIDDLEWARE reorder fails loudly here instead of yielding a
        false-green gate."""
        middleware = settings.MIDDLEWARE
        nonce = "apps.common.middleware.CSPNonceMiddleware"
        headers = "apps.common.middleware.SecurityHeadersMiddleware"

        self.assertIn(nonce, middleware)
        self.assertIn(headers, middleware)
        self.assertLess(
            middleware.index(nonce),
            middleware.index(headers),
            "CSPNonceMiddleware must run before SecurityHeadersMiddleware so "
            "request.csp_nonce is set when a target CSP profile is selected.",
        )


class CSPDeployCheckTests(SimpleTestCase):
    """The deploy check (run before every Portal start) names a policy that does not protect."""

    def _csp_issues(self) -> list[CheckWarning]:
        issues = run_checks(tags=[Tags.security], include_deployment_checks=True)
        return [issue for issue in issues if issue.id in {"portal.W002", "portal.W003"}]

    @override_settings(DEBUG=False, CSP_PROFILE="phase3-target", CSP_REPORT_ONLY=True)
    def test_report_only_outside_debug_warns(self) -> None:
        issues = self._csp_issues()
        self.assertEqual(len(issues), 1, issues)
        self.assertIsInstance(issues[0], CheckWarning)
        self.assertEqual(issues[0].id, "portal.W002")
        self.assertIn("CSP_REPORT_ONLY", issues[0].msg)

    @override_settings(DEBUG=False, CSP_PROFILE="phase3-tagret", CSP_REPORT_ONLY=False)
    def test_unknown_profile_outside_debug_warns(self) -> None:
        issues = self._csp_issues()
        self.assertEqual(len(issues), 1, issues)
        self.assertEqual(issues[0].id, "portal.W003")
        self.assertIn("phase3-tagret", issues[0].msg)

    @override_settings(DEBUG=False, CSP_PROFILE="phase3-target", CSP_REPORT_ONLY=False)
    def test_enforced_known_profile_is_quiet(self) -> None:
        self.assertEqual(self._csp_issues(), [])
