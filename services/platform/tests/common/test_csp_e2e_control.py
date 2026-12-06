"""The Platform's CSP positive control is reachable only in the E2E stack (#206).

Mirrors the portal's tests/ui/test_csp_e2e_control.py: the route exists only in config.e2e_urls,
the view 404s unless E2E_TEST_ROUTES_ENABLED, and only the E2E settings turn that flag on.
"""

from __future__ import annotations

from django.conf import settings
from django.http import Http404
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.urls import Resolver404, resolve

from apps.common.e2e_views import csp_violation_positive_control

CONTROL_PATH = "/__e2e__/csp-violation/"


class PlatformCSPPositiveControlSafetyTests(SimpleTestCase):
    def test_route_is_absent_from_the_standard_urlconf(self) -> None:
        with self.assertRaises(Resolver404):
            resolve(CONTROL_PATH, urlconf="config.urls")

    def test_route_is_present_in_the_e2e_urlconf(self) -> None:
        match = resolve(CONTROL_PATH, urlconf="config.e2e_urls")
        self.assertEqual(match.view_name, "e2e_csp_violation_positive_control")

    def test_flag_is_off_outside_the_e2e_settings(self) -> None:
        self.assertFalse(settings.E2E_TEST_ROUTES_ENABLED)

    @override_settings(E2E_TEST_ROUTES_ENABLED=False)
    def test_view_fails_closed_when_the_flag_is_off(self) -> None:
        with self.assertRaises(Http404):
            csp_violation_positive_control(RequestFactory().get(CONTROL_PATH))

    def test_template_plants_each_violation_and_one_nonced_style(self) -> None:
        html = render_to_string("e2e/csp_violation_positive_control.html", {"csp_nonce": "n0"})
        self.assertIn('onclick="window.__cspPositiveControlExecuted = true"', html)
        self.assertIn('style="color: rgb(255, 0, 0)"', html)
        self.assertIn("<style>#csp-unnonced-style-control", html)
        self.assertIn('<style nonce="n0">#csp-nonced-style-control', html)
