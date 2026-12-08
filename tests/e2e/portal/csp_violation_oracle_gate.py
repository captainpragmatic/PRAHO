"""Hard-failing positive control for the browser CSP violation oracle.

This configuration-specific module is selected explicitly by
``make test-e2e-csp``. Its filename intentionally does not match the default
pytest discovery patterns used by the current-profile portal E2E suite.

Each service renders the same control page (#206): an inline event handler,
a style attribute and an un-nonced <style>, each of which the enforced policy
must block and report, plus a <style> carrying the request nonce, which must
apply. A policy that let any of them through, or that blocked the nonced one,
fails here.
"""

import os
from collections.abc import Callable

from playwright.sync_api import Page

from scripts.e2e_stack import platform_policy_problem, strict_profile_problem
from tests.e2e.helpers import BASE_URL
from tests.e2e.helpers.constants import PLATFORM_BASE_URL
from tests.e2e.helpers.csp import (
    install_csp_violation_capture,
    read_csp_violations,
)

CONTROL_PATH = "/__e2e__/csp-violation/"
STRICT_CSP_PROFILES = frozenset({"phase2-target", "phase3-target"})
VIOLATION_FIELDS = {
    "blockedURI",
    "violatedDirective",
    "disposition",
    "sourceFile",
    "lineNumber",
}
# What the page plants: the two style violations, reported while the page parses, then the
# inline handler, reported when the button is clicked.
EXPECTED_DIRECTIVES = ["style-src-elem", "style-src-attr", "script-src-attr"]
RED = "rgb(255, 0, 0)"
GREEN = "rgb(0, 128, 0)"


def _expected_profile() -> str:
    expected_profile = os.environ.get("EXPECTED_CSP_PROFILE")
    assert expected_profile in STRICT_CSP_PROFILES, (
        "EXPECTED_CSP_PROFILE must be phase2-target or phase3-target. "
        "Run this gate through `make test-e2e-csp CSP_PROFILE=<profile>`."
    )
    return expected_profile


def _color(page: Page, element_id: str) -> str:
    return str(page.evaluate(f"() => getComputedStyle(document.getElementById('{element_id}')).color"))


def _assert_control_page_blocks_and_reports(
    page: Page, url: str, policy_problem: Callable[[str], str | None]
) -> None:
    install_csp_violation_capture(page)

    response = page.goto(url, wait_until="load")
    assert response is not None, f"Navigation to {url!r} produced no document response."
    assert response.status == 200, f"Positive-control endpoint returned HTTP {response.status}."

    headers = response.headers
    assert "content-security-policy" in headers, f"{url} has no enforced Content-Security-Policy header."
    assert "content-security-policy-report-only" not in headers, (
        f"{url} serves CSP in Report-Only mode; the gate requires CSP_REPORT_ONLY=false."
    )
    problem = policy_problem(headers["content-security-policy"])
    assert problem is None, f"{url} is not serving the strict policy. {problem}"

    # The nonced style applied; the forbidden ones did not.
    assert _color(page, "csp-nonced-style-control") == GREEN
    assert _color(page, "csp-unnonced-style-control") != RED
    assert _color(page, "csp-style-attr-control") != RED

    page.locator("#csp-positive-control").click()
    page.wait_for_function(f"() => window.__prahoCspViolations.length >= {len(EXPECTED_DIRECTIVES)}")

    violations = read_csp_violations(page)
    assert sorted(v["violatedDirective"] for v in violations) == sorted(EXPECTED_DIRECTIVES), (
        f"Expected exactly the planted violations {EXPECTED_DIRECTIVES!r}; got {violations!r}"
    )
    for violation in violations:
        assert set(violation) == VIOLATION_FIELDS, f"Violation payload has the wrong shape: {violation!r}"
        assert violation["blockedURI"] == "inline"
        assert violation["disposition"] == "enforce"
        assert violation["sourceFile"] == page.url
        assert type(violation["lineNumber"]) is int
        assert violation["lineNumber"] > 0

    assert page.evaluate("() => window.__cspPositiveControlExecuted === true") is False, (
        "The deliberately forbidden inline handler executed."
    )


def test_enforced_strict_csp_emits_real_browser_violation(
    page: Page,
) -> None:
    expected_profile = _expected_profile()
    # One definition shared with `scripts/e2e_stack.py csp-check`, so the pre-run
    # check can never accept a policy this gate rejects.
    _assert_control_page_blocks_and_reports(
        page,
        f"{BASE_URL}{CONTROL_PATH}",
        lambda csp: strict_profile_problem(csp, expected_profile),
    )


def test_platform_enforces_the_strict_policy_in_the_browser(page: Page) -> None:
    _expected_profile()
    _assert_control_page_blocks_and_reports(page, f"{PLATFORM_BASE_URL}{CONTROL_PATH}", platform_policy_problem)
