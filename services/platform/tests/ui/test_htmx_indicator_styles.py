"""htmx must not inject its indicator <style> (#206).

htmx 2 appends an un-nonced `<style>` with its indicator rules to <head> on load unless
`htmx.config.includeIndicatorStyles` is false. Under `style-src 'self' 'nonce-…'` that element is
blocked (a CSP violation on every page) and the rules are lost, so the base templates turn the
injection off and the same rules ship, unlayered, in the built Tailwind bundle of both services.
"""

from __future__ import annotations

import re
from pathlib import Path

from django.test import SimpleTestCase

_REPO_ROOT = Path(__file__).resolve().parents[4]
_BASE_TEMPLATES = (
    _REPO_ROOT / "services/platform/templates/base.html",
    _REPO_ROOT / "services/portal/templates/base.html",
)
_BUNDLES = (
    _REPO_ROOT / "services/platform/static/css/tailwind.min.css",
    _REPO_ROOT / "services/portal/static/css/tailwind.min.css",
)
_CONFIG_RE = re.compile(r"htmx\.config\.includeIndicatorStyles\s*=\s*false")
_SETTLE_RE = re.compile(r"htmx\.config\.attributesToSettle\s*=\s*\[([^\]]*)\]")


def _top_level_rules(css: str) -> list[tuple[str, str]]:
    """(selector, declarations) of every rule outside any at-rule, i.e. unlayered and unconditional."""
    rules: list[tuple[str, str]] = []
    depth = 0
    start = 0
    selector = ""
    for index, char in enumerate(css):
        if char == "{":
            if depth == 0:
                selector = css[start:index].strip()
                start = index + 1
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                if not selector.startswith("@"):
                    rules.append((selector, css[start:index]))
                start = index + 1
    return rules


def _declarations(rules: list[tuple[str, str]], selector: str) -> str:
    """The declarations of every rule whose selector list includes `selector`."""
    return ";".join(body for selectors, body in rules if selector in {s.strip() for s in selectors.split(",")})


class HtmxIndicatorStyleTests(SimpleTestCase):
    def test_both_base_templates_turn_off_the_injected_style(self) -> None:
        for template in _BASE_TEMPLATES:
            with self.subTest(service=template.parts[-3]):
                self.assertTrue(
                    _CONFIG_RE.search(template.read_text(encoding="utf-8")),
                    f"{template} must set htmx.config.includeIndicatorStyles = false",
                )

    def test_both_bundles_carry_the_indicator_rules_unlayered(self) -> None:
        for bundle in _BUNDLES:
            # Only top-level rules count: the injected style was unlayered, so its replacement must be
            # too, or a utility in a cascade layer would outrank it.
            rules = _top_level_rules(bundle.read_text(encoding="utf-8"))
            with self.subTest(service=bundle.parts[-4]):
                self.assertGreater(len(rules), 5, "found almost no top-level rules; the parser is wrong")
                hidden = _declarations(rules, ".htmx-indicator")
                self.assertIn("opacity:0", hidden)
                self.assertIn("visibility:hidden", hidden)
                for shown_selector in (".htmx-request .htmx-indicator", ".htmx-request.htmx-indicator"):
                    shown = _declarations(rules, shown_selector)
                    self.assertIn("opacity:1", shown, shown_selector)
                    self.assertIn("visibility:visible", shown, shown_selector)
                    self.assertIn("transition:opacity", shown, shown_selector)

    def test_both_base_templates_keep_style_out_of_the_settle_copy(self) -> None:
        """htmx's settle copies an old element's `style` attribute onto its same-id replacement with
        setAttribute, which `style-src-attr 'none'` refuses: every swap of an element whose style the
        CSSOM set (data-width bars, Alpine x-show, modal.js) would raise a violation. Settle keeps
        class, width and height only."""
        for template in _BASE_TEMPLATES:
            with self.subTest(service=template.parts[-3]):
                match = _SETTLE_RE.search(template.read_text(encoding="utf-8"))
                self.assertIsNotNone(match, f"{template} must set htmx.config.attributesToSettle")
                assert match is not None
                attributes = {item.strip().strip("'\"") for item in match.group(1).split(",")}
                self.assertEqual(attributes, {"class", "width", "height"})
