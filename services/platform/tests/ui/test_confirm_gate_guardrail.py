"""hx-confirm only prompts on an element htmx itself submits (#767).

On a plain POST form, htmx never handles the submission, so an `hx-confirm` on the form or on its
submit button is silently ignored and a destructive action runs without the prompt. Plain-POST
confirmations use the shared CSP-safe gate instead: `data-action="confirm-submit"` with
`data-confirm` (shared/ui/static/js/ui-actions.js).

The scan reads every template in source order. A `{% button %}` call is rendered through the real
component, with variable arguments replaced by placeholders, so the check sees the attributes the
browser receives. htmx 2 reads hx-confirm from the element that issues the request and its
ancestors: inside an hx-post form that is the form, not the submit button. So an hx-confirm counts
only on an element that itself carries an htmx verb (hx-get/post/put/patch/delete) or hx-boost.
"""

from __future__ import annotations

import re
from pathlib import Path

from django.template import Context, Template
from django.template.base import Token, TokenType
from django.test import SimpleTestCase

_PLATFORM_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _PLATFORM_ROOT.parents[1]
_TEMPLATE_ROOTS = (
    _PLATFORM_ROOT / "templates",
    _REPO_ROOT / "services" / "portal" / "templates",
    _REPO_ROOT / "shared" / "ui" / "templates",
)
# The button component defines the attribute conditionally; it issues no request of its own.
_COMPONENT_DEFINITIONS = frozenset({_REPO_ROOT / "shared" / "ui" / "templates" / "components" / "button.html"})

_EVENTS_RE = re.compile(
    r"(?P<button>\{%\s*button\b.*?%\})"
    r"|(?P<open><(?P<tag>[a-zA-Z][\w-]*)\b(?:[^>{]|\{\{.*?\}\}|\{%.*?%\}|\{(?![{%]))*>)",
    re.DOTALL,
)
_HTMX_CONTEXT_RE = re.compile(r"(?<![\w-])hx-(?:get|post|put|patch|delete|boost)\s*=")
_HX_CONFIRM_RE = re.compile(r"(?<![\w-])hx-confirm\s*=")
_LITERAL_RE = re.compile(r"""^(?:"[^"]*"|'[^']*'|-?\d+|True|False|None)$""")
# Arguments whose real value is validated against a fixed vocabulary; a placeholder would not render.
_VOCABULARY_ARGUMENTS = frozenset({"variant", "size", "type", "icon", "icon_right", "data_action"})


def render_button(tag: str) -> str:
    """Render one `{% button %}` call through the real component, variables replaced by placeholders."""
    bits = Token(TokenType.BLOCK, tag[2:-2].strip()).split_contents()
    arguments = ['"Label"']
    for bit in bits[2:]:
        name, separator, value = bit.partition("=")
        if not separator:
            arguments.append(bit)
            continue
        if not _LITERAL_RE.match(value):
            value = '"placeholder"' if name not in _VOCABULARY_ARGUMENTS else value
        arguments.append(f"{name}={value}")
    source = "{% load ui_components %}{% button " + " ".join(arguments) + " %}"
    return Template(source).render(Context({}))


def confirm_offenders(text: str) -> list[str]:
    """Each element carrying hx-confirm outside an htmx context, with its line number."""
    offenders = []
    for match in _EVENTS_RE.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        if match.group("button"):
            if "hx_confirm=" not in match.group("button"):
                continue
            element = render_button(match.group("button"))
        else:
            element = match.group("open")
        if not _HX_CONFIRM_RE.search(element):
            continue
        # htmx reads hx-confirm from the element issuing the request and its ancestors, never from a
        # submit button inside a form that issues it, so only a requesting element's own attribute counts.
        if _HTMX_CONTEXT_RE.search(element):
            continue
        offenders.append(f"line {line}")
    return offenders


# Plain-POST confirmations moved to the gate by #767, and how many gated buttons each template holds.
_CONVERTED = {
    "audit/partials/gdpr_export_detail.html": 1,
    "audit/partials/gdpr_export_requests_list.html": 1,
    "billing/efactura_document_detail.html": 1,
    "infrastructure/deployment_destroy.html": 1,
    "provisioning/virtualmin/components/obligations.html": 1,
    "provisioning/virtualmin/components/review.html": 1,
    "provisioning/virtualmin/components/status.html": 1,
    "provisioning/virtualmin/drain.html": 3,
    "provisioning/virtualmin/migration_status.html": 1,
    "provisioning/virtualmin/restore_form.html": 1,
    "provisioning/virtualmin/security.html": 2,
    "security/action_form.html": 1,
    "settings/legal_documents.html": 1,
}
_BUTTON_RE = re.compile(r"\{%\s*button\b.*?%\}", re.DOTALL)


class ConfirmGateGuardrailTests(SimpleTestCase):
    def test_converted_plain_post_confirmations_render_the_gate(self) -> None:
        for name, expected in _CONVERTED.items():
            with self.subTest(template=name):
                text = (_PLATFORM_ROOT / "templates" / name).read_text(encoding="utf-8")
                gated = [
                    render_button(tag) for tag in _BUTTON_RE.findall(text) if 'data_action="confirm-submit"' in tag
                ]
                self.assertEqual(len(gated), expected)
                for element in gated:
                    self.assertIn('data-action="confirm-submit"', element)
                    self.assertRegex(element, r'data-confirm="[^"]+"')
                    self.assertNotRegex(element, _HX_CONFIRM_RE)

    def test_no_template_puts_hx_confirm_on_a_plain_post(self) -> None:
        offenders = []
        for root in _TEMPLATE_ROOTS:
            for path in sorted(root.rglob("*.html")):
                if path in _COMPONENT_DEFINITIONS:
                    continue
                offenders += [
                    f"{path.relative_to(_REPO_ROOT)}: {where}"
                    for where in confirm_offenders(path.read_text(encoding="utf-8"))
                ]
        self.assertEqual(offenders, [], "Use data-action=\"confirm-submit\" with data-confirm on plain POST forms")

    def test_the_scan_sees_raw_and_component_confirmations_and_their_htmx_context(self) -> None:
        cases = {
            '<form method="post" hx-confirm="Sure?"><button type="submit">Go</button></form>': 1,
            '<form method="post">{% button "Go" type="submit" hx_confirm=question %}</form>': 1,
            '<form method="post" hx-post="/x/">{% button "Go" type="submit" hx_confirm=question %}</form>': 1,
            '<form method="post" hx-post="/x/" hx-confirm="Sure?">{% button "Go" type="submit" %}</form>': 0,
            '<div>{% button "Go" hx_post=url hx_confirm="Sure?" %}</div>': 0,
            '<form method="post" hx-boost="true" hx-confirm="Sure?"></form>': 0,
            '<form method="post">{% button "Go" type="submit" data_action="confirm-submit" data_confirm=q %}</form>': 0,
            '<form hx-post="/a/"></form><form method="post"><button hx-confirm="Sure?">Go</button></form>': 1,
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(len(confirm_offenders(text)), expected)
