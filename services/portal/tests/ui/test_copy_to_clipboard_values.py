"""The order confirmation's copy buttons hand the browser the exact value to copy (#206).

The @alpinejs/csp expression parser decodes only a few string escapes, so a value passed as a JS string
literal inside `x-data` (`copyToClipboard('{{ v|escapejs }}')`) reached the clipboard mangled: escapejs
writes `-` as `\\u002D`, and the parser kept the `u002D`. The values now travel in `data-*` attributes,
which the browser decodes exactly, so these tests read the rendered attributes back through an HTML parser.
"""

from __future__ import annotations

from html.parser import HTMLParser
from unittest.mock import patch

from django.contrib.sessions.backends.base import SessionBase
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase
from django.utils.safestring import SafeString

from apps.api_client.services import api_client

ORDER_NUMBER = "ORD-2026-000123"
NASTY_IBAN = "RO49-AAAA \"quoted\" 'single' back\\slash & ăîșțâ"
NASTY_LABEL = "Copiat \"acum\" & <gata> 'da'"


class _CopyWidgets(HTMLParser):
    """Collect the attributes of every element whose x-data is the copyToClipboard component."""

    def __init__(self) -> None:
        super().__init__()
        self.widgets: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if attributes.get("x-data") == "copyToClipboard":
            self.widgets.append(attributes)


class CopyToClipboardValueTests(SimpleTestCase):
    def _render(self, iban: str) -> list[dict[str, str | None]]:
        request = RequestFactory().get("/")
        request.session = SessionBase()
        with patch.object(api_client, "get_localisation_defaults", return_value={}):
            html = render_to_string(
                "orders/order_confirmation.html",
                {
                    "order": {
                        "status": "awaiting_payment",
                        "payment_method": "bank_transfer",
                        "order_number": ORDER_NUMBER,
                        "total": "100.00",
                        "currency_code": "RON",
                    },
                    "bank_details": {"iban": iban, "beneficiary": "Identity SRL"},
                },
                request=request,
            )
        parser = _CopyWidgets()
        parser.feed(html)
        return parser.widgets

    def test_both_copy_buttons_carry_the_exact_values(self) -> None:
        widgets = self._render(NASTY_IBAN)
        self.assertEqual(len(widgets), 2, "expected the IBAN and the payment-reference copy widgets")
        self.assertEqual([widget.get("data-copy-value") for widget in widgets], [NASTY_IBAN, ORDER_NUMBER])
        for widget in widgets:
            self.assertEqual(widget.get("data-copied-label"), "Copied!")
        self.assertEqual(
            [widget.get("data-copy-label") for widget in widgets],
            ["Copy IBAN to clipboard", "Copy reference to clipboard"],
        )

    def test_a_translated_label_with_quotes_stays_inside_its_attribute(self) -> None:
        # A `{% trans ... as x %}` result is marked safe, and a translation is free text: a quote in it
        # must not end the attribute or leak markup.
        html = render_to_string(
            "orders/partials/copy_value.html", {"value": ORDER_NUMBER, "copy_label": SafeString(NASTY_LABEL)}
        )
        parser = _CopyWidgets()
        parser.feed(html)
        self.assertEqual(len(parser.widgets), 1)
        self.assertEqual(parser.widgets[0].get("data-copy-label"), NASTY_LABEL)
        self.assertEqual(parser.widgets[0].get("data-copy-value"), ORDER_NUMBER)
        self.assertNotIn("<gata>", html)
