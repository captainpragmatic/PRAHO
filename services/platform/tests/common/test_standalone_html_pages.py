"""Hand-built HTML pages escape the text they interpolate (#206).

The 503 pages and the unsubscribe responses are built as strings, outside the template engine, so
nothing escapes them by default. Their text is translated, not user input, but a translation holding
`<` or `&` must still render as text, never as markup.
"""

from django.test import RequestFactory, SimpleTestCase

from apps.common.middleware import standalone_unavailable_page
from apps.notifications.webhooks import _unsubscribe_page

HOSTILE = '<script>alert("x")</script> & co'
ESCAPED = "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; co"


class StandaloneHtmlPageEscapingTests(SimpleTestCase):
    def setUp(self) -> None:
        self.request = RequestFactory().get("/")
        self.request.csp_nonce = "n0nce"

    def test_the_unavailable_page_escapes_its_heading_and_message(self) -> None:
        page = standalone_unavailable_page(self.request, HOSTILE, HOSTILE)

        self.assertNotIn("<script>", page)
        self.assertEqual(page.count(ESCAPED), 2)
        self.assertIn('<style nonce="n0nce">', page)

    def test_the_unsubscribe_page_escapes_its_title_heading_and_paragraphs(self) -> None:
        page = _unsubscribe_page(self.request, HOSTILE, HOSTILE, HOSTILE, HOSTILE)

        self.assertNotIn("<script>", page)
        self.assertEqual(page.count(ESCAPED), 4)
        self.assertIn('<style nonce="n0nce">', page)
