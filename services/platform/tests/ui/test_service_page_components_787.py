"""The service page's new shared components (#787), in this service's copy of the tags."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from django.template import Context, Template
from django.test import SimpleTestCase

from tests.ui.node_harness import run_node


def _render(template_str: str, context: dict[str, object] | None = None) -> str:
    compiled = Template("{% load ui_components %}" + template_str)
    bound = Context(context or {})
    bound.render_context.push()
    try:
        with bound.bind_template(compiled):
            return compiled._render(bound)
    finally:
        bound.render_context.pop()


class UsageMeterTests(SimpleTestCase):
    def _meter(self, **values: object) -> str:
        defaults: dict[str, object] = {
            "used": 7.1,
            "limit": 10,
            "condition": None,
            "available": True,
            "resource": "disk",
        }
        defaults.update(values)
        return _render(
            '{% usage_meter "Storage" used limit "GB" resource=resource condition=condition available=available %}',
            defaults,
        )

    def test_the_value_is_written_out_and_the_bar_is_a_meter(self) -> None:
        page = self._meter()
        self.assertIn("7.1 of 10 GB", page)
        self.assertIn('role="meter"', page)
        self.assertIn('aria-valuenow="71"', page)
        self.assertIn('data-width-pct="71"', page)

    def test_below_the_first_level_no_state_word_is_shown(self) -> None:
        for used in (0, 7.9):
            with self.subTest(used=used):
                page = self._meter(used=used)
                self.assertNotIn("Disk usage is high", page)
                self.assertNotIn("bg-amber-500", page)

    def test_each_level_has_its_own_word_from_the_warning_levels(self) -> None:
        cases = {
            80: ("Disk usage is high", "bg-amber-500"),
            95: ("Disk allowance almost used up", "bg-red-500"),
            100: ("Disk allowance reached", "bg-red-500"),
        }
        for condition, (word, bar) in cases.items():
            with self.subTest(condition=condition):
                page = self._meter(used=9.6, condition=condition)
                self.assertIn(word, page)
                self.assertIn(bar, page)

    def test_bandwidth_uses_its_own_words(self) -> None:
        page = self._meter(resource="bandwidth", condition=95)
        self.assertIn("Monthly bandwidth allowance almost used up", page)

    def test_missing_data_reads_unavailable_never_zero(self) -> None:
        for values in ({"used": None}, {"available": False}):
            with self.subTest(values=values):
                page = self._meter(**values)
                self.assertIn("Unavailable", page)
                self.assertNotIn('role="meter"', page)
                self.assertNotIn("0 of", page)

    def test_a_reading_over_the_limit_is_clamped_to_a_full_bar(self) -> None:
        self.assertIn('aria-valuenow="100"', self._meter(used=12, condition=100))

    def test_an_unknown_allowance_shows_the_reading_without_a_denominator_or_bar(self) -> None:
        page = self._meter(used=4, limit=None)
        self.assertIn("4 GB used", page)
        self.assertNotIn("of None", page)
        self.assertNotIn('role="meter"', page)

    def test_an_unlimited_allowance_says_so_and_has_no_bar_or_warning(self) -> None:
        page = self._meter(used=4, limit=0, condition=100)
        self.assertIn("4 GB used, no limit", page)
        self.assertNotIn("of 0", page)
        self.assertNotIn('role="meter"', page)
        self.assertNotIn("Disk allowance reached", page)

    def test_a_missing_reading_key_is_unavailable_but_a_measured_zero_is_shown(self) -> None:
        absent = _render('{% usage_meter "Storage" reading.used 10 "GB" %}', {"reading": {}})
        self.assertIn("Unavailable", absent)
        self.assertNotIn('aria-valuenow="0"', absent)
        zero = self._meter(used=0)
        self.assertIn("0 of 10 GB", zero)
        self.assertIn('aria-valuenow="0"', zero)

    def test_the_reading_time_uses_the_requests_time_zone(self) -> None:
        from datetime import UTC, datetime  # noqa: PLC0415

        from django.test import RequestFactory  # noqa: PLC0415

        from apps.common.localisation import DisplayLocalisation  # noqa: PLC0415

        request = RequestFactory().get("/")
        request.localisation = DisplayLocalisation(  # type: ignore[attr-defined]  # the middleware attaches it
            language="en", country="GB", timezone="UTC", date_format="%d/%m/%Y"
        )
        page = _render(
            '{% usage_meter "Storage" 1 10 "GB" as_of=when %}',
            {"request": request, "when": datetime(2026, 7, 1, 14, 0, tzinfo=UTC)},
        )
        # The date as well as the time: a reading days old must not pass for today's.
        self.assertIn('<time datetime="2026-07-01T14:00:00+00:00">01/07/2026 14:00</time>', page)

    def test_a_stale_reading_says_so_beside_its_date(self) -> None:
        from datetime import UTC, datetime, timedelta  # noqa: PLC0415

        from django.test import RequestFactory  # noqa: PLC0415

        from apps.common.localisation import DisplayLocalisation  # noqa: PLC0415

        request = RequestFactory().get("/")
        request.localisation = DisplayLocalisation(  # type: ignore[attr-defined]  # the middleware attaches it
            language="en", country="GB", timezone="UTC", date_format="%d/%m/%Y"
        )
        taken = datetime.now(UTC) - timedelta(days=3)
        template = '{% usage_meter "Storage" 1 10 "GB" as_of=when state=state %}'
        stale = _render(template, {"request": request, "when": taken, "state": "stale"})
        self.assertIn("Stale reading", stale)
        self.assertIn(f">{taken:%d/%m/%Y %H:%M}</time>", stale)
        fresh = _render(template, {"request": request, "when": datetime.now(UTC), "state": "fresh"})
        self.assertNotIn("Stale reading", fresh)
        from django.utils import translation  # noqa: PLC0415

        with translation.override("ro"):
            romanian = _render(template, {"request": request, "when": taken, "state": "stale"})
        self.assertIn("Măsurătoare învechită · la data de", romanian)

    def test_readings_are_written_without_trailing_zeros_in_the_locales_form(self) -> None:
        from django.utils import translation  # noqa: PLC0415

        self.assertIn("0.12 of 10 GB", self._meter(used=0.12, limit=10.0))
        self.assertIn("7.1 of 10 GB", self._meter(used=7.10, limit=10))
        with translation.override("ro"):
            self.assertIn("0,12 din 10 GB", self._meter(used=0.12, limit=10.0))


class DetailListTests(SimpleTestCase):
    def test_rows_render_label_value_and_a_copy_action_only_where_asked(self) -> None:
        rows = [
            {"label": "Host", "value": "acme.hosting.example", "mono": True, "copyable": True},
            {"label": "Port", "value": "2222"},
            {"label": "Server key", "value": ""},
        ]
        page = _render("{% detail_list rows %}", {"rows": rows})
        self.assertIn("Host", page)
        self.assertIn('class="break-all font-mono">acme.hosting.example', page)
        self.assertEqual(page.count('data-copy-value="acme.hosting.example"'), 1)
        self.assertIn('data-action="copy" data-copy="acme.hosting.example"', page)
        self.assertNotIn('data-copy-value="2222"', page)
        self.assertIn("—", page)

    def test_values_are_escaped(self) -> None:
        page = _render("{% detail_list rows %}", {"rows": [{"label": "Name", "value": "<b>x</b>"}]})
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)

    def test_zero_is_a_value_and_can_be_copied(self) -> None:
        page = _render("{% detail_list rows %}", {"rows": [{"label": "Databases", "value": 0, "copyable": True}]})
        self.assertIn('class="break-all">0</span>', page)
        self.assertIn('data-copy-value="0"', page)


@dataclass(frozen=True)
class Condition:
    """The attribute shape of an AccountCondition (the portal's health conditions)."""

    severity: str
    message: str
    cta_text: str
    cta_url: str


class AttentionListTests(SimpleTestCase):
    def test_nothing_renders_when_all_is_well(self) -> None:
        self.assertEqual(_render("{% attention_list conditions %}", {"conditions": []}).strip(), "")

    def test_each_condition_is_one_row_in_order_with_its_severity_as_text(self) -> None:
        conditions = [
            Condition("critical", "Your hosting is suspended.", "Pay now", "/billing/"),
            {
                "severity": "warning",
                "message": "Storage is almost full.",
                "consequence": "Uploads may fail.",
                "cta_text": "Review usage",
                "cta_url": "#usage",
            },
        ]
        page = _render("{% attention_list conditions %}", {"conditions": conditions})
        self.assertIn("Needs your attention", page)
        self.assertLess(page.index("suspended"), page.index("almost full"))
        self.assertIn("Critical:", page)
        self.assertIn("Warning:", page)
        self.assertIn("Uploads may fail.", page)
        self.assertIn('href="/billing/"', page)
        self.assertIn('href="#usage"', page)

    def test_the_default_heading_is_translated(self) -> None:
        from django.utils import translation  # noqa: PLC0415

        with translation.override("ro"):
            page = _render("{% attention_list conditions %}", {"conditions": [{"message": "x"}]})
        self.assertNotIn("Needs your attention", page)


class SectionOpenTests(SimpleTestCase):
    def test_open_sets_the_first_state_and_unset_keeps_existing_cards_open(self) -> None:
        opened = _render(
            '{% section_card title="Files" collapsible=True open=True html_id="file-access" %}x{% end_section_card %}'
        )
        closed = _render('{% section_card title="Files" collapsible=True open=False %}x{% end_section_card %}')
        unset = _render('{% section_card title="Files" collapsible=True %}x{% end_section_card %}')
        self.assertIn('data-open="true"', opened)
        self.assertIn('data-open="false"', closed)
        self.assertNotIn("data-open", unset)
        self.assertIn('@hashchange.window="openFromHash()"', unset)
        self.assertIn('id="file-access-heading" tabindex="-1"', opened)

    def test_an_untitled_closed_collapsible_card_still_has_its_toggle(self) -> None:
        page = _render("{% section_card collapsible=True open=False %}Body{% end_section_card %}")
        self.assertIn('data-open="false"', page)
        self.assertIn('@click="toggle()"', page)

    def test_the_section_toggle_is_a_44px_touch_target_with_a_name(self) -> None:
        import re  # noqa: PLC0415

        page = _render('{% section_card title="Files" collapsible=True %}x{% end_section_card %}')
        toggle = re.search(r'<button type="button" @click="toggle\(\)"[^>]*>', page)
        self.assertIsNotNone(toggle)
        assert toggle is not None
        classes = re.search(r'class="([^"]+)"', toggle.group(0))
        assert classes is not None
        # 44px both ways (WCAG 2.5.5): the icon alone is 16px.
        self.assertTrue(
            {"inline-flex", "min-h-11", "w-11", "items-center", "justify-center"} <= set(classes.group(1).split())
        )
        self.assertIn('aria-label="Toggle section"', toggle.group(0))


ROOT = Path(__file__).resolve().parents[4]
HARNESS = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const components = {};
const focused = [];
const location = {hash: input.hash, pathname: "/services/1/", search: ""};
const context = {
  window: {location, history: {replaceState(state, title, url) { location.hash = ""; }}},
  document: {
    addEventListener(name, fn) { if (name === "alpine:init") fn(); },
    getElementById(id) { return {focus() { focused.push(id); }}; }
  },
  Alpine: {data(name, factory) { components[name] = factory; }}
};
vm.runInNewContext(input.source, context);
const section = components.collapsibleSection();
let scrolled = false;
const card = {id: input.id, dataset: input.dataset, scrollIntoView() { scrolled = true; }};
// As Alpine binds them: init() and @hashchange.window run on the card itself.
section.$el = card;
section.$root = card;
section.init();
const first = {open: section.open, scrolled, focused: focused.slice()};
context.window.location.hash = "#" + input.id;
section.openFromHash();
const after = {open: section.open, focused: focused.slice()};
// Closing the card the URL names drops the fragment, so following the same link again fires hashchange.
// The toggle's @click is on the button: $el is the button (no id), $root is still the card.
section.$el = {id: ""};
section.toggle();
section.$el = card;
const closed = {open: section.open, hash: location.hash};
location.hash = "#" + input.id;
section.openFromHash();
process.stdout.write(JSON.stringify({first, after, closed, reopened: section.open}));
"""


class CollapsibleSectionOpenTests(SimpleTestCase):
    def _run(self, dataset: dict[str, str], hash_: str) -> dict[str, object]:
        source = (ROOT / "shared/ui/static/js/alpine-shared-components.js").read_text(encoding="utf-8")
        return run_node(HARNESS, {"source": source, "dataset": dataset, "hash": hash_, "id": "file-access"})

    def test_data_open_false_starts_closed_and_a_link_to_it_opens_it_and_focuses_its_heading(self) -> None:
        output = self._run({"open": "false"}, "")
        self.assertEqual(output["first"], {"open": False, "scrolled": False, "focused": []})
        self.assertEqual(output["after"], {"open": True, "focused": ["file-access-heading"]})
        self.assertEqual(output["closed"], {"open": False, "hash": ""})
        self.assertTrue(output["reopened"])

    def test_a_fragment_naming_the_card_opens_it_on_load(self) -> None:
        output = self._run({"open": "false"}, "#file-access")
        self.assertEqual(output["first"], {"open": True, "scrolled": True, "focused": ["file-access-heading"]})

    def test_without_data_open_the_card_starts_open_as_before(self) -> None:
        output = self._run({}, "")
        self.assertEqual(output["first"]["open"], True)
