"""The shared component fixes the service page needs (#787), in this service's copy of the tags.

Both services keep their own `ui_components` module over the same `shared/ui` templates, so each copy
carries this test.
"""

from __future__ import annotations

import re

from django.template import Context, Template
from django.test import SimpleTestCase


def _render(template_str: str) -> str:
    """Render a template string with context.template bound, as block tags need."""
    compiled = Template("{% load ui_components %}" + template_str)
    context = Context({})
    context.render_context.push()
    try:
        with context.bind_template(compiled):
            return compiled._render(context)
    finally:
        context.render_context.pop()


class ModalFixesTests(SimpleTestCase):
    def test_two_modals_on_one_page_have_their_own_ids_and_each_is_labelled_by_its_own_title(self) -> None:
        page = _render('{% modal "first" "First title" %}{% modal "second" "Second title" %}')
        ids = re.findall(r'(?<![\w-])id="([^"]+)"', page)
        self.assertEqual(len(ids), len(set(ids)), ids)
        for name, title in (("first", "First title"), ("second", "Second title")):
            with self.subTest(modal=name):
                self.assertIn(f'id="modal-{name}"', page)
                self.assertIn(f'aria-labelledby="modal-{name}-title"', page)
                heading = re.search(rf'id="modal-{name}-title">\s*([^<]+?)\s*<', page)
                self.assertIsNotNone(heading)
                assert heading is not None
                self.assertEqual(heading.group(1), title)

    def test_the_backdrop_is_translucent(self) -> None:
        page = _render('{% modal "dim" "Dim" %}')
        self.assertNotIn("bg-opacity-", page)
        self.assertIn("bg-slate-950/70", page)

    def test_show_footer_false_renders_no_footer(self) -> None:
        with_footer = _render('{% modal "a" "A" %}')
        without = _render('{% modal "a" "A" show_footer=False %}')
        self.assertNotIn("mt-5 sm:mt-6", without)
        self.assertIn("mt-5 sm:mt-6", with_footer)

    def test_closeable_false_renders_no_close_button(self) -> None:
        page = _render('{% modal "a" "A" closeable=False show_footer=False %}')
        self.assertNotIn('aria-label="Close"', page)

    def test_show_cancel_false_hides_cancel_and_keeps_the_footer(self) -> None:
        page = _render('{% modal "a" "A" show_cancel=False %}')
        self.assertNotIn(">\n          Cancel\n", page)
        self.assertNotIn("Cancel", page)
        self.assertIn("mt-5 sm:mt-6", page)


class SectionCardFixesTests(SimpleTestCase):
    def test_a_collapsible_card_keeps_its_divider_only_while_open(self) -> None:
        page = _render('{% section_card title="Files" collapsible=True %}Body{% end_section_card %}')
        header = re.search(r'<div class="flex items-center justify-between gap-3"([^>]*)>', page)
        self.assertIsNotNone(header, page)
        assert header is not None
        self.assertIn('x-bind:class="headerClass"', header.group(1))
        self.assertIn('x-bind:aria-expanded="expanded"', page)

    def test_a_plain_card_keeps_its_static_divider(self) -> None:
        page = _render('{% section_card title="Billing" %}Body{% end_section_card %}')
        self.assertIn("border-b border-slate-600 pb-3 mb-4", page)
        self.assertNotIn("headerClass", page)

    def test_the_actions_slot_renders_beside_the_title_and_the_content_stays_in_the_body(self) -> None:
        page = _render(
            '{% section_card title="Plan" %}Before'
            '{% section_card_actions %}<a href="/plans/">Change plan</a>{% end_section_card_actions %}'
            "After{% end_section_card %}"
        )
        title, actions, body = page.index("Plan"), page.index("Change plan"), page.index("Before")
        self.assertLess(title, actions)
        self.assertLess(actions, body)
        self.assertLess(body, page.index("After"))

    def test_a_card_without_actions_renders_as_before(self) -> None:
        page = _render('{% section_card title="Plain" %}Content{% end_section_card %}')
        self.assertIn("Content", page)
        self.assertNotIn("Change plan", page)

    def test_actions_render_on_a_card_without_a_title(self) -> None:
        page = _render(
            "{% section_card %}{% section_card_actions %}<a href='/x/'>Act</a>{% end_section_card_actions %}"
            "Body{% end_section_card %}"
        )
        self.assertIn("Act", page)
        self.assertIn("Body", page)


class InputAttrsTests(SimpleTestCase):
    def test_attrs_pass_inert_aria_and_data_attributes_through(self) -> None:
        page = Template("{% load ui_components %}{% input_field 'db_name' attrs=extra %}").render(
            Context({"extra": {"aria-describedby-extra": "x", "data-confirm-name": "shop_db", "aria-live": "polite"}})
        )
        self.assertIn('data-confirm-name="shop_db"', page)
        self.assertIn('aria-live="polite"', page)

    def test_attrs_never_carry_an_event_handler_or_a_second_copy_of_an_owned_attribute(self) -> None:
        page = Template("{% load ui_components %}{% input_field 'name' attrs=extra %}").render(
            Context({"extra": 'onclick="alert(1)" data-ok="1"'})
        )
        self.assertNotIn("onclick", page)
        self.assertIn('data-ok="1"', page)
        with self.assertRaises(ValueError):
            Template("{% load ui_components %}{% input_field 'name' attrs=extra %}").render(
                Context({"extra": {"name": "other"}})
            )

    def test_every_input_branch_renders_attrs_once(self) -> None:
        for input_type in ("text", "radio", "select", "textarea"):
            with self.subTest(input_type=input_type):
                page = Template("{% load ui_components %}{% input_field 'f' input_type=kind attrs=extra %}").render(
                    Context({"kind": input_type, "extra": {"aria-details": "help-f"}})
                )
                self.assertEqual(page.count('aria-details="help-f"'), 1, page)

    def test_attrs_never_duplicate_hx_include_or_a_data_attrs_name(self) -> None:
        literal = Template(
            "{% load ui_components %}{% input_field 'f' hx_include='#one' data_attrs=data attrs=extra %}"
        ).render(Context({"data": {"track": "x"}, "extra": 'hx-include="#two" data-track="y" data-other="z"'}))
        self.assertEqual(literal.count("hx-include="), 1)
        self.assertIn('hx-include="#one"', literal)
        self.assertEqual(literal.count("data-track="), 1)
        self.assertIn('data-track="x"', literal)
        self.assertIn('data-other="z"', literal)
        for clash in ({"hx-include": "#two"}, {"data-track": "y"}):
            with self.subTest(clash=clash), self.assertRaises(ValueError):
                Template(
                    "{% load ui_components %}{% input_field 'f' hx_include='#one' data_attrs=data attrs=extra %}"
                ).render(Context({"data": {"track": "x"}, "extra": clash}))


class ButtonAndBadgeTests(SimpleTestCase):
    def test_the_ghost_button_has_no_fill_and_a_visible_focus_ring(self) -> None:
        page = _render('{% button "Copy" variant="ghost" %}')
        self.assertIn("bg-transparent", page)
        self.assertIn("focus:ring-4", page)
        self.assertIn("focus:ring-slate-500", page)

    def test_the_soft_badges_are_tinted_with_light_text_for_the_dark_theme(self) -> None:
        for tone in ("primary", "secondary", "success", "warning", "danger", "info"):
            with self.subTest(tone=tone):
                page = _render(f'{{% badge "Active" variant="soft-{tone}" %}}')
                self.assertRegex(page, r"bg-[a-z]+-500/10 text-[a-z]+-300 border border-[a-z]+-500/30")
                self.assertNotRegex(page, r"bg-[a-z]+-100\b")


class StyleguideExamplesTests(SimpleTestCase):
    def test_the_styleguide_shows_the_ghost_button_soft_badges_input_attrs_and_header_actions(self) -> None:
        from django.template.loader import render_to_string  # noqa: PLC0415

        from apps.ui.views import _build_context  # noqa: PLC0415

        page = render_to_string("styleguide/index.html", _build_context())
        self.assertIn("bg-transparent text-slate-300", page)  # the ghost button
        self.assertIn("bg-green-500/10 text-green-300", page)  # a soft badge
        self.assertIn('data-confirm-name="shop_db"', page)  # input_field attrs
        self.assertIn('aria-details="styleguide-attrs-help"', page)
        self.assertIn("Change plan", page)  # section_card header actions
