"""
PRAHO PLATFORM - UI Components Template Tags
===============================================================================
HTMX-powered reusable components for Romanian hosting provider interface
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from django import template
from django.conf import settings
from django.forms import BoundField, CheckboxInput, PasswordInput, Select, Textarea
from django.template.base import FilterExpression
from django.template.base import token_kwargs as django_token_kwargs
from django.utils.formats import number_format
from django.utils.html import format_html
from django.utils.safestring import mark_safe  # For XSS prevention
from django.utils.translation import gettext_lazy as _

if TYPE_CHECKING:
    from _typeshed import DataclassInstance
    from django.utils.functional import _StrPromise

from apps.common.constants import FILE_SIZE_CONVERSION_FACTOR
from apps.ui.attributes import sanitize_data_attrs, serialize_button_attributes

register = template.Library()

logger = logging.getLogger(__name__)


# ===============================================================================
# TAG ARGUMENTS
# ===============================================================================
# The tags used to apply their keyword arguments with `if hasattr(config, key)`, which skipped
# anything else without a word: a misspelt or missing argument was simply left off the page. Each
# tag now declares what its **kwargs may carry (`_TAG_ARGUMENTS`, at the end of this module), and
# anything else fails while developing and testing, and is logged in production.

_BUTTON_ALIASES: Mapping[str, str] = {"class": "class_", "css_class": "class_"}


def tag_arguments(tag: str) -> frozenset[str]:
    """The keyword arguments `tag` accepts beyond its named parameters."""
    return _TAG_ARGUMENTS.get(tag, frozenset())


def _reject_unknown(tag: str, names: Iterable[str]) -> None:
    unknown = sorted(set(names) - tag_arguments(tag))
    if not unknown:
        return
    message = f"{{% {tag} %}} got unknown argument(s): {', '.join(unknown)}"
    if settings.DEBUG or getattr(settings, "TESTING", False):
        raise template.TemplateSyntaxError(message)
    logger.warning(f"⚠️ [UI] {message}; ignored")


def _apply_arguments(
    tag: str, kwargs: Mapping[str, object], *targets: object, aliases: Mapping[str, str] | None = None
) -> None:
    """Set each keyword argument on the first target that has it, after rejecting unknown ones."""
    _reject_unknown(tag, kwargs)
    for key, value in kwargs.items():
        name = (aliases or {}).get(key, key)
        if value is None:
            continue
        for target in targets:
            if hasattr(target, name):
                setattr(target, name, value)
                break


# ===============================================================================
# UI COMPONENT PARAMETER OBJECTS
# ===============================================================================


@dataclass
class HTMXAttributes:
    """Parameter object for HTMX attributes"""

    hx_get: str | None = None
    hx_post: str | None = None
    hx_put: str | None = None
    hx_patch: str | None = None
    hx_delete: str | None = None
    hx_target: str | None = None
    hx_swap: str | None = None
    hx_trigger: str | None = None
    hx_confirm: str | None = None
    hx_indicator: str | None = None
    hx_push_url: str | None = None
    hx_select: str | None = None
    hx_include: str | None = None
    hx_sync: str | None = None
    hx_boost: bool = False
    hx_vals: str | None = None
    hx_headers: str | None = None
    hx_disabled_elt: str | None = None


@dataclass
class ButtonConfig:
    """Parameter object for button styling and behavior"""

    variant: str = "primary"
    size: str = "md"
    href: str | None = None
    type: str = "button"
    icon: str | None = None
    icon_right: bool = False
    disabled: bool = False
    class_: str = ""
    # A literal string (names the component writes are dropped), or a mapping a view builds (they are refused).
    attrs: str | Mapping[str, object] = ""
    data_action: str = ""
    data_copy: str = ""
    data_invoke: str = ""
    data_confirm: str = ""
    # button.html already reads {% if button_id %} on the <button> branch - missing here, so
    # it was silently dropped the same way the InputConfig fields above were.
    button_id: str = ""
    # The dangerous-action modal's text and the form it submits, a tooltip, and a link's new tab: values are
    # passed raw (a {% trans … as v %} value as it is); button.html escapes each once.
    confirm_title: str = ""
    confirm_message: str = ""
    confirm_text: str = ""
    submit_form: str = ""
    title: str = ""
    new_tab: bool = False
    # A plain form submit shows the spinner too (htmx buttons always do).
    loading: bool = False
    # Only the icon shows; aria_label names the button and the text stays for screen readers.
    icon_only: bool = False
    aria_label: str = ""
    label_class: str = ""
    # Where this submit button posts its form instead of the form's action; a path on this site only. None means
    # not given: an empty or unresolved value is refused, since dropping it would post to the form's own action.
    formaction: str | None = None
    # "right": the right half of an input group, with square left corners.
    joined: str = ""
    # Alpine bindings (@click, :disabled, x-show, and x-text on the label). Expressions are written in templates;
    # server values reach them through data-* attributes a registered component method reads, never spliced in.
    alpine_click: str = ""
    alpine_disabled: str = ""
    alpine_show: str = ""
    alpine_text: str = ""
    # The icon: a catalog size, outline or filled, and classes for the <svg> itself (a hook a script finds).
    icon_size: str = "sm"
    icon_style: str = "outline"
    svg_class: str = ""


@dataclass
class InputConfig:
    """Parameter object for input field configuration"""

    input_type: str = "text"
    checked: bool = False
    value: str | None = None
    label: str | None = None
    placeholder: str | None = None
    required: bool = False
    disabled: bool = False
    readonly: bool = False
    error: str | None = None
    help_text: str | None = None
    icon_left: str | None = None
    icon_right: str | None = None
    css_class: str = ""
    html_id: str | None = None
    options: list[dict[str, Any]] | None = None
    romanian_validation: bool = True
    # These are all already read by components/input.html ({% if min %}, {% if rows %}, ...) -
    # they were missing here, so passing any of them silently dropped the attribute instead of
    # raising, since **kwargs only sets a field when hasattr(config, key) is already True.
    min: str | int | None = None
    max: str | int | None = None
    step: str | int | None = None
    maxlength: int | None = None
    pattern: str | None = None
    autocomplete: str | None = None
    autofocus: bool = False
    rows: int | None = None
    multiple: bool = False
    data_attrs: Mapping[str, object] | None = None
    # Extra inert attributes (aria-*, data-*), as {% button %} takes them (#787).
    attrs: Mapping[str, object] | str | None = None
    # file inputs need both - neither was read by the plain <input> branch (multiple was only
    # wired for <select>) or had a dataclass field at all (accept, aria_label).
    accept: str | None = None
    aria_label: str | None = None
    # input.html's own wrapper <div> already reads {% if container_class %} (CheckboxConfig
    # already has this field; InputConfig never did) - without it, a hidden file input still
    # gets a plain space-y-2 wrapper div that renders as a visible, empty flex child wherever
    # the caller's own layout expects nothing to be there.
    container_class: str = ""
    # Help rendered under the field rather than above it.
    help_text_below: str | None = None


@dataclass
class CheckboxConfig:
    """Parameter object for checkbox configuration"""

    label: str | None = None
    value: str | None = None
    checked: bool = False
    required: bool = False
    disabled: bool = False
    error: str | None = None
    help_text: str | None = None
    variant: str = "primary"
    css_class: str = ""
    container_class: str = ""
    html_id: str | None = None
    data_attrs: dict[str, Any] | None = None


@dataclass
class AlertConfig:
    """Parameter object for alert configuration"""

    variant: str = "info"
    title: str | None = None
    dismissible: bool = False
    show_icon: bool = True
    css_class: str = ""
    html_id: str | None = None


@dataclass
class ModalConfig:
    """Parameter object for modal configuration"""

    size: str = "md"
    closeable: bool = True
    show_footer: bool = True
    show_cancel: bool = True
    content: str | None = None
    css_class: str = ""
    html_id: str | None = None


@dataclass
class BadgeConfig:
    """Parameter object for badge configuration"""

    variant: str = "default"
    size: str = "md"
    rounded: str = "md"
    icon: str | None = None
    icon_position: str = "left"
    dismissible: bool = False
    css_class: str = ""
    html_id: str | None = None


@dataclass
class DataTableConfig:
    """Parameter object for data table configuration"""

    sortable: bool = True
    searchable: bool = True
    pagination: bool | Any = True  # Can be bool or a Django Paginator object at runtime
    actions: list[dict[str, Any]] | None = None
    css_class: str = ""
    empty_message: str | _StrPromise = field(default_factory=lambda: _("No data available."))


_UNSAFE_PATH_CHARACTERS = frozenset("\\") | frozenset(chr(code) for code in (*range(0x20), 0x7F))


def _is_path_on_this_site(value: str) -> bool:
    """A root-relative path the browser resolves to this origin: no scheme, no host, nothing it would normalise."""
    if not value.startswith("/") or value.startswith("//") or _UNSAFE_PATH_CHARACTERS.intersection(value):
        return False
    parts = urlsplit(value)
    return not parts.scheme and not parts.netloc


def _check_button(config: ButtonConfig) -> None:
    """Refuse a button that would be unnamed, or would post its form somewhere else."""
    if config.icon_size not in _ICON_SIZES or config.icon_style not in _ICON_STYLES:
        message = f"{{% button %}} icon_size must be one of {sorted(_ICON_SIZES)} and icon_style one of {_ICON_STYLES}"
        if settings.DEBUG or getattr(settings, "TESTING", False):
            raise template.TemplateSyntaxError(message)
        logger.warning(f"⚠️ [UI] {message}; using the small outline icon")
        config.icon_size, config.icon_style = "sm", "outline"
    catalog = _FILLED_ICON_PATHS if config.icon_style == "filled" else _ICON_PATHS
    if config.icon_only and (config.icon not in catalog or not config.aria_label.strip()):
        message = "{% button %} icon_only needs an icon in the catalog of its icon_style and a non-blank aria_label"
        if settings.DEBUG or getattr(settings, "TESTING", False):
            raise template.TemplateSyntaxError(message)
        logger.warning(f"⚠️ [UI] {message}; showing the text instead")
        config.icon_only = False
    if config.href and (config.alpine_disabled or config.button_id):
        message = "{% button %} alpine_disabled and button_id go on a button, not on a link"
        if settings.DEBUG or getattr(settings, "TESTING", False):
            raise template.TemplateSyntaxError(message)
        logger.warning(f"⚠️ [UI] {message}; ignored")
        config.alpine_disabled = config.button_id = ""
    if config.formaction is not None:
        # Always refused: a dropped formaction would submit the form to its default action instead.
        if config.href:
            raise template.TemplateSyntaxError("{% button %} formaction must go on a submit button, not a link")
        if not _is_path_on_this_site(config.formaction):
            raise template.TemplateSyntaxError(
                f"{{% button %}} formaction must be a path on this site, got {config.formaction!r}"
            )


def _button_icon_class(config: ButtonConfig) -> str:
    """The icon's spacing beside a visible label, then the caller's own svg classes."""
    spacing = "" if config.icon_only else "ml-2 order-2" if config.icon_right else "mr-2"
    return " ".join(part for part in (spacing, config.svg_class) if part)


@register.inclusion_tag("components/button.html")
def button(
    text: str, *, config: ButtonConfig | None = None, htmx: HTMXAttributes | None = None, **kwargs: Any
) -> dict[str, Any]:
    """
    Romanian hosting provider button component with full HTMX support

    Usage:
        {% button "Plătește Factura" variant="success" hx_post="/billing/pay/" %}
        {% button "Adaugă Client" variant="primary" icon="plus" hx_get="/customers/add/" %}
        {% button "Șterge" variant="danger" hx_delete="/api/delete/123" hx_confirm="Ești sigur?" %}

    Args:
        text: Button text (supports Romanian diacritics)
        variant: primary|secondary|success|warning|danger|info|ghost|link|outline-primary|outline-danger|
            soft-warning|soft-danger|soft-secondary|inverse|bare (no look of its own: only the focus ring, the
            disabled styles and class_, for a control that keeps its own class string)
        size: xs|sm|md|lg|xl (not applied to bare)
        href: Link URL (creates <a> instead of <button>)
        type: Button type (button|submit|reset)
        hx_*: Full HTMX attribute support
        icon: Icon class name
        icon_right: Position icon on the right
        icon_size, icon_style, svg_class: the icon's catalog size (sm), outline or filled, and <svg> classes
        disabled: Disable button
        class_: Additional CSS classes
        attrs: Additional HTML attributes
    """

    # Use default configurations if not provided
    if config is None:
        config = ButtonConfig()
    if htmx is None:
        htmx = HTMXAttributes()

    _apply_arguments("button", kwargs, config, htmx, aliases=_BUTTON_ALIASES)
    if "formaction" in kwargs and kwargs["formaction"] is None:
        config.formaction = ""  # given but None: refused below, not skipped like other None arguments
    _check_button(config)

    # attrs may not add a second copy of an attribute an argument of this call already writes.
    owned = frozenset(
        attribute
        for attribute, value in (
            ("title", config.title),
            ("data-title", config.confirm_title),
            ("data-message", config.confirm_message),
            ("data-confirm-text", config.confirm_text),
            ("data-submit-form", config.submit_form),
            ("aria-label", config.aria_label),
            ("data-loading", config.loading and not (config.href and not config.disabled)),
            ("data-copy", config.data_copy),
            ("data-invoke", config.data_invoke),
            ("data-confirm", config.data_confirm),
            ("hx-include", htmx.hx_include),
        )
        if value
    )
    clean_attrs = serialize_button_attributes(config.attrs, owned)

    return {
        "text": text,
        "variant": config.variant,
        "size": config.size,
        "href": config.href,
        "type": config.type,
        "hx_get": htmx.hx_get,
        "hx_post": htmx.hx_post,
        "hx_put": htmx.hx_put,
        "hx_patch": htmx.hx_patch,
        "hx_delete": htmx.hx_delete,
        "hx_target": htmx.hx_target,
        "hx_swap": htmx.hx_swap,
        "hx_trigger": htmx.hx_trigger,
        "hx_confirm": htmx.hx_confirm,
        "hx_indicator": htmx.hx_indicator,
        "hx_push_url": htmx.hx_push_url,
        "hx_select": htmx.hx_select,
        "hx_include": htmx.hx_include,
        "hx_sync": htmx.hx_sync,
        "hx_boost": htmx.hx_boost,
        "hx_vals": htmx.hx_vals,
        "hx_headers": htmx.hx_headers,
        "icon": config.icon,
        "icon_right": config.icon_right,
        "disabled": config.disabled,
        "class": config.class_,
        "attrs": clean_attrs,
        "data_action": config.data_action,
        "data_copy": config.data_copy,
        "data_invoke": config.data_invoke,
        "data_confirm": config.data_confirm,
        "button_id": config.button_id,
        "confirm_title": config.confirm_title,
        "confirm_message": config.confirm_message,
        "confirm_text": config.confirm_text,
        "submit_form": config.submit_form,
        "title": config.title,
        "new_tab": config.new_tab,
        "loading": config.loading,
        "icon_only": config.icon_only,
        "aria_label": config.aria_label,
        "label_class": config.label_class,
        "formaction": config.formaction,
        "joined": config.joined,
        "alpine_click": config.alpine_click,
        "alpine_disabled": config.alpine_disabled,
        "alpine_show": config.alpine_show,
        "alpine_text": config.alpine_text,
        "hx_disabled_elt": htmx.hx_disabled_elt,
        "icon_size": config.icon_size,
        "icon_style": config.icon_style,
        "icon_class": _button_icon_class(config),
    }


@register.inclusion_tag("components/button.html")
def icon_button(icon: str, aria_label: str, /, **kwargs: Any) -> dict[str, Any]:
    """A {% button %} that shows only its icon. The name comes first and can't be blank; it is the tooltip too,
    unless title gives another.

    Usage:
        {% trans "Copy CUI" as copy_label %}{% icon_button "copy" copy_label variant="bare" data_copy=cui %}
    """
    _reject_unknown("icon_button", kwargs)
    kwargs.setdefault("title", aria_label)
    return button(aria_label, icon=icon, icon_only=True, aria_label=aria_label, **kwargs)


@register.inclusion_tag("components/toggle_badge.html")
def toggle_badge(  # noqa: PLR0913
    label: str,
    *,
    pressed: bool,
    on_text: str,
    off_text: str,
    on_variant: str = "success",
    off_variant: str = "secondary",
    hx_post: str = "",
    locked_reason: str = "",
    html_id: str = "",
    title: str = "",
) -> dict[str, Any]:
    """A flag shown as a badge that flips it in place: the endpoint at hx_post answers with this control again.

    label is the property ("Active") and stays the accessible name whatever the state; aria-pressed and the badge's
    on_text/off_text say the state. locked_reason disables it, shows why and leaves nothing that posts. html_id lets
    focus return to the new control after the swap. Always refused without either a local hx_post or a lock: it
    would look clickable and do nothing.

    Usage:
        {% toggle_badge active_label pressed=product.is_active on_text=active_label off_text=inactive_label
           hx_post=toggle_url html_id="active-x" %}
    """
    if not str(label).strip():
        raise template.TemplateSyntaxError("{% toggle_badge %} needs a non-blank label")
    if not locked_reason and not _is_path_on_this_site(str(hx_post or "")):
        raise template.TemplateSyntaxError(
            f"{{% toggle_badge %}} needs hx_post, a path on this site, or a locked_reason; got {hx_post!r}"
        )
    return {
        "label": label,
        "pressed": bool(pressed),
        "on_text": on_text,
        "off_text": off_text,
        "on_variant": on_variant,
        "off_variant": off_variant,
        "hx_post": hx_post,
        "locked_reason": locked_reason,
        "html_id": html_id,
        "title": title,
    }


# A disclosure reads the page's state through a plain property path, and names its region by a plain id.
_PROPERTY_PATH = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\Z")
_ELEMENT_ID = re.compile(r"[A-Za-z][\w-]*\Z")


@register.inclusion_tag("components/disclosure.html")
def disclosure(  # noqa: PLR0913
    controls: str,
    open_label: str,
    closed_label: str,
    *,
    expanded_expr: str,
    toggle_expr: str,
    icon: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """The button that shows and hides a region the page already shows and hides.

    The page keeps the state, and the region's own x-show stays its only owner: expanded_expr reads that state (a
    property path such as showAdvanced) and toggle_expr flips it. controls is the region's id. open_label is shown
    while the region is open (e.g. "Hide options"), closed_label while it is closed. class is the button's look.

    Usage:
        {% disclosure "advanced-options" hide_label show_label expanded_expr="showAdvanced"
           toggle_expr="showAdvanced = !showAdvanced" class="flex items-center text-sm text-blue-400" %}
    """
    _reject_unknown("disclosure", kwargs)
    if not (
        _ELEMENT_ID.fullmatch(str(controls))
        and str(open_label).strip()
        and str(closed_label).strip()
        and _PROPERTY_PATH.fullmatch(str(expanded_expr))
        and str(toggle_expr).strip()
        and (not icon or icon in _ICON_PATHS)
    ):
        raise template.TemplateSyntaxError(
            "{% disclosure %} needs a region id, two non-blank labels, a property path as expanded_expr, a "
            f"toggle_expr and a catalog icon if any; got controls={controls!r} expanded_expr={expanded_expr!r}"
        )
    return {
        "controls": controls,
        "open_label": open_label,
        "closed_label": closed_label,
        "expanded_expr": expanded_expr,
        "toggle_expr": toggle_expr,
        "icon": icon,
        "class": next((kwargs[name] for name in ("class", "class_", "css_class") if kwargs.get(name)), ""),
    }


# ===============================================================================
# TABS AND FILTER GROUPS
# ===============================================================================

_TAB_KINDS = ("tab", "filter")


class TablistNode(template.Node):
    """A named tablist or filter group around its {% tab %} tags, which read the group and the kind from it."""

    child_nodelists = ("nodelist_content",)

    def __init__(self, kwargs: dict[str, FilterExpression], nodelist_content: template.NodeList) -> None:
        self.kwargs = kwargs
        self.nodelist_content = nodelist_content

    def render(self, context: template.Context) -> str:
        resolved: dict[str, Any] = {key: value.resolve(context) for key, value in self.kwargs.items()}
        kind = resolved.get("kind") or "tab"
        group = str(resolved.get("group") or "")
        label = resolved.get("label") or ""
        if kind not in _TAB_KINDS or not str(label).strip() or (kind == "tab" and not _ELEMENT_ID.fullmatch(group)):
            raise template.TemplateSyntaxError(
                f"{{% tablist %}} needs a non-blank label, a kind of {_TAB_KINDS} and, for tabs, a plain group id; "
                f"got kind={kind!r} group={group!r}"
            )
        with context.update({"tablist_group": group, "tablist_kind": kind}):
            content_html = self.nodelist_content.render(context)
        assert context.template is not None, "tablist tag requires a template context"
        tablist_template = context.template.engine.get_template("components/tablist.html")
        with context.update(
            {
                "tl_label": label,
                "tl_role": "tablist" if kind == "tab" else "group",
                "tl_class": resolved.get("class") or "",
                "tl_content": content_html,  # NodeList.render() already returns SafeString
            }
        ):
            return tablist_template.render(context)  # nosemgrep: direct-use-of-jinja2 — Django Template.render()


@register.tag("tablist")
def do_tablist(parser: template.base.Parser, token: template.base.Token) -> TablistNode:
    """Block tag: {% tablist label=l group="account" class="flex" %}{% tab ... %}{% end_tablist %}."""
    bits = token.split_contents()
    remaining_bits = bits[1:]
    kwargs = django_token_kwargs(remaining_bits, parser)
    if remaining_bits:
        raise template.TemplateSyntaxError(f"{bits[0]} received an invalid argument: {remaining_bits[0]}")
    _reject_unknown("tablist", kwargs)
    nodelist = parser.parse(("end_tablist",))
    parser.delete_first_token()
    return TablistNode(kwargs, nodelist)


@register.inclusion_tag("components/tab.html", takes_context=True)
def tab(  # noqa: PLR0913
    context: template.Context,
    name: str,
    label: str,
    *,
    selected: bool = False,
    icon: str = "",
    count: int | str | None = None,
    badge: str = "",
    badge_variant: str = "success",
    active_class: str = "",
    inactive_class: str = "",
    alpine_click: str = "",
    alpine_pressed: str = "",
    alpine_class: str = "",
    data_action: str = "",
    data_select_name: str = "",
    data_select_value: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """One button of the {% tablist %} around it.

    kind="tab": the registered Alpine component `tabs` owns the selection; selected marks the first one, and the page
    gives each panel {% tab_panel_attrs %}. kind="filter": an aria-pressed button whose state belongs to whatever holds
    the filter value, either a delegated action (data_action, data_select_*) or the page's Alpine component
    (alpine_click, alpine_pressed, alpine_class).
    active_class/inactive_class are the two looks; count and badge join the label.
    """
    _reject_unknown("tab", kwargs)
    kind = context.get("tablist_kind")
    if kind not in _TAB_KINDS:
        raise template.TemplateSyntaxError("{% tab %} goes inside {% tablist %}")
    driven = bool(alpine_click or alpine_pressed or alpine_class or data_action)
    if not str(label).strip() or (icon and icon not in _ICON_PATHS):
        raise template.TemplateSyntaxError(f"{{% tab %}} needs a non-blank label and a catalog icon; got {icon!r}")
    if kind == "tab" and (not _ELEMENT_ID.fullmatch(str(name)) or driven):
        raise template.TemplateSyntaxError(f"{{% tab %}} of a tablist needs a plain name and no driver; got {name!r}")
    if kind == "filter" and not driven:
        raise template.TemplateSyntaxError("{% tab %} of a filter needs data_action or the alpine_* arguments")
    group = context.get("tablist_group")
    return {
        "kind": kind,
        "name": name,
        "label": label,
        "selected": bool(selected),
        "tab_id": f"{group}-tab-{name}",
        "panel_id": f"{group}-panel-{name}",
        "icon": icon,
        "count": count,
        "show_count": count not in (None, ""),
        "badge": badge,
        "badge_variant": badge_variant,
        "active_class": active_class,
        "inactive_class": inactive_class,
        "class": next((kwargs[key] for key in ("class", "class_", "css_class") if kwargs.get(key)), ""),
        "alpine_click": alpine_click,
        "alpine_pressed": alpine_pressed,
        "alpine_class": alpine_class,
        "data_action": data_action,
        "data_select_name": data_select_name,
        "data_select_value": data_select_value,
    }


@register.simple_tag
def tab_panel_attrs(name: str, *, group: str, selected: bool = False) -> str:
    """The attributes that make an element the tabpanel of {% tab name %}; the `tabs` component is its only owner."""
    if not (_ELEMENT_ID.fullmatch(str(name)) and _ELEMENT_ID.fullmatch(str(group))):
        raise template.TemplateSyntaxError(f"{{% tab_panel_attrs %}} needs plain ids; got {name!r}, group={group!r}")
    attributes = format_html(
        'id="{}-panel-{}" role="tabpanel" aria-labelledby="{}-tab-{}" tabindex="0" data-tab-panel="{}" '
        'x-show="isPanel($el)"',
        group,
        name,
        group,
        name,
        name,
    )
    return attributes if selected else format_html("{} x-cloak", attributes)


# The attributes input.html writes itself from its own arguments: `attrs` never adds a second copy.
_INPUT_OWNED_ATTRIBUTES = frozenset(
    {
        "id",
        "name",
        "value",
        "type",
        "placeholder",
        "required",
        "disabled",
        "readonly",
        "maxlength",
        "rows",
        "min",
        "max",
        "step",
        "pattern",
        "autocomplete",
        "autofocus",
        "multiple",
        "accept",
        "aria-label",
        "aria-invalid",
        "aria-describedby",
    }
)


def _input_owned_attributes(htmx: HTMXAttributes, data_attrs: Mapping[str, object]) -> frozenset[str]:
    """What the field writes itself this call: the fixed set, its hx-include, and each data_attrs name."""
    owned = set(_INPUT_OWNED_ATTRIBUTES) | {f"data-{str(key).lower()}" for key in data_attrs}
    if htmx.hx_include:
        owned.add("hx-include")
    return frozenset(owned)


@register.inclusion_tag("components/input.html")
def input_field(
    name: str, *, config: InputConfig | None = None, htmx: HTMXAttributes | None = None, **kwargs: Any
) -> dict[str, Any]:
    """
    Romanian hosting provider input component with HTMX support

    Usage:
        {% input_field "email" label="Email" input_type="email" required=True %}
        {% input_field "search" label="Căutare client" icon_left="search" hx_get="/customers/search/" hx_trigger="keyup changed delay:300ms" %}
    """

    # Use default configurations if not provided
    if config is None:
        config = InputConfig()
    if htmx is None:
        htmx = HTMXAttributes()

    _apply_arguments("input_field", kwargs, config, htmx)

    # Auto-generate ID if not provided
    if not config.html_id:
        config.html_id = f"input-{name}"
    data_attrs = sanitize_data_attrs(config.data_attrs)

    return {
        "name": name,
        "input_type": config.input_type,
        "checked": config.checked,
        "value": config.value,
        "label": config.label,
        "placeholder": config.placeholder,
        "required": config.required,
        "disabled": config.disabled,
        "readonly": config.readonly,
        "error": config.error,
        "help_text": config.help_text,
        "icon_left": config.icon_left,
        "icon_right": config.icon_right,
        "css_class": config.css_class,
        "html_id": config.html_id,
        "hx_get": htmx.hx_get,
        "hx_post": htmx.hx_post,
        "hx_trigger": htmx.hx_trigger,
        "hx_target": htmx.hx_target,
        "hx_swap": htmx.hx_swap,
        "hx_include": htmx.hx_include,
        "hx_sync": htmx.hx_sync,
        "hx_indicator": htmx.hx_indicator,
        "hx_vals": htmx.hx_vals,
        "hx_headers": htmx.hx_headers,
        "options": config.options,
        "romanian_validation": config.romanian_validation,
        "has_error": bool(config.error),
        "min": config.min,
        "max": config.max,
        "step": config.step,
        "maxlength": config.maxlength,
        "pattern": config.pattern,
        "autocomplete": config.autocomplete,
        "autofocus": config.autofocus,
        "rows": config.rows,
        "multiple": config.multiple,
        "data_attrs": data_attrs,
        "attrs": serialize_button_attributes(config.attrs, _input_owned_attributes(htmx, data_attrs)),
        "accept": config.accept,
        "aria_label": config.aria_label,
        "container_class": config.container_class,
        "help_text_below": config.help_text_below,
    }


@register.inclusion_tag("components/checkbox.html")
def checkbox_field(
    name: str, *, config: CheckboxConfig | None = None, htmx: HTMXAttributes | None = None, **kwargs: Any
) -> dict[str, Any]:
    """
    Romanian hosting provider checkbox component with proper text centering

    Usage:
        {% checkbox_field "agree_terms" label="I agree to the terms and conditions" required=True %}
        {% checkbox_field "marketing_consent" label="Send me updates" help_text="Optional newsletter subscription" %}
        {% checkbox_field "confirm_action" label="I understand this action" variant="warning" %}

    Args:
        name: Checkbox input name
        label: Checkbox label text (Romanian text supported)
        value: Checkbox value (default: "on")
        checked: Initial checked state
        required: Mark as required field
        disabled: Disable the checkbox
        error: Error message to display
        help_text: Additional help text below label
        variant: primary|success|warning|danger (affects colors)
        css_class: Additional CSS classes for checkbox
        container_class: Additional CSS classes for container
        html_id: Custom HTML ID (auto-generated if not provided)
        hx_*: HTMX attributes for dynamic behavior
        data_attrs: Dictionary of data attributes
    """

    # Use default configurations if not provided
    if config is None:
        config = CheckboxConfig()
    if htmx is None:
        htmx = HTMXAttributes()

    _apply_arguments("checkbox_field", kwargs, config, htmx)

    # Auto-generate ID if not provided
    if not config.html_id:
        config.html_id = f"checkbox-{name}"

    # Default value for checkboxes
    if not config.value:
        config.value = "on"

    return {
        "name": name,
        "label": config.label,
        "value": config.value,
        "checked": config.checked,
        "required": config.required,
        "disabled": config.disabled,
        "error": config.error,
        "help_text": config.help_text,
        "variant": config.variant,
        "css_class": config.css_class,
        "container_class": config.container_class,
        "html_id": config.html_id,
        "hx_get": htmx.hx_get,
        "hx_post": htmx.hx_post,
        "hx_trigger": htmx.hx_trigger,
        "hx_target": htmx.hx_target,
        "hx_swap": htmx.hx_swap,
        "data_attrs": config.data_attrs or {},
    }


@register.inclusion_tag("components/alert.html")
def alert(message: str, *, config: AlertConfig | None = None, **kwargs: Any) -> dict[str, Any]:
    """
    Romanian hosting provider alert component

    Usage:
        {% alert "Factura a fost emisă cu succes!" variant="success" dismissible=True %}
        {% alert "Clientul nu are un VAT ID valid" variant="warning" title="Atenție" %}
    """
    # Use default configuration if not provided
    if config is None:
        config = AlertConfig()

    _apply_arguments("alert", kwargs, config)

    return {
        "message": message,
        "variant": config.variant,
        "title": config.title,
        "dismissible": config.dismissible,
        "show_icon": config.show_icon,
        "css_class": config.css_class,
        "html_id": config.html_id,
    }


# ===============================================================================
# FORM-FIELD BRIDGE TAGS (A.1) — Accept Django BoundField objects
# ===============================================================================


@register.inclusion_tag("components/input.html")
def form_field(field: BoundField, *, icon_left: str | None = None, **kwargs: str) -> dict[str, object]:
    """
    Bridge tag: renders a Django BoundField via the {% input_field %} component.

    Usage:
        {% form_field form.email icon_left="mail" %}
        {% form_field form.password icon_left="lock" placeholder="Enter password" %}
        {% form_field form.customer_type %}   {# select widget auto-detected #}
    """
    _reject_unknown("form_field", kwargs)
    widget = field.field.widget
    name: str = field.html_name
    html_id: str = field.id_for_label or f"id_{name}"

    # ── Detect input_type from widget class ──
    input_type = "text"
    if isinstance(widget, Textarea):
        input_type = "textarea"
    elif isinstance(widget, Select):
        input_type = "select"
    elif isinstance(widget, CheckboxInput):
        input_type = "checkbox"
    else:
        # Honour widget.input_type (email, password, number, etc.)
        wt = widget.attrs.get("type", getattr(widget, "input_type", "text"))
        if wt:
            input_type = wt

    # ── Build options list for <select> ──
    options: list[dict[str, Any]] | None = None
    if input_type == "select":
        # choices is list of (value, label) tuples
        choices = getattr(field.field, "choices", [])
        selected = (
            {str(value) for value in (field.value() or [])}
            if getattr(widget, "allow_multiple_selected", False)
            else {str(field.value())}
        )
        options = [{"value": str(v), "label": str(lbl), "selected": str(v) in selected} for v, lbl in choices]

    # ── Extract first error (if any) ──
    first_error: str | None = None
    if field.errors:
        first_error = str(field.errors[0])

    # ── Current value ──
    # Match PasswordInput: redisplay a secret only when explicitly enabled.
    value_str: str | None = None
    if not isinstance(widget, PasswordInput) or widget.render_value:
        formatted_value = widget.format_value(field.value())
        value_str = str(formatted_value) if formatted_value is not None else ""

    # ── Label text ──
    label = str(field.label) if field.label else None

    # ── Help text ──
    help_text = str(field.help_text) if field.help_text else None

    return {
        "min": widget.attrs.get("min", getattr(field.field, "min_value", None)),
        "max": widget.attrs.get("max", getattr(field.field, "max_value", None)),
        "step": widget.attrs.get(
            "step", "any" if input_type == "number" and hasattr(field.field, "decimal_places") else None
        ),
        "name": name,
        "input_type": input_type,
        "multiple": getattr(widget, "allow_multiple_selected", False),
        "value": value_str,
        "label": label,
        "placeholder": kwargs.get("placeholder", getattr(widget, "attrs", {}).get("placeholder", "")),
        "required": field.field.required,
        "disabled": kwargs.get("disabled", False),
        "readonly": kwargs.get("readonly", False),
        "error": first_error,
        "help_text": help_text,
        "icon_left": icon_left,
        "icon_right": kwargs.get("icon_right"),
        "css_class": kwargs.get("css_class", ""),
        "html_id": html_id,
        "autocomplete": kwargs.get("autocomplete", getattr(widget, "attrs", {}).get("autocomplete", "")),
        "autofocus": kwargs.get("autofocus", getattr(widget, "attrs", {}).get("autofocus", False)),
        "hx_get": "",
        "hx_post": "",
        "hx_trigger": "",
        "hx_target": "",
        "hx_swap": "",
        "options": options,
        "romanian_validation": False,
        "has_error": bool(first_error),
        "container_class": kwargs.get("container_class", ""),
        "help_text_below": None,
    }


@register.inclusion_tag("components/checkbox.html")
def form_checkbox(field: Any, **kwargs: Any) -> dict[str, Any]:
    """
    Bridge tag: renders a Django BoundField checkbox via {% checkbox_field %}.

    Usage:
        {% form_checkbox form.remember_me %}
        {% form_checkbox form.marketing_consent %}
    """
    _reject_unknown("form_checkbox", kwargs)
    name: str = field.html_name
    html_id: str = field.id_for_label or f"id_{name}"

    first_error: str | None = None
    if field.errors:
        first_error = str(field.errors[0])

    label = str(field.label) if field.label else None
    help_text = str(field.help_text) if field.help_text else None

    # Determine checked state
    value = field.value()
    checked = bool(value) if value is not None else False

    return {
        "name": name,
        "label": kwargs.get("label", label),
        "value": "on",
        "checked": checked,
        "required": field.field.required,
        "disabled": kwargs.get("disabled", False),
        "error": first_error,
        "help_text": help_text,
        "variant": kwargs.get("variant", "primary"),
        "css_class": kwargs.get("css_class", ""),
        "container_class": kwargs.get("container_class", ""),
        "html_id": html_id,
        "hx_get": "",
        "hx_post": "",
        "hx_trigger": "",
        "hx_target": "",
        "hx_swap": "",
        "data_attrs": kwargs.get("data_attrs", {}),
    }


@register.inclusion_tag("components/form_error_summary.html")
def form_error_summary(form: Any) -> dict[str, Any]:
    """
    Render a top-of-form error summary (non-field errors + all field errors).

    Usage:
        {% form_error_summary form %}
    """
    errors: list[str] = []

    # Non-field errors first
    if hasattr(form, "non_field_errors"):
        errors.extend(str(err) for err in form.non_field_errors())

    # Then field-level errors
    if hasattr(form, "errors"):
        for field_name, field_errors in form.errors.items():
            if field_name != "__all__":
                errors.extend(str(err) for err in field_errors)

    return {"errors": errors, "has_errors": bool(errors)}


@register.inclusion_tag("components/modal.html")
def modal(modal_id: str, title: str, *, config: ModalConfig | None = None, **kwargs: Any) -> dict[str, Any]:
    """
    HTMX modal component for Romanian business workflows

    Usage:
        {% modal "invoice-modal" "Factură Nouă" size="lg" %}
        {% modal "confirm-delete" "Confirmare Ștergere" size="sm" %}

    The dialog element's id is ``modal-<modal_id>`` unless ``html_id`` names one: an opener passes that
    id (``data-modal-id="modal-confirm-delete"``). The heading is ``<id>-title`` and labels the dialog.

    Args:
        modal_id: Unique identifier for the modal
        title: Modal title (Romanian text)
        size: sm|md|lg|xl|full
        closable: Show close button
        backdrop_dismiss: Close on backdrop click
        css_class: Additional CSS classes
    """
    # Use default configuration if not provided
    if config is None:
        config = ModalConfig()

    _apply_arguments("modal", kwargs, config)

    # Always resolve a concrete DOM id so JS open/close hooks target the same element.
    resolved_html_id = config.html_id or f"modal-{modal_id or 'default'}"

    return {
        "modal_id": modal_id,
        "title": title,
        "size": config.size,
        "closeable": config.closeable,
        "show_footer": config.show_footer,
        "show_cancel": config.show_cancel,
        "content": config.content,
        "css_class": config.css_class,
        "html_id": resolved_html_id,
    }


# ===============================================================================
# PAGE-SHELL PRIMITIVES (B.1) — Reusable layout blocks
# ===============================================================================


@dataclass
class PageHeaderConfig:
    """Parameter object for page_header block tag."""

    title: str = ""
    subtitle: str = ""
    icon: str = ""
    css_class: str = ""


class PageHeaderNode(template.Node):
    """Renders a page header with an actions slot between the opening and closing tags."""

    child_nodelists = ("nodelist_actions",)

    def __init__(
        self,
        kwargs: dict[str, FilterExpression],
        nodelist_actions: template.NodeList,
    ) -> None:
        self.kwargs = kwargs
        self.nodelist_actions = nodelist_actions

    def render(self, context: template.Context) -> str:
        resolved: dict[str, Any] = {k: v.resolve(context) for k, v in self.kwargs.items()}
        actions_html = self.nodelist_actions.render(context)

        assert context.template is not None, "page_header tag requires a template context"
        t = context.template.engine.get_template("components/page_header.html")
        with context.update(
            {
                "ph_title": resolved.get("title", ""),
                "ph_subtitle": resolved.get("subtitle", ""),
                "ph_icon": resolved.get("icon", ""),
                "ph_css_class": resolved.get("css_class", ""),
                "ph_actions": mark_safe(actions_html),  # noqa: S308  — rendered from Django templates, not user input
            }
        ):
            return t.render(context)  # nosemgrep: direct-use-of-jinja2 — Django Template.render(), not Jinja2


@register.tag("page_header")
def do_page_header(parser: template.base.Parser, token: template.base.Token) -> PageHeaderNode:
    """
    Block tag for standardized page headers with actions slot.

    Usage:
        {% page_header title="Invoice #001" subtitle="Invoice details" icon="document" %}
          <a href="/pdf/">Download PDF</a>
          {% button "Edit" variant="primary" %}
        {% end_page_header %}

        {# Minimal — no actions #}
        {% page_header title="Dashboard" subtitle="Welcome back" %}{% end_page_header %}
    """
    bits = token.split_contents()
    remaining_bits = bits[1:]
    kwargs = django_token_kwargs(remaining_bits, parser)
    if remaining_bits:
        raise template.TemplateSyntaxError(f"{bits[0]} received an invalid argument: {remaining_bits[0]}")
    _reject_unknown("page_header", kwargs)

    nodelist = parser.parse(("end_page_header",))
    parser.delete_first_token()
    return PageHeaderNode(kwargs, nodelist)


class SectionCardNode(template.Node):
    """Renders a section card with a content slot between opening and closing tags."""

    child_nodelists = ("nodelist_content", "nodelist_actions")

    def __init__(
        self,
        kwargs: dict[str, FilterExpression],
        nodelist_content: template.NodeList,
        nodelist_actions: template.NodeList | None = None,
    ) -> None:
        self.kwargs = kwargs
        self.nodelist_content = nodelist_content
        self.nodelist_actions = nodelist_actions or template.NodeList()

    def render(self, context: template.Context) -> str:
        resolved: dict[str, Any] = {k: v.resolve(context) for k, v in self.kwargs.items()}
        content_html = self.nodelist_content.render(context)
        actions_html = self.nodelist_actions.render(context)

        assert context.template is not None, "section_card tag requires a template context"
        t = context.template.engine.get_template("components/section_card.html")
        with context.update(
            {
                "sc_title": resolved.get("title", ""),
                "sc_icon": resolved.get("icon", ""),
                "sc_collapsible": resolved.get("collapsible", False),
                "sc_open": resolved.get("open"),  # True or False sets the first state; unset keeps it open
                "sc_padding": resolved.get("padding", "p-6"),
                "sc_css_class": resolved.get("css_class", ""),
                "sc_html_id": resolved.get("html_id", ""),
                "sc_actions": actions_html,  # NodeList.render() already returns SafeString
                "sc_content": mark_safe(content_html),  # noqa: S308
            }
        ):
            return t.render(context)  # nosemgrep: direct-use-of-jinja2 — Django Template.render(), not Jinja2


@register.tag("section_card")
def do_section_card(parser: template.base.Parser, token: template.base.Token) -> SectionCardNode:
    """
    Block tag for standardized section cards with titled headers.

    Usage:
        {% section_card title="Customer Details" icon="user" %}
          <p>Card content here...</p>
        {% end_section_card %}

        {# Header actions beside the title (#787): #}
        {% section_card title="Plan" %}
          {% section_card_actions %}<a href="...">Change plan</a>{% end_section_card_actions %}
          <p>Card content here...</p>
        {% end_section_card %}

        {% section_card title="Line Items" icon="clipboard" collapsible=True padding="p-4 sm:p-6" %}
          <table>...</table>
        {% end_section_card %}
    """
    bits = token.split_contents()
    remaining_bits = bits[1:]
    kwargs = django_token_kwargs(remaining_bits, parser)
    if remaining_bits:
        raise template.TemplateSyntaxError(f"{bits[0]} received an invalid argument: {remaining_bits[0]}")
    _reject_unknown("section_card", kwargs)

    content = parser.parse(("section_card_actions", "end_section_card"))
    actions = template.NodeList()
    if parser.next_token().contents == "section_card_actions":
        actions = parser.parse(("end_section_card_actions",))
        parser.delete_first_token()
        content.extend(parser.parse(("end_section_card",)))
        parser.delete_first_token()
    return SectionCardNode(kwargs, content, actions)


@register.inclusion_tag("components/stat_tile.html")
def stat_tile(  # noqa: PLR0913
    label: str,
    value: str,
    *,
    icon: str = "",
    meta: str = "",
    trend: str = "",
    variant: str = "default",
    css_class: str = "",
) -> dict[str, Any]:
    """
    Stat metric tile for dashboards and detail pages.

    Usage:
        {% stat_tile "Total Due" "1.234,56 RON" icon="currency" variant="warning" meta="Due: 15.03.2026" %}
        {% stat_tile "Active Services" "12" icon="server" variant="success" %}
        {% stat_tile "Open Tickets" "3" icon="chat" trend="+2" %}
    """
    return {
        "label": label,
        "value": value,
        "icon": icon,
        "meta": meta,
        "trend": trend,
        "variant": variant,
        "css_class": css_class,
    }


# ===============================================================================
# SERVICE PAGE COMPONENTS (#787): USAGE METER, LABEL-AND-VALUE LIST, ATTENTION LIST
# ===============================================================================

# The meter's tone per #783 warning level; the words live in usage_meter.html (the shared catalog).
_METER_TONES = {80: "warning", 95: "danger", 100: "danger"}


def _reading(value: object) -> float | None:
    """A measured number, or None for a missing one ("" from an absent key, None, text). Zero is a reading."""
    if isinstance(value, bool) or not isinstance(value, int | float | Decimal):
        return None
    return float(value)


def _meter_number(value: float | None) -> str:
    """A reading as people write it: at most two decimals, no trailing zeros ("10", "7.1"), in the locale's form."""
    if value is None:
        return ""
    number = Decimal(str(round(value, 2))).normalize()
    if number == number.to_integral():
        number = number.quantize(Decimal(1))
    return number_format(number, use_l10n=True)


@register.inclusion_tag("components/usage_meter.html", takes_context=True)
def usage_meter(  # noqa: PLR0913 -- one meter, every reading input explicit
    context: template.Context,
    label: str,
    used: object,
    limit: object,
    unit: str,
    *,
    resource: str = "disk",
    condition: int | None = None,
    available: bool = True,
    as_of: object = None,
    state: str = "",
    html_id: str = "",
) -> dict[str, Any]:
    """
    One allowance as a meter: label, "used of limit unit", and #783's state word at 80, 95 and 100%.

    The limit follows the hosting API: a positive number is the allowance, 0 is unlimited, and None
    (or no value) is unknown. A missing reading shows "Unavailable", never zero; a measured 0 is shown.
    The state comes from the API's `condition` (#783's level), so colour never stands alone and this
    component keeps no thresholds. The request is passed on so the reading time uses its time zone.
    The reading time is a date and a time, and `state` is the API's reading state: "stale" says so.

    Usage:
        {% usage_meter _("Storage") 7.1 10 "GB" resource="disk" condition=80 as_of=reading_time state="fresh" %}
    """
    reading = _reading(used)
    allowance = _reading(limit)
    known = bool(available) and reading is not None
    if allowance is None or allowance < 0:
        limit_kind = "unknown"
    elif allowance == 0:
        limit_kind = "unlimited"
    else:
        limit_kind = "finite"
    percent = None
    if known and limit_kind == "finite":
        percent = max(0, min(100, round(cast(float, reading) / cast(float, allowance) * 100)))
    level = condition if known and limit_kind == "finite" and condition in (80, 95, 100) else None
    return {
        "request": context.get("request"),
        "label": label,
        "used": _meter_number(reading),
        "limit": _meter_number(allowance),
        "unit": unit,
        "known": known,
        "limit_kind": limit_kind,
        "percent": percent,
        "resource": "bandwidth" if resource == "bandwidth" else "disk",
        "level": level,
        "tone": _METER_TONES.get(level or 0, "neutral"),
        "as_of": as_of,
        # The <time datetime> attribute needs ISO 8601; a datetime would render in the display format.
        "as_of_iso": as_of.isoformat() if isinstance(as_of, datetime) else as_of,
        "stale": state == "stale",
        "html_id": html_id,
    }


@register.inclusion_tag("components/detail_list.html")
def detail_list(rows: list[Mapping[str, Any]], *, css_class: str = "") -> dict[str, Any]:
    """
    Rows of label and value, with an optional copy action, aligned the same wherever they are used.

    Each row: {"label": ..., "value": ..., "mono": bool, "copyable": bool, "html_id": str}. A row whose
    value is empty shows a dash. Values are escaped; nothing here renders HTML from data. (Not "copy":
    a template reads a missing key as the dict's own copy method, which is always true.)

    Usage:
        {% detail_list rows %}
    """
    return {"rows": rows, "css_class": css_class}


@register.inclusion_tag("components/attention_list.html")
def attention_list(conditions: list[Any], *, title: str = "", html_id: str = "attention") -> dict[str, Any]:
    """
    The "Needs your attention" region: one row per condition, in the order given; nothing when empty.

    A condition has severity ("critical", "warning", "info"), message, an optional consequence, and one
    action (cta_text, cta_url): an `AccountCondition` or a mapping with those names. The severity is
    also written as text for screen readers.

    Usage:
        {% attention_list conditions %}
    """
    rows = []
    for condition in conditions or []:
        read = condition.get if isinstance(condition, Mapping) else lambda name, c=condition: getattr(c, name, "")
        rows.append(
            {
                "severity": read("severity") or "info",
                "message": read("message") or "",
                "consequence": read("consequence") or "",
                "cta_text": read("cta_text") or "",
                "cta_url": read("cta_url") or "",
            }
        )
    # An empty title shows the template's "Needs your attention" (the shared catalog translates it).
    return {"rows": rows, "title": title, "html_id": html_id}


@register.inclusion_tag("components/empty_state.html")
def empty_state(  # noqa: PLR0913
    title: str,
    *,
    icon: str = "inbox",
    body: str = "",
    action_url: str = "",
    action_text: str = "",
    css_class: str = "",
) -> dict[str, Any]:
    """
    Empty state placeholder for lists and tables with no data.

    Usage:
        {% empty_state "No invoices" icon="document" body="No invoices issued yet." action_url="/orders/" action_text="Browse products" %}
        {% empty_state "No tickets" icon="chat" body="You haven't opened any support tickets." %}
    """
    return {
        "title": title,
        "icon": icon,
        "body": body,
        "action_url": action_url,
        "action_text": action_text,
        "css_class": css_class,
    }


# ===============================================================================
# STATUS LABEL / VARIANT / ICON MAPPING (B.3)
# ===============================================================================

# ⚡ O(1) lookup — human-readable labels for statuses that don't title-case well
_STATUS_LABEL_MAP: dict[str, str | _StrPromise] = {
    "waiting_on_customer": _("Waiting on You"),
    "in_progress": _("In Progress"),
    "not_consented": _("Not Consented"),
    "not consented": _("Not Consented"),
    # Order lifecycle statuses (renamed in Phase A)
    "awaiting_payment": _("Awaiting Payment"),
    "in_review": _("Under Review"),
    "provisioning": _("Provisioning"),
}

# ⚡ O(1) lookup — all known statuses across billing, services, orders, tickets
_STATUS_VARIANT_MAP: dict[str, str] = {
    # Positive / completed
    "active": "success",
    "paid": "success",
    "healthy": "success",
    "accepted": "success",
    "completed": "success",
    "resolved": "success",
    "granted": "success",
    "converted": "success",
    "enabled": "success",
    "consented": "success",
    # Warning / pending
    "pending": "warning",
    "awaiting_payment": "warning",
    "overdue": "danger",
    "warning": "warning",
    "waiting": "warning",
    "waiting_on_customer": "warning",
    "processing": "info",
    "in_review": "warning",
    "not consented": "danger",
    # Informational / in-progress
    "draft": "info",
    "issued": "primary",
    "sent": "primary",
    "open": "primary",
    "in_progress": "primary",
    "in progress": "primary",
    "provisioning": "primary",
    # Negative / cancelled
    "cancelled": "danger",
    "suspended": "danger",
    "terminated": "secondary",
    "expired": "danger",
    "void": "secondary",
    "refunded": "warning",
    "error": "danger",
    "revoked": "danger",
    # Neutral / unknown
    "closed": "secondary",
    "inactive": "secondary",
    "unknown": "secondary",
    # Customer membership roles
    "owner": "success",
    "billing": "primary",
    "tech": "info",
    "viewer": "secondary",
}

# ⚡ O(1) lookup — status → icon name (subset with meaningful icons)
_STATUS_ICON_MAP: dict[str, str] = {
    "active": "check",
    "paid": "check",
    "completed": "check",
    "resolved": "check",
    "granted": "check",
    "enabled": "check",
    "healthy": "check",
    "consented": "check",
    "pending": "clock",
    "awaiting_payment": "clock",
    "waiting": "clock",
    "waiting_on_customer": "clock",
    "processing": "clock",
    "in_review": "alert",
    "expired": "clock",
    "overdue": "alert",
    "warning": "alert",
    "suspended": "ban",
    "cancelled": "x",
    "terminated": "x",
    "error": "alert",
    "revoked": "x",
    "provisioning": "lightning",
    "open": "mail",
    "in_progress": "lightning",
    "in progress": "lightning",
    "draft": "edit",
    "sent": "mail",
    "closed": "x",
}


@register.filter
def status_variant(status: str) -> str:
    """
    Map any status string to a badge variant name.

    Usage:
        {% badge service.status_display variant=service.status|status_variant %}
        {% badge ticket.status_display variant=ticket.status|status_variant rounded="full" %}

    Returns: primary|secondary|success|warning|danger|info|default
    """
    if not status:
        return "secondary"
    return _STATUS_VARIANT_MAP.get(status.lower().strip(), "secondary")


@register.filter
def status_icon(status: str) -> str:
    """
    Map a status string to an icon name for use with {% badge %}.

    Usage:
        {% badge service.status|status_label variant=service.status|status_variant icon=service.status|status_icon %}

    Returns: icon name string or "" if no icon mapped
    """
    if not status:
        return ""
    return _STATUS_ICON_MAP.get(status.lower().strip(), "")


@register.filter
def status_label(status: str) -> str:
    """
    Return a human-readable display label for a raw status code.

    Handles underscore-separated codes (e.g. "waiting_on_customer" → "Waiting on You")
    and falls back to title-cased output for unmapped statuses.

    Usage:
        {% badge ticket.status|status_label variant=ticket.status|status_variant %}
    """
    if not status:
        return ""
    key = status.lower().strip()
    mapped = _STATUS_LABEL_MAP.get(key)
    if mapped:
        return str(mapped)
    return status.replace("_", " ").title()


@register.filter
def as_select_options(choices: Iterable[tuple[Any, Any]]) -> list[dict[str, Any]]:
    """
    Convert Django's classic (value, label) CHOICES tuples into the {value, label} dicts
    {% input_field type="select" options=... %} expects.

    Several view-level CHOICES constants (e.g. INVOICE_STATUS_CHOICES) are shared with code
    that iterates them as tuples (`for value, label in CHOICES`), so they can't just be
    redefined as dicts - a second consumer would break. This filter bridges the two shapes at
    the one call site that needs dicts, without changing the constant everyone else reads.

    Usage:
        {% input_field "status" input_type="select" options=status_choices|as_select_options %}
    """
    return [{"value": value, "label": label} for value, label in choices]


@register.inclusion_tag("components/table.html")
def data_table(
    headers: list[str], rows: list[list[Any]], *, config: DataTableConfig | None = None, **kwargs: Any
) -> dict[str, Any]:
    """
    Romanian data table component with sorting and pagination

    Usage:
        {% data_table headers=invoice_headers rows=invoice_data sortable=True %}

    Args:
        headers: List of column headers
        rows: List of row data
        sortable: Enable column sorting
        searchable: Enable search functionality
        pagination: Enable pagination
        actions: List of row actions
        css_class: Additional CSS classes
        empty_message: Message when no data
    """
    # Use default configuration if not provided
    if config is None:
        config = DataTableConfig()

    _apply_arguments("data_table", kwargs, config)

    pagination_obj = kwargs.get("pagination_obj")
    if pagination_obj is None and not isinstance(config.pagination, bool):
        pagination_obj = config.pagination

    show_actions = bool(config.actions)
    if "show_actions" in kwargs:
        show_actions = bool(kwargs["show_actions"])

    return {
        "headers": headers,
        "rows": rows,
        "sortable": config.sortable,
        "searchable": config.searchable,
        "pagination": pagination_obj,
        "show_actions": show_actions,
        "actions": config.actions or [],
        "css_class": config.css_class,
        "empty_message": config.empty_message,
        "has_data": bool(rows),
    }


@register.inclusion_tag("components/toast.html")
def toast(
    message: str,
    *,
    variant: str = "info",
    dismissible: bool = True,
    auto_dismiss: int = 5000,
    toast_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """
    Romanian notification toast component

    Usage:
        {% toast "Factura a fost salvată cu succes!" variant="success" %}
        {% toast "Eroare la procesarea plății." variant="error" %}

    Args:
        message: Toast message (Romanian text)
        variant: success|error|warning|info
        dismissible: Show close button
        auto_dismiss: Auto-dismiss after milliseconds (0 = no auto-dismiss)
        toast_id: Unique identifier
    """
    _reject_unknown("toast", kwargs)
    return {
        "message": message,
        "variant": variant,
        "dismissible": dismissible,
        "auto_dismiss": auto_dismiss,
        "toast_id": toast_id,
    }


@register.inclusion_tag("components/card.html")
def card(
    title: str | None = None,
    *,
    subtitle: str | None = None,
    footer: str | None = None,
    css_class: str = "",
    actions: list[dict[str, Any]] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """
    Romanian business card component

    Usage:
        {% card title="Informații Client" subtitle="Date de contact" %}
        {% card title="Statistici Server" actions=server_actions %}

    Args:
        title: Card title (Romanian text)
        subtitle: Card subtitle
        footer: Card footer content
        css_class: Additional CSS classes
        actions: List of card actions
    """
    _reject_unknown("card", kwargs)
    return {
        "title": title,
        "subtitle": subtitle,
        "footer": footer,
        "css_class": css_class,
        "actions": actions or [],
        "has_header": bool(title or subtitle or actions),
        "has_footer": bool(footer),
    }


@register.inclusion_tag("components/breadcrumb.html")
def breadcrumb(
    items: list[dict[str, Any]], *, css_class: str = "", separator: str = "/", **kwargs: Any
) -> dict[str, Any]:
    """
    Romanian navigation breadcrumb component

    Usage:
        {% breadcrumb breadcrumb_items %}

    Args:
        items: List of breadcrumb items with 'text' and optional 'url'
        css_class: Additional CSS classes
        separator: Breadcrumb separator character
    """
    _reject_unknown("breadcrumb", kwargs)
    return {
        "items": items,
        "css_class": css_class,
        "separator": separator,
    }


_ICON_PATHS: dict[str, str | tuple[str, ...]] = {
    "dashboard": "M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6",
    "invoices": "M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z",
    "services": "M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01",
    "tickets": "M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z",
    "settings": (
        "M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.066 2.573c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.573 1.066c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.066-2.573c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z",
        "M15 12a3 3 0 11-6 0 3 3 0 016 0z",
    ),
    "logout": "M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1",
    "check": "M5 13l4 4L19 7",
    "stop": (
        "M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
        "M9 10a1 1 0 011-1h4a1 1 0 011 1v4a1 1 0 01-1 1h-4a1 1 0 01-1-1v-4z",
    ),
    "play": (
        "M14.752 11.168l-3.197-2.132A1 1 0 0010 9.87v4.263a1 1 0 001.555.832l3.197-2.132a1 1 0 000-1.664z",
        "M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    ),
    "success": "M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z",
    "x": "M6 18L18 6M6 6l12 12",
    "close": "M6 18L18 6M6 6l12 12",
    "warning": "M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z",
    "alert-triangle": "M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z",
    "clock": "M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z",
    "lightning": "M13 10V3L4 14h7v7l9-11h-7z",
    "bell": "M15 17h5l-1.405-1.405A2.032 2.032 0 0 1 18 14.158V11a6.002 6.002 0 0 0-4-5.659V4a2 2 0 1 0-4 0v1.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0a3 3 0 1 1-6 0m6 0H9",
    "users": "M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z",
    "user": "M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z",
    "building": "M19 21V5a2 2 0 00-2-2H7a2 2 0 00-2 2v16m14 0h2m-2 0h-5m-9 0H3m2 0h5M9 7h1m-1 4h1m4-4h1m-1 4h1m-2 10v-5a1 1 0 00-1-1h-2a1 1 0 00-1 1v5m4 0H9",
    "document": "M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z",
    "folder-open": "M5 19a2 2 0 01-2-2V7a2 2 0 012-2h4l2 2h4a2 2 0 012 2v1M5 19h14a2 2 0 002-2v-5a2 2 0 00-2-2H9a2 2 0 00-2 2v5a2 2 0 01-2 2z",
    "folder": "M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z",
    "clipboard": "M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-3 7h3m-3 4h3m-6-4h.01M9 16h.01",
    "chat": "M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z",
    "receipt": "M9 14l6-6m-5.5.5h.01m4.99 5h.01M19 21V5a2 2 0 00-2-2H7a2 2 0 00-2 2v16l3.5-2 3.5 2 3.5-2 3.5 2z",
    "plus": "M12 4v16m8-8H4",
    "minus": "M20 12H4",
    "trash": "M6 7h12m-9 0V5a1 1 0 011-1h4a1 1 0 011 1v2m-7 0l1 12a2 2 0 002 2h2a2 2 0 002-2l1-12",
    "orders": "M16 11V7a4 4 0 00-8 0v4M5 9h14l1 12H4L5 9z",
    "shopping-cart": "M3 3h2l.4 2m0 0h13.2l-1.6 8H6.4M5.4 5L6.4 13m0 0l-1 5h11.6M6.4 13h10.6M9 21a1 1 0 100-2 1 1 0 000 2zm8 0a1 1 0 100-2 1 1 0 000 2z",
    "lock": "M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z",
    "refresh": "M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15",
    "loading": "M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15",
    "search": "M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z",
    "filter": "M3 4a1 1 0 011-1h16a1 1 0 01.8 1.6L14 13.5V19a1 1 0 01-1.447.894l-3-1.5A1 1 0 019 17.5v-4L3.2 4.6A1 1 0 013 4z",
    "sort": "M7 4h10M7 10h7M7 16h4m6 0V6m0 10l-3-3m3 3l3-3",
    "external": "M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14",
    "external-link": "M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14",
    "download": "M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4",
    "upload": "M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-6l-4-4m0 0L8 10m4-4v12",
    "globe": "M3.055 11H5a2 2 0 012 2v1a2 2 0 002 2 2 2 0 012 2v2.945M8 3.935V5.5A2.5 2.5 0 0010.5 8h.5a2 2 0 012 2 2 2 0 104 0 2 2 0 012-2h1.064M15 20.488V18a2 2 0 012-2h3.064M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    "domain": "M3.055 11H5a2 2 0 012 2v1a2 2 0 002 2 2 2 0 012 2v2.945M8 3.935V5.5A2.5 2.5 0 0010.5 8h.5a2 2 0 012 2 2 2 0 104 0 2 2 0 012-2h1.064M15 20.488V18a2 2 0 012-2h3.064M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    "server": "M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01",
    "mail": "M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z",
    "email": "M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z",
    "arrow-left": "M10 19l-7-7m0 0l7-7m-7 7h18",
    "phone": "M3 5a2 2 0 012-2h3.28a1 1 0 01.948.684l1.498 4.493a1 1 0 01-.502 1.21l-2.257 1.13a11.042 11.042 0 005.516 5.516l1.13-2.257a1 1 0 011.21-.502l4.493 1.498a1 1 0 01.684.949V19a2 2 0 01-2 2h-1C9.716 21 3 14.284 3 6V5z",
    "info": "M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    "calendar": "M8 7V3m8 4V3m-9 8h10m-12 9h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v11a2 2 0 002 2z",
    "copy": "M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2M10 8h8a2 2 0 012 2v8a2 2 0 01-2 2h-8a2 2 0 01-2-2v-8a2 2 0 012-2z",
    "grid": "M4 6h5v5H4V6zm0 7h5v5H4v-5zm7-7h5v5h-5V6zm0 7h5v5h-5v-5",
    "file-text": "M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z",
    "ticket": "M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z",
    "list": "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
    "ban": "M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636",
    "credit-card": "M3 10h18M7 15h1m4 0h1m-7 4h12a3 3 0 003-3V8a3 3 0 00-3-3H6a3 3 0 00-3 3v8a3 3 0 003 3z",
    "question": "M8.228 9c.549-1.165 2.03-2 3.772-2 2.21 0 4 1.343 4 3 0 1.4-1.278 2.575-3.006 2.907-.542.104-.994.54-.994 1.093m0 3h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    "home": "M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6",
    "book": "M12 6.253v13m0-13C10.832 5.477 9.246 5 7.5 5S4.168 5.477 3 6.253v13C4.168 18.477 5.754 18 7.5 18s3.332.477 4.5 1.253m0-13C13.168 5.477 14.754 5 16.5 5c1.747 0 3.332.477 4.5 1.253v13C19.832 18.477 18.247 18 16.5 18c-1.746 0-3.332.477-4.5 1.253",
    "chart": "M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z",
    "currency": "M12 8c-1.657 0-3 .895-3 2s1.343 2 3 2 3 .895 3 2-1.343 2-3 2m0-8c1.11 0 2.08.402 2.599 1M12 8V7m0 1v8m0 0v1m0-1c-1.11 0-2.08-.402-2.599-1M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    # ── A.5 additions: migrated from raw <svg> in feature templates ──
    "chevron-left": "M15 19l-7-7 7-7",
    "chevron-down": "M19 9l-7 7-7-7",
    "chevron-up": "M5 15l7-7 7 7",
    "chevron-right": "M9 5l7 7-7 7",
    "menu": "M4 6h16M4 12h16M4 18h16",
    "arrow-up": "M5 10l7-7m0 0l7 7m-7-7v18",
    "arrow-down": "M19 14l-7 7m0 0l-7-7m7 7V3",
    "arrow-right": "M14 5l7 7m0 0l-7 7m7-7H3",
    "map-pin": (
        "M17.657 16.657L13.414 20.9a1.998 1.998 0 01-2.827 0l-4.244-4.243a8 8 0 1111.314 0z",
        "M15 11a3 3 0 11-6 0 3 3 0 016 0z",
    ),
    "edit": "M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z",
    "exclamation-circle": "M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z",
    "paperclip": "M15.172 7l-6.586 6.586a2 2 0 102.828 2.828l6.414-6.586a4 4 0 00-5.656-5.656l-6.415 6.585a6 6 0 108.486 8.486L20.5 13",
    "shield-check": "M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z",
    "shield": "M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z",
    "star": "M11.049 2.927c.3-.921 1.603-.921 1.902 0l1.07 3.292a1 1 0 00.95.69h3.462c.969 0 1.371 1.24.588 1.81l-2.801 2.034a1 1 0 00-.364 1.118l1.07 3.292c.3.921-.755 1.688-1.539 1.118l-2.8-2.034a1 1 0 00-1.176 0l-2.8 2.034c-.784.57-1.838-.197-1.539-1.118l1.07-3.292a1 1 0 00-.364-1.118L2.98 8.719c-.783-.57-.38-1.81.588-1.81H7.03a1 1 0 00.95-.69l1.07-3.292z",
    "key": "M15 7a5 5 0 10-9.95 1H3v2h2v2h2v2h2.05A5.002 5.002 0 0015 7z",
    "swap": "M8 9l4-4 4 4m0 6l-4 4-4-4",
    "pause": "M10 9v6m4-6v6m7-3a9 9 0 11-18 0 9 9 0 0118 0z",
    "x-circle": "M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z",
    "danger": "M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z",
    "send": "M12 19l9 2-9-18-9 18 9-2zm0 0v-8",
    "adjustments": (
        "M12 6V4m0 2a2 2 0 100 4m0-4a2 2 0 110 4m-6 8a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4m6 6v10m6-2a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4",
    ),
    "flag": "M3 21v-4m0 0V5a2 2 0 012-2h6.5l1 1H21l-3 6 3 6h-8.5l-1-1H5a2 2 0 00-2 2zm9-13.5V9",
    "eye": (
        "M15 12a3 3 0 11-6 0 3 3 0 016 0z",
        "M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z",
    ),
}

# ── Heroicons Mini (20x20, filled) ──────────────────────────────────────────
_FILLED_ICON_PATHS: dict[str, str | tuple[str, ...]] = {
    "check-circle": "M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z",
    "x-circle": "M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z",
    "exclamation-triangle": "M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z",
    "information-circle": "M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7-4a1 1 0 11-2 0 1 1 0 012 0zM9 9a1 1 0 000 2v3a1 1 0 001 1h1a1 1 0 100-2v-3a1 1 0 00-1-1H9z",
    "x-mark": "M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z",
    "user": "M10 9a3 3 0 100-6 3 3 0 000 6zm-7 9a7 7 0 1114 0H3z",
    "shield-check": "M2.166 4.999A11.954 11.954 0 0010 1.944 11.954 11.954 0 0017.834 5c.11.65.166 1.32.166 2.001 0 5.225-3.34 9.67-8 11.317C5.34 16.67 2 12.225 2 7c0-.682.057-1.35.166-2.001zm11.541 3.708a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z",
    "chat-bubble": "M18 8a6 6 0 01-7.743 5.743L10 14l-1 1-1-1h-.257A6 6 0 1118 8zM7 9a1 1 0 100 2 1 1 0 000-2zm7 1a1 1 0 11-2 0 1 1 0 012 0zm-3 1a1 1 0 100 2 1 1 0 000-2z",
    "arrow-up": (
        "M8.707 7.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l2-2a1 1 0 00-1.414-1.414L11 7.586V3a1 1 0 10-2 0v4.586l-.293-.293z",
        "M3 5a2 2 0 012-2h1a1 1 0 010 2H5v7h2l1 2h4l1-2h2V5h-1a1 1 0 110-2h1a2 2 0 012 2v10a2 2 0 01-2 2H5a2 2 0 01-2-2V5z",
    ),
    "currency-dollar": (
        "M8.433 7.418c.155-.103.346-.196.567-.267v1.698a2.305 2.305 0 01-.567-.267C8.07 8.34 8 8.114 8 8c0-.114.07-.34.433-.582zM11 12.849v-1.698c.22.071.412.164.567.267.364.243.433.468.433.582 0 .114-.07.34-.433.582a2.305 2.305 0 01-.567.267z",
        "M10 18a8 8 0 100-16 8 8 0 000 16zm1-13a1 1 0 10-2 0v.092a4.535 4.535 0 00-1.676.662C6.602 6.234 6 7.009 6 8c0 .99.602 1.765 1.324 2.246.48.32 1.054.545 1.676.662v1.941c-.391-.127-.68-.317-.843-.504a1 1 0 10-1.51 1.31c.562.649 1.413 1.076 2.353 1.253V15a1 1 0 102 0v-.092a4.535 4.535 0 001.676-.662C13.398 13.766 14 12.991 14 12c0-.99-.602-1.765-1.324-2.246A4.535 4.535 0 0011 9.092V7.151c.391.127.68.317.843.504a1 1 0 101.511-1.31c-.563-.649-1.413-1.076-2.354-1.253V5z",
    ),
    "list-bullet": "M3 4a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zm0 4a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zm0 4a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zm0 4a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1z",
    "code-bracket": "M12.316 3.051a1 1 0 01.633 1.265l-4 12a1 1 0 11-1.898-.632l4-12a1 1 0 011.265-.633zM5.707 6.293a1 1 0 010 1.414L3.414 10l2.293 2.293a1 1 0 11-1.414 1.414l-3-3a1 1 0 010-1.414l3-3a1 1 0 011.414 0zm8.586 0a1 1 0 011.414 0l3 3a1 1 0 010 1.414l-3 3a1 1 0 11-1.414-1.414L16.586 10l-2.293-2.293a1 1 0 010-1.414z",
    "document-text": "M3 5a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zM3 10a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zM3 15a1 1 0 011-1h6a1 1 0 110 2H4a1 1 0 01-1-1z",
    "arrow-path": "M4 2a1 1 0 011 1v2.101a7.002 7.002 0 0111.601 2.566 1 1 0 11-1.885.666A5.002 5.002 0 005.999 7H9a1 1 0 010 2H4a1 1 0 01-1-1V3a1 1 0 011-1zm.008 9.057a1 1 0 011.276.61A5.002 5.002 0 0014.001 13H11a1 1 0 110-2h5a1 1 0 011 1v5a1 1 0 11-2 0v-2.101a7.002 7.002 0 01-11.601-2.566 1 1 0 01.61-1.276z",
    "question-mark-circle": "M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-8-3a1 1 0 00-.867.5 1 1 0 11-1.731-1A3 3 0 0113 8a3.001 3.001 0 01-2 2.83V11a1 1 0 11-2 0v-1a1 1 0 011-1 1 1 0 100-2zm0 8a1 1 0 100-2 1 1 0 000 2z",
}

_ICON_STYLES = ("outline", "filled")

_ICON_SIZES: dict[str, str] = {
    "xs": "w-3 h-3",
    "sm": "w-4 h-4",
    "md": "w-5 h-5",
    "lg": "w-6 h-6",
    "xl": "w-8 h-8",
    "2xl": "w-10 h-10",
}

# ── Spinner sizes ───────────────────────────────────────────────────────────
_SPINNER_SIZES: dict[str, tuple[str, str]] = {
    "xs": ("w-3 h-3", "border"),
    "sm": ("w-4 h-4", "border-2"),
    "md": ("w-5 h-5", "border-2"),
    "lg": ("w-6 h-6", "border-[3px]"),
    "xl": ("w-8 h-8", "border-4"),
}

_SPINNER_COLORS: dict[str, str] = {
    "current": "border-current",
    "blue": "border-blue-500",
    "white": "border-white",
    "green": "border-green-500",
    "slate": "border-slate-600",
}


@register.simple_tag
def icon(name: str, *, size: str = "md", css_class: str = "", style: str = "outline", **kwargs: Any) -> str:
    """
    Inline SVG icon component backed by Heroicons paths.

    Usage:
        {% icon "user" size="lg" %}
        {% icon "check-circle" style="filled" css_class="text-green-400" %}

    Args:
        name: Icon name from icon catalog
        size: xs|sm|md|lg|xl|2xl
        css_class: Additional CSS classes
        style: "outline" (24x24 stroke) or "filled" (20x20 fill)
    """
    _reject_unknown("icon", kwargs)
    if style == "filled":
        paths = _FILLED_ICON_PATHS.get(name)
        if paths is None:
            return ""

        classes = f"inline-block {_ICON_SIZES.get(size, _ICON_SIZES['md'])}"
        if css_class:
            classes += f" {css_class}"

        if isinstance(paths, tuple):
            path_html = "".join(
                format_html('<path fill-rule="evenodd" clip-rule="evenodd" d="{}" />', p) for p in paths
            )
        else:
            path_html = format_html('<path fill-rule="evenodd" clip-rule="evenodd" d="{}" />', paths)

        return format_html(
            '<svg class="{}" fill="currentColor" viewBox="0 0 20 20" aria-hidden="true">{}</svg>',
            classes,
            mark_safe(path_html),  # noqa: S308  — escaped template output
        )

    # Default: outline style
    paths = _ICON_PATHS.get(name)
    if paths is None:
        return ""

    classes = f"inline-block {_ICON_SIZES.get(size, _ICON_SIZES['md'])}"
    if css_class:
        classes += f" {css_class}"

    if isinstance(paths, tuple):
        path_html = "".join(
            format_html('<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="{}" />', p)
            for p in paths
        )
    else:
        path_html = format_html(
            '<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="{}" />', paths
        )

    return format_html(
        '<svg class="{}" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">{}</svg>',
        classes,
        mark_safe(path_html),  # noqa: S308 — path_html built from format_html calls above
    )


@register.simple_tag
def spinner(*, size: str = "sm", css_class: str = "", color: str = "current", **kwargs: Any) -> str:
    """
    Accessible loading spinner component.

    Usage:
        {% spinner %}
        {% spinner size="lg" color="blue" %}
        {% spinner size="md" color="white" css_class="mr-2" %}

    Args:
        size: xs|sm|md|lg|xl
        color: current|blue|white|green|slate
        css_class: Additional CSS classes
    """
    _reject_unknown("spinner", kwargs)
    dim, border = _SPINNER_SIZES.get(size, _SPINNER_SIZES["sm"])
    border_color = _SPINNER_COLORS.get(color, _SPINNER_COLORS["current"])

    classes = f"animate-spin rounded-full {dim} {border} {border_color} border-t-transparent"
    if css_class:
        classes += f" {css_class}"

    sr_text = _("Loading...")
    return format_html(
        '<div class="{}" role="status"><span class="sr-only">{}</span></div>',
        classes,
        sr_text,
    )


@register.simple_tag(takes_context=True)
def active_link(context: Any, url_name: str, css_class: str = "active") -> str:
    """
    Add CSS class if current URL matches the given URL name

    Usage:
        <a href="{% url 'customers:list' %}" class="nav-link {% active_link 'customers:list' %}">

    Args:
        url_name: Django URL name to check
        css_class: CSS class to add if active
    """
    request = context.get("request")
    if request and request.resolver_match:
        current_url_name = request.resolver_match.url_name
        current_namespace = request.resolver_match.namespace

        # Build full URL name with namespace
        full_current = f"{current_namespace}:{current_url_name}" if current_namespace else current_url_name

        if full_current == url_name:
            return css_class

    return ""


@register.simple_tag
def format_bytes(bytes_value: int) -> str:
    """
    Format bytes into human-readable Romanian format

    Usage:
        {% format_bytes 1024 %} -> "1 KB"
        {% format_bytes 1048576 %} -> "1 MB"

    Args:
        bytes_value: Number of bytes
    """
    if bytes_value == 0:
        return "0 B"

    units = ["B", "KB", "MB", "GB", "TB"]
    size: float = float(bytes_value)
    unit_index = 0

    while size >= FILE_SIZE_CONVERSION_FACTOR and unit_index < len(units) - 1:
        size /= FILE_SIZE_CONVERSION_FACTOR
        unit_index += 1

    if unit_index == 0:
        return f"{int(size)} {units[unit_index]}"
    else:
        return f"{size:.1f} {units[unit_index]}"


@register.inclusion_tag("components/filter_select.html")
def filter_select(  # noqa: PLR0913
    name: str,
    options: list[dict[str, Any]],
    *,
    selected: str = "",
    label: str = "",
    placeholder: str = "",
    css_class: str = "",
    html_id: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """
    Filter select dropdown for list pages (HTMX-compatible).

    Renders a styled <select> with label, typically inside a <form> that
    handles HTMX submission via hx-trigger="change from:select".

    Usage:
        {% filter_select "status" status_choices selected=status_filter label="Status" placeholder="All" %}
    """
    _reject_unknown("filter_select", kwargs)
    return {
        "name": name,
        "options": options,
        "selected": str(selected) if selected else "",
        "label": label,
        "placeholder": placeholder,
        "css_class": css_class,
        "html_id": html_id or f"filter-{name}",
    }


@register.inclusion_tag("components/badge.html")
def badge(text: str, *, config: BadgeConfig | None = None, **kwargs: Any) -> dict[str, Any]:
    """
    Romanian hosting provider badge component for status indicators

    Usage:
        {% badge "Pending" variant="warning" icon="clock" %}
        {% badge "Paid" variant="success" icon="check" %}
        {% badge "Overdue" variant="danger" %}
        {% badge "99+" variant="secondary" size="sm" rounded="full" %}

    Args:
        text: Badge text (supports Romanian diacritics and emojis)
        variant: default|primary|secondary|success|warning|danger|info
        size: xs|sm|md|lg
        rounded: sm|md|lg|full
        icon: Icon name (emoji or icon class)
        icon_position: left|right
        dismissible: Show dismiss button
        css_class: Additional CSS classes
        html_id: Custom HTML ID
    """
    # Use default configuration if not provided
    if config is None:
        config = BadgeConfig()

    _apply_arguments("badge", kwargs, config)

    # Only use ID if explicitly provided to avoid duplicate IDs
    # Multiple badges with same text would create duplicate IDs otherwise

    return {
        "text": text,
        "variant": config.variant,
        "size": config.size,
        "rounded": config.rounded,
        "icon": config.icon,
        "icon_position": config.icon_position,
        "dismissible": config.dismissible,
        "css_class": config.css_class,
        "html_id": config.html_id,
    }


@register.inclusion_tag("components/nav_dropdown.html")
def dropdown(title: str, items: list[dict[str, Any]], *, icon: str | None = None, **kwargs: Any) -> dict[str, Any]:
    """
    Romanian hosting provider dropdown navigation component

    Usage:
        {% dropdown "Business" business_items icon="building" %}
        {% dropdown "Support" support_items icon="tickets" %}

    Items format:
        [
            {"text": "Customers", "url": "/customers/", "icon": "users"},
            {"divider": True},
            {"text": "Invoices", "url": "/invoices/", "icon": "invoices", "badge": {"text": "3", "variant": "warning"}},
        ]

    Args:
        title: Dropdown button text
        items: List of menu items
        icon: Optional icon for dropdown button
    """
    _reject_unknown("dropdown", kwargs)
    return {
        "title": title,
        "items": items,
        "icon": icon,
    }


@register.simple_tag
def romanian_percentage(value: float, decimals: int = 1) -> str:
    """
    Format percentage in Romanian style

    Usage:
        {% romanian_percentage 0.19 %} -> "19,0%"
        {% romanian_percentage 0.195 2 %} -> "19,50%"

    Args:
        value: Decimal value (0.19 for 19%)
        decimals: Number of decimal places
    """
    percentage = value * 100
    formatted = f"{percentage:.{decimals}f}".replace(".", ",")
    return f"{formatted}%"


# ===============================================================================
# FORM ACTIONS COMPONENT (A.1)
# ===============================================================================


@register.inclusion_tag("components/form_actions.html")
def form_actions(  # noqa: PLR0913
    submit_label: str = "",
    cancel_url: str = "",
    cancel_label: str = "",
    submit_variant: str = "primary",
    align: str = "right",
    css_class: str = "",
) -> dict[str, Any]:
    """
    Render a standardised form submit/cancel row.

    Usage:
        {% form_actions submit_label="Save Changes" cancel_url=back_url %}
        {% form_actions submit_label="Delete" submit_variant="danger" cancel_url=back_url %}

    Args:
        submit_label:   Text for the submit button (default: "Save").
        cancel_url:     URL for the cancel link; omits cancel when empty.
        cancel_label:   Text for cancel link (default: "Cancel").
        submit_variant: Button colour variant — primary|danger|warning.
        align:          Container alignment — right|left|between.
        css_class:      Extra CSS classes on the container div.
    """
    return {
        "submit_label": submit_label,
        "cancel_url": cancel_url,
        "cancel_label": cancel_label,
        "submit_variant": submit_variant,
        "align": align,
        "css_class": css_class,
    }


@register.inclusion_tag("components/step_progress.html")
def step_progress(  # noqa: PLR0913
    steps: list[dict[str, Any]],
    current_step: int,
    *,
    variant: str = "default",
    color_scheme: str = "blue-green",
    show_back_button: bool = False,
    back_url: str | None = None,
    separator: str = "line",
    **kwargs: Any,
) -> dict[str, Any]:
    """
    Unified step/progress navigation with WCAG accessibility.

    Merges step_navigation, progress_indicator, and order_breadcrumbs into one
    data-driven component with full accessibility (nav, ol/li, aria-current,
    sr-only announcements, aria-live region).

    Args:
        steps: List of step dicts. Each has 'label' (required),
               'description' (optional), 'url' (optional), 'icon' (optional).
        current_step: 1-based index of the active step.
        variant: Layout - 'default', 'compact', or 'vertical'.
        color_scheme: Color theme - 'blue-green', 'purple', or 'red'.
        show_back_button: Whether to show a back navigation button.
        back_url: Explicit back URL. If None and show_back_button is True,
                  derives from the previous step's url or falls back to history.back().
        separator: Between steps - 'line' (horizontal bar) or 'arrow' (chevron icon).

    Usage::

        {% step_progress order_steps current_step=2 separator="arrow" %}
        {% step_progress mfa_steps current_step=1 color_scheme="purple" show_back_button=True %}
    """
    # Derive back URL from previous step if not explicitly provided
    _reject_unknown("step_progress", kwargs)
    derived_back_url = back_url
    if show_back_button and not back_url and current_step > 1:
        prev_step = steps[current_step - 2] if current_step - 1 < len(steps) else None
        if prev_step and prev_step.get("url"):
            derived_back_url = str(prev_step["url"])

    return {
        "steps": steps,
        "current_step": current_step,
        "total_steps": len(steps),
        "variant": variant,
        "color_scheme": color_scheme,
        "show_back_button": show_back_button,
        "back_url": derived_back_url,
        "separator": separator,
    }


# ===============================================================================
# ACCEPTED TAG ARGUMENTS
# ===============================================================================


def _fields(*configs: type[DataclassInstance]) -> frozenset[str]:
    return frozenset(field.name for config in configs for field in fields(config))


def _htmx(*names: str) -> frozenset[str]:
    """The HTMX arguments a tag forwards to its template; each must be an HTMXAttributes field."""
    unknown = set(names) - _fields(HTMXAttributes)
    if unknown:
        raise RuntimeError(f"Not HTMXAttributes fields: {sorted(unknown)}")
    return frozenset(names)


# What each tag's **kwargs may carry. A tag missing here accepts only its named parameters.
# HTMX arguments are listed per tag: accepting one a tag never forwards would drop it silently.
_TAG_ARGUMENTS: dict[str, frozenset[str]] = {
    "button": _fields(ButtonConfig)
    | frozenset(_BUTTON_ALIASES)
    | _htmx(
        "hx_get",
        "hx_post",
        "hx_put",
        "hx_patch",
        "hx_delete",
        "hx_target",
        "hx_swap",
        "hx_trigger",
        "hx_confirm",
        "hx_indicator",
        "hx_push_url",
        "hx_select",
        "hx_include",
        "hx_sync",
        "hx_boost",
        "hx_vals",
        "hx_headers",
        "hx_disabled_elt",
    ),
    "input_field": _fields(InputConfig)
    | _htmx(
        "hx_get",
        "hx_post",
        "hx_trigger",
        "hx_target",
        "hx_swap",
        "hx_include",
        "hx_sync",
        "hx_indicator",
        "hx_vals",
        "hx_headers",
    ),
    "checkbox_field": _fields(CheckboxConfig) | _htmx("hx_get", "hx_post", "hx_trigger", "hx_target", "hx_swap"),
    "alert": _fields(AlertConfig),
    "modal": _fields(ModalConfig),
    "badge": _fields(BadgeConfig),
    "data_table": _fields(DataTableConfig) | {"pagination_obj", "show_actions"},
    "page_header": frozenset({"title", "subtitle", "icon", "css_class"}),
    "section_card": frozenset({"title", "icon", "collapsible", "open", "padding", "css_class", "html_id"}),
    "form_field": frozenset(
        {
            "autocomplete",
            "autofocus",
            "container_class",
            "css_class",
            "disabled",
            "icon_right",
            "placeholder",
            "readonly",
        }
    ),
    "form_checkbox": frozenset({"container_class", "css_class", "data_attrs", "disabled", "label", "variant"}),
}

# icon_button writes these three itself.
_TAG_ARGUMENTS["icon_button"] = _TAG_ARGUMENTS["button"] - frozenset({"icon", "icon_only", "aria_label"})
_TAG_ARGUMENTS["disclosure"] = frozenset({"class", "class_", "css_class"})
_TAG_ARGUMENTS["tablist"] = frozenset({"label", "group", "kind", "class"})
_TAG_ARGUMENTS["tab"] = frozenset({"class", "class_", "css_class"})
