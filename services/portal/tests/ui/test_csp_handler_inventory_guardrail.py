"""CSP inline-handler / eval-feature inventory SNAPSHOT guardrail (#104 [M7], UNIT 0.5).

Pins the CURRENT count of inline event handlers (on*=), HTMX eval features
(hx-on), and Python-generated widget handlers across the portal-renderable
surface. Any NEW handler added during — or after — the CSP migration changes a
count and fails here, forcing a conscious inventory update instead of a silent
regression.

The zero baselines are reached EXIT gates: UNIT 2a eliminated production on*=
handlers (with the portal E2E positive control pinned separately), and UNIT 3c
eliminated hx-on eval features. Any remaining nonzero inventory is pinned
deliberately.

No database access (portal test isolation).
"""

from __future__ import annotations

import re
from pathlib import Path

from django.template import Context, Template
from django.test import SimpleTestCase

REPO_ROOT = Path(__file__).resolve().parents[4]
PORTAL_TEMPLATES = REPO_ROOT / "services" / "portal" / "templates"
SHARED_TEMPLATES = REPO_ROOT / "shared" / "ui" / "templates"
PORTAL_APPS = REPO_ROOT / "services" / "portal" / "apps"
PORTAL_STATIC_JS = REPO_ROOT / "services" / "portal" / "static" / "js"
SHARED_STATIC_JS = REPO_ROOT / "shared" / "ui" / "static" / "js"

# Inline DOM event handler attribute: whitespace + on<event>= then a quote
# (onclick, onChange, ...). Case-insensitive, BOTH quote styles, optional
# whitespace around '=' — a single-quoted or camelCase handler is valid HTML the
# browser executes and is blocked by `script-src-attr 'none'`, so the tripwire
# must count it too. The leading `\s` keeps `hx-on`/`x-on` (preceded by "-") out.
ON_HANDLER_RE = re.compile(r"""\son[a-z]+\s*=\s*['"]""", re.IGNORECASE)
# HTMX inline eval feature: hx-on::<event> / hx-on:<event>
HX_ON_RE = re.compile(r"hx-on:")
# Python-generated handler in a widget attrs dict: "on<event>": / 'onChange':
PY_HANDLER_RE = re.compile(r"""["']on[a-z]+["']\s*:""", re.IGNORECASE)
# Inline DOM event handlers that served component JS can inject at runtime — both
# forms break under phase2-target's `script-src-attr 'none'` regardless of how
# they reach the DOM, and the template scan above cannot see them:
#   1. an HTML event-handler attribute inside an injected string: on<event>=" / ='
#      (case-insensitive — HTML attr names are; optional whitespace around '=';
#      optional one-backslash escaping). The negative lookbehind excludes benign
#      JS PROPERTY assignments (`el.onclick = fn`) and identifiers preceded by a
#      word char — only content attributes, not IDL properties, are CSP-blocked.
#   2. setAttribute("on<event>", ...) — sets a content attribute, also blocked.
JS_INLINE_HANDLER_RES = (
    re.compile(r"""(?<![.\w])on[a-z]+\s*=\s*\\?['"]""", re.IGNORECASE),
    re.compile(r"""\.setAttribute\(\s*['"]on[a-z]+['"]""", re.IGNORECASE),
)

# A Django tag or variable, so its inner quotes can be neutralised before attributes are split.
TEMPLATE_TAG_RE = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.DOTALL)
# An Alpine directive attribute (x-data, x-init, x-show, x-on:..., @event, :binding, x-bind:...) and
# its quoted value. data-* attributes are deliberately not matched: the browser decodes those exactly.
ALPINE_DIRECTIVE_ATTR_RE = re.compile(
    r"""(?<![\w:-])(x-[\w:.-]+|@[\w:.-]+|:[\w.-]+)\s*=\s*("[^"]*"|'[^']*')"""
)


def _alpine_escapejs_offenders(text: str) -> list[str]:
    """Alpine directive attributes whose value runs through escapejs.

    The @alpinejs/csp expression parser decodes only a few string escapes, so escapejs output such as
    `\\u002D` reaches the component as literal text (#206: the copied order reference read
    `ORDu002D...`). Values belong in data-* attributes, read by the registered component.
    """
    neutral = TEMPLATE_TAG_RE.sub(lambda match: match.group(0).replace('"', "").replace("'", ""), text)
    return [
        f"{match.group(1)} (line {neutral.count(chr(10), 0, match.start()) + 1})"
        for match in ALPINE_DIRECTIVE_ATTR_RE.finditer(neutral)
        if "escapejs" in match.group(2)
    ]


def _find_alpine_escapejs(*roots: Path) -> list[str]:
    return [
        f"{path.relative_to(REPO_ROOT).as_posix()}: {offender}"
        for root in roots
        for path in sorted(root.rglob("*.html"))
        for offender in _alpine_escapejs_offenders(path.read_text(encoding="utf-8"))
    ]


# An inline style attribute, including Alpine's string binding (`:style` / `x-bind:style`), which
# reaches the DOM through setAttribute and is refused by `style-src-attr 'none'` exactly like a
# literal `style=` (#206). Template tags and comments are removed first, so `{% icon style="…" %}`
# arguments do not count.
STYLE_ATTR_RE = re.compile(r"""(?<![\w-])(?:x-bind:|:)?style\s*=\s*["'\\]""", re.IGNORECASE)
TEMPLATE_TAG_OR_COMMENT_RE = re.compile(r"\{%.*?%\}|\{#.*?#\}", re.DOTALL)
# Deliberate violations the strict-CSP browser oracle expects to see blocked.
STYLE_ATTR_FIXTURES = frozenset({"services/portal/templates/e2e/csp_violation_positive_control.html"})


def _find_style_attrs(*roots: Path) -> dict[str, int]:
    """{template: inline style attribute count}, skipping e-mail templates (never served under the CSP)."""
    counts: dict[str, int] = {}
    for root in roots:
        for path in sorted(root.rglob("*.html")):
            relative = path.relative_to(REPO_ROOT).as_posix()
            if "emails" in path.parts or relative in STYLE_ATTR_FIXTURES:
                continue
            text = TEMPLATE_TAG_OR_COMMENT_RE.sub("", path.read_text(encoding="utf-8"))
            if found := len(STYLE_ATTR_RE.findall(text)):
                counts[relative] = found
    return counts


# --- Pinned baseline (lower DELIBERATELY as handlers are refactored away) ---
# UNIT 2a migrations to the data-action delegated registry (was 35):
#   -6 row-navigation ("navigate"), -2 error-notification dismiss ("dismiss").
#   -3 copy-to-clipboard ("copy").
#   -2 cookie-prefs ("cookie-prefs"), -3 invoice-refund modal ("modal-open"/"modal-close").
#   -3 confirm-on-submit ("data-confirm").
#   -3 usage-period ("load-usage").
#   -1 remove-file, -1 submit-form.
#   -1 print-codes, -1 regenerate-codes, -1 reset-form.
#   -1 toggle-customer-selector, -1 toggle-mobile-menu, -1 switch-customer.
# UNIT 2a button-component migration (was 5): -1 404.html "Go Back" button
#   (bare onclick="history.back()" kwarg -> data-action="back", handled by the
#   shared ui-actions.js registry).
#   -1 styleguide open-modal ("modal-open-by-id"): styleguide/index.html "Open
#   Modal" trigger migrated to data-action -> csp-actions.js window.openModal.
# Merge of master (#459) removed the two mini-cart toggle handlers, so the one
#   remaining portal handler is the intentional E2E positive-control template
#   named csp_violation_positive_control dot html, which MUST stay inline. The
#   UNIT 2b on-handler exit gate deliberately excludes that E2E-only route.
EXPECTED_PORTAL_HANDLERS = 1
# -1 badge-dismiss, -1 back (migrated to the shared ui-actions.js registry).
# -3 modal close buttons (close-modal, shared ui-actions.js: backdrop/X/Cancel),
# -1 modal primary_action inline handler (dead onclick clause -> data-action).
# -2 input.html (toggle-password, clear-input) + -4 list_page_filters.html
#   (desktop+mobile tab buttons x (onclick switch-tab + onkeydown roving-focus)),
#   all migrated to the shared ui-actions.js registry -> shared surface now zero.
EXPECTED_SHARED_HANDLERS = 0
# #206 removed the last one: the registration form's dead onchange (register-toggle.js binds the
#   customer-type select with addEventListener).
EXPECTED_PY_HANDLERS = 0
# UNIT 3c exit gate reached: all 9 hx-on eval features were eliminated and
#   replaced by the two delegated htmx listeners in csp-actions.js.
EXPECTED_HX_ON = 0

# Canary: a Python-generated handler of the shape a template-only scan would miss. The scan must
# still see it now that the real inventory is zero.
CANARY_PY_HANDLER_SOURCE = """widget=forms.Select(attrs={"class": "w-full", "onchange": "toggle(this.value)"})"""

HTMX_DELEGATION_TEMPLATE_FILES = (
    "tickets/partials/status_and_comments.html",
    "orders/cart_review.html",
    "orders/product_catalog.html",
    "orders/partials/cart_updated.html",
    "orders/product_detail.html",
    "orders/partials/cart_items.html",
    "orders/partials/mini_cart_content.html",
    "billing/partials/header_action.html",
)


def _count_in_html(root: Path, pattern: re.Pattern[str]) -> int:
    total = 0
    for path in root.rglob("*.html"):
        total += len(pattern.findall(path.read_text(encoding="utf-8")))
    return total


def _find_py_handlers(root: Path) -> tuple[int, list[str]]:
    total = 0
    files: list[str] = []
    for path in root.rglob("*.py"):
        if "tests" in path.parts or path.name.startswith("test_"):
            continue
        hits = PY_HANDLER_RE.findall(path.read_text(encoding="utf-8"))
        if hits:
            total += len(hits)
            files.append(path.relative_to(REPO_ROOT).as_posix())
    return total, files


def _scan_js_text(text: str) -> bool:
    """True if the JS source injects an inline event handler (either form)."""
    return any(regex.search(text) for regex in JS_INLINE_HANDLER_RES)


def _find_js_inline_handlers(root: Path) -> list[str]:
    """Served component JS injecting inline on*= handlers (via innerHTML or
    setAttribute). Skips vendored *.min.js (htmx/alpine) — their `on…` internals
    are IDL property names, not injected content attributes."""
    hits: list[str] = []
    for path in sorted(root.rglob("*.js")):
        if path.name.endswith(".min.js"):
            continue
        text = path.read_text(encoding="utf-8")
        for regex in JS_INLINE_HANDLER_RES:
            for match in regex.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                hits.append(f"{path.relative_to(REPO_ROOT).as_posix()}:{line}")
    return sorted(set(hits))


class CSPHandlerInventoryGuardrailTests(SimpleTestCase):
    def test_portal_inline_handler_count_matches_baseline(self) -> None:
        count = _count_in_html(PORTAL_TEMPLATES, ON_HANDLER_RE)
        self.assertEqual(
            count,
            EXPECTED_PORTAL_HANDLERS,
            f"Portal inline on*= handler count is {count}, baseline "
            f"{EXPECTED_PORTAL_HANDLERS}. Added one? Refactor to a delegated "
            f"data-action listener (UNIT 2a) instead of a new inline handler. "
            f"Removed one? Lower the baseline in the same commit.",
        )

    def test_shared_ui_inline_handler_count_matches_baseline(self) -> None:
        count = _count_in_html(SHARED_TEMPLATES, ON_HANDLER_RE)
        self.assertEqual(
            count,
            EXPECTED_SHARED_HANDLERS,
            f"Shared/ui inline on*= handler count is {count}, baseline "
            f"{EXPECTED_SHARED_HANDLERS}. Shared components have platform blast "
            f"radius — change deliberately.",
        )

    def test_python_generated_handler_inventory_and_canary(self) -> None:
        count, files = _find_py_handlers(PORTAL_APPS)
        self.assertEqual(
            count,
            EXPECTED_PY_HANDLERS,
            f"Python-generated on*= widget-attr handler count is {count}, "
            f"baseline {EXPECTED_PY_HANDLERS}; found in {files}.",
        )
        # A template-only regex would miss this; assert the scanner still finds it.
        self.assertEqual(len(PY_HANDLER_RE.findall(CANARY_PY_HANDLER_SOURCE)), 1)

    def test_button_attrs_onclick_is_stripped_not_escaped(self) -> None:
        """The button tag must STRIP an on*= handler smuggled via attrs, not just
        HTML-escape it. Escaping alone (onclick=&quot;x()&quot;) still leaves a
        native handler name in the DOM; stripping removes the CSP vector entirely.
        """
        rendered = Template(
            '{% load ui_components %}{% button "Go" attrs=\'onclick="x()"\' %}'
        ).render(Context({}))
        self.assertNotIn("onclick", rendered)
        self.assertNotIn("x()", rendered)
        # Sanity: the button itself still renders (strip did not eat the element).
        self.assertIn("Go", rendered)

    def test_button_attrs_sanitizer_preserves_data_on_prefixed_attr(self) -> None:
        """The on*= sanitizer must NOT corrupt a legit hyphenated attr whose name
        merely CONTAINS 'on' (e.g. data-onboarding) while still stripping a real
        inline handler in the same attrs string — a `\\b`-anchored strip would
        truncate `data-onboarding` to `data-`."""
        rendered = Template(
            "{% load ui_components %}"
            """{% button "Go" attrs='data-onboarding="step1" onclick="x()"' %}"""
        ).render(Context({}))
        # The data-* attribute survives intact (name AND value).
        self.assertIn("data-onboarding", rendered)
        self.assertIn("step1", rendered)
        # The real inline handler is still stripped.
        self.assertNotIn("onclick", rendered)
        self.assertNotIn("x()", rendered)

    def test_modal_close_buttons_use_delegated_data_action(self) -> None:
        """The shared modal must close via the delegated `close-modal` data-action
        (dispatched by the shared ui-actions.js registry in BOTH services), not a
        native inline onclick. The inventory count only proves the on*= handlers
        were REMOVED; this proves the replacement was wired correctly — the same
        `close-modal` string and `data-modal-id` the JS switch case reads.
        """
        rendered = Template(
            '{% load ui_components %}{% modal "t" "Title" %}'
        ).render(Context({}))
        # Backdrop overlay + header X + footer Cancel all delegate to close-modal.
        self.assertEqual(rendered.count('data-action="close-modal"'), 3)
        # data-modal-id must equal the modal element id so window.closeModal(id)
        # resolves getElementById(id) and restores focus/scroll for THAT modal.
        self.assertIn('data-modal-id="modal-t"', rendered)
        self.assertIn('id="modal-t"', rendered)
        # No native inline handler survives the migration.
        self.assertNotIn("onclick", rendered)
        self.assertNotIn("closeModal(", rendered)

    def test_htmx_eval_feature_count_matches_baseline(self) -> None:
        count = _count_in_html(PORTAL_TEMPLATES, HX_ON_RE) + _count_in_html(
            SHARED_TEMPLATES, HX_ON_RE
        )
        self.assertEqual(
            count,
            EXPECTED_HX_ON,
            f"hx-on eval-feature count is {count}, baseline {EXPECTED_HX_ON}. "
            f"UNIT 3c replaced these with 2 delegated htmx listeners.",
        )

    def test_htmx_delegated_listener_wiring(self) -> None:
        template_source = "\n".join(
            (PORTAL_TEMPLATES / relative_path).read_text(encoding="utf-8")
            for relative_path in HTMX_DELEGATION_TEMPLATE_FILES
        )
        self.assertEqual(template_source.count('data-htmx-after="cart-updated"'), 4)
        self.assertEqual(template_source.count('data-htmx-after="reload"'), 1)
        self.assertEqual(template_source.count('data-htmx-after="reset-reply"'), 1)
        self.assertEqual(template_source.count("data-htmx-error-toast="), 3)

        csp_actions = (PORTAL_STATIC_JS / "csp-actions.js").read_text(encoding="utf-8")
        self.assertEqual(
            csp_actions.count('document.addEventListener("htmx:afterRequest"'), 1
        )
        self.assertEqual(
            csp_actions.count('document.addEventListener("htmx:responseError"'), 1
        )

    def test_served_js_injects_no_inline_event_handlers(self) -> None:
        """Blind-spot closure. The template scans above miss handlers that
        component JS injects at runtime via innerHTML — e.g. a toast dismiss
        button built as an HTML string. Those break under phase2-target's
        `script-src-attr 'none'` exactly like a template on*= handler (the
        browser refuses the inline handler however it reached the DOM), so
        served component JS must inject ZERO. Bind via addEventListener instead.
        """
        hits = _find_js_inline_handlers(PORTAL_STATIC_JS) + _find_js_inline_handlers(
            SHARED_STATIC_JS
        )
        self.assertEqual(
            hits,
            [],
            "Inline on*= handlers injected by served component JS — replace with "
            f"addEventListener ('script-src-attr none' blocks these at runtime): {hits}",
        )

    def test_js_scanner_catches_injection_forms(self) -> None:
        """The scanner itself must catch the realistic regressions — not just the
        exact byte pattern of the toast bug. Each of these injects a CSP-blocked
        inline handler and MUST be flagged."""
        positives = [
            """el.innerHTML = '<button onclick="rm()">x</button>';""",
            """el.innerHTML = "<button onClick='rm()'>x</button>";""",   # mixed case
            """s = '<a onmouseover = "y()">z</a>';""",                    # whitespace
            """el.innerHTML = '<button onclick=\\"rm()\\">x';""",         # escaped quote
            """btn.setAttribute('onclick', 'rm()');""",                   # setAttribute
            """btn.setAttribute("onLoad", handler);""",                   # setAttribute, case
        ]
        for src in positives:
            self.assertTrue(_scan_js_text(src), f"scanner MISSED a real handler: {src!r}")

    def test_js_scanner_ignores_benign_property_assignment(self) -> None:
        """IDL property assignments and legit data-* attributes are NOT CSP-blocked
        and must NOT trip the scanner (else the guardrail cries wolf)."""
        negatives = [
            "el.onclick = function () { rm(); };",
            "button.onclick = handler;",
            "el.onmouseover = null;",
            "node.addEventListener('click', handler);",
            """var s = '<button data-action="close">x</button>';""",
        ]
        for src in negatives:
            self.assertFalse(_scan_js_text(src), f"scanner FALSE-POSITIVED: {src!r}")

    def test_no_escapejs_inside_alpine_directive_attributes(self) -> None:
        hits = _find_alpine_escapejs(PORTAL_TEMPLATES, SHARED_TEMPLATES)
        self.assertEqual(
            hits,
            [],
            "escapejs inside an Alpine directive: the CSP build's parser does not decode its \\uXXXX "
            f"escapes. Pass the value in a data-* attribute and read it in the component instead: {hits}",
        )

    def test_alpine_escapejs_scanner_catches_directives_and_spares_data_attributes(self) -> None:
        positives = [
            """<div x-data="copy('{{ v|escapejs }}')">""",
            """<div x-init="go('{{ v|escapejs }}')">""",
            """<b @click="pick('{{ v|escapejs }}')">""",
            """<b x-on:click="pick('{% filter escapejs %}{% trans "a" %}{% endfilter %}')">""",
            """<b :title="'{{ v|escapejs }}'">""",
            """<b x-show='ok("{{ v|escapejs }}")'>""",
            """<div x-data="c('{% trans "x" %}', '{{ v|escapejs }}')">""",
        ]
        for src in positives:
            self.assertTrue(_alpine_escapejs_offenders(src), f"scanner MISSED escapejs in a directive: {src!r}")
        negatives = [
            """<input data-default='"{{ v|escapejs }}"' x-init="initField($el)">""",
            """<div x-data="copyToClipboard" data-copy-value="{{ v }}">""",
            """<script nonce="n">const a = '{{ v|escapejs }}';</script>""",
        ]
        for src in negatives:
            self.assertFalse(_alpine_escapejs_offenders(src), f"scanner FALSE-POSITIVED: {src!r}")

    def test_no_inline_style_attributes_in_served_templates(self) -> None:
        """#206: `style-src-attr 'none'` refuses every inline style attribute, so a served template
        carries none. Static styling is a class (Tailwind or assets/css/input.css); a value computed
        on the server goes in a data-* attribute applied through the CSSOM (data-width.js)."""
        counts = _find_style_attrs(PORTAL_TEMPLATES, SHARED_TEMPLATES)
        self.assertEqual(counts, {}, f"Inline style attributes in served templates: {counts}")

    def test_style_attribute_scanner_catches_real_forms(self) -> None:
        positives = [
            """<div style="width: 3%">""",
            """<div class="a" STYLE='display:none'>""",
            """<div style="{% if x %}display: none;{% endif %}">""",
            """<div :style="'width: ' + w">""",
            """<div x-bind:style="s">""",
            """el.innerHTML = '<b style=\\"color:red\\">';""",
        ]
        for src in positives:
            text = TEMPLATE_TAG_OR_COMMENT_RE.sub("", src)
            self.assertTrue(STYLE_ATTR_RE.search(text), f"scanner MISSED an inline style: {src!r}")
        negatives = [
            """{% icon "check" style="filled" %}""",
            """<div data-style="x" class="border-style-dashed">""",
            """{# style="x" #}""",
            """el.style.width = '3%';""",
        ]
        for src in negatives:
            text = TEMPLATE_TAG_OR_COMMENT_RE.sub("", src)
            self.assertFalse(STYLE_ATTR_RE.search(text), f"scanner FALSE-POSITIVED: {src!r}")


# Alpine component registrations and named x-data usages (#206: ported from the platform guardrail).
ALPINE_REGISTER_RE = re.compile(r"""Alpine\.data\(\s*['"]([\w$]+)['"]""")
XDATA_RE = re.compile(r"""x-data\s*=\s*(?:"([^"]*)"|'([^']*)')""")
XDATA_NAME_RE = re.compile(r"""^\s*([A-Za-z_$][\w$]*)""")
PORTAL_ALPINE_JS = (
    PORTAL_STATIC_JS / "alpine-components.js",
    SHARED_STATIC_JS / "alpine-shared-components.js",
)


class PortalAlpineComponentRegistrationTests(SimpleTestCase):
    """Under the @alpinejs/csp build a NAMED x-data with no Alpine.data() registration silently
    never initialises: no CSP violation, no exception. Inline object literals ("{ open: false }")
    are evaluated by the CSP build's parser and need no registration."""

    def _registered(self) -> set[str]:
        names: set[str] = set()
        for js in PORTAL_ALPINE_JS:
            names.update(ALPINE_REGISTER_RE.findall(js.read_text(encoding="utf-8")))
        return names

    def _used(self) -> dict[str, set[str]]:
        used: dict[str, set[str]] = {}
        for root in (PORTAL_TEMPLATES, SHARED_TEMPLATES):
            for path in root.rglob("*.html"):
                for double, single in XDATA_RE.findall(path.read_text(encoding="utf-8")):
                    value = double or single
                    if value.lstrip().startswith("{"):
                        continue
                    if match := XDATA_NAME_RE.match(value):
                        used.setdefault(match.group(1), set()).add(path.relative_to(REPO_ROOT).as_posix())
        return used

    def test_every_named_xdata_component_is_registered(self) -> None:
        registered = self._registered()
        used = self._used()
        self.assertTrue(registered, "found no Alpine.data() registrations; the JS paths are wrong")
        self.assertGreaterEqual(len(used), 5, f"scan found too few named x-data components: {sorted(used)}")
        missing = {name: sorted(paths) for name, paths in used.items() if name not in registered}
        self.assertEqual(missing, {}, f"Named x-data components with no Alpine.data() registration: {missing}")
