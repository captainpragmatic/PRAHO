# Template and CSP Security Guide - PRAHO Platform

Developer guide for writing secure Django templates, CSP compliance, and HTMX security patterns.

## XSS Prevention in Django Templates

### SECURITY WARNING: Use of `|safe` Filter

The `|safe` filter bypasses Django's automatic HTML escaping and can lead to XSS vulnerabilities.

### Secure Patterns

#### 1. Default Auto-Escaping (RECOMMENDED)
```html
<!-- ✅ SECURE: Django automatically escapes HTML -->
<div>{{ user_message }}</div>

<!-- ❌ DANGEROUS: Could allow XSS -->
<div>{{ user_message|safe }}</div>
```

#### 2. Controlled HTML Content
For legitimate HTML content (like buttons, forms), use structured approaches:

```html
<!-- ✅ SECURE: Template composition -->
{% if cell.type == 'button' %}
  <button class="{{ cell.class }}">{{ cell.text }}</button>
{% elif cell.type == 'link' %}
  <a href="{{ cell.url }}">{{ cell.text }}</a>
{% else %}
  {{ cell.value }}
{% endif %}

<!-- ❌ AVOID: Direct HTML injection -->
{{ cell.html|safe }}
```

#### 3. Escape and Mark Safe in Python
```python
from django.utils.html import format_html
from django.utils.safestring import mark_safe

# ✅ SECURE: Controlled HTML generation
def create_button_html(text, url):
    return format_html(
        '<a href="{}" class="btn btn-primary">{}</a>',
        url, text
    )

# ❌ DANGEROUS: String concatenation
def create_button_html_bad(text, url):
    return mark_safe(f'<a href="{url}">{text}</a>')
```

### Component Security Status

| Component | Status | Risk Level | Action |
|-----------|--------|------------|---------|
| `alert.html` | FIXED | Low | Removed `|safe` from message |
| `modal.html` | ACCEPTED | Low | Content controlled at view layer via dataclass objects |
| `table.html` | ACCEPTED | Low | Content controlled at view layer via dataclass objects |
| `button.html` | SECURE | Low | Internal component attributes |

### Recommended Improvements

1. **Input Validation**: Validate all user input at the view level
2. **Content Security Policy**: Use CSP headers to prevent inline scripts
3. **Template Reviews**: Regular security audits of template changes
4. **Alternative Patterns**: Use template composition over `|safe`

### Security Checklist for Templates

- [ ] Remove unnecessary `|safe` filters
- [ ] Validate all user-generated content
- [ ] Use `format_html()` for dynamic HTML
- [ ] Implement CSP headers
- [ ] Regular template security reviews
- [ ] Escape user input in JavaScript contexts

### Emergency Response

If XSS vulnerability is suspected:
1. Remove `|safe` filter immediately
2. Review all user input paths
3. Check recent template changes
4. Audit logs for suspicious activity
5. Update security documentation

---

## Content Security Policy (CSP)

Each service builds its policy in `apps/common/middleware.py` (`SecurityHeadersMiddleware`), with a
fresh nonce per request from `CSPNonceMiddleware`. The edge (Caddy) sets no CSP.

### Policies

Platform (always):

```
default-src 'self';
style-src 'self' 'nonce-<request nonce>'; style-src-attr 'none';
font-src 'self';
script-src 'self' 'nonce-<request nonce>'; script-src-attr 'none';
img-src 'self' data:;
connect-src 'self'; object-src 'none'; base-uri 'self';
form-action 'self' [+ the hosts a view adds];
```

Portal: `CSP_PROFILE` selects the policy, `phase3-target` by default (the shipped one):

```
default-src 'self';
script-src 'self' 'nonce-<request nonce>' https://js.stripe.com; script-src-attr 'none';
style-src 'self' 'nonce-<request nonce>'; style-src-attr 'none';
img-src 'self' data: https://*.stripe.com;
font-src 'self'; connect-src 'self' https://api.stripe.com;
frame-src 'self' https://js.stripe.com https://*.stripe.com; frame-ancestors 'none';
form-action 'self'; base-uri 'self'; object-src 'none'; media-src 'self';
```

`phase2-target` is the same plus `'unsafe-eval'` in `script-src`. `current` is the legacy policy
(`'unsafe-inline'` and `'unsafe-eval'`) and is served only when named. Both services fail closed
(#206): an unknown profile serves `phase3-target` (with a 🔥 log and the `portal.W003` deploy
warning), and a request without a nonce gets no inline allowance at all. `CSP_REPORT_ONLY` switches
the Portal's header to Report-Only; the deploy check warns (`portal.W002`) when it is set.

### Rules for templates and code

- **No inline scripts or styles without the nonce.** Every `<script>` and `<style>` in a template
  carries `nonce="{{ csp_nonce }}"`. A page rendered without context processors (the Portal 500
  page) passes `csp_nonce` from the request explicitly.
- **No inline event handlers** (`onclick=`, `hx-on`): use `data-action` and the delegated registry
  (`shared/ui/static/js/ui-actions.js`).
- **No `style=` attributes**, in templates or in HTML built in Python. Static styling is a class
  (Tailwind, or a rule in `assets/css/input.css`). A value the server computes, such as a progress bar
  width, goes in `data-width-pct="{{ value }}"` on an element with the `w-0` class;
  `shared/ui/static/js/data-width.js` (loaded by both base templates) applies it through the CSSOM,
  clamped to 0-100, on load and after every htmx swap and settle. Alpine's `:style` binding writes the
  attribute too, so it is refused the same way.
- **CSSOM writes are allowed**: `el.style.x = ...`, Alpine `x-show`/`x-transition`, `classList`.
  `setAttribute('style', ...)` and HTML strings containing `style=` are not.
- **htmx** runs with `includeIndicatorStyles = false` (its indicator rules ship in the bundle) and
  `attributesToSettle = ['class', 'width', 'height']` (settle would copy `style` with `setAttribute`).
- **Don't re-parse a whole page in the browser** to lift a fragment out of it (DOMParser): its style
  elements carry another response's nonce and are reported. Ask the view for the partial instead.
- **Values for Alpine go in `data-*` attributes**, never through `escapejs` into a directive. The
  CSP build's expression parser does not decode `\uXXXX`, so `-` reached the component as `u002D`.

Guardrails pin each rule: `tests/ui/test_csp_handler_inventory_guardrail.py` in both services
(handlers, `style=` in templates and in Python, `escapejs` in Alpine directives, unregistered named
`x-data`), `tests/ui/test_csp_nonce_policy.py` (every inline tag has the nonce) and
`tests/ui/test_htmx_indicator_styles.py`.

Known degraded pages: Django's own CSRF-failure page and the DEBUG-only technical 404/500 pages carry
un-nonced styles and render unstyled; Django admin colour cues set with `format_html` style
attributes fall back to the default colour; the local-only `TraceMiddleware` overlay renders
unstyled. None of them breaks.

### Verifying a policy change

1. **Candidate run (finds stragglers).** `make dev-e2e-csp-candidate-bg` starts the E2E stack with
   the strict policy sent Report-Only beside an enforced policy that keeps the old style allowance
   (`CSP_CANDIDATE_REPORT_ONLY`, honoured only with `DEBUG`). `make test-e2e` then fails on every
   reported violation through the page monitor's CSP check, with the source file and line, while the
   pages keep working. Report-Only proves nothing about blocking.
2. **Enforced run (proves blocking).** `make stop-e2e`, `make dev-e2e-csp-bg`, then
   `make test-e2e-csp` (both default to `phase3-target`). `csp-check` refuses a stack that sends any
   Report-Only header. The oracle gate loads a control page on each service that plants an inline
   handler, a style attribute and an un-nonced `<style>`, and requires exactly those three violations,
   blocked, plus a nonce'd `<style>` that applies. Then run `make test-e2e` against the same stack.

CI's `browser-csp` job runs step 2 at `phase3-target`.

3. **Stripe (opt-in, needs Stripe TEST keys).** In one shell, export `STRIPE_PUBLISHABLE_KEY=pk_test_...`
   and `STRIPE_SECRET_KEY=sk_test_...` (optionally `STRIPE_WEBHOOK_SECRET=whsec_...`), then
   `make stop-e2e`, `make dev-e2e-stripe-bg` and `make test-e2e-stripe`. The keys come only from that
   shell (live keys are refused) and reach only the Platform server; an ordinary stack start clears
   them again. The check requires the Payment Element to become ready and accept the `4242` test
   card with zero CSP violations, and lists any it records.

> For full header configuration details, see [Security Configuration Guide](../security/SECURITY_CONFIGURATION.md#4-security-headers).

---

## HTMX CSRF Protection

All HTMX `POST` endpoints require CSRF tokens. Use `hx-headers` to include the token:

```html
<button hx-post="{% url 'app:action' %}" hx-headers='{"X-CSRFToken": "{{ csrf_token }}"}' hx-swap="none" hx-indicator="#spinner">
    Perform Action
</button>
```

For forms using `hx-post`, you can also use the standard `{% csrf_token %}` hidden input if the form is submitted as `application/x-www-form-urlencoded`.

> For complete HTMX patterns (partials, E2E testing, triggers), see the [HTMX Guidelines in CLAUDE.md](../../CLAUDE.md#htmx-guidelines).

---

## Content Sanitization

When using `|safe` in templates, all HTML content **must** be constructed safely at the view layer:

- Use `format_html()` for any dynamic HTML generation
- Use dataclass objects with pre-defined HTML structure for table cells and modals
- Never pass user input directly to `|safe` — always escape or construct via `format_html()`

```python
from django.utils.html import format_html

# SAFE: format_html escapes parameters
cell_html = format_html('<a href="{}">{}</a>', url, label)

# DANGEROUS: never do this
cell_html = f'<a href="{url}">{label}</a>'
```

> For Django template formatting rules (comparison operators, filter arguments, HTMX attributes), see the [Django Template Pitfalls in CLAUDE.md](../../CLAUDE.md#django-template-pitfalls).

---

## Related Documents

- [Security Configuration Guide](../security/SECURITY_CONFIGURATION.md) — full CSP header and security settings
- [Security Compliance Assessment](../security/SECURITY_COMPLIANCE_ASSESSMENT.md) — CSP gap analysis
- [CLAUDE.md HTMX Guidelines](../../CLAUDE.md#htmx-guidelines) — HTMX development patterns
- [CLAUDE.md Django Template Pitfalls](../../CLAUDE.md#django-template-pitfalls) — template formatting rules

---

**Last Updated**: March 2026
**Review Schedule**: Quarterly
