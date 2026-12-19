# ADR-0071: UTC Clocks, Operator Fiscal Dates, Viewer Display

## Status

**Accepted** — 2026-12-18 (#778, the Django-services half). The host and node half of #778 (UTC system clocks, chrony,
zoned systemd timers) is not decided here and #778 stays open for it.

## Date

2026-12-18

## Authors

PRAHO maintainers

## Context

Both services run `USE_TZ = True`, so every stored datetime is UTC, and `TIME_ZONE` is the operator's zone
(`Europe/Bucharest`, the only zone `prod.py` accepts for a Romanian operator; ADR-0041 keeps it an explicit setting,
ADR-0047 makes the fiscal jurisdiction a parameter). Three different things have a time, and before #778 the code mixed
them:

- **Instants** (when something happened) were already UTC in the database.
- **Fiscal dates** (an invoice's tax point, a VAT rule's first day, the year in an order number, the day a billing period
  ends) are calendar days on the operator's clock. Several places read the UTC calendar instead
  (`timezone.now().date()`, `.year`, `.day`, `strftime` on a stored value), which is the previous day between 00:00 and
  02:00/03:00 Bucharest. Others used `timezone.localdate()`/`localtime()`/`make_aware()` without a zone: those follow
  Django's *activated* zone, so they were right only because nothing activates one. Activating a viewer's zone would have
  moved a tax point.
- **Display** (what a person reads on a screen) should be the viewer's zone where one is known.

Subscription periods were the largest case. Their anchor was the UTC day of the start, and periods, notice and charge
times were advanced on the UTC wall clock, so the operator's billing date moved by a day across daylight saving time.

## Decision

**Clocks and logs are UTC. Fiscal dates are the operator's calendar (`TIME_ZONE`), whatever zone is active. Display is
the viewer's zone, in the rendering layer only; no request ever activates a timezone.**

### Fiscal dates

- Fiscal code takes "today" from `apps.common.utils.operator_today()` and the day of an instant from
  `operator_local_date()`. Midnight of an operator day is `operator_start_of_day()`. Any other conversion names
  `timezone.get_default_timezone()` explicitly.
- Customer-facing dates are written by `format_document_date()` (`DD.MM.YYYY`, as on the invoice PDF) and, where a time
  matters, `format_document_datetime()` (`DD.MM.YYYY HH:MM`, operator wall clock). Machine fields (API values, ISO
  strings) stay ISO.
- Order numbers carry the operator's year.

### Subscription periods

- **The anchor is canonical and written once:** the operator's day of month on which the first paid period starts. That
  is the activation instant, or the end of a trial, since the paid period starts when the trial ends. Creation,
  `activate()` (first activation only) and `start_trial()` write it; nothing infers it later. Migration 0024 rewrote
  existing rows to exactly that value.
- **Periods advance on the operator calendar:** months on the operator date (a month-end anchor clamps in a short month
  and comes back in the next long one), custom cycles, trials, notice lead days and the charge lead time in operator
  calendar days, all at the same operator wall time. A wall time inside the spring gap moves forward; an ambiguous
  autumn time takes its first occurrence. Every value is returned, compared and stored as a UTC instant, because a
  zone-local aware datetime can compare unequal to its own instant (PEP 495).
- **Reconciliation knows one formula.** A stored cycle must end where the new formula says; there is no legacy
  alternative. Migration 0024 moved every *unprepared* cycle and schedule. A *prepared* cycle (a proforma, invoice or
  usage invoice exists, or collection is under way) is a commitment and is never moved; if it disagrees with the new
  formula, reconciliation refuses it and an operator resolves it. With no live customer data in the alpha this is an
  acceptable stop. `resume()` likewise moves an unprepared renewal cycle with the boundary it extends and leaves a
  prepared one to the convergence overlap guard.
- Renewal discovery looks one day further ahead than the lead time, because a calendar deadline is 23 elapsed hours
  closer across the autumn change; the exact deadline is applied per subscription.

### Logs

Gunicorn's access and error logs are UTC (Django's `tzset()` would otherwise make them Bucharest time), and the audit
formatters write UTC without the deprecated `utcfromtimestamp`, keeping the exact text the audit integrity chain hashes.
Django's own `[{asctime}]` formatters and the host clocks belong to the host half of #778.

### Enforcement

`scripts/lint_fiscal_dates.py` (`make lint` phase 15 and a pre-commit hook) resolves names through imports and aliases and
scans function bodies. Everywhere in `services/*/apps` it rejects `timezone.now().date()`, `.year`, `.month` and `.day`,
a naive `datetime.now()` (including `now(None)`), `datetime.today()`, `date.today()`, `utcnow()` and
`utcfromtimestamp()`. In billing and `common/tax_service.py` it also rejects `localdate`, `localtime` and `make_aware`
without a zone (or with `None`). Its allowlist names a qualified function, a rule and an exact count, so a second unsafe
call in an excused function still fails; the only entry is the ACME client, whose library compares naive local
deadlines.

Bindings are tracked per scope in statement order, not per control-flow path. An assignment's value is read before its
own targets bind, so `date = date.today()` is caught, while a parameter or an earlier local of the same name stays
visible. The limits are accepted:

- A scope that imports a name and also rebinds it, such as a function importing Django's `timezone` and later assigning
  `timezone = clock`, resolves every read to the import and is flagged after the rebinding too. That false positive
  fails loudly and the fix is to rename the variable.
- Known misses: a binding on a path that never runs (`for date in []:`, an untaken branch) still hides a later
  `date.today()`, and unbinding (`del date`, or the end of an `except ... as date:` block) is not tracked.

Flow-sensitive binding is out of scope.

## Consequences

- An invoice issued at 00:30 Bucharest on 1 January is dated 1 January, priced with that day's VAT rule, and its order
  is numbered in the new year, whatever zone the staff member works in.
- A future viewer-zone feature can render in the viewer's zone without moving any fiscal value; tests activate New York
  to prove it.
- Customer emails show dates as `DD.MM.YYYY`, matching the PDF.
- The lint cannot see a clock value read into a variable first (`now = timezone.now(); now.day`); that stays a review
  item.
- The order-number allocator still cannot lock an empty new-year sequence; the unique constraint and the save retry are
  the guard. This predates #778.

## References

- #778; ADR-0041 (explicit `TIME_ZONE`); ADR-0047 (jurisdiction-parameterised tax policy)
- `docs/development/LOCALISATION.md` (display boundary)
- Django time zones: https://docs.djangoproject.com/en/5.2/topics/i18n/timezones/
- PEP 495 (local time disambiguation): https://peps.python.org/pep-0495/
