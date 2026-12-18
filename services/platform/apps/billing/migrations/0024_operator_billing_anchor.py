"""Move subscription anchors and renewal schedules onto the operator calendar (#778, ADR-0071).

Before #778 the anchor was the UTC day of the subscription's start, and periods, notice and charge
times were advanced on the UTC wall clock. The code now writes one canonical anchor, the operator's
day of the first paid period start (activation, or the end of a trial), and advances everything by
operator calendar months and days. This rewrites existing rows to exactly what the new code would
have stored:

- the anchor of every subscription that can still renew, cancelled ones included (they can be
  reactivated before their paid period ends); a pending one, never activated, is left without one
  and activation assigns it. A row with no recorded start keeps its stored anchor (or, with none,
  takes its period end's operator day). If the stored period end already disagrees with that day (the UTC
  arithmetic put it a day off), the anchor is the period end's operator day instead, so the next
  renewal is a full cycle from the boundary the customer paid for, not a one-day period;
- the next notice, billing and charge times, unless the renewal they schedule is already prepared;
- the period end and charge time of every upcoming cycle that is unprepared and has no frozen terms.

Never touched: current_period_start/current_period_end (paid for); any cycle with a proforma,
invoice or usage invoice or that has left "unbilled" (a prepared commitment); an active cycle (it
accumulates usage against its period) and one with frozen terms. A prepared cycle that disagrees
with the new arithmetic is refused by reconciliation, which an operator resolves (ADR-0071).

The calendar logic is copied here rather than imported, so later changes to the app cannot change
what this migration did. Running it twice changes nothing. Reversing it is a no-op: it does not
restore the UTC-day anchors, which were the bug.
"""

from __future__ import annotations

import calendar
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.db import migrations

_CYCLE_MONTHS = {"monthly": 1, "quarterly": 3, "semi_annual": 6, "annual": 12, "yearly": 12}
_COLLECTION_LEAD_DAYS = 7  # FIXED_RENEWAL_COLLECTION_LEAD_DAYS
_LEAD_DAYS_KEY = "billing.invoice_generation_lead_days"
_LEAD_DAYS_DEFAULT, _LEAD_DAYS_MIN, _LEAD_DAYS_MAX = 14, 7, 30  # billing/config.py
_ENDED = ("expired",)


def _zone() -> ZoneInfo:
    return ZoneInfo(settings.TIME_ZONE)


def _instant(day: date, wall: time) -> datetime:
    return datetime.combine(day, wall).replace(tzinfo=_zone(), fold=0).astimezone(UTC)


def _shift_days(instant: datetime, days: int) -> datetime:
    local = instant.astimezone(_zone())
    return _instant(local.date() + timedelta(days=days), local.time().replace(tzinfo=None))


def _next_end(start: datetime, cycle: str, anchor: int | None, custom_days: int | None) -> datetime | None:
    if cycle == "custom":
        return _shift_days(start, custom_days) if custom_days and custom_days > 0 else None
    months = _CYCLE_MONTHS.get(cycle)
    if months is None:
        return None
    local = start.astimezone(_zone())
    target = local.date().replace(day=1) + relativedelta(months=months)
    day = min(anchor or local.day, calendar.monthrange(target.year, target.month)[1])
    return _instant(target.replace(day=day), local.time().replace(tzinfo=None))


def _lead_days(apps, alias: str) -> int:
    SystemSetting = apps.get_model("settings", "SystemSetting")
    row = SystemSetting.objects.using(alias).filter(key=_LEAD_DAYS_KEY).values("value", "default_value", "is_sensitive").first()
    raw = None if row is None or row["is_sensitive"] else (row["value"] if row["value"] is not None else row["default_value"])
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return _LEAD_DAYS_DEFAULT
    return max(_LEAD_DAYS_MIN, min(_LEAD_DAYS_MAX, value))


def _anchor(
    status: str, trial_end: datetime | None, started_at: datetime | None, end: datetime | None, stored: int | None
) -> int | None:
    if status == "pending" and trial_end is None:
        return None  # never activated: activation assigns it
    if trial_end is not None:  # the paid period starts when the trial ends
        anchor: int | None = trial_end.astimezone(_zone()).day
    elif started_at is not None:
        anchor = started_at.astimezone(_zone()).day
    else:
        anchor = stored  # no start recorded: keep the stored anchor, checked against the boundary below
    if anchor is None:
        return None if end is None else end.astimezone(_zone()).day
    if end is not None:
        boundary = end.astimezone(_zone()).date()
        last_day = calendar.monthrange(boundary.year, boundary.month)[1]
        clamped = anchor > boundary.day == last_day
        if boundary.day != anchor and not clamped:
            # The paid-for boundary sits on another operator day; renewing from it to the old anchor
            # would bill a short period. Keep whole cycles from the boundary instead.
            anchor = boundary.day
    return anchor


def set_operator_billing_anchors(apps, schema_editor) -> None:
    alias = schema_editor.connection.alias
    Subscription = apps.get_model("billing", "Subscription")
    BillingCycle = apps.get_model("billing", "BillingCycle")
    lead_days = _lead_days(apps, alias)

    subscriptions = Subscription.objects.using(alias).exclude(status__in=_ENDED).values(
        "pk",
        "status",
        "trial_end",
        "started_at",
        "current_period_end",
        "billing_cycle",
        "custom_cycle_days",
        "billing_anchor_day",
    )
    for row in subscriptions.iterator():
        anchor = _anchor(
            row["status"], row["trial_end"], row["started_at"], row["current_period_end"], row["billing_anchor_day"]
        )
        updates: dict[str, object] = {"billing_anchor_day": anchor}
        cycles = BillingCycle.objects.using(alias).filter(subscription_id=row["pk"])
        end = row["current_period_end"]
        renewal_prepared = (
            cycles.filter(period_start=end)
            .exclude(proforma__isnull=True, invoice__isnull=True, usage_invoice__isnull=True, collection_status="unbilled")
            .exists()
        )
        if row["status"] != "pending" and end is not None and not renewal_prepared:
            notice = _shift_days(end, -lead_days)
            updates.update(next_proforma_at=notice, next_billing_date=notice, next_charge_at=_shift_days(end, -_COLLECTION_LEAD_DAYS))
        Subscription.objects.using(alias).filter(pk=row["pk"]).update(**updates)

        movable = cycles.filter(
            proforma__isnull=True,
            invoice__isnull=True,
            usage_invoice__isnull=True,
            collection_status="unbilled",
            status="upcoming",
            terms_frozen_at__isnull=True,
        ).values("pk", "period_start")
        for cycle in movable:
            period_end = _next_end(cycle["period_start"], row["billing_cycle"], anchor, row["custom_cycle_days"])
            if period_end is None:
                continue
            BillingCycle.objects.using(alias).filter(pk=cycle["pk"]).update(
                period_end=period_end, charge_scheduled_at=_shift_days(cycle["period_start"], -_COLLECTION_LEAD_DAYS)
            )


class Migration(migrations.Migration):
    dependencies = [
        ("billing", "0023_planchange_staff_escalated_at"),
        ("settings", "0005_secret_context_database_default"),
    ]

    operations = [
        # Reverse is a deliberate no-op: the UTC-day anchors it replaced were the bug.
        migrations.RunPython(set_operator_billing_anchors, migrations.RunPython.noop),
    ]
