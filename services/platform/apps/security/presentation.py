"""Describe stored detection, enforcement and catch-up facts independently."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.conf import settings
from django.db.models import Case, IntegerField, Min, Q, Value, When
from django.db.models.functions import Coalesce, Least
from django.utils.translation import gettext as _

from .models import SecuritySource, SecuritySyncState

STALE_AFTER = timedelta(minutes=3)
# Worst first: a combined staff action reports the worst outcome among its linked requests.
OUTCOME_SEVERITY = ("unknown", "partial", "rejected", "superseded", "expired", "unverified", "pending", "complete")
FAILED_OUTCOMES = frozenset({"unavailable", "enqueue_failed", "identity_changed", "superseded", "reconfigured"})


@dataclass(frozen=True)
class SourceStatus:
    source: SecuritySource
    state: SecuritySyncState | None
    freshness: str
    detection: str
    enforcement: str
    clock: str
    alerts: str
    stale: bool


def _flag(health: object, group: str, field: str) -> bool | None:
    if not isinstance(health, dict):
        return None
    value = health.get(group)
    result = value.get(field) if isinstance(value, dict) else None
    return result if type(result) is bool else None


def source_status(source: SecuritySource, now: datetime) -> SourceStatus:
    state = getattr(source, "sync_state", None)
    health = state.health if state else {}
    stale = (
        state is None
        or state.outcome in FAILED_OUTCOMES
        or state.last_published_generation != source.generation
        or state.last_decision_sync_at is None
        or now - state.last_decision_sync_at > STALE_AFTER
    )
    if source.retired_at:
        freshness = _("Retired source")
        stale = True
    elif not source.sync_enabled or not settings.PRAHO_CROWDSEC_SYNC_ENABLED:
        freshness = _("Synchronization disabled")
    elif state is None or state.last_decision_sync_at is None:
        freshness = _("Never synchronized")
    elif state.outcome in FAILED_OUTCOMES:
        freshness = _("Degraded; last snapshot retained")
    else:
        freshness = _("Stale") if stale else _("Decisions current")
    canonical = _flag(health, "configuration", "qualified")
    active = _flag(health, "engine", "active")
    detection = _("Unconfirmed")
    if canonical is True and active is not None:
        detection = _("Reported running") if active else _("Reported stopped")
    simulation = health.get("simulation") if isinstance(health, dict) else None
    bouncer = _flag(health, "bouncer", "active")
    enforcement = _("Unconfirmed")
    if canonical is True and _flag(health, "firewall", "qualified") is True:
        if simulation is True and bouncer is False and _flag(health, "firewall", "ban_sets_empty") is True:
            enforcement = _("Simulation; bans cleared")
        elif simulation is False and bouncer is True:
            enforcement = _("Bouncer process reported running")
    clock = _("Qualified") if _flag(health, "clock", "qualified") is True else _("Unqualified or unknown")
    if state and state.has_more:
        alerts = _("Catch-up pending")
    elif state and state.last_alert_sync_at and now - state.last_alert_sync_at <= STALE_AFTER:
        alerts = _("Caught up")
    else:
        alerts = _("Not current")
    return SourceStatus(source, state, freshness, detection, enforcement, clock, alerts, stale)


def outcome_rank(field: str) -> Case:
    """A stored status as its OUTCOME_SEVERITY index (worst is 0); an unrecognised status counts as unknown."""
    return Case(
        *[When(**{field: status}, then=Value(index)) for index, status in enumerate(OUTCOME_SEVERITY)],
        default=Value(0),
        output_field=IntegerField(),
    )


def combined_outcome_rank() -> Least:
    """The worst stored outcome of a request and its linked child requests, for history labels and filters."""
    return Least(
        outcome_rank("status"),
        # Only real child rows count: the join's NULL row for a request with no children is not "unknown".
        Coalesce(
            Min(outcome_rank("children__status"), filter=Q(children__isnull=False)), Value(len(OUTCOME_SEVERITY) - 1)
        ),
        output_field=IntegerField(),
    )


def compound_status(statuses: Iterable[str]) -> str:
    """Complete only when every linked request is complete; otherwise the worst recorded outcome."""
    present = set(statuses)
    return next((status for status in OUTCOME_SEVERITY if status in present), "unknown")


def summarize_sources(statuses: Iterable[SourceStatus]) -> dict[str, int]:
    """Bucket sources once each: retired, then synchronization disabled, then stale, else current."""
    buckets = {"current": 0, "stale": 0, "disabled": 0, "retired": 0}
    for status in statuses:
        source = status.source
        if source.retired_at is not None:
            buckets["retired"] += 1
        elif not source.sync_enabled or not settings.PRAHO_CROWDSEC_SYNC_ENABLED:
            buckets["disabled"] += 1
        elif status.stale:
            buckets["stale"] += 1
        else:
            buckets["current"] += 1
    return buckets
