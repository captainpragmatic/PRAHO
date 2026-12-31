"""
Account Health Banner — persistent, non-dismissible alerts for critical account conditions.

Evaluates invoice, service, ticket, and maintenance summaries to produce a single blended banner
shown on every portal page until the customer resolves the underlying issue.

Architecture:
- Pure functions (evaluate_conditions, blend_banner) for testability
- Session-cached invoice/service/ticket summaries with TTL; maintenance refreshes every request
- Context processor integration via get_account_health()
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from django.core.cache import cache
from django.http import HttpRequest
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from apps.api_client.services import PlatformAPIError
from apps.billing.services import InvoiceViewService
from apps.common.localisation import DisplayLocalisation
from apps.common.localisation_services import get_request_localisation
from apps.services.maintenance import (
    MaintenanceSummary,
    maintenance_heading,
    maintenance_period,
    maintenance_receipt,
)
from apps.services.services import ServicesAPIClient, _empty_services_summary
from apps.tickets.services import TicketsAPIClient, _empty_tickets_summary

logger = logging.getLogger(__name__)

# Same TTL as membership cache in decorators.py
ACCOUNT_HEALTH_CACHE_TTL = 300  # 5 minutes


@dataclass(frozen=True)
class AccountCondition:
    """A single detected account issue."""

    key: str
    severity: str  # "critical", "warning", "info"
    priority: int  # Lower = higher priority
    count: int
    message: str
    cta_text: str
    cta_url: str


@dataclass(frozen=True)
class AccountHealthBanner:
    """The blended banner shown to the customer."""

    severity: str  # "critical", "warning", "info"
    message: str
    cta_text: str
    cta_url: str
    condition_count: int


class _AccountHealthRequest(HttpRequest):
    """Typed request-local presentation state, shared by the partial and context processor."""

    maintenance_unavailable: bool
    account_health_exclude_service: int | None
    _account_health_identity: tuple[object, object, object]
    _account_health_banner: AccountHealthBanner | None


def _hosting_conditions(services_summary: dict[str, Any]) -> list[AccountCondition]:
    counts = services_summary.get("hosting_warning_counts")
    if not isinstance(counts, dict):
        return []
    conditions = []
    for kind, severity, priority in (("critical", "critical", 3), ("warning", "warning", 4)):
        count = counts.get(kind)
        if type(count) is not int or count <= 0:
            continue
        message = (
            ngettext(
                "%(count)d service has a recorded warning that its hosting allowance was reached.",
                "%(count)d services have recorded warnings that their hosting allowances were reached.",
                count,
            )
            if kind == "critical"
            else ngettext(
                "%(count)d service has a recorded warning about high hosting usage.",
                "%(count)d services have recorded warnings about high hosting usage.",
                count,
            )
        ) % {"count": count}
        conditions.append(
            AccountCondition(
                key=f"hosting_{kind}",
                severity=severity,
                priority=priority,
                count=count,
                message=message,
                cta_text=_("Review usage"),
                cta_url="/services/",
            )
        )
    return conditions


def evaluate_conditions(
    invoice_summary: dict[str, Any],
    services_summary: dict[str, Any],
    tickets_summary: dict[str, Any],
    maintenance_summary: MaintenanceSummary | None = None,
    *,
    display: DisplayLocalisation | None = None,
) -> list[AccountCondition]:
    """Evaluate account summaries and return active conditions sorted by priority.

    Pure function — no I/O, no side effects. Returns an empty list when everything is healthy.
    """
    conditions: list[AccountCondition] = _hosting_conditions(services_summary)

    # Priority 1: Suspended services (critical)
    suspended = int(services_summary.get("suspended_services", 0))
    if suspended > 0:
        conditions.append(
            AccountCondition(
                key="suspended_services",
                severity="critical",
                priority=1,
                count=suspended,
                message=ngettext(
                    "You have %(count)d suspended service.",
                    "You have %(count)d suspended services.",
                    suspended,
                )
                % {"count": suspended},
                cta_text=_("View Services"),
                cta_url="/services/?status=suspended",
            )
        )

    # Priority 2: Overdue invoices (critical)
    overdue = int(invoice_summary.get("overdue_invoices", 0))
    if overdue > 0:
        conditions.append(
            AccountCondition(
                key="overdue_invoices",
                severity="critical",
                priority=2,
                count=overdue,
                message=ngettext(
                    "You have %(count)d overdue invoice.",
                    "You have %(count)d overdue invoices.",
                    overdue,
                )
                % {"count": overdue},
                cta_text=_("View Invoices"),
                cta_url="/billing/invoices/?status=overdue",
            )
        )

    # Priority 3: Services expiring soon (warning)
    expiring = int(services_summary.get("expiring_soon", 0))
    if expiring > 0:
        conditions.append(
            AccountCondition(
                key="expiring_soon",
                severity="warning",
                priority=3,
                count=expiring,
                message=ngettext(
                    "%(count)d service is expiring soon.",
                    "%(count)d services are expiring soon.",
                    expiring,
                )
                % {"count": expiring},
                cta_text=_("View Renewals"),
                cta_url="/services/?status=expiring",
            )
        )

    # Priority 4: Tickets waiting on customer (info)
    waiting = int(tickets_summary.get("waiting_on_customer", 0))
    if waiting > 0:
        conditions.append(
            AccountCondition(
                key="waiting_on_customer",
                severity="info",
                priority=4,
                count=waiting,
                message=ngettext(
                    "%(count)d ticket is waiting for your reply.",
                    "%(count)d tickets are waiting for your reply.",
                    waiting,
                )
                % {"count": waiting},
                cta_text=_("Reply"),
                cta_url="/tickets/?status=waiting_on_customer",
            )
        )

    if maintenance_summary and maintenance_summary["windows"]:
        window = min(
            maintenance_summary["windows"],
            key=lambda item: (
                {"overran": 0, "running": 1, "scheduled": 2}[item["status"]],
                cast(datetime, parse_datetime(item["starts_at"])),
                item["id"],
            ),
        )
        heading = maintenance_heading(window)
        if display is not None:
            heading = _("%(heading)s: %(period)s.") % {
                "heading": heading,
                "period": maintenance_period(window, display),
            }
        conditions.append(
            AccountCondition(
                key="maintenance",
                severity="warning" if window["status"] == "overran" else "info",
                priority=3,
                count=len(maintenance_summary["windows"]),
                message=heading,
                cta_text=_("Details"),
                cta_url=f"/services/{window['service_ids'][0]}/#maintenance-attention",
            )
        )

    conditions.sort(key=lambda c: c.priority)
    return conditions


# Severity ranking for escalation
_SEVERITY_RANK = {"critical": 3, "warning": 2, "info": 1}

# Threshold for switching from "X and Y" to "X, Y, and N more" blending
_TWO_CONDITIONS = 2


def blend_banner(conditions: list[AccountCondition]) -> AccountHealthBanner | None:
    """Blend multiple conditions into a single banner.

    Rules:
    - 0 conditions → None (no banner)
    - 1 condition  → that condition's message
    - 2 conditions → "X and Y."
    - 3+ conditions → "X, Y, and N more issues."

    Severity = highest among active conditions.
    CTA = from highest-priority (first) condition.
    """
    if not conditions:
        return None

    # Highest severity among all conditions
    severity = max(conditions, key=lambda c: _SEVERITY_RANK.get(c.severity, 0)).severity

    # CTA from highest-priority condition (already sorted, first item)
    top = conditions[0]

    if len(conditions) == 1:
        message = top.message
    elif len(conditions) == _TWO_CONDITIONS:
        message = _("%(first)s %(second)s") % {
            "first": conditions[0].message,
            "second": conditions[1].message,
        }
    else:
        remaining = len(conditions) - _TWO_CONDITIONS
        extra = ngettext(
            "and %(count)d more issue.",
            "and %(count)d more issues.",
            remaining,
        ) % {"count": remaining}
        message = f"{conditions[0].message} {conditions[1].message} {extra}"

    return AccountHealthBanner(
        severity=severity,
        message=message,
        cta_text=top.cta_text,
        cta_url=top.cta_url,
        condition_count=len(conditions),
    )


@dataclass(frozen=True)
class _Summaries:
    """The three summaries and which reads succeeded. A read that failed gives its empty shape."""

    invoice: dict[str, Any]
    services: dict[str, Any]
    tickets: dict[str, Any]
    invoice_ok: bool
    services_ok: bool
    tickets_ok: bool  # an account with no tickets reads exactly like a failed read: unknown, not failed


def _read_summaries(
    customer_id: int, user_id: int, *, exclude_service_id: int | None = None, billing: bool = True
) -> _Summaries:
    """Read the summaries; `billing=False` skips the invoice read, which Platform refuses to non-billing roles."""
    invoice_summary: dict[str, Any] = {}
    services_summary: dict[str, Any] = {}
    tickets_summary: dict[str, Any] = {}
    invoice_ok = services_ok = tickets_ok = True

    if billing:
        invoice_service = InvoiceViewService()
        try:
            invoice_summary = invoice_service.get_invoice_summary(
                customer_id, user_id, exclude_service_id=exclude_service_id
            )
        except (PlatformAPIError, Exception) as e:
            logger.warning("⚠️ [AccountHealth] Failed to fetch invoice summary: %s", e)
            invoice_ok = False
        else:
            # The underlying client swallows non-rate-limit errors and returns the
            # empty fallback. Comparing against the canonical empty shape lets us
            # detect that swallowed failure here so we don't cache zeros.
            if invoice_summary == invoice_service._empty_summary():
                invoice_ok = False

    try:
        services_summary = ServicesAPIClient().get_services_summary(
            customer_id, user_id, exclude_service_id=exclude_service_id
        )
    except (PlatformAPIError, Exception) as e:
        logger.warning("⚠️ [AccountHealth] Failed to fetch services summary: %s", e)
        services_ok = False
    else:
        if services_summary == _empty_services_summary():
            services_ok = False

    try:
        tickets_summary = TicketsAPIClient().get_tickets_summary(customer_id, user_id)
    except (PlatformAPIError, Exception) as e:
        logger.warning("⚠️ [AccountHealth] Failed to fetch tickets summary: %s", e)
        tickets_ok = False
    else:
        if tickets_summary == _empty_tickets_summary():
            tickets_ok = False

    return _Summaries(invoice_summary, services_summary, tickets_summary, invoice_ok, services_ok, tickets_ok)


def _fetch_summaries(
    customer_id: int,
    user_id: int,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], bool]:
    """Fetch all three summaries from Platform API.

    Returns ``(invoice, services, tickets, all_succeeded)`` where each
    summary defaults to ``{}`` on per-call failure and ``all_succeeded``
    is True only when every fetch completed without raising. The
    orchestrator uses ``all_succeeded`` to gate session-cache writes —
    caching the empty-fallback shape would suppress the overdue /
    suspended / waiting banners for ACCOUNT_HEALTH_CACHE_TTL (300s)
    even after the platform recovers (PR #164 review finding H2b).
    """
    read = _read_summaries(customer_id, user_id)
    return read.invoice, read.services, read.tickets, read.invoice_ok and read.services_ok and read.tickets_ok


def remember_account_health(
    session: Any, customer_id: object, invoice: dict[str, Any], services: dict[str, Any], tickets: dict[str, Any]
) -> None:
    """Cache the summaries in the session, recording the customer they were fetched for."""
    session["account_health_data"] = {
        "customer_id": str(customer_id),
        "invoice": invoice,
        "services": services,
        "tickets": tickets,
    }
    session["account_health_fetched_at"] = time.time()


def cached_account_health(session: Any, customer_id: object) -> dict[str, Any] | None:
    """The cached summaries, if fresh and fetched for this customer; otherwise None.

    A request that started before a company switch can store the previous customer's summaries
    after it, so an entry for another customer (or one that names none) is never used.
    """
    cached = session.get("account_health_data")
    if not isinstance(cached, dict) or cached.get("customer_id") != str(customer_id):
        return None
    if time.time() - session.get("account_health_fetched_at", 0) > ACCOUNT_HEALTH_CACHE_TTL:
        return None
    return cached if _warning_counts_current(cached.get("services", {})) else None


def _warning_counts_current(services: object) -> bool:
    """False once the services summary's hosting warning counts have passed their own deadline."""
    deadline = services.get("hosting_warning_counts_valid_until") if isinstance(services, dict) else None
    if isinstance(deadline, str):
        expires_at = parse_datetime(deadline)
        if expires_at is None or timezone.is_naive(expires_at) or expires_at <= timezone.now():
            return False
    return True


def account_health_exclusion(request: HttpRequest) -> int | None:
    """The service whose own conditions this request's banner leaves out (#787): set by its page or its poll."""
    service_id = getattr(request, "account_health_exclude_service", None)
    return service_id if isinstance(service_id, int) and not isinstance(service_id, bool) else None


def _excluding_cache_key(customer_id: object, user_id: object, service_id: int, billing: bool) -> str:
    # The billing access is part of the key: a member who loses it never reads the invoice counts cached before.
    return f"account-health:excluding:{customer_id}:{user_id}:{service_id}:{'billing' if billing else 'service'}"


def _summaries_excluding(
    customer_id: int, user_id: int, service_id: int, *, billing: bool
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]] | None:
    """The summaries without the service page's own conditions (#787), or None when they can't be had.

    Kept apart from the account-wide session entry, so the dashboard never shows the trimmed banner, and
    in the cache rather than the session, so a poll never writes the session. A member without billing
    access gets no invoice read (Platform refuses it to them). A failed or refused excluded read (Platform
    answers 404 for a service that isn't the customer's) gives None: the caller then shows the
    account-wide banner, repeating a condition rather than hiding one. The tickets read is not part of
    the exclusion, and an account with no tickets reads like a failed read, so it only decides caching.
    """
    key = _excluding_cache_key(customer_id, user_id, service_id, billing)
    cached = cache.get(key)
    if isinstance(cached, dict) and _warning_counts_current(cached.get("services", {})):
        return cached.get("invoice", {}), cached.get("services", {}), cached.get("tickets", {})
    read = _read_summaries(customer_id, user_id, exclude_service_id=service_id, billing=billing)
    if not (read.services_ok and read.invoice_ok):
        return None
    if read.tickets_ok:
        cache.set(
            key, {"invoice": read.invoice, "services": read.services, "tickets": read.tickets}, ACCOUNT_HEALTH_CACHE_TTL
        )
    return read.invoice, read.services, read.tickets


def _billing_visible(request: HttpRequest, customer_id: object) -> bool | None:
    """Whether the member may see billing (Platform's invoice summary answers only BILLING_ROLES), or None.

    None when no role could be read. The service page's viewer is a member, so that is a failed read: a degraded
    answer raises, and any other failure reads as no memberships. It is never "no billing access".
    """
    from apps.common.decorators import BILLING_ROLES, _get_user_role_for_customer  # noqa: PLC0415  # import cycle

    role = _get_user_role_for_customer(request, str(customer_id))
    return None if role is None else role in BILLING_ROLES


def _without_service_maintenance(summary: MaintenanceSummary | None, service_id: int) -> MaintenanceSummary | None:
    """Maintenance windows affecting only the excluded service leave the banner: its page shows them."""
    if summary is None:
        return None
    windows = [window for window in summary["windows"] if list(window.get("service_ids") or []) != [service_id]]
    return {**summary, "windows": windows}


def _build_account_health(request: HttpRequest) -> AccountHealthBanner | None:
    """Orchestrator: check session cache, fetch if stale, build banner.

    Follows the TTL-in-session pattern from decorators.py:
    - Stores raw summaries + fetch timestamp in session
    - Refreshes when TTL expires
    - Pure functions run every request (sub-ms on small dicts)
    - Maintenance always refreshes independently; failed reads remain explicitly unknown

    Sources the active customer from ``request.customer_id`` (set by
    ``apps.users.middleware`` on every authenticated request). The legacy
    ``request.session['customer_id']`` key is the original login customer
    and does NOT update on company-switcher actions, so reading it would
    fetch the wrong customer's summaries after a switch (PR #164 review
    finding H4).
    """
    customer_id = getattr(request, "customer_id", None)
    user_id = request.session.get("user_id")
    if not customer_id or not user_id:
        return None

    exclude = account_health_exclusion(request)
    excluded = None
    if exclude is not None:
        try:
            billing = _billing_visible(request, customer_id)
        except PlatformAPIError as e:
            logger.warning("⚠️ [AccountHealth] Role check failed, banner stays account-wide: %s", e)
            billing = None
        # No role read (throttled, Platform not answering, or any other failure): show the account-wide banner,
        # repeating this page's conditions rather than hiding another service's, and cache no trimmed result.
        if billing is not None:
            excluded = _summaries_excluding(int(customer_id), int(user_id), exclude, billing=billing)
    cached = cached_account_health(request.session, customer_id) if excluded is None else None
    if excluded is not None:
        invoice_summary, services_summary, tickets_summary = excluded
    elif cached is not None:
        invoice_summary = cached.get("invoice", {})
        services_summary = cached.get("services", {})
        tickets_summary = cached.get("tickets", {})
    else:
        invoice_summary, services_summary, tickets_summary, all_succeeded = _fetch_summaries(
            int(customer_id),
            int(user_id),
        )
        # Only cache when every summary fetch succeeded. Caching after a
        # partial failure stamps an empty fallback as fresh-for-300s and
        # silently suppresses banners that should have been shown (H2b).
        if all_succeeded:
            remember_account_health(request.session, customer_id, invoice_summary, services_summary, tickets_summary)

    maintenance = _current_maintenance(request, int(customer_id), int(user_id))
    if excluded is not None and exclude is not None:
        maintenance = _without_service_maintenance(maintenance, exclude)
    conditions = evaluate_conditions(
        invoice_summary,
        services_summary,
        tickets_summary,
        maintenance,
        display=get_request_localisation(request),
    )
    return blend_banner(conditions)


def _current_maintenance(request: HttpRequest, customer_id: int, user_id: int) -> MaintenanceSummary | None:
    """Recheck every request; last known state is a labelled fallback, never a fresh empty answer."""
    state = cast(_AccountHealthRequest, request)
    state.maintenance_unavailable = False
    cache_key = f"maintenance:last-known:{customer_id}:{user_id}"
    try:
        summary = maintenance_receipt(
            {
                "success": True,
                "data": {"maintenance": ServicesAPIClient().get_maintenance_summary(customer_id, user_id)},
            }
        )
    except PlatformAPIError as error:
        state.maintenance_unavailable = True
        logger.warning("⚠️ [AccountHealth] Maintenance summary is unavailable")
        if error.status_code in {400, 401, 403, 404}:
            cache.delete(cache_key)
            return None
        previous = cache.get(cache_key)
        if previous is not None:
            try:
                return maintenance_receipt({"success": True, "data": {"maintenance": previous}})
            except PlatformAPIError:
                return None
        return None
    # A poll must not become a session writer: an older in-flight response could
    # otherwise overwrite a concurrent company switch's whole session document.
    cache.set(cache_key, summary, ACCOUNT_HEALTH_CACHE_TTL)
    return summary


def get_account_health(request: HttpRequest) -> AccountHealthBanner | None:
    """Share one snapshot between the view and its context processor, never between polls."""
    identity = (
        getattr(request, "customer_id", None),
        request.session.get("user_id"),
        account_health_exclusion(request),
    )
    if getattr(request, "_account_health_identity", None) == identity:
        return cast(AccountHealthBanner | None, getattr(request, "_account_health_banner", None))
    banner = _build_account_health(request)
    state = cast(_AccountHealthRequest, request)
    state._account_health_identity = identity
    state._account_health_banner = banner
    return banner
