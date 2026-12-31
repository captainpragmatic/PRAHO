"""What the service page shows, worked out from Platform's facts (#787).

Platform sends the facts (renewal, price, amount due, suspension, domains, warnings); this module only
arranges them: the page title, one row per domain, and the "Needs your attention" rows in their order.
It computes no money, VAT or dates of its own.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date
from typing import Any

from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.common.localisation import DisplayLocalisation, format_localised_date
from apps.ui.templatetags.formatting import format_currency

# Platform's suspension reasons (`SUSPENSION_REASONS`): the cause, never staff free text.
_SUSPENDED_BECAUSE = {
    "unpaid": lambda: _("Your hosting is suspended because an invoice is unpaid."),
    "account": lambda: _("Your hosting is suspended together with your account."),
    "policy": lambda: _("Your hosting is suspended by our team."),
}

# #783's words for the levels the attention region shows (95% and full); 80% stays on the meter.
_WARNING_WORDS = {
    ("disk", 100): lambda: _("Disk allowance reached"),
    ("disk", 95): lambda: _("Disk allowance almost used up"),
    ("bandwidth", 100): lambda: _("Monthly bandwidth allowance reached"),
    ("bandwidth", 95): lambda: _("Monthly bandwidth allowance almost used up"),
}

FULL = 100  # #783's top level: the allowance is reached

SETTING_UP = frozenset({"pending", "provisioning"})
# A domain whose DNS was seen pointing here. "stale" proves nothing: Platform says so for a domain never
# checked, for an expired result and after a routing change, without keeping the earlier result.
_REACHABLE = frozenset({"connected"})
# The statuses in which a hosting account serves the site.
_SERVING = frozenset({"active", "suspended"})
# Readings Platform has confirmed now; "stale" is the last known condition during an observation gap.
_CURRENT = frozenset({"fresh", "partial"})


def page_title(service: Mapping[str, Any], domains: list[dict[str, Any]], service_id: int) -> str:
    """The primary domain, then the service's name, then "Service #id"."""
    primary = primary_domain(domains)
    if primary:
        return str(primary["name"])
    if service.get("domain"):  # a Platform that sends no domain rows yet (they deploy separately)
        return str(service["domain"])
    name = str(service.get("service_name") or "")
    for suffix in (" [Active]", " [Suspended]", " [Pending]"):
        name = name.replace(suffix, "")
    return name or _("Service #%(id)s") % {"id": service_id}


def primary_domain(domains: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((domain for domain in domains if domain.get("is_primary") is True), None)


def plan_title(service: Mapping[str, Any]) -> str:
    """The Plan card's heading. Built here, so a translation reaches the card as text and is escaped."""
    plan = service.get("service_plan") if isinstance(service.get("service_plan"), Mapping) else {}
    name = plan.get("name") if isinstance(plan, Mapping) else None
    return _("Plan: %(plan)s") % {"plan": name} if name else _("Plan")


def domain_rows(raw: object, display: DisplayLocalisation, today: date | None = None) -> list[dict[str, Any]]:
    """Platform's domain rows, each with its registration date written out: expired once it has passed."""
    if not isinstance(raw, list):
        return []
    today = today or timezone.localdate()
    rows = []
    for item in raw:
        if not isinstance(item, Mapping) or not item.get("name"):
            continue
        row = dict(item)
        expires = row.get("registration_expires_on")
        row["registration_expired"] = isinstance(expires, str) and expires < today.isoformat()
        if isinstance(expires, str) and expires:
            day = format_localised_date(expires, display, "date")
            row["registration_text"] = (
                _("Registration expired on %(day)s") % {"day": day}
                if row["registration_expired"]
                else _("Registration expires on %(day)s") % {"day": day}
            )
        rows.append(row)
    return rows


def site_reachable(domains: list[dict[str, Any]]) -> bool:
    primary = primary_domain(domains)
    return primary is not None and primary.get("dns") in _REACHABLE


def site_link_offered(domains: list[dict[str, Any]], status: object) -> bool:
    """Whether the header offers Visit site: a hosting account serves the site, and no check found a problem.

    Not checked, not checked recently or not monitored says nothing about the site, so the link stays, without
    claiming the domain is connected. Before setup, after a failed one and after the end there is no account to
    visit: Platform reads "not_applicable" then and still sends the domain row, so the status decides. The DNS
    steps still follow site_reachable (a confirmed connection).
    """
    primary = primary_domain(domains)
    return primary is not None and status in _SERVING and primary.get("dns") != "problem"


def _pay_url(documents: list[Mapping[str, Any]]) -> str:
    """Where to pay: the one document itself, or the list of every document (invoices and proformas)."""
    if len(documents) == 1 and documents[0].get("number"):
        number = str(documents[0]["number"])
        if documents[0].get("kind") == "proforma":
            return reverse("billing:proforma_detail", kwargs={"proforma_number": number})
        return reverse("billing:invoice_detail", kwargs={"invoice_number": number})
    return reverse("billing:invoices_list")


def current_conditions(service: Mapping[str, Any]) -> dict[str, int | None]:
    """Each meter's warning level, only while Platform has confirmed it now; a last known level stays off the meter."""
    warnings = service.get("hosting_warnings") if isinstance(service.get("hosting_warnings"), Mapping) else {}
    levels: dict[str, int | None] = {}
    for resource in ("disk", "bandwidth"):
        warning = warnings.get(resource) if isinstance(warnings, Mapping) else None
        level = warning.get("condition") if isinstance(warning, Mapping) else None
        current = isinstance(warning, Mapping) and warning.get("availability") in _CURRENT
        levels[resource] = level if current and isinstance(level, int) else None
    return levels


def _amount_text(documents: list[Mapping[str, Any]]) -> str:
    """Each currency's remaining total, written out; Platform sends each document's own remainder."""
    totals: dict[str, int] = {}
    for document in documents:
        currency = str(document.get("currency") or "")
        remaining = document.get("remaining_cents")
        if isinstance(remaining, int) and not isinstance(remaining, bool):
            totals[currency] = totals.get(currency, 0) + remaining
    return " + ".join(format_currency(cents, currency) for currency, cents in sorted(totals.items()))


def attention_rows(
    service: Mapping[str, Any],
    domains: list[dict[str, Any]],
    *,
    service_id: int,
    can_pay: bool,
    display: DisplayLocalisation,
) -> list[dict[str, str]]:
    """Every current issue with this service, one row each, in the account banner's order extended per service.

    1. suspended, with the cause; 2. the amount due now and the pause date; 3. storage or bandwidth at 95% or
    full (#783); 4. maintenance has its own live region; 5. still being set up; 6. a domain not connected yet.
    """
    rows: list[dict[str, str]] = []
    support_url = f"{reverse('tickets:create')}?service_id={service_id}"
    due = service.get("amount_due")
    documents = list(due.get("documents") or []) if isinstance(due, Mapping) and can_pay else []
    pay_url = _pay_url(documents) if documents else reverse("billing:invoices_list")
    status = service.get("status")
    suspension = service.get("suspension") if isinstance(service.get("suspension"), Mapping) else {}
    if status == "suspended":
        reason = suspension.get("reason") if isinstance(suspension, Mapping) else None
        unpaid = reason == "unpaid"
        rows.append(
            {
                "severity": "critical",
                "message": _SUSPENDED_BECAUSE.get(str(reason), lambda: _("Your hosting is suspended."))(),
                "consequence": _("Your sites are offline."),
                "cta_text": _("Pay now") if unpaid and can_pay else _("Contact support"),
                "cta_url": pay_url if unpaid and can_pay else support_url,
            }
        )
    if documents and isinstance(due, Mapping):
        pause_on = due.get("pause_on")
        rows.append(
            {
                "severity": "critical",
                "message": _("%(amount)s is overdue for this service.") % {"amount": _amount_text(documents)},
                "consequence": _("Your hosting will be paused on %(date)s.")
                % {"date": format_localised_date(pause_on, display, "date")}
                if pause_on and status != "suspended"
                else "",
                "cta_text": _("Pay now"),
                "cta_url": pay_url,
            }
        )
    warnings = service.get("hosting_warnings") if isinstance(service.get("hosting_warnings"), Mapping) else {}
    for resource in ("disk", "bandwidth"):
        warning = warnings.get(resource) if isinstance(warnings, Mapping) else None
        if not isinstance(warning, Mapping) or warning.get("availability") in {None, "unknown", "unlimited"}:
            continue
        level = warning.get("condition")
        words = _WARNING_WORDS.get((resource, level)) if isinstance(level, int) else None
        if words is not None:
            last_known = warning.get("availability") not in _CURRENT
            rows.append(
                {
                    "severity": "critical" if level == FULL else "warning",
                    # A condition kept through an observation gap is said to be the last known one (#783).
                    "message": _("Last known warning: %(warning)s") % {"warning": words()} if last_known else words(),
                    "consequence": "",
                    "cta_text": _("Review usage"),
                    "cta_url": "#plan",
                }
            )
    if status in SETTING_UP:
        rows.append(
            {
                "severity": "info",
                "message": _("Your hosting is still being set up."),
                "consequence": _("This page fills in once it is ready."),
                "cta_text": "",
                "cta_url": "",
            }
        )
    rows.extend(
        {
            "severity": "warning",
            "message": _("%(domain)s isn't connected yet.") % {"domain": domain["name"]},
            "consequence": "",
            "cta_text": _("How to connect"),
            "cta_url": "#website",
        }
        for domain in domains
        if domain.get("dns") == "problem"
    )
    return rows
