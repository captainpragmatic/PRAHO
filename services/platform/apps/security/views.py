"""Staff security requests query Platform only; host work belongs to background tasks."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING, cast

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q, QuerySet
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET

from .addresses import address_bounds
from .customer_matches import with_customer_matches
from .forms import SecurityFilterForm
from .models import SecurityAlert, SecurityDecision, SecuritySource
from .permissions import can_manage_security, can_revoke_security, can_view_security
from .presentation import source_status, summarize_sources

if TYPE_CHECKING:
    from apps.users.models import User

    from .presentation import SourceStatus


SIMULATED_ALERT_WINDOW = timedelta(hours=24)


def active_decisions(now: datetime) -> Q:
    """A recorded decision that has neither ended nor passed its expiry; the table and the tiles share it."""
    return Q(ended_at__isnull=True, expires_at__gt=now)


def _summary(now: datetime, source_statuses: list[SourceStatus]) -> dict[str, object]:
    """Global recorded totals for one frozen instant, independent of the table filters."""
    # Only ban decisions count; another remediation type (e.g. captcha) is neither a ban nor a would-ban.
    decisions = SecurityDecision.objects.filter(active_decisions(now), type="ban").aggregate(
        bans=Count("pk", filter=Q(simulated=False)), simulated=Count("pk", filter=Q(simulated=True))
    )
    return {
        "active_bans": decisions["bans"],
        "simulated_decisions": decisions["simulated"],
        "simulated_alerts": SecurityAlert.objects.filter(
            simulated=True, source_created_at__gte=now - SIMULATED_ALERT_WINDOW, source_created_at__lte=now
        ).count(),
        "sources": summarize_sources(source_statuses),
    }


def _decision_rows(form: SecurityFilterForm, now: datetime) -> QuerySet[SecurityDecision]:
    rows = SecurityDecision.objects.select_related("source")
    if not form.is_valid():
        return rows.none()
    state = form.cleaned_data.get("state") or "active"
    if state == "active":
        rows = rows.filter(active_decisions(now))
    elif state == "ended":
        rows = rows.filter(Q(ended_at__isnull=False) | Q(expires_at__lte=now))
    if source := form.cleaned_data.get("source"):
        rows = rows.filter(source=source)
    if scenario := form.cleaned_data.get("scenario"):
        rows = rows.filter(scenario__icontains=scenario)
    if origin := form.cleaned_data.get("origin"):
        rows = rows.filter(origin=origin)
    if scope := form.cleaned_data.get("scope"):
        rows = rows.filter(scope=scope)
    if address := form.cleaned_data.get("address"):
        bounds = address_bounds("range" if "/" in address else "ip", address)
        rows = rows.filter(
            address_family=bounds.address_family,
            network_start__lte=bounds.network_end,
            network_end__gte=bounds.network_start,
        )
    return with_customer_matches(rows, now).order_by(
        "-recent_customer_match", "expires_at", "source__hostname", "remote_id"
    )


def _alert_rows(form: SecurityFilterForm) -> QuerySet[SecurityAlert]:
    rows = SecurityAlert.objects.select_related("source")
    if not form.is_valid():
        return rows.none()
    if source := form.cleaned_data.get("source"):
        rows = rows.filter(source=source)
    if scenario := form.cleaned_data.get("scenario"):
        rows = rows.filter(scenario__icontains=scenario)
    if scope := form.cleaned_data.get("scope"):
        rows = rows.filter(scope=scope)
    if simulated := form.cleaned_data.get("simulated"):
        rows = rows.filter(simulated=simulated == "yes")
    if address := form.cleaned_data.get("address"):
        bounds = address_bounds("range" if "/" in address else "ip", address)
        rows = rows.filter(
            address_family=bounds.address_family,
            network_start__lte=bounds.network_end,
            network_end__gte=bounds.network_start,
        )
    return rows.order_by("-source_created_at", "source__hostname", "-remote_id")


@login_required
@require_GET
def dashboard(request: HttpRequest) -> HttpResponse:
    user = cast("User", request.user)
    if not can_view_security(user):
        raise PermissionDenied
    parameters = request.GET.copy()
    if "state" not in parameters:
        parameters["state"] = "active"
    form = SecurityFilterForm(parameters)
    kind = "alerts" if request.GET.get("kind") == "alerts" else "decisions"
    form.fields.pop("state" if kind == "alerts" else "simulated")
    if kind == "alerts":
        form.fields.pop("origin")
    now = timezone.now()
    rows = _alert_rows(form) if kind == "alerts" else _decision_rows(form, now)
    page = Paginator(rows, 25).get_page(request.GET.get("page"))
    parameters.pop("page", None)
    parameters.pop("kind", None)
    query = parameters.urlencode()
    sources = SecuritySource.objects.select_related("sync_state").order_by("hostname", "created_at")
    source_statuses = [source_status(source, now) for source in sources]
    return render(
        request,
        "security/dashboard.html",
        {
            "page_title": _("Security"),
            "filters": form,
            "security_page": page,
            "kind": kind,
            "query": query,
            "source_statuses": source_statuses,
            "summary": _summary(now, source_statuses),
            "can_manage_security": can_manage_security(user),
            "can_revoke_security": can_revoke_security(user),
        },
        status=200 if form.is_valid() else 400,
    )
