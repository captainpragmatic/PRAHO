"""Customer-scoped browser refresh for the persistent account-status region."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET
from django.views.decorators.vary import vary_on_cookie

from apps.common.account_health import get_account_health
from apps.services.views import _get_session_identity

MAX_ID_DIGITS = 18  # ASCII digits in a bigint's range: str.isdigit() alone also accepts "²", which int() refuses


@never_cache
@vary_on_cookie
@require_GET
def account_status_banner_partial(request: HttpRequest) -> HttpResponse:
    """Browser GET has no identity query: Platform reads remain signed customer POSTs."""
    customer_id, user_id = _get_session_identity(request)
    if not customer_id or not user_id:
        if request.headers.get("HX-Request") == "true":
            return HttpResponse(
                status=401, headers={"HX-Redirect": "/login/"}, content_type="text/plain; charset=utf-8"
            )
        return redirect("/login/")
    # The service page's poll names its service, so the banner keeps leaving that service's conditions out
    # (#787). Only a plain id is taken; Platform checks it is the customer's own service.
    exclude = request.GET.get("exclude_service", "")
    if exclude.isascii() and exclude.isdigit() and len(exclude) <= MAX_ID_DIGITS:
        request.account_health_exclude_service = int(exclude)  # type: ignore[attr-defined]  # read by get_account_health
    return render(
        request,
        "components/account_status_content.html",
        {
            "account_banner": get_account_health(request),
            "maintenance_unavailable": getattr(request, "maintenance_unavailable", False),
        },
    )
