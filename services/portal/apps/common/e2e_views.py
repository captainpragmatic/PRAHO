"""Views reachable only through the portal E2E URL configuration."""

from django.conf import settings
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET

# Values no real IBAN or order number carries, so the browser check proves the copy widget hands the
# clipboard exactly what the page shows (#206: escapejs output inside x-data reached it mangled).
COPY_FIXTURE_VALUES = {
    "iban": "RO49-AAAA \"quoted\" 'single' back\\slash & ăîșțâ",
    "reference": 'ORD-2026-000123 & "ref" ț',
}


@require_GET
def csp_violation_positive_control(request: HttpRequest) -> HttpResponse:
    """Render one deliberate inline-handler violation for the browser oracle."""
    if not settings.E2E_TEST_ROUTES_ENABLED:
        raise Http404("E2E test routes are disabled.")

    return render(request, "e2e/csp_violation_positive_control.html")


@require_GET
def copy_to_clipboard_fixture(request: HttpRequest) -> HttpResponse:
    """Render the order confirmation's copy widgets around values full of escaping hazards."""
    if not settings.E2E_TEST_ROUTES_ENABLED:
        raise Http404("E2E test routes are disabled.")

    return render(request, "e2e/copy_to_clipboard_fixture.html", {"values": COPY_FIXTURE_VALUES})
