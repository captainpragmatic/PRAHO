"""Render the portal's final error response without request context processors."""

import logging

from django.conf import settings
from django.http import HttpRequest, HttpResponse, HttpResponseServerError
from django.template.loader import render_to_string
from django.utils.html import format_html
from django.utils.translation import gettext as _

from apps.common import localisation_services

logger = logging.getLogger(__name__)


def server_error(request: HttpRequest) -> HttpResponse:
    """Keep the public support address available even when error rendering fails."""
    try:
        company = localisation_services.get_company_identity()
    except Exception:
        logger.exception("🔥 [Portal] Company identity unavailable while rendering the server error")
        company = dict(settings.COMPANY_IDENTITY_DEFAULTS)

    try:
        # A 500 response must not rerun context processors that may have caused the error. The CSP
        # nonce comes from the request (CSPNonceMiddleware), or the page's inline scripts and styles
        # render with an empty nonce and the CSP refuses them (#206).
        context = {"company": company, "csp_nonce": getattr(request, "csp_nonce", "")}
        return HttpResponseServerError(  # nosemgrep: direct-use-of-httpresponse — autoescaped template render
            render_to_string("500.html", context)
        )
    except Exception:
        logger.exception("🔥 [Portal] Server error template failed; returning the minimal support page")

    address = company["email_support"]
    return HttpResponseServerError(
        format_html(
            '<h1>{}</h1><p>{}: <a href="mailto:{}">{}</a></p>',
            _("Server Error"),
            _("Contact Support"),
            address,
            address,
        )
    )
