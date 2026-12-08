"""
Common middleware for PRAHO Platform
Security headers, Romanian compliance, and audit logging.
"""

import base64
import hashlib
import hmac
import json
import logging
import math
import secrets
import time
import traceback
import urllib.parse
import uuid
from collections.abc import Callable

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, logout
from django.db import DatabaseError, InterfaceError
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.urls import Resolver404, resolve, reverse
from django.utils.html import escape
from django.utils.translation import gettext as _

from apps.common import counters, portal_hmac
from apps.common.constants import (
    HMAC_MAX_BODY_BYTES,
    HMAC_NONCE_RETENTION_SECONDS,
    HMAC_NTP_SKEW_SECONDS,
    HMAC_TIMESTAMP_WINDOW_SECONDS,
    HTTP_CLIENT_ERROR_THRESHOLD,
)
from apps.common.logging import clear_request_id, set_request_id
from apps.common.request_ip import get_safe_client_ip
from apps.common.store_unavailable import STORE_UNAVAILABLE_RETRY_AFTER_SECONDS, store_unavailable_response

# Security constants
HMAC_NONCE_MIN_LENGTH = 32
HMAC_NONCE_MAX_LENGTH = 256

# Import for session security - handle potential circular import gracefully
try:
    from apps.users.services import SessionSecurityService
except ImportError:
    SessionSecurityService = None

logger = logging.getLogger(__name__)
User = get_user_model()

# ===============================================================================
# REQUEST ID MIDDLEWARE
# ===============================================================================


class RequestIDMiddleware:
    """
    Add unique request ID for tracing and audit logs.

    This middleware:
    1. Generates a unique UUID for each request
    2. Stores it in request.META for access throughout the request
    3. Sets it in thread-local storage for structured logging (RequestIDFilter)
    4. Adds X-Request-ID header to response for client-side correlation
    5. Cleans up thread-local storage after request completes
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Generate unique request ID
        request_id = str(uuid.uuid4())
        request.META["REQUEST_ID"] = request_id

        # Set in thread-local storage for RequestIDFilter logging
        set_request_id(request_id)

        try:
            # Process request
            response = self.get_response(request)

            # Add to response headers for debugging and client correlation
            response["X-Request-ID"] = request_id

            return response
        finally:
            # Clean up thread-local storage
            clear_request_id()


# ===============================================================================
# SECURITY MIDDLEWARE
# ===============================================================================


class CSPNonceMiddleware:
    """Generate a per-request CSP nonce for inline scripts/styles.

    Must be placed BEFORE SecurityHeadersMiddleware in MIDDLEWARE so the
    nonce is available when CSP headers are constructed.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request.csp_nonce = secrets.token_urlsafe(32)
        return self.get_response(request)


def _extra_form_action(response: HttpResponse) -> str:
    """One more origin a single response may post a form to (the customer-view handoff, ADR-0065)."""
    origin = vars(response).get("csp_form_action")
    if isinstance(origin, str) and origin and all(ch not in origin for ch in " ;'\"\n\r"):
        return f" {origin}"
    return ""


# The hand-built 503 pages' look. A style element carrying the request's nonce, because the CSP
# refuses style attributes (#206) and these pages must not depend on templates or static files.
_UNAVAILABLE_PAGE_CSS = (
    "body{font-family:system-ui;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;"
    "justify-content:center;height:100vh;margin:0}main{text-align:center}"
)


def standalone_unavailable_page(request: HttpRequest, heading: str, message: str) -> str:
    """A self-contained 503 page. Built outside the template engine, so it escapes what it interpolates:
    the text is translated, never user input, but a translation holding `<` or `&` must stay text."""
    nonce = escape(getattr(request, "csp_nonce", ""))
    return (
        f'<!doctype html><html><head><title>503</title><style nonce="{nonce}">{_UNAVAILABLE_PAGE_CSS}</style>'
        f"</head><body><main><h1>{escape(heading)}</h1><p>{escape(message)}</p></main></body></html>"
    )


def _platform_csp(script_directives: str, style_directives: str, extra_form_action: str) -> str:
    return (
        "default-src 'self'; "
        # Google Fonts hosts were allowlisted but never used — base.html loads only
        # self-hosted assets — so they are dropped (#284).
        f"{style_directives}"
        "font-src 'self'; "
        f"{script_directives}"
        # Platform loads only local + base64 (QR) images — no external image hosts —
        # so the historical `https:` wildcard was dead surface (#284 finding #11).
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        f"form-action 'self'{extra_form_action};"
    )


class SecurityHeadersMiddleware:
    """Add security headers for Romanian hosting compliance"""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)

        # Content Security Policy. #284 removed BOTH script relaxations:
        #   - 'unsafe-inline': every inline on*= handler is a delegated data-action
        #     (freeze guardrail at 0) and every inline <script> carries a per-request
        #     nonce, so script-src is nonce-based + script-src-attr 'none'.
        #   - 'unsafe-eval': the platform runs the @alpinejs/csp build (parsed, not
        #     new Function()) and htmx allowEval=false with every hx-on migrated, so no
        #     eval path remains.
        # Styles follow the same rule (#206): an inline <style> needs the nonce and style
        # attributes are refused (style-src-attr 'none'). Tailwind ships as the external
        # tailwind.min.css ('self'); runtime CSSOM writes (el.style.x, Alpine x-show) are not
        # governed by style-src, so server-computed widths travel as data-width-pct.
        # A request without a nonce (nonce middleware missing) fails closed (#206): it gets
        # no inline allowance at all, so inline scripts and styles are refused, never all allowed.
        if not response.get("Content-Security-Policy"):
            nonce = getattr(request, "csp_nonce", "")
            nonce_source = f" 'nonce-{nonce}'" if nonce else ""
            script_directives = f"script-src 'self'{nonce_source}; script-src-attr 'none'; "
            style_directives = f"style-src 'self'{nonce_source}; style-src-attr 'none'; "
            extra_form_action = _extra_form_action(response)
            csp = _platform_csp(script_directives, style_directives, extra_form_action)
            if settings.DEBUG and getattr(settings, "CSP_CANDIDATE_REPORT_ONLY", False):
                # Development/E2E staging aid (#206): report what the strict policy would refuse
                # while the enforced one keeps the old style allowance. Never honoured without DEBUG.
                response["Content-Security-Policy-Report-Only"] = csp
                csp = _platform_csp(script_directives, "style-src 'self' 'unsafe-inline'; ", extra_form_action)
            response["Content-Security-Policy"] = csp

        # Other security headers
        response["X-Content-Type-Options"] = "nosniff"
        response["X-Frame-Options"] = "DENY"
        response["X-XSS-Protection"] = "1; mode=block"
        response["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response["Cross-Origin-Opener-Policy"] = "same-origin"

        return response


# ===============================================================================
# AUDIT LOGGING MIDDLEWARE
# ===============================================================================


class AuditMiddleware:
    """Request/response LOG-STREAM tracing - not the audit trail.

    Emits structured request/response records to the logging framework only; it
    writes NO AuditEvent rows and provides no tamper evidence. The database audit
    trail is owned by apps.audit signals/services (ADR-0016). Naming kept for
    settings-module compatibility; treat this as observability, not compliance.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        start_time = time.time()

        # Log request
        self._log_request(request)

        response = self.get_response(request)

        # Log response
        duration = time.time() - start_time
        self._log_response(request, response, duration)

        return response

    def _log_request(self, request: HttpRequest) -> None:
        """Log incoming request"""
        user_id = request.user.id if request.user.is_authenticated else None

        audit_data = {
            "event": "request",
            "method": request.method,
            "path": request.path,
            "user_id": user_id,
            "ip_address": get_safe_client_ip(request),
            "user_agent": request.META.get("HTTP_USER_AGENT", ""),
            "timestamp": time.time(),
        }

        # Don't log sensitive data
        if "password" in request.path.lower():
            audit_data["sensitive"] = True
        else:
            audit_data["query_params"] = dict(request.GET)

        logger.info("audit", extra=audit_data)

    def _log_response(self, request: HttpRequest, response: HttpResponse, duration: float) -> None:
        """Log response"""
        user_id = request.user.id if request.user.is_authenticated else None

        audit_data = {
            "event": "response",
            "method": request.method,
            "path": request.path,
            "status_code": response.status_code,
            "user_id": user_id,
            "duration_ms": round(duration * 1000, 2),
            "timestamp": time.time(),
        }

        # Log errors with more detail
        if response.status_code >= HTTP_CLIENT_ERROR_THRESHOLD:
            audit_data["error"] = True
            if hasattr(response, "content"):
                audit_data["response_size"] = len(response.content)

        logger.info("audit", extra=audit_data)


# ===============================================================================
# ROMANIAN TIMEZONE MIDDLEWARE
# ===============================================================================


class RomanianTimezoneMiddleware:
    """Set Romanian timezone for all requests"""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Django's USE_TZ setting handles this in settings
        # This middleware can be used for user-specific timezone handling later
        return self.get_response(request)


# ===============================================================================
# API MIDDLEWARE
# ===============================================================================


class JSONResponseMiddleware:
    """Handle JSON API responses and errors"""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)

        # Add JSON content type for API responses
        if request.path.startswith("/api/") and not response.get("Content-Type"):
            response["Content-Type"] = "application/json"

        return response

    def process_exception(self, request: HttpRequest, exception: Exception) -> HttpResponse | None:
        """Handle API exceptions as JSON"""
        if request.path.startswith("/api/"):
            if settings.DEBUG:
                error_data = {
                    "error": True,
                    "message": str(exception),
                    "type": exception.__class__.__name__,
                    "traceback": traceback.format_exc(),
                }
            else:
                error_data = {
                    "error": True,
                    "message": "Internal server error",
                }

            response = HttpResponse(json.dumps(error_data), content_type="application/json", status=500)

            # Log API errors
            logger.error(
                f"API Error: {exception}",
                extra={
                    "path": request.path,
                    "method": request.method,
                    "user_id": request.user.id if request.user.is_authenticated else None,
                },
            )

            return response

        return None


# ===============================================================================
# GDPR COMPLIANCE MIDDLEWARE
# ===============================================================================


class GDPRComplianceMiddleware:
    """GDPR compliance tracking for Romanian users"""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Track consent for cookies and data processing
        if not request.session.get("gdpr_consent_shown"):
            # Mark that GDPR banner should be shown
            request.gdpr_banner_required = True
            request.session["gdpr_consent_shown"] = True

        response = self.get_response(request)

        # Add privacy policy header
        response["X-Privacy-Policy"] = "/privacy-policy/"

        return response


# ===============================================================================
# PORTAL SERVICE HMAC AUTHENTICATION MIDDLEWARE
# ===============================================================================


# Endpoints reachable WITHOUT HMAC authentication, for genuinely public external
# callers only. The Portal's PlatformAPIClient signs every request, so portal traffic
# never depends on this. There is no longer a list of literal paths here: the exemption
# is read off the view, below.


#
# Exemption is derived from the view itself, not from a parallel list. The previous
# hand-kept list of literal paths had drifted: six of the eight views carrying
# @public_api_endpoint were absent from it and answered 401 to every caller,
# including /api/users/token/, whose whole purpose is to be reachable without a
# token. A second source of truth for one fact will drift again, so there is only
# one now. As a bonus this expresses parameterised routes such as
# /api/orders/products/<slug>/, which exact string matching structurally cannot.
def _is_auth_exempt(request: HttpRequest) -> bool:
    """Return True when the resolved view is explicitly marked public.

    The marker must sit OUTERMOST in the view's decorator stack. DRF's ``api_view``
    returns the callable from ``as_view()`` and does not copy ``__dict__``, so a
    marker applied beneath it is invisible here. ``tests/api/test_api_auth_regressions.py``
    pins that ordering for every marked view.

    An unresolvable path is never exempt — failing closed keeps a 404 probe from
    becoming an authentication bypass. A slash-less form of an exempt route is still
    exempt, because this middleware runs before Django can issue its APPEND_SLASH
    redirect; without that retry, '/api/users/health' would start answering 401 where
    it used to answer 301 then 200.
    """
    path = request.path_info
    # Keep the reach of the marker where it was. The deleted list held only /api/ paths,
    # so a stray @public_api_endpoint could not previously exempt anything else. Reading
    # the resolved view widened that to the entire ROOT_URLCONF, including staff views,
    # where a marker would silently drop HMAC.
    if not path.startswith("/api/"):
        return False

    urlconf = getattr(request, "urlconf", None)
    candidates = [path] if path.endswith("/") else [path, f"{path}/"]
    for candidate in candidates:
        try:
            match = resolve(candidate, urlconf=urlconf)
        except Resolver404:
            continue
        return bool(getattr(match.func, "_is_public_api_endpoint", False))
    return False


class HMACStoreUnavailable(Exception):  # noqa: N818  # names the condition, like DatabaseError
    """The shared counter store (rate limits, nonce claims) could not be reached.

    Answered 503, never 401 or 429: the portal reads a 401 as "the secret or the clock is wrong"
    and a 429 as "this customer is throttled", and neither is what happened.
    """


class PortalServiceHMACMiddleware:
    """
    🔐 HMAC authentication middleware for portal service API requests.

    Validates HMAC signatures with nonce deduplication and timestamp validation.
    Only applies to /api/ endpoints. Replaces simple shared secret authentication.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response
        # Rate limit config (fallbacks if not in settings; config/settings/base.py sets and validates them)
        self._rl_window = int(getattr(settings, "HMAC_RATE_LIMIT_WINDOW", 60))
        # The portal-wide ceiling: everything one portal sends, against a compromised portal.
        self._rl_max_calls = int(getattr(settings, "HMAC_RATE_LIMIT_MAX_CALLS", 1000))
        self._rl_max_auth_calls = int(getattr(settings, "HMAC_RATE_LIMIT_MAX_AUTH_CALLS", 600))
        # Each principal's own budget, so one customer cannot use up what every customer shares.
        self._rl_principal_calls = int(getattr(settings, "HMAC_RATE_LIMIT_PRINCIPAL_PER_MINUTE", 120))
        self._rl_principal_burst = int(getattr(settings, "HMAC_RATE_LIMIT_PRINCIPAL_BURST", 40))
        self._rl_principal_burst_window = int(getattr(settings, "HMAC_RATE_LIMIT_PRINCIPAL_BURST_WINDOW", 10))
        self._rl_principal_auth_calls = int(getattr(settings, "HMAC_RATE_LIMIT_PRINCIPAL_AUTH_PER_MINUTE", 30))
        self._rl_anonymous_calls = int(getattr(settings, "HMAC_RATE_LIMIT_ANONYMOUS_PER_MINUTE", 600))
        # Logins and resets without a signed client IP (a portal without trusted proxies) share this.
        self._rl_anonymous_auth_calls = int(getattr(settings, "HMAC_RATE_LIMIT_ANONYMOUS_AUTH_PER_MINUTE", 120))

    def _rate_limited(
        self, portal_id: str, client_ip: str, *, path: str = "", principal: str = portal_hmac.ANONYMOUS_PRINCIPAL
    ) -> tuple[bool, int]:
        """Charge the principal's own windows first, then the portal-wide ceiling.

        A principal over its own budget is refused without charging the portal-wide counter, so
        it cannot use up what every other customer of that portal shares. Authentication traffic
        keeps separate buckets at both levels.
        """
        auth = path.rstrip("/") in {
            "/api/users/login",
            "/api/users/password/reset",
            "/api/users/password/reset/confirm",
            "/api/users/register/confirm",
            "/api/users/register/pending",
            "/api/customers/register",
            "/api/users/session/reauth",
        }
        principal_key = f"hmac_rl:{portal_id}:principal:{principal}"
        if auth:
            auth_budget = (
                self._rl_anonymous_auth_calls
                if principal == portal_hmac.ANONYMOUS_PRINCIPAL
                else self._rl_principal_auth_calls
            )
            principal_windows = [(f"{principal_key}:auth", self._rl_window, auth_budget)]
        elif principal == portal_hmac.ANONYMOUS_PRINCIPAL:
            principal_windows = [(principal_key, self._rl_window, self._rl_anonymous_calls)]
        else:
            principal_windows = [
                (principal_key, self._rl_window, self._rl_principal_calls),
                (f"{principal_key}:burst", self._rl_principal_burst_window, self._rl_principal_burst),
            ]
        for key, window, budget in principal_windows:
            limited, retry_after = self._charge(key, window, budget, portal_id, client_ip)
            if limited:
                return True, retry_after

        portal_key = f"hmac_rl:{portal_id}:{client_ip}"
        if auth:
            return self._charge(f"{portal_key}:auth", self._rl_window, self._rl_max_auth_calls, portal_id, client_ip)
        return self._charge(portal_key, self._rl_window, self._rl_max_calls, portal_id, client_ip)

    def _charge(self, key: str, window: int, budget: int, portal_id: str, client_ip: str) -> tuple[bool, int]:
        """Count one request in a fixed window; (refused, seconds until the window resets)."""
        now = time.time()
        window_index = int(now // window)
        try:
            current = counters.increment(f"{key}:{window_index}", window * 2)
        except (DatabaseError, InterfaceError) as error:
            logger.error(
                "🔥 [HMACRateLimiter] Counter store unavailable — denying request for portal %s from %s",
                portal_id,
                client_ip,
                exc_info=True,
            )
            raise HMACStoreUnavailable from error
        if current <= budget:
            return False, 0
        return True, max(1, math.ceil(window - (now % window)))

    def _verify_signature_by_mode(self, portal_id: str, sig_ok: Callable[[str], bool]) -> str:
        """Return "" if the signature authenticates portal_id under PORTAL_HMAC_MODE, else an error.

        #277: resolves the verifying secret by portal_id from the credential registry rather
        than the single shared PLATFORM_API_SECRET. `sig_ok(secret)` recomputes+compares the
        HMAC for one candidate secret. Registry-miss and wrong-signature both surface as the
        same generic external 401; the distinct internal messages are for logs only, and no
        HMAC is ever computed against a None secret.
        """
        mode = portal_hmac.get_mode()
        if mode == "legacy":
            shared = getattr(settings, "PLATFORM_API_SECRET", None)
            if not shared:
                return "Portal authentication not configured"
            return "" if sig_ok(shared) else "HMAC signature verification failed"

        keyring = portal_hmac.resolve_secrets(portal_id)  # None => unregistered
        # Evaluate EVERY secret (list comp, no short-circuit) so key position doesn't leak
        # via timing; any() then just reads the pre-computed results.
        if keyring and any([sig_ok(secret) for secret in keyring]):  # noqa: C419  # deliberate: no short-circuit
            return ""

        if mode == "enforce":
            # Distinct internal (log-only) messages; the external 401 is generic for both. An
            # unregistered id is an "unknown portal", NOT a server-side "not configured" secret.
            return "Unregistered portal id (enforce mode)" if keyring is None else "HMAC signature verification failed"

        # audit: fall back to the shared secret so nothing breaks before enforcement; warn ONLY
        # if the fallback actually authenticates, so an unauthenticated caller cannot flood
        # "would reject" logs. The fallback runs whether the id is unregistered OR registered
        # without the signing secret in its keyring — audit must never cause an outage — but the
        # warning distinguishes the two so the operator knows which fix to apply before enforce.
        shared = getattr(settings, "PLATFORM_API_SECRET", None)
        if shared and sig_ok(shared):
            if keyring is None:
                logger.warning(
                    "⚠️ [HMAC Auth] unregistered portal %r authenticated via shared-secret fallback "
                    "(audit mode) — add it to PORTAL_HMAC_CREDENTIALS before switching to enforce",
                    portal_id,
                )
            else:
                logger.warning(
                    "⚠️ [HMAC Auth] registered portal %r authenticated via shared-secret fallback "
                    "(audit mode) — its keyring is missing the signing secret; fix the registration "
                    "before switching to enforce",
                    portal_id,
                )
            return ""
        return "HMAC signature verification failed"

    def _validate_hmac_signature(  # noqa: C901, PLR0912, PLR0915  # Complexity: multi-step business logic
        self, request: HttpRequest
    ) -> tuple[bool, str, str]:  # Complexity: HMAC validation  # Complexity: multi-step business logic
        """
        Validate HMAC signature from portal service.
        Returns (is_valid, verified_portal_id, error_message).

        Order is security-load-bearing: cheap syntactic checks (incl. portal_id/nonce/
        signature FORMAT) run first so junk never reaches a cache key; the nonce replay
        slot is reserved LAST, only after the signature verifies, so a bad or unregistered
        request can never burn a nonce (#277).
        """
        error_msg = ""
        portal_id = ""
        try:
            # Extract HMAC headers
            portal_id = request.META.get("HTTP_X_PORTAL_ID", "")
            nonce = request.META.get("HTTP_X_NONCE", "")
            timestamp = request.META.get("HTTP_X_TIMESTAMP", "")
            body_hash = request.META.get("HTTP_X_BODY_HASH", "")
            signature = request.META.get("HTTP_X_SIGNATURE", "")
            raw_content_type = request.META.get("CONTENT_TYPE", "")

            # Check required headers
            if not all([portal_id, nonce, timestamp, body_hash, signature]):
                error_msg = "Missing HMAC authentication headers"

            # Validate portal_id FORMAT before it can reach any cache key (nonce/rate-limit
            # keys embed it). fullmatch, not a $-anchored search, so a trailing newline can't slip in.
            if not error_msg and not portal_hmac.PORTAL_ID_RE.fullmatch(portal_id):
                error_msg = "Invalid portal id format"

            # Validate nonce format: length AND charset (charset stops ':' injection into the key)
            if not error_msg and (
                len(nonce) < HMAC_NONCE_MIN_LENGTH
                or len(nonce) > HMAC_NONCE_MAX_LENGTH
                or not portal_hmac.NONCE_CHARSET_RE.fullmatch(nonce)
            ):
                error_msg = "Invalid nonce format"

            # Signature must be exactly 64 lowercase hex chars before any HMAC comparison.
            if not error_msg and not portal_hmac.SIGNATURE_RE.fullmatch(signature):
                error_msg = "Invalid signature format"

            # Validate timestamp (5-minute window)
            if not error_msg:
                try:
                    # int(float()) accepts both "123" and "123.456" for rolling-deploy safety
                    request_time = int(float(timestamp))
                    current_time = int(time.time())
                    # Allow 2s forward skew for NTP jitter between portal and platform clocks.
                    if not (-HMAC_NTP_SKEW_SECONDS <= (current_time - request_time) <= HMAC_TIMESTAMP_WINDOW_SECONDS):
                        error_msg = "Request timestamp outside allowed window"
                except (ValueError, OverflowError):  # OverflowError: "inf" or "1e400"
                    error_msg = "Invalid timestamp format"

            # Enforce body size limit before reading into memory (DoS prevention)
            if not error_msg:
                max_body_size = HMAC_MAX_BODY_BYTES
                content_length = int(request.META.get("CONTENT_LENGTH") or 0)
                if content_length > max_body_size:
                    error_msg = "Request body too large"

            # Verify body hash
            if not error_msg:
                request_body = request.body
                computed_body_hash = base64.b64encode(hashlib.sha256(request_body).digest()).decode("ascii")
                if body_hash != computed_body_hash:
                    error_msg = "Body hash mismatch"

            # Resolve the verifying secret(s) by portal_id and verify the signature (#277).
            if not error_msg:
                method = request.method.upper() if request.method else ""
                full_path = request.get_full_path()
                parsed = urllib.parse.urlsplit(full_path)
                query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
                query_pairs.sort(key=lambda kv: (kv[0], kv[1]))
                normalized_query = urllib.parse.urlencode(query_pairs, doseq=True)
                normalized_path = parsed.path + ("?" + normalized_query if normalized_query else "")

                content_type_main = raw_content_type.split(";")[0].strip().lower()

                canonical_new = "\n".join(
                    [
                        method,
                        normalized_path,
                        content_type_main,
                        body_hash,  # body_hash cryptographically covers any timestamp embedded in the body
                        portal_id,
                        nonce,
                        timestamp,  # authoritative timestamp; body hash makes a separate body check redundant
                    ]
                )

                def _sig_ok(secret: str) -> bool:
                    expected = hmac.new(secret.encode(), canonical_new.encode(), hashlib.sha256).hexdigest()
                    return hmac.compare_digest(signature, expected)

                error_msg = self._verify_signature_by_mode(portal_id, _sig_ok)

            # Reserve the nonce replay slot LAST — only a fully authenticated request may burn
            # a nonce, so a bad signature / unregistered portal cannot pollute the nonce cache.
            # Reading a body or resolving a key may have outlived the early timestamp check.
            if not error_msg and not (
                -HMAC_NTP_SKEW_SECONDS <= int(time.time()) - request_time <= HMAC_TIMESTAMP_WINDOW_SECONDS
            ):
                error_msg = "Request timestamp outside allowed window"
            if not error_msg:
                nonce_key = f"hmac_nonce:{portal_id}:{nonce}"
                # An atomic claim in the counter table, not a cache entry: a cache can evict a live
                # nonce under load and reopen a replay.
                try:
                    claimed = counters.claim(nonce_key, HMAC_NONCE_RETENTION_SECONDS, "nonce")
                except (DatabaseError, InterfaceError) as error:
                    raise HMACStoreUnavailable from error
                if not claimed:
                    error_msg = "Nonce already used (replay attack)"

            # The database claim can itself block; stale signatures must never reach a view.
            if not error_msg and not (
                -HMAC_NTP_SKEW_SECONDS <= int(time.time()) - request_time <= HMAC_TIMESTAMP_WINDOW_SECONDS
            ):
                error_msg = "Request timestamp outside allowed window"

            if not error_msg:
                return True, portal_id, ""

        except HMACStoreUnavailable:
            raise  # an outage, answered 503 by the caller; never a forgery
        except Exception as e:
            logger.error(f"🔥 [HMAC Auth] Signature validation error: {e}")
            error_msg = f"Signature validation error: {e!s}"

        return False, "", error_msg

    def _rate_limit_refusal(
        self, request: HttpRequest, portal_id: str, client_ip: str, principal: str
    ) -> HttpResponse | None:
        """The 429 (or, with the counter store down, 503) for a request over its budget; else None."""
        try:
            is_limited, retry_after = self._rate_limited(portal_id, client_ip, path=request.path, principal=principal)
        except HMACStoreUnavailable:
            return store_unavailable_response()
        if not is_limited:
            return None
        logger.warning(f"🚨 [HMAC Auth] Rate limit exceeded for portal={portal_id} ip={client_ip}")
        response = HttpResponse(
            json.dumps(
                {
                    "success": False,
                    "error": "Too many requests",
                    "detail": "Too Many Requests",
                    "retry_after": retry_after,
                    "status": 429,
                }
            ),
            status=429,
            content_type="application/json",
        )
        response["Retry-After"] = str(retry_after)
        return response

    @staticmethod
    def _bind_portal_session(request: HttpRequest, client_ip: str) -> HttpResponse | None:
        """Bind the portal session the verified body names (ADR-0017 section 5); a response refuses.

        Here rather than in the view decorators, so views that read the signed user_id themselves
        are bound too. A body the views could read differently from this parse is refused first.
        """
        try:
            signed = portal_hmac.parse_signed_body(request.body, request.content_type or "")
        except portal_hmac.AmbiguousSignedBody as exc:
            logger.warning("🔥 [HMAC Auth] Ambiguous signed body refused from %s: %s", client_ip, exc)
            if isinstance(exc, portal_hmac.MalformedSignedUser):
                # The answer every view gives an unusable signed user (secure_auth's uniform error).
                response = HttpResponse(
                    json.dumps({"success": False, "error": "Authentication required"}),
                    status=401,
                    content_type="application/json",
                )
                response["Cache-Control"] = "no-store"
                return response
            return HttpResponse(
                json.dumps({"error": "Invalid request format"}), status=400, content_type="application/json"
            )
        from apps.users.portal_sessions import bind_request  # noqa: PLC0415  # ADR-0007: cross-app, deferred

        return bind_request(request, signed)

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Only intercept /api/ paths: every portal-facing endpoint lives there, including the
        # payment endpoints at /api/billing/. Staff pages under /billing/ (invoices, proformas,
        # reports) use normal session auth and pass through.
        if request.path.startswith("/api/"):
            # Skip HMAC validation for public endpoints only (exact match to prevent bypass).
            # Login and both password-reset endpoints require signed Portal requests
            # to prevent direct credential brute-force and reset-mail abuse.

            if _is_auth_exempt(request):
                logger.debug("🔓 [HMAC Auth] Skipping HMAC validation for auth endpoint: %s", request.path)
                return self.get_response(request)

            client_ip = get_safe_client_ip(request)
            rate_limit_enabled: bool = getattr(settings, "RATE_LIMITING_ENABLED", True)

            # Validate HMAC signature first so rate limiting uses the verified portal_id,
            # not an attacker-controlled header value.
            try:
                is_valid, verified_portal_id, error_msg = self._validate_hmac_signature(request)
            except HMACStoreUnavailable:
                logger.error("🔥 [HMAC Auth] Nonce store unavailable — answering 503 to %s", client_ip, exc_info=True)
                return store_unavailable_response()

            if not is_valid:
                # Allow session-authenticated staff users to access specific API paths
                # that platform templates call via browser fetch() (no HMAC headers).
                # Restricted to an explicit allowlist to prevent broad bypass.
                staff_session_allowed_prefixes = [
                    "/api/customers/",  # Ticket form: fetch customer services
                ]
                if (
                    request.method == "GET"
                    # The path first: the lazy user (a session and user lookup) is only touched for
                    # the allowlisted paths, never for every failed portal request.
                    and any(request.path.startswith(p) for p in staff_session_allowed_prefixes)
                    and getattr(request, "user", None)
                    and getattr(request.user, "is_authenticated", False)
                    # Use the canonical is_staff_user so role-only staff (staff_role set,
                    # is_staff=False) — already admitted to the page by the is_staff_user
                    # platform gate — aren't denied the browser fetch it makes (#271).
                    and getattr(request.user, "is_staff_user", False)
                ):
                    logger.debug(
                        f"🔓 [HMAC Auth] Allowing session-authenticated staff user {getattr(request.user, 'email', '')} for {request.path}"
                    )
                    return self.get_response(request)

                logger.warning(f"🔥 [HMAC Auth] Authentication failed from {client_ip}: {error_msg}")
                return HttpResponse(
                    json.dumps({"error": "HMAC authentication failed"}), status=401, content_type="application/json"
                )

            # Mark as portal-authenticated after successful HMAC validation.
            # Identity comes from signed body in API layer; X-User-Id header is ignored.
            # Use the portal_id RETURNED by validation (verified against its registered secret),
            # not a re-read of the attacker-controllable header (#277).
            request._portal_authenticated = True
            request._portal_id = verified_portal_id or "unknown"
            # Who the request is for, parsed once from the body the signature just verified.
            request._portal_principal = portal_hmac.portal_principal(request.body)

            # Post-auth rate limiting: keyed by the verified portal_id (not the raw header). Then the
            # portal session the body names; both refusals answer before any view runs.
            refusal = (
                self._rate_limit_refusal(request, request._portal_id, client_ip, request._portal_principal)
                if rate_limit_enabled
                else None
            ) or self._bind_portal_session(request, client_ip)
            if refusal is not None:
                return refusal

            logger.info(f"✅ [HMAC Auth] API request authenticated from portal {request._portal_id} at {client_ip}")

        response = self.get_response(request)

        # Add service identification header
        if request.path.startswith("/api/"):
            response["X-Service"] = "platform"
            response["X-Portal-Auth"] = "hmac-verified" if hasattr(request, "_portal_authenticated") else "none"

        return response


# ===============================================================================
# SESSION SECURITY MIDDLEWARE
# ===============================================================================


class SessionSecurityMiddleware:
    """
    🔒 Automatic session security management for Romanian hosting compliance

    Features:
    - Dynamic timeout adjustment based on user role/context
    - Suspicious activity detection and logging
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Only process authenticated users with sessions
        if request.user.is_authenticated and hasattr(request, "session"):
            self._process_session_security(request)

        response = self.get_response(request)

        # Add session security headers
        if request.user.is_authenticated:
            self._add_security_headers(request, response)

        return response

    def _process_session_security(self, request: HttpRequest) -> None:
        """Process session security checks and updates"""
        try:
            if SessionSecurityService is None:
                # Service not available due to circular import - skip processing
                return  # type: ignore[unreachable]

            # Update session timeout based on current context
            SessionSecurityService.update_session_timeout(request)

            # Detect and audit a session used from several addresses. Ordinary requests are not
            # audited: the request log (AuditMiddleware) records each one, and every change writes
            # its own audit event (#622).
            SessionSecurityService.detect_suspicious_activity(request)

        except Exception as e:
            logger.critical(
                "🔥 [SessionSecurityMiddleware] Session security check failed — invalidating session for safety: %s", e
            )
            try:
                request.session.flush()
            except (DatabaseError, InterfaceError) as flush_error:
                # The line above promises the session was invalidated. If the flush itself failed it
                # was NOT, and the request continues with a session a security check just rejected.
                # An operator reading that CRITICAL has to be able to tell those two apart.
                # BOTH names are required and neither is redundant. Django follows PEP 249, where
                # `Error` has exactly two direct subclasses - `InterfaceError` and `DatabaseError` -
                # so catching only the latter misses a broken connection, which is the likeliest
                # database failure at the moment a security check has already gone wrong. Escaping
                # here is a 500 from middleware on a request that previously always completed.
                # `apps/billing/refund_service.py` names the pair in five places; this site did not.
                # Still narrow rather than a defensive `Exception`: SESSION_ENGINE is the db backend
                # and `flush()` is clear + delete with no save, so anything else is a bug.
                logger.critical(
                    "🔥 [SessionSecurityMiddleware] Session invalidation FAILED after a failed "
                    "security check — the session is still valid: %s",
                    flush_error,
                )

    def _add_security_headers(self, request: HttpRequest, response: HttpResponse) -> None:
        """Add session security headers to response"""
        # Add session timeout info for client-side warnings
        if hasattr(request, "session") and request.session.get_expiry_age():
            response["X-Session-Timeout"] = str(request.session.get_expiry_age())


class StaffMFAEnrollmentMiddleware:
    """While `users.mfa_required_for_staff` is on, a staff session without 2FA can only enrol.

    A middleware rather than a login check, so sessions that already exist are caught as well.
    Enrolment, sign-in, sign-out, language switching, static files and the health check stay
    open. It runs before PortalServiceHMACMiddleware, which lets a staff session read some
    /api/ routes without a signature; signed Portal calls carry no session and pass through.
    """

    _OPEN_PREFIXES = (
        "/auth/mfa/",
        "/auth/login/",
        "/auth/logout/",
        "/i18n/",
        "/static/",
        "/settings/api/health/",
    )

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.path.startswith(self._OPEN_PREFIXES) or not request.user.is_authenticated:
            return self.get_response(request)

        from apps.users.mfa import staff_must_enrol  # noqa: PLC0415 -- users imports common

        if not staff_must_enrol(request.user):
            return self.get_response(request)

        setup_url = reverse("users:mfa_setup_totp")
        if request.path.startswith("/api/"):
            return JsonResponse(
                {"error": str(_("Two-factor authentication is required for staff accounts. Set it up first."))},
                status=403,
            )
        if request.headers.get("HX-Request"):
            response = HttpResponse()
            response["HX-Redirect"] = setup_url
            return response
        messages.info(
            request,
            _("Set up two-factor authentication to continue. It is required for staff accounts."),
            fail_silently=True,  # a notice only; the redirect is what enforces
        )
        return redirect(setup_url)


# ===============================================================================
# STAFF-ONLY PLATFORM ACCESS MIDDLEWARE
# ===============================================================================


class StaffOnlyPlatformMiddleware:
    """
    🛡️ Middleware to ensure only staff users can access the platform.

    - Staff users: Full access to platform
    - Customer users: Logged out and redirected with error message
    - Unauthenticated: Normal login flow continues

    Platform = Staff admin interface
    Portal = Customer self-service interface
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Skip middleware for public paths that need to be accessible
        public_paths = {
            "/auth/login/",
            "/auth/logout/",
            "/api/",  # API has its own authentication via portal service
            "/i18n/",  # Language switching
        }

        # Skip for public paths
        if any(request.path.startswith(path) for path in public_paths):
            return self.get_response(request)

        # Skip for unauthenticated users (let them reach login page)
        if not request.user.is_authenticated:
            return self.get_response(request)

        # Allow staff users full access
        if request.user.is_staff_user:
            return self.get_response(request)

        # Block customer users - they should use portal
        if request.user.is_authenticated:
            logout(request)
            messages.error(
                request, _("❌ Customers cannot access the platform. Please use the customer portal instead.")
            )
            return redirect("users:login")


class StoreUnavailableMiddleware:
    """A 503, never a wrong-code answer, when the counter store behind second factors is unreachable.

    Used codes and the attempt budget live in the counter store (#689). When it fails nothing was
    decided, so the person is charged nothing and told to try again. One middleware answers for
    every view that checks a second factor, Platform pages and the Portal's API alike.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        return self.get_response(request)

    def process_exception(self, request: HttpRequest, exception: Exception) -> HttpResponse | None:
        from apps.users.mfa import MFAStoreUnavailable  # noqa: PLC0415  # Circular: users imports common

        if not isinstance(exception, MFAStoreUnavailable):
            return None
        logger.error("🔥 [MFA] Second-factor verification unavailable on %s", request.path)
        if request.path.startswith("/api/"):
            return store_unavailable_response()
        # Inline, like MaintenanceModeMiddleware: rendering base.html while the database is
        # degraded could turn this 503 into a 500.
        response = HttpResponse(  # nosemgrep: direct-use-of-httpresponse — standalone_unavailable_page escapes its text
            standalone_unavailable_page(
                request,
                str(_("Temporarily unavailable")),
                str(_("Your code could not be checked just now. Nothing was counted against you. Please try again.")),
            ),
            status=503,
            content_type="text/html",
        )
        response["Retry-After"] = str(STORE_UNAVAILABLE_RETRY_AFTER_SECONDS)
        return response


class MaintenanceModeMiddleware:
    """
    🚧 Platform-wide maintenance gate (ADR-0042).

    When maintenance mode is active, non-staff requests receive a 503 with
    Retry-After; staff pass through (base template shows them a banner).

    Resolution order (ADR-0015): the MAINTENANCE_MODE deployment setting wins
    when set; otherwise the system.maintenance_mode runtime setting applies
    (cache-first read — one cache lookup per request).
    """

    # Paths that must stay reachable during maintenance
    EXEMPT_PREFIXES = (
        "/auth/",  # login/logout/password reset
        "/static/",
        "/i18n/",
        "/settings/api/health/",
    )

    # Machine surfaces, which get a parseable body rather than a page. These are NOT exempt -
    # gating them is the point, since they are every request the customer portal makes - but
    # answering them in HTML meant the portal's client called `response.json()`, raised
    # ValueError, and replaced the reason with "Invalid response format". A maintenance window
    # then looked identical to any other failure: empty invoice lists, and a login response
    # indistinguishable from a wrong password.
    API_PREFIXES = ("/api/",)

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if self._maintenance_active() and not self._is_exempt(request):
            user = getattr(request, "user", None)
            if user is None or not getattr(user, "is_staff_user", False):
                return self._maintenance_response(request)
        return self.get_response(request)

    @staticmethod
    def _maintenance_active() -> bool:
        deployment_override = getattr(settings, "MAINTENANCE_MODE", None)
        if deployment_override is not None:
            return bool(deployment_override)
        from apps.settings.services import SettingsService  # noqa: PLC0415  # Cross-app import (ADR-0007)

        return SettingsService.get_boolean_setting("system.maintenance_mode", False)

    @classmethod
    def _is_exempt(cls, request: HttpRequest) -> bool:
        return request.path.startswith(cls.EXEMPT_PREFIXES)

    @classmethod
    def _wants_json(cls, request: HttpRequest) -> bool:
        """Path first, Accept as a courtesy: every portal request is under /api/ (and sends Accept too)."""
        return request.path.startswith(cls.API_PREFIXES) or "application/json" in request.headers.get("Accept", "")

    @classmethod
    def _maintenance_response(cls, request: HttpRequest) -> HttpResponse:
        response = cls._json_response() if cls._wants_json(request) else cls._html_response(request)
        response["Retry-After"] = "600"
        return response

    @staticmethod
    def _json_response() -> HttpResponse:
        # `error` is the stable machine-readable marker; `detail` is for a human reading a log.
        # Deliberately hand-built rather than rendered: a maintenance response must not depend on
        # template loading, context processors or the database, all of which may be exactly what
        # is being maintained.
        return HttpResponse(
            json.dumps(
                {
                    "error": "maintenance",
                    "detail": str(_("The platform is temporarily unavailable for scheduled maintenance.")),
                    "retry_after": 600,
                }
            ),
            status=503,
            content_type="application/json",
        )

    @staticmethod
    def _html_response(request: HttpRequest) -> HttpResponse:
        # Inline for the same reason: `templates/503.html` exists but is deliberately left unwired,
        # because it extends `base.html` and would drag context processors and queries into the one
        # response that has to work when those are degraded. A render failure here would turn a
        # clean 503 into a 500.
        return HttpResponse(  # nosemgrep: direct-use-of-httpresponse — standalone_unavailable_page escapes its text
            standalone_unavailable_page(
                request,
                "🚧 " + str(_("Scheduled maintenance")),
                str(_("The platform is temporarily unavailable. Please try again in a few minutes.")),
            ),
            status=503,
            content_type="text/html",
        )
