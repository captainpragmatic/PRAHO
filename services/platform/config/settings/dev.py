"""
Development settings for PRAHO Platform
Fast iteration with debugging tools enabled.
"""

import logging
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from dotenv import dotenv_values, load_dotenv

from config.dotenv_path import repo_dotenv_path

if TYPE_CHECKING:
    pass


def _strip_comment_polluted_env(env_path: Path) -> list[str]:
    """Unset any dotenv-loaded var whose value is actually a leaked inline comment (#364).

    python-dotenv strips an inline ``# comment`` for a non-empty value but keeps it as the VALUE
    for an EMPTY-value var (``KEY=   # note`` -> ``"# note"``). Left in place, a comment-polluted
    placeholder masquerades as a real (garbage) secret and slips past ``if not key:`` guards. Only
    keys that dotenv set from ``env_path`` are touched — a var already present in the real
    environment (load_dotenv's default override=False) keeps its real value and is never stripped.

    Known limitation: a genuinely intended value that begins with ``#`` (e.g. ``KEY=#ffffff``) is
    indistinguishable from a leaked comment at the value level — dotenv yields ``"#..."`` for both —
    so it is also treated as pollution and unset. This is dev-only and fails safe (the var becomes
    unset, never a wrong value); no config key here legitimately starts with ``#``. Quote such a
    value (``KEY="#ffffff"``) only if you must — note that dotenv keeps the ``#`` either way, so the
    guard still unsets it; a ``#``-leading literal simply isn't supported via ``.env`` in dev.
    """
    stripped = []
    for key, value in dotenv_values(env_path).items():
        if value is not None and value.lstrip().startswith("#") and os.environ.get(key) == value:
            del os.environ[key]
            stripped.append(key)
    return stripped


# Dev-only: load project-root .env. Prod/staging must set env vars
# via deployment platform (Docker, systemd, secrets manager).
# Checked first, and only a real path is loaded: load_dotenv(None) would go looking for a file itself.
_env_path = None if os.environ.get("PRAHO_SKIP_DOTENV") else repo_dotenv_path(Path(__file__))
if _env_path is not None:
    load_dotenv(_env_path)
    _polluted = _strip_comment_polluted_env(_env_path)
    if _polluted:
        logging.getLogger(__name__).warning(
            "⚠️ [Config] Ignored %d comment-polluted .env var(s) (#364): %s", len(_polluted), ", ".join(_polluted)
        )

from apps.common.logging import with_sensitive_data_redaction  # noqa: E402  # Lazy Django proxies only

from .base import *  # noqa: E402, F403  # After django.setup()

# make dev-e2e-csp-candidate-bg sets it: report what the strict CSP would refuse without enforcing it (#206).
CSP_CANDIDATE_REPORT_ONLY = os.environ.get("CSP_CANDIDATE_REPORT_ONLY", "").lower() in ("1", "true", "yes")

# Own copies of the inherited lists: the in-place edits below must never reach base, which other
# settings modules (and tests that import several of them) share.
MIDDLEWARE = list(MIDDLEWARE)
INSTALLED_APPS = list(INSTALLED_APPS)

# ===============================================================================
# DEVELOPMENT FLAGS
# ===============================================================================

DEBUG = True
TEMPLATE_DEBUG = True

# No calls to ANAF from development unless asked for.
ANAF_TRANSPORT_ENABLED = os.environ.get("ANAF_TRANSPORT_ENABLED", "false").strip().lower() in ("1", "true", "yes")

# Disable account lockout for development and E2E testing
DISABLE_ACCOUNT_LOCKOUT = True

# Note: ALLOWED_HOSTS configured in HTTPS security section below

# ===============================================================================
# DEVELOPMENT MIDDLEWARE
# ===============================================================================

# Insert debug toolbar middleware into existing MIDDLEWARE list
# A new list: insert() would also change base.MIDDLEWARE, which `from .base import *` shares.
MIDDLEWARE = [*MIDDLEWARE[:1], "debug_toolbar.middleware.DebugToolbarMiddleware", *MIDDLEWARE[1:]]

# CSRF stays on, as on staging: a control that sends no token must fail here too. Portal login and the other
# service-to-service endpoints are DRF or explicitly exempt, so they never needed it off.
# The Portal also runs on localhost and its scripts read its own `csrftoken` cookie; cookies ignore the port, so the
# Platform's HttpOnly cookie gets its own name rather than overwriting the Portal's (e2e and lab inherit this).
CSRF_COOKIE_NAME = "platform_csrftoken"

# ===============================================================================
# DEVELOPMENT APPS
# ===============================================================================

# Add debug toolbar to existing INSTALLED_APPS list
INSTALLED_APPS = [*INSTALLED_APPS, "debug_toolbar"]

# django_extensions is dev-only (not installed in prod Docker images)
try:
    import django_extensions  # noqa: F401

    INSTALLED_APPS += ["django_extensions"]
except ImportError:
    pass

# Django Silk configuration is below after is_testing is defined

# ===============================================================================
# DATABASE FOR DEVELOPMENT (SQLite for speed)
# ===============================================================================

if os.environ.get("USE_POSTGRES") != "true":
    # Override DATABASES for development with SQLite.
    # OS-scoped DB name prevents corruption when macOS host and Docker container
    # both access the same bind-mounted directory — VirtioFS cannot reliably
    # coordinate SQLite file locks across the macOS/Linux boundary.
    import sys as _sys

    _db_suffix = "darwin" if _sys.platform == "darwin" else "linux"
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": str(BASE_DIR / f"db-{_db_suffix}.sqlite3"),
        }
    }

# ===============================================================================
# DEBUG TOOLBAR CONFIGURATION
# ===============================================================================

INTERNAL_IPS = [
    "127.0.0.1",
    "localhost",
]
# Remote dev clients (Docker port-forwards, VPN/Tailscale) opt into the toolbar
# without editing checked-in settings; empty default keeps localhost-only.
INTERNAL_IPS += [ip.strip() for ip in os.environ.get("DEV_INTERNAL_IPS", "").split(",") if ip.strip()]

# API requests lose toolbar history/stats: middleware collects stats before rejecting non-HTML injection.
# Excluding them removes per-request stack-trace capture overhead from every HMAC API call
# and de-instruments the keep-alive amplification path.
DEBUG_TOOLBAR_CONFIG = {
    "SHOW_TOOLBAR_CALLBACK": lambda request: (
        DEBUG and request.META.get("REMOTE_ADDR") in INTERNAL_IPS and not request.path.startswith("/api/")
    ),
    "SHOW_COLLAPSED": True,
    "IS_RUNNING_TESTS": False,  # Fix for debug toolbar test issue
}

# Disable debug toolbar during tests
# Check for both Django's test runner and pytest - comprehensive detection to avoid race conditions
is_testing = (
    "test" in sys.argv
    or "pytest" in sys.modules
    or os.environ.get("PYTEST_CURRENT_TEST")
    or os.environ.get("DJANGO_SETTINGS_MODULE", "").endswith(".test")
    or "unittest" in sys.modules
    or hasattr(sys, "_called_from_test")  # Django sets this during test runs
    or "TESTING" in os.environ  # Explicit override
)

if is_testing:
    # Remove debug toolbar from apps and middleware during testing
    INSTALLED_APPS = [app for app in INSTALLED_APPS if app != "debug_toolbar"]
    MIDDLEWARE = [mw for mw in MIDDLEWARE if "debug_toolbar" not in mw]

    # Also update debug toolbar config to prevent any rendering attempts
    DEBUG_TOOLBAR_CONFIG = {
        "SHOW_TOOLBAR_CALLBACK": lambda request: False,  # Never show during tests
        "IS_RUNNING_TESTS": True,  # Explicit test flag
    }

    # Disable rate limiting during tests to prevent 403 errors from race conditions
    configure_rate_limiting(globals(), enabled=False)
    # Disable DRF throttling in tests to prevent 429s from rapid API calls
    REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_THROTTLE_CLASSES": []}
else:
    # Ensure rate limiting is enabled in development (but allow override via env)
    configure_rate_limiting(globals(), enabled=True)

# When rate limiting is explicitly disabled (e.g. RATE_LIMITING_ENABLED=false make dev),
# also disable DRF throttling so E2E tests don't hit 429s.
if not RATE_LIMITING_ENABLED:
    REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_THROTTLE_CLASSES": []}

# Webhook signing secret for platform→portal notifications (dev/test value)
PLATFORM_TO_PORTAL_WEBHOOK_SECRET = os.environ.get(
    "PLATFORM_TO_PORTAL_WEBHOOK_SECRET",
    "test-webhook-secret-do-not-use-in-prod",
)
# Portal payment webhook URL (defaults to local portal for development)
PORTAL_PAYMENT_WEBHOOK_URL = os.environ.get(
    "PORTAL_PAYMENT_WEBHOOK_URL",
    "http://localhost:8701/order/payment/webhook/",
)

# ===============================================================================
# DJANGO SILK PROFILER CONFIGURATION 📊
# ===============================================================================

# Enable Silk profiler for SQL and request profiling in development
ENABLE_SILK_PROFILER = os.environ.get("ENABLE_SILK_PROFILER", "false").lower() == "true"

if ENABLE_SILK_PROFILER and not is_testing:
    INSTALLED_APPS += ["silk"]
    # Insert Silk middleware after RequestIDMiddleware for proper correlation
    MIDDLEWARE.insert(2, "silk.middleware.SilkyMiddleware")

    # Silk configuration for performance profiling
    SILKY_PYTHON_PROFILER = True  # Enable Python profiler
    SILKY_PYTHON_PROFILER_BINARY = True  # Use binary profiler (faster)
    SILKY_PYTHON_PROFILER_RESULT_PATH = str(BASE_DIR / "silk_profiles")
    SILKY_MAX_REQUEST_BODY_SIZE = 1024  # Limit request body logging (1KB)
    SILKY_MAX_RESPONSE_BODY_SIZE = 1024  # Limit response body logging (1KB)
    SILKY_INTERCEPT_PERCENT = 100  # Profile all requests
    SILKY_MAX_RECORDED_REQUESTS = 10000  # Keep last 10K requests
    SILKY_META = True  # Enable meta profiling (profile the profiler)
    SILKY_AUTHENTICATION = True  # Require authentication to view Silk
    SILKY_AUTHORISATION = True  # Require staff status to view Silk
    SILKY_ANALYZE_QUERIES = True  # Analyze SQL queries for optimization hints
    SILKY_EXPLAIN_FLAGS = {  # PostgreSQL EXPLAIN flags
        "format": "JSON",
        "costs": True,
        "verbose": True,
        "buffers": True,
    }

# ===============================================================================
# EMAIL BACKEND (Console for development)
# ===============================================================================

EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
# Email configuration for development
DEFAULT_FROM_EMAIL = "dev@example.com"

# ===============================================================================
# CACHE (in-memory LocMemCache for development; staging/prod use the database cache)
# ===============================================================================

# Override CACHES for development with in-memory cache
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "praho-cache",
    }
}
# The indexed database session backend is inherited from base settings.

# ===============================================================================
# LOGGING CONFIGURATION - Enhanced with Request ID Tracing
# ===============================================================================


class _ServiceNameFilter(logging.Filter):
    """Inject a fixed service tag into every log record (dev-only)."""

    def __init__(self, service_name: str = "PLAT") -> None:
        super().__init__()
        self.service_name = service_name

    def filter(self, record: logging.LogRecord) -> bool:
        record.service_name = self.service_name
        return True


LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "unified": {
            "()": "colorlog.ColoredFormatter",
            "format": "{asctime} {log_color}{levelname:<8}{reset} {service_name} {name:<40} {message} [{request_id}]",
            "datefmt": "%Y-%m-%d %H:%M:%S",
            "style": "{",
            "log_colors": {
                "DEBUG": "cyan",
                "INFO": "green",
                "WARNING": "yellow",
                "ERROR": "red",
                "CRITICAL": "bold_red",
            },
        },
    },
    "filters": {
        "add_request_id": {
            "()": "apps.common.logging.RequestIDFilter",
        },
        "add_service_name": {
            "()": _ServiceNameFilter,
            "service_name": "PLAT",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "unified",
            "filters": ["add_request_id", "add_service_name"],
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
    "loggers": {
        "django": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        },
        "django.server": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        },
        "apps": {
            "handlers": ["console"],
            "level": "DEBUG",
            "propagate": False,
        },
    },
}
LOGGING = with_sensitive_data_redaction(LOGGING)

# ===============================================================================
# HTTPS SECURITY SETTINGS - DEVELOPMENT/LOCAL 🔒
# ===============================================================================

# Development security - HTTP only (localhost, plus any LAN/VPN origins a developer lists)
ALLOWED_HOSTS = ["*"]  # Allow all hosts in development (other machines on a LAN or VPN)
# Extra development origins, e.g. another machine on a LAN or VPN, as a comma list in .env:
# DEV_EXTRA_ORIGINS=http://100.64.0.1:8700,http://100.64.0.1:8701
_dev_extra_origins = [o.strip() for o in os.environ.get("DEV_EXTRA_ORIGINS", "").split(",") if o.strip()]
CSRF_TRUSTED_ORIGINS = [
    "http://localhost:8700",
    "http://127.0.0.1:8700",
    "http://localhost:8701",
    "http://127.0.0.1:8701",
    *_dev_extra_origins,
]

# ===============================================================================
# SSL/HTTPS SETTINGS - Disabled for local development
# ===============================================================================

# HTTPS enforcement - DISABLED for local development
SECURE_SSL_REDIRECT = False
SECURE_HSTS_SECONDS = 0

# Cookie security - DISABLED for HTTP development
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SESSION_COOKIE_SAMESITE = "Lax"

# ===============================================================================
# SESSION SECURITY CONFIGURATION - Development
# ===============================================================================

# Relaxed session settings for development
SESSION_COOKIE_AGE = 86400  # 24 hours for development convenience
SESSION_EXPIRE_AT_BROWSER_CLOSE = False  # Allow persistent sessions
SESSION_COOKIE_NAME = "praho_dev_sessionid"
SESSION_COOKIE_HTTPONLY = True  # Still prevent XSS in development
SESSION_COOKIE_PATH = "/"
SESSION_SAVE_EVERY_REQUEST = False  # Less overhead in development

# ===============================================================================
# ADDITIONAL SECURITY HEADERS - Development
# ===============================================================================

# Content security - Still useful in development
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
X_FRAME_OPTIONS = "SAMEORIGIN"  # Relaxed for development tools
SECURE_BROWSER_XSS_FILTER = True

# ===============================================================================
# DEVELOPMENT SECURITY (Relaxed for local development)
# ===============================================================================

SECRET_KEY = "django-insecure-dev-key-change-for-production"

# Explicit CORS origins for development (CORS_ALLOW_ALL_ORIGINS + credentials is invalid per spec)
CORS_ALLOWED_ORIGINS = [
    "http://localhost:8701",
    "http://127.0.0.1:8701",
    *_dev_extra_origins,
]
CORS_ALLOW_CREDENTIALS = True

# ===============================================================================
# DEVELOPMENT FISCAL IDENTITY
# ===============================================================================

# An obviously fictional seller so local invoices render; the .env still wins.
COMPANY_NAME = os.environ.get("COMPANY_NAME") or "PRAHO Dev Company"

# ===============================================================================
# INTER-SERVICE COMMUNICATION
# ===============================================================================

# Shared secret for portal service authentication
PLATFORM_API_SECRET = "dev-shared-secret-change-in-production"

# ===============================================================================
# OUTBOUND HTTP — INTERNAL SERVICE DOMAINS (Development)
# ===============================================================================

INTERNAL_SERVICE_ALLOWED_DOMAINS = ["localhost", "127.0.0.1"]

# ===============================================================================
# SECURE IP DETECTION - DEVELOPMENT CONFIGURATION 🔒
# ===============================================================================

# Development: Don't trust any proxy headers - use REMOTE_ADDR only
# This prevents IP spoofing during local development
IPWARE_TRUSTED_PROXY_LIST = []

# Note: CSRF_TRUSTED_ORIGINS configured in HTTPS security section above
