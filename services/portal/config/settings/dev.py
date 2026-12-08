"""
Development settings for PRAHO Portal Service
"""

import copy
import logging
import os
import sys
from pathlib import Path

from dotenv import dotenv_values, load_dotenv

from config.dotenv_path import repo_dotenv_path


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

from .base import *  # noqa: E402, F403

# make dev-e2e-csp-candidate-bg sets it: report what the strict CSP would refuse without enforcing it (#206).
CSP_CANDIDATE_REPORT_ONLY = os.environ.get("CSP_CANDIDATE_REPORT_ONLY", "").lower() in ("1", "true", "yes")

# Levels below are adjusted per environment; work on a copy so base's dict stays as it is.
LOGGING = copy.deepcopy(LOGGING)

# Debug mode
DEBUG = True

# No proof-of-work in development or the unit tests (they run on these settings); E2E turns it on.
ALTCHA_ENABLED = False
# base.py derives these from DEBUG before the line above runs; development serves plain HTTP
# whatever DEBUG was spelled as (the platform's dev settings say the same).
SECURE_SSL_REDIRECT = False
SESSION_COOKIE_SECURE = False

# 🔒 SECURITY: Development-safe secret fallback
if not SECRET_KEY:
    # Only in development - provide a working default
    SECRET_KEY = "dev-portal-key-for-local-development-only-not-for-production"
    import logging

    logging.getLogger(__name__).info("🔍 [Dev] Using development DJANGO_SECRET_KEY fallback")

# Allow all hosts in development
ALLOWED_HOSTS = ["*"]

# ===============================================================================
# DEVELOPMENT MIDDLEWARE
# ===============================================================================

# Insert debug toolbar middleware into existing MIDDLEWARE list
# A new list: insert() would also change base.MIDDLEWARE, which `from .base import *` shares.
MIDDLEWARE = [*MIDDLEWARE[:1], "debug_toolbar.middleware.DebugToolbarMiddleware", *MIDDLEWARE[1:]]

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
    "IS_RUNNING_TESTS": False,
}

# Disable debug toolbar during tests
is_testing = (
    "test" in sys.argv
    or "pytest" in sys.modules
    or os.environ.get("PYTEST_CURRENT_TEST")
    or os.environ.get("DJANGO_SETTINGS_MODULE", "").endswith(".test")
    or "unittest" in sys.modules
    or hasattr(sys, "_called_from_test")
    or "TESTING" in os.environ
)

if is_testing:
    # Remove debug toolbar from apps and middleware during testing
    INSTALLED_APPS = [app for app in INSTALLED_APPS if app != "debug_toolbar"]
    MIDDLEWARE = [mw for mw in MIDDLEWARE if "debug_toolbar" not in mw]

    DEBUG_TOOLBAR_CONFIG = {
        "SHOW_TOOLBAR_CALLBACK": lambda request: False,
        "IS_RUNNING_TESTS": True,
    }

    # DB-backed sessions in tests — matches base/prod and ensures session_key
    # is available for SecurityMiddleware and rate-limiting tests.
    SESSION_ENGINE = "apps.common.session_store"  # DB sessions that merge concurrent writes (ADR-0055)

    # Disable rate limiting during tests
    RATE_LIMITING_ENABLED = False

    # Reduce log noise and timing jitter in security/performance tests.
    LOGGING["root"]["level"] = "ERROR"
    LOGGING["loggers"]["apps"]["level"] = "ERROR"
    if "django" in LOGGING.get("loggers", {}):
        LOGGING["loggers"]["django"]["level"] = "ERROR"
    if "urllib3" in LOGGING.get("loggers", {}):
        LOGGING["loggers"]["urllib3"]["level"] = "WARNING"
else:
    # Allow E2E tests to disable rate limiting via environment variable
    RATE_LIMITING_ENABLED = os.environ.get("RATE_LIMITING_ENABLED", "true").lower() in ("1", "true", "yes")

# Development platform API URL
# The Docker dev stack reaches the platform by service name, so the environment wins.
PLATFORM_API_BASE_URL = os.environ.get("PLATFORM_API_BASE_URL", "http://localhost:8700/api")
PLATFORM_API_SECRET = "dev-shared-secret-change-in-production"
PLATFORM_API_TIMEOUT = 10  # seconds
PLATFORM_TO_PORTAL_WEBHOOK_SECRET = "test-webhook-secret-do-not-use-in-prod"

# 🔒 SECURITY: Development warnings for weak secrets (non-blocking)
try:
    from apps.common.security_validation import validate_all_secrets

    # Run validation but don't fail in development - just warn
    validate_all_secrets()
except ImportError:
    # Security validation module not available yet - skip silently
    pass
except ValueError as e:
    # In development, security validation errors become warnings
    import logging

    logging.getLogger(__name__).warning(f"⚠️ [Dev Security] {e}")
except Exception as e:
    import logging

    logging.getLogger(__name__).debug(f"🔍 [Dev Security] Validation check: {e}")

# Portal authenticates via Platform API + DB-backed sessions (see ADR-0017)

CSRF_COOKIE_SECURE = False

# CSRF trusted origins for development
# Extra development origins, e.g. another machine on a LAN or VPN, as a comma list in .env:
# DEV_EXTRA_ORIGINS=http://100.64.0.1:8700,http://100.64.0.1:8701
CSRF_TRUSTED_ORIGINS = [
    *CSRF_TRUSTED_ORIGINS,
    "http://localhost:8701",
    "http://127.0.0.1:8701",
    *[o.strip() for o in os.environ.get("DEV_EXTRA_ORIGINS", "").split(",") if o.strip()],
]

# Cache (use local memory cache for development)
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "portal-cache",
    }
}

# Development logging
if not is_testing:
    LOGGING["root"]["level"] = "DEBUG"
    LOGGING["loggers"]["apps"]["level"] = "DEBUG"
