"""
End-to-end test settings for PRAHO Platform.

This module intentionally builds on development settings but ensures
pytest E2E runs do not emit default SECRET_KEY warnings.
"""

from __future__ import annotations

import os
import sys

# Must be set before importing dev->base to avoid base.py warning fallback.
os.environ.setdefault("DJANGO_SECRET_KEY", "django-insecure-e2e-key-change-for-production")
os.environ.setdefault("TESTING", "1")
os.environ["PRAHO_SKIP_DOTENV"] = "1"

from .dev import *  # noqa: F403  # Django settings pattern

# Explicit E2E defaults
SECRET_KEY = os.environ.get("E2E_DJANGO_SECRET_KEY", "django-insecure-e2e-key-change-for-production")
TESTING = True  # Required by force_status() in tests/helpers/fsm_helpers.py
E2E_FIXTURES_ENABLED = True
E2E_DATABASE_PATH = BASE_DIR / f"e2e-platform-{sys.platform}.sqlite3"
MEDIA_ROOT = BASE_DIR.parent.parent / "output" / "e2e-media"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": str(E2E_DATABASE_PATH),
        # The threaded browser server handles concurrent writes (e.g. consent and
        # profile saves). Reserve the writer before reads, avoiding lock upgrades
        # that SQLite refuses immediately even with a busy timeout.
        "OPTIONS": {"timeout": 30, "transaction_mode": "IMMEDIATE"},
        # pytest's ORM tests must never write the running browser server's database.
        "TEST": {"NAME": ":memory:"},
    }
}
PLATFORM_API_SECRET = "local-e2e-shared-secret-do-not-use-in-production"  # noqa: S105 -- local public test key
PORTAL_HMAC_MODE = "legacy"
PORTAL_HMAC_CREDENTIALS = None
PLATFORM_TO_PORTAL_WEBHOOK_SECRET = "local-e2e-webhook-secret-do-not-use-in-production"  # noqa: S105 -- local public test key
PORTAL_PAYMENT_WEBHOOK_URL = "http://localhost:8701/order/payment/webhook/"
ENCRYPTION_KEYS = ["MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="]
EMAIL_BACKEND = "django.core.mail.backends.filebased.EmailBackend"
EMAIL_FILE_PATH = BASE_DIR.parent.parent / "logs" / "e2e-mail"
STRIPE_SECRET_KEY = ""
STRIPE_PUBLISHABLE_KEY = ""
STRIPE_WEBHOOK_SECRET = ""
COMPANY_NAME = "E2E Hosting SRL"
COMPANY_CUI = "RO14399840"
EFACTURA_COMPANY_CUI = "RO14399840"
COMPANY_REGISTRATION_NUMBER = "J40/1234/2020"
COMPANY_STREET = "Str. Victoriei nr. 10"
COMPANY_CITY = "București"
COMPANY_POSTAL_CODE = "010061"
COMPANY_COUNTRY_CODE = "RO"
COMPANY_COUNTRY_NAME = "Romania"
COMPANY_EMAIL = "supplier@e2e.test"
COMPANY_BANK_ACCOUNT = "RO49AAAA1B31007593840000"
COMPANY_BANK_NAME = "E2E Test Bank"
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
configure_rate_limiting(globals(), enabled=False)
REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_THROTTLE_CLASSES": []}

# The strict-CSP browser oracle's positive control (#206). base.py keeps the flag off, so the route
# 404s even if this URLconf is loaded elsewhere.
E2E_TEST_ROUTES_ENABLED = True
ROOT_URLCONF = "config.e2e_urls"

# ADR-0017 section 5: run the browser suite as staging runs, so a portal path that forgets its
# session id fails here rather than there.
PORTAL_SESSION_REQUIRED = True
