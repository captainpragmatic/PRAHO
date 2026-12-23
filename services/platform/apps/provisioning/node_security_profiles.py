"""Node security qualification profiles and the capabilities each one selects (ADR-0078).

Code branches on a capability, never on one profile string: a profile that combines
CrowdSec with the tenant baseline must take every CrowdSec branch and every tenant branch.
"""

from __future__ import annotations

from django.conf import settings

BASE_PROFILE = "virtualmin-web-only-v2"
CROWDSEC_PROFILE = "virtualmin-web-only-v2+crowdsec-v1"
TENANT_PROFILE = "virtualmin-web-only-v3"
TENANT_CROWDSEC_PROFILE = "virtualmin-web-only-v3+crowdsec-v1"
# Qualifies a disposable container lab node. Its kernel tier is skipped, so it can never
# confer production destination authority: only lab settings accept it as a selection.
LAB_PROFILE = "virtualmin-web-only-v3+lab-v1"

PROFILES = frozenset({BASE_PROFILE, CROWDSEC_PROFILE, TENANT_PROFILE, TENANT_CROWDSEC_PROFILE, LAB_PROFILE})
_CROWDSEC_PROFILES = frozenset({CROWDSEC_PROFILE, TENANT_CROWDSEC_PROFILE})
_TENANT_PROFILES = frozenset({TENANT_PROFILE, TENANT_CROWDSEC_PROFILE, LAB_PROFILE})


def has_crowdsec(profile: str) -> bool:
    return profile in _CROWDSEC_PROFILES


def has_tenant_baseline(profile: str) -> bool:
    return profile in _TENANT_PROFILES


def is_lab_profile(profile: str) -> bool:
    return profile == LAB_PROFILE


def lab_qualification_enabled() -> bool:
    """Only config.settings.lab turns this on; production settings never define it."""
    return getattr(settings, "VIRTUALMIN_LAB_QUALIFICATION", False) is True
