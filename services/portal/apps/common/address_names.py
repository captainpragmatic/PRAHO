"""The two address-check names the File access section asks (#787, plan "Commit 7").

Each name answers `GET /` with the caller's address as the edge saw it (Caddy's `{remote_host}`): one name has only an
A record, the other only AAAA. They are deployment config (`PRAHO_ADDRESS_IPV4_DOMAIN`, `PRAHO_ADDRESS_IPV6_DOMAIN`),
empty by default, which means manual entry only. The browser may ask them only when both are set and the portal sees
real client addresses (a trusted proxy list); the CSP allows connecting to them only then.
"""

from __future__ import annotations

import re

from django.conf import settings

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


def clean_name(raw: object) -> str:
    """A DNS name as configured, lowercased, or "" for anything else (a URL, a port, spaces, an address)."""
    text = str(raw or "").strip().lower().rstrip(".")
    return text if _HOSTNAME.match(text) else ""


def detection_names() -> tuple[str, str] | None:
    """Both names when the browser may ask them who it is; None means manual entry only.

    The DEBUG shortcut that lets rate limits run without a trusted proxy list does not count here: without one the
    portal can't tell the address it would compare with.
    """
    v4 = clean_name(getattr(settings, "PRAHO_ADDRESS_IPV4_DOMAIN", ""))
    v6 = clean_name(getattr(settings, "PRAHO_ADDRESS_IPV6_DOMAIN", ""))
    if not v4 or not v6 or v4 == v6 or not getattr(settings, "IPWARE_TRUSTED_PROXY_LIST", []):
        return None
    return v4, v6


def connect_sources() -> tuple[str, ...]:
    """The CSP connect-src origins detection needs; none when it is off."""
    names = detection_names()
    return () if names is None else tuple(f"https://{name}" for name in names)
