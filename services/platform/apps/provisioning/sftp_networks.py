"""The customer SFTP allowlist's network rule (#787, ADR-0073), shared by the model and its services.

It is the same rule the node's helper applies (`praho-sftp-allow` `network_refusal`): explicit class
exclusions (`is_global` alone is True for multicast), the published widths (IPv4 /24-/32, IPv6 /48-/128)
and, outside the lab, no private networks. A bare address becomes its own host network for IPv4 and its
/64 for IPv6; any other input is canonicalised to its network address.
"""

from __future__ import annotations

import ipaddress

from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

IPV4_WIDTHS = (24, 32)
IPV6_WIDTHS = (48, 128)
IPV6_ADDRESS_PREFIX = 64
MAX_INPUT = 64
TEREDO = ipaddress.IPv6Network("2001::/32")
SIX_TO_FOUR = ipaddress.IPv6Network("2002::/16")

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def accept_private() -> bool:
    """Only the Virtualmin lab's own settings relax the private class."""
    return getattr(settings, "SFTP_ALLOWLIST_ACCEPT_PRIVATE", False) is True


def parse_sftp_network(raw: object) -> Network:
    """The canonical network for an operator's or customer's input, or a ValidationError naming the reason."""
    if not isinstance(raw, str) or not raw.strip() or len(raw.strip()) > MAX_INPUT:
        raise ValidationError(_("Enter an IP address or network."), code="network_malformed")
    text = raw.strip()
    if "%" in text:  # an IPv6 scope id names a local interface; the node's include grammar has none
        raise ValidationError(_("Enter an IP address or network."), code="network_malformed")
    try:
        if "/" in text:
            network: Network = ipaddress.ip_network(text, strict=False)
        else:
            address = ipaddress.ip_address(text)
            prefix = 32 if address.version == 4 else IPV6_ADDRESS_PREFIX  # noqa: PLR2004 -- the IPv4 host prefix
            network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    except ValueError as error:
        raise ValidationError(_("Enter an IP address or network."), code="network_malformed") from error
    low, high = IPV4_WIDTHS if network.version == 4 else IPV6_WIDTHS  # noqa: PLR2004 -- the IP version
    if not low <= network.prefixlen <= high:
        raise ValidationError(
            _("The network must be between /%(low)s and /%(high)s.") % {"low": low, "high": high},
            code="network_width",
        )
    if (
        network.is_multicast
        or network.is_reserved
        or network.is_unspecified
        or network.is_link_local
        or network.is_loopback
    ):
        raise ValidationError(_("This kind of network cannot be allowed."), code="network_class")
    if isinstance(network, ipaddress.IPv6Network) and (
        network.network_address.ipv4_mapped is not None
        or network.subnet_of(TEREDO)
        or network.subnet_of(SIX_TO_FOUR)
        or network.is_site_local
    ):
        raise ValidationError(_("This kind of network cannot be allowed."), code="network_class")
    if not accept_private() and (network.is_private or not network.is_global):
        raise ValidationError(_("Private networks cannot be allowed."), code="network_private")
    return network


def canonical_sftp_network(raw: object) -> tuple[str, int]:
    """The stored form and its family."""
    network = parse_sftp_network(raw)
    return network.with_prefixlen, network.version
