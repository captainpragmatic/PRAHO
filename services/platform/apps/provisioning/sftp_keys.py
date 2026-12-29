"""The SFTP allowlist helper's pinned identity and the egress it may come from (#787, ADR-0073).

The node accepts the helper key only as one root `authorized_keys` record pinned to
`restrict,from="<Platform egress>",command="/usr/local/sbin/praho-sftp-allow"`. Nothing here talks
to a node: this module reads the configured public key, the egress networks, and refuses a key
that is also some other identity Platform or an operator uses on the node.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import ipaddress
from pathlib import Path
from typing import TYPE_CHECKING

import paramiko
from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

if TYPE_CHECKING:
    from .virtualmin_models import VirtualminServer

HELPER_COMMAND = "/usr/local/sbin/praho-sftp-allow"
MAX_PUBLIC_KEY_BYTES = 16384
PUBLIC_KEY_FIELDS = 2


def _fail_key() -> ValidationError:
    return ValidationError(_("The dedicated SFTP allowlist SSH public identity is unavailable or invalid."))


def sftp_allow_public_key() -> str:
    """One separately enrolled public key, without authorized_keys options or a comment."""
    from apps.common.ssh import parse_ssh_host_keys  # noqa: PLC0415 -- transport boundary

    path = str(getattr(settings, "PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH", "") or "")
    if not path:
        raise _fail_key()
    try:
        with Path(path).open("rb") as source:
            content = source.read(MAX_PUBLIC_KEY_BYTES + 1)
        if len(content) > MAX_PUBLIC_KEY_BYTES:
            raise _fail_key()
        lines = [line for line in content.decode().splitlines() if line.strip()]
        if len(lines) != 1 or len(lines[0].split()) < PUBLIC_KEY_FIELDS:
            raise _fail_key()
        public = " ".join(lines[0].split()[:PUBLIC_KEY_FIELDS])
        parse_ssh_host_keys(public)
    except (OSError, UnicodeError, ValueError) as error:
        raise _fail_key() from error
    return public


def fingerprint(public_key: str) -> str:
    """OpenSSH's SHA256 fingerprint of an `algorithm base64` public key."""
    blob = base64.b64decode(public_key.split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def sftp_allow_key_fingerprint() -> str:
    return fingerprint(sftp_allow_public_key())


def platform_egress_cidrs() -> list[str]:
    """The stored egress networks, canonical; the settings chokepoint keeps them inside the admin allowlist."""
    from apps.settings.services import SettingsService  # noqa: PLC0415 -- cross-app at call time (ADR-0007)

    raw = SettingsService.get_setting("infrastructure.platform_egress_cidrs", []) or []
    networks: list[str] = []
    for item in raw if isinstance(raw, list) else []:
        try:
            network = ipaddress.ip_network(str(item).strip(), strict=True)
        except ValueError:
            continue
        if network.prefixlen and network.with_prefixlen not in networks:
            networks.append(network.with_prefixlen)
    return sorted(networks)


def helper_key_line(public_key: str, egress: list[str]) -> str:
    """The exact pinned record the node installs and the inspector compares byte for byte."""
    if not egress or any("," in network or '"' in network for network in egress):
        raise ValidationError(_("Customer SFTP needs the Platform egress networks before its helper key is pinned."))
    return f'restrict,from="{",".join(egress)}",command="{HELPER_COMMAND}" {public_key}'


def _private_text_fingerprint(text: str) -> str | None:
    for kind in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            key = kind.from_private_key(io.StringIO(text))
        except (paramiko.SSHException, OSError, ValueError):
            continue
        return fingerprint(f"{key.get_name()} {key.get_base64()}")
    return None


def _private_key_fingerprint(path: str) -> str | None:
    if not path or not Path(path).is_file():
        return None
    try:
        return _private_text_fingerprint(Path(path).read_text())
    except (OSError, UnicodeError):
        return None


def other_identity_fingerprints(deployment_public_key: str = "") -> set[str]:
    """Every other key Platform or an operator presents to a node's root or service accounts."""
    from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415 -- avoids transport cycle

    found: set[str] = set()
    with contextlib.suppress(OSError, ValueError):
        found.update(fingerprint(key) for key in AnsibleService.operator_public_keys())
    if deployment_public_key.strip():
        found.add(fingerprint(" ".join(deployment_public_key.split()[:PUBLIC_KEY_FIELDS])))
    crowdsec = str(getattr(settings, "PRAHO_CROWDSEC_SSH_PUBLIC_KEY_PATH", "") or "")
    if crowdsec and Path(crowdsec).is_file():
        lines = [line for line in Path(crowdsec).read_text().splitlines() if line.strip()]
        if lines and len(lines[0].split()) >= PUBLIC_KEY_FIELDS:
            found.add(fingerprint(lines[0]))
    for setting in ("VIRTUALMIN_IMPORTED_SSH_PRIVATE_KEY_PATH", "PRAHO_CROWDSEC_SSH_PRIVATE_KEY_PATH"):
        if value := _private_key_fingerprint(str(getattr(settings, setting, "") or "")):
            found.add(value)
    # The provisioning master key, which bootstraps new nodes before their own deployment key.
    from apps.infrastructure.ssh_key_manager import get_ssh_key_manager  # noqa: PLC0415 -- avoids transport cycle

    master = get_ssh_key_manager().get_master_key()
    if master.is_ok() and (value := _private_text_fingerprint(master.unwrap())):
        found.add(value)
    return found


def key_collision_refusal(deployment_public_key: str = "") -> str | None:
    """Refuse a helper key that is also the controller, provisioning, imported, CrowdSec or an operator key.

    authorized_key replaces a matching key's options, so a shared key would turn the controller's own
    record into the forced-command one and lock Platform out. This runs before anything is written.
    """
    if sftp_allow_key_fingerprint() in other_identity_fingerprints(deployment_public_key):
        return str(_("The SFTP allowlist key must be its own key, not one Platform or an operator already uses."))
    return None


EGRESS_PROPOSAL = "Platform egress networks for the SFTP allowlist helper: "
KEY_PROPOSAL = "SFTP allowlist helper key: "


def sftp_proposals(server: VirtualminServer) -> list[str]:
    """The reviewed SFTP inputs a v4 hardening preview records, so the apply can be held to them."""
    from .node_security_profiles import has_customer_sftp  # noqa: PLC0415 -- light module
    from .virtualmin_security import selected_profile  # noqa: PLC0415 -- avoids an import cycle

    if not has_customer_sftp(selected_profile(server)):
        return []
    lines = [EGRESS_PROPOSAL + ", ".join(platform_egress_cidrs())]
    try:
        lines.append(KEY_PROPOSAL + sftp_allow_key_fingerprint())
    except ValidationError:
        lines.append("SFTP allowlist helper key is unavailable; prepare it before applying conversion.")
    return lines


def reviewed_sftp_policy(proposals: list[str], deployment_public_key: str = "") -> dict[str, object]:
    """The frozen v4 inputs for a reviewed hardening: exactly what the preview recorded, and never a shared key."""
    egress = platform_egress_cidrs()
    public_key = sftp_allow_public_key()
    recorded = sorted(line for line in proposals if line.startswith((EGRESS_PROPOSAL, KEY_PROPOSAL)))
    expected = sorted([EGRESS_PROPOSAL + ", ".join(egress), KEY_PROPOSAL + fingerprint(public_key)])
    if not egress or recorded != expected:
        raise ValidationError(_("Platform egress or the SFTP allowlist key differ from the reviewed preview."))
    if refusal := key_collision_refusal(deployment_public_key):
        raise ValidationError(refusal)
    return {
        "praho_sftp_enabled": True,
        "platform_egress_cidrs": egress,
        "sftp_allow_key_line": helper_key_line(public_key, egress),
        "sftp_allow_key_fingerprint": fingerprint(public_key),
    }
