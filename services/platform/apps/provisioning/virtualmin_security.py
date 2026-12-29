"""Security review admission. This module deliberately has no remote mutation path."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.common.credential_vault import EncryptedCredential
from apps.infrastructure.permissions import can_deploy_nodes

from . import crowdsec_policy
from .node_security_profiles import (
    BASE_PROFILE,
    PROFILES,
    has_crowdsec,
    has_customer_sftp,
    has_tenant_baseline,
    is_lab_profile,
    lab_qualification_enabled,
)
from .virtualmin_models import VirtualminServer
from .virtualmin_security_attribution import clean_head, policy_clean
from .virtualmin_security_models import NodeSecurityDecision, NodeSecurityReview

if TYPE_CHECKING:
    from apps.users.models import User

POLICY_VERSION = BASE_PROFILE
MAX_EVIDENCE_BYTES = 131072
MAX_PREVIEW_AGE_SECONDS = 900
IDENTITY_LENGTH = 64
MAX_VERSION_LENGTH = 80
MAX_SECTION_ITEMS = 1024
MAX_DESCRIPTION_LENGTH = 2048
MAX_REASON_LENGTH = 2000
MAX_TRUST_FILE_BYTES = 1048576
_SECTIONS = frozenset(
    {"schema", "identity", "versions", "listeners", "principals", "services", "firewall", "proposed_changes"}
)


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def _configured_file_identity(setting_name: str) -> str | None:
    """Fingerprint local transport inputs without retaining their contents."""
    configured = str(getattr(settings, setting_name, "") or "")
    if not configured:
        return None
    try:
        with Path(configured).open("rb") as source:
            content = source.read(MAX_TRUST_FILE_BYTES + 1)
    except OSError as error:
        raise ValidationError(_("Configured SSH identity or trust cannot be read.")) from error
    if len(content) > MAX_TRUST_FILE_BYTES:
        raise ValidationError(_("Configured SSH identity or trust exceeds the review limit."))
    return _digest({"path": configured, "sha256": hashlib.sha256(content).hexdigest()})


def _vault_identity(hostname: str) -> object:
    credential = EncryptedCredential.objects.filter(service_type="virtualmin", service_identifier=hostname).first()
    return _credential_identity(credential)


def _credential_identity(credential: EncryptedCredential | None) -> object:
    if credential is None:
        return None
    return {
        "id": str(credential.pk),
        "username": hashlib.sha256(bytes(credential.encrypted_username)).hexdigest(),
        "password": hashlib.sha256(bytes(credential.encrypted_password)).hexdigest(),
        "metadata": hashlib.sha256(bytes(credential.encrypted_metadata or b"")).hexdigest(),
        "expires_at": credential.expires_at.isoformat(),
        "active": credential.is_active,
        "rotating": credential.rotation_in_progress,
        "rotation_count": credential.rotation_count,
    }


def connection_identity(server: VirtualminServer) -> str:
    """Bind evidence to endpoint, trust, credential incarnation and managed resource."""
    return _connection_identity(server, _vault_identity(server.hostname))


def node_identity(server: VirtualminServer) -> str:
    """The machine a node row names: the row, its hostname, its deployment and cloud resource, and its host keys.

    Evidence about the machine's own accounts binds to this: the SFTP allowlist's recorded native owners (#787).
    connection_identity also covers what Platform holds about reaching and governing the node (its credential and
    vault entry, the administrative and egress networks, the operator and helper keys, the profile), so editing any
    of those would unbind every owner on every node although no account on the machine changed. The node's helper
    checks each listed owner against its own accounts and Virtualmin's domain file before granting it, whatever
    Platform recorded.
    """
    deployment = getattr(server, "node_deployment", None)
    return _digest(
        {
            "server": str(server.pk),
            "hostname": server.hostname,
            "deployment": str(deployment.pk) if deployment else None,
            "resource": deployment.external_node_id if deployment else None,
            "ssh_host_keys": deployment.ssh_host_keys if deployment else server.imported_ssh_host_keys or None,
        }
    )


def connection_identities(servers: Iterable[VirtualminServer]) -> dict[UUID, str]:
    """Use the exact single-node algorithm with one bounded credential query.

    Reload current nodes/deployments in one query so stale caller models and
    uncached reverse relations cannot produce incorrect or per-account identity.
    """
    identifiers = {server.pk for server in servers}
    if not identifiers:
        return {}
    current = list(VirtualminServer.objects.filter(pk__in=identifiers).select_related("node_deployment"))
    credentials = {
        row.service_identifier: _credential_identity(row)
        for row in EncryptedCredential.objects.filter(
            service_type="virtualmin",
            service_identifier__in={server.hostname for server in current},
        )
    }
    from apps.infrastructure.ansible_service import (  # noqa: PLC0415 -- Avoid security/transport import cycle.
        node_admin_allowed_cidrs,
    )

    administrative_networks = sorted(node_admin_allowed_cidrs())
    return {
        server.pk: _connection_identity(server, credentials.get(server.hostname), administrative_networks)
        for server in current
    }


def _connection_identity(
    server: VirtualminServer,
    vault_identity: object,
    administrative_networks: list[str] | None = None,
) -> str:
    deployment = getattr(server, "node_deployment", None)
    host_keys = deployment.ssh_host_keys if deployment else server.imported_ssh_host_keys or None
    from apps.infrastructure.ansible_service import node_admin_allowed_cidrs  # noqa: PLC0415 -- avoids transport cycle

    try:
        operator_keys = _configured_file_identity("PRAHO_SSH_OPERATOR_PUBLIC_KEYS_FILE")
    except ValidationError:
        # A source inspection remains available before the operator key bundle is
        # provisioned. Apply independently requires a readable, valid bundle.
        operator_keys = "unavailable"
    inputs: dict[str, object] = {
        "administrative_networks": sorted(node_admin_allowed_cidrs())
        if administrative_networks is None
        else administrative_networks,
        "operator_keys": operator_keys,
        "server": str(server.pk),
        "hostname": server.hostname,
        "api_port": server.api_port,
        "api_path": server.api_path,
        "api_username": server.api_username,
        "use_ssl": server.use_ssl,
        "ssl_verify": server.ssl_verify,
        "ssl_cert_fingerprint": server.ssl_cert_fingerprint,
        "credential": hashlib.sha256(bytes(server.encrypted_api_password or b"")).hexdigest(),
        "vault": vault_identity,
        "ssh_port": server.effective_ssh_port,
        # Reading a preview identity cannot enroll legacy configured trust as a side effect.
        "ssh_host_keys": host_keys,
        "deployment": str(deployment.pk) if deployment else None,
        "resource": deployment.external_node_id if deployment else None,
        "imported_key": _configured_file_identity("VIRTUALMIN_IMPORTED_SSH_PRIVATE_KEY_PATH")
        if not deployment
        else None,
        "configured_trust": _configured_file_identity("PRAHO_SSH_KNOWN_HOSTS_PATH") if not host_keys else None,
    }
    # Retain the exact base serialization so unchanged hosts keep their existing attestations.
    profile = selected_profile(server)
    if profile != POLICY_VERSION:
        inputs.update(
            security_policy_version=profile,
            security_configuration_digest=server.security_configuration_digest,
        )
    if has_crowdsec(profile):
        inputs.update(
            crowdsec_public_key=_configured_file_identity("PRAHO_CROWDSEC_SSH_PUBLIC_KEY_PATH"),
            crowdsec_artifact_lock=crowdsec_policy.EXPECTED_ARTIFACT_LOCK_SHA256,
            crowdsec_helper=crowdsec_policy.EXPECTED_HELPER_SHA256,
        )
    if has_customer_sftp(profile):
        # Bound only for v4, so every other profile keeps its exact serialization (ADR-0073).
        from .sftp_keys import platform_egress_cidrs  # noqa: PLC0415 -- light module

        inputs.update(
            sftp_allow_public_key=_configured_file_identity("PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH"),
            platform_egress=platform_egress_cidrs(),
        )
    return _digest(inputs)


def _selectable(profile: str) -> bool:
    """A lab qualification exists only under lab settings, so its proof never admits production work."""
    return profile in PROFILES and (not is_lab_profile(profile) or lab_qualification_enabled())


def selected_profile(server: VirtualminServer) -> str:
    profile = server.security_policy_version
    if not _selectable(profile):
        raise ValidationError(_("The selected node security policy is unsupported."))
    if (not has_crowdsec(profile) and server.security_configuration_digest) or (
        has_crowdsec(profile) and not re.fullmatch(r"[0-9a-f]{64}", server.security_configuration_digest)
    ):
        raise ValidationError(_("The selected node security policy lacks its intended configuration digest."))
    return profile


@transaction.atomic
def select_security_profile(
    server: VirtualminServer,
    profile: str,
    actor: User,
    *,
    configuration_digest: str = "",
) -> None:
    """Explicit adoption is durable, audited and withdraws older destination authority."""
    if not actor.is_active or not (actor.is_superuser or actor.staff_role == "admin"):
        raise PermissionDenied(_("An active administrator must select the node security policy."))
    locked = VirtualminServer.objects.select_for_update().get(pk=server.pk)
    current = selected_profile(locked)
    if not _selectable(profile):
        raise ValidationError(_("The selected node security policy is unsupported."))
    if has_customer_sftp(current) and not has_customer_sftp(profile):
        raise ValidationError(_("Customer SFTP cannot automatically restore an earlier security policy."))
    if has_customer_sftp(profile) and getattr(locked, "node_deployment", None) is None:
        # The SFTP allowlist reaches a node only through a managed deployment's pinned transport (ADR-0073).
        raise ValidationError(_("Customer SFTP needs a managed node deployment; an imported node cannot select it."))
    if has_crowdsec(current) and not has_crowdsec(profile):
        raise ValidationError(_("CrowdSec adoption cannot automatically restore an earlier security policy."))
    if has_tenant_baseline(current) and not has_tenant_baseline(profile):
        raise ValidationError(
            _("The tenant isolation baseline cannot automatically restore an earlier security policy.")
        )
    if has_crowdsec(profile) and not re.fullmatch(r"[0-9a-f]{64}", configuration_digest):
        raise ValidationError(_("CrowdSec adoption requires the complete intended configuration digest."))
    if not has_crowdsec(profile) and configuration_digest:
        raise ValidationError(_("A policy without CrowdSec cannot contain a CrowdSec configuration digest."))
    if locked.security_operation:
        raise ValidationError(_("Resolve the current hardening attempt before changing the security policy."))
    if current == profile and locked.security_configuration_digest == configuration_digest:
        return
    previous = {
        "security_policy_version": current,
        "security_configuration_digest": locked.security_configuration_digest,
    }
    locked.security_policy_version = profile
    locked.security_configuration_digest = configuration_digest
    locked.security_state = "unreviewed"
    locked.current_security_review = None
    locked.verified_security_review = None
    locked.save(
        update_fields=[
            "security_policy_version",
            "security_configuration_digest",
            "security_state",
            "current_security_review",
            "verified_security_review",
            "updated_at",
        ]
    )
    from apps.audit.services import AuditService  # noqa: PLC0415 -- audit app boundary

    AuditService.log_simple_event(
        "configuration_changed",
        user=actor,
        content_object=locked,
        description="Selected explicit node security qualification policy",
        old_values=previous,
        new_values={
            "security_policy_version": profile,
            "security_configuration_digest": configuration_digest,
        },
        metadata={"source_app": "provisioning"},
    )


def _evidence_digest(evidence: dict[str, object], *, policy_version: str = POLICY_VERSION) -> str:
    """Accept only bounded technical sections, never arbitrary API envelopes/secrets."""
    try:
        encoded = json.dumps(evidence, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ValidationError(_("Inspection must contain JSON technical evidence.")) from error
    if len(encoded.encode()) > MAX_EVIDENCE_BYTES or set(evidence) != _SECTIONS or evidence.get("schema") != 1:
        raise ValidationError(_("Inspection is incomplete, unsupported or too large."))
    if not isinstance(evidence["identity"], str) or len(evidence["identity"]) != IDENTITY_LENGTH:
        raise ValidationError(_("Inspection connection identity is missing."))
    versions = evidence["versions"]
    if not isinstance(versions, dict) or set(versions) != {"webmin", "virtualmin"}:
        raise ValidationError(_("Native software versions are required."))
    if any(not isinstance(value, str) or not value or len(value) > MAX_VERSION_LENGTH for value in versions.values()):
        raise ValidationError(_("Native software versions are invalid."))
    for section in ("listeners", "services", "firewall", "proposed_changes"):
        values = evidence[section]
        if (
            not isinstance(values, list)
            or len(values) > MAX_SECTION_ITEMS
            or any(not isinstance(value, str) or len(value) > MAX_DESCRIPTION_LENGTH for value in values)
        ):
            raise ValidationError(_("Inspection sections must contain bounded technical descriptions."))
    principals = evidence["principals"]
    if (
        not isinstance(principals, list)
        or len(principals) > MAX_SECTION_ITEMS
        or any(
            not isinstance(principal, dict)
            or set(principal) != {"name", "access"}
            or any(not isinstance(value, str) or len(value) > MAX_DESCRIPTION_LENGTH for value in principal.values())
            for principal in principals
        )
    ):
        raise ValidationError(_("Inspection must list principal names and access without credentials."))
    if policy_version not in PROFILES:
        raise ValidationError(_("The selected node security policy is unsupported."))
    return _digest({"policy": policy_version, "evidence": evidence})


@transaction.atomic
def record_inspection(
    server: VirtualminServer, evidence: dict[str, object], attribution: dict[str, object] | None = None
) -> NodeSecurityReview:
    """Supersede the prior preview while preserving node health and services.

    The /etc attribution (#777) is stored beside the evidence and never enters its digest.
    """
    locked = VirtualminServer.objects.select_for_update().get(pk=server.pk)
    profile = selected_profile(locked)
    digest = _evidence_digest(evidence, policy_version=profile)
    if locked.security_operation:
        raise ValidationError(
            _("A hardening attempt is unresolved; reconcile its outcome before replacing the review.")
        )
    identity = connection_identity(locked)
    if evidence["identity"] != identity:
        raise ValidationError(_("Node connection changed; inspect it again."))
    review = NodeSecurityReview.objects.create(
        server=locked,
        server_uuid=locked.pk,
        policy_version=profile,
        identity=identity,
        digest=digest,
        evidence=evidence,
        etc_attribution=attribution or {},
        etc_clean_head=clean_head(attribution or {}, lambda: policy_clean(locked, evidence, profile)),
    )
    locked.current_security_review = review
    locked.security_state = "unreviewed"
    locked.save(update_fields=["current_security_review", "security_state", "updated_at"])
    return review


@transaction.atomic
def acknowledge_source(
    review: NodeSecurityReview, current_evidence: dict[str, object], actor: User, reason: str
) -> NodeSecurityDecision:
    """Keep existing services; never equate operator acknowledgment with hardening."""
    if not actor.is_active or not can_deploy_nodes(actor):
        raise PermissionDenied(_("Deployment permission is required to accept node security changes."))
    if not reason.strip() or len(reason) > MAX_REASON_LENGTH:
        raise ValidationError(_("Explain responsibility for the retained services (up to 2000 characters)."))
    stored = NodeSecurityReview.objects.get(pk=review.pk)
    if stored.server_id is None:
        raise ValidationError(_("The inspected node has been removed."))
    locked = VirtualminServer.objects.select_for_update().get(pk=stored.server_id)
    validate_decision(locked, stored, current_evidence)
    decision = NodeSecurityDecision.objects.create(
        review=stored, actor=actor, action="acknowledge_source", reason=reason.strip()
    )
    locked.security_state = "acknowledged_source_only"
    locked.save(update_fields=["security_state", "updated_at"])
    return decision


def validate_decision(
    locked: VirtualminServer, stored: NodeSecurityReview, current_evidence: dict[str, object]
) -> None:
    """Caller holds the server row lock; both operator decisions share the same freshness fence."""
    age = (timezone.now() - stored.created_at).total_seconds()
    if (
        locked.security_operation
        or locked.current_security_review_id != stored.pk
        or stored.policy_version != selected_profile(locked)
        or stored.identity != connection_identity(locked)
        or _evidence_digest(current_evidence, policy_version=stored.policy_version) != stored.digest
        or age < 0
        or age > MAX_PREVIEW_AGE_SECONDS
        or NodeSecurityDecision.objects.filter(review=stored).exists()
    ):
        raise ValidationError(_("The preview changed, expired or was already decided; inspect the node again."))
