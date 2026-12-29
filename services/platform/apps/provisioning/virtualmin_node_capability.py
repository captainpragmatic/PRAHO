"""Destination capability, independent of capacity/health and source operations."""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils.translation import gettext as _

from .node_security_profiles import has_customer_sftp, has_tenant_baseline
from .virtualmin_models import VirtualminServer
from .virtualmin_security import _evidence_digest, connection_identity, selected_profile
from .virtualmin_security_models import NodeSecurityReview
from .virtualmin_security_policy import verify_evidence


def destination_refusal(server: VirtualminServer) -> str | None:
    """Re-read the persisted capability at admission and worker dispatch; never run node commands."""
    return _judged_destination(_fresh(server))


def _fresh(server: VirtualminServer) -> VirtualminServer:
    return VirtualminServer.objects.select_related("verified_security_review").get(pk=server.pk)


def _judged_destination(current: VirtualminServer) -> str | None:
    try:
        profile = selected_profile(current)
    except ValidationError:
        return _("The selected node security policy is unsupported or incomplete; inspect it again.")
    if current.security_operation:
        return _("Resolve the node's hardening attempt before destination work.")
    if current.security_state == "acknowledged_source_only":
        return _("This node is acknowledged as a migration source, not a web destination.")
    if current.security_state == "verified_web":
        proof = current.verified_security_review
        valid = False
        if proof is not None and proof.server_id == current.pk and proof.policy_version == profile:
            try:
                if proof.identity == connection_identity(current) and proof.digest == _evidence_digest(
                    proof.evidence,
                    policy_version=proof.policy_version,
                ):
                    valid = True
            except (ValidationError, ValueError):
                pass
        return (
            None
            if valid
            else _("Node verification no longer matches its policy, credential or transport; inspect it again.")
        )
    # Only a verified review confers destination authority (ADR-0078): no earlier rollout grant remains.
    return _("Inspect and verify this node's web-only policy before using it as a destination.")


def sftp_destination_refusal(source: VirtualminServer | None, target: VirtualminServer) -> str | None:
    """A move may not drop customer SFTP (#787, D10b): a source that has it needs a target that has it too.

    Ordinary migration, restore to another node and component moves call this; disaster recovery does not, by
    decision (getting the website back matters more than SFTP).
    """
    if source is None or source.pk == target.pk:
        return None
    current_source, current_target = _fresh(source), _fresh(target)
    if has_customer_sftp(current_source.security_policy_version) and not has_customer_sftp(
        current_target.security_policy_version
    ):
        return _("The account's node offers customer SFTP and this target does not; choose a node that does.")
    return None


def new_destination_refusal(server: VirtualminServer) -> str | None:
    """Destination authority for NEW work: a new account, a migration target or a restore (ADR-0078 section 6).

    A node still on a base profile keeps its selection and identity, so committed work bound to it (in-flight
    cutovers, bridges, recovery, notifications) carries on through destination_refusal. It takes no new work until it
    is moved to the tenant profile, hardened and inspected again. Only the profile is read; the identity is untouched.
    """
    # One read for both judgements: a proof for one profile and a selection of another never combine.
    current = _fresh(server)
    if has_customer_sftp(current.security_policy_version) and getattr(current, "node_deployment", None) is None:
        return _("Customer SFTP needs a managed node deployment; an imported node is not a destination for it.")
    if refusal := _judged_destination(current):
        return refusal
    if not has_tenant_baseline(selected_profile(current)):
        return _(
            "This node has no tenant isolation baseline: move it to the tenant profile, harden and inspect it before "
            "new accounts, migrations or restores."
        )
    return None


@transaction.atomic
def record_generated_policy(server: VirtualminServer, evidence: dict[str, object], cidrs: list[str]) -> None:
    """Called after real API authentication, before a generated node's activation CAS."""
    from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415 -- native transport boundary

    from .virtualmin_security_execution import operator_key_fingerprints  # noqa: PLC0415 -- avoids transport cycle

    fingerprints = [
        value.removeprefix("Approved operator SSH key: ")
        for value in operator_key_fingerprints(AnsibleService.operator_public_keys())
    ]
    profile = selected_profile(server)
    verify_evidence(
        evidence,
        server.api_username,
        cidrs,
        expected_operator_fingerprints=fingerprints,
        policy_version=profile,
        expected_configuration_digest=server.security_configuration_digest,
    )
    locked = VirtualminServer.objects.select_for_update().get(pk=server.pk)
    identity = connection_identity(locked)
    if (
        getattr(locked, "node_deployment", None) is None
        or locked.status != "disabled"
        or locked.security_operation
        or locked.security_state == "acknowledged_source_only"
        or evidence["identity"] != identity
    ):
        raise ValidationError(_("Generated node identity or lifecycle changed during policy verification."))
    proof = NodeSecurityReview.objects.create(
        server=locked,
        server_uuid=locked.pk,
        policy_version=profile,
        identity=identity,
        digest=_evidence_digest(evidence, policy_version=profile),
        evidence=evidence,
    )
    locked.current_security_review = proof
    locked.verified_security_review = proof
    locked.security_state = "verified_web"
    locked.save(update_fields=["current_security_review", "verified_security_review", "security_state", "updated_at"])
