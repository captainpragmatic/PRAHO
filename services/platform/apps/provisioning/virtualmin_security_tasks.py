"""Read again at decision time; a displayed preview is never execution authority."""

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import cast

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.utils.translation import gettext as _

from apps.infrastructure.ansible_service import AnsibleService, node_admin_allowed_cidrs
from apps.infrastructure.permissions import can_deploy_nodes

from .crowdsec_policy import EXPECTED_ARTIFACT_LOCK_SHA256, EXPECTED_HELPER_SHA256
from .sftp_keys import sftp_proposals
from .virtualmin_models import VirtualminServer
from .virtualmin_security import (
    MAX_EVIDENCE_BYTES,
    acknowledge_source,
    connection_identity,
    record_inspection,
    selected_profile,
)
from .virtualmin_security_apply import apply_hardening, dedicated_username
from .virtualmin_security_attribution import SHA, clean_boundary, parse_attribution
from .virtualmin_security_execution import (
    claim_hardening,
    complete_hardening,
    operator_key_fingerprints,
    park_hardening,
)
from .virtualmin_security_models import NodeSecurityExecution, NodeSecurityReview
from .virtualmin_security_policy import selected_network_preparation

INSPECTION_TIMEOUT_SECONDS = 120
# The two explainer tasks' own budgets (10 + 15 seconds) and some slack, added only when attribution is asked for, so
# it never spends the inspection's time.
ATTRIBUTION_TIMEOUT_SECONDS = 30
# The queue timeout of a review task that runs one inspection (Inspect, Acknowledge, Verify): the play's budget with
# attribution, and a minute for the SSH wait (up to 10 seconds) and the work around the play.
REVIEW_TASK_TIMEOUT_SECONDS = INSPECTION_TIMEOUT_SECONDS + ATTRIBUTION_TIMEOUT_SECONDS + 60
TENANT_POLICY_PROGRAM = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-tenant-policy.pl"


def tenant_policy_sha256() -> str:
    """The reviewed tenant checker this Platform ships; the inspector runs only that program."""
    return hashlib.sha256(TENANT_POLICY_PROGRAM.read_bytes()).hexdigest()


def attribution_request(server: VirtualminServer) -> dict[str, object] | None:
    """The play variables asking a managed node for its /etc drift attribution (#777); None for an imported node.

    A PRAHO-installed node keeps /etc history with PRAHO's commits (ADR-0077). An imported node's history, if any, is
    the operator's own.
    """
    if getattr(server, "node_deployment", None) is None:
        return None
    since = clean_boundary(server)
    # The boundary reaches the node's command line: only a full commit id goes there.
    return {"security_attribution": True, "security_attribution_since": since if SHA.fullmatch(since) else ""}


def collect_inspection(server: VirtualminServer, *, attribution: dict[str, object] | None = None) -> dict[str, object]:
    """Inspect the node again. Given a dictionary, a managed node also reports its /etc drift attribution into it."""
    identity = connection_identity(server)
    variables: dict[str, object] = {
        "security_identity": identity,
        "security_policy_version": selected_profile(server),
        "security_crowdsec_helper_sha256": EXPECTED_HELPER_SHA256,
        "security_crowdsec_lock_sha256": EXPECTED_ARTIFACT_LOCK_SHA256,
        "security_tenant_policy_sha256": tenant_policy_sha256(),
    }
    request = attribution_request(server) if attribution is not None else None
    if request is not None:
        variables.update(request)
    result = AnsibleService().run_server_playbook(
        server,
        "virtualmin_security_read.yml",
        variables,
        timeout_seconds=INSPECTION_TIMEOUT_SECONDS + (ATTRIBUTION_TIMEOUT_SECONDS if request is not None else 0),
    )
    if result.is_err() or not result.unwrap().success:
        raise ValidationError(
            _("Security inspection failed. Check enrolled SSH access and installed inspection tools.")
        )
    matches = re.findall(r"PRAHO_SECURITY_INSPECTION=([A-Za-z0-9+/=]+)", result.unwrap().stdout)
    if len(matches) != 1 or len(matches[0]) > MAX_EVIDENCE_BYTES * 2:
        raise ValidationError(_("Node returned an incomplete or oversized inspection."))
    try:
        evidence = json.loads(base64.b64decode(matches[0], validate=True))
    except (ValueError, UnicodeError) as error:
        raise ValidationError(_("Node returned an invalid inspection.")) from error
    if not isinstance(evidence, dict) or evidence.get("identity") != identity:
        raise ValidationError(_("Inspection does not match the requested node identity."))
    if request is not None and attribution is not None:
        # A missing or malformed marker loses only the attribution, never the inspection.
        attribution.update(parse_attribution(result.unwrap().stdout))
    proposals = evidence.get("proposed_changes")
    if not isinstance(proposals, list) or any(not isinstance(item, str) for item in proposals):
        raise ValidationError(_("Inspection lacks proposed changes."))
    proposals.append("Administrative networks: " + ", ".join(sorted(node_admin_allowed_cidrs())))
    proposals.append("Dedicated API login after conversion: " + dedicated_username(server))
    proposals.append(
        "Rotate the dedicated API password; preserve the separate root rescue login for local operator access."
    )
    proposals.extend(
        selected_network_preparation(
            evidence, selected_profile(server), server.security_configuration_digest, node_admin_allowed_cidrs()
        )
    )
    try:
        operator_keys = AnsibleService.operator_public_keys()
    except (OSError, ValueError):
        proposals.append("Operator SSH key bundle is unavailable; prepare it before applying conversion.")
    else:
        proposals.extend(operator_key_fingerprints(operator_keys))
    proposals.extend(sftp_proposals(server))
    server.refresh_from_db()
    if connection_identity(server) != identity:
        raise ValidationError(_("Node connection changed during inspection. Inspect it again."))
    return cast("dict[str, object]", evidence)


def review_node_security(
    server_id: str, actor_id: str, action: str, review_id: str = "", reason: str = ""
) -> dict[str, str]:
    from apps.users.models import User  # noqa: PLC0415 -- cross-app model boundary (ADR-0007)

    actor = User.objects.get(pk=actor_id)
    if not actor.is_active or not actor.is_staff_user:
        raise PermissionDenied(_("Staff access is required."))
    if action not in {"inspect", "acknowledge", "apply", "verify"}:
        raise ValidationError(_("Invalid security action."))
    if action != "inspect" and not can_deploy_nodes(actor):
        raise PermissionDenied(_("Deployment permission is required."))
    server = VirtualminServer.objects.get(pk=server_id)
    execution = None
    attribution: dict[str, object] = {}
    try:
        # Only an inspection records /etc drift attribution; decisions re-read the node as before.
        current = collect_inspection(server, attribution=attribution if action == "inspect" else None)
        if action == "verify":
            if server.security_operation is None:
                raise ValidationError(_("There is no held hardening attempt to reconcile."))
            held = NodeSecurityExecution.objects.filter(
                pk=server.security_operation, server=server, status="needs_review"
            ).first()
            if held is None:
                raise ValidationError(_("Only a stopped attempt awaiting review can be reconciled here."))
            verified = complete_hardening(held.pk, current, actor=actor, reason=reason)
            return {"outcome": "verified_web", "review_id": str(verified.pk)}
        if action == "inspect":
            review = record_inspection(server, current, attribution)
            return {"outcome": "inspected", "review_id": str(review.pk)}
        review = NodeSecurityReview.objects.get(pk=review_id, server=server)
        if action == "apply":
            execution = claim_hardening(review, current, actor, reason)
            verified = apply_hardening(execution)
            return {"outcome": "verified_web", "review_id": str(verified.pk)}
        acknowledge_source(review, current, actor, reason)
        return {"outcome": "acknowledged_source_only", "review_id": str(review.pk)}
    except ValidationError as error:
        return {"outcome": "needs_review", "message": "; ".join(error.messages)}
    finally:
        if execution is not None:
            execution.refresh_from_db()
            if execution.status == "running":
                park_hardening(execution.pk)
