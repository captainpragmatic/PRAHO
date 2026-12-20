"""Fixture data only: a verified web review bound to a server's real identity and evidence digest (ADR-0078).

Destination authority comes only from a verified review whose identity and digest match the server as it is now.
Fixtures that need a destination build that review here, through the same identity and digest functions
destination_refusal checks, instead of a shortcut that production could also take. Callers: the E2E seed (an E2E
database only) and tests. Product code never calls this; a node earns its review by inspection.
"""

from __future__ import annotations

from typing import Any

from .virtualmin_models import VirtualminServer
from .virtualmin_security import _evidence_digest, connection_identity, selected_profile
from .virtualmin_security_models import NodeSecurityReview


def attest_verified_destination(server: VirtualminServer, evidence: dict[str, Any] | None = None) -> NodeSecurityReview:
    """Record a verified review for the server's current selection, credentials and transport.

    Call it after the fixture's last change to the hostname, credentials or TLS pin: those change the identity, and
    a review taken before them no longer admits the server, exactly as in production.
    """
    profile = selected_profile(server)
    identity = connection_identity(server)
    # The bounded technical shape every review has; a fixture records no observed node state of its own.
    shape: dict[str, Any] = {
        "schema": 1,
        "versions": {"webmin": "fixture", "virtualmin": "fixture"},
        "listeners": [],
        "principals": [],
        "services": [],
        "firewall": [],
        "proposed_changes": [],
    }
    bound = {**shape, **(evidence or {}), "identity": identity}
    review = NodeSecurityReview.objects.create(
        server=server,
        server_uuid=server.pk,
        policy_version=profile,
        identity=identity,
        digest=_evidence_digest(bound, policy_version=profile),
        evidence=bound,
    )
    VirtualminServer.objects.filter(
        pk=server.pk
    ).update(  # fsm-bypass: CharField security state, as an approval records it
        security_state="verified_web", verified_security_review=review, current_security_review=review
    )
    server.security_state = "verified_web"
    server.verified_security_review = review
    server.current_security_review = review
    return review


def verified_destination_server(**fields: Any) -> VirtualminServer:
    """A server created with these fields and attested as it stands."""
    server = VirtualminServer.objects.create(**fields)
    attest_verified_destination(server)
    return server
