"""Destination nodes for tests: verified the way production verifies them (ADR-0078).

A test that needs a destination attests the server with its real connection identity and evidence digest; there is
no rollout flag that admits an unverified node.

``tenant_node()`` stands in for a tenant-profile node's answer to the lifecycle verify call: it echoes the request
into a receipt in the node program's exact shape, converged unless told otherwise.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import _patch, patch

from apps.provisioning.attestation_fixtures import attest_verified_destination, verified_destination_server
from apps.provisioning.tenant_baseline_policy import TENANT_CONTROLS

__all__ = ["answer_tenant_verification", "attest_verified_destination", "tenant_node", "verified_destination_server"]


def tenant_node(**receipt: Any) -> _patch[Any]:
    """Patch the node's verify answer; keyword arguments override receipt fields (e.g. verified=False)."""

    def answer(_server: object, request: dict[str, str], **_options: object) -> dict[str, Any]:
        return {
            "schema": 2,
            "identity": request["identity"],
            "operation": request["operation"],
            "domain": request["domain"],
            "domain_id": "1001",
            "owner": "tenant",
            "uid": 1001,
            "gid": 2001,
            "home": "/home/tenant",
            "sites": ["1001"],
            "drift": [],
            "error": "",
            "verified": True,
            "node": dict.fromkeys(TENANT_CONTROLS, "pass"),
            **receipt,
        }

    return patch("apps.provisioning.hosting_node_transport.run_tenant_verification", side_effect=answer)


def answer_tenant_verification(case: Any, **receipt: Any) -> _patch[Any]:
    """Start ``tenant_node()`` for one test: a converged node answers every lifecycle verify call.

    For fixtures whose subject is not tenancy. The gate's own tests stop it (``.stop()``) and drive each answer.
    """
    patcher = tenant_node(**receipt)
    patcher.start()
    case.addCleanup(patcher.stop)
    return patcher
