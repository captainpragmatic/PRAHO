"""Destination nodes for tests: verified the way production verifies them (ADR-0078).

A test that needs a destination attests the server with its real connection identity and evidence digest; there is
no rollout flag that admits an unverified node.
"""

from apps.provisioning.attestation_fixtures import attest_verified_destination, verified_destination_server

__all__ = ["attest_verified_destination", "verified_destination_server"]
