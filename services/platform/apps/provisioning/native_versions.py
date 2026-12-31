"""The reviewed native Webmin/Virtualmin pairs, shared by every node and component gate.

``CURRENT_NATIVE_VERSION`` is what new installs, the lab image, new nodes and new component previews need.
``NODE_POLICY_NATIVE_VERSIONS`` adds the earlier Webmin versions a node may still run: such a node stays verifiable
and re-hardenable until an operator upgrades it. 2.680 stays accepted beside 2.690, which was the current version for
only a few days. ``COMPONENT_NATIVE_VERSIONS`` also keeps older reviewed versions so component contracts approved under
them can finish or compensate. The harden playbook carries the node policy list and the node-side component inspector
the component list; a test keeps them equal.
"""

from __future__ import annotations

from collections.abc import Mapping

CURRENT_NATIVE_VERSION = ("2.691", "8.3.0")
NODE_POLICY_NATIVE_VERSIONS = frozenset({CURRENT_NATIVE_VERSION, ("2.690", "8.3.0"), ("2.680", "8.3.0")})
COMPONENT_NATIVE_VERSIONS = NODE_POLICY_NATIVE_VERSIONS | {("2.670", "8.3.0")}


def native_versions_qualified(versions: object) -> bool:
    """Whether node evidence reports exactly one pair node policy accepts; anything malformed is refused."""
    if not isinstance(versions, Mapping) or set(versions) != {"webmin", "virtualmin"}:
        return False
    webmin, virtualmin = versions["webmin"], versions["virtualmin"]
    return (
        isinstance(webmin, str) and isinstance(virtualmin, str) and (webmin, virtualmin) in NODE_POLICY_NATIVE_VERSIONS
    )
