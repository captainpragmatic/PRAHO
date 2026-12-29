"""Node security profile strings live in one place per runtime (ADR-0078, ADR-0073).

Platform reads `apps/provisioning/node_security_profiles.py`, the playbooks read
`playbooks/vars/node_security_profiles.yml`, and the node inspector carries its own copy. A
profile string written anywhere else is how `virtualmin_harden.yml` once purged fail2ban from a
CrowdSec node whose profile its literal list did not name, so these tests refuse one.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import yaml
from django.test import SimpleTestCase

from apps.provisioning import node_security_profiles as profiles

PLATFORM = Path(__file__).resolve().parents[2]
REPO = PLATFORM.parents[1]
PLAYBOOKS = PLATFORM / "infrastructure/ansible/playbooks"
ROLES = REPO / "deploy/ansible/roles"
SHARED = PLAYBOOKS / "vars/node_security_profiles.yml"
INSPECTOR = PLAYBOOKS / "files/praho-node-security-inspect.py"
LITERAL = re.compile(r"virtualmin-web-only-v[0-9]")
# The one owner per runtime, plus the model's stored default (a migration-frozen field default).
OWNERS = {
    PLATFORM / "apps/provisioning/node_security_profiles.py",
    SHARED,
    INSPECTOR,
    PLATFORM / "apps/provisioning/virtualmin_models.py",
}


# A frozen marker file whose content names the first hardening policy; nothing branches on it.
MARKER_LINES = {"POLICY=virtualmin-web-only-v1"}


def _inspector() -> ModuleType:
    spec = importlib.util.spec_from_file_location("praho_node_security_inspect_literals", INSPECTOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProfileLiteralTests(SimpleTestCase):
    def test_no_profile_string_outside_its_owners(self) -> None:
        roots = [PLAYBOOKS, ROLES, PLATFORM / "apps", REPO / "deploy/ansible/playbooks"]
        offenders = []
        for root in roots:
            for path in root.rglob("*"):
                if not path.is_file() or path.suffix not in {".py", ".yml", ".yaml", ".j2", ".sh", ".pl"}:
                    continue
                if path in OWNERS or "/migrations/" in str(path):
                    continue
                text = path.read_text(errors="replace")
                offenders += [
                    f"{path.relative_to(REPO)}:{number}"
                    for number, line in enumerate(text.splitlines(), start=1)
                    if LITERAL.search(line) and line.strip() not in MARKER_LINES
                ]
        self.assertEqual(offenders, [], "Branch on a capability list or a profile constant, never on a literal")

    def test_the_playbook_copy_equals_the_platform_capabilities(self) -> None:
        shared = yaml.safe_load(SHARED.read_text())
        self.assertEqual(shared["praho_profile_base"], profiles.BASE_PROFILE)
        self.assertEqual(shared["praho_profile_tenant"], profiles.TENANT_PROFILE)
        for key, capability in (
            ("praho_profiles_crowdsec", profiles.has_crowdsec),
            ("praho_profiles_tenant", profiles.has_tenant_baseline),
            ("praho_profiles_customer_sftp", profiles.has_customer_sftp),
            ("praho_profiles_lab", profiles.is_lab_profile),
        ):
            with self.subTest(key=key):
                self.assertEqual(set(shared[key]), {profile for profile in profiles.PROFILES if capability(profile)})
                self.assertEqual(len(shared[key]), len(set(shared[key])))

    def test_the_inspector_copy_equals_the_platform_capabilities(self) -> None:
        node = _inspector()
        self.assertEqual(node.PROFILES, profiles.PROFILES)
        self.assertEqual(node.CROWDSEC_PROFILES, profiles._CROWDSEC_PROFILES)
        self.assertEqual(node.TENANT_PROFILES, profiles._TENANT_PROFILES)
        self.assertEqual(node.SFTP_PROFILES, profiles._SFTP_PROFILES)

    def test_the_crowdsec_purge_keeps_fail2ban_on_every_crowdsec_profile(self) -> None:
        tasks = yaml.safe_load((PLAYBOOKS / "virtualmin_harden.yml").read_text())[0]["tasks"]
        (purge,) = [task for task in tasks if task.get("name") == "Purge unused authentication and file transfer packages"]
        pattern = purge["vars"]["praho_unused_auth_pattern"]
        self.assertIn("in praho_profiles_crowdsec", pattern)
        self.assertIn(profiles.SFTP_CROWDSEC_PROFILE, yaml.safe_load(SHARED.read_text())["praho_profiles_crowdsec"])
