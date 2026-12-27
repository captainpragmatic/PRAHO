"""Every gate qualifies the same native Webmin/Virtualmin pair (a requalification bumps them together)."""

import importlib.util
import re
from pathlib import Path

import yaml
from django.conf import settings
from django.test import SimpleTestCase

from apps.provisioning import component_migration_manifest

PLATFORM = Path(settings.BASE_DIR)
PLAYBOOKS = PLATFORM / "infrastructure/ansible/playbooks"
REPOSITORY = PLATFORM.parents[1]
QUALIFIED = {"webmin": "2.690", "virtualmin": "8.3.0"}


class NativeVersionGateTests(SimpleTestCase):
    def test_every_gate_names_the_qualified_pair(self):
        harden = yaml.safe_load((PLAYBOOKS / "virtualmin_harden.yml").read_text())[0]["tasks"]
        (gate,) = [
            task for task in harden if task.get("name") == "Require qualified native callbacks before conversion"
        ]
        conditions = " ".join(gate["ansible.builtin.assert"]["that"])
        self.assertIn(f"trim == '{QUALIFIED['webmin']}'", conditions)
        self.assertIn("version=8\\\\.3\\\\.0", conditions)

        for module in ("virtualmin_security_policy.py", "virtualmin_security_execution.py"):
            with self.subTest(module=module):
                source = (PLATFORM / "apps/provisioning" / module).read_text()
                self.assertEqual(
                    re.findall(r'\{"webmin": "([0-9.]+)", "virtualmin": "([0-9.]+)"\}', source),
                    [(QUALIFIED["webmin"], QUALIFIED["virtualmin"])],
                )

        self.assertEqual(component_migration_manifest.QUALIFIED_NATIVE_VERSION, (QUALIFIED["webmin"], "8.3.0"))
        spec = importlib.util.spec_from_file_location(
            "gate_component_inspect", PLAYBOOKS / "files/praho-component-inspect.py"
        )
        assert spec and spec.loader
        inspect = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inspect)
        self.assertEqual(inspect.QUALIFIED_VERSIONS[0], QUALIFIED)

        install = yaml.safe_load((PLAYBOOKS / "virtualmin.yml").read_text())[0]["vars"]
        self.assertEqual((install["webmin_version"], install["virtualmin_version"]), (QUALIFIED["webmin"], "8.3.0"))
        dockerfile = (REPOSITORY / "deploy/virtualmin-lab/virtualmin/Dockerfile").read_text()
        self.assertIn(f"ARG WEBMIN_VERSION={QUALIFIED['webmin']}\n", dockerfile)
        self.assertIn(f"ARG VIRTUAL_SERVER_VERSION={QUALIFIED['virtualmin']}-1-gpl\n", dockerfile)

    def test_contracts_approved_under_earlier_reviewed_versions_may_still_finish(self):
        approved = component_migration_manifest.APPROVED_NATIVE_VERSIONS
        self.assertTrue({("2.690", "8.3.0"), ("2.680", "8.3.0"), ("2.670", "8.3.0")} <= approved)
