"""One source of truth for the reviewed native Webmin/Virtualmin pairs, and every gate following it.

New nodes and new component previews need the current pair (the repository serves only that Webmin). A node already
on an earlier reviewed pair stays verifiable and re-hardenable until an operator upgrades it.
"""

import ast
import base64
import importlib.util
import re
from pathlib import Path
from typing import Any, cast

import yaml
from django.conf import settings
from django.test import SimpleTestCase
from jinja2 import Environment

from apps.provisioning import component_migration_manifest, native_versions

PLATFORM = Path(settings.BASE_DIR)
PLAYBOOKS = PLATFORM / "infrastructure/ansible/playbooks"
REPOSITORY = PLATFORM.parents[1]
CURRENT = ("2.691", "8.3.0")
# Node policy accepts the current pair and the two before it; component contracts approved under 2.670 may still finish.
NODE_POLICY = frozenset({("2.691", "8.3.0"), ("2.690", "8.3.0"), ("2.680", "8.3.0")})
REVIEWED = NODE_POLICY | {("2.670", "8.3.0")}


def _harden_gate(task_name: str = "Require qualified native callbacks before conversion") -> dict[str, Any]:
    harden = yaml.safe_load((PLAYBOOKS / "virtualmin_harden.yml").read_text())[0]["tasks"]
    (gate,) = [task for task in harden if task.get("name") == task_name]
    return cast("dict[str, Any]", gate)


def _harden_gate_passes(webmin: str, virtualmin: str, *, generated: bool = False) -> bool:
    """Evaluate the harden play's version assert as Ansible would, on a node reporting these versions."""
    gate = _harden_gate()
    environment = Environment()  # noqa: S701 -- evaluates the repository's own assert, renders no HTML
    environment.filters["b64decode"] = lambda value: base64.b64decode(value).decode()
    environment.filters["regex_search"] = lambda value, pattern: (re.search(pattern, value) or [None])[0]
    environment.filters["bool"] = bool
    facts: dict[str, object] = {
        "praho_generated_node": generated,
        "policy_webmin_version": {"content": base64.b64encode(f"{webmin}\n".encode()).decode()},
        "policy_virtualmin_version": {
            "content": base64.b64encode(f"desc=Virtualmin\nversion={virtualmin}\n".encode()).decode()
        },
    }
    return all(
        environment.compile_expression(condition)(**facts) for condition in gate["ansible.builtin.assert"]["that"]
    )


class NativeVersionSourceTests(SimpleTestCase):
    def test_the_current_pair_and_the_two_sets(self):
        self.assertEqual(native_versions.CURRENT_NATIVE_VERSION, CURRENT)
        self.assertEqual(native_versions.NODE_POLICY_NATIVE_VERSIONS, NODE_POLICY)
        self.assertEqual(native_versions.COMPONENT_NATIVE_VERSIONS, REVIEWED)
        self.assertTrue(
            {CURRENT} < native_versions.NODE_POLICY_NATIVE_VERSIONS < native_versions.COMPONENT_NATIVE_VERSIONS
        )
        for webmin, virtualmin in NODE_POLICY:
            self.assertTrue(native_versions.native_versions_qualified({"webmin": webmin, "virtualmin": virtualmin}))
        for versions in (
            {"webmin": "2.670", "virtualmin": "8.3.0"},
            {"webmin": "2.700", "virtualmin": "8.3.0"},
            {"webmin": "2.680", "virtualmin": "8.4.0"},
            {},
        ):
            self.assertFalse(native_versions.native_versions_qualified(versions))

    def test_component_previews_need_the_current_pair_and_approvals_finish_on_any_reviewed_one(self):
        self.assertEqual(component_migration_manifest.QUALIFIED_NATIVE_VERSION, CURRENT)
        self.assertEqual(component_migration_manifest.APPROVED_NATIVE_VERSIONS, REVIEWED)


class NativeVersionGateTests(SimpleTestCase):
    def test_the_harden_play_admits_the_node_policy_pairs_and_nothing_else(self):
        for webmin, virtualmin in NODE_POLICY:
            with self.subTest(webmin=webmin):
                self.assertTrue(_harden_gate_passes(webmin, virtualmin))
        for webmin, virtualmin in (
            ("2.700", "8.3.0"),
            ("2.692", "8.3.0"),
            ("2.670", "8.3.0"),
            ("2.660", "8.3.0"),
            ("2.691", "8.4.0"),
            ("2.6910", "8.3.0"),
            ("2.691", "8x3x0"),
            ("2.691", "8.3.01"),
        ):
            with self.subTest(webmin=webmin, virtualmin=virtualmin):
                self.assertFalse(_harden_gate_passes(webmin, virtualmin))

    def test_a_generated_node_must_be_on_the_current_pair(self):
        # A retried deployment may find an earlier panel already installed; it must not activate on it.
        self.assertTrue(_harden_gate_passes(*CURRENT, generated=True))
        for webmin, virtualmin in REVIEWED - {CURRENT}:  # 2.670 included: refused for any node
            with self.subTest(webmin=webmin):
                self.assertFalse(_harden_gate_passes(webmin, virtualmin, generated=True))

    def test_the_harden_play_lists_exactly_the_reviewed_webmin_versions(self):
        conditions = " ".join(_harden_gate()["ansible.builtin.assert"]["that"])
        (listed,) = re.findall(r"trim in (\[[^\]]*\])", conditions)
        self.assertEqual(set(ast.literal_eval(listed)), {webmin for webmin, _virtualmin in NODE_POLICY})
        self.assertEqual({virtualmin for _webmin, virtualmin in REVIEWED}, {"8.3.0"})

    def test_the_node_side_inspector_lists_the_same_reviewed_pairs(self):
        spec = importlib.util.spec_from_file_location(
            "gate_component_inspect", PLAYBOOKS / "files/praho-component-inspect.py"
        )
        assert spec and spec.loader
        inspect = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inspect)
        self.assertEqual(inspect.QUALIFIED_VERSIONS[0], {"webmin": CURRENT[0], "virtualmin": CURRENT[1]})
        self.assertEqual({(entry["webmin"], entry["virtualmin"]) for entry in inspect.QUALIFIED_VERSIONS}, REVIEWED)

    def test_new_installs_and_the_lab_image_pin_the_current_pair(self):
        install = yaml.safe_load((PLAYBOOKS / "virtualmin.yml").read_text())[0]["vars"]
        self.assertEqual((install["webmin_version"], install["virtualmin_version"]), CURRENT)
        dockerfile = (REPOSITORY / "deploy/virtualmin-lab/virtualmin/Dockerfile").read_text()
        self.assertIn(f"ARG WEBMIN_VERSION={CURRENT[0]}\n", dockerfile)
        self.assertIn(f"ARG VIRTUAL_SERVER_VERSION={CURRENT[1]}-1-gpl\n", dockerfile)

    def test_no_gate_hardcodes_its_own_version(self):
        for module in ("virtualmin_security_policy.py", "virtualmin_security_execution.py"):
            with self.subTest(module=module):
                source = (PLATFORM / "apps/provisioning" / module).read_text()
                self.assertNotRegex(source, r'"webmin": "[0-9.]+"')
                self.assertIn("native_versions_qualified(", source)
