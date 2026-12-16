"""#781 / ADR-0076: the in-host OS checks of the node playbooks, evaluated as Ansible would evaluate them."""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

import yaml
from ansible.plugins.filter.core import FilterModule
from ansible.plugins.test.core import TestModule
from django.test import SimpleTestCase
from jinja2 import StrictUndefined
from jinja2.nativetypes import NativeEnvironment

from tests.provisioning.test_virtualmin_transfer_playbooks import PLAYBOOKS, load, task_named, tasks

INSTALLER_EXCERPT = Path(__file__).parent / "fixtures" / "virtualmin_install_232a23d6_os_support.txt"
INSTALLER_CHECK = "Require the pinned installer to support Ubuntu 26.04"


def _environment() -> NativeEnvironment:
    # Native types, as Ansible keeps them: a task var holding a list stays a list.
    environment = NativeEnvironment(undefined=StrictUndefined)
    environment.filters.update(FilterModule().filters())
    environment.tests.update(TestModule().tests())
    return environment


def _render(template: str, variables: dict[str, Any]) -> Any:
    return _environment().from_string(template).render(**variables)


def evaluate_assert(task: dict[str, Any], facts: dict[str, Any]) -> tuple[bool, str]:
    """Whether every `that` holds, and the rendered fail_msg, with the task's own vars resolved first."""
    variables = dict(facts)
    for name, value in task.get("vars", {}).items():
        variables[name] = _render(value, variables) if isinstance(value, str) else value
    check = task["ansible.builtin.assert"]
    conditions = check["that"] if isinstance(check["that"], list) else [check["that"]]
    passed = all(_render("{{ (" + condition + ") }}", variables) is True for condition in conditions)
    return passed, str(_render(str(check["fail_msg"]), variables))


def _installer(text: str) -> dict[str, Any]:
    return {"qualified_installer": {"content": base64.b64encode(text.encode()).decode()}}


class VirtualminBaselineBackstopTests(SimpleTestCase):
    """virtualmin.yml keeps refusing a host that isn't Ubuntu 26.04 with PHP 8.5, whatever the Platform chose."""

    def setUp(self) -> None:
        self.task = task_named("virtualmin.yml", "Require the managed Ubuntu and PHP baseline")
        self.group_vars = yaml.safe_load((PLAYBOOKS.parent / "group_vars" / "all.yml").read_text())

    def _facts(self, version: str, php: str) -> dict[str, Any]:
        return {
            "ansible_distribution": "Ubuntu",
            "ansible_distribution_version": version,
            "php_default_version": php,
            "deployment_id": "42",
        }

    def test_accepts_only_ubuntu_26_04_with_php_8_5(self) -> None:
        self.assertEqual(evaluate_assert(self.task, self._facts("26.04", "8.5"))[0], True)
        for version, php in (("24.04", "8.5"), ("22.04", "8.5"), ("26.04", "8.3"), ("26.10", "8.5")):
            with self.subTest(version=version, php=php):
                passed, message = evaluate_assert(self.task, self._facts(version, php))
                self.assertFalse(passed)
                self.assertIn("Ubuntu 26.04", message)
                self.assertIn("PHP 8.5", message)

    def test_the_effective_php_is_8_5_and_drives_the_packages(self) -> None:
        self.assertEqual(self.group_vars["php_default_version"], "8.5")
        install = task_named("virtualmin.yml", "Install distribution PHP and classic quota tools")
        packages = [_render(name, {"php_default_version": "8.5"}) for name in install["ansible.builtin.apt"]["name"]]
        self.assertEqual(packages, ["php8.5-fpm", "php8.5-cli", "php8.5-mysql", "quota"])
        self.assertTrue(all("php_default_version" in name for name in install["ansible.builtin.apt"]["name"][:3]))


class VirtualminInstallerSupportTests(SimpleTestCase):
    """The pinned installer must list Ubuntu 26.04 as supported before it runs (fail closed on any other shape)."""

    def setUp(self) -> None:
        self.task = task_named("virtualmin.yml", INSTALLER_CHECK)
        self.excerpt = INSTALLER_EXCERPT.read_text()

    def _passes(self, text: str) -> tuple[bool, str]:
        return evaluate_assert(self.task, _installer(text))

    def test_fixture_is_the_pinned_installer(self) -> None:
        variables = load("virtualmin.yml")[0]["vars"]
        self.assertIn(variables["virtualmin_install_script_url"], self.excerpt)
        self.assertIn(variables["virtualmin_install_script_checksum"].removeprefix("sha256:"), self.excerpt)

    def test_pinned_installer_supports_26_04(self) -> None:
        self.assertEqual(self._passes(self.excerpt), (True, self._passes(self.excerpt)[1]))

    def test_refuses_an_installer_without_26_04(self) -> None:
        mutations = {
            "support text drops 26.04": self.excerpt.replace("LTS, and 26.04 LTS", "LTS"),
            "version case drops 26.04": self.excerpt.replace("|26.04:*|", "|"),
            "only a longer version": self.excerpt.replace("26.04", "126.04"),
            "26.04 only in unrelated text": self.excerpt.replace("LTS, and 26.04 LTS", "LTS").replace(
                "|26.04:*|", "|"
            )
            + "\n# Ubuntu 26.04 LTS is coming\n",
            "ambiguous: two support lines": self.excerpt.replace(
                "      - Ubuntu 24.04 LTS", "      - Ubuntu 22.04 LTS on amd64\n      - Ubuntu 24.04 LTS"
            ),
            "format changed: no support text": re.sub(r"(?m)^ +- Ubuntu .*$", "", self.excerpt),
            "format changed: no version case": re.sub(r"(?m)^ +18\.04:.*$", "", self.excerpt),
        }
        for name, text in mutations.items():
            with self.subTest(name):
                passed, message = self._passes(text)
                self.assertFalse(passed)
                self.assertIn("Ubuntu 26.04", message)

    def test_runs_before_the_installer_only_on_a_fresh_host(self) -> None:
        names = [task.get("name") for task in tasks("virtualmin.yml")]
        self.assertLess(names.index("Read the qualified installer before preserving the host firewall"), names.index(INSTALLER_CHECK))
        self.assertLess(names.index(INSTALLER_CHECK), names.index("Run Virtualmin installation"))
        self.assertEqual(self.task["when"], "not virtualmin_installed.stat.exists")


class BlestaPanelHostTests(SimpleTestCase):
    """ADR-0076's one exception: Blesta 6.x supports PHP 8.2-8.4, so its hosts run Ubuntu 24.04 with PHP 8.3."""

    def setUp(self) -> None:
        self.play = load("blesta.yml")[0]
        self.variables = self.play["vars"]
        self.task = self.play["tasks"][0]

    def _facts(self, version: str, php: str) -> dict[str, Any]:
        return {"ansible_distribution": "Ubuntu", "ansible_distribution_version": version, "php_version": php}

    def test_first_task_refuses_anything_but_ubuntu_24_04_with_php_8_3(self) -> None:
        self.assertEqual(self.task["name"], "Require the Blesta panel host baseline")
        self.assertTrue(evaluate_assert(self.task, self._facts("24.04", "8.3"))[0])
        for version, php in (("26.04", "8.3"), ("22.04", "8.3"), ("24.04", "8.2"), ("24.04", "8.5")):
            with self.subTest(version=version, php=php):
                passed, message = evaluate_assert(self.task, self._facts(version, php))
                self.assertFalse(passed)
                self.assertIn("Ubuntu 24.04", message)
                self.assertIn("PHP 8.3", message)
                self.assertIn("ADR-0076", message)

    def test_installs_the_php_8_3_stack_of_ubuntu_24_04(self) -> None:
        self.assertEqual(self.variables["php_version"], "8.3")
        install = task_named("blesta.yml", "Install Apache and PHP")
        packages = [_render(name, self.variables) for name in install["ansible.builtin.apt"]["name"]]
        # Each exists in noble (packages.ubuntu.com/noble, 8.3.6-0ubuntu0.24.04.x, checked 2026-12-16).
        self.assertEqual(
            packages,
            [
                "apache2",
                "libapache2-mod-php8.3",
                "php8.3",
                "php8.3-cli",
                "php8.3-mysql",
                "php8.3-curl",
                "php8.3-gd",
                "php8.3-mbstring",
                "php8.3-xml",
                "php8.3-zip",
                "php8.3-imap",
                "php8.3-intl",
                "php8.3-soap",
                "php8.3-bcmath",
            ],
        )

    def test_php_and_database_paths_are_the_ubuntu_24_04_ones(self) -> None:
        php_ini = task_named("blesta.yml", "Configure PHP for Blesta")["ansible.builtin.lineinfile"]["path"]
        self.assertEqual(_render(php_ini, self.variables), "/etc/php/8.3/apache2/php.ini")
        for title, module in (
            ("Create Blesta database", "community.mysql.mysql_db"),
            ("Create Blesta database user", "community.mysql.mysql_user"),
        ):
            with self.subTest(title):
                self.assertEqual(task_named("blesta.yml", title)[module]["login_unix_socket"], "/run/mysqld/mysqld.sock")
