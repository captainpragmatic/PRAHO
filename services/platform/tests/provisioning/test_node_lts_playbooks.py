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

    def _facts(self, version: str, php: str, architecture: str = "x86_64") -> dict[str, Any]:
        return {
            "ansible_distribution": "Ubuntu",
            "ansible_distribution_version": version,
            "php_version": php,
            "ansible_architecture": architecture,
        }

    def test_first_task_refuses_anything_but_ubuntu_24_04_with_php_8_3(self) -> None:
        self.assertEqual(self.task["name"], "Require the Blesta panel host baseline")
        self.assertTrue(evaluate_assert(self.task, self._facts("24.04", "8.3"))[0])
        for version, php, architecture in (
            ("26.04", "8.3", "x86_64"),
            ("22.04", "8.3", "x86_64"),
            ("24.04", "8.2", "x86_64"),
            ("24.04", "8.5", "x86_64"),
            # The ionCube archive pinned for Blesta is the x86-64 one; an ARM (cax) server is refused first.
            ("24.04", "8.3", "aarch64"),
        ):
            with self.subTest(version=version, php=php, architecture=architecture):
                passed, message = evaluate_assert(self.task, self._facts(version, php, architecture))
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


class BlestaIoncubeTests(SimpleTestCase):
    """ADR-0076: the ionCube Loader Blesta needs is pinned by an operator-reviewed sha256 and refused without one."""

    REVIEWED = "0" * 63 + "1"

    def setUp(self) -> None:
        self.play = load("blesta.yml")[0]
        self.variables = self.play["vars"]
        self.names = [task.get("name") for task in self.play["tasks"]]

    def test_the_url_is_the_official_one_and_the_checksum_has_no_default(self) -> None:
        self.assertEqual(
            self.variables["blesta_ioncube_url"],
            "https://downloads.ioncube.com/loader_downloads/ioncube_loaders_lin_x86-64.tar.gz",
        )
        self.assertNotIn("blesta_ioncube_sha256", self.variables)

    def test_a_missing_or_malformed_checksum_fails_closed_before_anything_is_installed(self) -> None:
        task = task_named("blesta.yml", "Require the reviewed ionCube loader checksum")
        self.assertEqual(self.names.index(task["name"]), 1)
        self.assertTrue(evaluate_assert(task, {"blesta_ioncube_sha256": self.REVIEWED})[0])
        for facts in ({}, {"blesta_ioncube_sha256": ""}, {"blesta_ioncube_sha256": "abc"}, {"blesta_ioncube_sha256": "A" * 64}):
            with self.subTest(facts=facts):
                passed, message = evaluate_assert(task, facts)
                self.assertFalse(passed)
                self.assertIn("set blesta_ioncube_sha256 to the sha256 of the reviewed loader tarball", message)
                self.assertIn("ADR-0076", message)

    def test_the_download_is_verified_against_the_pinned_checksum(self) -> None:
        download = task_named("blesta.yml", "Download the reviewed ionCube loaders")["ansible.builtin.get_url"]
        self.assertEqual(download["url"], "{{ blesta_ioncube_url }}")
        self.assertEqual(download["checksum"], "sha256:{{ blesta_ioncube_sha256 }}")
        unpack = task_named("blesta.yml", "Unpack the ionCube loaders")
        extract = unpack["ansible.builtin.unarchive"]
        self.assertEqual((extract["src"], extract["remote_src"]), (download["dest"], True))
        # A refreshed pin unpacks beside the loader Apache has mapped, never over it.
        variables = {**self.variables, "blesta_ioncube_sha256": self.REVIEWED}
        self.assertEqual(_render(extract["dest"], variables), f"/opt/ioncube-{self.REVIEWED}")
        # No `creates`: an interrupted extraction is compared and completed on the next run, not skipped for good.
        self.assertNotIn("creates", extract)
        directory = task_named("blesta.yml", "Create the pinned ionCube directory")["ansible.builtin.file"]
        self.assertEqual(_render(directory["path"], variables), f"/opt/ioncube-{self.REVIEWED}")

    def test_the_php_8_3_loader_is_enabled_for_apache_and_the_cli(self) -> None:
        enable = task_named("blesta.yml", "Enable the ionCube loader for Apache and the CLI")
        variables = {**self.variables, "blesta_ioncube_sha256": self.REVIEWED}
        rendered = {
            _render(enable["ansible.builtin.copy"]["dest"], {**variables, "item": sapi}): _render(
                enable["ansible.builtin.copy"]["content"], {**variables, "item": sapi}
            ).strip()
            for sapi in enable["loop"]
        }
        line = f"zend_extension=/opt/ioncube-{self.REVIEWED}/ioncube/ioncube_loader_lin_8.3.so"
        self.assertEqual(
            rendered,
            {"/etc/php/8.3/apache2/conf.d/00-ioncube.ini": line, "/etc/php/8.3/cli/conf.d/00-ioncube.ini": line},
        )
        self.assertEqual(enable["notify"], "Restart Apache")

    def test_the_cli_proves_the_loader_before_blesta_is_configured(self) -> None:
        proof = task_named("blesta.yml", "Require the ionCube loader in PHP")
        self.assertEqual(proof["ansible.builtin.command"]["argv"][:2], ["php", "-r"])
        self.assertIn('extension_loaded("ionCube Loader")', proof["ansible.builtin.command"]["argv"][2])
        for earlier, later in (
            # A stale pin is refused before anything is installed on the host.
            ("Require the reviewed ionCube loader checksum", "Download the reviewed ionCube loaders"),
            ("Download the reviewed ionCube loaders", "Install Apache and PHP"),
            ("Install Apache and PHP", "Unpack the ionCube loaders"),
            ("Enable the ionCube loader for Apache and the CLI", "Require the ionCube loader in PHP"),
            ("Require the ionCube loader in PHP", "Configure Blesta cron job"),
        ):
            with self.subTest(earlier=earlier):
                self.assertLess(self.names.index(earlier), self.names.index(later))
