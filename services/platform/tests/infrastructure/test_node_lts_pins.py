"""ADR-0076: a narrow text guard against stale node-LTS pins in the node-configuring code.

The behaviour tests (test_node_image_selection, test_node_lts_playbooks, tests/deploy/test_legacy_terraform_node_images)
prove the effective configuration. This guard only catches a literal that drifts back in: Ubuntu 22.04 anywhere, Ubuntu
24.04 or PHP below 8.5 outside the Blesta exception, and PHP other than 8.3 for Blesta.
"""

from __future__ import annotations

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

PLATFORM = Path(settings.BASE_DIR)
REPO = PLATFORM.parent.parent

SCOPE = (
    (PLATFORM / "apps/infrastructure", "*.py"),
    (PLATFORM / "infrastructure/ansible/playbooks", "*.yml"),
    (PLATFORM / "infrastructure/ansible/group_vars", "*.yml"),
    (PLATFORM / "infrastructure/terraform/modules", "*.tf"),
    (REPO / "deploy/ansible/roles/virtualmin-web-only", "*.yml"),
)

# Everywhere in scope.
STALE = (
    ("Ubuntu 22.04", re.compile(r"(?<![0-9])22[.-]04(?![0-9])")),
    ("Ubuntu 22.04 codename", re.compile(r"\bjammy\b", re.IGNORECASE)),
    ("Vultr Ubuntu 22.04 os_id", re.compile(r"(?<![0-9])1743(?![0-9])")),
    ("PHP below 8.3", re.compile(r"\bphp(?:_default)?_version\b\W+8\.[0-2](?![0-9])|\bphp8\.[0-2](?![0-9])")),
)
# Outside the Blesta exception: customer nodes are Ubuntu 26.04 with PHP 8.5.
NODE_ONLY = (
    ("Ubuntu 24.04", re.compile(r"(?<![0-9])24[.-]04(?![0-9])")),
    ("PHP below 8.5", re.compile(r"\bphp(?:_default)?_version\b\W+8\.[0-4](?![0-9])|\bphp8\.[0-4](?![0-9])")),
)
# The Blesta exception: Ubuntu 24.04 with PHP 8.3 exactly.
BLESTA_ONLY = (("PHP other than 8.3", re.compile(r"\bphp_version\b\W+8\.(?!3(?![0-9]))[0-9]+|\bphp8\.(?!3(?![0-9]))[0-9]+")),)

# Deliberate pins, each by file and the exact text it may contain.
ALLOWED: dict[str, tuple[str, ...]] = {
    # The image table and its messages name the Blesta exception.
    "services/platform/apps/infrastructure/node_images.py": ("Ubuntu 24.04 with PHP 8.3", '"blesta": "ubuntu-24.04"', "Blesta on Ubuntu 24.04"),
    "services/platform/apps/infrastructure/deployment_service.py": ("and Ubuntu 24.04 ",),
    "services/platform/infrastructure/terraform/modules/hetzner/main.tf": (
        "Blesta panel hosts run Ubuntu 24.04 (PHP 8.3)",
        'blesta     = "ubuntu-24.04"',
        "Blesta ubuntu-24.04 (ADR-0076)",
    ),
}
# Legacy non-Hetzner modules: unsupported for nodes and documented as such (ADR-0076, A3); left untouched so existing
# state can still be destroyed.
HISTORICAL = frozenset(
    f"services/platform/infrastructure/terraform/modules/{provider}/variables.tf"
    for provider in ("digitalocean", "linode", "vultr")
)


def stale_pins(relative: str, text: str) -> list[str]:
    """Each stale pin as 'path:line: rule', skipping the deliberate ones."""
    if relative in HISTORICAL:
        return []
    rules = STALE + (BLESTA_ONLY if Path(relative).name.startswith("blesta") else NODE_ONLY)
    allowed = ALLOWED.get(relative, ())
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if any(phrase in line for phrase in allowed):
            continue
        found += [f"{relative}:{number}: {name}" for name, pattern in rules if pattern.search(line)]
    return found


def scanned_files() -> list[Path]:
    return sorted(path for root, pattern in SCOPE for path in root.rglob(pattern) if "migrations" not in path.parts)


class NodeLtsPinGuardTests(SimpleTestCase):
    def test_no_stale_pin_in_node_configuring_code(self) -> None:
        files = scanned_files()
        self.assertGreater(len(files), 50)
        found = [pin for path in files for pin in stale_pins(str(path.relative_to(REPO)), path.read_text())]
        self.assertEqual(found, [])

    def test_every_allowance_is_still_needed(self) -> None:
        for relative, phrases in ALLOWED.items():
            text = (REPO / relative).read_text()
            for phrase in phrases:
                with self.subTest(file=relative, phrase=phrase):
                    self.assertIn(phrase, text)
        for relative in HISTORICAL:
            self.assertTrue((REPO / relative).is_file(), relative)

    def test_detects_the_pins_it_exists_for(self) -> None:
        virtualmin = "services/platform/infrastructure/ansible/playbooks/virtualmin.yml"
        blesta = "services/platform/infrastructure/ansible/playbooks/blesta.yml"
        hetzner = "services/platform/infrastructure/terraform/modules/hetzner/main.tf"
        provider = "services/platform/apps/infrastructure/provider_config.py"
        cases = (
            (blesta, '    php_version: "8.2"', "PHP below 8.3"),
            (blesta, '    php_version: "8.5"', "PHP other than 8.3"),
            (blesta, '          - "php8.4-imap"', "PHP other than 8.3"),
            (hetzner, '  server_image       = "ubuntu-24.04"', "Ubuntu 24.04"),
            (virtualmin, "          - ansible_distribution_version == '24.04'", "Ubuntu 24.04"),
            (virtualmin, '        name: [php8.3-fpm, php8.3-cli]', "PHP below 8.5"),
            ("services/platform/infrastructure/ansible/group_vars/all.yml", 'php_default_version: "8.3"', "PHP below 8.5"),
            (provider, '        "image_default": "ubuntu-22-04-x64",', "Ubuntu 22.04"),
            ("services/platform/apps/infrastructure/aws_service.py", '"ubuntu/images/hvm-ssd/ubuntu-jammy-*"', "Ubuntu 22.04 codename"),
            ("services/platform/infrastructure/terraform/modules/vultr/main.tf", "  os_id = 1743", "Vultr Ubuntu 22.04 os_id"),
        )
        for relative, line, rule in cases:
            with self.subTest(line=line):
                self.assertIn(f"{relative}:1: {rule}", stale_pins(relative, line))

    def test_passes_what_the_node_lts_allows(self) -> None:
        cases = (
            ("services/platform/infrastructure/ansible/playbooks/blesta.yml", '    php_version: "8.3"'),
            ("services/platform/infrastructure/ansible/playbooks/blesta.yml", "  - ansible_distribution_version == '24.04'"),
            ("services/platform/infrastructure/ansible/group_vars/all.yml", 'php_default_version: "8.5"'),
            ("services/platform/apps/infrastructure/cloud_gateway.py", '    image: str = "ubuntu-26.04"'),
            ("services/platform/apps/infrastructure/hcloud_service.py", "    timeout = 12204"),
        )
        for relative, line in cases:
            with self.subTest(line=line):
                self.assertEqual(stale_pins(relative, line), [])
