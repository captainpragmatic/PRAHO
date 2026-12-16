"""ADR-0076: the legacy Hetzner Terraform module binds the node image to its panel, and never blocks a teardown.

Runs the real Terraform binary (make test-terraform-legacy), offline when TERRAFORM_PROVIDER_MIRROR points at an
unpacked provider mirror (for example deploy/terraform/.terraform/providers after `terraform init` there). The hcloud
provider is checked against the hash in deploy/terraform/.terraform.lock.hcl either way. Plans run with
-refresh=false and HCLOUD_ENDPOINT pointing at a closed local port, so nothing reaches Hetzner.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "services/platform/infrastructure/terraform/modules/hetzner"
LOCK = ROOT / "deploy/terraform/.terraform.lock.hcl"
HCLOUD = "registry.terraform.io/hetznercloud/hcloud"

pytestmark = pytest.mark.terraform

ROOT_MAIN_TF = """
module "node" {
  source                  = "%(module)s"
  hcloud_token            = "%(token)s"
  deployment_id           = "781"
  hostname                = "dev-sha-het-de-fsn1-001"
  fqdn                    = "node.example.test"
  ssh_public_key          = "ssh-ed25519 AAAA fixture"
  firewall_ssh_sources    = ["192.0.2.1/32"]
  firewall_webmin_sources = ["192.0.2.1/32"]
  panel                   = var.panel
  server_image            = var.server_image
}

variable "panel" {
  type = string
}

variable "server_image" {
  type = string
}
"""

# A server created before ADR-0076, on an image the module now refuses to plan.
LEGACY_STATE = {
    "version": 4,
    "terraform_version": "1.5.7",
    "serial": 1,
    "lineage": "7d1c2c55-781a-4c3e-9d2b-000000000781",
    "outputs": {},
    "resources": [
        {
            "module": "module.node",
            "mode": "managed",
            "type": resource_type,
            "name": "node",
            "provider": f'provider["{HCLOUD}"]',
            "instances": [{"schema_version": 0, "attributes": attributes}],
        }
        for resource_type, attributes in (
            ("hcloud_ssh_key", {"id": "101", "name": "legacy-key", "public_key": "ssh-ed25519 AAAA", "labels": {}}),
            ("hcloud_firewall", {"id": "202", "name": "legacy-fw", "labels": {}}),
            (
                "hcloud_server",
                {"id": "303", "name": "legacy", "image": "ubuntu-22.04", "server_type": "cpx21", "location": "fsn1"},
            ),
        )
    ],
}


def _hcloud_lock_block() -> str:
    match = re.search(r'(?ms)^provider "' + re.escape(HCLOUD) + r'" \{.*?^\}\n', LOCK.read_text())
    assert match, f"{LOCK} has no {HCLOUD} entry"
    return match.group(0)


@pytest.fixture(scope="module")
def terraform(tmp_path_factory: pytest.TempPathFactory):
    binary = shutil.which("terraform")
    if binary is None:
        pytest.fail("make test-terraform-legacy needs the terraform binary on PATH")
    work = tmp_path_factory.mktemp("legacy-terraform")
    root = work / "root"
    root.mkdir()
    (root / "main.tf").write_text(ROOT_MAIN_TF % {"module": MODULE, "token": "x" * 64})
    (root / ".terraform.lock.hcl").write_text(_hcloud_lock_block())
    config = ""
    if mirror := os.environ.get("TERRAFORM_PROVIDER_MIRROR"):
        # Copied so a cache whose binary lost its exec bit still runs; the lock hash still verifies it.
        local = work / "mirror"
        shutil.copytree(Path(mirror) / HCLOUD, local / HCLOUD)
        for provider in (local / HCLOUD).rglob("terraform-provider-hcloud*"):
            provider.chmod(0o755)
        config = (
            "provider_installation {\n"
            f'  filesystem_mirror {{\n    path    = "{local}"\n    include = ["{HCLOUD}"]\n  }}\n'
            f'  direct {{\n    exclude = ["{HCLOUD}"]\n  }}\n'
            "}\n"
        )
    (work / "cli.tfrc").write_text(config)
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith(("TF_", "HCLOUD_"))},
        "TF_CLI_CONFIG_FILE": str(work / "cli.tfrc"),
        "TF_DATA_DIR": str(work / "data"),
        "TF_IN_AUTOMATION": "1",
        "CHECKPOINT_DISABLE": "1",
        "HCLOUD_ENDPOINT": "http://127.0.0.1:9",
    }

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 -- fixed terraform argv, test-only
            [binary, *args, "-no-color"], cwd=root, env=env, capture_output=True, text=True, timeout=300, check=False
        )

    init = run("init", "-backend=false", "-input=false", "-lockfile=readonly")
    assert init.returncode == 0, init.stdout + init.stderr
    return run


def _plan(terraform, panel: str, image: str, *extra: str) -> subprocess.CompletedProcess[str]:
    return terraform(
        "plan", "-refresh=false", "-input=false", "-lock=false", "-var", f"panel={panel}", "-var", f"server_image={image}", *extra
    )


def test_module_tree_validates(terraform) -> None:
    result = terraform("validate")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(("panel", "image"), [("virtualmin", "ubuntu-26.04"), ("blesta", "ubuntu-24.04")])
def test_each_panel_plans_with_its_image(terraform, panel: str, image: str) -> None:
    result = _plan(terraform, panel, image)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Plan: 6 to add, 0 to change, 0 to destroy" in result.stdout


@pytest.mark.parametrize(
    ("panel", "image"),
    [
        ("virtualmin", "ubuntu-24.04"),
        ("blesta", "ubuntu-26.04"),
        ("virtualmin", "ubuntu-22.04"),
        ("blesta", "ubuntu-22.04"),
        ("cpanel", "ubuntu-26.04"),
    ],
)
def test_any_other_pair_is_refused_at_plan_time(terraform, panel: str, image: str) -> None:
    result = _plan(terraform, panel, image)
    assert result.returncode != 0
    assert "Resource precondition failed" in result.stderr
    assert "ADR-0076" in result.stderr


@pytest.mark.parametrize(("panel", "image"), [("virtualmin", "ubuntu-22.04"), ("virtualmin", "ubuntu-26.04"), ("blesta", "ubuntu-26.04")])
def test_destroying_existing_state_is_never_refused(terraform, tmp_path: Path, panel: str, image: str) -> None:
    state = tmp_path / "legacy.tfstate"
    state.write_text(json.dumps(LEGACY_STATE))
    result = _plan(terraform, panel, image, "-destroy", f"-state={state}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Plan: 0 to add, 0 to change, 3 to destroy" in result.stdout


def test_changing_a_legacy_server_is_refused(terraform, tmp_path: Path) -> None:
    state = tmp_path / "legacy.tfstate"
    state.write_text(json.dumps(LEGACY_STATE))
    result = _plan(terraform, "virtualmin", "ubuntu-22.04", f"-state={state}")
    assert result.returncode != 0
    assert "ADR-0076" in result.stderr
