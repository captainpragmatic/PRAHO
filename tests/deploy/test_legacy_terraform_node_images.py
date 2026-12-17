"""ADR-0076: the legacy node Terraform modules refuse unqualified images and never block a teardown.

The Hetzner module binds the image to its panel; the DigitalOcean, Linode and Vultr modules refuse creating a server
at all. Runs the real Terraform binary (make test-terraform-legacy, run by test-native-infra where CI installs
Terraform). The hcloud provider is checked against deploy/terraform/.terraform.lock.hcl and the other three against
legacy_terraform_providers.lock.hcl; each is installed offline when TERRAFORM_PROVIDER_MIRROR points at an unpacked
provider mirror that holds it (for example a TF_PLUGIN_CACHE_DIR), and from the registry otherwise. Only `init` may use the network (the provider registry): every plan runs with
-refresh=false and HTTPS_PROXY/HTTP_PROXY on a closed local port, so no cloud API is ever reached. The Linode provider
calls its API while configuring itself, so its plans point LINODE_URL at a local stub instead.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "services/platform/infrastructure/terraform/modules/hetzner"
LOCK = ROOT / "deploy/terraform/.terraform.lock.hcl"
MODULES = ROOT / "services/platform/infrastructure/terraform/modules"
HCLOUD = "registry.terraform.io/hetznercloud/hcloud"
LEGACY_LOCK = Path(__file__).with_name("legacy_terraform_providers.lock.hcl")
CLOSED = "http://127.0.0.1:9"
PROVIDERS = (
    HCLOUD,
    "registry.terraform.io/digitalocean/digitalocean",
    "registry.terraform.io/linode/linode",
    "registry.terraform.io/vultr/vultr",
)

Terraform = Callable[..., subprocess.CompletedProcess[str]]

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


def _terraform(work: Path, main_tf: str, lock: str, extra_env: dict[str, str] | None = None) -> Terraform:
    binary = shutil.which("terraform")
    if binary is None:
        pytest.fail("make test-terraform-legacy needs the terraform binary on PATH")
    root = work / "root"
    root.mkdir()
    (root / "main.tf").write_text(main_tf)
    (root / ".terraform.lock.hcl").write_text(lock)
    config = ""
    mirror = os.environ.get("TERRAFORM_PROVIDER_MIRROR")
    mirrored = [address for address in PROVIDERS if mirror and (Path(mirror) / address).is_dir()]
    if mirrored:
        # Copied so a cache whose binary lost its exec bit still runs; the lock hash still verifies it.
        local = work / "mirror"
        for address in mirrored:
            shutil.copytree(Path(mirror) / address, local / address)
            for provider in (local / address).rglob("terraform-provider-*"):
                provider.chmod(0o755)
        listed = json.dumps(mirrored)
        config = (
            "provider_installation {\n"
            f'  filesystem_mirror {{\n    path    = "{local}"\n    include = {listed}\n  }}\n'
            f"  direct {{\n    exclude = {listed}\n  }}\n"
            "}\n"
        )
    (work / "cli.tfrc").write_text(config)
    proxies = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY")
    env = {
        **{
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("TF_", "HCLOUD_", "DIGITALOCEAN_", "LINODE_", "VULTR_")) and k.upper() not in proxies
        },
        "TF_CLI_CONFIG_FILE": str(work / "cli.tfrc"),
        "TF_DATA_DIR": str(work / "data"),
        "TF_IN_AUTOMATION": "1",
        "CHECKPOINT_DISABLE": "1",
        "HCLOUD_ENDPOINT": CLOSED,
    }
    offline = {**env, "HTTPS_PROXY": CLOSED, "HTTP_PROXY": CLOSED, "NO_PROXY": "127.0.0.1", **(extra_env or {})}

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 -- fixed terraform argv, test-only
            [binary, *args, "-no-color"],
            cwd=root,
            env=env if args[0] == "init" else offline,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

    init = run("init", "-backend=false", "-input=false", "-lockfile=readonly")
    assert init.returncode == 0, init.stdout + init.stderr
    return run


@pytest.fixture(scope="module")
def terraform(tmp_path_factory: pytest.TempPathFactory) -> Terraform:
    return _terraform(
        tmp_path_factory.mktemp("legacy-terraform"),
        ROOT_MAIN_TF % {"module": MODULE, "token": "x" * 64},
        _hcloud_lock_block(),
    )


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


# The unsupported modules: (token variable, provider source, server resource, its schema version, legacy attributes).
UNSUPPORTED = {
    "digitalocean": (
        "do_token",
        "digitalocean/digitalocean",
        "digitalocean_droplet",
        1,
        {"id": "303", "name": "legacy", "image": "ubuntu-22-04-x64", "region": "nyc1", "size": "s-1vcpu-1gb"},
    ),
    "linode": (
        "linode_token",
        "linode/linode",
        "linode_instance",
        0,
        {"id": "303", "label": "legacy", "image": "linode/ubuntu22.04", "region": "us-east", "type": "g6-standard-1"},
    ),
    # Vultr's server reads os_id (1743, Ubuntu 22.04), not server_image.
    "vultr": (
        "vultr_api_key",
        "vultr/vultr",
        "vultr_instance",
        0,
        {"id": "i-303", "label": "legacy", "os_id": 1743, "region": "ewr", "plan": "vc2-1c-1gb"},
    ),
}


class _EmptyLinodeApi(http.server.BaseHTTPRequestHandler):
    """Answers the Linode provider's configure-time lookup locally with an empty page."""

    def do_GET(self) -> None:
        body = json.dumps({"data": [], "page": 1, "pages": 1, "results": 0}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


@pytest.fixture(scope="module")
def linode_api() -> Iterator[str]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _EmptyLinodeApi)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _lock_block(source: str) -> str:
    match = re.search(
        r'(?ms)^provider "registry\.terraform\.io/' + re.escape(source) + r'" \{.*?^\}\n', LEGACY_LOCK.read_text()
    )
    assert match, f"{LEGACY_LOCK} has no {source} entry"
    return match.group(0)


@pytest.fixture(scope="module", params=sorted(UNSUPPORTED))
def unsupported(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory, linode_api: str):
    name = request.param
    token, source, *_ = UNSUPPORTED[name]
    main_tf = f"""
module "node" {{
  source                  = "{MODULES / name}"
  {token} = "fixture-token"
  deployment_id           = "781"
  hostname                = "dev-sha-tst-de-tst1-001"
  fqdn                    = "node.example.test"
  ssh_public_key          = "ssh-ed25519 AAAA fixture"
  firewall_ssh_sources    = ["192.0.2.1/32"]
  firewall_webmin_sources = ["192.0.2.1/32"]
}}
"""
    run = _terraform(tmp_path_factory.mktemp(f"legacy-{name}"), main_tf, _lock_block(source), {"LINODE_URL": linode_api})
    return name, run


def test_an_unsupported_module_refuses_to_create_a_server(unsupported) -> None:
    name, run = unsupported
    result = run("plan", "-refresh=false", "-input=false", "-lock=false")
    assert result.returncode != 0, name
    assert "Resource precondition failed" in result.stderr, result.stderr
    assert "node images: Hetzner only (ADR-0076)" in result.stderr


def test_an_unsupported_module_still_destroys_existing_state(unsupported, tmp_path: Path) -> None:
    name, run = unsupported
    _token, source, resource, version, attributes = UNSUPPORTED[name]
    state = {
        "version": 4,
        "terraform_version": "1.5.7",
        "serial": 1,
        "lineage": f"7d1c2c55-781a-4c3e-9d2b-{name[:4].encode().hex():0>12}",
        "outputs": {},
        "resources": [
            {
                "module": "module.node",
                "mode": "managed",
                "type": resource,
                "name": "node",
                "provider": f'provider["registry.terraform.io/{source}"]',
                "instances": [{"schema_version": version, "attributes": attributes}],
            }
        ],
    }
    path = tmp_path / "legacy.tfstate"
    path.write_text(json.dumps(state))
    result = run("plan", "-destroy", f"-state={path}", "-refresh=false", "-input=false", "-lock=false")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Plan: 0 to add, 0 to change, 1 to destroy" in result.stdout
