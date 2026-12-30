#!/usr/bin/env python3
"""Disposable Ubuntu VM owner. No Docker kernel substitutes and no fleet targets.

Create/run/destroy accept one private manifest. Provider labels and exact IDs are
rechecked before SSH, reboot or cleanup; uncertain creation leaves the manifest.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from time import monotonic
from typing import Any
from uuid import UUID, uuid4

OWNER = "praho-quota-776"
ROOT = Path(__file__).resolve().parents[3]
MAX_MANIFEST = 65536
SSH_DEADLINE = 300


def read_manifest(path: Path) -> dict[str, Any]:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != os.getuid()
        or info.st_size > MAX_MANIFEST
    ):
        raise ValueError("An exact private bounded native VM manifest is required")
    value = json.loads(path.read_text())
    if (
        value.get("schema") != 1
        or value.get("owner") != OWNER
        or value.get("provider") != "hetzner"
        or str(UUID(value.get("run", ""))) != value["run"]
        or datetime.fromisoformat(value["expires_at"]).tzinfo is None
    ):
        raise ValueError("Manifest is not owned by the disposable quota lab")
    for key in ("server_id", "ssh_key_id", "firewall_id"):
        if value.get(key) is not None and (type(value[key]) is not int or value[key] <= 0):
            raise ValueError("Manifest resource identities must be exact")
    if value.get("ipv4") is not None:
        ipaddress.IPv4Address(value["ipv4"])
    return value


def owned_resource(manifest: dict[str, Any], labels: dict[str, str]) -> bool:
    return labels.get("praho-native-run") == manifest["run"] and labels.get("praho-native-owner") == OWNER


def validate_fresh_deployment_proof(_manifest: dict[str, Any]) -> None:
    """Manifest fields are resource hints, never evidence that a workflow ran."""
    raise ValueError(
        "Manifest self-attestation cannot certify a fresh deployment. "
        "The real NodeDeploymentService.deploy_node producer and database/runtime verification are required."
    )


def fresh_deployment_proof(path: Path) -> None:
    manifest, _server = owned_server(path)
    validate_fresh_deployment_proof(manifest)


def admin_cidr(value: str) -> str:
    network = ipaddress.ip_network(value, strict=True)
    if network.prefixlen == 0 or network.num_addresses > 256:
        raise ValueError("An explicit narrow operator CIDR is required; world-open SSH is refused")
    return str(network)


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".native-vm-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(manifest, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def client() -> Any:
    from hcloud import Client  # noqa: PLC0415 -- provider dependency only for explicit native actions

    token = os.environ.get("HCLOUD_TOKEN")
    if not token:
        raise ValueError("HCLOUD_TOKEN must reference the approved disposable lab project")
    result = Client(token=token, timeout=20)
    result._client._retry_max_retries = 0
    return result


DEFAULT_LIFETIME_HOURS = 6
MAX_LIFETIME_HOURS = 72


def lifetime_hours(value: str | None) -> int:
    """The run's fixed lifetime, chosen once at creation and never renewed: 6 hours unless a long run opts in."""
    if not value:
        return DEFAULT_LIFETIME_HOURS
    if re.fullmatch(r"[0-9]{1,2}", value) is None or not 1 <= int(value) <= MAX_LIFETIME_HOURS:
        raise ValueError(
            f"NATIVE_LAB_LIFETIME_HOURS must be a whole number of hours from 1 to {MAX_LIFETIME_HOURS}; "
            "it is fixed when the run is created and never renewed"
        )
    return int(value)


def paths(path: Path, manifest: dict[str, Any]) -> tuple[Path, Path]:
    return path.parent / (manifest["run"] + ".key"), path.parent / (manifest["run"] + ".known_hosts")


def fresh_intent(path: Path) -> None:
    """Create private local authority before the public Platform deployment owns any VM."""
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415

    if path.exists() or path.is_symlink():
        raise ValueError("Manifest already exists; retain its original authority and reconcile it first")
    cidr = admin_cidr(os.environ.get("PRAHO_NATIVE_ADMIN_CIDR", ""))
    location, size = os.environ.get("PRAHO_NATIVE_LOCATION"), os.environ.get("PRAHO_NATIVE_SERVER_TYPE")
    if not location or not size:
        raise ValueError("Set the approved disposable location and server type explicitly")
    hours = lifetime_hours(os.environ.get("NATIVE_LAB_LIFETIME_HOURS"))
    manifest = {
        "schema": 1,
        "owner": OWNER,
        "provider": "hetzner",
        "origin": "platform_fresh",
        "run": str(uuid4()),
        "phase": "fresh-intent",
        "lifetime_hours": hours,
        "expires_at": (datetime.now(UTC) + timedelta(hours=hours)).isoformat(),
        "server_id": None,
        "ssh_key_id": None,
        "firewall_id": None,
        "ipv4": None,
        "ssh_port": 22,
        "host_public_key": None,
        "admin_cidr": cidr,
        "location": location,
        "server_type": size,
    }
    write_manifest(path, manifest)
    key_path, trust_path = paths(path, manifest)
    private_key = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
    )
    for target, contents in ((key_path, private_key), (trust_path, b"")):
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
    print("Private fresh-deployment intent recorded; no provider resource has been created")


def create(path: Path) -> None:
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
    from hcloud.firewalls.domain import FirewallRule  # noqa: PLC0415
    from hcloud.images.domain import Image  # noqa: PLC0415
    from hcloud.locations.domain import Location  # noqa: PLC0415
    from hcloud.server_types.domain import ServerType  # noqa: PLC0415

    if path.exists():
        raise ValueError("Manifest already exists; inspect or destroy its exact resources first")
    cidr = admin_cidr(os.environ.get("PRAHO_NATIVE_ADMIN_CIDR", ""))
    location, size = os.environ.get("PRAHO_NATIVE_LOCATION"), os.environ.get("PRAHO_NATIVE_SERVER_TYPE")
    if not location or not size:
        raise ValueError("Set the approved disposable location and server type explicitly")
    hours = lifetime_hours(os.environ.get("NATIVE_LAB_LIFETIME_HOURS"))
    cloud = client()
    manifest = {
        "schema": 1,
        "owner": OWNER,
        "provider": "hetzner",
        "run": str(uuid4()),
        "phase": "creating",
        "lifetime_hours": hours,
        "expires_at": (datetime.now(UTC) + timedelta(hours=hours)).isoformat(),
        "server_id": None,
        "ssh_key_id": None,
        "firewall_id": None,
        "ipv4": None,
        "ssh_port": 22,
        "admin_cidr": cidr,
    }
    write_manifest(path, manifest)
    labels = {"praho-native-run": manifest["run"], "praho-native-owner": OWNER}
    key_path, trust_path = paths(path, manifest)
    key, host_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()

    def private(item: Any) -> str:
        return item.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        ).decode()

    def public(item: Any) -> str:
        return (
            item.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        )

    key_path.write_text(private(key))
    key_path.chmod(0o600)
    manifest["host_public_key"] = public(host_key)
    write_manifest(path, manifest)
    ssh_key = cloud.ssh_keys.create(name="quota-lab-" + manifest["run"], public_key=public(key), labels=labels)
    manifest["ssh_key_id"] = ssh_key.id
    write_manifest(path, manifest)
    firewall = cloud.firewalls.create(
        name="quota-lab-" + manifest["run"],
        labels=labels,
        rules=[
            FirewallRule(direction="in", protocol="tcp", port="22", source_ips=[cidr]),
            FirewallRule(direction="in", protocol="tcp", port="9876", source_ips=[cidr]),
        ],
    ).firewall
    manifest["firewall_id"] = firewall.id
    write_manifest(path, manifest)
    userdata = "#cloud-config\n" + json.dumps(
        {
            "ssh_pwauth": False,
            "disable_root": False,
            "ssh_deletekeys": False,
            "ssh_authorized_keys": [public(key)],
            "ssh_keys": {"ed25519_private": private(host_key), "ed25519_public": public(host_key)},
        }
    )
    response = cloud.servers.create(
        name="quota-lab-" + manifest["run"],
        server_type=ServerType(name=size),
        image=Image(name="ubuntu-26.04"),
        location=Location(name=location),
        ssh_keys=[ssh_key],
        firewalls=[firewall],
        labels=labels,
        user_data=userdata,
    )
    manifest["server_id"], manifest["ipv4"], manifest["phase"] = (
        response.server.id,
        response.server.public_net.ipv4.ip,
        "created",
    )
    write_manifest(path, manifest)
    trust_path.write_text(
        manifest["ipv4"]
        + " "
        + manifest["host_public_key"]
        + "\n["
        + manifest["ipv4"]
        + "]:9876 "
        + manifest["host_public_key"]
        + "\n"
    )
    trust_path.chmod(0o600)
    # API credentials and generated private keys never enter stdout.
    print("Owned disposable Ubuntu 26.04 VM recorded in the private manifest")


def owned_server(path: Path, *, allow_expired: bool = False) -> tuple[dict[str, Any], Any]:
    manifest = read_manifest(path)
    if not allow_expired and datetime.now(UTC) >= datetime.fromisoformat(manifest["expires_at"]):
        raise ValueError("Native VM run has expired; only exact cleanup is allowed")
    if manifest.get("server_id") is None:
        raise ValueError("Creation is uncertain; reconcile labeled provider inventory before SSH or cleanup")
    server = client().servers.get_by_id(manifest["server_id"])
    if server is None or not owned_resource(manifest, server.labels) or server.public_net.ipv4.ip != manifest["ipv4"]:
        raise ValueError("Provider resource no longer matches the private manifest")
    return manifest, server


def ssh(path: Path, *, timeout: int = SSH_DEADLINE) -> Any:
    import paramiko  # noqa: PLC0415 -- exact enrolled SSH boundary

    manifest, _server = owned_server(path)
    key, trust = paths(path, manifest)
    deadline = monotonic() + timeout
    poll = Event()
    while True:
        connection = paramiko.SSHClient()
        connection.load_host_keys(str(trust))
        connection.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            connection.connect(
                manifest["ipv4"],
                port=manifest["ssh_port"],
                username="root",
                key_filename=str(key),
                allow_agent=False,
                look_for_keys=False,
                timeout=10,
                auth_timeout=10,
                banner_timeout=10,
            )
            return connection
        except (OSError, paramiko.SSHException):
            connection.close()
            if monotonic() >= deadline:
                raise
            poll.wait(2)


def remote(path: Path, command: str, *, payload: str = "", timeout: int = 300, limit: int = MAX_MANIFEST) -> str:
    connection = ssh(path)
    try:
        stdin, stdout, stderr = connection.exec_command(command, timeout=timeout)
        stdin.write(payload)
        stdin.channel.shutdown_write()
        result, error = stdout.read(limit + 1).decode(), stderr.read(MAX_MANIFEST + 1).decode()
        if stdout.channel.recv_exit_status() or len(result.encode()) > limit:
            raise AssertionError("Native VM operation failed: " + error[-2000:])
        return result.strip()
    finally:
        connection.close()


def provision(  # noqa: PLR0913 -- Exact persisted deployment/credential binding and its production API proof callback.
    path: Path,
    *,
    deployment_id: int | None = None,
    fqdn: str = "",
    api_username: str = "",
    api_password: str = "",
    before_harden: Callable[[], None] | None = None,
) -> None:
    manifest, _server = owned_server(path)
    binding = manifest.get("platform_fixture")
    if (
        not isinstance(binding, dict)
        or type(deployment_id) is not int
        or deployment_id <= 0
        or binding.get("deployment_id") != deployment_id
        or binding.get("fqdn") != fqdn
        or not fqdn
        or not api_username
        or api_username == "root"
        or not api_password
        or before_harden is None
    ):
        raise ValueError(
            "Platform-bound fixture and encrypted vault credentials are required; use make native-vm-prepare"
        )
    remote(path, "cloud-init status --wait", timeout=600)
    key, trust = paths(path, manifest)
    public_key = manifest["host_public_key"]  # Trust is independently generated before provider creation.
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    operator = (
        serialization.load_ssh_private_key(key.read_bytes(), password=None)
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )
    ansible = shutil.which("ansible-playbook")
    if ansible is None or not public_key:
        raise ValueError("The repository Ansible runtime and enrolled trust are required")
    root = ROOT / "services/platform/infrastructure/ansible"
    with tempfile.TemporaryDirectory(prefix="praho-native-ansible-") as directory:
        inventory, variables = Path(directory) / "inventory.json", Path(directory) / "vars.json"
        inventory.write_text(
            json.dumps(
                {
                    "all": {
                        "hosts": {
                            "quota-lab": {
                                "ansible_host": manifest["ipv4"],
                                "ansible_user": "root",
                                "ansible_port": manifest["ssh_port"],
                                "ansible_python_interpreter": "/usr/bin/python3",
                            }
                        }
                    }
                }
            )
        )
        variables.write_text(
            json.dumps(
                {
                    "deployment_id": str(deployment_id),
                    "node_fqdn": fqdn,
                    "praho_generated_node": True,
                    "praho_api_user": api_username,
                    "node_admin_allowed_cidrs": [manifest["admin_cidr"]],
                    "ssh_operator_public_keys": [operator],
                    "ssh_allowed_cidrs": [manifest["admin_cidr"]],
                    "ssh_probe_known_hosts_file": str(trust),
                    "ssh_probe_identity_file": str(key),
                    "ssh_provisioning_public_key": operator,
                    "ssh_port": 9876,
                    "backup_enabled": False,
                    "backup_storage": "platform",
                    "virtualmin_force_hostname": False,
                }
            )
        )
        inventory.chmod(0o600)
        variables.chmod(0o600)
        environment = {
            **os.environ,
            "ANSIBLE_HOST_KEY_CHECKING": "True",
            "ANSIBLE_SSH_ARGS": "-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile="
            + str(trust),
            "ANSIBLE_SSH_EXTRA_ARGS": "",
            "ANSIBLE_SCP_EXTRA_ARGS": "",
            "ANSIBLE_SFTP_EXTRA_ARGS": "",
        }
        # All playbooks use the same repository roles as production. No unsigned alternate installer.
        for playbook in (
            "ssh-hardening.yml",
            "common_base.yml",
            "virtualmin.yml",
            "virtualmin_harden.yml",
            "virtualmin_usage.yml",
        ):
            if playbook == "virtualmin_harden.yml":
                before_harden()
            stage_values = json.loads(variables.read_text())
            if playbook == "virtualmin.yml":
                stage_values["praho_api_password"] = api_password
            else:
                stage_values.pop("praho_api_password", None)
            variables.write_text(json.dumps(stage_values))
            result = subprocess.run(  # noqa: S603 -- Fixed Ansible argv, exact owned host and private generated inputs.
                [
                    ansible,
                    "-i",
                    str(inventory),
                    "--private-key",
                    str(key),
                    "-e",
                    "@" + str(root / "group_vars/all.yml"),
                    "-e",
                    "@" + str(variables),
                    str(root / "playbooks" / playbook),
                ],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=2400,
                check=False,
            )
            log = path.parent / (manifest["run"] + "-" + playbook + ".log")
            log.write_text(result.stdout + result.stderr)
            log.chmod(0o600)
            if result.returncode:
                raise AssertionError("Native node preparation failed; private diagnostics and owned VM retained")
            if playbook == "ssh-hardening.yml":
                manifest["ssh_port"] = 9876
                write_manifest(path, manifest)
                inventory.write_text(inventory.read_text().replace('"ansible_port": 22', '"ansible_port": 9876'))
        manifest["phase"] = "prepared"
        write_manifest(path, manifest)


EXPECT_RUN = "PRAHO_NATIVE_EXPECT_RUN"


def destroy(path: Path) -> None:
    manifest = read_manifest(path)
    expected = os.environ.get(EXPECT_RUN)
    if expected and manifest["run"] != expected:
        # A watchdog or tier teardown names the run it owns; a manifest now naming another run is left alone.
        raise ValueError("The manifest names another run than the teardown expected; nothing was destroyed")
    if manifest.get("origin") == "platform_fresh":
        raise ValueError("Fresh Platform deployments require public teardown; use make native-vm-fresh-destroy")
    cloud = client()
    for key, collection in (
        ("server_id", cloud.servers),
        ("firewall_id", cloud.firewalls),
        ("ssh_key_id", cloud.ssh_keys),
    ):
        identifier = manifest.get(key)
        if identifier is None:
            # Reconcile an ambiguous create using the exact run labels, never a broad project listing.
            matches = collection.get_all(
                label_selector="praho-native-run=" + manifest["run"] + ",praho-native-owner=" + OWNER
            )
            if len(matches) > 1 or any(not owned_resource(manifest, item.labels) for item in matches):
                raise ValueError("Creation has ambiguous owned resources; inspect the retained private manifest")
            if not matches:
                continue
            identifier = matches[0].id
        try:
            resource = collection.get_by_id(identifier)
        except Exception as error:
            if getattr(error, "code", None) != "not_found":
                raise
            resource = None
        if resource is not None:
            if not owned_resource(manifest, resource.labels):
                raise ValueError("Cleanup refused an unowned provider resource")
            resource.delete()
        manifest[key] = None
        write_manifest(path, manifest)
    manifest["phase"] = "destroyed"
    write_manifest(path, manifest)


def reboot_and_wait(path: Path, previous_boot: str) -> None:
    import paramiko  # noqa: PLC0415 -- native enrolled SSH error boundary

    _manifest, server = owned_server(path)
    server.reboot()
    poll, deadline = Event(), monotonic() + SSH_DEADLINE
    while True:
        try:
            if remote(path, "/usr/bin/cat /proc/sys/kernel/random/boot_id", timeout=10) != previous_boot:
                return
        except (OSError, EOFError, AssertionError, paramiko.SSHException):
            pass
        if monotonic() >= deadline:
            raise AssertionError("Owned native VM did not complete its observed reboot")
        poll.wait(2)


def verify(path: Path) -> None:
    manifest, _server = owned_server(path)
    if manifest["phase"] not in {"prepared", "verifying", "verified"}:
        raise ValueError("Prepare the exact owned Ubuntu VM before native acceptance")
    manifest["phase"] = "verifying"
    write_manifest(path, manifest)
    connection = ssh(path)
    try:
        sftp = connection.open_sftp()
        with sftp.file("/root/praho-native-lab-owner", "w") as owner:
            owner.write(manifest["run"])
        sftp.chmod("/root/praho-native-lab-owner", 0o600)
        sftp.put(str(Path(__file__).with_name("quota_acceptance.py")), "/root/praho-quota-acceptance.py")
        sftp.chmod("/root/praho-quota-acceptance.py", 0o700)
        sftp.close()
    finally:
        connection.close()
    prefix = "/usr/bin/python3 /root/praho-quota-acceptance.py " + str(UUID(manifest["run"])) + " "
    initial = json.loads(remote(path, prefix + "initial", timeout=600))
    # The exact provider resource is rechecked before issuing a reboot.
    reboot_and_wait(path, initial["boot_id"])
    reboot = json.loads(remote(path, prefix + "reboot", timeout=600))
    updated = json.loads(remote(path, prefix + "upgrade", timeout=1500))
    if updated["reboot_required"]:
        reboot_and_wait(path, reboot["boot_id"])
    final = json.loads(remote(path, prefix + "update", timeout=600))
    if final.get("verified") is not True:
        raise AssertionError("Native acceptance did not publish its complete verified proof")
    reboot_and_wait(path, final["boot_id"])
    recovery = json.loads(remote(path, prefix + "requalify", timeout=600))
    if recovery.get("isolated_requalification") is not True:
        raise AssertionError("Explicit same-node reboot requalification and cleanup are still unverified")
    final["requalification"] = recovery
    manifest["phase"], manifest["quota_acceptance"] = "verified", final
    write_manifest(path, manifest)
    print("UID, PHP, MariaDB, neighbor, reboot and update quota acceptance passed on the owned Ubuntu VM")


def apt_pause_wait_script() -> str:
    """The apt-pause role's own wait task, byte for byte, so the acceptance exercises the production wait."""
    import yaml  # noqa: PLC0415 -- only this action needs it

    tasks = yaml.safe_load((ROOT / "deploy/ansible/roles/apt-pause/tasks/pause.yml").read_text())
    (task,) = [task for task in tasks if task.get("name") == "Wait for a running apt or unattended-upgrades job"]
    return str(task["ansible.builtin.shell"])


def kernel_tier(path: Path) -> None:
    """Kernel-tier acceptance (#771) on the owned VM, which must already be hardened with the tenant profile."""
    # Held by main() for the whole action: nothing else drives this VM while it pauses apt and reboots.
    manifest, _server = owned_server(path)
    if manifest["phase"] not in {"prepared", "verifying", "verified"}:
        raise ValueError("Prepare and harden the exact owned Ubuntu VM before kernel-tier acceptance")
    connection = ssh(path)
    try:
        sftp = connection.open_sftp()
        for local, remote_path in (
            (Path(__file__).with_name("kernel_tier_acceptance.py").read_text(), "/root/praho-kernel-tier.py"),
            (apt_pause_wait_script(), "/root/praho-apt-wait.sh"),
        ):
            with sftp.open(remote_path, "w") as handle:
                handle.write(local)
            sftp.chmod(remote_path, 0o700)
        sftp.close()
    finally:
        connection.close()
    initial = json.loads(remote(path, "/usr/bin/python3 /root/praho-kernel-tier.py initial", timeout=3600))
    # Kept before the reboot, so a failed reboot phase still leaves the initial proof (SUID list, apt wait).
    manifest = read_manifest(path)
    manifest["kernel_tier_acceptance"] = {"initial": initial, "reboot": None}
    write_manifest(path, manifest)
    # The exact provider resource is rechecked before issuing the reboot that proves persistence.
    reboot_and_wait(path, initial["boot_id"])
    expected = json.dumps(initial["apt_collision"]["before"], sort_keys=True)
    after = json.loads(
        remote(path, "/usr/bin/python3 /root/praho-kernel-tier.py reboot " + shlex.quote(expected), timeout=900)
    )
    if after.get("verified") is not True or after.get("boot_id") == initial["boot_id"]:
        raise AssertionError("Kernel-tier acceptance did not publish its complete proof after a real reboot")
    manifest = read_manifest(path)
    manifest["kernel_tier_acceptance"] = {"initial": initial, "reboot": after}
    write_manifest(path, manifest)
    print("Kernel tier passed on the owned Ubuntu VM: sysctls, hidepid with logind and polkit, reboot persistence,")
    print("the SUID inventory and the apt-timer collision. Remaining SUID files:", ", ".join(initial["suid"]["remaining"]))


SFTP_TIER_MIN_REMAINING = timedelta(minutes=60)
TEARDOWN_RETRIES = 12
TEARDOWN_RETRY_SECONDS = 300
EXPIRY_UNIT = "praho-native-expiry"


class RunChangedError(Exception):
    """The manifest at this path now names another run: nothing of this run is left to destroy here."""


def teardown_target(manifest: dict[str, Any]) -> str:
    """The public teardown for this run: a fresh Platform deployment needs Platform's own cleanup."""
    return "native-vm-fresh-destroy" if manifest.get("origin") == "platform_fresh" else "native-vm-destroy"


def teardown(path: Path, run: str) -> bool:
    """Destroy exactly `run` through its make target; True once the manifest records it destroyed.

    It runs outside run_lock (the target's own action takes that lock), with the caller's environment,
    which carries the provider token and, for a fresh deployment, Platform's native settings.
    """
    manifest = read_manifest(path)
    if manifest["run"] != run:
        raise RunChangedError(run)
    if manifest.get("phase") == "destroyed":
        return True
    # The expected run travels into the locked destroy, which refuses a manifest replaced in the meantime.
    environment = {**os.environ, "NATIVE_VM_MANIFEST": str(path), EXPECT_RUN: run}
    subprocess.run(  # noqa: S603 -- the repository's own public teardown target, fixed argv
        [shutil.which("make") or "/usr/bin/make", "-C", str(ROOT), "--no-print-directory", teardown_target(manifest)],
        env=environment,
        check=False,
        timeout=1800,
    )
    after = read_manifest(path)
    return after["run"] == run and after.get("phase") == "destroyed"


def expiry_watchdog(path: Path, at: float, run: str) -> None:
    """Detached: at the run's expiry, tear exactly that run down, retrying while another controller holds it."""
    poll = Event()
    poll.wait(max(0.0, at - datetime.now(UTC).timestamp()))
    for _attempt in range(TEARDOWN_RETRIES):
        try:
            if teardown(path, run):
                return
        except RunChangedError:
            print("The manifest now names another run; this watchdog stops", file=sys.stderr)
            return
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            print(f"Expiry teardown attempt failed: {type(error).__name__}", file=sys.stderr)
        poll.wait(TEARDOWN_RETRY_SECONDS)
    print("Expiry teardown did not complete; inspect the retained private manifest", file=sys.stderr)


def start_watchdog(path: Path, run: str) -> None:
    """The local trigger at `expires_at`, bound to this run; it needs no SSH, so it is armed before anything else."""
    manifest = read_manifest(path)
    if manifest["run"] != run:
        raise RunChangedError(run)
    expires = datetime.fromisoformat(manifest["expires_at"])
    if expires - datetime.now(UTC) < SFTP_TIER_MIN_REMAINING:
        raise ValueError("Less than an hour remains before this run expires; destroy it and start a fresh one")
    log = path.with_name(path.stem + ".expiry-watchdog.log")
    descriptor = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        subprocess.Popen(  # noqa: S603 -- this file's own watchdog action, fixed argv
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "expiry-watchdog",
                "--manifest",
                str(path),
                "--at",
                str(expires.timestamp()),
                "--run",
                run,
            ],
            stdin=subprocess.DEVNULL,
            stdout=descriptor,
            stderr=descriptor,
            start_new_session=True,
        )
    finally:
        os.close(descriptor)
    print(f"Local teardown watchdog armed for {expires.isoformat()} ({log})")


def expiry_units(expires: datetime) -> dict[str, str]:
    calendar = expires.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    return {
        f"/etc/systemd/system/{EXPIRY_UNIT}.service": (
            "[Unit]\nDescription=Power off this disposable test VM at its run's expiry\n\n"
            "[Service]\nType=oneshot\nExecStart=/usr/bin/systemctl --no-block poweroff\n"
        ),
        # Persistent: a VM that boots after its expiry powers off at once.
        f"/etc/systemd/system/{EXPIRY_UNIT}.timer": (
            "[Unit]\nDescription=Disposable test VM expiry\n\n"
            f"[Timer]\nOnCalendar={calendar}\nPersistent=true\nAccuracySec=1min\n\n"
            "[Install]\nWantedBy=timers.target\n"
        ),
    }


def vm_expiry_armed(path: Path) -> bool:
    shown = remote(path, f"systemctl show --property=ActiveState,UnitFileState {EXPIRY_UNIT}.timer")
    return {"ActiveState=active", "UnitFileState=enabled"} <= set(shown.split())


def arm_vm_expiry(path: Path) -> None:
    """The VM's own trigger at `expires_at`: an enabled, persistent poweroff timer that survives reboots."""
    manifest, _server = owned_server(path)
    for target, content in expiry_units(datetime.fromisoformat(manifest["expires_at"])).items():
        remote(path, "umask 022 && cat > " + shlex.quote(target), payload=content)
    remote(path, f"systemctl daemon-reload && systemctl enable --now {EXPIRY_UNIT}.timer")
    if not vm_expiry_armed(path):
        raise AssertionError("The VM's expiry poweroff timer is not enabled and active")


def sftp_tier(path: Path, run: str | None = None) -> None:
    """Customer SFTP acceptance (#787) on the owned VM, already hardened with a v4 profile through the reviewed flow.

    SFTP_TIER_PHASE=base (default) runs the initial checks, a real reboot and the reboot checks;
    SFTP_TIER_PHASE=crowdsec runs the no-ban proof on a v4+crowdsec-v1 node. Results go into the manifest.
    """
    manifest, _server = owned_server(path)
    if run is not None and manifest["run"] != run:
        raise RunChangedError(run)
    if manifest["phase"] not in {"prepared", "verifying", "verified"}:
        raise ValueError("Prepare and harden the exact owned Ubuntu VM with a v4 profile before SFTP acceptance")
    phase = os.environ.get("SFTP_TIER_PHASE", "base")
    if phase not in {"base", "crowdsec"}:
        raise ValueError("SFTP_TIER_PHASE is base or crowdsec")
    arm_vm_expiry(path)
    connection = ssh(path)
    try:
        sftp = connection.open_sftp()
        with sftp.open("/root/praho-sftp-tier.py", "w") as handle:
            handle.write(Path(__file__).with_name("sftp_tier_acceptance.py").read_text())
        sftp.chmod("/root/praho-sftp-tier.py", 0o700)
        sftp.close()
    finally:
        connection.close()
    results = dict(read_manifest(path).get("sftp_tier_acceptance") or {})
    if phase == "crowdsec":
        results["crowdsec"] = json.loads(remote(path, "/usr/bin/python3 /root/praho-sftp-tier.py crowdsec", timeout=1800))
    else:
        initial = json.loads(remote(path, "/usr/bin/python3 /root/praho-sftp-tier.py initial", timeout=3600))
        results["initial"] = initial
        manifest = read_manifest(path)
        manifest["sftp_tier_acceptance"] = results
        write_manifest(path, manifest)
        # The exact provider resource is rechecked before the reboot that proves load order and expiry.
        reboot_and_wait(path, initial["boot_id"])
        if not vm_expiry_armed(path):
            raise AssertionError("The VM's expiry poweroff timer did not survive the reboot")
        after = json.loads(remote(path, "/usr/bin/python3 /root/praho-sftp-tier.py reboot", timeout=1800))
        if after.get("verified") is not True or after.get("boot_id") == initial["boot_id"]:
            raise AssertionError("SFTP acceptance did not publish its reboot proof after a real reboot")
        results["reboot"] = after
    manifest = read_manifest(path)
    manifest["sftp_tier_acceptance"] = results
    write_manifest(path, manifest)
    print(f"Customer SFTP acceptance ({phase}) passed on the owned Ubuntu VM; evidence is in the private manifest")
ETC_HISTORY_FLAG = "PRAHO_NATIVE_ETC_HISTORY"
ETC_HISTORY_VARS = "PRAHO_NATIVE_ETC_HISTORY_VARS"
ETC_HISTORY_PROBE = Path(__file__).with_name("etc_history_acceptance.py")
ETC_HISTORY_EXPLAINER = ROOT / "services/platform/infrastructure/ansible/playbooks/files/praho-etckeeper-explain.py"
# The before-commit inventory is evidence in its own private file, never in the manifest, so it may be larger.
INVENTORY_BYTES = 16 * 1024 * 1024


def etc_history_module() -> Any:
    """etc_history_acceptance.py, beside this file: loaded by path, as the node runs the same file."""
    import importlib.util  # noqa: PLC0415 -- only the /etc history actions need it

    spec = importlib.util.spec_from_file_location("etc_history_acceptance", ETC_HISTORY_PROBE)
    if spec is None or spec.loader is None:
        raise ValueError("etc_history_acceptance.py is missing beside provider_vm.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_playbook(path: Path, manifest: dict[str, Any], playbook: str, values: dict[str, Any], *, check: bool = False) -> str:
    """One playbook run, directly, as provision() runs them: the manifest's exact host, port and trust, the repository
    roles and group_vars, and the given values in a private file. The firewall's fresh-connection proof gets the same
    pinned trust and key, as provision() and Platform give it. The output (task names and the recap, no --diff) goes
    to a private log beside the manifest. Raises when the run fails."""
    ansible = shutil.which("ansible-playbook")
    if ansible is None:
        raise ValueError("The repository Ansible runtime is required")
    owned_key, owned_trust = paths(path, manifest)
    root = ROOT / "services/platform/infrastructure/ansible"
    with tempfile.TemporaryDirectory(prefix="praho-native-ansible-") as directory:
        # Private copies at a path without whitespace: OpenSSH reads UserKnownHostsFile as a list, so a manifest
        # directory with a space would otherwise name two files, here and in the firewall's connection proof.
        if any(character.isspace() for character in directory):
            raise ValueError("The temporary directory for the Ansible inputs must not contain whitespace")
        key, trust = Path(directory) / "key", Path(directory) / "known_hosts"
        for source, target in ((owned_key, key), (owned_trust, trust)):
            target.write_bytes(source.read_bytes())
            target.chmod(0o600)
        inventory, variables = Path(directory) / "inventory.json", Path(directory) / "vars.json"
        host = {
            "ansible_host": manifest["ipv4"],
            "ansible_user": "root",
            "ansible_port": manifest["ssh_port"],
            "ansible_python_interpreter": "/usr/bin/python3",
        }
        inventory.write_text(json.dumps({"all": {"hosts": {"quota-lab": host}}}))
        variables.write_text(
            json.dumps({**values, "ssh_probe_known_hosts_file": str(trust), "ssh_probe_identity_file": str(key)})
        )
        inventory.chmod(0o600)
        variables.chmod(0o600)
        # The whole play, under the repository's own ansible.cfg: an inherited tag filter or configuration would let
        # a dry run report no change for tasks it never selected.
        inherited = {
            name: value
            for name, value in os.environ.items()
            if name not in {"ANSIBLE_RUN_TAGS", "ANSIBLE_SKIP_TAGS", "ANSIBLE_CONFIG", "ANSIBLE_SSH_COMMON_ARGS"}
        }
        environment = {
            **inherited,
            "ANSIBLE_HOST_KEY_CHECKING": "True",
            # Never a shared connection: an inherited master to another host would take these commands.
            "ANSIBLE_SSH_ARGS": "-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes"
            " -o ControlMaster=no -o ControlPath=none -o UserKnownHostsFile=" + str(trust),
            "ANSIBLE_SSH_COMMON_ARGS": "",
            "ANSIBLE_SSH_EXTRA_ARGS": "",
            "ANSIBLE_SCP_EXTRA_ARGS": "",
            "ANSIBLE_SFTP_EXTRA_ARGS": "",
            "ANSIBLE_DIFF_ALWAYS": "False",
        }
        result = subprocess.run(  # noqa: S603 -- Fixed Ansible argv, exact owned host and private generated inputs.
            [
                ansible,
                "-i",
                str(inventory),
                "--private-key",
                str(key),
                "-e",
                "@" + str(root / "group_vars/all.yml"),
                "-e",
                "@" + str(variables),
                str(root / "playbooks" / playbook),
                *(["--check"] if check else []),
            ],
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=2400,
            check=False,
        )
    log = path.parent / (manifest["run"] + "-etc-history-" + ("check-" if check else "") + playbook + ".log")
    log.write_text(result.stdout + result.stderr)
    log.chmod(0o600)
    if result.returncode:
        raise AssertionError(f"{playbook} failed on the owned VM; private diagnostics in {log.name}")
    return result.stdout


def node_python(
    path: Path, script: Path, *arguments: str, timeout: int = 120, limit: int = MAX_MANIFEST
) -> dict[str, Any]:
    """A repository script run as root on the node from stdin: nothing is left there, and no other caller can swap
    the copy a run uses."""
    command = " ".join(shlex.quote(part) for part in ("/usr/bin/python3", "-", *arguments))
    return dict(json.loads(remote(path, command, payload=script.read_text(), timeout=timeout, limit=limit)))


def probe(path: Path, *arguments: str, timeout: int = 120, limit: int = MAX_MANIFEST) -> dict[str, Any]:
    return node_python(path, ETC_HISTORY_PROBE, *arguments, timeout=timeout, limit=limit)


def evidence(path: Path, manifest: dict[str, Any], name: str, content: dict[str, Any]) -> str:
    """A private evidence file beside the manifest, which keeps only its name: the manifest stays within the bound
    read_manifest() accepts, so cleanup can always read it."""
    target = path.parent / (manifest["run"] + "-" + name + ".json")
    write_manifest(target, content)
    return target.name


def etc_history_read(path: Path) -> None:
    """Read-only: every "praho: before ..." commit on the owned VM, by subject and file names, never a diff. A
    before-commit holds /etc changes made outside a recorded writer, so this names unknown writers."""
    manifest, _server = owned_server(path)
    found = probe(path, "before-commits", limit=INVENTORY_BYTES)
    # Its own private file, never the manifest: this runs without the controller lock.
    evidence(path, manifest, "etc-history-before-commits", found)
    for entry in found["commits"]:
        print(entry["sha"], entry["subject"], "|", ", ".join(entry["files"]) + (f" (+{entry['unlisted']})" if entry["unlisted"] else ""))
    if found["truncated"]:
        print("(the history reached the inventory's sanity bound: some before-commits or names are left out)")


def record_etc_history(path: Path, result: dict[str, Any]) -> None:
    """The verdict in the manifest, its evidence in its own private file."""
    manifest = read_manifest(path)
    manifest["etc_history_acceptance"] = {
        **{key: result[key] for key in ("run", "verdict", "reason")},
        "evidence": evidence(path, manifest, result["run"] + "-acceptance", result),
    }
    write_manifest(path, manifest)


def edit_harden_and_judge(path: Path, manifest: dict[str, Any], values: dict[str, Any], run: str, pre: str) -> dict[str, Any]:
    """The edit, the direct hardening run, its chain, the explainer and the firewall it left: the verdict. Once the edit
    may be on the node, any failure, an interrupt included, is recorded as a fail naming what the node may still hold,
    then raised."""
    acceptance = etc_history_module()
    try:
        probe(path, "edit", run)
        run_playbook(path, manifest, "virtualmin_harden.yml", {**values, "praho_run_id": run})
        facts = probe(path, "chain", pre, run)
        explained = node_python(
            path, ETC_HISTORY_EXPLAINER, "explain", "--since-head=" + pre, "--journal-playbook", acceptance.PLAYBOOK
        )
        # The firewall the real run left: the dry run never saw its activation, which can close customer SFTP.
        after = probe(path, "precheck")
        return acceptance.with_firewall_after(acceptance.verdict(run, pre, facts, explained), values, after, manifest["ssh_port"])
    except BaseException as error:
        failed = {
            "run": run,
            "pre": pre[:12],
            "edited": acceptance.GUARD,
            "verdict": "fail",
            "reason": (
                f"{type(error).__name__}: {str(error)[:400]}. The node may hold an uncommitted edit to"
                f" /etc/{acceptance.GUARD} and an open {acceptance.PLAYBOOK} run {run} until its next hardening run"
            ),
        }
        try:
            record_etc_history(path, failed)
        except Exception as recording:  # the check's own failure is the one raised
            print(f"The fail verdict could not be recorded: {type(recording).__name__}: {recording}", file=sys.stderr)
        raise


def record_before_commits(path: Path, run: str) -> None:
    """The before-commit inventory, named by this run (a standalone etc-history-read never replaces it), beside the
    recorded verdict. Its failure is recorded there too, and the verdict stands."""
    try:
        listed = probe(path, "before-commits", limit=INVENTORY_BYTES)
        inventory = {"before_commits": evidence(path, read_manifest(path), run + "-before-commits", listed)}
    except Exception as error:  # recorded beside the verdict, which stands
        inventory = {"before_commits_error": f"{type(error).__name__}: {str(error)[:400]}"}
        print("The before-commit inventory failed:", inventory["before_commits_error"], file=sys.stderr)
    manifest = read_manifest(path)
    manifest["etc_history_acceptance"] = {**manifest.get("etc_history_acceptance", {}), **inventory}
    write_manifest(path, manifest)


def etc_history(path: Path, run: str | None = None) -> None:
    """#777 acceptance 3 on the owned, already hardened VM: a hand edit to a tracked file hardening owns, then a direct
    virtualmin_harden.yml run, its before and after commits, and the drift explainer naming the before-commit.

    Opt-in: it writes /etc. A Security-page apply would run virtualmin_security_enroll.yml first, whose own
    before-commit would take the edit, so hardening runs alone here, with the node's own values. A dry run with those
    values must change nothing before anything is edited.
    """
    if os.environ.get(ETC_HISTORY_FLAG) != "1":
        raise ValueError(
            f"Set {ETC_HISTORY_FLAG}=1 to run the /etc history acceptance: it edits /etc and runs virtualmin_harden.yml"
        )
    acceptance = etc_history_module()
    values = acceptance.harden_values(Path(os.environ.get(ETC_HISTORY_VARS, "")))
    manifest, _server = owned_server(path)
    # The run read before the lock was taken, as sftp-tier binds it: a manifest that names another run by now is
    # refused, never adopted.
    if run is not None and manifest["run"] != run:
        raise RunChangedError(run)
    if manifest["phase"] not in {"prepared", "verifying", "verified"}:
        raise ValueError("Prepare and harden the exact owned Ubuntu VM before the /etc history acceptance")
    checked = probe(path, "precheck")
    if refusal := acceptance.precheck_refusal(checked) or acceptance.policy_refusal(values, checked, manifest["ssh_port"]):
        raise ValueError(refusal + "; nothing was changed")
    run = acceptance.new_run_id()
    dry = run_playbook(path, manifest, "virtualmin_harden.yml", {**values, "praho_run_id": run + "-check"}, check=True)
    if acceptance.recap_changed(dry) != 0:
        tasks = acceptance.changed_tasks(dry)
        raise AssertionError(
            "A dry run with the supplied hardening values would change this node, so they are not its own; nothing was"
            " edited. Changed tasks: " + (", ".join(tasks) or "unreadable recap")
        )
    remote(path, "/bin/sh -s", payload=apt_pause_wait_script(), timeout=1900)
    before = probe(path, "precheck")
    if refusal := acceptance.precheck_refusal(before) or acceptance.policy_refusal(values, before, manifest["ssh_port"]):
        raise ValueError(refusal + "; nothing was changed")
    if before["head"] != checked["head"]:
        raise ValueError("/etc changed during the dry run, which no longer stands for it; nothing was changed")
    result = edit_harden_and_judge(path, manifest, values, run, before["head"])
    # The verdict first: a before-commit inventory that fails (too large, or SSH) never takes it with it.
    record_etc_history(path, result)
    record_before_commits(path, run)
    if result["verdict"] != "pass":
        raise AssertionError(f"/etc history acceptance {result['verdict']}: {result['reason']}")
    print("/etc history acceptance 3 passed on the owned Ubuntu VM:", result["reason"])


@contextmanager
def run_lock(path: Path) -> Iterator[None]:
    """The per-run controller lock native_lab.native_run_lock takes (same file), without needing a live authority.

    verify, kernel-tier and destroy reboot, upgrade or delete the VM, so each holds it for its whole action and is
    refused while any other controller (these or a native workflow) owns the run.
    """
    import fcntl  # noqa: PLC0415 -- POSIX-only, and only these actions need it

    lock = path.parent / (read_manifest(path)["run"] + ".platform.lock")
    descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid():
            raise ValueError("Native controller lock is not private and locally owned")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Another controller owns this exact native VM workflow") from error
        yield
    finally:
        os.close(descriptor)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "create",
            "fresh-intent",
            "prepare",
            "verify",
            "kernel-tier",
            "sftp-tier",
            "expiry-watchdog",
            "etc-history",
            "etc-history-read",
            "fresh-proof",
            "destroy",
        ),
    )
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--at", type=float, help=argparse.SUPPRESS)
    parser.add_argument("--run", help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    if arguments.action == "expiry-watchdog":
        if arguments.at is None or arguments.run is None:
            parser.error("expiry-watchdog is started by sftp-tier with the run and its expiry")
        expiry_watchdog(arguments.manifest.absolute(), arguments.at, str(UUID(arguments.run)))
        return
    if arguments.action == "sftp-tier":
        sftp_tier_with_teardown(arguments.manifest.absolute())
        return
    if arguments.action == "prepare":
        parser.error("Use make native-vm-prepare to bind the exact Platform deployment and encrypted credential")
    action = {
        "create": create,
        "fresh-intent": fresh_intent,
        "verify": verify,
        "kernel-tier": kernel_tier,
        "sftp-tier": sftp_tier,
        "etc-history": etc_history,
        "etc-history-read": etc_history_read,
        "fresh-proof": fresh_deployment_proof,
        "destroy": destroy,
    }[arguments.action]
    path = arguments.manifest.absolute()
    if arguments.action == "etc-history-read":
        # Read-only, so it never takes the controller lock: it can run beside a workflow, before teardown.
        authorize(path)
        action(path)
    elif arguments.action == "etc-history":
        run = str(read_manifest(path)["run"])
        locked_action(path, lambda locked: etc_history(locked, run), authority=True)
    elif arguments.action in {"verify", "kernel-tier", "destroy"}:
        locked_action(path, action, authority=arguments.action != "destroy")
    else:
        action(path)


def authorize(path: Path) -> None:
    """SSH actions refuse a key that is not a private, locally owned, parseable file (native_authority); destroy stays
    authority-free so an expired run can still be cleaned up."""
    sys.path.insert(0, str(ROOT / "services/platform"))
    from apps.infrastructure.native_lab import native_authority  # noqa: PLC0415 -- CLI bootstrap

    native_authority(path)


def locked_action(path: Path, action: Callable[[Path], None], *, authority: bool) -> None:
    with run_lock(path):
        if authority:
            authorize(path)
        action(path)


def _terminate(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def sftp_tier_with_teardown(path: Path) -> None:
    """sftp-tier, then teardown: on any failure (or SIGINT/SIGTERM/SIGHUP) always; after success unless
    SFTP_TIER_KEEP=1 keeps the VM for the next phase. The teardown runs after run_lock is released."""
    signals = (signal.SIGTERM, signal.SIGHUP)
    previous = {signum: signal.getsignal(signum) for signum in (*signals, signal.SIGINT)}
    for signum in signals:
        signal.signal(signum, _terminate)
    initial = read_manifest(path)
    run, target = str(initial["run"]), teardown_target(initial)
    watchdog = False
    succeeded = False
    try:
        # The first run read stays the run: a manifest naming another one later is refused, never adopted.
        start_watchdog(path, run)
        watchdog = True
        locked_action(path, lambda locked: sftp_tier(locked, run), authority=True)
        succeeded = True
    finally:
        for signum in previous:
            signal.signal(signum, signal.SIG_IGN)  # a second signal must not cut the teardown short
        try:
            if not succeeded or os.environ.get("SFTP_TIER_KEEP") != "1":
                finish_teardown(path, run, target, watchdog=watchdog, succeeded=succeeded)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


def finish_teardown(path: Path, run: str, target: str, *, watchdog: bool, succeeded: bool) -> None:
    """Destroy the run now. A failure here is reported beside the tier's own failure, never in place of it."""
    attempts = 1 if watchdog else 3
    for attempt in range(attempts):
        try:
            if teardown(path, run):
                return
        except RunChangedError:
            return
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            print(f"Teardown attempt failed: {type(error).__name__}: {error}", file=sys.stderr)
        if attempt + 1 < attempts:
            Event().wait(60)
    if watchdog:
        print("Teardown did not complete now; the expiry watchdog retries it at expires_at", file=sys.stderr)
    else:
        print(
            f"Teardown did not complete and no watchdog is armed: run make {target}"
            " with NATIVE_VM_MANIFEST set to this manifest now",
            file=sys.stderr,
        )
    if succeeded:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
