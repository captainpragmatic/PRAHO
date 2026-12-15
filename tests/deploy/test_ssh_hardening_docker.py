"""Real Ubuntu/systemd/sshd cutovers, isolated inside disposable containers."""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from fixture_images import fixture_image

ROOT = Path(__file__).resolve().parents[2]
DOCKER = shutil.which("docker") or "docker"
pytestmark = pytest.mark.docker


def docker(*args: str, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- Docker args are fixed test setup or the generated container ID
        [DOCKER, *args], input=input_text, capture_output=True, text=True, check=check, timeout=300
    )


@pytest.fixture(params=["24.04", "26.04"])
def ssh_target(request: pytest.FixtureRequest) -> Iterator[str]:
    version = str(request.param)
    image = fixture_image(f"praho-ssh-test:{version}")
    built = docker(
        "build",
        "--build-arg",
        f"UBUNTU_VERSION={version}",
        "-t",
        image,
        "-f",
        str(ROOT / "tests/deploy/ssh/Dockerfile"),
        str(ROOT / "tests/deploy/ssh"),
        check=False,
    )
    assert built.returncode == 0, built.stderr[-4000:]
    container = docker(
        "run", "-d", "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock", image
    ).stdout.strip()
    try:
        docker("cp", str(ROOT / "deploy/ansible"), f"{container}:/work")
        docker("exec", container, "systemctl", "is-system-running", "--wait", check=False)
        docker("exec", container, "mkdir", "-p", "/root/.ssh")
        for name in ("controller", "operator", "disabled"):
            docker("exec", container, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"/root/{name}")
        public = docker("exec", container, "cat", "/root/controller.pub").stdout
        docker("exec", "-i", container, "tee", "/root/.ssh/authorized_keys", input_text=public)
        docker("exec", container, "chmod", "700", "/root/.ssh")
        docker("exec", container, "chmod", "600", "/root/.ssh/authorized_keys")
        disabled = docker("exec", container, "cat", "/root/disabled.pub").stdout
        docker("exec", "-i", container, "tee", "/root/.ssh/authorized_keys2", input_text=disabled)
        docker(
            "exec",
            "-i",
            container,
            "tee",
            "-a",
            "/etc/ssh/sshd_config",
            input_text="\nAuthorizedKeysFile .ssh/authorized_keys\n",
        )
        docker("exec", container, "systemctl", "restart", "ssh.socket", "ssh.service")
        host_key = docker("exec", container, "cat", "/etc/ssh/ssh_host_ed25519_key.pub").stdout
        docker("exec", "-i", container, "tee", "/root/known_hosts", input_text="127.0.0.1 " + host_key)
        docker("exec", container, "useradd", "--create-home", "--shell", "/bin/bash", "ssh-test-user")
        docker(
            "exec",
            "-i",
            container,
            "chpasswd",
            input_text=f"root:{secrets.token_urlsafe(24)}\nssh-test-user:{secrets.token_urlsafe(24)}\n",
        )
        inventory = {
            "all": {
                "children": {
                    "praho": {
                        "hosts": {
                            "target": {
                                "ansible_host": "127.0.0.1",
                                "ansible_user": "root",
                                "ansible_port": 22,
                                "ansible_ssh_private_key_file": "/root/controller",
                                "ansible_python_interpreter": "/usr/bin/python3",
                                "ansible_ssh_common_args": "-o StrictHostKeyChecking=yes -o HostKeyAlias=127.0.0.1 -o UserKnownHostsFile=/root/known_hosts",
                            }
                        }
                    }
                }
            }
        }
        docker("exec", "-i", container, "tee", "/work/test-inventory.json", input_text=json.dumps(inventory))
        yield container
    finally:
        docker("rm", "-f", container)


def harden(
    container: str, port: int = 22, extra: dict[str, str | int] | None = None, sources: str = "127.0.0.1/32"
) -> subprocess.CompletedProcess[str]:
    # Host vars are changed rather than extra-vars, so set_fact can perform the handoff.
    docker(
        "exec",
        container,
        "/opt/controller/bin/python",
        "-c",
        "import json; p='/work/test-inventory.json'; v=json.load(open(p)); "
        f"v['all']['children']['praho']['hosts']['target']['ansible_port']={port}; "
        "open(p,'w').write(json.dumps(v))",
    )
    docker("exec", "-i", container, "tee", "/work/test-vars.json", input_text=json.dumps(extra or {}))
    return docker(
        "exec",
        "-w",
        "/work",
        "-e",
        "PRAHO_SSH_PUBLIC_KEYS_FILE=/root/operator.pub",
        "-e",
        "PRAHO_DEPLOY_KNOWN_HOSTS_FILE=/root/known_hosts",
        "-e",
        f"PRAHO_SSH_ALLOWED_CIDRS={sources}",
        container,
        "/opt/controller/bin/ansible-playbook",
        "-i",
        "test-inventory.json",
        "-e",
        "@/work/test-vars.json",
        "playbooks/ssh-hardening.yml",
        check=False,
    )


def ssh(container: str, port: int, key: str = "controller", user: str = "root") -> subprocess.CompletedProcess[str]:
    return docker(
        "exec",
        container,
        "ssh",
        "-F",
        "/dev/null",
        "-p",
        str(port),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=/root/known_hosts",
        "-o",
        "HostKeyAlias=127.0.0.1",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ConnectTimeout=3",
        "-i",
        f"/root/{key}",
        f"{user}@127.0.0.1",
        "id -u",
        check=False,
    )


def test_socket_cutover_rejection_and_repeat(ssh_target: str) -> None:
    container = ssh_target
    original = docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout
    restriction = "/etc/ssh/sshd_config.d/90-custom.conf"
    docker(
        "exec",
        "-i",
        container,
        "tee",
        restriction,
        input_text="Match User ssh-test-user\n    ForceCommand internal-sftp\n",
    )
    rejected = harden(container)
    assert rejected.returncode != 0
    assert "custom SSH policy" in rejected.stdout, rejected.stdout[-4000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    assert ssh(container, 22).stdout.strip() == "0"
    docker("exec", container, "rm", restriction)

    # A provider/host firewall that blocks the target port must leave SSH untouched.
    rule = ["INPUT", "-p", "tcp", "--dport", "9876", "-j", "REJECT"]
    docker("exec", container, "iptables", "-I", *rule)
    blocked = harden(container)
    assert blocked.returncode != 0
    assert "Require the exact probe" in blocked.stdout, blocked.stdout[-4000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    assert ssh(container, 22).stdout.strip() == "0"
    docker("exec", container, "iptables", "-D", *rule)
    # The bounded preflight listener exits after 20s even if its controller failed.
    docker(
        "exec",
        container,
        "timeout",
        "25",
        "sh",
        "-c",
        "while ss -lnt 'sport = :9876' | grep -q LISTEN; do sleep 1; done",
    )

    # Fail after the dual listener is active, so this exercises actual rollback.
    failed_handoff = harden(
        container,
        extra={
            "ssh_probe_identity_file": "{{ '/root/controller' if ssh_proof_port | int == 22 else '/root/disabled' }}",
        },
    )
    assert failed_handoff.returncode != 0
    assert "Restore the last verified configuration" in failed_handoff.stdout
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    assert ssh(container, 22).stdout.strip() == "0"
    assert ssh(container, 9876).returncode != 0

    result = harden(container)
    assert result.returncode == 0, result.stdout[-7000:] + result.stderr[-1000:]
    for key in ("controller", "operator"):
        assert ssh(container, 9876, key).stdout.strip() == "0"
    assert ssh(container, 9876, "disabled").returncode != 0
    assert ssh(container, 22).returncode != 0
    for user in ("root", "ssh-test-user"):
        policy = docker(
            "exec", container, "sshd", "-T", "-C", f"user={user},host=localhost,addr=127.0.0.1"
        ).stdout.splitlines()
        assert "authenticationmethods publickey" in policy
        assert "passwordauthentication no" in policy
        assert "kbdinteractiveauthentication no" in policy
        assert ["subsystem", "sftp", "/usr/lib/openssh/sftp-server"] in [line.split() for line in policy]
    keys_before = docker("exec", container, "cat", "/root/.ssh/authorized_keys").stdout
    again = harden(container, 9876)
    assert again.returncode == 0, again.stdout[-7000:] + again.stderr[-1000:]
    assert docker("exec", container, "cat", "/root/.ssh/authorized_keys").stdout == keys_before
    assert ssh(container, 9876).stdout.strip() == "0"
    assert ssh(container, 22).returncode != 0


def test_missing_external_sftp_refuses_before_changing_ssh_policy(ssh_target: str) -> None:
    container = ssh_target
    original = docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout
    docker("exec", container, "mv", "/usr/lib/openssh/sftp-server", "/usr/lib/openssh/sftp-server.disabled")
    rejected = harden(container)
    assert rejected.returncode != 0
    assert "Require the external SFTP server" in rejected.stdout, rejected.stdout[-4000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    assert ssh(container, 22).stdout.strip() == "0"


def test_sftp_writes_follow_the_account_login_shell(ssh_target: str) -> None:
    container = ssh_target
    result = harden(container)
    assert result.returncode == 0, result.stdout[-6000:] + result.stderr[-1000:]
    key_dir = "/home/ssh-test-user/.ssh"
    docker("exec", container, "mkdir", "-m", "700", key_dir)
    docker("exec", container, "cp", "/root/operator.pub", key_dir + "/authorized_keys")
    docker("exec", container, "chmod", "600", key_dir + "/authorized_keys")
    docker("exec", container, "chown", "-R", "ssh-test-user:ssh-test-user", key_dir)
    destination = "/home/ssh-test-user/sftp-proof"

    def upload(content: str) -> subprocess.CompletedProcess[str]:
        docker("exec", "-i", container, "tee", "/root/sftp-payload", input_text=content)
        return docker(
            "exec",
            "-i",
            container,
            "sftp",
            "-F",
            "/dev/null",
            "-P",
            "9876",
            "-b",
            "-",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=/root/known_hosts",
            "-o",
            "HostKeyAlias=127.0.0.1",
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            "/root/operator",
            "ssh-test-user@127.0.0.1",
            input_text=f"put /root/sftp-payload {destination}\n",
            check=False,
        )

    enabled = upload("enabled\n")
    assert enabled.returncode == 0, enabled.stderr
    assert docker("exec", container, "cat", destination).stdout == "enabled\n"
    docker("exec", container, "usermod", "--shell", "/bin/false", "ssh-test-user")
    blocked = upload("held\n")
    assert blocked.returncode != 0, "SFTP bypassed the disabled account login shell"
    assert docker("exec", container, "cat", destination).stdout == "enabled\n"
    docker("exec", container, "usermod", "--shell", "/bin/bash", "ssh-test-user")
    released = upload("released\n")
    assert released.returncode == 0, released.stderr
    assert docker("exec", container, "cat", destination).stdout == "released\n"


def test_ssh_is_admitted_only_from_the_allowlist(ssh_target: str) -> None:
    container = ssh_target
    original = docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout
    unset = harden(container, sources="")
    assert unset.returncode != 0
    assert "Set PRAHO_SSH_ALLOWED_CIDRS" in unset.stdout, unset.stdout[-4000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    world = harden(container, sources="127.0.0.1/32 0.0.0.0/0.0.0.0")
    assert world.returncode != 0
    assert "Refuse an SSH allowlist that admits the whole Internet" in world.stdout, world.stdout[-4000:]
    outside = harden(container, sources="192.0.2.0/24")
    assert outside.returncode != 0
    assert "Verify controller is within the SSH source allowlist" in outside.stdout, outside.stdout[-4000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original

    assert harden(container).returncode == 0
    # A server an earlier deploy left open to everyone, as every deploy did before the allowlist was fed.
    docker("exec", container, "ufw", "allow", "9876/tcp")
    docker("exec", container, "ufw", "allow", "9876")
    added = docker("exec", container, "ufw", "show", "added").stdout
    assert "ufw allow 9876/tcp" in added
    assert "ufw allow 9876\n" in added
    again = harden(container, 9876, sources="127.0.0.1/32 198.51.100.7/32")
    assert again.returncode == 0, again.stdout[-7000:] + again.stderr[-1000:]
    rules = [line for line in docker("exec", container, "ufw", "show", "added").stdout.splitlines() if "9876" in line]
    assert sorted(rules) == [
        "ufw allow from 127.0.0.1 to any port 9876 proto tcp",
        "ufw allow from 198.51.100.7 to any port 9876 proto tcp",
    ]
    assert ssh(container, 9876).stdout.strip() == "0"

    # Dropping a source from the list revokes its rule on the next run.
    shrunk = harden(container, 9876)
    assert shrunk.returncode == 0, shrunk.stdout[-7000:] + shrunk.stderr[-1000:]
    rules = [line for line in docker("exec", container, "ufw", "show", "added").stdout.splitlines() if "9876" in line]
    assert rules == ["ufw allow from 127.0.0.1 to any port 9876 proto tcp"]
    assert ssh(container, 9876).stdout.strip() == "0"


@pytest.mark.parametrize("before_activation", [False, True])
def test_rollback_timer_recovers_a_delayed_controller(ssh_target: str, before_activation: bool) -> None:
    container = ssh_target
    phase = ROOT / "deploy/ansible/roles/ssh-hardening/tasks/phase.yml"
    tasks = yaml.safe_load(phase.read_text())
    activation = next(index for index, task in enumerate(tasks) if task["name"].startswith("Activate staged"))
    # Start the exact transient rollback service synchronously, avoiding timer jitter.
    # In the before case the stale Ansible run then resumes its original activation task.
    tasks.insert(
        activation if before_activation else activation + 1,
        {
            "name": "Simulate rollback firing while controller is stalled",
            "ansible.builtin.command": {
                "argv": ["systemctl", "start", "praho-ssh-{{ ssh_snapshot.path | basename }}.service"]
            },
        },
    )
    docker(
        "exec", "-i", container, "tee", "/work/roles/ssh-hardening/tasks/phase.yml", input_text=yaml.safe_dump(tasks)
    )
    original = docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout
    result = harden(container, extra={"ssh_rollback_seconds": 60})
    assert result.returncode != 0
    assert "Simulate rollback firing" in result.stdout, result.stdout[-6000:]
    if before_activation:
        assert "refusing activation" in result.stdout, result.stdout[-6000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    assert ssh(container, 22).stdout.strip() == "0"
    assert ssh(container, 9876).returncode != 0
    states = docker("exec", container, "sh", "-c", "cat /var/lib/praho-ssh/rollback-*/state").stdout
    assert "rolled-back" in states


def test_application_python_and_postgresql_on_supported_ubuntu(ssh_target: str) -> None:
    container = ssh_target
    # A freshly cleaned image can retain a recent APT timestamp with no indexes.
    # Keep that state deterministic even when the local Docker image is old.
    docker("exec", container, "test", "-d", "/var/lib/apt/lists")
    docker("exec", container, "find", "/var/lib/apt/lists", "-mindepth", "1", "-delete")
    assert not docker("exec", container, "find", "/var/lib/apt/lists", "-mindepth", "1", "-print").stdout.strip()
    docker("exec", container, "mkdir", "-p", "/var/lib/apt/periodic")
    docker("exec", container, "touch", "/var/lib/apt/lists", "/var/lib/apt/periodic/update-success-stamp")
    native = ROOT / "deploy/ansible/roles/praho-native/tasks/main.yml"
    package_names = {
        "Create keyrings directory",
        "Download PostgreSQL GPG key",
        "Add PostgreSQL APT repository",
        "Install PostgreSQL 16",
    }
    from tests.native_role_helpers import native_tasks  # noqa: PLC0415

    package_tasks = [task for task in native_tasks(native) if task.get("name") in package_names]
    assert len(package_tasks) == len(package_names)
    playbook = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": True,
            "tasks": [
                {"ansible.builtin.include_role": {"name": "praho-native", "tasks_from": "runtime"}},
                *package_tasks,
            ],
        }
    ]
    docker("exec", "-i", container, "tee", "/work/runtime-test.yml", input_text=yaml.safe_dump(playbook))
    installed = docker(
        "exec",
        "-w",
        "/work",
        container,
        "/opt/controller/bin/ansible-playbook",
        "-i",
        "localhost,",
        "runtime-test.yml",
        check=False,
    )
    assert installed.returncode == 0, installed.stdout[-7000:] + installed.stderr[-1500:]
    postgres = docker("exec", container, "/usr/lib/postgresql/16/bin/postgres", "--version")
    assert "PostgreSQL) 16." in postgres.stdout
    python = docker("exec", container, "/opt/praho-python/bin/python3.13", "--version")
    assert python.stdout.startswith("Python 3.13.")
    # The Portal's separate identity must read the base interpreter outside /root.
    portal = docker(
        "exec",
        container,
        "runuser",
        "-u",
        "ssh-test-user",
        "--",
        "/opt/praho-python/bin/python3.13",
        "-c",
        "import ssl, sqlite3; print('runtime-readable')",
    )
    assert portal.stdout.strip() == "runtime-readable"


def test_swap_preparation_recovers_and_never_formats_existing_data(ssh_target: str) -> None:
    container = ssh_target
    script = "/work/roles/common/files/prepare-swap.sh"
    docker("exec", container, "mkdir", "-p", "/work/test-bin")
    # Overlayfs is deliberately unsupported. Stub that external filesystem query
    # to exercise allocation/format/recovery on disposable files, without swapon.
    fake_findmnt = "/work/test-bin/findmnt"
    docker("exec", "-i", container, "tee", fake_findmnt, input_text="#!/bin/sh\nprintf 'ext4\\n'\n")
    docker("exec", container, "chmod", "700", fake_findmnt)
    path = "/work/test-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

    def prepare() -> subprocess.CompletedProcess[str]:
        return docker("exec", "-e", f"PATH={path}", container, "bash", script, "32", check=False)

    docker("exec", "-i", container, "tee", "/work/victim", input_text="preserve me")
    docker("exec", container, "ln", "-s", "/work/victim", "/swapfile")
    assert prepare().returncode != 0
    assert docker("exec", container, "cat", "/work/victim").stdout == "preserve me"
    docker("exec", container, "rm", "/swapfile")
    docker("exec", "-i", container, "tee", "/swapfile", input_text="unrelated file")
    docker("exec", container, "chmod", "600", "/swapfile")
    assert prepare().returncode != 0
    assert docker("exec", container, "cat", "/swapfile").stdout == "unrelated file"
    docker("exec", container, "rm", "/swapfile")

    # Interrupted/failed formatting leaves one bounded file, which a retry resumes.
    docker("exec", "-i", container, "tee", "/work/test-bin/mkswap", input_text="#!/bin/sh\nexit 99\n")
    docker("exec", container, "chmod", "700", "/work/test-bin/mkswap")
    assert prepare().returncode == 99
    assert docker("exec", container, "stat", "-c", "%s", "/var/lib/praho-swap/pending").stdout.strip() == str(
        32 * 1024**2
    )
    assert docker("exec", container, "test", "-e", "/swapfile", check=False).returncode != 0
    docker("exec", container, "rm", "/work/test-bin/mkswap")
    created = prepare()
    assert created.returncode == 0, created.stderr
    assert created.stdout.strip() == "created"
    uuid = docker("exec", container, "blkid", "-p", "-s", "UUID", "-o", "value", "/swapfile").stdout
    repeated = prepare()
    assert repeated.returncode == 0 and repeated.stdout.strip() == "existing"
    assert docker("exec", container, "blkid", "-p", "-s", "UUID", "-o", "value", "/swapfile").stdout == uuid
    assert docker("exec", container, "test", "-e", "/var/lib/praho-swap/pending", check=False).returncode != 0

    # A failed kernel activation must not put a broken swap entry into fstab.
    fstab = docker("exec", container, "cat", "/etc/fstab").stdout
    docker(
        "exec",
        "-i",
        container,
        "tee",
        "/work/test-bin/swapon",
        input_text=('#!/bin/sh\nif [ "$1" = "--show=NAME" ]; then exit 0; fi\nexit 77\n'),
    )
    docker("exec", container, "chmod", "700", "/work/test-bin/swapon")
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {"swap_size_mb": 32},
            "environment": {"PATH": path},
            "tasks": [{"ansible.builtin.include_role": {"name": "common", "tasks_from": "swap"}}],
        }
    ]
    docker("exec", "-i", container, "tee", "/work/swap-test.yml", input_text=yaml.safe_dump(play))
    activation = docker(
        "exec",
        "-w",
        "/work",
        container,
        "/opt/controller/bin/ansible-playbook",
        "-i",
        "localhost,",
        "swap-test.yml",
        check=False,
    )
    assert activation.returncode != 0
    assert "Activate the swap file before making it persistent" in activation.stdout
    assert docker("exec", container, "cat", "/etc/fstab").stdout == fstab


def test_swap_retry_counts_only_unallocated_bytes(ssh_target: str) -> None:
    container = ssh_target
    docker("exec", container, "mkdir", "-p", "/work/test-bin", "/var/lib/praho-swap")
    docker("exec", container, "chmod", "700", "/var/lib/praho-swap")
    docker("exec", "-i", container, "tee", "/work/test-bin/findmnt", input_text="#!/bin/sh\nprintf 'ext4\\n'\n")
    docker("exec", container, "chmod", "700", "/work/test-bin/findmnt")
    path = "/work/test-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    # Already allocated extents are reflected in df's remaining free bytes.
    # Sparse logical bytes must not receive credit for unallocated physical space.
    cases = (
        (16, 16, 1048, True),
        (32, 32, 1040, True),
        (0, 0, 1040, False),
        (16, 16, 1032, False),
        (0, 32, 1040, False),
    )
    for allocated_mb, logical_mb, available_mb, succeeds in cases:
        docker("exec", container, "touch", "/var/lib/praho-swap/pending")
        docker("exec", container, "chmod", "600", "/var/lib/praho-swap/pending")
        if allocated_mb:
            docker("exec", container, "fallocate", "-l", str(allocated_mb * 1024**2), "/var/lib/praho-swap/pending")
        if logical_mb > allocated_mb:
            docker("exec", container, "truncate", "-s", str(logical_mb * 1024**2), "/var/lib/praho-swap/pending")
        docker(
            "exec",
            "-i",
            container,
            "tee",
            "/work/test-bin/df",
            input_text=(f"#!/bin/sh\nprintf 'Avail\\n{available_mb * 1024**2}\\n'\n"),
        )
        docker("exec", container, "chmod", "700", "/work/test-bin/df")
        prepared = docker(
            "exec",
            "-e",
            f"PATH={path}",
            container,
            "bash",
            "/work/roles/common/files/prepare-swap.sh",
            "32",
            check=False,
        )
        if succeeds:
            assert prepared.returncode == 0, prepared.stdout + prepared.stderr
            assert docker("exec", container, "stat", "-c", "%s", "/swapfile").stdout.strip() == str(32 * 1024**2)
            assert (
                docker("exec", container, "blkid", "-p", "-s", "TYPE", "-o", "value", "/swapfile").stdout.strip()
                == "swap"
            )
            docker("exec", container, "rm", "/swapfile")
        else:
            assert prepared.returncode != 0
            assert "leave at least 1 GiB free" in prepared.stderr
            assert docker("exec", container, "test", "-e", "/swapfile", check=False).returncode != 0
            assert docker("exec", container, "stat", "-c", "%s", "/var/lib/praho-swap/pending").stdout.strip() == str(
                logical_mb * 1024**2
            )
            docker("exec", container, "rm", "/var/lib/praho-swap/pending")


GATEWAY_COMMAND = "sudo -n /usr/local/libexec/praho-crowdsec-gateway"


def gateway_forcecommand(container: str) -> list[str]:
    context = docker(
        "exec", container, "/usr/sbin/sshd", "-T", "-C", "user=praho-crowdsec,host=localhost,addr=127.0.0.1"
    ).stdout
    return [line for line in context.splitlines() if line.startswith("forcecommand ")]


def adopt_gateway_principal(container: str, key_file: str) -> None:
    """The account and key the CrowdSec role leaves behind, without the rest of the role."""
    docker(
        "exec", container, "useradd", "--system", "--no-create-home", "--home-dir", "/home/praho-crowdsec",
        "--shell", "/bin/sh", "praho-crowdsec",
    )  # fmt: skip
    docker("exec", container, "mkdir", "-p", "/home/praho-crowdsec/.ssh")
    public = docker("exec", container, "cat", "/root/operator.pub").stdout
    line = f'restrict,command="{GATEWAY_COMMAND}" {public}'
    docker("exec", "-i", container, "tee", f"/home/praho-crowdsec/{key_file}", input_text=line)
    docker("exec", container, "chown", "-R", "root:root", "/home/praho-crowdsec")
    docker("exec", container, "chmod", "755", "/home/praho-crowdsec", "/home/praho-crowdsec/.ssh")


@pytest.mark.parametrize("ssh_target", ["26.04"], indirect=True)
def test_deploys_keep_an_adopted_gateway_restriction_until_it_is_withdrawn(ssh_target: str) -> None:
    container = ssh_target
    # Both key files are effective and the live gateway key is only in the secondary one.
    docker("exec", container, "rm", "/root/.ssh/authorized_keys2")
    docker(
        "exec", container, "sed", "-i",
        "s|^AuthorizedKeysFile .ssh/authorized_keys$|AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2|",
        "/etc/ssh/sshd_config",
    )  # fmt: skip
    docker("exec", container, "systemctl", "restart", "ssh.socket", "ssh.service")
    adopt_gateway_principal(container, ".ssh/authorized_keys2")

    # A native deploy passes no gateway variable at all.
    deployed = harden(container)
    assert deployed.returncode == 0, deployed.stdout[-7000:] + deployed.stderr[-1000:]
    assert gateway_forcecommand(container) == ["forcecommand " + GATEWAY_COMMAND]

    # Platform's base profile passes an explicit false: refused before anything changes.
    before = docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout
    base = harden(container, 9876, extra={"ssh_crowdsec_gateway_enabled": False})
    assert base.returncode != 0
    assert "adopted on this host" in base.stdout, base.stdout[-6000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == before

    # Withdrawal is refused while any effective key file still holds a key.
    withdraw = {"ssh_crowdsec_gateway_enabled": False, "ssh_crowdsec_gateway_withdraw": True}
    early = harden(container, 9876, extra=withdraw)
    assert early.returncode != 0
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == before

    # A deleted account alone never withdraws it: the key file and the managed block remain evidence.
    docker("exec", container, "userdel", "praho-crowdsec")
    redeployed = harden(container, 9876)
    assert redeployed.returncode == 0, redeployed.stdout[-7000:] + redeployed.stderr[-1000:]
    assert gateway_forcecommand(container) == ["forcecommand " + GATEWAY_COMMAND]

    # A real installed host keeps the account and the CrowdSec installation marker after withdrawal.
    docker(
        "exec", container, "useradd", "--system", "--no-create-home", "--home-dir", "/home/praho-crowdsec",
        "--shell", "/bin/sh", "praho-crowdsec",
    )  # fmt: skip
    docker("exec", container, "mkdir", "-p", "/var/lib/praho-crowdsec")
    docker("exec", "-i", container, "tee", "/var/lib/praho-crowdsec/installation.json", input_text="{}\n")
    docker("exec", container, "rm", "/home/praho-crowdsec/.ssh/authorized_keys2")
    withdrawn = harden(container, 9876, extra=withdraw)
    assert withdrawn.returncode == 0, withdrawn.stdout[-7000:] + withdrawn.stderr[-1000:]
    assert gateway_forcecommand(container) == ["forcecommand none"]
    assert ssh(container, 9876).stdout.strip() == "0"

    # The withdrawal holds for the next ordinary deploy and for a base-profile run.
    for extra in (None, {"ssh_crowdsec_gateway_enabled": False}):
        after = harden(container, 9876, extra=extra)
        assert after.returncode == 0, after.stdout[-7000:] + after.stderr[-1000:]
        assert gateway_forcecommand(container) == ["forcecommand none"]

    # Adopting again restores the block and clears the withdrawal.
    readopted = harden(container, 9876, extra={"ssh_crowdsec_gateway_enabled": True})
    assert readopted.returncode == 0, readopted.stdout[-7000:] + readopted.stderr[-1000:]
    assert gateway_forcecommand(container) == ["forcecommand " + GATEWAY_COMMAND]
    marker = docker("exec", container, "test", "-e", "/var/lib/praho-ssh/crowdsec-gateway-withdrawn", check=False)
    assert marker.returncode != 0


@pytest.mark.parametrize("ssh_target", ["26.04"], indirect=True)
def test_a_failed_gateway_proof_rolls_the_phase_back_before_commit(ssh_target: str) -> None:
    container = ssh_target
    adopt_gateway_principal(container, ".ssh/authorized_keys")
    proof = "/work/roles/ssh-hardening/tasks/gateway_proof.yml"
    tampered = docker("exec", container, "cat", proof).stdout.replace("'permittty no'", "'permittty yes'")
    docker("exec", "-i", container, "tee", proof, input_text=tampered)
    original = docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout
    result = harden(container)
    assert result.returncode != 0
    assert "differs from the decided restriction" in result.stdout, result.stdout[-6000:]
    assert docker("exec", container, "cat", "/etc/ssh/sshd_config").stdout == original
    assert ssh(container, 22).stdout.strip() == "0"
    states = docker("exec", container, "sh", "-c", "cat /var/lib/praho-ssh/rollback-*/state").stdout
    assert "rolled-back" in states


GATEWAY_STUB = """#!/bin/sh
# Records what the key's forced command delivered; stands in for the pinned gateway helper.
call="/var/lib/gateway-stub/$(date +%s%N)"
env > "$call.env"
cat > "$call.stdin"
echo stub-ok
"""
# The exact sudoers grant the CrowdSec role installs (apps.provisioning.crowdsec_policy.GATEWAY_SUDO).
GATEWAY_SUDOERS = (
    "Defaults:praho-crowdsec env_reset\n"
    'Defaults:praho-crowdsec secure_path="/usr/sbin:/usr/bin:/sbin:/bin"\n'
    'Defaults:praho-crowdsec env_keep = "SSH_ORIGINAL_COMMAND"\n'
    "Defaults:praho-crowdsec !env_check\n"
    'praho-crowdsec ALL=(root) NOPASSWD: /usr/local/libexec/praho-crowdsec-gateway ""\n'
)
GATEWAY_SSH = [
    "ssh", "-F", "/dev/null", "-p", "9876", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
    "-o", "UserKnownHostsFile=/root/known_hosts", "-o", "HostKeyAlias=127.0.0.1", "-o", "IdentitiesOnly=yes",
    "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=3", "-i", "/root/operator",
]  # fmt: skip
ABUSE_PROBE = r"""set -u
ssh_gateway() { ssh -F /dev/null -p 9876 -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/root/known_hosts -o HostKeyAlias=127.0.0.1 -o IdentitiesOnly=yes \
  -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=3 -i /root/operator "$@" praho-crowdsec@127.0.0.1; }
python3 -I -c "import http.server,socketserver;socketserver.TCPServer(('127.0.0.1',8099),http.server.SimpleHTTPRequestHandler).serve_forever()" &
python3 -I -c "import socket,os;p='/tmp/target.sock';os.path.exists(p) and os.unlink(p);s=socket.socket(socket.AF_UNIX);s.bind(p);s.listen();c,_=s.accept();c.sendall(b'unix-reached');c.close()" &
sleep 1
reached() { python3 -I -c "import socket,sys
try:
 s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=2);s.sendall(b'GET / HTTP/1.0\r\n\r\n');d=s.recv(64)
except OSError: d=b''
print('REACHED' if d else 'closed')" "$1"; }
for spec in "-L 8100:127.0.0.1:8099" "-L 8102:/tmp/target.sock"; do
  port=${spec#-L }; port=${port%%:*}
  ssh_gateway -N $spec < /dev/null & pid=$!
  sleep 2
  echo "forward $spec: $(reached "$port")"
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
done
ssh_gateway -N -o ExitOnForwardFailure=yes -R 8101:127.0.0.1:8099 < /dev/null; echo "remote forward rc: $?"
echo "remote forward port: $(reached 8101)"
"""


@pytest.mark.parametrize("ssh_target", ["26.04"], indirect=True)
def test_the_pinned_gateway_key_alone_only_starts_the_gateway(ssh_target: str) -> None:  # noqa: PLR0915 -- one channel per abuse attempt
    """H1 regression: with sshd's Match block lost, the role's key line still cannot do anything else."""
    container = ssh_target
    hardened = harden(container, extra={"ssh_crowdsec_gateway_enabled": True})
    assert hardened.returncode == 0, hardened.stdout[-7000:] + hardened.stderr[-1000:]
    adopt_gateway_principal(container, ".ssh/authorized_keys")
    docker("exec", container, "mkdir", "-p", "/var/lib/gateway-stub", "/usr/local/libexec")
    docker("exec", "-i", container, "tee", "/usr/local/libexec/praho-crowdsec-gateway", input_text=GATEWAY_STUB)
    docker("exec", container, "chmod", "0755", "/usr/local/libexec/praho-crowdsec-gateway")
    docker("exec", "-i", container, "tee", "/etc/sudoers.d/praho-crowdsec", input_text=GATEWAY_SUDOERS)
    docker("exec", container, "chmod", "0440", "/etc/sudoers.d/praho-crowdsec")
    # Inside the container; /tmp is the one place the gateway account could write it, so a run would show.
    marker = "/tmp/user-rc-ran"  # noqa: S108
    docker("exec", "-i", container, "tee", "/home/praho-crowdsec/.ssh/rc", input_text=f"#!/bin/sh\ntouch {marker}\n")
    docker("exec", container, "chmod", "0755", "/home/praho-crowdsec/.ssh/rc")
    # Lose the Match block, as every native deploy did before the restriction was kept.
    docker(
        "exec", container, "python3", "-I", "-c",
        "import re,pathlib;p=pathlib.Path('/etc/ssh/sshd_config');"
        "p.write_text(re.sub(r'# BEGIN PRAHO CROWDSEC GATEWAY.*?# END PRAHO CROWDSEC GATEWAY\\n','',p.read_text(),flags=re.S))",
    )  # fmt: skip
    docker("exec", container, "systemctl", "restart", "ssh.socket", "ssh.service")
    assert gateway_forcecommand(container) == ["forcecommand none"]

    def calls() -> list[tuple[str, str]]:
        listing = docker("exec", container, "sh", "-c", "ls /var/lib/gateway-stub/*.env 2>/dev/null || true").stdout
        found = []
        for env_file in sorted(listing.split()):
            stdin_file = env_file.removesuffix(".env") + ".stdin"
            found.append(
                (docker("exec", container, "cat", env_file).stdout, docker("exec", container, "cat", stdin_file).stdout)
            )
        docker("exec", container, "sh", "-c", "rm -f /var/lib/gateway-stub/*")
        return found

    def gateway(*options: str, command: str = "", stdin: str = "") -> subprocess.CompletedProcess[str]:
        remote = [command] if command else []
        return docker(
            "exec", "-i", container, *GATEWAY_SSH, *options, "praho-crowdsec@127.0.0.1", *remote,
            input_text=stdin, check=False,
        )  # fmt: skip

    # A valid request (shell request, JSON on stdin) still reaches the helper.
    request = '{"protocol":1,"operation":"health"}'
    valid = gateway("-T", stdin=request)
    assert "stub-ok" in valid.stdout, valid.stderr
    [(environment, delivered)] = calls()
    assert delivered == request
    assert "SSH_ORIGINAL_COMMAND" not in environment

    # Exec requests, with a command or with valid JSON, run the helper and never the command.
    for command in ("id", request):
        result = gateway(command=command)
        assert "uid=" not in result.stdout and "stub-ok" in result.stdout, (command, result.stdout, result.stderr)
        [(environment, _delivered)] = calls()
        assert "SSH_ORIGINAL_COMMAND=" + command in environment  # the real helper refuses on this
    # Raw shell input is only stdin to the helper.
    shell = gateway("-T", stdin="id\nexit\n")
    assert "uid=" not in shell.stdout
    [(_environment, delivered)] = calls()
    assert delivered == "id\nexit\n"
    # A subsystem request starts the helper, not sftp-server.
    subsystem = gateway("-T", "-s", command="sftp")
    assert "stub-ok" in subsystem.stdout and len(calls()) == 1
    # No PTY.
    pty = gateway("-tt", command="id")
    assert "uid=" not in pty.stdout
    assert "PTY allocation request failed" in pty.stderr, pty.stderr
    calls()
    # No agent or X11 forwarding, and no injected environment: sudo resets it and sshd accepts only LANG/LC_*.
    agent = docker(
        "exec",
        container,
        "sh",
        "-c",
        "eval $(ssh-agent -s) >/dev/null && ssh-add /root/controller 2>/dev/null; echo $SSH_AUTH_SOCK",
    ).stdout.strip()
    injected = docker(
        "exec", "-i", "-e", f"SSH_AUTH_SOCK={agent}", "-e", "DISPLAY=localhost:0", container, *GATEWAY_SSH,
        "-T", "-A", "-X",
        "-o", "SetEnv=LC_PRAHO_INJECTED=1 LD_PRELOAD=/tmp/injected.so", "-o", "SendEnv=LC_*",
        "praho-crowdsec@127.0.0.1", input_text=request, check=False,
    )  # fmt: skip
    assert "stub-ok" in injected.stdout, injected.stderr
    [(environment, _delivered)] = calls()
    for variable in ("SSH_AUTH_SOCK", "DISPLAY", "LC_PRAHO_INJECTED", "LD_PRELOAD"):
        assert f"{variable}=" not in environment, variable
    # restrict disables ~/.ssh/rc.
    assert docker("exec", container, "test", "-e", marker, check=False).returncode != 0
    # No TCP or Unix-socket forwarding in either direction.
    docker("exec", "-i", container, "tee", "/root/abuse-probe.sh", input_text=ABUSE_PROBE)
    probe = docker("exec", container, "bash", "/root/abuse-probe.sh", check=False)
    assert "forward -L 8100:127.0.0.1:8099: closed" in probe.stdout, probe.stdout + probe.stderr
    assert "forward -L 8102:/tmp/target.sock: closed" in probe.stdout, probe.stdout + probe.stderr
    assert "remote forward rc: 0" not in probe.stdout, probe.stdout
    assert "remote forward port: closed" in probe.stdout, probe.stdout


# Ubuntu 26.04 hosts run sudo-rs by default; classic sudo is the other alternative. Pinned in the fixture image.
SUDO_IMPLEMENTATIONS = {"sudo-rs": "/usr/lib/cargo/bin/sudo", "classic": "/usr/bin/sudo.ws"}
SUDO_VERSIONS = {"sudo-rs": "sudo-rs 0.2.13", "classic": "Sudo version 1.9.17"}
SUDO_PATHS = {
    "sudo-rs": lambda _container: "/usr/sbin:/usr/bin:/sbin:/bin",
    "classic": lambda container: (
        docker("exec", container, "sh", "-c", '. /etc/environment && printf %s "$PATH"').stdout
    ),
}
SUDO_PROBE_STUB = '#!/bin/sh\necho "uid=$(id -u) args=$#"\nenv\n'


def _role_sudoers() -> str:
    from jinja2 import Environment, StrictUndefined  # noqa: PLC0415 -- only this probe renders a role template

    environment = Environment(
        trim_blocks=True,
        keep_trailing_newline=True,
        autoescape=False,  # noqa: S701 -- exact plaintext sudoers, no HTML
        undefined=StrictUndefined,
    )
    return environment.from_string((ROOT / "deploy/ansible/roles/crowdsec/templates/sudoers.j2").read_text()).render()


@pytest.mark.parametrize("ssh_target", ["26.04"], indirect=True)
@pytest.mark.parametrize("implementation", sorted(SUDO_IMPLEMENTATIONS))
def test_gateway_sudoers_contract_holds_under_classic_sudo_and_sudo_rs(ssh_target: str, implementation: str) -> None:
    container = ssh_target
    binary = SUDO_IMPLEMENTATIONS[implementation]
    selected = docker("exec", container, "update-alternatives", "--set", "sudo", binary, check=False)
    assert selected.returncode == 0, selected.stderr
    assert docker("exec", container, "readlink", "-f", "/usr/bin/sudo").stdout.strip() == binary
    version = docker("exec", container, "sudo", "--version").stdout.splitlines()[0]
    assert version.startswith(SUDO_VERSIONS[implementation]), version
    docker("exec", container, "sh", "-c", "id praho-crowdsec || useradd --system --create-home praho-crowdsec")
    docker("exec", container, "mkdir", "-p", "/usr/local/libexec")
    docker("exec", "-i", container, "tee", "/usr/local/libexec/praho-crowdsec-gateway", input_text=SUDO_PROBE_STUB)
    docker("exec", container, "chmod", "0755", "/usr/local/libexec/praho-crowdsec-gateway")
    docker("exec", "-i", container, "tee", "/etc/sudoers.d/praho-crowdsec", input_text=_role_sudoers())
    docker("exec", container, "chmod", "0440", "/etc/sudoers.d/praho-crowdsec")
    checked = docker("exec", container, "visudo", "-cf", "/etc/sudoers.d/praho-crowdsec", check=False)
    assert checked.returncode == 0, checked.stdout + checked.stderr

    def as_gateway(*command: str) -> subprocess.CompletedProcess[str]:
        hostile = (
            "PATH=/tmp/hostile:/usr/local/bin:/usr/bin:/bin",
            "SSH_ORIGINAL_COMMAND=ssh-request-marker",
            "LD_PRELOAD=/tmp/hostile.so",
            "LANG=hostile-locale",
            "LC_ALL=hostile-locale",
            "PYTHONPATH=/tmp/hostile",
            "BASH_ENV=/tmp/hostile.sh",
            "IFS=x",
        )
        return docker(
            "exec", container, "runuser", "-u", "praho-crowdsec", "--", "env", "-i", *hostile, "sudo", "-n", *command,
            check=False,
        )  # fmt: skip

    granted = as_gateway("/usr/local/libexec/praho-crowdsec-gateway")
    assert granted.returncode == 0, granted.stderr
    lines = granted.stdout.splitlines()
    assert lines[0] == "uid=0 args=0"
    environment = dict(line.split("=", 1) for line in lines[1:] if "=" in line)
    assert environment["SSH_ORIGINAL_COMMAND"] == "ssh-request-marker"
    # The caller's PATH never arrives. sudo-rs applies the grant's secure_path; classic sudo on Ubuntu then
    # lets pam_env (/etc/pam.d/sudo) replace it with /etc/environment's root-owned PATH. The gateway runs only
    # absolute executables with its own fixed child PATH, so either value is safe.
    assert "/tmp/hostile" not in environment["PATH"]  # noqa: S108 -- the caller-supplied marker directory
    assert environment["PATH"] == SUDO_PATHS[implementation](container), (implementation, environment["PATH"])
    for hostile in ("LD_PRELOAD", "LANG", "LC_ALL", "PYTHONPATH", "BASH_ENV"):
        assert hostile not in environment, (implementation, hostile)
    for refused in (("/usr/local/libexec/praho-crowdsec-gateway", "extra"), ("/usr/bin/id",)):
        attempt = as_gateway(*refused)
        assert attempt.returncode != 0 and "uid=" not in attempt.stdout, (implementation, refused, attempt.stdout)
