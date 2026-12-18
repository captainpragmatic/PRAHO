"""The etckeeper role with the real package on supported Ubuntu (#777, ADR-0077)."""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml
from test_ssh_hardening_docker import ROOT, docker, ssh_target

__all__ = ["ssh_target"]
pytestmark = pytest.mark.docker

COMMON_BASE = ROOT / "services/platform/infrastructure/ansible/playbooks/common_base.yml"
BEFORE = "Record configuration changes made before this run"
AFTER = "Record this run's configuration changes"
INCLUDE = "Keep /etc under version control"
PEM = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
CERT = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
SECRETS = (
    "/etc/ssl/virtualmin/1/ssl.key",
    "/etc/ssl/virtualmin/1/ssl.everything",
    "/etc/webmin/miniserv.pem",
    "/etc/praho/keys/crowdsec",
)


def sh(container: str, script: str, *, check: bool = True) -> str:
    result = docker("exec", container, "sh", "-c", script, check=False)
    if check:
        assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
    return result.stdout


def common_base_task(name: str) -> dict[str, Any]:
    tasks = yaml.safe_load(COMMON_BASE.read_text())[0]["tasks"]
    matches = [task for task in tasks if task.get("name") == name]
    assert len(matches) == 1, name
    return matches[0]


def play(container: str, tasks: list[dict[str, Any]], run_id: str, *, check_mode: bool = False):
    playbook = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}]
    docker("exec", "-i", container, "tee", "/work/etckeeper-test.yml", input_text=yaml.safe_dump(playbook))
    docker("exec", "-i", container, "tee", "/work/etckeeper-vars.json", input_text=json.dumps({"praho_run_id": run_id}))
    return docker(
        "exec",
        "-w",
        "/work",
        container,
        "/opt/controller/bin/ansible-playbook",
        "-i",
        "localhost,",
        "-e",
        "@/work/etckeeper-vars.json",
        *(["--check"] if check_mode else []),
        "etckeeper-test.yml",
        check=False,
    )


def prepare(container: str) -> None:
    sh(container, "apt-get update -qq")
    sh(
        container,
        "mkdir -p /etc/ssl/virtualmin/1 /etc/webmin /etc/praho/keys"
        f" && printf '%s' '{PEM}' | tee {' '.join(SECRETS)} >/dev/null"
        f" && printf '%s' '{CERT}' > /etc/ssl/virtualmin/1/ssl.combined",
    )


def role(bracket: str = "") -> list[dict[str, Any]]:
    task: dict[str, Any] = {"ansible.builtin.include_role": {"name": "etckeeper"}}
    if bracket:
        task["vars"] = {"etckeeper_bracket_playbook": bracket}
    return [task]


def history(container: str) -> list[str]:
    return sh(container, "git -C /etc log --all -m --name-only --format=").split()


def subjects(container: str) -> list[str]:
    return sh(container, "git -C /etc log --format=%s").splitlines()


def keys_stay_out_for_every_writer(container: str) -> None:
    # Any writer (here etckeeper itself, as the apt hook and the daily timer call it) keeps an unlisted key out and
    # commits the rest: failing the commit would fail apt and every PRAHO operation over one stray key.
    sh(container, f"printf '%s' '{PEM}' > /etc/unlisted.pem && echo kept > /etc/unlisted.conf")
    kept_out = docker("exec", container, "etckeeper", "commit", "unlisted", check=False)
    assert kept_out.returncode == 0, kept_out.stderr
    assert "kept unlisted.pem out of /etc history" in kept_out.stderr
    assert "unlisted.conf" in sh(container, "git -C /etc ls-files")
    assert "unlisted.pem" not in history(container)
    assert "unlisted.pem" not in sh(container, "git -C /etc status --porcelain")
    assert "/unlisted.pem" in sh(container, "cat /etc/.git/info/exclude").splitlines()
    assert "unlisted.pem" in sh(container, "cat /var/lib/praho-etckeeper/refused-keys")

    # A hand-run git commit goes through the repository's pre-commit hook, which runs the same guard.
    sh(container, f"printf '%s' '{PEM}' > /etc/direct.pem && git -C /etc add -f direct.pem")
    direct = docker(
        "exec", container, "git", "-C", "/etc", "-c", "user.name=root", "-c", "user.email=root@node.test",
        "commit", "-m", "direct", check=False,
    )
    assert "kept direct.pem out of /etc history" in direct.stderr
    assert "direct.pem" not in history(container)

    # apt's own pre/post commits keep a stray key out and apt succeeds.
    sh(container, f"printf '%s' '{PEM}' > /etc/stray.pem")
    apt = docker(
        "exec", "-e", "DEBIAN_FRONTEND=noninteractive", container, "apt-get", "install", "--reinstall", "-y", "-qq",
        "quota", check=False,
    )
    assert apt.returncode == 0, apt.stdout[-3000:] + apt.stderr[-3000:]
    assert "stray.pem" not in history(container)
    assert "stray.pem" in sh(container, "cat /var/lib/praho-etckeeper/refused-keys")


def test_the_role_keeps_every_private_key_out_and_converges(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    first = play(container, role(), "r1")
    assert first.returncode == 0, first.stdout[-6000:]
    paths = history(container)
    for secret in (*SECRETS, "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key"):
        assert secret.removeprefix("/etc/") not in paths, secret
    assert "ssl/virtualmin/1/ssl.combined" in paths
    assert "ssh/ssh_host_ed25519_key.pub" in paths
    assert sh(container, "find /etc/.git /etc/.etckeeper -perm /077") == ""
    assert sh(container, "git -C /etc status --porcelain") == ""
    assert subjects(container)[0] == "praho: etckeeper-role r1"
    assert sh(container, "systemctl is-enabled etckeeper.timer").strip() == "enabled"

    commits = len(subjects(container))
    second = play(container, role(), "r2")
    assert second.returncode == 0, second.stdout[-6000:]
    assert len(subjects(container)) == commits
    assert sh(container, "git -C /etc status --porcelain") == ""

    keys_stay_out_for_every_writer(container)
    commits = len(subjects(container))

    # A change to mode alone is recorded, and a run's boundaries reach the journal with the real package.
    sh(container, "chmod 600 /etc/hostname")
    before = sh(container, "/usr/local/sbin/praho-etckeeper-commit before virtualmin_quota.yml r3")
    assert before.startswith("praho-etckeeper: committed before")
    assert "refused-keys=" in before
    sh(container, "echo quota > /etc/praho-quota-test")
    after = sh(container, "/usr/local/sbin/praho-etckeeper-commit after virtualmin_quota.yml r3")
    assert after.startswith("praho-etckeeper: committed after")
    assert subjects(container)[:2] == ["praho: virtualmin_quota.yml r3", "praho: before virtualmin_quota.yml r3"]
    assert sh(container, "git -C /etc show --name-only --format= HEAD~1").split() == [".etckeeper"]
    assert sh(container, "find /etc/.git /etc/.etckeeper -perm /077") == ""
    journal = sh(container, "cat /var/lib/praho-etckeeper/journal").splitlines()
    assert [line.split()[1:4] for line in journal[-2:]] == [
        ["before", "virtualmin_quota.yml", "r3"],
        ["after", "virtualmin_quota.yml", "r3"],
    ]

    # Check mode (the #771 drift runs) never commits: neither the brackets nor the installed role.
    sh(container, "echo check-mode > /etc/praho-check-mode-test")
    commits = len(subjects(container))
    brackets = play(container, [common_base_task(BEFORE), common_base_task(AFTER)], "r4", check_mode=True)
    assert brackets.returncode == 0, brackets.stdout[-6000:]
    installed = play(container, role(), "r5", check_mode=True)
    assert installed.returncode == 0, installed.stdout[-6000:]
    assert len(subjects(container)) == commits
    assert "praho-check-mode-test" in sh(container, "git -C /etc status --porcelain")


def test_the_first_deploy_closes_the_run_that_installs_etckeeper(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    include = common_base_task(INCLUDE)
    tasks = [common_base_task(BEFORE), include, common_base_task(AFTER)]
    assert include["ansible.builtin.include_role"]["name"] == "etckeeper"
    first = play(container, tasks, "first")
    assert first.returncode == 0, first.stdout[-6000:]
    assert subjects(container)[:2] == [
        "praho: common_base.yml first (before etckeeper existed)",
        "Initial commit",
    ]
    assert sh(container, "ls /var/lib/praho-etckeeper/runs") == ""
    assert sh(container, "git -C /etc status --porcelain") == ""

    commits = len(subjects(container))
    second = play(container, tasks, "second")
    assert second.returncode == 0, second.stdout[-6000:]
    assert len(subjects(container)) == commits


def test_an_existing_history_holding_a_key_is_refused(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    sh(container, "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git etckeeper >/dev/null")
    assert "ssl/virtualmin/1/ssl.key" in history(container)
    refused = play(container, role(), "r1")
    assert refused.returncode != 0
    assert "secret paths are in the /etc history or index" in refused.stdout


def test_check_mode_on_a_fresh_host_changes_nothing(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    checked = play(container, role(), "r1", check_mode=True)
    assert checked.returncode == 0, checked.stdout[-6000:]
    assert sh(container, "test -e /etc/.git && echo present || echo absent").strip() == "absent"
    assert docker("exec", container, "dpkg", "-s", "etckeeper", check=False).returncode != 0
