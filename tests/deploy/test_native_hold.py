"""Failure recovery keeps the Platform's business workers and its backup schedule off until the launcher resumes."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from fixture_images import fixture_image

ROOT = Path(__file__).resolve().parents[2]
HOLD = ROOT / "deploy/ansible/playbooks/native-hold.yml"
DOCKER = shutil.which("docker") or "docker"
UNITS = ["praho-qcluster.service", "praho-backup.timer"]
DISCOVER = "Discover the units failure recovery holds"
DISABLE = "Keep business workers and backup scheduling disabled"


def tasks() -> dict[str, dict[str, Any]]:
    return {task["name"]: task for task in yaml.safe_load(HOLD.read_text())[0]["tasks"]}


def installed(*names: str) -> dict[str, list[str]]:
    """What `systemctl list-unit-files --no-legend` prints for these unit files."""
    return {"stdout_lines": [f"{name} enabled enabled" for name in names]}


@pytest.mark.parametrize("present", [[], ["praho-qcluster.service"], UNITS])
def test_recovery_disables_every_installed_unit_the_timer_included(present: list[str]) -> None:
    # service_facts lists .service units only, so a timer behind it was never disabled: a backup could then run
    # against a half-deployed host.
    found = tasks()
    assert "service_facts" not in found[DISCOVER]
    disable = found[DISABLE]
    assert disable["loop"] == UNITS
    assert (disable["systemd"]["state"], disable["systemd"]["enabled"]) == ("stopped", False)
    for unit in UNITS:
        variables = {"item": unit, "native_recovery_services": installed(*present)}
        rendered = Templar(loader=DataLoader(), variables=variables).template(
            trust_as_template("{{ " + disable["when"] + " }}")
        )
        assert rendered is (unit in present), unit


RAN = {"stdout": "", "stdout_lines": [], "end": "2026-12-29 23:50:00.000000"}


@pytest.mark.parametrize(
    ("result", "fails"),
    [
        ({**RAN, "rc": 0, "stderr": ""}, False),
        ({**RAN, "rc": 1, "stderr": ""}, False),  # no unit file matched
        ({**RAN, "rc": 1, "stderr": "Failed to connect to bus: No such file or directory"}, True),
        ({**RAN, "rc": 4, "stderr": ""}, True),
        ({"failed": True, "rc": 1, "module_stderr": "Traceback", "msg": "MODULE FAILURE"}, True),  # never ran
    ],
)
def test_recovery_fails_when_systemd_cannot_say_which_units_are_installed(result: dict[str, Any], *, fails: bool) -> None:
    # No unit files listed exits 1 with nothing on stderr; a broken systemctl or module must not read as nothing held.
    discover = tasks()[DISCOVER]
    variables = {"native_recovery_services": result}
    rendered = Templar(loader=DataLoader(), variables=variables).template(
        trust_as_template("{{ " + discover["failed_when"] + " }}")
    )
    assert rendered is fails


def test_an_unreachable_host_still_fails_recovery_loudly() -> None:
    # The play tolerates an unreachable host only to report it: SSH lost during discovery or while stopping and
    # disabling the units must fail the closing assert and suppress the "held" report.
    found = tasks()
    assert (found[DISCOVER]["register"], found[DISABLE]["register"]) == ("native_recovery_services", "native_recovery_held")
    report = found["Report failure recovery state without configuration values"]["when"]
    refuse = found["Refuse to claim recovery of an unreachable origin"]["assert"]["that"]
    for name in ("native_reasserted", "native_recovery_services", "native_recovery_held"):
        assert f"not ({name}.unreachable | default(false))" in refuse, name
        variables = {name: {"unreachable": True}}
        assert Templar(loader=DataLoader(), variables=variables).template(trust_as_template("{{ " + report + " }}")) is False


def docker(*args: str, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- Docker args are fixed test setup or the generated container ID
        [DOCKER, *args], input=input_text, capture_output=True, text=True, check=check, timeout=300
    )


@pytest.fixture
def systemd_host() -> Iterator[str]:
    image = fixture_image("praho-ssh-test:24.04")
    built = docker(
        "build", "--build-arg", "UBUNTU_VERSION=24.04", "-t", image,
        "-f", str(ROOT / "tests/deploy/ssh/Dockerfile"), str(ROOT / "tests/deploy/ssh"), check=False,
    )  # fmt: skip
    assert built.returncode == 0, built.stderr[-4000:]
    container = docker(
        "run", "-d", "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock", image
    ).stdout.strip()
    try:
        docker("exec", container, "systemctl", "is-system-running", "--wait", check=False)
        yield container
    finally:
        docker("rm", "-f", container)


UNIT_FILES = {
    "praho-qcluster.service": "[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n",
    "praho-backup.service": "[Service]\nType=oneshot\nExecStart=/bin/true\n",
    "praho-backup.timer": "[Timer]\nOnCalendar=hourly\n[Install]\nWantedBy=timers.target\n",
}


@pytest.mark.docker
@pytest.mark.parametrize("deployed", [True, False])
def test_recovery_on_systemd_stops_and_disables_the_workers_and_the_backup_timer(
    systemd_host: str, *, deployed: bool
) -> None:
    if deployed:  # a host the failed deploy reached: workers running and backups scheduled
        for name, content in UNIT_FILES.items():
            docker("exec", "-i", systemd_host, "tee", f"/etc/systemd/system/{name}", input_text=content)
        docker("exec", systemd_host, "systemctl", "daemon-reload")
        docker("exec", systemd_host, "systemctl", "enable", "--now", *UNITS)
    found = tasks()
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "become": False,
             "vars": {"ansible_python_interpreter": "/usr/bin/python3"},
             "tasks": [found[DISCOVER], found[DISABLE]]}]  # fmt: skip
    docker("exec", "-i", systemd_host, "tee", "/root/hold.yml", input_text=yaml.safe_dump(play))
    run = docker("exec", systemd_host, "/opt/controller/bin/ansible-playbook", "-i", "localhost,", "/root/hold.yml",
                 check=False)  # fmt: skip
    assert run.returncode == 0, run.stdout[-4000:] + run.stderr[-2000:]
    for unit in UNITS:
        enabled = docker("exec", systemd_host, "systemctl", "is-enabled", unit, check=False).stdout.strip()
        active = docker("exec", systemd_host, "systemctl", "is-active", unit, check=False).stdout.strip()
        assert active == "inactive", unit
        assert enabled == ("disabled" if deployed else "not-found"), unit
