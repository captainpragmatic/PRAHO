#!/usr/bin/env python3
"""Kernel-tier acceptance for the tenant isolation baseline (#771, ADR-0078), ONLY on the disposable provider VM.

Uploaded and run by provider_vm.py's kernel-tier action on a node already hardened with the tenant profile. Each
phase prints one JSON object; the caller reboots between "initial" and "reboot".

  initial  the sysctls, /proc hidepid with the proc group, logind and polkit still working, the SUID inventory, the
           tenant report's kernel and update_safety verdicts, and the apt-timer collision (a PRAHO pause while an
           unattended upgrade holds dpkg)
  reboot   the same kernel checks after a real reboot (persistence), and the timers back as they were
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

POLICY = "/usr/local/libexec/praho-tenant-policy"
PAUSE = "/usr/local/libexec/praho-apt-pause"
KERNEL_DROPIN = Path("/etc/sysctl.d/99-praho-kernel.conf")
HIDEPID_UNITS = ("systemd-logind.service", "polkit.service")
# The binaries the tenant baseline strips (virtualmin_tenant_baseline.yml); any other SUID file is reported for review.
STRIPPED = ("/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/wall", "/usr/bin/at")
TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")


def run(argv: list[str], *, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603 -- fixed argv
    if check and result.returncode:
        raise AssertionError(f"{argv[0]} failed: {result.stderr[-1000:]}")
    return result


def report() -> dict[str, object]:
    return json.loads(run(["/usr/bin/perl", POLICY, "check"], timeout=60).stdout)


def sysctls() -> dict[str, object]:
    wanted = {}
    for line in KERNEL_DROPIN.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = (part.strip() for part in line.split("=", 1))
            wanted[key] = value
    assert wanted, "the kernel sysctl drop-in is empty"
    live = {key: run(["/usr/sbin/sysctl", "-n", key]).stdout.strip() for key in wanted}
    assert live == wanted, {key: (live[key], wanted[key]) for key in wanted if live[key] != wanted[key]}
    return live


def hidepid() -> dict[str, object]:
    options = next(line.split()[3] for line in Path("/proc/mounts").read_text().splitlines() if line.split()[1] == "/proc")
    assert re.search(r"(?:^|,)hidepid=(?:invisible|2)(?:,|$)", options), options
    proc_gid = run(["/usr/bin/getent", "group", "proc"]).stdout.split(":")[2]
    assert f"gid={proc_gid}" in options.split(","), options
    assert any(line.split()[1:2] == ["/proc"] and "hidepid" in line for line in Path("/etc/fstab").read_text().splitlines())
    # An unprivileged identity sees no process but its own; PID 1 is hidden from it.
    hidden = run(["/usr/sbin/runuser", "-u", "nobody", "--", "/usr/bin/test", "-e", "/proc/1/cmdline"], check=False)
    assert hidden.returncode != 0, "nobody can see PID 1 under hidepid"
    units = {}
    for unit in HIDEPID_UNITS:
        if run(["/usr/bin/systemctl", "is-active", unit], check=False).stdout.strip() != "active":
            continue
        groups = run(["/usr/bin/systemctl", "show", unit, "-p", "SupplementaryGroups", "--value"]).stdout.split()
        assert "proc" in groups, (unit, groups)
        units[unit] = groups
    assert "systemd-logind.service" in units, "logind is not running with the proc group"
    # Both still answer: logind lists sessions, polkit (when present) answers an authorisation check.
    run(["/usr/bin/loginctl", "list-sessions", "--no-legend"])
    if "polkit.service" in units:
        run(["/usr/bin/pkcheck", "--action-id", "org.freedesktop.login1.reboot", "--process", "1"], check=False)
    return {"options": options, "units": units}


def suid_inventory() -> dict[str, object]:
    found = run(
        ["/usr/bin/find", "/", "-xdev", "-type", "f", "-perm", "/6000", "-printf", "%m %u %p\n"], timeout=600, check=False
    ).stdout.splitlines()
    paths = sorted(line.split(" ", 2)[2] for line in found if line.count(" ") >= 2)
    assert not set(STRIPPED) & set(paths), sorted(set(STRIPPED) & set(paths))
    return {"remaining": paths, "os": Path("/etc/os-release").read_text().split("PRETTY_NAME=")[1].splitlines()[0]}


def timer_states() -> dict[str, list[str]]:
    return {
        timer: [
            run(["/usr/bin/systemctl", "is-enabled", timer], check=False).stdout.strip(),
            run(["/usr/bin/systemctl", "is-active", timer], check=False).stdout.strip(),
        ]
        for timer in TIMERS
    }


def apt_collision() -> dict[str, object]:
    before = timer_states()
    # An unattended upgrade starts and holds dpkg while PRAHO pauses for a package run.
    run(["/usr/bin/systemctl", "start", "--no-block", "apt-daily-upgrade.service"])
    run([PAUSE, "pause", "30min"])
    deadline = time.monotonic() + 900
    while run(["/usr/bin/systemctl", "is-active", "apt-daily-upgrade.service"], check=False).stdout.strip() in {
        "active",
        "activating",
    }:
        assert time.monotonic() < deadline, "the running upgrade never finished"
        time.sleep(5)
    # PRAHO's own package step then gets the lock within its timeout, and nothing starts behind it.
    run(["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=600", "-y", "install", "--reinstall", "apt-utils"], timeout=900)
    paused = timer_states()
    assert all(state[1] == "inactive" for state in paused.values()), paused
    run([PAUSE, "resume"])
    after = timer_states()
    assert after == before, (before, after)
    return {"before": before, "paused": paused, "after": after}


def kernel_checks() -> dict[str, object]:
    verdicts = report()
    controls = verdicts["controls"]
    assert controls["kernel"] == "pass", controls
    assert controls["update_safety"] == "pass", controls
    return {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "controls": controls,
        "sysctls": sysctls(),
        "hidepid": hidepid(),
    }


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) == 2 else ""
    if phase == "initial":
        result = {**kernel_checks(), "suid": suid_inventory(), "apt_collision": apt_collision()}
    elif phase == "reboot":
        result = {**kernel_checks(), "timers": timer_states(), "verified": True}
    else:
        raise SystemExit("usage: kernel_tier_acceptance.py initial|reboot")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
