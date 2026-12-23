#!/usr/bin/env python3
"""Kernel-tier acceptance for the tenant isolation baseline (#771, ADR-0078), ONLY on the disposable provider VM.

Uploaded and run by provider_vm.py's kernel-tier action on a node already hardened with the tenant profile. Each
phase prints one JSON object; the caller reboots between "initial" and "reboot".

  initial  the sysctls, /proc hidepid with the proc group, logind and polkit still working, the SUID inventory, the
           tenant report's kernel, suid and update_safety verdicts, and the apt-timer collision: an apt-daily-upgrade
           run deterministically holds the dpkg frontend lock while PRAHO pauses, the production wait
           (/root/praho-apt-wait.sh, the apt-pause role's own task text) waits for it, and PRAHO's package step then
           gets the lock
  reboot   the same kernel checks after a real reboot (persistence), and the timers back exactly as the initial
           phase found them (argument: that snapshot as JSON)
"""

from __future__ import annotations

import json
import os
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
STRIPPED = (
    "/usr/bin/chfn",
    "/usr/bin/chsh",
    "/usr/bin/newgrp",
    "/usr/bin/gpasswd",
    "/usr/bin/wall",
    "/usr/bin/at",
    "/usr/lib/apache2/suexec-custom",
)
TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")
# Kernel and runtime pseudo-filesystems hold no installed binary; every other mount is scanned on its own (-xdev).
PSEUDO_FSTYPES = {
    "autofs", "binfmt_misc", "bpf", "cgroup", "cgroup2", "configfs", "debugfs", "devpts", "devtmpfs", "efivarfs",
    "fusectl", "hugetlbfs", "mqueue", "nsfs", "proc", "pstore", "ramfs", "rpc_pipefs", "securityfs", "sysfs",
    "tmpfs", "tracefs",
}
WAIT_SCRIPT = Path("/root/praho-apt-wait.sh")
HOLD_SCRIPT = Path("/root/praho-hold-dpkg.py")
HOLD_DROPIN = Path("/run/systemd/system/apt-daily-upgrade.service.d/praho-kernel-tier.conf")
HOLD_SECONDS = 150
# Holds the dpkg frontend lock the way apt does (an fcntl write lock), for a fixed time, inside the upgrade service.
HOLD_PROGRAM = f"""import fcntl, os, time
fd = os.open("/var/lib/dpkg/lock-frontend", os.O_RDWR | os.O_CREAT, 0o640)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
open("/run/praho-kernel-tier-held", "w").write(str(os.getpid()))
time.sleep({HOLD_SECONDS})
"""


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


# polkit is static and D-Bus activated: after a boot it runs only once something asks it. A read-only Peer.Ping on
# its bus name starts it, so the process that answers authorisation checks exists before its live groups are read.
DBUS_ACTIVATED = {"polkit.service": "org.freedesktop.PolicyKit1"}


def ensure_running(unit: str) -> None:
    name = DBUS_ACTIVATED.get(unit)
    if name is not None:
        run(["/usr/bin/busctl", "--system", "call", name, "/", "org.freedesktop.DBus.Peer", "Ping"], timeout=60)
    assert run(["/usr/bin/systemctl", "is-active", unit], check=False).stdout.strip() == "active", f"{unit} is not running"


def hidepid() -> dict[str, object]:
    options = next(line.split()[3] for line in Path("/proc/mounts").read_text().splitlines() if line.split()[1] == "/proc")
    assert re.search(r"(?:^|,)hidepid=(?:invisible|2)(?:,|$)", options), options
    proc_gid = run(["/usr/bin/getent", "group", "proc"]).stdout.split(":")[2]
    assert f"gid={proc_gid}" in options.split(","), options
    assert any(line.split()[1:2] == ["/proc"] and "hidepid" in line for line in Path("/etc/fstab").read_text().splitlines())
    # An unprivileged identity that provably runs (it names itself and sees its own process) cannot see PID 1.
    probe = run(
        [
            "/usr/sbin/runuser", "-u", "nobody", "--", "/bin/sh", "-c",
            "id -un; test -r /proc/self/status && echo self; if test -e /proc/1/cmdline; then echo pid1; else echo hidden; fi",
        ]
    ).stdout.split()
    assert probe == ["nobody", "self", "hidden"], probe
    units = {}
    for unit in HIDEPID_UNITS:
        load = run(["/usr/bin/systemctl", "show", unit, "-p", "LoadState", "--value"]).stdout.strip()
        # Only a unit systemd cannot find is absent; masked, broken or failed-to-load units fail.
        if load == "not-found" and unit != "systemd-logind.service":
            continue
        assert load == "loaded", (unit, load)
        ensure_running(unit)
        configured = run(["/usr/bin/systemctl", "show", unit, "-p", "SupplementaryGroups", "--value"]).stdout.split()
        pid = run(["/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value"]).stdout.strip()
        assert pid.isdigit() and pid != "0", (unit, pid)
        # The running process, not only its unit file, carries the proc group.
        live = next(line.split()[1:] for line in Path(f"/proc/{pid}/status").read_text().splitlines() if line.startswith("Groups:"))
        assert "proc" in configured and proc_gid in live, (unit, configured, live)
        units[unit] = {"configured": configured, "live_groups": live}
    # Both still answer: logind lists sessions, and an installed polkit answers an authorisation check
    # (0 authorised, 1 not authorised, 2 needs authentication; anything else is an authority or transport error).
    run(["/usr/bin/loginctl", "list-sessions", "--no-legend"])
    if "polkit.service" in units:
        answer = run(["/usr/bin/pkcheck", "--action-id", "org.freedesktop.login1.reboot", "--process", str(os.getpid())], check=False)
        assert answer.returncode in {0, 1, 2} and "Error" not in answer.stderr, (answer.returncode, answer.stderr[-500:])
        units["polkit.service"]["pkcheck"] = answer.returncode
    return {"options": options, "units": units}


def suid_inventory() -> dict[str, object]:
    # /proc/mounts escapes space, tab, newline and backslash in mount points as octal.
    mounts = sorted(
        {
            re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), line.split()[1])
            for line in Path("/proc/mounts").read_text().splitlines()
            if line.split()[2] not in PSEUDO_FSTYPES
        }
    )
    assert "/" in mounts, mounts
    paths: set[str] = set()
    for mount in mounts:
        # A scan that reports an error is incomplete, never "nothing found".
        found = run(["/usr/bin/find", mount, "-xdev", "-type", "f", "-perm", "/6000", "-print0"], timeout=600)
        paths.update(path for path in found.stdout.split("\0") if path)
    assert not set(STRIPPED) & paths, sorted(set(STRIPPED) & paths)
    return {
        "mounts": mounts,
        "remaining": sorted(paths),
        "os": Path("/etc/os-release").read_text().split("PRETTY_NAME=")[1].splitlines()[0],
    }


def timer_states() -> dict[str, list[str]]:
    return {
        timer: [
            run(["/usr/bin/systemctl", "is-enabled", timer], check=False).stdout.strip(),
            run(["/usr/bin/systemctl", "is-active", timer], check=False).stdout.strip(),
        ]
        for timer in TIMERS
    }


def dpkg_lock_free() -> bool:
    probe = (
        "import fcntl, os, sys\nfd = os.open('/var/lib/dpkg/lock-frontend', os.O_RDWR | os.O_CREAT, 0o640)\n"
        "try:\n    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "except (BlockingIOError, PermissionError):\n    sys.exit(3)\n"
    )
    # 0 free, 3 held; anything else is a probe failure, never an answer.
    answer = run(["/usr/bin/python3", "-c", probe], check=False).returncode
    assert answer in {0, 3}, f"the dpkg lock probe failed ({answer})"
    return answer == 0


def apt_collision() -> dict[str, object]:
    before = timer_states()
    assert WAIT_SCRIPT.is_file(), "the production wait script was not uploaded"
    held = Path("/run/praho-kernel-tier-held")
    held.unlink(missing_ok=True)
    HOLD_SCRIPT.write_text(HOLD_PROGRAM)
    HOLD_DROPIN.parent.mkdir(parents=True, exist_ok=True)
    # A runtime drop-in (gone at reboot) makes this upgrade run hold dpkg for a known time before it upgrades.
    HOLD_DROPIN.write_text(f"[Service]\nExecStartPre=/usr/bin/python3 {HOLD_SCRIPT}\n")
    try:
        run(["/usr/bin/systemctl", "daemon-reload"])
        run(["/usr/bin/systemctl", "reset-failed", "apt-daily-upgrade.service"], check=False)
        run(["/usr/bin/systemctl", "start", "--no-block", "apt-daily-upgrade.service"])
        deadline = time.monotonic() + 60
        while not held.exists():
            assert time.monotonic() < deadline, "the upgrade run never took the dpkg lock"
            time.sleep(1)
        assert not dpkg_lock_free(), "the upgrade run does not hold the dpkg lock"
        state = run(["/usr/bin/systemctl", "show", "apt-daily-upgrade.service", "-p", "ActiveState", "--value"])
        assert state.stdout.strip() == "activating", state.stdout
        holder = held.read_text().strip()
        # PRAHO pauses while the upgrade holds dpkg, then the role's own wait task waits for that run to finish.
        run([PAUSE, "pause", "30min"])
        # The same holder still owns the lock as the wait begins, so the wait provably overlaps the collision.
        assert Path(f"/proc/{holder}").exists() and not dpkg_lock_free(), "the holder exited before the wait began"
        started = time.monotonic()
        run(["/bin/sh", str(WAIT_SCRIPT)], timeout=2000)
        waited = round(time.monotonic() - started, 1)
        result = run(["/usr/bin/systemctl", "show", "apt-daily-upgrade.service", "-p", "Result", "--value"]).stdout.strip()
        assert result == "success", f"the upgrade run ended with {result}"
        assert dpkg_lock_free(), "dpkg is still locked after the wait"
        # PRAHO's own package step then gets the lock within its timeout, and no timer starts behind it.
        run(
            [
                "/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=600", "-o", "Debug::NoLocking=false",
                "-o", "APT::Get::Simulate=false", "-y", "install", "--reinstall", "apt-utils",
            ],
            timeout=900,
        )
        paused = timer_states()
        assert all(state[1] == "inactive" for state in paused.values()), paused
        run([PAUSE, "resume"])
    finally:
        HOLD_DROPIN.unlink(missing_ok=True)
        run(["/usr/bin/systemctl", "daemon-reload"], check=False)
    after = timer_states()
    assert after == before, (before, after)
    assert waited > 0, "the wait did not run"
    return {"before": before, "paused": paused, "after": after, "waited_seconds": waited, "upgrade_result": result}


def kernel_checks() -> dict[str, object]:
    verdicts = report()
    controls = verdicts["controls"]
    # files: /home 0711 and its tmpfiles override, which a reboot would otherwise undo.
    for control in ("kernel", "suid", "update_safety", "files"):
        assert controls[control] == "pass", controls
    return {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "controls": controls,
        "sysctls": sysctls(),
        "hidepid": hidepid(),
    }


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) in {2, 3} else ""
    if phase == "initial" and len(sys.argv) == 2:
        result = {**kernel_checks(), "suid": suid_inventory(), "apt_collision": apt_collision()}
    elif phase == "reboot" and len(sys.argv) == 3:
        expected = json.loads(sys.argv[2])
        # Timers settle shortly after boot; they must come back exactly as the initial phase found them.
        deadline = time.monotonic() + 180
        while (timers := timer_states()) != expected:
            assert time.monotonic() < deadline, ("timers changed across the reboot", expected, timers)
            time.sleep(5)
        result = {**kernel_checks(), "timers": timers, "verified": True}
    else:
        raise SystemExit("usage: kernel_tier_acceptance.py initial | reboot TIMERS_JSON")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
