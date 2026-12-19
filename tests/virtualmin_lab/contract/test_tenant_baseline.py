"""The tenant isolation baseline on a real Virtualmin node (ADR-0078).

Each control has a positive control (the native default really is weak before PRAHO converges it)
and a check that the hardened state survives the native operations that reset it.
"""

from __future__ import annotations

import json
import time

from tests.virtualmin_lab.contract.harness import Lab
from tests.virtualmin_lab.contract.test_web_only_security import harden_webmin

POLICY = "/usr/local/libexec/praho-tenant-policy"
NEUTRAL = "Hosting account"
OLD_SEED = "PRAHO=00000000-0000-0000-0000-000000000771|CID=771"


def report(lab: Lab) -> dict[str, object]:
    return json.loads(lab.exec("perl", POLICY, "check"))


def passwd(lab: Lab, user: str) -> list[str]:
    return lab.exec("getent", "passwd", user).strip().split(":")


def domain_file(lab: Lab, domain: str) -> dict[str, str]:
    identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
    text = lab.exec("cat", f"/etc/webmin/virtual-server/domains/{identity}")
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def wait_for_repair(lab: Lab, user: str, *, login_shell: str = "/bin/false", timeout: float = 30) -> list[str]:
    """The dispatcher only marks the account; the root path unit repairs it shortly after."""
    deadline = time.monotonic() + timeout
    while True:
        entry = passwd(lab, user)
        if entry[4] == NEUTRAL and entry[6] == login_shell:
            return entry
        assert time.monotonic() < deadline, f"no repair for {user}: {entry}"
        time.sleep(0.5)


def native_create(lab: Lab, domain: str, user: str, *, login_shell: str, description: str) -> None:
    lab.exec(
        "virtualmin", "create-domain", "--domain", domain, "--user", user, "--pass", "Tenant-pw-771x",
        "--desc", description, "--shell", login_shell, "--unix", "--dir", "--web",
    )


def test_harden_converges_the_templates_dispatcher_and_seed_field(lab: Lab) -> None:
    harden_webmin(lab)
    controls = report(lab)["controls"]
    for control in ("templates", "shell", "gecos", "dispatcher"):
        assert controls[control] == "pass", (control, controls)
    config = lab.exec("cat", "/etc/webmin/virtual-server/config")
    assert "defushell=/bin/false\n" in config
    assert "post_command=/usr/local/libexec/praho-usage-hook\n" in config
    assert lab.exec("cat", "/etc/webmin/virtual-server/custom-fields") == "praho_seed:0::PRAHO recovery seed:0:2\n"
    assert lab.exec("stat", "-c", "%a", "/etc/webmin/virtual-server/custom-fields").strip() == "600"
    assert lab.exec("systemctl", "is-active", "praho-tenant-repair.path").strip() == "active"


def test_praho_creation_never_puts_the_seed_in_gecos(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-create.praho.test", "contracttc") as domain:
        entry = passwd(lab, "contracttc")
        assert entry[4] == NEUTRAL
        assert entry[6] == "/bin/false"
        fields = domain_file(lab, domain)
        assert fields["field_praho_seed"] == "contract-recovery-seed"
        assert "contract-recovery-seed" not in lab.exec("getent", "passwd")
        assert "contract-recovery-seed" not in json.dumps(lab.domain_values(domain))


def test_an_old_seed_in_gecos_and_a_login_shell_are_repaired_after_native_changes(lab: Lab) -> None:
    harden_webmin(lab)
    domain, user = "contract-tenant-old.praho.test", "contractto"
    lab.remove_domain(domain)
    try:
        # Positive control: native creation copies the description into GECOS and accepts a login shell.
        native_create(lab, domain, user, login_shell="/bin/bash", description=OLD_SEED)
        wait_for_repair(lab, user)
        fields = domain_file(lab, domain)
        assert fields["owner"] == NEUTRAL
        assert fields["field_praho_seed"] == OLD_SEED
        # Native modify re-syncs GECOS from the description; the description is neutral now.
        lab.exec("virtualmin", "modify-domain", "--domain", domain, "--pass", "Tenant-pw-772x")
        assert passwd(lab, user)[4] == NEUTRAL
        # Disable swaps in the no-login shell and saves the old one; enable must restore /bin/false.
        lab.exec("virtualmin", "disable-domain", "--domain", domain)
        assert domain_file(lab, domain).get("disabled_shell") == "/bin/false"
        lab.exec("virtualmin", "enable-domain", "--domain", domain)
        assert passwd(lab, user)[6] == "/bin/false"
        assert report(lab)["accounts"]["drift"] == []
    finally:
        lab.remove_domain(domain)


def test_a_fresh_restore_of_an_old_backup_is_converged(lab: Lab) -> None:
    harden_webmin(lab)
    domain, user = "contract-tenant-restore.praho.test", "contracttr"
    lab.remove_domain(domain)
    archive = "/root/contract-tenant-restore"
    lab.exec("rm", "-rf", archive)
    lab.exec("mkdir", "-p", archive)
    try:
        native_create(lab, domain, user, login_shell="/bin/bash", description=OLD_SEED)
        wait_for_repair(lab, user)
        # Reproduce a backup taken before the baseline: the archive carries the old GECOS and shell.
        lab.exec("systemctl", "stop", "praho-tenant-repair.path")
        lab.exec("usermod", "-s", "/bin/bash", "-c", OLD_SEED, user)
        lab.exec(
            "perl", "-e",
            "chdir('/usr/share/webmin/virtual-server'); $ENV{WEBMIN_CONFIG}='/etc/webmin'; $ENV{WEBMIN_VAR}='/var/webmin';"
            "$main::no_acl_check=1; $0='/usr/share/webmin/virtual-server/x.pl'; require './virtual-server-lib.pl';"
            "my $d=&get_domain_by('dom', $ARGV[0]); $d->{'owner'}=$ARGV[1]; delete($d->{'field_praho_seed'});"
            "&save_domain($d);",
            domain, OLD_SEED,
        )
        # The archive carries only the description-era seed: restore must move it into the field itself.
        assert "field_praho_seed" not in domain_file(lab, domain)
        assert passwd(lab, user)[4] == OLD_SEED
        lab.exec(
            "virtualmin", "backup-domain", "--domain", domain, "--all-features", "--dest", archive, "--newformat"
        )
        lab.exec("virtualmin", "delete-domain", "--domain", domain)
        lab.exec("systemctl", "start", "praho-tenant-repair.path")
        lab.exec(
            "virtualmin", "restore-domain", "--domain", domain, "--source", f"{archive}/{domain}.tar.gz",
            "--all-features",
        )
        wait_for_repair(lab, user)
        assert domain_file(lab, domain)["field_praho_seed"] == OLD_SEED
        assert report(lab)["accounts"]["drift"] == []
    finally:
        lab.exec("systemctl", "start", "praho-tenant-repair.path")
        lab.remove_domain(domain)
        lab.exec("rm", "-rf", archive)


def test_a_failed_repair_is_reported_until_it_succeeds(lab: Lab) -> None:
    harden_webmin(lab)
    domain, user = "contract-tenant-fail.praho.test", "contracttf"
    lab.remove_domain(domain)
    try:
        lab.exec("systemctl", "stop", "praho-tenant-repair.path")
        native_create(lab, domain, user, login_shell="/bin/bash", description=NEUTRAL)
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        assert report(lab)["accounts"]["dirty"] >= 1
        assert f"{identity}:shell" in report(lab)["accounts"]["drift"]
        # A converge that cannot finish leaves a durable failure, not a silent drift.
        lab.exec("mv", "/usr/sbin/usermod", "/usr/sbin/usermod.contract")
        try:
            lab.exec("sh", "-c", "printf '#!/bin/sh\\nexit 9\\n' > /usr/sbin/usermod && chmod 755 /usr/sbin/usermod")
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")
        finally:
            lab.exec("mv", "-f", "/usr/sbin/usermod.contract", "/usr/sbin/usermod")
        assert report(lab)["accounts"]["failed"] == 1
        lab.exec("perl", POLICY, "converge", identity)
        after = report(lab)["accounts"]
        assert after["failed"] == 0
        assert f"{identity}:shell" not in after["drift"]
    finally:
        lab.exec("systemctl", "start", "praho-tenant-repair.path")
        lab.remove_domain(domain)
