"""The tenant isolation baseline on a real Virtualmin node (ADR-0078).

Each control has a positive control (the native default really is weak before PRAHO converges it)
and a check that the hardened state survives the native operations that reset it.
"""

from __future__ import annotations

import base64
import json
import shlex
import time

from apps.infrastructure.ansible_service import AnsibleService
from apps.provisioning.node_security_profiles import LAB_PROFILE
from apps.provisioning.tenant_baseline_policy import tenant_findings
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
        if time.monotonic() >= deadline:
            failed = lab.exec("sh", "-c", "head -c 300 /var/lib/praho/tenant/failed/* 2>/dev/null || true")
            raise AssertionError(f"no repair for {user}: {entry}; recorded failures: {failed}")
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
        assert passwd(lab, user)[4] == NEUTRAL
        lab.exec("virtualmin", "enable-domain", "--domain", domain)
        assert passwd(lab, user)[6] == "/bin/false"
        assert passwd(lab, user)[4] == NEUTRAL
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
        # Restore left its logs 0660 <uid>:www-data; converge hands them back to root:<owner group> 0640.
        assert log_modes(lab, domain) == {f"0640 root:{user}"}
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


def http_status(lab: Lab, host: str, path: str) -> str:
    return lab.exec(
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"Host: {host}", f"http://127.0.0.1{path}"
    ).strip()


def test_cgi_runs_nothing_and_a_reenabled_cgi_path_is_repaired(lab: Lab) -> None:
    harden_webmin(lab)
    modules = lab.exec("apache2ctl", "-M")
    for module in ("cgi_module", "cgid_module", "fcgid_module", "suexec_module", "userdir_module"):
        assert f" {module} " not in modules, module
    for package in ("fcgiwrap", "apache2-suexec-custom"):
        status = lab.exec("sh", "-c", f"dpkg-query -W -f='${{Status}}' {package} 2>/dev/null || true")
        assert status != "install ok installed", package
    with lab.domain("contract-tenant-cgi.praho.test", "contracttg") as domain:
        home = "/home/contracttg"
        vhost = f"/etc/apache2/sites-available/{domain}.conf"
        assert "cgi-bin" not in lab.exec("cat", vhost)
        lab.exec("sh", "-c", f"mkdir -p {home}/cgi-bin && printf '#!/bin/sh\\necho Content-Type: text/plain\\necho\\necho ran\\n' > {home}/cgi-bin/probe.cgi && chmod 755 {home}/cgi-bin/probe.cgi && chown -R contracttg: {home}/cgi-bin")
        assert http_status(lab, domain, "/cgi-bin/probe.cgi") == "404"
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        try:
            # Weakened twin: the native default (a script module and a cgi-bin alias) really executes the probe.
            lab.exec("a2enmod", "-q", "cgid")
            lab.exec(
                "sed", "-i", f"s#^\\(\\s*DocumentRoot .*\\)$#\\1\\n    ScriptAlias /cgi-bin/ {home}/cgi-bin/\\n    <Directory {home}/cgi-bin>\\n        Require all granted\\n    </Directory>#", vhost,
            )
            # A restart, not a reload: mod_cgid starts its daemon only when Apache starts.
            lab.exec("systemctl", "restart", "apache2")
            assert lab.exec("curl", "-s", "-H", f"Host: {domain}", "http://127.0.0.1/cgi-bin/probe.cgi").strip() == "ran"
            weak = report(lab)
            assert weak["controls"]["cgi"] == "fail"
            assert f"{identity}:cgi" in weak["accounts"]["drift"]
            lab.exec("perl", POLICY, "converge", identity)
            # The account's own repair already serves the result: no hardening run in between.
            assert "cgi-bin" not in lab.exec("cat", vhost)
            assert http_status(lab, domain, "/cgi-bin/probe.cgi") == "404"
            assert f"{identity}:cgi" not in report(lab)["accounts"]["drift"]
        finally:
            harden_webmin(lab)
        assert "cgi-bin" not in lab.exec("cat", vhost)
        assert http_status(lab, domain, "/cgi-bin/probe.cgi") == "404"
        assert report(lab)["controls"]["cgi"] == "pass"


def test_htaccess_keeps_permalinks_and_listing_choices_and_refuses_executable_options(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-htaccess.praho.test", "contractth") as domain:
        web = "/home/contractth/public_html"
        vhost = f"/etc/apache2/sites-available/{domain}.conf"
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()

        def put(path: str, text: str) -> None:
            lab.exec("sh", "-c", f"mkdir -p $(dirname {web}/{path}) && printf '%s' '{text}' > {web}/{path} && chown -R contractth: {web}")

        put("listing/a.txt", "a")
        put("index.html", "home")
        put("pretty.html", "rewritten")
        put(".htaccess", "RewriteEngine On\nRewriteRule ^pretty$ pretty.html [L]\n")
        # WordPress-style permalinks keep working under the narrowed override.
        assert lab.exec("curl", "-s", "-H", f"Host: {domain}", "http://127.0.0.1/pretty").strip() == "rewritten"
        # Executable and link-following options are refused, with or without a sign.
        for option in ("+ExecCGI", "+Includes", "+FollowSymLinks", "-ExecCGI"):
            put("listing/.htaccess", f"Options {option}\n")
            assert http_status(lab, domain, "/listing/a.txt") == "500", option
        # Listings are the account's own choice (a deliberate deviation from the issue's acceptance 4): switching them
        # off is a common hardening step and must keep the site serving; switching them on shows only its own files.
        put("listing/.htaccess", "Options -Indexes\n")
        assert http_status(lab, domain, "/listing/a.txt") == "200"
        assert http_status(lab, domain, "/listing/") == "403"
        put("listing/.htaccess", "Options +Indexes\n")
        assert http_status(lab, domain, "/listing/") == "200"
        assert f"{identity}:htaccess" not in report(lab)["accounts"]["drift"]
        lab.exec("perl", POLICY, "converge", identity)
        try:
            # A restored site under the wide native override whose .htaccess needs it: converge must not break it.
            lab.exec(
                "sed", "-i",
                "s#AllowOverride AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch#AllowOverride All Options=ExecCGI,Includes,IncludesNOEXEC,Indexes,MultiViews,SymLinksIfOwnerMatch#",
                vhost,
            )
            lab.exec("systemctl", "reload", "apache2")
            put("listing/.htaccess", "Options +Includes\n")
            assert http_status(lab, domain, "/listing/a.txt") == "200"
            assert f"{identity}:htaccess" in report(lab)["accounts"]["drift"]
            refused = lab.exec("sh", "-c", f"perl {POLICY} converge {identity} 2>&1 || true")
            assert "listing/.htaccess" in refused, refused
            # Refused with evidence, still serving its old configuration, and failed until the file changes.
            assert "AllowOverride All" in lab.exec("cat", vhost)
            assert http_status(lab, domain, "/listing/a.txt") == "200"
            assert report(lab)["accounts"]["failed"] >= 1
            lab.exec("rm", "-f", f"{web}/listing/.htaccess")
            lab.exec("perl", POLICY, "converge", identity)
            assert "AllowOverride All" not in lab.exec("cat", vhost)
            assert http_status(lab, domain, "/listing/a.txt") == "200"
            assert f"{identity}:htaccess" not in report(lab)["accounts"]["drift"]
        finally:
            lab.exec("rm", "-f", f"{web}/listing/.htaccess")
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")


def test_the_htaccess_inspection_reads_only_what_the_owner_can_read(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-owner.praho.test", "contracttw") as domain:
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        private = "/home/contracttw/public_html/private"
        # Root could read this directory; the owner cannot. Inspecting it as root would pass quietly.
        lab.exec("sh", "-c", f"mkdir -p {private} && printf 'Options +Includes\\n' > {private}/.htaccess && chown -R root:root {private} && chmod 700 {private}")
        try:
            refused = lab.exec("sh", "-c", f"perl {POLICY} converge {identity} 2>&1 || true")
            assert "cannot be read" in refused, refused
        finally:
            lab.exec("rm", "-rf", private)
            lab.exec("perl", POLICY, "converge", identity)


PROBE = r"""<?php
header('Content-Type: application/json');
$other = $_GET['other'] ?? '';
echo json_encode([
    'exec' => function_exists('exec'),
    'shell_exec' => function_exists('shell_exec'),
    'putenv' => function_exists('putenv'),
    'etc' => @file_get_contents('/etc/hostname') !== false,
    'other' => $other !== '' && @file_get_contents($other) !== false,
    'own' => @file_get_contents(__FILE__) !== false,
    'temp' => sys_get_temp_dir(),
    'temp_write' => @file_put_contents(sys_get_temp_dir() . '/probe', 'x') !== false,
    'url_include' => ini_get('allow_url_include'),
    'curl' => function_exists('curl_init'),
    'mysqli' => function_exists('mysqli_connect'),
    'euid' => function_exists('posix_geteuid') ? posix_geteuid() : null,
    'egid' => function_exists('posix_getegid') ? posix_getegid() : null,
]);
"""


def php_probe(lab: Lab, domain: str, query: str = "") -> tuple[dict[str, object], str]:
    raw = lab.exec("curl", "-s", "-i", "-H", f"Host: {domain}", f"http://127.0.0.1/probe.php{query}")
    # The harness reads text: header line endings arrive as plain newlines.
    head, _, body = raw.partition("\n\n")
    assert body.startswith("{"), raw[:800]
    return json.loads(body), head


def test_php_runs_inside_the_account_and_a_weakened_pool_is_detected_and_repaired(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-php.praho.test", "contracttp") as domain, lab.domain(
        "contract-tenant-phpb.praho.test", "contracttq"
    ):
        home = "/home/contracttp"
        encoded = base64.b64encode(PROBE.encode()).decode()
        lab.exec("sh", "-c", f"echo {encoded} | base64 -d > {home}/public_html/probe.php && chown contracttp: {home}/public_html/probe.php")
        lab.exec("sh", "-c", "printf 'neighbour' > /home/contracttq/public_html/secret.txt && chown contracttq: /home/contracttq/public_html/secret.txt")
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        pool = lab.exec("sh", "-c", f"cat /etc/php/*/fpm/pool.d/{identity}.conf")
        assert f"php_admin_value[open_basedir] = {home}/:/usr/share/php/" in pool
        assert "pm = ondemand" in pool
        result, head = php_probe(lab, domain, "?other=/home/contracttq/public_html/secret.txt")
        # The pool runs as the account itself, not as Apache or another account.
        owner = lab.exec("id", "-u", "contracttp").strip(), lab.exec("id", "-g", "contracttp").strip()
        assert (str(result.pop("euid")), str(result.pop("egid"))) == owner, result
        assert result == {
            "exec": False, "shell_exec": False, "putenv": False, "etc": False, "other": False, "own": True,
            "temp": f"{home}/tmp",  # noqa: S108 -- the account's own temp, which is the point
            "temp_write": True, "url_include": "0", "curl": True, "mysqli": True,
        }, result
        assert "X-Powered-By" not in head
        try:
            # Weakened twin: the native pool without PRAHO's directives really reaches outside the account.
            lab.exec("sh", "-c", f"sed -i '/open_basedir/d;/disable_functions/d;/sys_temp_dir/d' /etc/php/*/fpm/pool.d/{identity}.conf && systemctl reload \"php$(ls /etc/php)-fpm.service\"")
            weak, _ = php_probe(lab, domain)
            assert weak["exec"] is True and weak["etc"] is True
            assert f"{identity}:php_pool" in report(lab)["accounts"]["drift"]
            lab.exec("perl", POLICY, "converge", identity)
            repaired, _ = php_probe(lab, domain)
            assert repaired["exec"] is False and repaired["etc"] is False
            # A native PHP change never reaches the dispatcher; the check reports it.
            lab.exec("virtualmin", "modify-web", "--domain", domain, "--php-fpm-mode", "dynamic")
            assert f"{identity}:php_pool" in report(lab)["accounts"]["drift"]
        finally:
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")
        assert f"{identity}:php_pool" not in report(lab)["accounts"]["drift"]


def log_modes(lab: Lab, domain: str) -> set[str]:
    listing = lab.exec("sh", "-c", f"stat -c '%a %U:%G' /var/log/virtualmin/{domain}_access_log /var/log/virtualmin/{domain}_error_log")
    return {"0" + line for line in listing.strip().splitlines()}


def test_account_logs_stay_private_through_create_and_an_apache_recreation(lab: Lab) -> None:
    harden_webmin(lab)
    domain, user = "contract-tenant-logs.praho.test", "contracttl"
    other_domain, other = "contract-tenant-logs2.praho.test", "contracttm"
    for name in (domain, other_domain):
        lab.remove_domain(name)
    try:
        native_create(lab, domain, user, login_shell="/bin/false", description=NEUTRAL)
        native_create(lab, other_domain, other, login_shell="/bin/false", description=NEUTRAL)
        wait_for_repair(lab, user)
        wait_for_repair(lab, other)
        deadline = time.monotonic() + 30
        while log_modes(lab, domain) != {f"0640 root:{user}"} and time.monotonic() < deadline:
            time.sleep(1)
        assert log_modes(lab, domain) == {f"0640 root:{user}"}
        assert lab.exec("stat", "-c", "%a", "/home").strip() == "711"
        assert lab.exec("stat", "-c", "%a", "/var/log/virtualmin").strip() == "751"
        access = f"/var/log/virtualmin/{domain}_access_log"
        # The owner reads its own log; another account reads neither the log nor the list of accounts.
        lab.exec("runuser", "-u", user, "--", "cat", access)
        denied = lab.exec("sh", "-c", f"runuser -u {other} -- cat {access} >/dev/null 2>&1; echo $?").strip()
        assert denied != "0"
        listing = lab.exec("sh", "-c", f"runuser -u {other} -- ls /home >/dev/null 2>&1; echo $?").strip()
        assert listing != "0"
        # Apache recreates a removed log on a graceful reload, as root under its PRAHO umask.
        error = f"/var/log/virtualmin/{domain}_error_log"
        lab.exec("rm", "-f", error)
        lab.exec("apache2ctl", "graceful")
        deadline = time.monotonic() + 15
        while lab.exec("sh", "-c", f"test -e {error} && echo yes || echo no").strip() != "yes" and time.monotonic() < deadline:
            time.sleep(0.5)
        assert lab.exec("stat", "-c", "%a %U:%G", error).strip() == "640 root:root"
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        assert f"{identity}:logs" in report(lab)["accounts"]["drift"]
        # No native event marks this; the retry timer finds it and the repair path hands it back.
        assert "logs=1" in lab.exec("perl", POLICY, "retry-failed")
        deadline = time.monotonic() + 30
        while log_modes(lab, domain) != {f"0640 root:{user}"} and time.monotonic() < deadline:
            time.sleep(1)
        assert log_modes(lab, domain) == {f"0640 root:{user}"}
        assert f"{identity}:logs" not in report(lab)["accounts"]["drift"]
    finally:
        for name in (domain, other_domain):
            lab.remove_domain(name)


def test_the_stripped_suid_bits_stay_off_through_a_package_reinstall(lab: Lab) -> None:
    harden_webmin(lab)
    assert report(lab)["controls"]["suid"] == "pass"
    for path in ("/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/gpasswd", "/usr/bin/newgrp"):
        assert lab.exec("stat", "-c", "%a", path).strip() == "755", path
    # Kept on purpose: su, passwd and mount stay SUID.
    assert lab.exec("stat", "-c", "%a", "/usr/bin/su").strip() == "4755"
    lab.exec(
        "env", "DEBIAN_FRONTEND=noninteractive", "timeout", "240", "apt-get", "install", "--reinstall", "-y",
        "-o", "Dpkg::Options::=--force-confold", "passwd",
    )
    assert lab.exec("stat", "-c", "%a", "/usr/bin/chfn").strip() == "755"
    assert report(lab)["controls"]["suid"] == "pass"
    # A bit restored some other way, with the statoverride still in place, is reset by the next hardening run.
    lab.exec("chmod", "4755", "/usr/bin/chfn")
    assert report(lab)["controls"]["suid"] == "fail"
    harden_webmin(lab)
    assert lab.exec("stat", "-c", "%a", "/usr/bin/chfn").strip() == "755"
    assert report(lab)["controls"]["suid"] == "pass"


def test_the_kernel_tier_is_skipped_in_the_container_and_network_sysctls_moved_to_a_drop_in(lab: Lab) -> None:
    harden_webmin(lab)
    assert report(lab)["controls"]["kernel"] == "skipped"
    # Nothing kernel-global was written or mounted: those would change the machine running the lab.
    assert lab.exec("sh", "-c", "test -e /etc/sysctl.d/99-praho-kernel.conf && echo yes || echo no").strip() == "no"
    assert "hidepid" not in lab.exec("findmnt", "-n", "-o", "OPTIONS", "/proc")
    assert "hidepid" not in lab.exec("cat", "/etc/fstab")
    # The network sysctls are per namespace and still apply, from the drop-in only.
    assert lab.exec("sh", "-c", "grep -c '^net\\.' /etc/sysctl.conf || true").strip() == "0"
    assert "net.ipv4.tcp_syncookies = 1" in lab.exec("cat", "/etc/sysctl.d/99-praho-net.conf")
    assert lab.exec("cat", "/proc/sys/net/ipv4/conf/all/rp_filter").strip() == "1"


def apt_timer_state(lab: Lab) -> tuple[str, str, str]:
    timers = lab.exec("sh", "-c", "systemctl is-active apt-daily.timer apt-daily-upgrade.timer | tr '\\n' ' '").strip()
    armed = "systemctl list-units --state=active --plain --no-legend --type=timer 'praho-apt-resume*'"
    resume = "active" if lab.exec("sh", "-c", f"{armed} || true").strip() else "inactive"
    # The record's first line is the generation of the pause that owns it.
    paused = lab.exec("sh", "-c", "tail -n +2 /var/lib/praho/apt-pause/timers 2>/dev/null | tr -s '\\n' ' ' || true").strip()
    return timers, resume, paused


def start_armed_resume(lab: Lab) -> None:
    """Start the one armed apt resume now (instead of waiting hours) and wait for it to finish.

    systemd-run's transient resume is Type=simple: `systemctl start` returns once the process launches, not when the
    resume has brought the timers back, so its state is judged only once the service is no longer active.
    """
    armed = "systemctl list-units --state=active --plain --no-legend --type=timer 'praho-apt-resume-*' | awk '{ print $1 }'"
    (unit,) = lab.exec("sh", "-c", armed).split()
    service = shlex.quote(unit.removesuffix(".timer") + ".service")
    lab.exec("systemctl", "start", unit.removesuffix(".timer") + ".service")
    lab.exec(
        "sh", "-c", f"i=0; while systemctl is-active --quiet {service}; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done"
    )


def test_a_hardening_run_pauses_the_apt_timers_and_always_gets_them_back(lab: Lab) -> None:
    harden_webmin(lab)
    # A healthy node has no findings under the lab profile, so the refusal below is the broken state's alone.
    assert tenant_findings(["PRAHO_TENANT_V1 " + json.dumps(report(lab))], LAB_PROFILE) == []
    # Success: both timers run again, nothing is left paused and no resume is pending.
    assert apt_timer_state(lab) == ("active active", "inactive", "")
    assert report(lab)["controls"]["update_safety"] == "pass"
    # Failure: a run that stops after the pause leaves its resume armed with the timers it paused.
    blocker = "/var/lib/praho/tenant/processing"
    lab.exec("sh", "-c", f"rmdir {blocker} && touch {blocker}")
    try:
        result = AnsibleService().run_playbook(
            lab.server.node_deployment,
            "virtualmin_harden.yml",
            {"security_hardening_approved": True, "praho_api_user": lab.server.api_username},
            timeout_seconds=1200,
        )
        assert result.is_ok() and not result.unwrap().success
        assert apt_timer_state(lab) == ("inactive inactive", "active", "apt-daily.timer apt-daily-upgrade.timer")
        # The broken repair state is never an empty queue: the report blocks admission, for exactly that reason.
        broken = report(lab)
        assert broken["controls"]["dispatcher"] == "fail"
        assert broken["accounts"]["dirty"] >= 1
        findings = tenant_findings(["PRAHO_TENANT_V1 " + json.dumps(broken)], LAB_PROFILE)
        assert "dispatcher: fail" in findings and any(f.startswith("accounts awaiting repair:") for f in findings), findings
        # While paused with a recorded, armed resume, update safety still holds.
        assert report(lab)["controls"]["update_safety"] == "pass"
        # A resume armed by an earlier pause never acts on this one.
        lab.exec("/usr/local/libexec/praho-apt-pause", "resume", "1")
        assert apt_timer_state(lab) == ("inactive inactive", "active", "apt-daily.timer apt-daily-upgrade.timer")
        # The armed resume (here started early instead of waiting hours) brings back exactly what was paused.
        start_armed_resume(lab)
        assert apt_timer_state(lab)[0::2] == ("active active", "")
    finally:
        lab.exec("sh", "-c", f"[ -d {blocker} ] || {{ rm -f {blocker} && mkdir -m 0700 {blocker}; }}")
        lab.exec("sh", "-c", "/usr/local/libexec/praho-apt-pause resume || true")
    harden_webmin(lab)
    assert apt_timer_state(lab) == ("active active", "inactive", "")


def test_root_repairs_never_follow_a_symlink_an_account_plants_in_its_home(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-plant.praho.test", "contracttp2") as domain, lab.domain(
        "contract-tenant-victim.praho.test", "contracttv"
    ):
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        web = "/home/contracttp2/public_html"
        victim = "/home/contracttv/public_html/.htaccess"
        lab.exec("sh", "-c", f"printf 'Options +ExecCGI\\n' > {victim} && chown contracttv: {victim} && chmod 0644 {victim}")
        before = lab.exec("stat", "-c", "%U:%G %a", victim).strip()
        # As the owner could: a .htaccess pointing at another account's file, and a directory pointing at /root.
        lab.exec("runuser", "-u", "contracttp2", "--", "ln", "-s", victim, f"{web}/.htaccess")
        lab.exec("runuser", "-u", "contracttp2", "--", "ln", "-s", "/root", f"{web}/escape")
        try:
            result = lab.exec("sh", "-c", f"perl {POLICY} converge {identity} 2>&1; echo rc=$?")
            # The walk runs as the owner, who cannot read the other account's file: it refuses instead of passing.
            assert "rc=0" not in result, result
            assert "cannot be read" in result, result
            # Nothing outside the account changed.
            assert lab.exec("stat", "-c", "%U:%G %a", victim).strip() == before
            assert lab.exec("stat", "-c", "%U:%G %a", "/root").strip() == "root:root 700"
        finally:
            lab.exec("rm", "-f", f"{web}/.htaccess", f"{web}/escape")
            lab.exec("perl", POLICY, "converge", identity)


def test_the_pause_program_survives_a_retry_and_restores_every_recorded_timer(lab: Lab) -> None:
    harden_webmin(lab)
    pause = "/usr/local/libexec/praho-apt-pause"
    armed = "systemctl list-units --state=active --plain --no-legend --type=timer 'praho-apt-resume-*' | awk '{ print $1 }'"
    try:
        # A second hold (a retry after an interrupted run, or an overlapping run) keeps every recorded timer; each
        # hold keeps its own armed resume, and the record names the latest.
        first = lab.exec(pause, "pause", "3h").strip()
        second = lab.exec(pause, "pause", "3h").strip()
        assert apt_timer_state(lab)[2] == "apt-daily.timer apt-daily-upgrade.timer"
        generation = lab.exec("head", "-n", "1", "/var/lib/praho/apt-pause/timers").strip()
        assert generation == second
        assert sorted(lab.exec("sh", "-c", armed).split()) == sorted(
            [f"praho-apt-resume-{first}.timer", f"praho-apt-resume-{second}.timer"]
        )
        assert report(lab)["controls"]["update_safety"] == "pass"
        # The first run releasing its own hold leaves the second one's pause in place.
        lab.exec(pause, "resume", first)
        assert apt_timer_state(lab)[0] == "inactive inactive"
        lab.exec(pause, "resume")
        assert apt_timer_state(lab) == ("active active", "inactive", "")
        # With only the upgrade timer enabled, a retry still restores it.
        lab.exec("systemctl", "disable", "--now", "apt-daily.timer")
        lab.exec(pause, "pause", "3h")
        lab.exec(pause, "pause", "3h")
        lab.exec(pause, "resume")
        assert apt_timer_state(lab)[0] == "inactive active"
        # A record without a generation line (no resume bound to it) is still restored in full.
        lab.exec("systemctl", "enable", "--now", "apt-daily.timer")
        lab.exec("sh", "-c", "printf 'apt-daily.timer\\napt-daily-upgrade.timer' > /var/lib/praho/apt-pause/timers")
        lab.exec("systemctl", "stop", "apt-daily.timer", "apt-daily-upgrade.timer")
        lab.exec(pause, "resume")
        assert apt_timer_state(lab) == ("active active", "inactive", "")
    finally:
        lab.exec("sh", "-c", f"{pause} resume || true; systemctl enable --now apt-daily.timer apt-daily-upgrade.timer")


def test_logs_stay_private_after_a_rename(lab: Lab) -> None:
    harden_webmin(lab)
    old, new, user = "contract-tenant-rename.praho.test", "contract-tenant-renamed.praho.test", "contracttn"
    for name in (old, new):
        lab.remove_domain(name)
    try:
        native_create(lab, old, user, login_shell="/bin/false", description=NEUTRAL)
        wait_for_repair(lab, user)
        # The creation repair has finished and its logs are private before the rename, so only the rename is judged.
        deadline = time.monotonic() + 30
        while log_modes(lab, old) != {f"0640 root:{user}"} and time.monotonic() < deadline:
            time.sleep(1)
        assert log_modes(lab, old) == {f"0640 root:{user}"}
        assert report(lab)["accounts"]["dirty"] == 0
        lab.exec("virtualmin", "modify-domain", "--domain", old, "--newdomain", new)
        # The rename moves the logs and Virtualmin resets them; the dispatcher, or at the latest the retry timer, hands
        # them back.
        deadline = time.monotonic() + 30
        while log_modes(lab, new) != {f"0640 root:{user}"} and time.monotonic() < deadline:
            time.sleep(1)
        if log_modes(lab, new) != {f"0640 root:{user}"}:
            lab.exec("perl", POLICY, "retry-failed")
            deadline = time.monotonic() + 30
            while log_modes(lab, new) != {f"0640 root:{user}"} and time.monotonic() < deadline:
                time.sleep(1)
        assert log_modes(lab, new) == {f"0640 root:{user}"}
        assert report(lab)["accounts"]["drift"] == []
    finally:
        for name in (old, new):
            lab.remove_domain(name)


def test_the_report_fails_while_the_home_guard_is_off(lab: Lab) -> None:
    harden_webmin(lab)
    assert report(lab)["controls"]["htaccess"] == "pass"
    try:
        lab.exec("sh", "-c", "a2disconf -q praho-home-symlinks && systemctl reload apache2")
        # Without the guard Debian's FollowSymLinks reaches every home: the report must not stay green.
        assert report(lab)["controls"]["htaccess"] == "fail"
    finally:
        harden_webmin(lab)
    assert report(lab)["controls"]["htaccess"] == "pass"


def test_verify_binds_evidence_and_refuses_an_account_that_lost_its_website(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-verify.praho.test", "contracttx") as domain:
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        node = "cd" * 32
        out = lab.exec("perl", POLICY, "verify", domain, "lab-op-1", node)
        evidence = json.loads(next(line for line in out.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
        assert evidence["verified"] is True and evidence["operation"] == "lab-op-1" and evidence["domain_id"] == identity
        assert evidence["identity"] == node and evidence["domain"] == domain
        assert evidence["owner"] == "contracttx" and evidence["sites"] == [identity]
        try:
            # Feature loss (as an incomplete restore leaves it): the gate refuses instead of passing what remains.
            lab.exec("virtualmin", "disable-feature", "--domain", domain, "--web")
            out = lab.exec("sh", "-c", f"perl {POLICY} verify {domain} lab-op-2 {node}; echo rc=$?")
            evidence = json.loads(next(line for line in out.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
            assert evidence["verified"] is False and "rc=1" in out
            assert "required hosting features" in evidence["error"]
            assert f"{identity}:scope" in report(lab)["accounts"]["drift"]
        finally:
            lab.exec("sh", "-c", f"virtualmin enable-feature --domain {domain} --web || true")
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")


def test_a_swapped_ancestor_of_a_sub_server_is_refused_and_never_followed_by_root(lab: Lab) -> None:
    harden_webmin(lab)
    with lab.domain("contract-tenant-anc.praho.test", "contractta") as domain, lab.domain(
        "contract-tenant-anv.praho.test", "contracttb"
    ):
        sub = f"sub.{domain}"
        lab.exec("virtualmin", "create-domain", "--domain", sub, "--parent", domain, "--dir", "--web")
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        sub_id = lab.exec("virtualmin", "list-domains", "--domain", sub, "--id-only").strip()
        lab.exec("perl", POLICY, "converge", identity)
        pool = lab.exec("sh", "-c", f"ls /etc/php/*/fpm/pool.d/{sub_id}.conf").strip()
        victim = "/home/contracttb/public_html"
        before = lab.exec("stat", "-c", "%U:%G %a", victim).strip()
        try:
            # The owner swaps the sub-server's ancestor for a link to another account's web root.
            lab.exec("runuser", "-u", "contractta", "--", "sh", "-c", f"cd /home/contractta && mv domains domains.real && ln -s {victim} domains")
            lab.exec("sh", "-c", f"sed -i 's/^pm = ondemand/pm = dynamic/' {pool}")
            out = lab.exec("sh", "-c", f"perl {POLICY} converge {identity} 2>&1; echo rc=$?")
            assert "rc=0" not in out, out
            assert "not canonical" in out or "cannot" in out, out
            # Root followed nothing: the other account and the swapped pool are untouched.
            assert lab.exec("stat", "-c", "%U:%G %a", victim).strip() == before
            assert "pm = dynamic" in lab.exec("cat", pool)
            assert f"{identity}:php_pool" in report(lab)["accounts"]["drift"]
        finally:
            lab.exec("sh", "-c", "cd /home/contractta && [ -L domains ] && rm -f domains && mv domains.real domains || true")
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")
        assert f"{identity}:php_pool" not in report(lab)["accounts"]["drift"]


def test_the_pause_restores_each_timers_running_state_and_never_its_enablement(lab: Lab) -> None:
    harden_webmin(lab)
    pause = "/usr/local/libexec/praho-apt-pause"
    timer = "apt-daily.timer"
    armed = "systemctl list-units --state=active --plain --no-legend --type=timer 'praho-apt-resume-*' | awk '{ print $1 }'"

    def state() -> tuple[str, str]:
        return (
            lab.exec("sh", "-c", f"systemctl is-enabled {timer} || true").strip(),
            lab.exec("sh", "-c", f"systemctl is-active {timer} || true").strip(),
        )

    try:
        for enabled in (True, False):
            for active in (True, False):
                lab.exec("systemctl", "enable" if enabled else "disable", timer)
                lab.exec("systemctl", "start" if active else "stop", timer)
                expected = state()
                for recovery in ("resume", "deadman"):
                    with_label = f"enabled={enabled} active={active} {recovery}"
                    lab.exec(pause, "pause", "3h")
                    assert state()[1] == "inactive", with_label
                    if recovery == "resume":
                        lab.exec(pause, "resume")
                    else:
                        unit = lab.exec("sh", "-c", armed).strip()
                        lab.exec("systemctl", "start", unit.removesuffix(".timer") + ".service")
                        # The armed resume has finished only once its record is gone.
                        for _ in range(30):
                            if lab.exec("sh", "-c", "test -e /var/lib/praho/apt-pause/timers && echo held || true").strip() != "held":
                                break
                            time.sleep(1)
                        lab.exec("sh", "-c", f"systemctl stop {unit} || true")
                    assert state() == expected, with_label
    finally:
        lab.exec("sh", "-c", f"{pause} resume || true; systemctl enable --now {timer}")


def harden_check_mode(lab: Lab) -> tuple[bool, dict[str, int], str]:
    result = AnsibleService().run_playbook(
        lab.server.node_deployment,
        "virtualmin_harden.yml",
        {"security_hardening_approved": True, "praho_api_user": lab.server.api_username},
        timeout_seconds=1200,
        check_mode=True,
    )
    assert result.is_ok(), "check-mode transport failed"
    out = result.unwrap()
    return out.success, dict(out.stats or {}), out.stdout or ""


def task_changed(stdout: str, task: str) -> bool:
    """Whether the named task reported a change in the play's output."""
    block = stdout.split(f"TASK [{task}]", 1)
    return len(block) == 2 and "changed:" in block[1].split("TASK [", 1)[0]


def test_check_mode_reports_a_converged_node_unchanged_and_drift_without_repairing_it(lab: Lab) -> None:
    harden_webmin(lab)
    success, stats, stdout = harden_check_mode(lab)
    changed = [line for line in stdout.splitlines() if line.startswith("changed:")]
    assert success and stats.get("changed") == 0, (stats, changed)
    guard = "/etc/apache2/conf-available/praho-home-symlinks.conf"
    original = lab.exec("cat", guard)
    with lab.domain("contract-tenant-dry.praho.test", "contracttd") as domain:
        identity = lab.exec("virtualmin", "list-domains", "--domain", domain, "--id-only").strip()
        lab.exec("perl", POLICY, "converge", identity)
        try:
            # Drift early in the play (the /home guard) and late (an account's shell, judged by the final report).
            lab.exec("sh", "-c", f"echo '# local edit' >> {guard}")
            lab.exec("usermod", "-s", "/bin/bash", "contracttd")
            # And a live value a command manages, with its file untouched.
            lab.exec("sysctl", "-q", "-w", "net.ipv4.conf.all.send_redirects=1")
            success, stats, stdout = harden_check_mode(lab)
            # The dry run completes and reports both, and changes nothing on the node.
            assert success, stdout[-3000:]
            assert task_changed(stdout, "Keep customer web roots from linking outside their owner"), stdout[-3000:]
            assert task_changed(stdout, "Report drift a real run would repair: apply the network sysctls"), stdout[-3000:]
            assert lab.exec("sysctl", "-n", "net.ipv4.conf.all.send_redirects").strip() == "1"
            drift = next(line for line in stdout.splitlines() if "Tenant baseline drift:" in line)
            assert "shell" in drift and "htaccess" in drift, drift
            assert "# local edit" in lab.exec("cat", guard)
            assert lab.exec("getent", "passwd", "contracttd").strip().endswith(":/bin/bash")
        finally:
            lab.exec("sh", "-c", f"printf '%s' {shlex.quote(original)} > {guard}")
            lab.exec("sysctl", "-q", "-w", "net.ipv4.conf.all.send_redirects=0")
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")
    harden_webmin(lab)


def test_a_resume_that_cannot_restore_keeps_its_record_and_armed_resume_and_marks_the_node(lab: Lab) -> None:
    harden_webmin(lab)
    pause = "/usr/local/libexec/praho-apt-pause"
    record = "/var/lib/praho/apt-pause/timers"
    marker = "/var/lib/praho/apt-pause/resume-failed"
    armed = "systemctl list-units --state=active --plain --no-legend --type=timer 'praho-apt-resume-*' | awk '{ print $1 }'"
    try:
        lab.exec(pause, "pause", "3h")
        # A record naming a timer the program will not start: every other timer is still attempted.
        lab.exec("sh", "-c", f"echo bogus.timer >> {record}")
        out = lab.exec("sh", "-c", f"{pause} resume 2>&1; echo rc=$?")
        assert "rc=1" in out and "bogus.timer" in out, out
        assert lab.exec("sh", "-c", f"test -e {record} && test -e {marker} && echo kept").strip() == "kept"
        assert lab.exec("sh", "-c", armed).strip().startswith("praho-apt-resume-")
        assert report(lab)["controls"]["update_safety"] == "fail"
        # Once the record is restorable, the armed resume brings the timers back and clears the marker.
        lab.exec("sed", "-i", "/bogus.timer/d", record)
        start_armed_resume(lab)
        assert lab.exec("sh", "-c", f"test -e {marker} || echo cleared").strip() == "cleared"
        assert lab.exec("systemctl", "is-active", "apt-daily-upgrade.timer").strip() == "active"
        assert report(lab)["controls"]["update_safety"] == "pass"
    finally:
        lab.exec("sh", "-c", f"sed -i '/bogus.timer/d' {record} 2>/dev/null; {pause} resume || true; rm -f {marker}")


def test_a_pause_leaves_a_masked_timer_alone_and_still_pauses_the_other(lab: Lab) -> None:
    harden_webmin(lab)
    pause = "/usr/local/libexec/praho-apt-pause"
    try:
        lab.exec("systemctl", "start", "apt-daily.timer")
        lab.exec("systemctl", "mask", "--runtime", "apt-daily.timer")
        masked = "systemctl is-active apt-daily.timer || true"
        before = lab.exec("sh", "-c", masked).strip()
        generation = lab.exec(pause, "pause", "3h").strip()
        # The masked timer could never be started again, so it is neither stopped nor recorded; the run goes on.
        assert lab.exec("sh", "-c", masked).strip() == before
        assert lab.exec("sh", "-c", "systemctl is-active apt-daily-upgrade.timer || true").strip() == "inactive"
        assert "apt-daily.timer" not in lab.exec("tail", "-n", "+2", "/var/lib/praho/apt-pause/timers")
        lab.exec(pause, "resume", generation)
        assert lab.exec("systemctl", "is-active", "apt-daily-upgrade.timer").strip() == "active"
    finally:
        lab.exec(
            "sh", "-c", f"systemctl unmask --runtime apt-daily.timer; {pause} resume || true; systemctl start apt-daily.timer"
        )


def test_platform_verifies_an_account_through_the_real_transport_and_refuses_a_drifted_one(lab: Lab) -> None:
    # The whole lifecycle gate: Platform's call, virtualmin_tenant_verify.yml over enrolled SSH, the node program, the
    # receipt.
    from apps.provisioning.tenant_verification import verify_account_tenancy  # noqa: PLC0415 -- needs lab settings
    from apps.provisioning.virtualmin_models import VirtualminServer  # noqa: PLC0415

    harden_webmin(lab)
    # The lab node runs the tenant program; select its lab profile for this test only, so the gate asks the node.
    previous = lab.server.security_policy_version
    VirtualminServer.objects.filter(pk=lab.server.pk).update(security_policy_version=LAB_PROFILE)
    lab.server.refresh_from_db()
    try:
        _gate_round_trip(lab, verify_account_tenancy)
    finally:
        VirtualminServer.objects.filter(pk=lab.server.pk).update(security_policy_version=previous)
        lab.server.refresh_from_db()


def _gate_round_trip(lab: Lab, verify_account_tenancy: object) -> None:
    assert callable(verify_account_tenancy)
    with lab.domain("contract-tenant-gate.praho.test", "contracttg") as domain:
        verified = verify_account_tenancy(lab.server, domain, "lab-gate-1")
        assert verified.is_ok(), verified
        receipt = verified.unwrap()
        assert receipt["verified"] is True and receipt["domain"] == domain and receipt["operation"] == "lab-gate-1"
        identity = receipt["domain_id"]
        # The read-only check (a component target's) answers the same receipt through its own playbook, the one in
        # virtualmin_tenant_check.yml; it records
        # nothing under /etc and leaves a drifted shell as it found it.
        commits = lab.exec("sh", "-c", "cd /etc && git rev-list --count HEAD 2>/dev/null || echo none").strip()
        # usermod does not pass through Virtualmin's post_command, so no repair is queued behind the probe.
        lab.exec("usermod", "-s", "/bin/bash", "contracttg")
        try:
            judged = verify_account_tenancy(lab.server, domain, "lab-gate-4", converge=False)
            assert judged.is_err() and "shell" in judged.unwrap_err(), judged
            assert lab.exec("getent", "passwd", "contracttg").strip().endswith(":/bin/bash")
            assert lab.exec("sh", "-c", "cd /etc && git rev-list --count HEAD 2>/dev/null || echo none").strip() == commits
        finally:
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")
        assert verify_account_tenancy(lab.server, domain, "lab-gate-5", converge=False).is_ok()
        # The node's own baseline breaking between inspections (its repair path stopped) refuses a healthy account.
        lab.exec("systemctl", "stop", "praho-tenant-repair.path")
        try:
            stale = verify_account_tenancy(lab.server, domain, "lab-gate-3")
            assert stale.is_err() and "no longer holds" in stale.unwrap_err() and "dispatcher" in stale.unwrap_err(), stale
        finally:
            lab.exec("systemctl", "start", "praho-tenant-repair.path")
        try:
            lab.exec("virtualmin", "disable-feature", "--domain", domain, "--web")
            refused = verify_account_tenancy(lab.server, domain, "lab-gate-2")
            assert refused.is_err() and "required hosting features" in refused.unwrap_err(), refused
        finally:
            lab.exec("sh", "-c", f"virtualmin enable-feature --domain {domain} --web || true")
            lab.exec("sh", "-c", f"perl {POLICY} converge {identity} || true")


def test_re_hardening_a_base_profile_node_leaves_its_accounts_alone(lab: Lab) -> None:
    # Only an operator's move to the tenant profile converges accounts; an SSH-rotation re-harden on a base node
    # never changes an owner's shell, CGI or overrides (ADR-0078 section 6).
    from apps.provisioning.node_security_profiles import BASE_PROFILE  # noqa: PLC0415 -- needs lab settings
    from apps.provisioning.virtualmin_models import VirtualminServer  # noqa: PLC0415

    harden_webmin(lab)
    with lab.domain("contract-tenant-base.praho.test", "contracttbase"):
        # The program a tenant run installed is still on this node: keep its own repair from racing the probe, so
        # only the hardening run could change the shell.
        lab.exec("sh", "-c", f"perl {POLICY} converge-pending >/dev/null 2>&1 || true")
        lab.exec("systemctl", "stop", "praho-tenant-repair.path", "praho-tenant-retry.timer")
        lab.exec("usermod", "-s", "/bin/bash", "contracttbase")
        previous = lab.server.security_policy_version
        VirtualminServer.objects.filter(pk=lab.server.pk).update(security_policy_version=BASE_PROFILE)
        lab.server.refresh_from_db()
        try:
            harden_webmin(lab)
            assert lab.exec("getent", "passwd", "contracttbase").strip().endswith(":/bin/bash")
        finally:
            VirtualminServer.objects.filter(pk=lab.server.pk).update(security_policy_version=previous)
            lab.server.refresh_from_db()
            lab.exec("systemctl", "start", "praho-tenant-repair.path", "praho-tenant-retry.timer")
        # Back on the tenant profile, the same re-harden converges it.
        harden_webmin(lab)
        assert lab.exec("getent", "passwd", "contracttbase").strip().endswith(":/bin/false")


def test_one_customers_refused_site_never_stops_hardening_the_node(lab: Lab) -> None:
    # A site whose .htaccess asks for more than the baseline allows is that account's failed repair; the node still
    # finishes hardening (CGI runners, modules, the report), and the report withholds admission until it is fixed.
    harden_webmin(lab)
    with lab.domain("contract-tenant-refused.praho.test", "contracttref"):
        htaccess = "/home/contracttref/public_html/.htaccess"
        lab.exec("sh", "-c", f"printf 'Options +ExecCGI\\n' > {htaccess} && chown contracttref: {htaccess}")
        try:
            harden_webmin(lab)  # asserts the play completed
            broken = report(lab)
            assert broken["accounts"]["drift"] or broken["accounts"]["failed"], broken
            assert lab.exec("sh", "-c", "a2query -m cgid >/dev/null 2>&1 && echo on || echo off").strip() == "off"
        finally:
            lab.exec("rm", "-f", htaccess)
    harden_webmin(lab)


def test_create_domain_refuses_a_custom_field_the_node_never_declared(lab: Lab) -> None:
    # Why the seed field goes only to tenant-profile nodes: Virtualmin prints its usage and creates nothing.
    name = "contract-undeclared-field.praho.test"
    try:
        out = lab.exec(
            "sh", "-c",
            f"virtualmin create-domain --domain {name} --pass 'Probe-fixture42!' --unix --dir --web"
            " --field-praho_undeclared x 2>&1; echo rc=$?",
        )
        assert "rc=0" not in out or "usage" in out.lower(), out
        listed = lab.exec("sh", "-c", f"virtualmin list-domains --domain {name} --name-only 2>&1 || true")
        assert "does not exist" in listed, listed
    finally:
        lab.exec("sh", "-c", f"virtualmin delete-domain --domain {name} >/dev/null 2>&1 || true")


def test_the_async_repair_waits_out_a_component_fence_and_converges_after_release(lab: Lab) -> None:
    # A restore's post_command marks the account dirty while a component move holds it still; the path unit's
    # repair defers it (never failed, vhost untouched) and the retry timer's queue converges it once released.
    harden_webmin(lab)
    with lab.domain("contract-tenant-fenced.praho.test", "contracttfence"):
        identity = lab.exec("virtualmin", "list-domains", "--domain", "contract-tenant-fenced.praho.test", "--id-only").strip()
        # The web ingress hold, the first a component move applies and the last it releases.
        fence = f"/var/lib/praho/component-web-fences/{identity}.json"
        conf = lab.exec("sh", "-c", "grep -l 'contract-tenant-fenced.praho.test' /etc/apache2/sites-available/*.conf | head -1").strip()
        try:
            lab.exec("sh", "-c", f"mkdir -p -m 0700 /var/lib/praho/component-web-fences && printf '{{\"schema\": 1, \"phase\": \"held\"}}' > {fence}")
            lab.exec("usermod", "-s", "/bin/bash", "contracttfence")
            before = lab.exec("sha256sum", conf)
            lab.exec("sh", "-c", f"printf '1\\n' > /var/lib/praho/tenant/dirty/{identity}")
            deferred = ""
            for _ in range(60):
                deferred = lab.exec("sh", "-c", f"test -e /var/lib/praho/tenant/deferred/{identity} && echo yes || true").strip()
                if deferred:
                    break
                time.sleep(1)
            assert deferred == "yes"
            assert lab.exec("getent", "passwd", "contracttfence").strip().endswith(":/bin/bash")
            assert lab.exec("sha256sum", conf) == before
            assert lab.exec("sh", "-c", f"test -e /var/lib/praho/tenant/failed/{identity} && echo failed || true").strip() == ""
            lab.exec("sh", "-c", f"printf '{{\"schema\": 1, \"phase\": \"released\"}}' > {fence}")
            lab.exec("systemctl", "start", "praho-tenant-retry.service")
            for _ in range(60):
                if lab.exec("getent", "passwd", "contracttfence").strip().endswith(":/bin/false"):
                    break
                time.sleep(1)
            assert lab.exec("getent", "passwd", "contracttfence").strip().endswith(":/bin/false")
        finally:
            lab.exec("rm", "-f", fence, f"/var/lib/praho/tenant/deferred/{identity}")
