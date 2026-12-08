"""Actual Portal events traverse the shared role, engine, LAPI and packet filter."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from uuid import uuid4

import pytest
import yaml
from jinja2 import Environment, StrictUndefined
from test_crowdsec_bouncer_docker import assert_reachable, fetch, put
from test_crowdsec_role_docker import _package
from test_ssh_hardening_docker import DOCKER, ROOT, docker, harden, ssh, ssh_target

__all__ = ["ssh_target"]
pytestmark = pytest.mark.docker
EVENT_PATH = "/var/log/praho/portal/portal-auth.jsonl"
PSEUDONYM = "e" * 64
READ_ALERTS = """import json,sqlite3
from contextlib import closing
with closing(sqlite3.connect('file:/var/lib/crowdsec/data/crowdsec.db?mode=ro',uri=True)) as c:
 rows=c.execute("SELECT scenario,source_value,simulated FROM alerts WHERE scenario LIKE 'praho/portal-%'").fetchall()
 assert 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' not in '\\n'.join(c.iterdump()), 'Account pseudonym was stored in LAPI event metadata'
 print(json.dumps(rows))
"""
HTTPS = """import http.server,socket,ssl,threading
class Web(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.end_headers();self.wfile.write(b'crowdsec-https-control')
 def log_message(self,*args): pass
class Web6(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain('/root/portal-cert.pem','/root/portal-key.pem')
for cls,host in ((http.server.ThreadingHTTPServer,'192.0.2.1'),(Web6,'fd00:767::1')):
 server=cls((host,443),Web);server.socket=context.wrap_socket(server.socket,server_side=True)
 threading.Thread(target=server.serve_forever,daemon=True).start()
threading.Event().wait()
"""
SSH_BANNER = """import socket,sys
try:
 with socket.create_connection((sys.argv[1],9876),timeout=.6,source_address=(sys.argv[2],0)) as connection:
  banner=connection.recv(64)
except OSError:
 sys.exit(2)
sys.exit(0 if banner.startswith(b'SSH-') else 3)
"""


def _ssh_banner(target: str, destination: str, source: str) -> int:
    return docker(
        "exec", target, "ip", "netns", "exec", "outside", "python3", "-I", "-c", SSH_BANNER, destination, source, check=False
    ).returncode


def _emit(target: str, address: str, event: str, reason: str, count: int) -> None:
    timestamp = docker("exec", target, "date", "-u", "+%Y-%m-%dT%H:%M:%SZ").stdout.strip()
    payload = {
        "schema": 1,
        "timestamp": timestamp,
        "event": event,
        "ip": address,
        "account": PSEUDONYM,
        "reason": reason,
    }
    docker("exec", "-i", target, "tee", "-a", EVENT_PATH, input_text=(json.dumps(payload) + "\n") * count)


def _alerts(target: str, required: set[tuple[str, str, int]]) -> list[list[object]]:
    deadline = time.monotonic() + 30
    while True:
        rows = json.loads(docker("exec", target, "python3", "-I", "-c", READ_ALERTS).stdout)
        if required <= {tuple(row) for row in rows}:
            return rows
        if time.monotonic() >= deadline:
            explanation = docker(
                "exec",
                target,
                "cscli",
                "-o",
                "json",
                "explain",
                "--file",
                EVENT_PATH,
                "--type",
                "praho_portal_auth",
                check=False,
            )
            logs = docker("exec", target, "tail", "-n", "80", "/var/log/crowdsec.log", check=False)
            pytest.fail(
                f"Missing Portal alerts: {rows!r}\n{explanation.stdout[-12000:]}\n{explanation.stderr[-2000:]}\n{logs.stdout[-8000:]}"
            )
        time.sleep(0.1)


@pytest.mark.parametrize("ssh_target", ["26.04"], indirect=True)
def test_portal_role_detects_throttles_locally_and_enforces_five_minute_bans(  # noqa: PLR0915 -- one native Portal adoption, simulation and enforcement trajectory
    ssh_target: str, tmp_path: Path
) -> None:
    target = ssh_target
    lock = json.loads((ROOT / "deploy/crowdsec/artifacts.lock.json").read_text())
    architecture = docker("exec", target, "dpkg", "--print-architecture").stdout.strip()
    docker("cp", str(ROOT / "deploy/crowdsec"), f"{target}:/work/crowdsec")
    docker("exec", target, "mkdir", "-p", "/work/packages", "/work/repository/build/crowdsec-patched")
    for name in ("crowdsec", "crowdsec-firewall-bouncer-nftables"):
        package = _package(lock, architecture, name, tmp_path)
        docker("cp", str(package), f"{target}:/work/packages/{package.name}")
    for filename in (lock["bouncer_build"]["binaries"][architecture]["file"], lock["bouncer_build"]["notices"]["file"]):
        docker("cp", str(ROOT / filename), f"{target}:/work/repository/{filename}")
    docker("exec", target, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/root/crowdsec-controller")
    public_key = docker("exec", target, "cat", "/root/crowdsec-controller.pub").stdout.strip()
    hardened = harden(target, extra={"ssh_crowdsec_gateway_enabled": True})
    assert hardened.returncode == 0, hardened.stdout[-7000:] + hardened.stderr[-1000:]
    docker("exec", target, "apt-get", "update")
    docker("exec", target, "apt-get", "install", "-y", "--no-install-recommends", "gnupg", "openssl")
    docker("exec", target, "useradd", "--system", "--no-create-home", "praho-portal")
    docker("exec", target, "mkdir", "-p", "/var/log/praho/portal", "/var/log/caddy")
    docker("exec", target, "chown", "praho-portal:praho-portal", "/var/log/praho/portal")
    docker("exec", target, "chmod", "0700", "/var/log/praho/portal")
    docker("exec", target, "touch", "/var/log/caddy/portal-access.log")
    variables = {
        "crowdsec_enabled": True,
        "crowdsec_simulation": True,
        "crowdsec_host_kind": "portal",
        "crowdsec_protected_cidrs": ["198.51.100.7/32", "fd00:767::7/128"],
        "crowdsec_platform_cidrs": ["198.51.100.7/32", "fd00:767::7/128"],
        "crowdsec_gateway_public_key": public_key,
        "crowdsec_artifact_lock_path": "/work/crowdsec/artifacts.lock.json",
        "crowdsec_repository_root": "/work/repository",
        "crowdsec_package_cache": "/work/packages",
    }
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": True,
            "become": True,
            "vars": variables,
            "roles": ["crowdsec"],
        }
    ]

    def apply() -> str:
        put(target, "/work/portal-crowdsec.yml", yaml.safe_dump(play))
        result = docker(
            "exec",
            "-w",
            "/work",
            target,
            "/opt/controller/bin/ansible-playbook",
            "-i",
            "localhost,",
            "portal-crowdsec.yml",
            check=False,
        )
        assert result.returncode == 0, result.stdout[-12000:] + result.stderr[-2000:]
        return result.stdout

    apply()
    assert ssh(target, 9876, "operator").stdout.strip() == "0"
    assert docker("exec", target, "stat", "-c", "%U:%a", EVENT_PATH).stdout.strip() == "praho-portal:600"
    assert "changed=0" in apply()
    _emit(target, "198.51.100.9", "auth_failure", "credentials", 6)
    _emit(target, "fd00:767::9", "throttle_refusal", "mfa", 3)
    _alerts(target, {("praho/portal-auth-bf", "198.51.100.9", 1), ("praho/portal-auth-throttle", "fd00:767::9", 1)})
    assert docker("exec", target, "systemctl", "is-active", "crowdsec-firewall-bouncer", check=False).returncode != 0
    simulated_alerts = json.loads(docker("exec", target, "cscli", "-o", "json", "decisions", "list").stdout)
    assert simulated_alerts and all(alert["simulated"] is True for alert in simulated_alerts)
    for family, table in (("ip", "praho_crowdsec4"), ("ip6", "praho_crowdsec6")):
        rules = json.loads(docker("exec", target, "nft", "-j", "list", "set", family, table, "bans").stdout)
        assert all(not row.get("set", {}).get("elem") for row in rules["nftables"])

    variables["crowdsec_simulation"] = False
    variables["crowdsec_policy_preview"] = True
    preview = apply()
    digest = preview.split("PRAHO_CROWDSEC_CONFIGURATION_DIGEST=", 1)[1].split('"', 1)[0].strip()
    variables.update(
        crowdsec_policy_preview=False,
        crowdsec_enforcement_qualified=True,
        crowdsec_expected_configuration_digest=digest,
    )
    apply()
    assert docker("exec", target, "systemctl", "is-active", "crowdsec-firewall-bouncer").stdout.strip() == "active"
    config = json.loads(docker("exec", target, "cat", "/etc/praho-crowdsec/config.json").stdout)
    request = {
        "protocol": 1,
        "request_id": str(uuid4()),
        "installation_id": config["installation_id"],
        "configuration_digest": config["configuration_digest"],
        "operation": "health",
        "payload": {},
    }
    response = docker(
        "exec", "-i", target, "/usr/local/libexec/praho-crowdsec-gateway", input_text=json.dumps(request), check=False
    )
    assert response.returncode == 0, response.stderr
    assert json.loads(response.stdout)["result"]["configuration"]["qualified"] is True

    docker("exec", target, "ufw", "allow", "443/tcp")
    docker("exec", target, "ufw", "allow", "9876/tcp")
    docker(
        "exec",
        "-i",
        target,
        "bash",
        "-euo",
        "pipefail",
        "-s",
        input_text="""ip netns add outside
ip link add wan type veth peer name peer
ip link set peer netns outside
ip address add 192.0.2.1/24 dev wan
ip -6 address add fd00:767::1/64 dev wan nodad
ip link set wan up
ip netns exec outside ip link set lo up
ip netns exec outside ip address add 192.0.2.2/24 dev peer
ip netns exec outside ip -6 address add fd00:767::2/64 dev peer nodad
for address in 7 8 9; do
 ip netns exec outside ip address add "198.51.100.$address/32" dev peer
 ip netns exec outside ip -6 address add "fd00:767::$address/128" dev peer nodad
done
ip netns exec outside ip link set peer up
ip route add 198.51.100.0/24 via 192.0.2.2
openssl req -x509 -newkey rsa:2048 -nodes -keyout /root/portal-key.pem -out /root/portal-cert.pem -days 1 -subj /CN=portal-control
""",
    )
    docker("exec", "-d", target, "python3", "-I", "-c", HTTPS)
    for destination, source in (
        ("192.0.2.1", "198.51.100.8"),
        ("fd00:767::1", "fd00:767::8"),
        ("192.0.2.1", "198.51.100.7"),
        ("fd00:767::1", "fd00:767::7"),
    ):
        assert_reachable(target, destination, source)
        assert _ssh_banner(target, destination, source) == 0, (destination, source)
    for event, reason in (
        ("protection_degraded", "upstream_unavailable"),
        ("protection_degraded", "policy_refusal"),
        ("password_reset_request", "password_reset"),
    ):
        _emit(target, "198.51.100.11", event, reason, 8)
    _emit(target, "198.51.100.8", "auth_failure", "credentials", 6)
    _emit(target, "fd00:767::8", "mfa_failure", "second_factor", 6)
    _emit(target, "198.51.100.7", "auth_failure", "credentials", 6)
    _emit(target, "fd00:767::7", "throttle_refusal", "reset", 3)
    rows = _alerts(target, {("praho/portal-auth-bf", "198.51.100.8", 0), ("praho/portal-auth-bf", "fd00:767::8", 0)})
    assert not any(row[1] == "198.51.100.11" for row in rows), rows
    verify_expiry = """import datetime,json,sqlite3
from contextlib import closing
now=datetime.datetime.now(datetime.UTC)
with closing(sqlite3.connect('file:/var/lib/crowdsec/data/crowdsec.db?mode=ro',uri=True)) as c:
 rows=c.execute("SELECT value,until FROM decisions WHERE scenario LIKE 'praho/portal-%' AND simulated=0 AND julianday(until) > julianday(?)",(now.isoformat(),)).fetchall()
 assert {row[0] for row in rows} == {'198.51.100.8','fd00:767::8'}, rows
 for _,until in rows:
  remaining=(datetime.datetime.fromisoformat(until.replace('Z','+00:00'))-now).total_seconds()
  assert 240 < remaining <= 300, remaining
 print(json.dumps({'active':len(rows)}))
"""
    docker("exec", target, "python3", "-I", "-c", verify_expiry)
    deadline = time.monotonic() + 20
    while fetch(target, "192.0.2.1", "198.51.100.8").returncode == 0:
        assert time.monotonic() < deadline, "IPv4 Portal authentication ban did not reach the packet filter"
        time.sleep(0.1)
    assert fetch(target, "fd00:767::1", "fd00:767::8").returncode == 2
    # The ban drops every port, so a banned address cannot reach SSH either.
    assert _ssh_banner(target, "192.0.2.1", "198.51.100.8") == 2, "Banned IPv4 address still reached SSH"
    assert _ssh_banner(target, "fd00:767::1", "fd00:767::8") == 2, "Banned IPv6 address still reached SSH"
    for destination, source in (("192.0.2.1", "198.51.100.9"), ("fd00:767::1", "fd00:767::9")):
        assert _ssh_banner(target, destination, source) == 0, (destination, source)
    assert_reachable(target, "192.0.2.1", "198.51.100.7")
    assert_reachable(target, "fd00:767::1", "fd00:767::7")
    assert_reachable(target, "192.0.2.1", "198.51.100.9")
    assert_reachable(target, "fd00:767::1", "fd00:767::9")
    assert ssh(target, 9876, "operator").stdout.strip() == "0"

    _platform_reads_and_acts_from_the_service_sandbox(target, "198.51.100.8")
    # The revoke reached the packet filter on the bouncer's next stream update: the address is admitted again.
    deadline = time.monotonic() + 30
    while fetch(target, "192.0.2.1", "198.51.100.8").returncode != 0:
        assert time.monotonic() < deadline, "The sandboxed revoke did not reach the packet filter"
        time.sleep(0.5)
    assert fetch(target, "fd00:767::1", "fd00:767::8").returncode == 2, "Only the revoked address is admitted"


# The rendered qcluster unit's [Service] directives the test passes to the sandboxed run, and the ones
# it replaces or does not need. Any other directive fails the test until it is reviewed here, so a new
# sandbox property (IPAddressDeny, RestrictAddressFamilies, PrivateNetwork...) reaches the test.
SANDBOX_PASS = {
    "User", "Group", "WorkingDirectory", "Environment", "RuntimeDirectory", "RuntimeDirectoryMode",
    "NoNewPrivileges", "PrivateTmp", "ProtectSystem", "ProtectHome", "ReadWritePaths",
}  # fmt: skip
SANDBOX_IGNORED = {
    "Type": "the probe is a transient service",
    "EnvironmentFile": "the probe sets its own settings module",
    "ExecStart": "replaced by the probe command",
    "Restart": "lifecycle only",
    "RestartSec": "lifecycle only",
    "KillMode": "lifecycle only",
    "TimeoutStopSec": "lifecycle only",
    "MemoryMax": "fixture resources, not isolation",
}
PROJECT_ROOT = "/opt/praho"
PLATFORM_DIR = f"{PROJECT_ROOT}/src/services/platform"
SANDBOX_SETTINGS = """from config.settings.test import *  # noqa: F403
ENVIRONMENT = "staging"
PRAHO_CROWDSEC_LOCAL_SOURCE_ENABLED = True
PRAHO_CROWDSEC_SYNC_ENABLED = True
PRAHO_CROWDSEC_ACTIONS_ENABLED = True
PRAHO_CROWDSEC_SSH_PRIVATE_KEY_PATH = "/etc/praho/keys/crowdsec"
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/opt/praho/logs/sandbox.sqlite3"}}
"""
# Real callers only: enrolment, the sync dispatcher and the action dispatcher. Django-Q's async_task
# runs the queued function inline, as the qcluster worker would inside this same sandbox.
SANDBOX_CALLERS = """import json, sys
from unittest.mock import patch
from uuid import UUID, uuid4
import django
django.setup()
from django.utils.module_loading import import_string
from apps.security import action_services, action_tasks, services, tasks
from apps.security.models import SecurityActionTarget, SecurityDecision, SecuritySyncState
from apps.users.models import User
inputs = json.loads(sys.argv[1])
def inline(name, *arguments, **_options):
    import_string(name)(*arguments)
admin = User.objects.create_superuser(email="sandbox-admin@example.test", password=None)
source = services.enroll_source(services.SourceConfiguration(
    kind="portal", transport="ssh", hostname="127.0.0.1", port=9876, host_keys=inputs["host_keys"],
    installation_id=UUID(inputs["installation_id"]), configuration_digest=inputs["digest"], sync_enabled=True,
), admin)
with patch("apps.security.tasks.async_task", inline), patch("apps.security.action_tasks.async_task", inline):
    queued = tasks.dispatch_security_sync()
    state = SecuritySyncState.objects.get(source=source)
    decision = SecurityDecision.objects.filter(source=source, value=inputs["revoke"], ended_at__isnull=True).first()
    revoked = None
    if decision is not None:
        action_services.issue_revoke(actor=admin, reason="Sandbox revoke round trip", idempotency_key=uuid4(), decision_id=decision.pk)
        action_tasks.dispatch_actions()
        revoked = [target.state for target in SecurityActionTarget.objects.all()]
print(json.dumps({"queued": queued, "outcome": state.outcome, "decision": decision is not None, "revoked": revoked}))
"""


def _service_properties(unit: str) -> list[str]:
    """Every reviewed [Service] directive of the rendered unit, as systemd-run properties."""
    properties, section = [], ""
    for raw in unit.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            section = line
            continue
        if section != "[Service]":
            continue
        key = line.split("=", 1)[0]
        if key in SANDBOX_IGNORED:
            continue
        assert key in SANDBOX_PASS, f"Review the new qcluster sandbox directive {key!r} for the transport test"
        properties += ["-p", line]
    return properties


def _run_in_sandbox(target: str, name: str, properties: list[str], *command: str) -> tuple[int, str, str]:
    output, error = f"/var/log/praho/{name}.out", f"/var/log/praho/{name}.err"
    docker(
        "exec", target, "systemd-run", f"--unit={name}", "--service-type=exec", *properties,
        "-p", f"StandardOutput=file:{output}", "-p", f"StandardError=file:{error}", *command,
    )  # fmt: skip
    deadline = time.monotonic() + 240
    while True:
        shown = docker("exec", target, "systemctl", "show", name, "-p", "ActiveState", "-p", "ExecMainStatus", check=False).stdout
        values = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
        if values.get("ActiveState") in {"inactive", "failed"}:
            break
        assert time.monotonic() < deadline, shown
        time.sleep(0.5)
    status = int(values.get("ExecMainStatus", "1"))
    read = lambda path: docker("exec", target, "cat", path, check=False).stdout  # noqa: E731
    docker("exec", target, "systemctl", "reset-failed", name, check=False)
    return status, read(output), read(error)


def _platform_reads_and_acts_from_the_service_sandbox(target: str, revoke: str) -> None:
    """C1 regression: staging enrols its own host and reads and acts from the deployed qcluster sandbox."""
    exported = subprocess.run(  # noqa: S603 -- the repository's own locked dependency export
        [shutil.which("uv") or "uv", "export", "--frozen", "--no-dev", "--group", "platform", "--no-hashes",
         "--no-emit-workspace", "--no-header", "--no-annotate"],
        cwd=ROOT, capture_output=True, text=True, check=False, timeout=120,
    )  # fmt: skip
    assert exported.returncode == 0, exported.stderr
    put(target, "/root/platform-requirements.txt", exported.stdout)
    for directory in (f"{PROJECT_ROOT}/logs", f"{PROJECT_ROOT}/media", "/var/log/praho", PLATFORM_DIR, f"{PROJECT_ROOT}/src/shared/ui"):
        docker("exec", target, "mkdir", "-p", directory)
    docker("exec", target, "python3", "-m", "venv", f"{PROJECT_ROOT}/.venv-linux")
    installed = docker(
        "exec", target, f"{PROJECT_ROOT}/.venv-linux/bin/pip", "install", "--no-cache-dir", "--only-binary=:all:",
        "-r", "/root/platform-requirements.txt", check=False,
    )  # fmt: skip
    assert installed.returncode == 0, installed.stdout[-4000:] + installed.stderr[-4000:]
    for local, remote, members in (
        (ROOT / "services/platform", PLATFORM_DIR, ["apps", "config", "templates", "locale", "manage.py"]),
        (ROOT / "shared/ui", f"{PROJECT_ROOT}/src/shared/ui", ["templates", "locale"]),
    ):
        archive = subprocess.run(  # noqa: S603 -- fixed tar of repository sources
            [shutil.which("tar") or "/usr/bin/tar", "-C", str(local), "--exclude=__pycache__", "-cf", "-", *members],
            capture_output=True,
            check=True,
        ).stdout
        subprocess.run([DOCKER, "exec", "-i", target, "tar", "-C", remote, "-xf", "-"], input=archive, check=True)  # noqa: S603
    put(target, f"{PLATFORM_DIR}/sandbox_settings.py", SANDBOX_SETTINGS)
    put(target, f"{PLATFORM_DIR}/sandbox_callers.py", SANDBOX_CALLERS)
    docker("exec", target, "useradd", "--system", "--user-group", "--no-create-home", "praho")
    migrated = docker(
        "exec", "-w", PLATFORM_DIR, "-e", "DJANGO_SETTINGS_MODULE=sandbox_settings", "-e", "PRAHO_SKIP_DOTENV=1", target,
        f"{PROJECT_ROOT}/.venv-linux/bin/python", "manage.py", "migrate", "--noinput", check=False,
    )  # fmt: skip
    assert migrated.returncode == 0, migrated.stdout[-4000:] + migrated.stderr[-4000:]
    docker("exec", target, "chown", "-R", "praho:praho", f"{PROJECT_ROOT}/logs", f"{PROJECT_ROOT}/media", "/var/log/praho")

    # The gateway key: root-owned parents, readable by the Platform group only (the role's guard agrees).
    docker("exec", target, "mkdir", "-p", "/etc/praho/keys")
    docker("exec", target, "cp", "/root/crowdsec-controller", "/etc/praho/keys/crowdsec")
    docker("exec", target, "chown", "root:praho", "/etc/praho/keys", "/etc/praho/keys/crowdsec")
    docker("exec", target, "chmod", "0750", "/etc/praho/keys")
    docker("exec", target, "chmod", "0640", "/etc/praho/keys/crowdsec")
    docker("cp", str(ROOT / "deploy/ansible/roles/praho-native/files/crowdsec_key_guard.py"), f"{target}:/root/crowdsec_key_guard.py")
    guarded = docker("exec", target, "python3", "-I", "/root/crowdsec_key_guard.py", "/etc/praho/keys/crowdsec", "praho", "praho-portal", check=False)
    assert guarded.returncode == 0, guarded.stderr
    for reader in ("praho-portal", "nobody"):
        denied = docker("exec", target, "runuser", "-u", reader, "--", "cat", "/etc/praho/keys/crowdsec", check=False)
        assert denied.returncode != 0, reader

    unit = Environment(undefined=StrictUndefined).from_string(  # noqa: S701 -- systemd unit, not HTML
        (ROOT / "deploy/ansible/roles/praho-native/templates/praho-qcluster.service.j2").read_text()
    ).render(project_user="praho", project_group="praho", project_root=PROJECT_ROOT, qcluster_memory_max="512M", deployed_env={})
    properties = _service_properties(unit)
    assert "NoNewPrivileges=yes" in properties and "ProtectHome=yes" in properties

    # The removed path: sudo inside this sandbox cannot start the helper, whatever sudoers grants.
    put(target, "/etc/sudoers.d/praho-removed-reader", 'praho ALL=(root) NOPASSWD: /usr/local/libexec/praho-crowdsec-gateway ""\n')
    docker("exec", target, "chmod", "0440", "/etc/sudoers.d/praho-removed-reader")
    status, _out, error = _run_in_sandbox(target, "praho-removed-sudo-path", properties, "/usr/bin/sudo", "-n", "/usr/local/libexec/praho-crowdsec-gateway")
    assert status != 0 and "no new privileges" in error, error
    docker("exec", target, "rm", "/etc/sudoers.d/praho-removed-reader")

    config = json.loads(docker("exec", target, "cat", "/etc/praho-crowdsec/config.json").stdout)
    host_keys = docker("exec", target, "cut", "-d", " ", "-f1,2", "/etc/ssh/ssh_host_ed25519_key.pub").stdout.strip()
    inputs = {"installation_id": config["installation_id"], "digest": config["configuration_digest"], "host_keys": host_keys, "revoke": revoke}
    status, output, error = _run_in_sandbox(
        target, "praho-transport-callers", [*properties, "-p", "Environment=DJANGO_SETTINGS_MODULE=sandbox_settings", "-p", "Environment=PRAHO_SKIP_DOTENV=1"],
        f"{PROJECT_ROOT}/.venv-linux/bin/python", "sandbox_callers.py", json.dumps(inputs),
    )  # fmt: skip
    assert status == 0, output[-4000:] + error[-8000:]
    result = json.loads(output.strip().splitlines()[-1])
    assert result["queued"] == {"queued": 1}, result
    assert result["outcome"] == "ok", (result, error[-4000:])
    assert result["decision"] is True, result
    assert result["revoked"] == ["succeeded"], (result, error[-4000:])
