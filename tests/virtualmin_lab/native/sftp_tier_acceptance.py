#!/usr/bin/env python3
"""Customer SFTP acceptance (#787, ADR-0073), ONLY on the disposable provider VM, as root.

Uploaded and run by provider_vm.py's sftp-tier action on a node already hardened with a v4 profile through the
reviewed flow. Each phase prints one JSON object; the caller reboots between "initial" and "reboot".

  initial   the hardened state (the listener enabled); then real password logins from the VM's
            own public addresses: the UsePAM-no matrix (correct, wrong, disabled, expired and removed accounts, each
            refusal a password refusal), no user@UID.service or `systemd --user` and no planted user unit (with a
            positive control under a real user manager), a delayed pre-authentication login drained by a restrictive
            change (with a control that logs in), drop-user ending a live session, IPv6 /64 grants, the 2222 host
            key, ssh.service and listener restarts, and a reset from a source nobody listed. It ends with the minute
            check stopped and one grant already expired, so only the boot loader can drop it.
  reboot    after a real reboot, before anything reconciles: the expired grant gone and the other kept, then the
            table loaded before UFW and declared before the listener, and the sets back.
  crowdsec  on a v4+crowdsec-v1 node: a positive control (a fresh http-probing alert for this unprotected source,
            simulated exactly when the node is, and its decision when enforcing, then revoked), aimed at a test
            domain's own site once CrowdSec reads its access log; then 12 failed 2222 logins, each refused at
            authentication, raise no alert and no decision.

The listener is on, as hardening leaves a v4 node; a phase never changes the policy. The tier pushes its own
generations through the helper, so nothing else may push meanwhile: run no Platform qcluster (the SFTP reconcile)
against this node during the tier. A generation that moves under the tier is reported as INCONCLUSIVE, not as a
pass or a failure. Test domains
are registered before they exist and removed strictly after a successful phase (best-effort after a failed one,
when the operator destroys the VM anyway). Nothing here installs a package.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import pwd
import re
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

HELPER = "/usr/local/sbin/praho-sftp-allow"
POLICY = Path("/etc/praho-sftp/policy.json")
INCLUDE = Path("/var/lib/praho/sftp/allow-users.conf")
PERSISTED = Path("/root/praho-sftp-tier.json")
PROC = Path("/proc")
# Virtualmin's per-domain logs: the only web logs a node's CrowdSec reads (roles/crowdsec acquis.yaml.j2).
VIRTUALMIN_LOGS = Path("/var/log/virtualmin")
PORT = 2222
FAILED_LOGINS = 12
# OpenSSH's own password-failure line, `user@host: Permission denied (password).`, not a transport error.
PASSWORD_REFUSAL = re.compile(r"@\S+: Permission denied \((?:[a-z-]+,)*password(?:,[a-z-]+)*\)\.")
CLEANUP_ERRORS = (AssertionError, OSError, ValueError, subprocess.SubprocessError)
# The listener's LoginGraceTime is 30 s; a held login must be released well inside it.
LOGIN_GRACE_MARGIN = 20
# sshd turning a penalised source away before authentication (OpenSSH PerSourcePenalties).
TURNED_AWAY = re.compile(r"Connection closed by|Connection reset by|kex_exchange_identification")


def run(*argv: str, stdin: str = "", check: bool = True, timeout: int = 120, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(  # noqa: S603 -- fixed argv on the disposable VM
        list(argv), input=stdin, capture_output=True, text=True, timeout=timeout, check=False, env=env
    )
    if check and completed.returncode:
        raise AssertionError(f"{' '.join(argv)}: {completed.stderr.strip() or completed.stdout.strip()}")
    return completed


def unit(name: str) -> tuple[str, str]:
    shown = run("systemctl", "show", "--property=UnitFileState,ActiveState", name).stdout
    properties = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    return properties.get("UnitFileState", ""), properties.get("ActiveState", "")


def listening() -> bool:
    return bool(run("ss", "-Htln", "sport", "=", f":{PORT}").stdout.strip())


def public_addresses() -> tuple[str, str | None]:
    found = json.loads(run("ip", "-j", "address", "show", "scope", "global").stdout)
    v4 = v6 = None
    for link in found:
        for info in link.get("addr_info", []):
            # iproute2 on 26.04 prints the addresses a scope filter leaves out as entries without `local`.
            if not isinstance(info, dict) or not isinstance(info.get("local"), str):
                continue
            address = ipaddress.ip_address(info["local"])
            if address.version == 4 and address.is_global and v4 is None:
                v4 = str(address)
            if address.version == 6 and address.is_global and v6 is None and info.get("prefixlen") == 64:
                v6 = str(address)
    if v4 is None:
        raise AssertionError("the VM has no public IPv4 address")
    return v4, v6


class InconclusiveError(AssertionError):
    """Another writer moved the helper's generation during the tier: the run proves nothing either way."""


def apply(generation: int, *accounts: dict[str, Any]) -> dict[str, Any]:
    payload = json.dumps({"mode": "apply", "schema": 1, "generation": generation, "accounts": list(accounts)})
    completed = run(HELPER, stdin=payload, check=False)
    lines = [line for line in completed.stdout.splitlines() if line.startswith("SFTP_ALLOW_RESULT=")]
    if completed.returncode or len(lines) != 1:
        raise AssertionError(f"helper apply uncertain: {completed.stderr.strip()}")
    receipt = json.loads(base64.b64decode(lines[0].split("=", 1)[1]))
    if receipt.get("status") in {"stale_generation", "generation_conflict"}:
        raise InconclusiveError(f"INCONCLUSIVE: the helper's generation moved under the tier (a Platform push?): {receipt}")
    if (receipt.get("status"), receipt.get("applied_generation")) != ("ok", generation):
        raise AssertionError(f"helper apply refused: {receipt}")
    return receipt


def helper_request(payload: dict[str, Any]) -> dict[str, Any]:
    completed = run(HELPER, stdin=json.dumps(payload), check=False)
    lines = [line for line in completed.stdout.splitlines() if line.startswith("SFTP_ALLOW_RESULT=")]
    if completed.returncode or len(lines) != 1:
        raise AssertionError(f"helper request uncertain: {completed.stderr.strip()}")
    return json.loads(base64.b64decode(lines[0].split("=", 1)[1]))


def generation() -> int:
    return int(helper_request({"mode": "read", "schema": 1})["applied_generation"]) + 1


def grant(*cidrs: str, expires_at: int | None = None) -> list[dict[str, object]]:
    return [{"cidr": cidr, "expires_at": expires_at or int(time.time()) + 86_400} for cidr in cidrs]


def domain_gone(domain: str) -> bool:
    """Absent from a complete, successful inventory; a failed lookup raises and is never read as absence."""
    return domain not in run("virtualmin", "list-domains", "--name-only").stdout.split()


def delete_domain(domain: str) -> bool:
    run("virtualmin", "delete-domain", "--domain", domain, check=False, timeout=600)
    return domain_gone(domain)


class Account:
    """A real top-level Virtualmin owner made for this phase only, registered for cleanup before it exists."""

    def __init__(self, label: str, owned: list[str]) -> None:
        token = secrets.token_hex(3)
        # Never a praho- name: the helper and the listener both refuse those.
        self.domain = f"sftp787-{label}-{token}.test"
        self.password = "Sftp-" + secrets.token_urlsafe(18)
        owned.append(self.domain)
        run(
            "virtualmin", "create-domain", "--domain", self.domain, "--user", f"s787{label}{token}",
            "--pass", self.password, "--unix", "--dir", "--web", "--no-email", timeout=600,
        )
        identity = run("virtualmin", "list-domains", "--domain", self.domain, "--id-only").stdout.strip()
        fields = dict(
            line.split("=", 1)
            for line in Path(f"/etc/webmin/virtual-server/domains/{identity}").read_text().splitlines()
            if "=" in line
        )
        self.user = fields["user"]
        self.identity = {
            "domain_id": identity,
            "user": self.user,
            "uid": pwd.getpwnam(self.user).pw_uid,
            "home": fields["home"],
        }

    def account(self, *networks: dict[str, object]) -> dict[str, Any]:
        return {**self.identity, "networks": list(networks)}


def restore(domains: list[str], *, strict: bool) -> None:
    """Every test domain gone and an empty allowlist applied, each attempted on its own."""
    problems = []
    for domain in domains:
        try:
            if not delete_domain(domain):
                problems.append(f"domain {domain} remains")
        except CLEANUP_ERRORS as error:
            problems.append(f"domain {domain} uncertain: {type(error).__name__}")
    try:
        if apply(generation())["users"]:
            problems.append("grants remain")
    except CLEANUP_ERRORS as error:
        problems.append(f"empty allowlist not applied: {type(error).__name__}: {error}")
    if problems:
        message = "restore incomplete: " + "; ".join(problems)
        if strict:
            raise AssertionError(message)
        print(message, file=sys.stderr)


@contextmanager
def owned_domains(*, keep_on_success: bool = False) -> Iterator[list[str]]:
    """Domains this phase made. On failure they are removed best-effort (the operator then destroys the VM);
    on success strictly, unless the next phase takes them over."""
    domains: list[str] = []
    try:
        yield domains
    except BaseException:
        restore(domains, strict=False)
        raise
    if not keep_on_success:
        restore(domains, strict=True)


def askpass(password: str, *, held: bool = False) -> str:
    """An askpass that marks when sshd asked for the password (`<path>.asked`); a held one answers only once
    `<path>.release` exists (at most 120 s)."""
    path = Path(f"/root/praho-sftp-askpass-{secrets.token_hex(4)}")
    wait = (
        f"i=0; while [ ! -e '{path}.release' ] && [ $i -lt 240 ]; do sleep 0.5; i=$((i+1)); done\n"
        f"[ -e '{path}.release' ] || exit 1\n"  # never answer for a release that did not come
        if held
        else ""
    )
    path.write_text(f"#!/bin/sh\ntouch '{path}.asked'\n{wait}echo '{password}'\n")
    path.chmod(0o700)
    return str(path)


def refused(result: subprocess.CompletedProcess[str]) -> bool:
    """Refused at password authentication, not lost to a reset or a timeout."""
    return result.returncode != 0 and bool(PASSWORD_REFUSAL.search(result.stderr))


def sftp_argv(user: str, host: str, *, bind: str | None = None) -> list[str]:
    argv = [
        "setsid", "-w", "sftp", "-F", "/dev/null", "-P", str(PORT), "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no",
        "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=10",
    ]
    if bind:
        argv += ["-o", f"BindAddress={bind}"]
    return [*argv, f"{user}@{host.join('[]') if ':' in host else host}"]


def login(user: str, password: str, host: str, *, bind: str | None = None, commands: str = "pwd\n") -> subprocess.CompletedProcess[str]:
    secret = askpass(password)
    try:
        env = {"PATH": os.environ["PATH"], "SSH_ASKPASS": secret, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "none"}
        return run(*sftp_argv(user, host, bind=bind), stdin=commands, check=False, timeout=60, env=env)
    finally:
        Path(secret).unlink(missing_ok=True)
        Path(secret + ".asked").unlink(missing_ok=True)


@contextmanager
def session(user: str, password: str, host: str, *, held: bool = False) -> Iterator[tuple[subprocess.Popen[str], Path]]:
    """An SFTP session kept open (stdin held), with the askpass's `asked` marker; a held one sends the password
    only after `<marker without .asked>.release` is created."""
    secret = askpass(password, held=held)
    env = {"PATH": os.environ["PATH"], "SSH_ASKPASS": secret, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "none"}
    process = subprocess.Popen(  # noqa: S603 -- fixed argv on the disposable VM
        sftp_argv(user, host), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
    )
    try:
        yield process, Path(secret + ".asked")
    finally:
        with suppress(OSError):
            process.kill()
        process.wait(timeout=30)
        for leftover in (secret, secret + ".asked", secret + ".release"):
            Path(leftover).unlink(missing_ok=True)


def wait_for(predicate: Any, what: str, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.5)


def processes_of(uid: int) -> list[str]:
    return run("ps", "-o", "comm=", "-u", str(uid), check=False).stdout.split()


@contextmanager
def listener_on() -> Iterator[None]:
    """The listener as hardening left it: on. A phase checks that and leaves the policy alone."""
    if json.loads(POLICY.read_text()).get("listener") is not True:
        raise AssertionError("hardening left the listener off: a v4 node has it on")
    yield


def hardened_state() -> dict[str, object]:
    states = {name: unit(name) for name in ("sshd-sftp.service", "praho-sftp-firewall.service", "praho-sftp-check.timer")}
    # virtualmin_customer_sftp_table.yml enables and starts the table unit; virtualmin_customer_sftp.yml enables the
    # minute check and the listener. praho-sftp-allow starts the listener at the first clean apply, so before any
    # push it is still inactive.
    if states["sshd-sftp.service"] not in {("enabled", "active"), ("enabled", "inactive")} or {
        name: state for name, state in states.items() if name != "sshd-sftp.service"
    } != {
        "praho-sftp-firewall.service": ("enabled", "active"),
        "praho-sftp-check.timer": ("enabled", "active"),
    }:
        raise AssertionError(f"SFTP units are not in their hardened states: {states}")
    if states["sshd-sftp.service"][1] == "inactive" and listening():
        raise AssertionError("something other than the listener listens on 2222")
    run(HELPER, "check", "--table")
    config = dict(line.split("=", 1) for line in Path("/etc/webmin/virtual-server/config").read_text().splitlines() if "=" in line)
    home = os.stat("/home")
    keys = [line for line in Path("/root/.ssh/authorized_keys").read_text().splitlines() if 'command="/usr/local/sbin/praho-sftp-allow"' in line]
    if len(keys) != 1 or not keys[0].startswith("restrict,from="):
        raise AssertionError(f"the helper key is not pinned exactly once: {len(keys)} records")
    return {
        "units": states,
        "virtualmin": {key: config.get(key, "") for key in ("home_format", "home_style", "home_base", "hashpass")},
        "home": oct(home.st_mode & 0o777),
        "helper_key_options": keys[0].split(" ", 1)[0],
        "openssh": run("sshd", "-V", check=False).stderr.strip(),
    }


def user_managers() -> list[str]:
    return sorted(run("systemctl", "list-units", "user@*", "--all", "--no-legend", "--plain").stdout.split("\n"))


def plant_user_unit(account: Account, marker: Path) -> Path:
    """An enabled user unit, installed the way `systemctl --user enable` would: any user manager runs it."""
    units = Path(account.identity["home"]) / ".config/systemd/user"
    (units / "default.target.wants").mkdir(parents=True, exist_ok=True)
    (units / "praho-planted.service").write_text(
        f"[Unit]\nDescription=planted\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/touch {marker}\n\n"
        "[Install]\nWantedBy=default.target\n"
    )
    (units / "default.target.wants/praho-planted.service").symlink_to("../praho-planted.service")
    run("chown", "-R", f"{account.user}:{account.user}", str(units.parents[1]))
    return units.parents[1]


def no_user_manager(a: Account, host: str) -> dict[str, object]:
    """UsePAM no runs no PAM session stack: no user@UID.service, no `systemd --user`, no planted unit."""
    uid = a.identity["uid"]
    marker = Path(f"/tmp/praho-sftp-planted-{secrets.token_hex(4)}")  # noqa: S108 -- only root and the unit write here
    config = plant_user_unit(a, marker)
    result: dict[str, object] = {}
    try:
        with session(a.user, a.password, host) as (held, _asked):
            held.stdin.write("pwd\n")
            held.stdin.flush()
            wait_for(lambda: bool(processes_of(uid)), "the session")
            time.sleep(3)
            names = processes_of(uid)
            result["session_processes"] = sorted(set(names))
            result["manager_during_session"] = unit(f"user@{uid}.service")[1]
            if held.poll() is not None:
                raise AssertionError("the SFTP session ended before the user-manager check")
            if "systemd" in names or result["manager_during_session"] not in {"inactive", ""}:
                raise AssertionError(f"an SFTP login started a user manager: {result}")
        time.sleep(3)
        result["planted_ran_on_sftp"] = marker.exists()
        if result["planted_ran_on_sftp"]:
            raise AssertionError("a unit planted in ~/.config/systemd/user ran on an SFTP login")
        # Positive control: the same fixture runs as soon as a user manager starts.
        run("systemctl", "start", f"user@{uid}.service", timeout=120)
        try:
            wait_for(marker.exists, "the planted unit under a real user manager", timeout=60)
        finally:
            run("systemctl", "stop", f"user@{uid}.service", check=False, timeout=120)
        result["planted_runs_under_a_manager"] = True
    finally:
        marker.unlink(missing_ok=True)
        run("rm", "-rf", str(config))
    return result


def no_pam_matrix(a: Account, b: Account, host: str) -> dict[str, object]:
    """UsePAM no: sshd checks the shadow entry itself; each refusal is a password refusal."""
    result: dict[str, object] = {"user_manager": no_user_manager(a, host)}
    correct = login(a.user, a.password, host)
    result["correct_password"] = correct.returncode == 0 and f"/{a.user}" in correct.stdout
    if not result["correct_password"]:
        raise AssertionError(f"UsePAM no: a correct password did not log in: {correct.stderr.strip()}")
    result["wrong_password_refused"] = refused(login(a.user, a.password + "x", host))
    run("virtualmin", "disable-domain", "--domain", a.domain, timeout=300)
    result["disabled_refused"] = refused(login(a.user, a.password, host))
    run("virtualmin", "enable-domain", "--domain", a.domain, timeout=300)
    run("chage", "-E", "0", a.user)
    result["expired_refused"] = refused(login(a.user, a.password, host))
    run("chage", "-E", "-1", a.user)
    result["restored_logs_in"] = login(a.user, a.password, host).returncode == 0
    # B is in, chrooted next to A, and the filesystem refuses A's home.
    listing = login(b.user, b.password, host, commands=f"pwd\nls /{a.user}\n")
    result["neighbour_home_closed"] = (
        f"/{b.user}" in listing.stdout
        and "Permission denied (" not in listing.stderr
        and "permission denied" in (listing.stdout + listing.stderr).lower()
    )
    if not all(
        result[key]
        for key in ("wrong_password_refused", "disabled_refused", "expired_refused", "restored_logs_in", "neighbour_home_closed")
    ):
        raise AssertionError(f"UsePAM no matrix failed: {result}")
    return result


def host_key(v4: str) -> dict[str, str]:
    """2222 serves the node's enrolled ed25519 host key."""
    scanned = run("ssh-keyscan", "-p", str(PORT), "-t", "ed25519", v4).stdout
    served = run("ssh-keygen", "-lf", "-", stdin=scanned).stdout.split()[1]
    enrolled = run("ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
    if served != enrolled:
        raise AssertionError("2222 serves another host key")
    return {"served": served, "enrolled": enrolled}


def unlisted_reset() -> float:
    """A source nobody listed is reset by the table at once, before sshd sees it."""
    started = time.monotonic()
    try:
        socket.create_connection(("127.0.0.1", PORT), timeout=5).close()
    except ConnectionRefusedError:
        return round(time.monotonic() - started, 3)
    raise AssertionError("an unlisted source reached 2222")


def delayed_login(account: Account, host: str, change: Any = None) -> tuple[bool, str]:
    """A login held at sshd's password prompt; `change` runs, to completion, before the password is released."""
    with session(account.user, account.password, host, held=True) as (pending, asked):
        wait_for(asked.exists, "sshd to ask for the password")
        if pending.poll() is not None:
            raise AssertionError("the held login ended before its password was sent")
        if change is not None:
            started = time.monotonic()
            change()
            if time.monotonic() - started > LOGIN_GRACE_MARGIN:
                raise AssertionError("the change outlasted the listener's LoginGraceTime: the drain check is inconclusive")
        Path(str(asked).removesuffix(".asked") + ".release").touch()
        pending.stdin.write("pwd\n")
        pending.stdin.flush()
        pending.stdin.close()
        pending.wait(timeout=60)
        output = pending.stdout.read() if pending.stdout else ""
        error = pending.stderr.read() if pending.stderr else ""
    return pending.returncode == 0 and f"/{account.user}" in output, error.strip()[-300:]


def preauth_drain(a: Account, b: Account, v4: str) -> dict[str, bool]:
    """A's password arrives after A loses the range B keeps: the drain ends that pending connection."""
    control, _ = delayed_login(a, v4)
    if not control:
        raise AssertionError("a held login failed with no change at all: the drain check would prove nothing")
    drained, error = delayed_login(a, v4, lambda: apply(generation(), a.account(), b.account(*grant(f"{v4}/32"))))
    if drained:
        raise AssertionError("a pre-authentication connection survived a restrictive change")
    if PASSWORD_REFUSAL.search(error):
        # The connection was forked with the old AllowUsers: only the drain, not sshd, can have ended it.
        raise AssertionError(f"the held login reached password checking instead of being drained: {error}")
    if login(b.user, b.password, v4).returncode != 0:
        raise AssertionError("the other account lost the shared range")
    apply(generation(), a.account(*grant(f"{v4}/32")), b.account(*grant(f"{v4}/32")))
    return {"control_logged_in": control, "drained": not drained, "drained_client_error": error}


def drop_user_session(b: Account, v4: str) -> list[str]:
    """drop-user ends a live OpenSSH session of the account inside the listener."""
    with session(b.user, b.password, v4) as (held, _asked):
        held.stdin.write("pwd\n")
        held.stdin.flush()
        wait_for(lambda: bool(processes_of(b.identity["uid"])), "B's session")
        names = sorted(set(processes_of(b.identity["uid"])))
        dropped = helper_request({"mode": "drop-user", "schema": 1, "user": b.user, "uid": b.identity["uid"]})
        if dropped.get("dropped") is not True:
            raise AssertionError(f"drop-user refused: {dropped}")
        wait_for(lambda: not processes_of(b.identity["uid"]), "B's session to end", timeout=10)
    return names


def ipv6_grant(a: Account, b: Account, v4: str, v6: str | None) -> object:
    """A /64 grant admits another address inside that /64."""
    if not v6:
        return "not run: the VM has no global IPv6 /64"
    network = ipaddress.ip_network(f"{v6}/64", strict=False)
    other = str(network.network_address + 0xBEEF)
    device = ipv6_device(v6)
    run("ip", "-6", "address", "add", f"{other}/128", "dev", device, "nodad")
    try:
        apply(generation(), a.account(*grant(str(network))), b.account(*grant(f"{v4}/32")))
        admitted = login(a.user, a.password, v6, bind=other).returncode == 0
    finally:
        run("ip", "-6", "address", "del", f"{other}/128", "dev", device, check=False)
    if not admitted:
        raise AssertionError("a /64 grant did not admit another address in it")
    return admitted


def ssh_restarts(b: Account, v4: str) -> dict[str, bool]:
    """Restarting the admin sshd keeps the listener and the shared /run/sshd, and the reverse."""
    before = monotonic_property("ssh.service", "ActiveEnterTimestampMonotonic")
    # As the hardening transaction does it: socket and service together when socket-activated.
    socket_mode = unit("ssh.socket")[1] == "active"
    run("systemctl", "restart", *(("ssh.socket", "ssh.service") if socket_mode else ("ssh.service",)))
    admin = monotonic_property("ssh.service", "ActiveEnterTimestampMonotonic")
    admin_restart = (
        admin > before
        and unit("ssh.service")[1] == "active"
        and Path("/run/sshd").is_dir()
        and listening()
        and login(b.user, b.password, v4).returncode == 0
    )
    run("systemctl", "restart", "sshd-sftp.service")
    listener_restart = (
        unit("ssh.service")[1] == "active"
        and monotonic_property("ssh.service", "ActiveEnterTimestampMonotonic") == admin
        and Path("/run/sshd").is_dir()
        and listening()
        and login(b.user, b.password, v4).returncode == 0
    )
    if socket_mode:
        admin_restart = admin_restart and unit("ssh.socket")[1] == "active"
    result = {"socket_activated": socket_mode, "admin_restart": admin_restart, "listener_restart": listener_restart}
    if not (admin_restart and listener_restart):
        raise AssertionError(f"ssh restarts broke a listener: {result}")
    return result


def into_reboot(a: Account, b: Account, v4: str) -> dict[str, object]:
    """A's /32 grant expires before the reboot with the minute check stopped, so only the boot loader can drop it.
    B keeps a distinguishable /24."""
    wide = str(ipaddress.ip_network(f"{v4}/24", strict=False))
    run("systemctl", "stop", "praho-sftp-check.timer")  # until the reboot; it is still enabled
    expires = int(time.time()) + 20
    receipt = apply(generation(), a.account(*grant(f"{v4}/32", expires_at=expires)), b.account(*grant(wide)))
    if receipt["users"] != {a.user: [f"{v4}/32"], b.user: [wide]}:
        raise AssertionError(f"both grants were not accepted before the reboot: {receipt}")
    time.sleep(max(0, expires - time.time() + 3))
    if f"AllowUsers {a.user}@{v4}/32" not in INCLUDE.read_text():
        raise AssertionError("A's grant was dropped before the reboot: the boot path would go untested")
    return {"a": a.user, "b": b.user, "wide": wide, "expires": expires, "v4": v4}


def initial() -> dict[str, object]:
    evidence: dict[str, object] = {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    evidence["hardened"] = hardened_state()
    v4, v6 = public_addresses()
    with owned_domains(keep_on_success=True) as domains, listener_on():
        a, b, c = Account("a", domains), Account("b", domains), Account("c", domains)
        receipt = apply(generation(), *(account.account(*grant(f"{v4}/32")) for account in (a, b, c)))
        if receipt["listener"] != "active":
            raise AssertionError(f"the listener did not start: {receipt}")
        evidence["matrix"] = no_pam_matrix(a, b, v4)
        # A removed owner's include line outlives it until the next check; sshd still finds no such user.
        if login(c.user, c.password, v4).returncode != 0:
            raise AssertionError("the third account could not log in before its removal")
        if not delete_domain(c.domain):
            raise AssertionError("the third account's domain was not removed")
        evidence["removed_refused"] = refused(login(c.user, c.password, v4))
        if not evidence["removed_refused"]:
            raise AssertionError("a removed account was not refused at authentication")
        evidence["host_key"] = host_key(v4)
        evidence["unlisted_reset_seconds"] = unlisted_reset()
        evidence["preauth"] = preauth_drain(a, b, v4)
        evidence["openssh_session_processes"] = drop_user_session(b, v4)
        evidence["ipv6_grant"] = ipv6_grant(a, b, v4, v6)
        evidence["ssh_restarts"] = ssh_restarts(b, v4)
        saved = into_reboot(a, b, v4)
        PERSISTED.write_text(json.dumps({**saved, "domains": domains}))
        PERSISTED.chmod(0o600)
    evidence["verified_initial"] = True
    return evidence


def ipv6_device(address: str) -> str:
    for link in json.loads(run("ip", "-j", "address", "show").stdout):
        if any(info.get("local") == address for info in link.get("addr_info", [])):
            return str(link["ifname"])
    raise AssertionError("no device holds the IPv6 address")


def monotonic_property(name: str, prop: str) -> int:
    return int(run("systemctl", "show", f"--property={prop}", "--value", name).stdout.strip() or 0)


def reboot() -> dict[str, object]:
    saved = json.loads(PERSISTED.read_text())
    evidence: dict[str, object] = {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    with owned_domains() as domains:
        domains.extend(saved["domains"])
        # First, before anything here reconciles: the boot loader dropped A's expired grant and kept B's.
        applied = json.loads(Path("/var/lib/praho/sftp/applied.json").read_text())
        include = INCLUDE.read_text()
        evidence["after_boot"] = {
            "users": {user: [n["cidr"] for n in entry["networks"]] for user, entry in applied["accounts"].items()},
            "reason": applied.get("reason"),
        }
        if (
            applied["accounts"].get(saved["a"], {}).get("networks")
            or f"AllowUsers {saved['a']}@" in include
            or [n["cidr"] for n in applied["accounts"][saved["b"]]["networks"]] != [saved["wide"]]
            or f"AllowUsers {saved['b']}@{saved['wide']}" not in include
            or applied.get("reason") != "push"
        ):
            raise AssertionError(f"the boot loader did not restore exactly the unexpired grants: {evidence}")
        # The table is in place before UFW begins to start, and is declared before the listener.
        firewall = monotonic_property("praho-sftp-firewall.service", "ActiveEnterTimestampMonotonic")
        ufw = monotonic_property("ufw.service", "InactiveExitTimestampMonotonic")
        before = run("systemctl", "show", "--property=Before", "--value", "praho-sftp-firewall.service").stdout.split()
        evidence["boot_order"] = {"praho_sftp_firewall_active": firewall, "ufw_starting": ufw, "before": sorted(before)}
        if not firewall or not ufw or firewall > ufw or not {"ufw.service", "sshd-sftp.service"} <= set(before):
            raise AssertionError(f"the SFTP table did not load before UFW and the listener: {evidence['boot_order']}")
        if unit("sshd-sftp.service") != ("enabled", "active") or not listening():
            raise AssertionError("the listener did not come back after the reboot, behind the table")
        if unit("praho-sftp-check.timer")[1] != "active":
            raise AssertionError("the minute check did not come back after the reboot")
        run(HELPER, "check", "--table")
        live = helper_request({"mode": "read", "schema": 1})["live_union"]
        evidence["sets_after_boot"] = live
        if live.get("4") != [saved["wide"]]:
            raise AssertionError(f"the applied set did not come back after the reboot: {live}")
    PERSISTED.unlink(missing_ok=True)
    evidence["verified"] = True
    return evidence


def cscli(*argv: str) -> list[dict[str, Any]]:
    """A list, or a failure: an unreachable API or an unexpected shape is never read as `nothing found`."""
    completed = run("cscli", "-o", "json", *argv)
    try:
        value = json.loads(completed.stdout)
    except ValueError as error:
        raise AssertionError(f"cscli {' '.join(argv)}: no JSON answer") from error
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) and "id" in item for item in value):
        raise AssertionError(f"cscli {' '.join(argv)}: unexpected output")
    return value


def decisions_for(address: str) -> list[dict[str, Any]]:
    """Each decision on this source, with the alert that carried it."""
    found = []
    for alert in cscli("decisions", "list", "--ip", address):
        decisions = alert.get("decisions")
        if not isinstance(decisions, list):
            raise AssertionError("cscli decisions list: an alert without its decisions list")
        for decision in decisions:
            if not isinstance(decision, dict) or not {"type", "value", "simulated"} <= set(decision):
                raise AssertionError("cscli decisions list: unexpected decision shape")
            found.append({**decision, "alert_id": alert["id"], "alert_scenario": alert.get("scenario")})
    return found


def alerts_for(address: str) -> list[dict[str, Any]]:
    """Alerts, not decisions: in CrowdSec simulation mode a scenario still alerts but nothing is banned."""
    return cscli("alerts", "list", "--ip", address, "--since", "1h")


def domain_request(domain: str, v4: str, path: str) -> list[str]:
    """curl for one request to the domain's own site on this VM. Never the bare IP: the node's neutral default site
    answers that, and its lines go to Apache's global log, which CrowdSec does not read (#787 VM run sftp3)."""
    return ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--resolve", f"{domain}:80:{v4}", f"http://{domain}{path}"]


def crowdsec_offset(log: str) -> int | None:
    """How far the CrowdSec agent has read the log, from its open descriptor; None when it does not hold it open.
    (cscli metrics would need Prometheus, which the node role turns off.)"""
    pid = run("systemctl", "show", "-p", "MainPID", "--value", "crowdsec").stdout.strip()
    if not pid.isdigit() or pid == "0":
        raise AssertionError(f"the CrowdSec agent is not running (MainPID {pid!r})")
    offsets = []
    for descriptor in (PROC / pid / "fd").iterdir():
        with suppress(OSError):
            if os.readlink(descriptor) == log:
                info = (PROC / pid / "fdinfo" / descriptor.name).read_text()
                offsets.append(int(re.search(r"^pos:\s+(\d+)$", info, re.M)[1]))
    return max(offsets) if offsets else None


def wait_until_acquired(domain: str, v4: str, timeout: float = 180) -> None:
    """CrowdSec tails a log it discovers from its end, so lines written before it does are never read: warm-up
    requests, all for one path (one path is no probing), go on until the agent has read the domain's log to its end."""
    log = VIRTUALMIN_LOGS / f"{domain}_access_log"
    deadline = time.monotonic() + timeout
    while True:
        run(*domain_request(domain, v4, "/praho-acquisition-check"), check=False, timeout=15)
        # Poll against the size this request left, so the next request never moves the target of a slow reader.
        size = log.stat().st_size if log.exists() else 0
        settle = min(time.monotonic() + 5, deadline)
        while True:
            offset = crowdsec_offset(str(log))
            if size and offset is not None and offset >= size:
                return
            if time.monotonic() >= settle:
                break
            time.sleep(0.5)
        if time.monotonic() >= deadline:
            state = "not open" if offset is None else f"read to {offset} of {size} bytes"
            raise AssertionError(f"CrowdSec has not read {log} after {timeout:.0f} s: {state}")


def kernel_banned(address: str) -> bool:
    """Whether the bouncer's kernel set still drops this IPv4 source."""
    return run("nft", "get", "element", "ip", "praho_crowdsec4", "bans", f"{{ {address} }}", check=False).returncode == 0


def probing_control(v4: str, simulation: bool, domain: str) -> tuple[dict[str, object], set[object]]:
    """A fresh http-probing alert for exactly this source, simulated exactly when the node is in simulation."""
    wait_until_acquired(domain, v4)
    watermark = {alert["id"] for alert in alerts_for(v4)}
    codes = [
        run(*domain_request(domain, v4, f"/praho-probe-{index}-{secrets.token_hex(3)}"), check=False, timeout=15).stdout
        for index in range(60)
    ]
    if codes.count("404") < 50:  # the burst must really reach the web server
        raise AssertionError(f"the probing burst did not reach the web server: {sorted(set(codes))}")

    def fresh() -> list[dict[str, Any]]:
        return [
            alert
            for alert in alerts_for(v4)
            if alert["id"] not in watermark and "http-probing" in str(alert.get("scenario"))
        ]

    try:
        wait_for(lambda: bool(fresh()), "a fresh http-probing alert", timeout=180)
    except AssertionError as error:  # how far CrowdSec read, so the next failure explains itself
        log = VIRTUALMIN_LOGS / f"{domain}_access_log"
        raise AssertionError(f"{error}; CrowdSec offset {crowdsec_offset(str(log))} of {log.stat().st_size}") from error
    alert = fresh()[0]
    if alert.get("simulated") is not simulation:
        raise AssertionError(f"the control alert's simulation state is not the node's: {alert.get('simulated')}")
    control: dict[str, object] = {"scenario": alert.get("scenario"), "simulated": alert.get("simulated")}
    if not simulation:
        bans = [
            decision
            for decision in decisions_for(v4)
            if decision["alert_id"] == alert["id"]
            and decision.get("type") == "ban"
            and decision.get("value") == v4
            and decision.get("simulated") is False
        ]
        control["ban"] = bool(bans)
        if not bans:
            raise AssertionError("an enforcing node raised the control alert but did not ban its source")
    # Its ban would hide the next step behind a drop, so it goes first.
    run("cscli", "decisions", "delete", "--ip", v4)
    if decisions_for(v4):
        raise AssertionError("the control decision could not be removed")
    if not simulation:  # the bouncer drops the kernel entry on its next stream update
        wait_for(lambda: not kernel_banned(v4), "the bouncer to drop the revoked ban", timeout=60)
    return control, watermark | {item["id"] for item in alerts_for(v4)}


def failure_burst(a: Account, v4: str) -> dict[str, int]:
    """FAILED_LOGINS real password refusals from one source. OpenSSH's own per-source penalty may turn
    connections away before authentication on the way; those are waited out and never counted."""
    refusals = penalised = 0
    deadline = time.monotonic() + 1200
    while refusals < FAILED_LOGINS:
        if time.monotonic() >= deadline:
            raise AssertionError(f"only {refusals} password refusals in 20 minutes ({penalised} turned away)")
        attempt = login(a.user, "wrong-" + secrets.token_hex(4), v4)
        if attempt.returncode == 0:
            raise AssertionError("a wrong password logged in")
        if refused(attempt):
            refusals += 1
        elif TURNED_AWAY.search(attempt.stderr):
            penalised += 1
            time.sleep(15)
        else:
            raise AssertionError(f"a burst attempt failed for another reason: {attempt.stderr.strip()[-300:]}")
    return {"password_refusals": refusals, "turned_away_before_auth": penalised}


def crowdsec() -> dict[str, object]:
    v4, _ = public_addresses()
    config = json.loads(Path("/etc/praho-crowdsec/config.json").read_text())
    if any(ipaddress.ip_address(v4) in ipaddress.ip_network(cidr) for cidr in config["protected_cidrs"]):
        raise AssertionError("the VM's own address is protected: the positive control would prove nothing")
    if type(config.get("simulation")) is not bool:
        raise AssertionError("the node's CrowdSec simulation state is unknown")
    evidence: dict[str, object] = {"simulation": config["simulation"]}
    try:
        with owned_domains() as domains:
            # The control's requests must be logged in a per-domain Virtualmin log, the only web log CrowdSec reads.
            a = Account("crowdsec", domains)
            evidence["positive_control"], seen = probing_control(v4, config["simulation"], a.domain)
            with listener_on():
                apply(generation(), a.account(*grant(f"{v4}/32")))
                if login(a.user, a.password, v4).returncode != 0:
                    raise AssertionError("the listener refused a correct password before the failure burst")
                evidence["burst"] = failure_burst(a, v4)
                time.sleep(90)
                new = [alert for alert in alerts_for(v4) if alert["id"] not in seen]
                evidence["sftp_failures"] = FAILED_LOGINS
                evidence["alerts_after_sftp_failures"] = sorted({str(alert.get("scenario")) for alert in new})
                evidence["decisions_after_sftp_failures"] = decisions_for(v4)
                if new or evidence["decisions_after_sftp_failures"]:
                    raise AssertionError(f"failed 2222 logins produced CrowdSec alerts or decisions: {evidence}")
                # And the account still logs in: nothing blocked the address.
                if login(a.user, a.password, v4).returncode != 0:
                    raise AssertionError("a correct password was refused after the failure burst")
    finally:
        run("cscli", "decisions", "delete", "--ip", v4, check=False)
    evidence["verified"] = True
    return evidence


if __name__ == "__main__":
    phase = sys.argv[1] if len(sys.argv) == 2 else ""
    phases = {"initial": initial, "reboot": reboot, "crowdsec": crowdsec}
    if phase not in phases:
        raise SystemExit("usage: sftp_tier_acceptance.py initial|reboot|crowdsec")
    print(json.dumps(phases[phase](), sort_keys=True))
