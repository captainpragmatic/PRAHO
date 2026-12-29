"""The customer SFTP listener on a real systemd node, proven by real password logins (#787, ADR-0073).

The listener tasks run from the node playbooks on an Ubuntu systemd container. The allowlist is applied
with praho-sftp-allow exactly as Platform's RPC would send it. Every claim about who may log in is a
real `sftp` password login against the listener, not an `sshd -T` projection: `UsePAM no` must still
check shadow passwords and refuse locked accounts on both supported Ubuntu releases.
"""

from __future__ import annotations

import base64
import json
import secrets
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.machinery import SourceFileLoader

import pytest
from test_ssh_hardening_docker import (
    DOCKER,
    ROOT,
    docker,
    ssh_target,  # noqa: F401 -- the shared systemd node fixture, used by name
)

pytestmark = pytest.mark.docker
PLAYBOOKS = ROOT / "services/platform/infrastructure/ansible/playbooks"
LAB_PROFILE = "virtualmin-web-only-v4+lab-v1"
WRAPPER = """- hosts: localhost
  connection: local
  gather_facts: false
  vars_files: [vars/node_security_profiles.yml]
  tasks:
    - ansible.builtin.import_tasks: virtualmin_customer_sftp_table.yml
    - ansible.builtin.import_tasks: virtualmin_customer_sftp.yml
"""


@dataclass(frozen=True)
class Owner:
    user: str
    uid: int
    domain_id: str
    password: str

    def account(self, *cidrs: str, expires_at: int = 4_000_000_000) -> dict[str, object]:
        return {
            "domain_id": self.domain_id,
            "user": self.user,
            "uid": self.uid,
            "home": f"/home/{self.user}",
            "networks": [{"cidr": cidr, "expires_at": expires_at} for cidr in cidrs],
        }


@dataclass(frozen=True)
class Node:
    container: str
    address: str
    alice: Owner
    bob: Owner


def run(node: Node | str, *argv: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    container = node.container if isinstance(node, Node) else node
    return docker("exec", "-i", container, *argv, input_text=input_text, check=False)


def converge(container: str, *, listener: bool) -> subprocess.CompletedProcess[str]:
    extra = json.dumps({"security_policy_version": LAB_PROFILE, "praho_sftp_listener_enabled": listener})
    return docker(
        "exec", "-w", "/work/node", container, "/opt/controller/bin/ansible-playbook", "-i", "localhost,",
        "-e", extra, "sftp-test.yml", check=False,
    )


def owner(container: str, user: str, uid: int, domain_id: str) -> Owner:
    password = secrets.token_urlsafe(18)
    run(container, "useradd", "--uid", str(uid), "--create-home", "--shell", "/bin/false", user)
    run(container, "chmod", "0750", f"/home/{user}")
    run(container, "chpasswd", input_text=f"{user}:{password}\n")
    fields = {"id": domain_id, "user": user, "home": f"/home/{user}", "unix": "1"}
    run(
        container, "tee", f"/etc/webmin/virtual-server/domains/{domain_id}",
        input_text="".join(f"{key}={value}\n" for key, value in fields.items()),
    )
    run(container, "tee", f"/root/askpass-{user}", input_text=f"#!/bin/sh\necho '{password}'\n")
    run(container, "chmod", "0700", f"/root/askpass-{user}")
    return Owner(user, uid, domain_id, password)


@pytest.fixture
def node(ssh_target: str) -> Iterator[Node]:  # noqa: F811 -- the imported fixture, by name
    container = ssh_target
    docker("cp", str(PLAYBOOKS), f"{container}:/work/node")
    run(container, "tee", "/work/node/sftp-test.yml", input_text=WRAPPER)
    run(container, "mkdir", "-p", "/etc/webmin/virtual-server/domains")
    run(
        container, "tee", "/etc/webmin/virtual-server/config",
        input_text="home_base=/home\nhome_style=0\nhashpass=1\n",
    )
    run(container, "chmod", "0711", "/home")
    run(container, "chmod", "0750", "/home/ssh-test-user")
    alice = owner(container, "alice", 1501, "11")
    bob = owner(container, "bob", 1502, "12")
    address = run(container, "hostname", "-I").stdout.split()[0]
    yield Node(container, address, alice, bob)


def apply(node: Node, generation: int, *accounts: dict[str, object]) -> dict[str, object]:
    payload = {"mode": "apply", "schema": 1, "generation": generation, "accounts": list(accounts)}
    result = run(node, "/usr/local/sbin/praho-sftp-allow", input_text=json.dumps(payload))
    lines = [line for line in result.stdout.splitlines() if line.startswith("SFTP_ALLOW_RESULT=")]
    assert result.returncode == 0 and len(lines) == 1, result.stdout + result.stderr
    return json.loads(base64.b64decode(lines[0].split("=", 1)[1]))


def login(node: Node, who: Owner | str, *, host: str | None = None, commands: str = "pwd\n") -> subprocess.CompletedProcess[str]:
    """A real password login over the listener; only the account's own askpass answers the prompt."""
    user = who.user if isinstance(who, Owner) else who
    askpass = f"/root/askpass-{user}" if isinstance(who, Owner) else "/bin/false"
    return docker(
        "exec", "-i", "-e", f"SSH_ASKPASS={askpass}", "-e", "SSH_ASKPASS_REQUIRE=force", "-e", "DISPLAY=none",
        node.container, "setsid", "-w", "sftp", "-F", "/dev/null", "-P", "2222",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no",
        "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=5",
        f"{user}@{host or node.address}",
        input_text=commands, check=False,
    )


def listening(node: Node) -> bool:
    return bool(run(node, "ss", "-Htln", "sport", "=", ":2222").stdout.strip())


def test_the_listener_is_installed_disabled_and_2222_is_rejected_before_anything_listens(node: Node) -> None:
    result = converge(node.container, listener=False)
    assert result.returncode == 0, result.stdout[-6000:]
    assert run(node, "systemctl", "is-enabled", "sshd-sftp.service").stdout.strip() == "disabled"
    assert not listening(node)
    assert run(node, "systemctl", "is-active", "praho-sftp-firewall.service").stdout.strip() == "active"
    assert run(node, "systemctl", "is-enabled", "praho-sftp-check.timer").stdout.strip() == "enabled"
    # At boot the table loads before UFW restores its 2222 allowance, and before the listener.
    before = run(node, "systemctl", "show", "--property=Before", "--value", "praho-sftp-firewall.service").stdout.split()
    assert {"ufw.service", "network-pre.target", "sshd-sftp.service"} <= set(before), before
    table = run(node, "nft", "-j", "-t", "list", "table", "inet", "praho_sftp")
    assert table.returncode == 0, table.stderr
    # The table the role loads, as this release's nft lists it, is exactly the one the helper checks every minute.
    helper = SourceFileLoader("praho_sftp_allow_on_node", str(PLAYBOOKS / "files/praho-sftp-allow.py")).load_module()
    assert helper.table_projection(json.loads(table.stdout)["nftables"]) == helper.TABLE_CONTRACT
    # The helper never starts a listener the policy keeps off.
    assert apply(node, 1, node.alice.account(f"{node.address}/32"))["listener"] == "disabled"
    assert not listening(node)
    # A repeat run changes nothing.
    again = converge(node.container, listener=False)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout[-3000:]


def test_only_listed_owners_log_in_and_only_from_their_own_networks(node: Node) -> None:
    assert converge(node.container, listener=True).returncode == 0
    run(node, "systemctl", "stop", "praho-sftp-check.timer")  # the test drives the check itself
    receipt = apply(
        node, 1, node.alice.account(f"{node.address}/32"), node.bob.account("198.51.100.9/32"),
        {"domain_id": "13", "user": "root", "uid": 0, "home": "/root", "networks": []},
    )
    assert receipt["listener"] == "active", receipt
    assert {item["user"] for item in receipt["omitted"]} == {"root"}
    assert listening(node)

    # Listed, from a listed address, with the right password: in, chrooted to /home, starting in its own home.
    run(node, "tee", "/root/payload", input_text="uploaded\n")
    allowed = login(node, node.alice, commands="pwd\nput /root/payload proof\nls /bob\n")
    assert "Remote working directory: /alice" in allowed.stdout, allowed.stdout + allowed.stderr
    assert run(node, "cat", "/home/alice/proof").stdout == "uploaded\n"
    assert "permission denied" in (allowed.stdout + allowed.stderr).lower()  # another tenant's home stays closed

    # Bob is listed only from another address. The firewall admits this source for alice; sshd still refuses bob.
    assert login(node, node.bob).returncode != 0
    # Root and the reserved names never log in, listed or not.
    assert login(node, "root").returncode != 0
    # A source address nobody listed is rejected before sshd.
    assert login(node, node.alice, host="127.0.0.1").returncode != 0
    # UsePAM no still refuses a locked account.
    run(node, "passwd", "-l", "alice")
    assert login(node, node.alice).returncode != 0
    run(node, "passwd", "-u", "alice")
    assert login(node, node.alice).returncode == 0

    # An empty list admits nobody: the static sentinel keeps AllowUsers from ever being empty.
    assert apply(node, 2)["listener"] == "active"
    assert login(node, node.alice).returncode != 0
    # Even with the firewall opened by hand, the empty include admits nobody.
    run(node, "nft", "add", "element", "inet", "praho_sftp", "allowed4", f"{{ {node.address} }}")
    assert login(node, node.alice).returncode != 0

    # Several accounts and networks; each owner only from its own.
    receipt = apply(
        node, 3, node.alice.account(f"{node.address}/32", "203.0.113.0/24"),
        node.bob.account(f"{node.address}/32", "2001:db8:5::/64"),
    )
    assert receipt["listener"] == "active"
    assert login(node, node.alice).returncode == 0
    assert login(node, node.bob).returncode == 0


def test_a_lost_or_hand_edited_include_never_starts_the_listener(node: Node) -> None:
    assert converge(node.container, listener=True).returncode == 0
    run(node, "systemctl", "stop", "praho-sftp-check.timer")
    assert apply(node, 1, node.alice.account(f"{node.address}/32"))["listener"] == "active"
    include = "/var/lib/praho/sftp/allow-users.conf"
    for damage in ("rm -f " + include, f"echo 'AllowUsers alice' > {include}; chmod 0600 {include}"):
        run(node, "systemctl", "stop", "sshd-sftp.service")
        run(node, "sh", "-c", damage)
        assert run(node, "systemctl", "start", "sshd-sftp.service").returncode != 0
        assert not listening(node)
        # A clean push repairs the include and brings the listener back.
        apply(node, 2 if damage.startswith("rm") else 3, node.alice.account(f"{node.address}/32"))
        assert listening(node)
        assert login(node, node.alice).returncode == 0


def session_of(node: Node, who: Owner) -> subprocess.Popen[bytes]:
    """A real password session over the listener that stays open until it is killed or ended on the node."""
    return subprocess.Popen(  # noqa: S603 -- the docker CLI and fixed arguments
        [
            DOCKER, "exec", "-i", "-e", f"SSH_ASKPASS=/root/askpass-{who.user}", "-e", "SSH_ASKPASS_REQUIRE=force",
            "-e", "DISPLAY=none", node.container, "setsid", "-w", "sftp", "-F", "/dev/null", "-P", "2222",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password", f"{who.user}@{node.address}",
        ],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def test_a_drift_stop_ends_established_sessions(node: Node) -> None:
    assert converge(node.container, listener=True).returncode == 0
    run(node, "systemctl", "stop", "praho-sftp-check.timer")
    assert apply(node, 1, node.alice.account(f"{node.address}/32"))["listener"] == "active"
    session = session_of(node, node.alice)
    try:
        for _ in range(50):
            if run(node, "pgrep", "-u", "alice").stdout.strip():
                break
            run(node, "sleep", "0.2")
        assert run(node, "pgrep", "-u", "alice").stdout.strip(), "the session never started"
        run(node, "chmod", "0755", "/home/bob")  # another tenant's home opened to everyone
        assert run(node, "/usr/local/sbin/praho-sftp-allow", "check").returncode == 1
        assert not run(node, "pgrep", "-u", "alice").stdout.strip(), "a session outlived the drift stop"
    finally:
        session.kill()
        session.wait()


def expiring_session(node: Node) -> tuple[subprocess.Popen[bytes], str]:
    """Alice's live session on a network that has just expired, beside Bob's lasting grant on the same address."""
    assert converge(node.container, listener=True).returncode == 0
    run(node, "systemctl", "stop", "praho-sftp-check.timer")  # the expiry is left to the boot step under test
    expires = int(run(node, "date", "+%s").stdout) + 20
    granted = apply(
        node, 1, node.alice.account(f"{node.address}/32", expires_at=expires), node.bob.account(f"{node.address}/32")
    )
    assert granted["listener"] == "active"
    session = session_of(node, node.alice)
    try:
        for _ in range(50):
            if run(node, "pgrep", "-u", "alice").stdout.strip():
                break
            run(node, "sleep", "0.2")
        assert run(node, "pgrep", "-u", "alice").stdout.strip(), "the session never started"
        while int(run(node, "date", "+%s").stdout) <= expires:
            run(node, "sleep", "1")
        return session, main_pid(node)
    except BaseException:
        session.kill()
        session.wait()
        raise


def listener_settled(node: Node) -> str:
    """The listener's state once its restart is over: `systemctl restart` of the table unit returns when that unit is
    up, and systemd restarts the listener only after it (Requires=, After=)."""
    for _ in range(60):
        state = run(node, "systemctl", "show", "--property=ActiveState", "--value", "sshd-sftp.service").stdout.strip()
        if state not in {"activating", "deactivating", "reloading"}:
            return state
        time.sleep(0.5)
    raise AssertionError(f"the listener never settled after its restart: {state}")


def main_pid(node: Node) -> str:
    return run(node, "systemctl", "show", "--property=MainPID", "--value", "sshd-sftp.service").stdout.strip()


def assert_only_the_expired_grant_is_gone(node: Node) -> dict[str, object]:
    assert not run(node, "pgrep", "-u", "alice").stdout.strip(), "a session outlived its expired network"
    applied = json.loads(run(node, "cat", "/var/lib/praho/sftp/applied.json").stdout)
    assert applied["accounts"]["alice"]["networks"] == []
    assert applied["cleanup"] == "done"
    assert run(node, "systemctl", "is-active", "sshd-sftp.service").stdout.strip() == "active"
    assert login(node, node.bob).returncode == 0
    assert login(node, node.alice).returncode != 0
    return applied


def test_a_firewall_restart_restarts_the_listener_so_its_sessions_end_with_it(node: Node) -> None:
    # Hardening restarts the firewall unit when table.nft changes. The listener Requires= it, so systemd restarts the
    # listener too (KillMode=control-group ends every session) and boot runs with it stopped.
    session, before = expiring_session(node)
    try:
        restart = run(node, "systemctl", "restart", "praho-sftp-firewall.service")
        assert restart.returncode == 0, restart.stderr
        assert listener_settled(node) == "active"
        assert main_pid(node) != before, "the listener kept running through the firewall unit's restart"
        assert_only_the_expired_grant_is_gone(node)
    finally:
        session.kill()
        session.wait()


def test_a_boot_under_a_live_listener_stops_it_and_ends_the_session_its_expiry_took_away(node: Node) -> None:
    # The boot step run while the listener serves: sshd may still hold the wider list, so boot stops it (confirmed),
    # records the drift and ends the expired owner's session; Platform's next push starts it again.
    session, _ = expiring_session(node)
    try:
        booted = run(node, "/usr/local/sbin/praho-sftp-allow", "boot")
        assert booted.returncode == 0, booted.stderr
        assert run(node, "systemctl", "is-active", "sshd-sftp.service").stdout.strip() != "active"
        assert "boot" in run(node, "cat", "/var/lib/praho/sftp/drift").stdout
        assert not run(node, "pgrep", "-u", "alice").stdout.strip(), "a session outlived its expired network"
        applied = json.loads(run(node, "cat", "/var/lib/praho/sftp/applied.json").stdout)
        assert applied["accounts"]["alice"]["networks"] == []
        assert (applied["cleanup"], applied["cleanup_users"]) == ("done", {"alice": [node.alice.uid]})
        assert apply(node, 2, node.alice.account(), node.bob.account(f"{node.address}/32"))["listener"] == "active"
        assert login(node, node.bob).returncode == 0
        assert login(node, node.alice).returncode != 0
    finally:
        session.kill()
        session.wait()


def test_a_repeat_run_reloads_a_flushed_table(node: Node) -> None:
    assert converge(node.container, listener=False).returncode == 0
    run(node, "nft", "flush", "table", "inet", "praho_sftp")
    assert run(node, "/usr/local/sbin/praho-sftp-allow", "check", "--table").returncode == 1
    assert converge(node.container, listener=False).returncode == 0
    assert run(node, "/usr/local/sbin/praho-sftp-allow", "check", "--table").returncode == 0


def test_the_check_stops_the_listener_when_the_table_is_flushed(node: Node) -> None:
    assert converge(node.container, listener=True).returncode == 0
    run(node, "systemctl", "stop", "praho-sftp-check.timer")
    assert apply(node, 1, node.alice.account(f"{node.address}/32"))["listener"] == "active"
    run(node, "nft", "flush", "table", "inet", "praho_sftp")
    assert run(node, "/usr/local/sbin/praho-sftp-allow", "check").returncode == 1
    assert run(node, "systemctl", "is-active", "sshd-sftp.service").stdout.strip() != "active"
    assert "table_shape" in run(node, "cat", "/var/lib/praho/sftp/drift").stdout
    # A manual start is refused while the drift is recorded; reloading the table and a clean push restore it.
    assert run(node, "systemctl", "start", "sshd-sftp.service").returncode != 0
    run(node, "systemctl", "restart", "praho-sftp-firewall.service")
    assert apply(node, 2, node.alice.account(f"{node.address}/32"))["listener"] == "active"
    assert login(node, node.alice).returncode == 0


INSPECT = (
    "import importlib.machinery,json,sys;"
    "m=importlib.machinery.SourceFileLoader('inspect_node','/root/inspect.py').load_module();"
    "print(json.dumps({'services': m.inspect_sftp(), 'firewall': m.inspect_firewall(sys.argv[1])}))"
)


def inspect(node: Node) -> dict[str, list[str]]:
    result = run(node, "/usr/bin/python3", "-I", "-c", INSPECT, LAB_PROFILE)
    assert result.returncode == 0, result.stderr[-3000:]
    return json.loads(result.stdout)


def test_the_inspector_reports_what_the_judge_accepts_and_no_allowlist_entry(node: Node) -> None:
    from apps.provisioning.sftp_policy import verify_sftp_network, verify_sftp_node  # noqa: PLC0415

    docker("cp", str(PLAYBOOKS / "files/praho-node-security-inspect.py"), f"{node.container}:/root/inspect.py")
    assert converge(node.container, listener=True).returncode == 0  # the judge requires the listener enabled
    apply(node, 1, node.alice.account(f"{node.address}/32", "203.0.113.0/24"))
    evidence = inspect(node)
    verify_sftp_node(evidence["services"], LAB_PROFILE, required=True)
    verify_sftp_network(evidence["firewall"], LAB_PROFILE, required=True)
    assert "inet:praho_sftp:input" in " ".join(evidence["firewall"])
    text = json.dumps(evidence)
    # The node's own address appears in its interface facts; the allowlist entries never do.
    assert f"{node.address}/32" not in text and "203.0.113.0" not in text and "alice" not in text
    # Only the managed include is projected: an equivalent spelling of it is refused, and no entry leaks.
    config = run(node, "cat", "/etc/ssh/sshd_config_sftp").stdout
    run(node, "sh", "-c", "sed -i 's|^Include /var|Include  /var|' /etc/ssh/sshd_config_sftp")
    respelled = inspect(node)
    assert "alice" not in json.dumps(respelled) and f"{node.address}/32" not in json.dumps(respelled)
    with pytest.raises(Exception, match="SFTP"):
        verify_sftp_node(respelled["services"], LAB_PROFILE, required=True)
    run(node, "tee", "/etc/ssh/sshd_config_sftp", input_text=config)
    verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    # A deleted include or drifted sets are refused.
    run(node, "nft", "flush", "set", "inet", "praho_sftp", "allowed4")
    with pytest.raises(Exception, match="sets_match"):
        verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    # Inspected at once: the inspector itself waits out the listener's restart, which systemd runs after this returns.
    run(node, "systemctl", "restart", "praho-sftp-firewall.service")
    verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    # A drop-in changes no shipped file and no unit state, but KillMode=process would let a drift stop leave the
    # sessions alive: refused before a daemon-reload (found on disk; systemd 255 does not flag it) and after it,
    # accepted again once it is gone.
    dropins = "/etc/systemd/system/sshd-sftp.service.d"
    run(node, "mkdir", "-p", dropins)
    run(node, "tee", f"{dropins}/override.conf", input_text="[Service]\nKillMode=process\n")
    with pytest.raises(Exception, match=r"systemd does not run the shipped SFTP units: sshd-sftp\.service"):
        verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    run(node, "systemctl", "daemon-reload")
    with pytest.raises(Exception, match=r"sshd-sftp\.service \(dropin_files, dropins, kill\)"):
        verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    run(node, "rm", "-rf", dropins)
    run(node, "systemctl", "daemon-reload")
    verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    # A changed listener setting or a widened table is refused.
    run(node, "sh", "-c", "echo 'X11Forwarding yes' >> /etc/ssh/sshd_config_sftp")
    with pytest.raises(Exception, match="SFTP"):
        verify_sftp_node(inspect(node)["services"], LAB_PROFILE, required=True)
    run(node, "nft", "add", "rule", "inet", "praho_sftp", "input", "tcp", "dport", "2222", "accept")
    with pytest.raises(Exception, match="SFTP"):
        verify_sftp_network(inspect(node)["firewall"], LAB_PROFILE, required=True)


def test_an_inspection_right_after_a_table_restart_reads_the_listener_once_it_is_up(node: Node) -> None:
    # systemd restarts the listener only after the table unit's restart returns (Requires=, After=). On a loaded node
    # (here the listener's own cgroup held to 5% of a CPU) it is still starting when an inspection begins, and the
    # inspector waits for it rather than reporting it activating.
    docker("cp", str(PLAYBOOKS / "files/praho-node-security-inspect.py"), f"{node.container}:/root/inspect.py")
    assert converge(node.container, listener=True).returncode == 0
    assert apply(node, 1, node.alice.account(f"{node.address}/32"))["listener"] == "active"
    assert run(node, "systemctl", "set-property", "--runtime", "sshd-sftp.service", "CPUQuota=5%").returncode == 0
    assert run(node, "systemctl", "restart", "praho-sftp-firewall.service").returncode == 0
    (row,) = [line for line in inspect(node)["services"] if line.startswith("PRAHO_SFTP_UNITS ")]
    assert json.loads(row.split(" ", 1)[1])["sshd-sftp.service"] == ["enabled", "active"]
