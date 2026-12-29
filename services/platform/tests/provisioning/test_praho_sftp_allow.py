"""The node's SFTP allowlist helper (praho-sftp-allow) against a fake node (#787, ADR-0073).

The helper runs in-process with its paths relocated under a temporary root and its commands
replaced by small fakes: an nft that keeps the two sets in a file, an sshd whose config check can
be failed, a systemctl that records calls, and a /proc tree of listener connections. Every test
asserts the live layers the fakes hold afterwards, not only the receipt.
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import pwd
import subprocess
import sys
import tempfile
import textwrap
import threading
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch

from django.test import SimpleTestCase

HELPER = (
    Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-sftp-allow.py"
)
NOW = 1_900_000_000
LATER = NOW + 86_400
CGROUP = "0::/system.slice/sshd-sftp.service"
OTHER_CGROUP = "0::/system.slice/php8.5-fpm.service"
# `nft -j -t list table inet praho_sftp` from nftables 1.0.6 after loading the planned table, verbatim.
PROBE_TABLE = json.loads(
    '{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}},'
    ' {"table": {"family": "inet", "name": "praho_sftp", "handle": 1}},'
    ' {"set": {"family": "inet", "name": "allowed4", "table": "praho_sftp", "type": "ipv4_addr", "handle": 2,'
    ' "flags": ["interval"]}},'
    ' {"set": {"family": "inet", "name": "allowed6", "table": "praho_sftp", "type": "ipv6_addr", "handle": 3,'
    ' "flags": ["interval"]}},'
    ' {"chain": {"family": "inet", "table": "praho_sftp", "name": "input", "handle": 1, "type": "filter",'
    ' "hook": "input", "prio": -5, "policy": "accept"}},'
    ' {"rule": {"family": "inet", "table": "praho_sftp", "chain": "input", "handle": 4, "expr": ['
    '{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 2222}},'
    ' {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@allowed4"}},'
    ' {"return": null}]}},'
    ' {"rule": {"family": "inet", "table": "praho_sftp", "chain": "input", "handle": 5, "expr": ['
    '{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 2222}},'
    ' {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": "@allowed6"}},'
    ' {"return": null}]}},'
    ' {"rule": {"family": "inet", "table": "praho_sftp", "chain": "input", "handle": 6, "expr": ['
    '{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 2222}},'
    ' {"reject": {"type": "tcp reset"}}]}}]}'
)

FAKE_NFT = r'''
import json, os, re, sys
state_file = os.path.join(os.environ["FAKE_ROOT"], "nft.json")
state = json.load(open(state_file)) if os.path.exists(state_file) else {"table": False, "allowed4": [], "allowed6": []}
args = sys.argv[1:]
def save():
    json.dump(state, open(state_file, "w"))
if args[:2] == ["-f", "-"]:
    if not state["table"] or os.path.exists(os.path.join(os.environ["FAKE_ROOT"], "nft-fail")):
        sys.exit(1)
    for line in sys.stdin.read().splitlines():
        flush = re.fullmatch(r"flush set inet praho_sftp (allowed[46])", line)
        add = re.fullmatch(r"add element inet praho_sftp (allowed[46]) \{ (.*) \}", line)
        if flush:
            state[flush[1]] = []
        elif add:
            state[add[1]] += add[2].split(", ")
        else:
            sys.exit(1)
    save()
elif args[:1] == ["-f"]:
    state["table"] = True
    save()
elif args[:4] == ["-j", "list", "set", "inet"]:
    if not state["table"]:
        sys.exit(1)
    elems = []
    for member in state[args[5]] + state.get("raw_" + args[5], []):
        if isinstance(member, dict):
            elems.append(member)  # a raw element shape, as a kernel might report it
        else:
            address, length = member.split("/")
            elems.append({"prefix": {"addr": address, "len": int(length)}})
    print(json.dumps({"nftables": [{"set": {"name": args[5], "elem": elems}}]}))
elif args[:5] == ["-j", "-t", "list", "table", "inet"]:
    if not state["table"]:
        sys.exit(1)
    print(json.dumps(state.get("listing") or json.load(open(os.path.join(os.environ["FAKE_ROOT"], "probe.json")))))
else:
    sys.exit(2)
'''

FAKE_SSHD = r'''
import os, sys
sys.exit(1 if os.path.exists(os.path.join(os.environ["FAKE_ROOT"], "sshd-fail")) else 0)
'''

FAKE_SYSTEMCTL = r'''
import json, os, sys
root = os.environ["FAKE_ROOT"]
open(os.path.join(root, "systemctl.log"), "a").write(" ".join(sys.argv[1:]) + "\n")
state = os.path.join(root, "unit-active")
if os.path.exists(os.path.join(root, "bus-fail")) and sys.argv[1] in ("show", "stop", "is-active"):
    sys.exit(1)  # the manager cannot be reached: no answer is an answer, and is-active's 1 is not "inactive"
if sys.argv[1] == "is-active":
    sys.exit(0 if os.path.exists(state) else 3)
if sys.argv[1] == "show" and "--property=ActiveState" in sys.argv:
    print("active" if os.path.exists(state) else "inactive")
    sys.exit(0)
if sys.argv[1] == "show":
    mainpid = os.path.join(root, "mainpid")
    if os.path.exists(os.path.join(root, "show-fail")):
        sys.exit(1)
    print(open(mainpid).read().strip() if os.path.exists(mainpid) else "0")
    sys.exit(0)
if sys.argv[1] == "stop" and os.path.exists(os.path.join(root, "stop-fail")):
    sys.exit(1)
if sys.argv[1] in ("start", "reload"):
    open(state, "w").close()
elif sys.argv[1] == "stop" and os.path.exists(state):
    os.remove(state)
'''

FAKE_SS = r'''
import os, sys
if os.path.exists(os.path.join(os.environ["FAKE_ROOT"], "unit-active")):
    print("LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*")
'''


class FakeNode:
    def __init__(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in (("nft", FAKE_NFT), ("sshd", FAKE_SSHD), ("systemctl", FAKE_SYSTEMCTL), ("ss", FAKE_SS)):
            script = self.bin / name
            script.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
            script.chmod(0o755)
        for directory in ("etc/webmin/virtual-server/domains", "home", "proc", "etc/praho-sftp", "etc/ssh"):
            (self.root / directory).mkdir(parents=True)
        # /home as the tenant baseline leaves it: the helper's own (root's on a node), 0711.
        os.chown(self.root / "home", -1, os.getegid())
        (self.root / "home").chmod(0o711)
        self.users: dict[str, pwd.struct_passwd] = {}
        self.killed: list[int] = []
        self.pre_steps: list[int] = []
        self.home_owners: dict[str, int] = {}
        self.policy(listener=False)
        (self.root / "probe.json").write_text(json.dumps(PROBE_TABLE))

    def policy(self, *, listener: bool, allow_private: bool = False) -> None:
        (self.root / "etc/praho-sftp/policy.json").write_text(
            json.dumps({"listener": listener, "allow_private": allow_private})
        )

    def table(self, **extra: object) -> None:
        (self.root / "nft.json").write_text(json.dumps({"table": True, "allowed4": [], "allowed6": [], **extra}))

    def nft_state(self, **changes: object) -> None:
        state = json.loads((self.root / "nft.json").read_text())
        (self.root / "nft.json").write_text(json.dumps({**state, **changes}))

    def owner(self, user: str, uid: int, domain_id: str, **fields: str) -> dict[str, Any]:
        home = f"/home/{user}"
        values = {"id": domain_id, "user": user, "home": home, "unix": "1", **fields}
        (self.root / "etc/webmin/virtual-server/domains" / domain_id).write_text(
            "".join(f"{key}={value}\n" for key, value in values.items())
        )
        (self.root / "home" / user).mkdir(mode=0o750, exist_ok=True)
        self.home_owners[user] = uid
        self.users[user] = pwd.struct_passwd((user, "x", uid, uid, "Hosting account", home, "/bin/false"))
        return {"domain_id": domain_id, "user": user, "uid": uid, "home": home}

    def reassign(self, user: str, uid: int) -> None:
        """The same username, now another Unix account."""
        self.users[user] = pwd.struct_passwd((user, "x", uid, uid, "Hosting account", f"/home/{user}", "/bin/false"))

    def daemon(self, pid: int) -> None:
        """The listener's MainPID as systemd reports it."""
        (self.root / "mainpid").write_text(f"{pid}\n")

    def process(self, pid: int, parent: int, uid: int, cgroup: str = CGROUP) -> None:
        entry = self.root / "proc" / str(pid)
        entry.mkdir()
        (entry / "status").write_text(f"Name:\tsshd-session\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (entry / "cgroup").write_text(cgroup + "\n")

    def kill(self, pid: int, _signal: int) -> None:
        self.killed.append(pid)
        entry = self.root / "proc" / str(pid)
        for name in ("status", "cgroup"):
            (entry / name).unlink(missing_ok=True)
        entry.rmdir()

    def sets(self) -> dict[str, list[str]]:
        state = json.loads((self.root / "nft.json").read_text())
        return {"allowed4": sorted(state["allowed4"]), "allowed6": sorted(state["allowed6"])}

    def include(self) -> str:
        return (self.root / "var/lib/praho/sftp/allow-users.conf").read_text()

    def calls(self) -> list[str]:
        log = self.root / "systemctl.log"
        return log.read_text().splitlines() if log.exists() else []


def network(cidr: str, expires_at: int = LATER) -> dict[str, object]:
    return {"cidr": cidr, "expires_at": expires_at}


class HelperTestCase(SimpleTestCase):
    def setUp(self) -> None:
        self.node = FakeNode()
        self.addCleanup(self.node.dir.cleanup)
        environment = {
            "PRAHO_SFTP_TEST_ROOT": str(self.node.root),
            "PRAHO_SFTP_TEST_BIN": str(self.node.bin),
            "FAKE_ROOT": str(self.node.root),
        }
        patcher = patch.dict(os.environ, environment)
        patcher.start()
        self.addCleanup(patcher.stop)
        spec = importlib.util.spec_from_file_location("praho_sftp_allow_under_test", HELPER)
        assert spec is not None and spec.loader is not None
        self.helper: ModuleType = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
        # Relocate explicitly, whatever the euid: the helper ignores the relocation variables as root, and a
        # root test run must still never touch the real /var/lib/praho, /run/praho or the real binaries.
        for name in (
            "STATE", "INCLUDE", "APPLIED", "PENDING", "DRIFT", "POLICY", "SSHD_CONFIG", "TABLE_FILE", "DOMAINS",
            "HOME", "PROC", "LOCK",
        ):
            original = getattr(self.helper, name)
            relocated = self.node.root / original.relative_to(self.helper.ROOT)
            patcher = patch.object(self.helper, name, relocated)
            patcher.start()
            self.addCleanup(patcher.stop)
        write_atomic = self.helper.write_atomic

        def confined_write(target: Path, content: str, mode: int = 0o600) -> None:
            assert Path(target).is_relative_to(self.node.root), target
            write_atomic(target, content, mode)

        # The fakes inherit FAKE_ROOT through the helper's own argv; its clean environment drops it.
        def run(argv: list[str], *, stdin: str = "", timeout: int = 30) -> Any:
            assert Path(argv[0]).parent == self.node.bin, argv
            if argv[1:] in (["start", self.helper.UNIT], ["reload", self.helper.UNIT]) and not self.pre_step():
                return subprocess.CompletedProcess(argv, 1, "", "pre-step refused")
            return subprocess.run(  # noqa: S603 -- test fakes only
                argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False,
                env={"FAKE_ROOT": str(self.node.root), "PATH": os.environ.get("PATH", "")},
            )

        for target, replacement in (
            ("command", lambda name: str(self.node.bin / name)),
            ("owner_of", self._owner_of),
            ("write_atomic", confined_write),
            ("run", run),
            ("time", type("Clock", (), {"time": staticmethod(lambda: NOW), "sleep": staticmethod(lambda _: None)})),
        ):
            patcher = patch.object(self.helper, target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        for target, replacement in (
            ("pwd.getpwnam", self._getpwnam),
            ("os.kill", self.node.kill),
        ):
            patcher = patch(target, side_effect=replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def pre_step(self) -> bool:
        """The unit's ExecStartPre/ExecReload, `praho-sftp-allow check --include`, run while apply holds the lock.

        It runs on another thread with its own lock file description, as systemd's child would; a pre-step
        that waited for the lock would time out here instead of hanging the test.
        """
        outcome: list[int] = []
        worker = threading.Thread(
            target=lambda: outcome.append(self.helper.main(["praho-sftp-allow", "check", "--include"])), daemon=True
        )
        worker.start()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "the listener pre-step waited for the helper's own lock")
        self.node.pre_steps.append(outcome[0])
        return outcome[0] == 0

    def _owner_of(self, path: Path) -> int:
        """Home ownership as the fake node records it; the test process cannot chown."""
        path.lstat()
        return self.node.home_owners.get(path.name, os.getuid())

    def _getpwnam(self, user: str) -> pwd.struct_passwd:
        if user not in self.node.users:
            raise KeyError(user)
        return self.node.users[user]

    def request(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        raw = json.dumps(payload).encode()
        stdout = io.StringIO()
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))), patch.object(sys, "stdout", stdout):
            code = self.helper.main(["praho-sftp-allow"])
        lines = [line for line in stdout.getvalue().splitlines() if line.startswith("SFTP_ALLOW_RESULT=")]
        result = json.loads(base64.b64decode(lines[0].split("=", 1)[1])) if lines else None
        return code, result

    def push(self, generation: int, *accounts: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        return self.request({"mode": "apply", "schema": 1, "generation": generation, "accounts": list(accounts)})


class ApplyTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.a = self.node.owner("examplecom", 1001, "11")
        self.b = self.node.owner("shopro", 1002, "12")

    def test_an_empty_list_writes_an_empty_include_and_empty_sets(self) -> None:
        code, result = self.push(1)
        self.assertEqual((code, result["status"]), (0, "ok"))
        self.assertEqual(self.node.include(), "")
        self.assertEqual(self.node.sets(), {"allowed4": [], "allowed6": []})

    def test_each_account_gets_one_canonical_token_per_line_and_the_union_is_merged(self) -> None:
        code, result = self.push(
            1,
            {**self.a, "networks": [network("86.120.14.7/32"), network("2a02:2f0c:1::/64")]},
            {**self.b, "networks": [network("86.120.14.0/24")]},
        )
        self.assertEqual((code, result["status"]), (0, "ok"))
        self.assertEqual(
            self.node.include(),
            "AllowUsers examplecom@2a02:2f0c:1::/64\nAllowUsers examplecom@86.120.14.7/32\nAllowUsers shopro@86.120.14.0/24\n",
        )
        self.assertEqual(self.node.sets(), {"allowed4": ["86.120.14.0/24"], "allowed6": ["2a02:2f0c:1::/64"]})
        self.assertIsNone(self.helper.include_refusal(self.node.include()))

    def test_a_stale_generation_is_refused_with_the_applied_one(self) -> None:
        self.push(5, {**self.a, "networks": [network("86.120.14.7/32")]})
        code, result = self.push(4)
        self.assertEqual((code, result), (0, {"status": "stale_generation", "applied_generation": 5}))
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.14.7/32"])

    def test_an_equal_generation_needs_the_same_payload(self) -> None:
        payload = {**self.a, "networks": [network("86.120.14.7/32")]}
        self.push(3, payload)
        code, result = self.push(3, payload)
        self.assertEqual((code, result["status"], result["generation"]), (0, "ok", 3))
        code, result = self.push(3)
        self.assertEqual(result, {"status": "generation_conflict", "applied_generation": 3})
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.14.7/32"])

    def test_one_bad_network_rejects_that_accounts_whole_list_and_nobody_elses(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]}, {**self.b, "networks": [network("86.120.15.0/24")]})
        code, result = self.push(
            2,
            {**self.a, "networks": [network("86.120.14.7/32"), network("10.0.0.0/24")]},
            {**self.b, "networks": []},
        )
        self.assertEqual((code, result["status"]), (0, "ok"))
        self.assertEqual(result["omitted"], [{"user": "examplecom", "reason": "network_private"}])
        self.assertEqual(self.node.include(), "")
        self.assertEqual(self.node.sets()["allowed4"], [])

    def test_every_refused_network_class_is_refused(self) -> None:
        for cidr, reason in (
            ("10.1.2.0/24", "network_private"),
            ("192.168.1.1/32", "network_private"),
            ("100.64.0.0/24", "network_private"),
            ("192.0.2.0/24", "network_private"),
            ("127.0.0.1/32", "network_class"),
            ("169.254.1.0/24", "network_class"),
            ("224.0.0.0/24", "network_class"),
            ("240.0.0.0/24", "network_class"),
            ("0.0.0.0/0", "network_width"),
            ("86.120.0.0/16", "network_width"),
            ("2a02:2f0c::/40", "network_width"),
            ("ff02::/64", "network_class"),
            ("::ffff:86.120.14.7/128", "network_class"),
            ("2002:5678::/48", "network_class"),
            ("2001:0:5678::/48", "network_class"),
            ("fe80::/64", "network_class"),
            ("86.120.14.7/24", "network_malformed"),
            ("2A02:2F0C:1::/64", "network_not_canonical"),
            ("2606:4700:4700::1111%eth0/128", "network_malformed"),
        ):
            with self.subTest(cidr=cidr):
                self.assertEqual(self.helper.network_refusal(cidr, allow_private=False), reason)

    def test_an_eleventh_network_or_a_duplicate_rejects_the_account(self) -> None:
        many = [network(f"86.120.{index}.0/24") for index in range(11)]
        _, result = self.push(1, {**self.a, "networks": many})
        self.assertEqual(result["omitted"], [{"user": "examplecom", "reason": "network_count"}])
        _, result = self.push(2, {**self.a, "networks": [network("86.120.1.0/24"), network("86.120.1.0/24")]})
        self.assertEqual(result["omitted"], [{"user": "examplecom", "reason": "network_duplicate"}])

    def test_identities_that_are_not_an_exact_top_level_owner_are_omitted(self) -> None:
        sub = self.node.owner("subsite", 1003, "13", parent="11")
        alias = self.node.owner("aliased", 1004, "14", alias="11")
        moved = self.node.owner("moved", 1005, "15")
        self.node.reassign("moved", 2005)
        cases = [
            ({**sub, "networks": [network("86.120.20.0/24")]}, "identity_changed"),
            ({**alias, "networks": [network("86.120.21.0/24")]}, "identity_changed"),
            ({**moved, "networks": [network("86.120.22.0/24")]}, "identity_changed"),
            ({"domain_id": "99", "user": "ghost", "uid": 1009, "home": "/home/ghost", "networks": []}, "identity_missing"),
            ({**self.a, "home": "/home/elsewhere", "networks": []}, "identity_reserved"),
            ({"domain_id": "11", "user": "root", "uid": 0, "home": "/root", "networks": []}, "identity_reserved"),
            ({"domain_id": "11", "user": "praho-api", "uid": 1100, "home": "/home/praho-api", "networks": []}, "identity_reserved"),
        ]
        _, result = self.push(1, *(account for account, _ in cases))
        self.assertEqual({item["user"]: item["reason"] for item in result["omitted"]}, {a["user"]: r for a, r in cases})
        self.assertEqual(self.node.include(), "")

    def test_expired_networks_are_never_written(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW - 1), network("86.120.15.0/24")]})
        self.assertEqual(self.node.include(), "AllowUsers examplecom@86.120.15.0/24\n")

    def test_malformed_requests_are_refused_whole(self) -> None:
        for raw in (
            {"mode": "apply", "schema": 1, "generation": 1},
            {"mode": "apply", "schema": 1, "generation": 1, "accounts": [], "extra": 1},
            {"mode": "apply", "schema": 2, "generation": 1, "accounts": []},
            {"mode": "apply", "schema": 1, "generation": "1", "accounts": []},
            {"mode": "apply", "schema": 1, "generation": 1, "accounts": [{**self.a, "networks": [], "x": 1}]},
            {"mode": "apply", "schema": 1, "generation": 1, "accounts": [{**self.a, "user": "a;b", "networks": []}]},
            {"mode": "drop-user", "schema": 1, "user": "examplecom"},
            {"mode": "rm", "schema": 1},
        ):
            with self.subTest(raw=raw):
                code, result = self.request(raw)
                self.assertEqual((code, result["status"]), (0, "refused"))
        stdout = io.StringIO()
        duplicate = b'{"mode": "read", "mode": "read", "schema": 1}'
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(duplicate))), patch.object(sys, "stdout", stdout):
            self.helper.main(["praho-sftp-allow"])
        self.assertIn("refused", base64.b64decode(stdout.getvalue().split("=", 1)[1]).decode())

    def test_a_failing_sshd_check_changes_nothing(self) -> None:
        (self.node.root / "etc/ssh/sshd_config_sftp").write_text("Include /var/lib/praho/sftp/allow-users.conf\n")
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        (self.node.root / "sshd-fail").touch()
        code, result = self.push(2)
        self.assertEqual((code, result["status"], result["reason"]), (0, "refused", "sshd_config_invalid"))
        self.assertEqual(self.node.include(), "AllowUsers examplecom@86.120.14.7/32\n")
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.14.7/32"])
        (self.node.root / "sshd-fail").unlink()
        # The refused transition is undone before the next one: the applied state is still generation 1.
        _, result = self.push(2)
        self.assertEqual(result["status"], "ok")

    def test_a_failing_nft_apply_is_uncertain_and_is_reconciled_next_time(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        (self.node.root / "nft-fail").touch()
        code, result = self.push(2)
        self.assertEqual((code, result), (75, None))
        (self.node.root / "nft-fail").unlink()
        _, result = self.request({"mode": "read", "schema": 1})
        self.assertEqual(result["applied_generation"], 1)
        self.assertEqual(result["live_union"], {"4": ["86.120.14.7/32"], "6": []})
        self.assertTrue(result["union_matches"])  # the loaded sets equal the applied users' grants

    def test_read_reports_sets_that_differ_from_the_applied_grants(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        (self.node.root / "nft.json").write_text(json.dumps({"table": True, "allowed4": ["86.120.15.0/24"], "allowed6": []}))
        _, result = self.request({"mode": "read", "schema": 1})
        self.assertFalse(result["union_matches"])


class SessionTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.a = self.node.owner("ab", 1001, "11")
        self.b = self.node.owner("abc", 1002, "12")
        self.node.daemon(500)
        self.node.process(500, 1, 0)  # the listener daemon
        self.node.process(501, 500, 0)  # A's connection: the root monitor
        self.node.process(502, 501, 1001)  # A's session
        self.node.process(511, 500, 0)  # B's connection
        self.node.process(512, 511, 1002)
        self.node.process(521, 500, 0)  # an unauthenticated connection
        self.node.process(522, 521, 105)  # its privilege-separated child
        self.node.process(600, 1, 1001, OTHER_CGROUP)  # A's PHP-FPM worker
        self.node.process(700, 1, 1001, "0::/system.slice/ssh.service")  # A on the admin sshd

    def test_a_shrink_ends_only_that_accounts_listener_sessions_and_unauthenticated_connections(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24")]}, {**self.b, "networks": [network("86.120.14.0/24")]})
        self.node.killed.clear()
        _, result = self.push(2, {**self.a, "networks": []}, {**self.b, "networks": [network("86.120.14.0/24")]})
        self.assertEqual((result["status"], result["cleanup"]), ("ok", "done"))
        self.assertEqual(sorted(self.node.killed), [501, 502, 521, 522])
        # The network another account still allows stays in the union.
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.14.0/24"])
        for survivor in (511, 512, 600, 700):
            self.assertTrue((self.node.root / "proc" / str(survivor)).exists())

    def test_drop_user_kills_only_inside_the_listener_and_needs_the_verified_uid(self) -> None:
        code, result = self.request({"mode": "drop-user", "schema": 1, "user": "ab", "uid": 1002})
        self.assertEqual(result["status"], "refused")
        code, result = self.request({"mode": "drop-user", "schema": 1, "user": "ab", "uid": 1001})
        self.assertEqual((code, result["status"]), (0, "ok"))
        self.assertEqual(sorted(self.node.killed), [501, 502, 521, 522])

    def test_an_interrupted_transition_is_undone_and_its_sessions_ended_before_the_next(self) -> None:
        self.push(1, {**self.a, "networks": []})
        # A transition to generation 2 was recorded and published, then the helper died before promotion.
        self.helper.write_atomic(self.helper.PENDING, json.dumps({"generation": 2, "cleanup_users": {"ab": [1001]}}))
        (self.node.root / "nft.json").write_text(json.dumps({"table": True, "allowed4": ["86.120.14.0/24"], "allowed6": []}))
        self.node.killed.clear()
        _, result = self.request({"mode": "read", "schema": 1})
        self.assertEqual(result["live_union"]["4"], ["86.120.14.0/24"])
        code, result = self.request({"mode": "check", "schema": 1})
        self.assertEqual(code, 0)
        self.assertIn(502, self.node.killed)
        self.assertEqual(self.node.sets()["allowed4"], [])
        self.assertFalse(self.helper.PENDING.exists())

    def test_an_interrupted_cleanup_is_resumed_by_a_retry(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24")]})
        with patch.object(self.helper, "cleanup"):
            self.push(2, {**self.a, "networks": []})
        self.assertEqual(json.loads(self.helper.APPLIED.read_text())["cleanup"], "pending")
        self.assertTrue((self.node.root / "proc/502").exists())
        _, result = self.push(2, {**self.a, "networks": []})
        self.assertEqual((result["status"], result["cleanup"]), ("ok", "done"))
        self.assertFalse((self.node.root / "proc/502").exists())


class AtomicWriteTests(HelperTestCase):
    def test_a_write_that_fails_or_is_interrupted_leaves_no_partial_file(self) -> None:
        target = self.node.root / "var/lib/praho/sftp/applied.json"
        for error in (OSError("disk full"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                with patch.object(self.helper.os, "replace", side_effect=error), self.assertRaises(type(error)):
                    self.helper.write_atomic(target, "{}")
                self.assertEqual([path.name for path in target.parent.iterdir() if path.name.startswith(".applied")], [])
                self.assertFalse(target.exists())


class BootUnderARunningListenerTests(HelperTestCase):
    """`boot` may run under a live listener (run by hand, or with systemd not answering); a restart of its unit restarts
    the listener too. It may not assume that no session exists (#787 gate review)."""

    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.a = self.node.owner("ab", 1001, "11")
        self.b = self.node.owner("abc", 1002, "12")
        self.node.daemon(500)
        self.node.process(500, 1, 0)
        self.node.process(501, 500, 0)  # A's connection
        self.node.process(502, 501, 1001)
        self.node.process(511, 500, 0)  # B's connection
        self.node.process(512, 511, 1002)
        self.helper.TABLE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.helper.TABLE_FILE.write_text("table inet praho_sftp {}\n")

    def at(self, when: int) -> Any:
        clock = type("Clock", (), {"time": staticmethod(lambda: when), "sleep": staticmethod(lambda _: None)})
        return patch.object(self.helper, "time", clock)

    def boot_at(self, when: int) -> int:
        with self.at(when):
            return self.helper.main(["praho-sftp-allow", "boot"])

    def alive(self, pid: int) -> bool:
        return (self.node.root / "proc" / str(pid)).exists()

    def applied(self) -> dict[str, Any]:
        return json.loads(self.helper.APPLIED.read_text())

    def held(self) -> bool:
        """Stopped by boot, with the drift recorded so that only a push starts it again."""
        drift = self.node.root / "var/lib/praho/sftp/drift"
        return not (self.node.root / "unit-active").exists() and drift.exists() and "boot" in drift.read_text()

    def granted(self, *, a_expiring: bool) -> None:
        a_networks = [network("86.120.14.7/32", NOW + 30), network("86.120.15.0/24")] if a_expiring else [network("86.120.15.0/24")]
        self.push(1, {**self.a, "networks": a_networks}, {**self.b, "networks": [network("86.120.16.0/24")]})
        with patch.object(self.helper, "cleanup"):  # B's revocation is applied, its cleanup interrupted
            self.push(2, {**self.a, "networks": a_networks}, {**self.b, "networks": []})
        self.assertEqual(self.applied()["cleanup"], "pending")
        self.assertTrue(self.alive(512))

    def test_a_pending_cleanup_survives_a_boot_with_the_listener_running_and_its_session_ends(self) -> None:
        self.node.policy(listener=True)
        self.granted(a_expiring=True)
        self.assertTrue((self.node.root / "unit-active").exists())
        self.assertEqual(self.boot_at(NOW + 60), 0)
        self.assertTrue(self.held(), "sshd may still serve the wider list it was started with")
        self.assertFalse(self.alive(512), "the revoked account's live session must end")
        self.assertFalse(self.alive(502), "the account whose network expired loses its sessions")
        applied = self.applied()
        self.assertEqual((applied["cleanup"], applied["cleanup_users"]), ("done", {"ab": [1001], "abc": [1002]}))
        self.assertEqual([n["cidr"] for n in applied["accounts"]["ab"]["networks"]], ["86.120.15.0/24"])
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.15.0/24"])
        self.assertEqual(self.node.include(), "AllowUsers ab@86.120.15.0/24\n")
        # Platform's next push starts it again.
        with self.at(NOW + 60):
            _, result = self.push(3, {**self.a, "networks": [network("86.120.15.0/24")]}, {**self.b, "networks": []})
        self.assertEqual(result["listener"], "active")

    def test_a_pending_transition_under_a_running_listener_is_undone_with_its_sessions_ended(self) -> None:
        self.node.policy(listener=True)
        self.push(1, {**self.a, "networks": []}, {**self.b, "networks": [network("86.120.16.0/24")]})
        self.assertTrue((self.node.root / "unit-active").exists())
        # A transition granting A was published, then the helper died before promotion.
        self.helper.write_atomic(self.helper.PENDING, json.dumps({"generation": 2, "cleanup_users": {"ab": [1001]}}))
        self.node.killed.clear()
        self.assertEqual(self.boot_at(NOW), 0)
        self.assertTrue(self.held())
        self.assertFalse(self.alive(502))
        self.assertFalse(self.helper.PENDING.exists())
        self.assertEqual(self.applied()["cleanup"], "done")
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.16.0/24"])

    def test_a_boot_that_takes_nothing_away_leaves_a_running_listener_alone(self) -> None:
        self.node.policy(listener=True)
        self.push(1, {**self.a, "networks": [network("86.120.15.0/24")]})
        self.node.nft_state(allowed4=[], allowed6=[])  # what the table load leaves
        self.assertEqual(self.boot_at(NOW), 0)
        self.assertTrue((self.node.root / "unit-active").exists())
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.15.0/24"])
        self.assertTrue(self.alive(502))

    def test_a_failed_cleanup_under_a_running_listener_stays_owed_and_never_republishes_an_expired_network(self) -> None:
        self.node.policy(listener=True)
        self.push(
            1,
            {**self.a, "networks": [network("86.120.14.7/32", NOW + 30), network("86.120.15.0/24")]},
            {**self.b, "networks": [network("86.120.16.0/24")]},
        )
        self.assertTrue((self.node.root / "unit-active").exists())
        self.helper.write_atomic(self.helper.PENDING, json.dumps({"generation": 2, "cleanup_users": {"abc": [1002]}}))
        with patch("os.kill"):  # nothing dies, so every cleanup fails
            for retry in ("boot", "check", "push"):
                with self.subTest(retry=retry), self.at(NOW + 60):
                    if retry == "boot":
                        self.assertEqual(self.helper.main(["praho-sftp-allow", "boot"]), 1)
                        self.assertTrue(self.held())
                    elif retry == "check":
                        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
                    else:
                        code, _ = self.push(3, {**self.a, "networks": [network("86.120.15.0/24")]}, {**self.b, "networks": []})
                        self.assertEqual(code, 75)
                    self.assertNotIn("86.120.14.7/32", self.node.sets()["allowed4"])
                    self.assertNotIn("86.120.14.7/32", self.node.include())
                    applied = self.applied()
                    self.assertEqual((applied["cleanup"], applied["cleanup_users"]), ("pending", {"ab": [1001], "abc": [1002]}))

    def test_an_unanswered_listener_query_counts_as_running_and_the_sets_are_restored(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW + 30), network("86.120.15.0/24")]})
        self.node.nft_state(allowed4=[], allowed6=[])
        timeout = subprocess.TimeoutExpired(["systemctl"], 30)
        with patch.object(self.helper, "listener_stopped", side_effect=timeout):
            self.assertEqual(self.boot_at(NOW + 60), 1)  # the stop is not confirmed
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.15.0/24"])
        self.assertEqual(self.applied()["cleanup_users"], {"ab": [1001]})

    def test_a_network_expiring_during_boot_is_recorded_as_it_was_published(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW + 30), network("86.120.15.0/24")]})
        clock = [NOW + 29]
        publish = self.helper.apply_live

        def expiring_meanwhile(*args: Any, **kwargs: Any) -> str:
            clock[0] = NOW + 31
            return publish(*args, **kwargs)

        later = type("Clock", (), {"time": staticmethod(lambda: clock[0]), "sleep": staticmethod(lambda _: None)})
        with patch.object(self.helper, "time", later), patch.object(self.helper, "apply_live", expiring_meanwhile):
            self.assertEqual(self.helper.main(["praho-sftp-allow", "boot"]), 0)
        applied = self.applied()
        recorded = sorted(n["cidr"] for n in applied["accounts"]["ab"]["networks"])
        self.assertEqual(recorded, ["86.120.14.7/32", "86.120.15.0/24"])  # left for the next check's transition
        self.assertEqual(self.node.sets()["allowed4"], recorded)
        self.assertEqual(self.node.include(), self.helper.include_text(applied["accounts"]))

    def test_a_boot_with_the_listener_stopped_finishes_a_pending_cleanup_and_the_expired_users(self) -> None:
        self.granted(a_expiring=True)  # the policy keeps the listener off
        self.assertFalse((self.node.root / "unit-active").exists())
        self.node.killed.clear()
        self.assertEqual(self.boot_at(NOW + 60), 0)
        self.assertFalse((self.node.root / "var/lib/praho/sftp/drift").exists())  # nothing to stop
        self.assertEqual(sorted(self.node.killed), [501, 502, 511, 512])  # orphans left in the listener's cgroup
        applied = self.applied()
        self.assertEqual((applied["cleanup"], applied["cleanup_users"]), ("done", {"ab": [1001], "abc": [1002]}))
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.15.0/24"])

    def test_a_cleanup_a_boot_cannot_finish_stays_recorded(self) -> None:
        self.granted(a_expiring=True)
        with patch("os.kill"):  # nothing dies
            self.assertEqual(self.boot_at(NOW + 60), 1)
        applied = self.applied()
        self.assertEqual((applied["cleanup"], applied["cleanup_users"]), ("pending", {"ab": [1001], "abc": [1002]}))
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.15.0/24"])  # the table is loaded all the same


class ListenerAndCheckTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.a = self.node.owner("examplecom", 1001, "11")

    def test_a_disabled_listener_is_never_started(self) -> None:
        _, result = self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.assertEqual(result["listener"], "disabled")
        self.assertFalse([call for call in self.node.calls() if call.startswith(("start", "reload"))])

    def test_a_clean_apply_starts_a_drift_stopped_listener(self) -> None:
        self.node.policy(listener=True)
        (self.node.root / "var/lib/praho/sftp").mkdir(parents=True, exist_ok=True)
        (self.node.root / "var/lib/praho/sftp/drift").write_text("table_missing\n")
        _, result = self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.assertEqual(result["listener"], "active")
        self.assertIn("start sshd-sftp.service", self.node.calls())
        self.assertFalse((self.node.root / "var/lib/praho/sftp/drift").exists())

    def test_check_stops_the_listener_on_each_kind_of_drift(self) -> None:
        self.node.policy(listener=True)
        for generation, drift in enumerate(("table", "set", "include", "bare_line", "home"), start=1):
            with self.subTest(drift=drift):
                self.node.table()
                self.push(generation, {**self.a, "networks": [network(f"86.120.{generation}.7/32")]})
                self.assertTrue((self.node.root / "unit-active").exists())
                include = self.node.root / "var/lib/praho/sftp/allow-users.conf"
                if drift == "table":
                    (self.node.root / "nft.json").write_text(json.dumps({"table": False, "allowed4": [], "allowed6": []}))
                elif drift == "set":
                    (self.node.root / "nft.json").write_text(json.dumps({"table": True, "allowed4": ["86.0.0.0/8"], "allowed6": []}))
                elif drift == "include":
                    include.unlink()
                elif drift == "bare_line":
                    include.write_text("AllowUsers examplecom\n")
                else:
                    (self.node.root / "home/examplecom").chmod(0o755)
                self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
                self.assertFalse((self.node.root / "unit-active").exists())
                (self.node.root / "home/examplecom").chmod(0o750)

    def test_the_listener_pre_step_refuses_a_missing_or_non_canonical_include(self) -> None:
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--include"]), 1)
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--include"]), 0)
        include = self.node.root / "var/lib/praho/sftp/allow-users.conf"
        for text in ("AllowUsers examplecom\n", "AllowUsers examplecom@86.120.14.7/32 other@86.120.14.8/32\n", "Match all\n"):
            with self.subTest(text=text):
                include.write_text(text)
                self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--include"]), 1)

    def test_check_revokes_an_expired_network_or_a_changed_owner_without_platform(self) -> None:
        b = self.node.owner("shopro", 1002, "12")
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW + 30)]}, {**b, "networks": [network("86.120.15.0/24")]})
        self.node.reassign("shopro", 3002)
        with patch.object(self.helper, "time", type("Clock", (), {"time": staticmethod(lambda: NOW + 60), "sleep": staticmethod(lambda _: None)})):
            self.helper.main(["praho-sftp-allow", "check"])
        self.assertEqual(self.node.include(), "")
        self.assertEqual(self.node.sets()["allowed4"], [])

    def test_boot_drops_expired_networks_before_loading(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW + 30), network("86.120.15.0/24")]})
        (self.node.root / "nft.json").write_text(json.dumps({"table": False, "allowed4": [], "allowed6": []}))
        table = self.node.root / "usr/local/lib/praho/sftp"
        table.mkdir(parents=True)
        (table / "table.nft").write_text("table inet praho_sftp {}\n")
        with patch.object(self.helper, "time", type("Clock", (), {"time": staticmethod(lambda: NOW + 60), "sleep": staticmethod(lambda _: None)})):
            self.assertEqual(self.helper.main(["praho-sftp-allow", "boot"]), 0)
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.15.0/24"])
        self.assertEqual(self.node.include(), "AllowUsers examplecom@86.120.15.0/24\n")


class HarnessConfinementTests(HelperTestCase):
    def test_every_path_and_command_is_inside_the_fake_node_and_root_ignores_relocation(self) -> None:
        for name in ("STATE", "INCLUDE", "APPLIED", "PENDING", "DRIFT", "POLICY", "TABLE_FILE", "HOME", "PROC", "LOCK"):
            with self.subTest(name=name):
                self.assertTrue(getattr(self.helper, name).is_relative_to(self.node.root))
        self.assertEqual(Path(self.helper.command("nft")).parent, self.node.bin)
        spec = importlib.util.spec_from_file_location("praho_sftp_allow_as_root", HELPER)
        assert spec is not None and spec.loader is not None
        as_root = importlib.util.module_from_spec(spec)
        with patch("os.geteuid", return_value=0):
            spec.loader.exec_module(as_root)
        self.assertEqual(as_root.STATE, Path("/var/lib/praho/sftp"))
        self.assertEqual(as_root.command("nft"), "/usr/sbin/nft")


class TableContractTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()

    def test_the_planned_table_as_nft_lists_it_is_the_contract(self) -> None:
        self.assertEqual(self.helper.table_projection(PROBE_TABLE["nftables"]), self.helper.TABLE_CONTRACT)
        self.assertIsNone(self.helper.table_refusal())

    def test_nft_1_1_listing_the_chain_before_the_sets_is_the_same_table(self) -> None:
        entries = PROBE_TABLE["nftables"]
        reordered = [entries[0], entries[1], entries[4], entries[2], entries[3], *entries[5:]]
        self.assertEqual(self.helper.table_projection(reordered), self.helper.TABLE_CONTRACT)

    def test_each_essential_field_of_the_table_is_checked(self) -> None:
        def mutated(change: Any) -> dict[str, Any]:
            listing = json.loads(json.dumps(PROBE_TABLE))
            change(listing["nftables"])
            return listing

        def rule(entries: list[Any], index: int) -> list[Any]:
            return entries[5 + index]["rule"]["expr"]

        for label, change in (
            ("port", lambda e: rule(e, 2)[0]["match"].update(right=22)),
            ("verdict", lambda e: rule(e, 2).__setitem__(1, {"accept": None})),
            ("set reference", lambda e: rule(e, 0)[1]["match"].update(right="@allowed6")),
            ("source field", lambda e: rule(e, 1)[1]["match"]["left"]["payload"].update(field="daddr")),
            ("priority", lambda e: e[4]["chain"].update(prio=10)),
            ("hook", lambda e: e[4]["chain"].update(hook="forward")),
            ("policy", lambda e: e[4]["chain"].update(policy="drop")),
            ("set type", lambda e: e[2]["set"].update(type="ipv6_addr")),
            ("set flags", lambda e: e[3]["set"].update(flags=["interval", "timeout"])),
            ("extra rule", lambda e: e.append(e[7])),
            ("rule order", lambda e: e.__setitem__(slice(5, 8), [e[7], e[5], e[6]])),
            ("extra chain", lambda e: e.append({"chain": {**e[4]["chain"], "name": "other"}})),
        ):
            with self.subTest(change=label):
                self.node.nft_state(listing=mutated(change))
                self.assertEqual(self.helper.table_refusal(), "table_shape")

    def test_a_merged_range_is_read_back_and_an_unknown_element_is_uncertain(self) -> None:
        self.node.nft_state(raw_allowed4=[{"range": ["86.120.14.7", "86.120.14.8"]}])
        self.assertEqual(self.helper.live_union()[4], ["86.120.14.7/32", "86.120.14.8/32"])
        self.node.nft_state(raw_allowed4=[{"elem": {"val": "86.120.14.7", "timeout": 30}}])
        with self.assertRaises(self.helper.UncertainError):
            self.helper.live_union()
        code, result = self.request({"mode": "read", "schema": 1})
        self.assertEqual((code, result), (75, None))


class IdentityAndRetryTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.a = self.node.owner("ab", 1001, "11")
        self.node.daemon(500)
        self.node.process(500, 1, 0)
        self.node.process(501, 500, 0)
        self.node.process(502, 501, 1001)  # a session of the old ab

    def test_a_recreated_account_with_unchanged_grants_ends_the_old_identitys_sessions(self) -> None:
        grants = [network("86.120.14.0/24")]
        self.push(1, {**self.a, "networks": grants})
        self.node.reassign("ab", 1501)
        self.node.killed.clear()
        _, result = self.push(2, {**self.a, "uid": 1501, "networks": grants})
        self.assertEqual((result["status"], result["cleanup"]), ("ok", "done"))
        self.assertIn(502, self.node.killed)
        self.assertEqual(json.loads(self.helper.APPLIED.read_text())["cleanup_users"], {"ab": [1001, 1501]})

    def test_a_recreated_account_with_fewer_grants_keeps_both_uids_for_cleanup(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24"), network("86.120.15.0/24")]})
        self.node.reassign("ab", 1501)
        with patch.object(self.helper, "cleanup"):
            self.push(2, {**self.a, "uid": 1501, "networks": [network("86.120.14.0/24")]})
        state = json.loads(self.helper.APPLIED.read_text())
        self.assertEqual((state["cleanup"], state["cleanup_users"]), ("pending", {"ab": [1001, 1501]}))
        self.node.killed.clear()
        self.request({"mode": "check", "schema": 1})
        self.assertIn(502, self.node.killed)

    def test_an_identical_retry_returns_the_original_omissions(self) -> None:
        payload = {**self.a, "networks": [network("10.0.0.0/24")]}
        _, first = self.push(1, payload)
        _, retry = self.push(1, payload)
        self.assertEqual(first["omitted"], [{"user": "ab", "reason": "network_private"}])
        self.assertEqual(retry["omitted"], first["omitted"])

    def test_an_orphaned_listener_session_is_still_a_session(self) -> None:
        self.node.process(530, 1, 1001)  # its monitor died; the session was reparented, still in the cgroup
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24")]})
        self.node.killed.clear()
        _, result = self.push(2, {**self.a, "networks": []})
        self.assertEqual(result["cleanup"], "done")
        self.assertIn(530, self.node.killed)

    def systemd(self, cgroup: str) -> None:
        """PID 1's own cgroup: systemd keeps itself in <root>/init.scope."""
        init = self.node.root / "proc/1"
        init.mkdir(exist_ok=True)
        (init / "status").write_text("Name:\tsystemd\nPPid:\t0\nUid:\t0\t0\t0\t0\n")
        (init / "cgroup").write_text(cgroup + "\n")

    def test_a_listener_below_a_shared_container_cgroup_is_still_the_listener(self) -> None:
        for driver_root in ("/docker/0123abcd", "/system.slice/docker-0123abcd.scope"):
            with self.subTest(root=driver_root):
                self.systemd(f"0::{driver_root}/init.scope")
                self.assertEqual(self.helper.listener_cgroup(), f"0::{driver_root}/system.slice/sshd-sftp.service")
        self.systemd("0::/system.slice/docker-0123abcd.scope/init.scope")
        nested = "0::/system.slice/docker-0123abcd.scope/system.slice/sshd-sftp.service"
        for other in (
            "0::/system.slice/sshd-sftp.service",  # the host's own
            "0::/system.slice/docker-9999ffff.scope/system.slice/sshd-sftp.service",  # another container's
            "0::/system.slice/docker-0123abcd.scope/system.slice/ssh.service",
        ):
            with self.subTest(other=other):
                self.assertFalse(self.helper.in_listener(other))
        for pid in (500, 501, 502):
            (self.node.root / "proc" / str(pid) / "cgroup").write_text(nested + "\n")
        self.node.process(600, 1, 0, "0::/system.slice/docker-9999ffff.scope/system.slice/sshd-sftp.service")
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24")]})
        _, result = self.push(2, {**self.a, "networks": []})
        self.assertEqual(result["cleanup"], "done")
        self.assertIn(502, self.node.killed)
        self.assertNotIn(600, self.node.killed)

    def test_an_orphaned_session_below_a_shared_container_cgroup_is_still_ended(self) -> None:
        self.systemd("0::/system.slice/docker-0123abcd.scope/init.scope")
        nested = "0::/system.slice/docker-0123abcd.scope/system.slice/sshd-sftp.service"
        (self.node.root / "mainpid").write_text("0\n")  # the daemon is gone; its session is not
        for pid in (500, 501):
            for name in ("status", "cgroup"):
                (self.node.root / "proc" / str(pid) / name).unlink()
            (self.node.root / "proc" / str(pid)).rmdir()
        (self.node.root / "proc/502/cgroup").write_text(nested + "\n")
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24")]})
        self.push(2, {**self.a, "networks": []})
        self.assertIn(502, self.node.killed)

    def test_on_a_host_the_listener_cgroup_is_the_exact_unit_path(self) -> None:
        for init in ("0::/init.scope", "0::/"):
            with self.subTest(init=init):
                self.systemd(init)
                self.assertEqual(self.helper.listener_cgroup(), "0::/system.slice/sshd-sftp.service")

    def test_an_unknown_or_foreign_main_pid_keeps_cleanup_pending(self) -> None:
        self.node.process(600, 1, 1001, OTHER_CGROUP)
        self.push(1, {**self.a, "networks": [network("86.120.14.0/24")]})
        (self.node.root / "show-fail").touch()
        for fault in ("unknown", "foreign"):
            with self.subTest(fault=fault):
                code, _ = self.push(2, {**self.a, "networks": []})
                self.assertEqual(code, 75)
                self.assertEqual(json.loads(self.helper.APPLIED.read_text())["cleanup"], "pending")
                self.assertTrue((self.node.root / "proc/502").exists())
                (self.node.root / "show-fail").unlink(missing_ok=True)
                self.node.daemon(600)  # a pid outside the listener's cgroup
        self.node.daemon(500)
        _, result = self.push(2, {**self.a, "networks": []})
        self.assertEqual((result["status"], result["cleanup"]), ("ok", "done"))
        self.assertFalse((self.node.root / "proc/502").exists())


class FailClosedListenerTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.node.policy(listener=True)
        self.a = self.node.owner("examplecom", 1001, "11")

    def later(self) -> Any:
        return patch.object(
            self.helper,
            "time",
            type("Clock", (), {"time": staticmethod(lambda: NOW + 60), "sleep": staticmethod(lambda _: None)}),
        )

    def test_the_listener_pre_step_runs_while_apply_holds_the_lock(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.push(2, {**self.a, "networks": [network("86.120.14.8/32")]})
        self.assertEqual(self.node.pre_steps, [0, 0])
        self.assertEqual([call.split()[0] for call in self.node.calls() if call.startswith(("start", "reload"))], ["start", "reload"])

    def test_a_revoke_that_cannot_be_applied_stops_the_listener_and_keeps_it_stopped(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW + 30)]})
        self.assertTrue((self.node.root / "unit-active").exists())
        self.node.nft_state(table=False)
        with self.later():
            self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertTrue(self.helper.DRIFT.exists())
        # Someone starts it by hand; the pending transition still cannot be recovered, and the next check stops it.
        (self.node.root / "unit-active").touch()
        self.assertTrue(self.helper.PENDING.exists())
        with self.later():
            self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertEqual(self.helper.include_check(), 1)

    def test_a_listener_that_will_not_stop_is_uncertain(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.node.nft_state(table=False)
        (self.node.root / "stop-fail").touch()
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 75)

    def test_a_policy_file_that_cannot_be_read_still_stops_on_drift(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.helper.POLICY.write_text("{")
        self.node.nft_state(table=False)
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())

    def test_only_a_root_owned_service_home_may_be_traversable_by_others(self) -> None:
        import os  # noqa: PLC0415
        from types import SimpleNamespace  # noqa: PLC0415
        from unittest.mock import patch  # noqa: PLC0415

        def home(name: str, uid: int, mode: int) -> SimpleNamespace:
            status = os.stat_result((0o040000 | mode, 0, 0, 2, uid, 0, 0, 0, 0, 0))
            return SimpleNamespace(name=name, is_symlink=lambda: False, lstat=lambda: status)

        cases = [
            (home("praho-crowdsec", 0, 0o711), None),
            (home("praho-crowdsec", 0, 0o755), "home_mode:praho-crowdsec"),
            (home("praho-crowdsec", 0, 0o713), "home_mode:praho-crowdsec"),
            (home("examplecom", 1001, 0o711), "home_mode:examplecom"),
            (home("praho-webmin-tunnel", 999, 0o750), None),
        ]
        real = self.helper.HOME
        for entry, expected in cases:
            with self.subTest(entry=entry.name, expected=expected), patch.object(
                self.helper, "HOME", SimpleNamespace(lstat=real.lstat, iterdir=lambda entry=entry: [entry])
            ):
                self.assertEqual(self.helper.home_refusal({}), expected)

    def test_a_listable_home_root_holds_the_listener_though_every_home_is_closed(self) -> None:
        # Every home stays 0750, but a 0755 /home lets each customer chrooted there list every tenant's home name.
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.assertTrue((self.node.root / "unit-active").exists())
        self.helper.HOME.chmod(0o755)
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertIn("home_root", self.helper.DRIFT.read_text())
        _, result = self.push(2, {**self.a, "networks": [network("86.120.14.8/32")]})
        self.assertEqual((result["status"], result["listener"]), ("ok", "drift"))
        self.assertFalse((self.node.root / "unit-active").exists())
        self.helper.HOME.chmod(0o711)
        _, result = self.push(3, {**self.a, "networks": [network("86.120.14.8/32")]})
        self.assertEqual(result["listener"], "active")

    def test_home_itself_must_be_a_root_directory_and_never_a_link(self) -> None:
        home = self.helper.HOME
        self.assertIsNone(self.helper.home_refusal({}))
        for mode in (0o751, 0o755, 0o1711, 0o733):
            with self.subTest(mode=oct(mode)):
                home.chmod(mode)
                self.assertEqual(self.helper.home_refusal({}), "home_root")
        home.chmod(0o711)
        for owner in ("geteuid", "getegid"):
            with self.subTest(owner=owner), patch.object(self.helper.os, owner, return_value=4242):
                self.assertEqual(self.helper.home_refusal({}), "home_root")
        moved = home.with_name("home-real")
        home.rename(moved)
        self.assertEqual(self.helper.home_refusal({}), "home_root")  # missing
        home.symlink_to(moved, target_is_directory=True)
        self.assertEqual(self.helper.home_refusal({}), "home_root")  # a link, even to a 0711 directory
        home.unlink()
        moved.rename(home)
        self.assertIsNone(self.helper.home_refusal({}))

    def test_a_push_after_home_drift_publishes_the_list_but_keeps_the_listener_stopped(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        (self.node.root / "home/examplecom").chmod(0o755)
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        _, result = self.push(2, {**self.a, "networks": [network("86.120.14.8/32")]})
        self.assertEqual((result["status"], result["listener"]), ("ok", "drift"))
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.14.8/32"])
        self.assertIn("home_mode:examplecom", self.helper.DRIFT.read_text())
        (self.node.root / "home/examplecom").chmod(0o750)
        _, result = self.push(3, {**self.a, "networks": [network("86.120.14.8/32")]})
        self.assertEqual(result["listener"], "active")

    def test_a_home_owned_by_someone_else_holds_the_listener(self) -> None:
        self.node.home_owners["examplecom"] = 1009
        _, result = self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.assertEqual(result["listener"], "drift")
        self.assertIn("home_owner:examplecom", self.helper.DRIFT.read_text())

    def test_a_drift_record_that_cannot_be_written_still_stops_the_listener(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.helper.DRIFT.mkdir()  # the marker cannot be replaced: a full or read-only state filesystem
        self.node.nft_state(table=False)
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 75)
        self.assertFalse((self.node.root / "unit-active").exists())

    def test_an_unreachable_systemd_is_not_a_confirmed_stop(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.node.nft_state(table=False)
        (self.node.root / "bus-fail").touch()
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 75)
        code, result = self.request({"mode": "check", "schema": 1})
        self.assertEqual((code, result), (75, None))

    def test_an_unreadable_or_malformed_policy_stops_a_listener_running_an_old_include(self) -> None:
        b = self.node.owner("shopro", 1002, "12")
        for text in ("{", "[]", '{"listener": "yes", "allow_private": false}'):
            with self.subTest(policy=text):
                self.helper.APPLIED.unlink(missing_ok=True)
                self.node.policy(listener=True)
                self.node.table()
                self.push(
                    1,
                    {**self.a, "networks": [network("86.120.14.0/24", NOW + 30)]},
                    {**b, "networks": [network("86.120.14.0/24")]},
                )
                self.assertTrue((self.node.root / "unit-active").exists())
                self.helper.POLICY.write_text(text)
                with self.later():
                    self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
                self.assertFalse((self.node.root / "unit-active").exists())
                self.assertIn("check_failed:policy_", self.helper.DRIFT.read_text())
                self.helper.DRIFT.unlink()

    def test_a_listener_running_while_the_policy_disables_it_is_stopped(self) -> None:
        self.node.policy(listener=False)
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        (self.node.root / "unit-active").touch()
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertIn("listener_not_enabled", self.helper.DRIFT.read_text())

    def test_a_hung_systemctl_still_records_the_drift_so_no_restart_passes(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.node.nft_state(table=False)
        run = self.helper.run

        def hung(argv: list[str], **kwargs: Any) -> Any:
            if argv[1:2] in (["stop"], ["show"]):
                raise subprocess.TimeoutExpired(argv, 30)
            return run(argv, **kwargs)

        with patch.object(self.helper, "run", hung):
            self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 75)
        self.assertTrue(self.helper.DRIFT.exists())
        self.assertEqual(self.helper.include_check(), 1)

    def test_a_deeply_nested_policy_is_uncertain_not_a_crash(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.helper.POLICY.write_text("[" * 100_000 + "]" * 100_000)
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertEqual(self.push(2)[0], 75)

    def test_the_minute_check_never_restarts_a_listener_drift_stopped(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32", NOW + 30), network("86.120.15.0/24")]})
        include = self.node.root / "var/lib/praho/sftp/allow-users.conf"
        include.write_text("AllowUsers examplecom\n")
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 1)
        self.assertFalse((self.node.root / "unit-active").exists())
        # A network expires: the check rewrites the include locally, but the listener stays down for Platform.
        with self.later():
            self.helper.main(["praho-sftp-allow", "check"])
        self.assertEqual(self.node.include(), "AllowUsers examplecom@86.120.15.0/24\n")
        self.assertFalse((self.node.root / "unit-active").exists())
        self.assertTrue(self.helper.DRIFT.exists())
        _, result = self.push(2, {**self.a, "networks": [network("86.120.15.0/24")]})
        self.assertEqual(result["listener"], "active")

    def test_the_table_check_names_an_altered_table(self) -> None:
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--table"]), 0)
        listing = json.loads(json.dumps(PROBE_TABLE))
        listing["nftables"][7]["rule"]["expr"][1] = {"accept": None}
        self.node.nft_state(listing=listing)
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--table"]), 1)

    def test_an_unanswered_status_query_during_a_local_revoke_is_uncertain(self) -> None:
        b = self.node.owner("shopro", 1002, "12")
        self.push(
            1, {**self.a, "networks": [network("86.120.14.0/24", NOW + 30)]}, {**b, "networks": [network("86.120.14.0/24")]}
        )
        (self.node.root / "bus-fail").touch()
        with self.later():
            self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 75)
        self.assertTrue(self.helper.PENDING.exists())  # not promoted: the next check retries the reload

    def test_the_table_check_also_requires_the_applied_members(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--table"]), 0)
        self.node.nft_state(allowed4=[])
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--table"]), 1)
        self.node.nft_state(allowed4=["86.120.14.7/32", "198.51.100.0/24"])
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check", "--table"]), 1)

    def test_boot_loads_the_table_even_when_the_listener_configuration_is_broken(self) -> None:
        self.push(1, {**self.a, "networks": [network("86.120.14.7/32")]})
        self.helper.SSHD_CONFIG.write_text("Include /var/lib/praho/sftp/allow-users.conf\n")
        (self.node.root / "sshd-fail").touch()
        self.node.nft_state(table=False, allowed4=[])
        self.helper.TABLE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.helper.TABLE_FILE.write_text("table inet praho_sftp {}\n")
        self.assertEqual(self.helper.main(["praho-sftp-allow", "boot"]), 0)
        self.assertEqual(self.node.sets()["allowed4"], ["86.120.14.7/32"])


class EarlierStateTests(HelperTestCase):
    def test_cleanup_records_with_one_uid_per_user_are_still_read(self) -> None:
        self.node.table()
        a = self.node.owner("ab", 1001, "11")
        self.push(1, {**a, "networks": [network("86.120.14.0/24")]})
        state = json.loads(self.helper.APPLIED.read_text())
        self.helper.write_atomic(self.helper.APPLIED, json.dumps({**state, "cleanup": "pending", "cleanup_users": {"ab": 1001}}))
        self.helper.write_atomic(self.helper.PENDING, json.dumps({"generation": 2, "cleanup_users": {"ab": 1001}}))
        self.node.process(502, 1, 1001)  # an orphaned session of ab
        self.assertEqual(self.helper.main(["praho-sftp-allow", "check"]), 0)
        self.assertIn(502, self.node.killed)
        self.assertEqual(json.loads(self.helper.APPLIED.read_text())["cleanup"], "done")
