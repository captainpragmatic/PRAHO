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
    for member in state[args[5]]:
        address, length = member.split("/")
        elems.append({"prefix": {"addr": address, "len": int(length)}})
    print(json.dumps({"nftables": [{"set": {"name": args[5], "elem": elems}}]}))
elif args[:5] == ["-j", "-t", "list", "table", "inet"]:
    if not state["table"]:
        sys.exit(1)
    rules = [{"rule": {}}] * state.get("rules", 3)
    print(json.dumps({"nftables": [
        {"table": {"name": "praho_sftp"}},
        {"set": {"name": "allowed4"}}, {"set": {"name": "allowed6"}},
        {"chain": {"name": "input", "hook": "input"}}, *rules]}))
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
if sys.argv[1] == "is-active":
    sys.exit(0 if os.path.exists(state) else 3)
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
        self.users: dict[str, pwd.struct_passwd] = {}
        self.killed: list[int] = []
        self.policy(listener=False)

    def policy(self, *, listener: bool, allow_private: bool = False) -> None:
        (self.root / "etc/praho-sftp/policy.json").write_text(
            json.dumps({"listener": listener, "allow_private": allow_private})
        )

    def table(self) -> None:
        (self.root / "nft.json").write_text(json.dumps({"table": True, "allowed4": [], "allowed6": []}))

    def owner(self, user: str, uid: int, domain_id: str, **fields: str) -> dict[str, Any]:
        home = f"/home/{user}"
        values = {"id": domain_id, "user": user, "home": home, "unix": "1", **fields}
        (self.root / "etc/webmin/virtual-server/domains" / domain_id).write_text(
            "".join(f"{key}={value}\n" for key, value in values.items())
        )
        (self.root / "home" / user).mkdir(mode=0o750, exist_ok=True)
        self.users[user] = pwd.struct_passwd((user, "x", uid, uid, "Hosting account", home, "/bin/false"))
        return {"domain_id": domain_id, "user": user, "uid": uid, "home": home}

    def reassign(self, user: str, uid: int) -> None:
        """The same username, now another Unix account."""
        self.users[user] = pwd.struct_passwd((user, "x", uid, uid, "Hosting account", f"/home/{user}", "/bin/false"))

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
        # The fakes inherit FAKE_ROOT through the helper's own argv; its clean environment drops it.
        def run(argv: list[str], *, stdin: str = "", timeout: int = 30) -> Any:
            return subprocess.run(  # noqa: S603 -- test fakes only
                argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False,
                env={"FAKE_ROOT": str(self.node.root), "PATH": os.environ.get("PATH", "")},
            )

        for target, replacement in (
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


class SessionTests(HelperTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.node.table()
        self.a = self.node.owner("ab", 1001, "11")
        self.b = self.node.owner("abc", 1002, "12")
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
        self.helper.write_atomic(self.helper.PENDING, json.dumps({"generation": 2, "cleanup_users": {"ab": 1001}}))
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
