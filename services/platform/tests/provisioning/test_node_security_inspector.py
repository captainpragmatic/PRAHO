"""The node inspector emits technical observations without leaking native passwords."""

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch

from django.test import SimpleTestCase
from jinja2 import Environment, StrictUndefined

from apps.common.types import Err, Ok
from apps.infrastructure.ansible_service import AnsibleService
from apps.provisioning.virtualmin_security_policy import SSH_CONFIG_DIGESTS
from tests.provisioning.test_node_security_policy import OPERATOR_FINGERPRINT, OPERATOR_KEY, ssh_policy_services


class InspectorTests(TestCase):
    def setUp(self):
        path = (
            Path(__file__).resolve().parents[2]
            / "infrastructure/ansible/playbooks/files/praho-node-security-inspect.py"
        )
        spec = importlib.util.spec_from_file_location("node_inspector", path)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_network_inspection_retains_forward_nat_all_addresses_and_hooks_without_live_counters(self):
        backend = ["nf_tables"]
        links = [
            {"ifindex": 2, "ifname": "eth0", "flags": ["UP"], "link_type": "ether", "linkinfo": {"info_kind": "veth"}}
        ]
        addresses = [
            {
                "ifname": "eth0",
                "addr_info": [
                    {"family": "inet", "local": "192.0.2.2", "prefixlen": 24, "valid_life_time": 60},
                    {"family": "inet", "local": "198.51.100.9", "prefixlen": 32},
                ],
            }
        ]
        routes = [{"dst": "default", "dev": "eth0", "expires": 60}]
        native = {
            "nftables": [
                {
                    "chain": {
                        "family": "inet",
                        "table": "foreign",
                        "name": "route",
                        "hook": "prerouting",
                        "prio": -100,
                        "type": "nat",
                        "handle": 1,
                    }
                },
                {
                    "rule": {
                        "family": "inet",
                        "table": "foreign",
                        "chain": "route",
                        "handle": 2,
                        "expr": [
                            {"counter": {"packets": 1, "bytes": 200}},
                            {"dnat": {"addr": "10.177.0.2", "port": 8080}},
                        ],
                    }
                },
            ]
        }

        def command(argv):
            if argv[-1] == "--version":
                return "iptables-save v1.8.9 (" + backend[0] + ")"
            if argv[0] == "ip":
                value = links if "link" in argv else addresses if "address" in argv else routes
                return json.dumps(value)
            return "*nat\n:PREROUTING ACCEPT [5:600]\n-A PREROUTING -p tcp --dport 2525 -j DNAT --to-destination 10.177.0.2:8080\nCOMMIT"

        with (
            patch.object(self.module.shutil, "which", return_value="/sbin/present"),
            patch.object(self.module, "command", side_effect=command) as reads,
            patch.object(
                self.module, "forwarding_flags", return_value={"ipv4": 1, "ipv6": {"all": 1, "default": 0, "eth0": 1}}
            ),
        ):
            first = self.module.inspect_network(native)
            native["nftables"][1]["rule"]["expr"][0]["counter"]["packets"] = 999
            routes[0]["expires"] = 5
            addresses[0]["addr_info"][0]["valid_life_time"] = 5
            second = self.module.inspect_network(native)
            # A legacy alternatives selection does not represent native nft NAT.
            backend[0] = "legacy"
            native["nftables"][0]["chain"].update(family="ip", table="nat", name="PREROUTING")
            native["nftables"][1]["rule"].update(family="ip", table="nat", chain="PREROUTING")
            mixed = self.module.inspect_network(native)
        self.assertEqual(first, second)
        self.assertIn("PRAHO_NETWORK_COMPLETE", first)
        self.assertTrue(any("198.51.100.9/32" in row for row in first))
        self.assertTrue(any("2525" in row and "DNAT" in row for row in first))
        self.assertTrue(any('"hook":"prerouting"' in row for row in first))
        self.assertTrue(any('"counter":null' in row for row in first))
        self.assertTrue(any('"dnat"' in row for row in mixed if row.startswith("PRAHO_NETWORK_NATIVE")))
        self.assertTrue(
            all(call.args[0][0] in {"ip", "iptables-save", "ip6tables-save"} for call in reads.call_args_list)
        )

    def test_incomplete_network_inspection_is_an_inspectable_preparation_fact(self):
        with patch.object(self.module.shutil, "which", return_value=None):
            rows = self.module.inspect_network(None)
        self.assertIn("PRAHO_NETWORK_V2", rows)
        self.assertNotIn("PRAHO_NETWORK_COMPLETE", rows)
        self.assertTrue(any("preparation required" in row for row in rows))

    def test_inspection_classifies_every_observation_and_does_not_mutate(self):
        outputs = {
            "ss": "tcp LISTEN 0 128 0.0.0.0:25 0.0.0.0:*\n",
            "ufw": "Status: active\n25 ALLOW Anywhere\n",
            "systemctl": "postfix.service enabled\n",
            "dpkg-query": "fail2ban installed 1.0\n",
            "perl": '[{"name":"root","access":"allow=;deny=;modules=acl virtual-server"}]',
            "virtualmin": '{"data": []}',
            "iptables-save": "*filter\n:INPUT DROP [10:200]\nCOMMIT\n# Completed on clock one\n",
            "ip6tables-save": "*filter\n:INPUT DROP [5:100]\nCOMMIT\n# Completed on clock two\n",
            "nft": '{"nftables": []}',
        }

        def command(argv: list[str]) -> str:
            if argv[:2] == ["virtualmin", "list-domains"]:
                return ""
            if argv[0] == "ip":
                return "[]"
            if argv[-1] == "--version":
                return "iptables-save v1.8.9 (nf_tables)"
            return outputs[argv[0]]

        contents = b"#!/bin/sh\n# private hook contents\n"
        for present, executable in ((False, False), (True, False), (True, True)):
            with self.subTest(hook_present=present, executable=executable):
                hooks = {name: MagicMock(spec=Path) for name in ("/etc/ufw/before.init", "/etc/ufw/after.init")}
                before = hooks["/etc/ufw/before.init"]
                for name, hook in hooks.items():
                    hook.__str__.return_value = name
                    hook.exists.return_value = hook is before and present
                before.open.return_value = BytesIO(contents)

                def access(path: Path, mode: int, expected: Path = before, allowed: bool = executable) -> bool:
                    self.assertIs(path, expected)
                    self.assertEqual(mode, os.X_OK)
                    return allowed

                with (
                    patch.object(self.module.shutil, "which", return_value="/usr/sbin/ufw"),
                    patch.object(self.module, "command", side_effect=command),
                    # Any other path (the customer SFTP files every profile checks for) is absent.
                    patch.object(
                        self.module,
                        "Path",
                        side_effect=lambda name, hooks=hooks: hooks.get(name) or Mock(exists=lambda: False),
                    ),
                    patch.object(self.module.os, "access", side_effect=access),
                    patch.object(self.module, "forwarding_flags", return_value={"ipv4": 0, "ipv6": {"all": 0}}),
                    patch.object(self.module, "versions", return_value={"webmin": "2.690", "virtualmin": "8.3.0"}),
                    patch.object(self.module, "inspect_ssh", return_value=ssh_policy_services()),
                ):
                    result = self.module.inspect("a" * 64)
                self.assertEqual(result["schema"], 1)
                self.assertIn("0.0.0.0:25", result["listeners"][0])
                self.assertEqual(result["principals"][0]["name"], "root")
                self.assertIn("fail2ban installed 1.0", result["services"])
                self.assertIn(":INPUT DROP [0:0]", result["firewall"])
                self.assertIn("PRAHO_NETWORK_COMPLETE", result["firewall"])
                self.assertFalse(any("clock" in line for line in result["firewall"]))
                self.assertTrue(any(row.startswith("PRAHO_SSH_TUNNEL ") for row in result["services"]))
                descriptions = [row for row in result["proposed_changes"] if row.startswith("Firewall reload hook ")]
                disable = [row for row in result["proposed_changes"] if row.startswith("Disable execution of ")]
                self.assertEqual(
                    descriptions,
                    [
                        f"Firewall reload hook /etc/ufw/before.init: sha256={hashlib.sha256(contents).hexdigest()}, executable={executable}"
                    ]
                    if present
                    else [],
                )
                self.assertEqual(len(disable), int(present and executable))
                self.assertNotIn("private hook contents", json.dumps(result))
                for hook in hooks.values():
                    hook.exists.assert_called_once_with()
                if present:
                    before.open.assert_called_once_with("rb")
                else:
                    before.open.assert_not_called()
                hooks["/etc/ufw/after.init"].open.assert_not_called()

    def test_classification_fixture_never_reads_the_host_filesystem(self):
        # Ubuntu's root-only UFW hook exposed this fixture's accidental host reads.
        with (
            patch.object(Path, "exists", return_value=True),
            patch.object(Path, "open", side_effect=PermissionError("Host UFW hook is root-only")),
            patch.object(Path, "read_text", side_effect=AssertionError("Unexpected host file read")),
            patch.object(Path, "glob", side_effect=AssertionError("Unexpected host directory scan")),
            patch.object(Path, "stat", side_effect=AssertionError("Unexpected host file stat")),
            patch("builtins.open", side_effect=AssertionError("Unexpected host file open")),
            patch.object(os, "open", side_effect=AssertionError("Unexpected host descriptor open")),
            patch.object(os, "access", side_effect=AssertionError("Unexpected host access check")),
        ):
            self.test_inspection_classifies_every_observation_and_does_not_mutate()

    def test_effective_ssh_contexts_and_all_tunnel_key_files_are_read_without_raw_key_material(self):
        projected = {}
        for row in ssh_policy_services()[:3]:
            tag, raw = row.split(" ", 1)
            projected[tag] = "\n".join(key + " " + value for key, values in json.loads(raw).items() for value in values)
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / ".ssh").mkdir(mode=0o700)
            public = (
                'restrict,port-forwarding,permitopen="127.0.0.1:10000" ' + OPERATOR_KEY + " SECRET operator's laptop\n"
            )
            (home / ".ssh/authorized_keys").write_text(public)
            (home / ".ssh/authorized_keys2").write_text(OPERATOR_KEY + " SECRET second-file\n")
            account = SimpleNamespace(
                pw_name="praho-webmin-tunnel",
                pw_uid=os.getuid(),
                pw_gid=os.getgid(),
                pw_dir=str(home),
                pw_shell="/usr/sbin/nologin",
            )

            def output(argv):
                context = (
                    "ROOT" if any("user=root," in value for value in argv) else "TUNNEL" if "-C" in argv else "GLOBAL"
                )
                return projected["PRAHO_SSH_" + context] + "\nauthorizedkeyscommand SECRET_TOKEN\n"

            with (
                patch.object(self.module, "TUNNEL_HOME", home, create=True),
                patch.object(self.module.pwd, "getpwnam", return_value=account),
                patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.1 50000 192.0.2.2 9876"}),
                patch.object(self.module, "command", side_effect=output) as command,
                patch.object(self.module, "inspect_ssh_files", return_value=[]),
            ):
                result = self.module.inspect_ssh()
        serialized = json.dumps(result)
        self.assertNotIn("SECRET", serialized)
        self.assertNotIn(OPERATOR_KEY, serialized)
        self.assertIn(OPERATOR_FINGERPRINT, serialized)
        keys = [json.loads(row.split(" ", 1)[1]) for row in result if row.startswith("PRAHO_SSH_KEY ")]
        self.assertEqual(len(keys), 2)
        self.assertEqual(keys[0]["options"], ["permitopen=127.0.0.1:10000", "port-forwarding", "restrict"])
        self.assertEqual(keys[1]["options"], [])
        self.assertEqual(len(command.call_args_list), 3)
        self.assertEqual(command.call_args_list[0].args[0], ["/usr/sbin/sshd", "-T"])
        self.assertTrue(
            any(
                "user=root,host=192.0.2.1,addr=192.0.2.1,laddr=192.0.2.2,lport=9876" in call.args[0]
                for call in command.call_args_list
            )
        )

    def test_native_principal_projection_never_serializes_entire_user(self):
        parts = self.module.PRINCIPALS.split("my @result;", 1)
        self.assertEqual(len(parts), 2)
        self.assertIn("foreach my $g", parts[1])
        program = r"""use strict; use warnings; use JSON::PP;
sub acl::list_users { return ({name=>'root',pass=>'SECRET_HASH',modules=>['acl'],allow=>'127.0.0.1',deny=>''}); }
sub acl::list_groups { return ({name=>'operators',members=>['root'],modules=>['acl']}); }
my @result;
""" + parts[1]
        result = subprocess.run(["perl", "-e", program], capture_output=True, text=True, check=True)  # noqa: S603,S607 -- Local native Perl projection test.
        decoded = json.loads(result.stdout)
        self.assertEqual([row["name"] for row in decoded], ["group:operators", "root"])
        self.assertIn("127.0.0.1", decoded[1]["access"])
        self.assertNotIn("SECRET_HASH", result.stdout)

    def test_unsafe_symlinked_or_oversized_tunnel_key_files_are_reported_without_reading_secrets(self):
        for scenario in ("writable", "symlink", "oversized"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                home = Path(directory)
                (home / ".ssh").mkdir(mode=0o700)
                keyfile = home / ".ssh/authorized_keys"
                keyfile.write_text(OPERATOR_KEY)
                account = SimpleNamespace(pw_dir=str(home), pw_uid=os.getuid())
                if scenario == "writable":
                    keyfile.chmod(0o666)
                elif scenario == "symlink":
                    keyfile.unlink()
                    keyfile.symlink_to(home / "private-credential")
                else:
                    keyfile.write_text("SECRET" * self.module.LIMIT)
                with patch.object(self.module, "TUNNEL_HOME", home):
                    rows = self.module._tunnel_keys(account, [".ssh/authorized_keys"])
                self.assertEqual(len(rows), 1)
                self.assertIn('"status":"unreviewed"', rows[0])
                self.assertNotIn("SECRET", rows[0])

    def test_key_algorithm_must_match_the_fingerprinted_wire_key(self):
        with self.assertRaises(ValueError):
            self.module._authorized_key("ssh-rsa " + OPERATOR_KEY.split()[1])

    def test_canonical_config_hashes_track_the_actual_production_template(self):
        path = Path(__file__).resolve().parents[4] / "deploy/ansible/roles/ssh-hardening/templates/sshd_config.j2"
        template = Environment(undefined=StrictUndefined, autoescape=False).from_string(path.read_text())  # noqa: S701 -- Render native SSH configuration, not HTML.
        for files, expected in SSH_CONFIG_DIGESTS.items():
            source = template.render(
                ssh_phase_ports=[9876], ssh_authorized_keys_files=files.split(), ssh_webmin_tunnel_enabled=True
            )
            with self.subTest(files=files):
                self.assertEqual(self.module.canonical_ssh_digest(source), expected)
                self.assertEqual(
                    self.module.canonical_ssh_digest(
                        "# operator comment\n\n" + "\n".join("\t" + line.strip() for line in source.splitlines())
                    ),
                    expected,
                )
                for unreviewed in (
                    "Match Address 198.51.100.1\nPasswordAuthentication yes",
                    "Include /root/extra.conf",
                ):
                    self.assertNotEqual(self.module.canonical_ssh_digest(source + "\n" + unreviewed), expected)

    def test_startup_projection_matches_the_production_adoption_check(self):
        path = Path(__file__).resolve().parents[4] / "deploy/ansible/roles/ssh-hardening/files/check_config.py"
        spec = importlib.util.spec_from_file_location("ssh_adoption", path)
        adoption = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adoption)
        properties = {
            "FragmentPath": "/usr/lib/systemd/system/ssh.service",
            "KillMode": "process",
            "DropInPaths": "",
            "Environment": "",
            "EnvironmentFiles": "/etc/default/ssh (ignore_errors=yes)",
            "ActiveState": "active",
            "ExecStart": "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=... ; }",
        }
        for options in ('SSHD_OPTS=""', "SSHD_OPTS=''", "# comment\nSSHD_OPTS=\n"):
            adoption.validate_startup(properties, options)
            self.assertTrue(self.module.canonical_ssh_startup(properties, options))
        for key, unreviewed in (
            ("FragmentPath", "/root/ssh.service"),
            ("DropInPaths", "/etc/systemd/system/ssh.service.d/override.conf"),
            ("Environment", "SECRET_TOKEN=private"),
            ("EnvironmentFiles", "/root/ssh.env"),
            (
                "ExecStart",
                "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D -f /root/custom.conf ; ignore_errors=no ; }",
            ),
        ):
            changed = {**properties, key: unreviewed}
            with self.subTest(key=key), self.assertRaises(ValueError):
                adoption.validate_startup(changed, 'SSHD_OPTS=""')
            self.assertFalse(self.module.canonical_ssh_startup(changed, 'SSHD_OPTS=""'))
        self.assertFalse(self.module.canonical_ssh_startup(properties, 'SSHD_OPTS="-oPasswordAuthentication=yes"'))
        self.assertFalse(self.module.canonical_ssh_startup({**properties, "ActiveState": "inactive"}, 'SSHD_OPTS=""'))

    def test_unknown_native_startup_values_never_leave_the_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            config, defaults = Path(directory) / "sshd_config", Path(directory) / "ssh"
            config.write_text("Port 9876\n")
            defaults.write_text('SSHD_OPTS="SECRET_ARGUMENT"\n')
            with (
                patch.object(self.module, "SSHD_CONFIG", config),
                patch.object(self.module, "SSHD_DEFAULTS", defaults),
                patch.object(self.module, "command", return_value="Environment=SECRET_ENVIRONMENT\n"),
            ):
                rows = self.module.inspect_ssh_files()
            self.assertNotIn("SECRET", json.dumps(rows))
            self.assertIn('PRAHO_SSH_STARTUP {"canonical":false}', rows)

    def test_named_pipe_key_file_is_rejected_without_opening_it(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / ".ssh").mkdir(mode=0o700)
            os.mkfifo(home / ".ssh/authorized_keys", mode=0o600)
            account = SimpleNamespace(pw_dir=str(home), pw_uid=os.getuid())
            with (
                patch.object(self.module, "TUNNEL_HOME", home),
                patch.object(Path, "open", side_effect=AssertionError("Inspector tried to open a named pipe")),
            ):
                rows = self.module._tunnel_keys(account, [".ssh/authorized_keys"])
            self.assertIn('"status":"unreviewed"', rows[0])

    def test_invalid_identity_is_rejected_before_inspection(self):
        with patch.object(self.module, "command") as command:
            with self.assertRaises(ValueError):
                self.module.inspect("not-an-identity")
            command.assert_not_called()


class InspectionTransportTests(SimpleTestCase):
    def test_archive_operations_never_recover_or_harden_the_source(self):
        for playbook, extra_vars in (
            ("virtualmin_backup_fetch.yml", None),
            ("virtualmin_chain_backup.yml", None),
            ("virtualmin_pair_restore.yml", None),
            ("virtualmin_migrate_fetch.yml", None),
            ("virtualmin_migrate_push.yml", None),
            ("virtualmin_recovery.yml", {"recovery_action": "capture-owner"}),
        ):
            with self.subTest(playbook=playbook):
                transport = object.__new__(AnsibleService)
                transport.timeout = 30
                transport._ssh_manager = Mock()
                transport._ssh_manager.get_private_key_file.return_value = Ok(Path("key"))
                transport._wait_for_ssh = Mock(return_value=Err("Offline"))
                transport._ensure_ssh_policy = Mock(return_value=Ok(None))
                deployment = SimpleNamespace(ipv4_address="192.0.2.10", ssh_host_keys="enrolled", ssh_port=9876)
                with (
                    patch("apps.infrastructure.ansible_service.trusted_node_known_hosts", return_value=Path("trust")),
                    patch("apps.infrastructure.ansible_service.recover_connection_port", return_value=22) as recover,
                ):
                    self.assertEqual(transport.run_playbook(deployment, playbook, extra_vars).unwrap_err(), "Offline")
                recover.assert_not_called()
                transport._ensure_ssh_policy.assert_not_called()
                transport._wait_for_ssh.assert_called_once_with("192.0.2.10", port=9876, timeout=10)

    def test_inspection_never_bootstraps_or_recovers_ssh(self):
        transport = object.__new__(AnsibleService)
        transport.timeout = 30
        transport._ssh_manager = Mock()
        deployment = SimpleNamespace(ipv4_address="192.0.2.10", ssh_host_keys=None, ssh_port=9876)
        self.assertIn(
            "enrolled SSH host trust", transport.run_playbook(deployment, "virtualmin_security_read.yml").unwrap_err()
        )
        transport._ssh_manager.get_private_key_file.assert_not_called()
        deployment.ssh_host_keys = "enrolled"
        transport._ssh_manager.get_private_key_file.return_value = Ok(Path("key"))
        transport._wait_for_ssh = Mock(return_value=Err("Offline"))
        transport._ensure_ssh_policy = Mock()
        with (
            patch("apps.infrastructure.ansible_service.trusted_node_known_hosts", return_value=Path("trust")),
            patch("apps.infrastructure.ansible_service.recover_connection_port") as recover,
        ):
            self.assertEqual(transport.run_playbook(deployment, "virtualmin_security_read.yml").unwrap_err(), "Offline")
        recover.assert_not_called()
        transport._ensure_ssh_policy.assert_not_called()


class SftpInspectorTests(TestCase):
    """Customer SFTP (#787): the praho_sftp table is reported as owned rows, never with its members."""

    def setUp(self):
        path = (
            Path(__file__).resolve().parents[2]
            / "infrastructure/ansible/playbooks/files/praho-node-security-inspect.py"
        )
        spec = importlib.util.spec_from_file_location("node_inspector_sftp", path)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def rows(self, profile):
        native = {
            "nftables": [
                {"table": {"family": "inet", "name": "praho_sftp", "handle": 7}},
                {
                    "set": {
                        "family": "inet",
                        "table": "praho_sftp",
                        "name": "allowed4",
                        "type": "ipv4_addr",
                        "handle": 2,
                        "flags": ["interval"],
                        "elem": [{"prefix": {"addr": "203.0.113.0", "len": 24}}],
                    }
                },
                {
                    "chain": {
                        "family": "inet",
                        "table": "praho_sftp",
                        "name": "input",
                        "handle": 1,
                        "type": "filter",
                        "hook": "input",
                        "prio": -5,
                        "policy": "accept",
                    }
                },
            ]
        }

        def command(argv):
            if argv[-1] == "--version":
                return "iptables-save v1.8.9 (nf_tables)"
            if argv[0] == "ip":
                return "[]"
            return "*nat\nCOMMIT"

        with (
            patch.object(self.module.shutil, "which", return_value="/sbin/present"),
            patch.object(self.module, "command", side_effect=command),
            patch.object(self.module, "forwarding_flags", return_value={"ipv4": 0, "ipv6": {"all": 0}}),
        ):
            return self.module.inspect_network(native, profile)

    def test_a_v4_node_reports_its_table_as_owned_rows_without_members(self):
        rows = self.rows(self.module.SFTP_PROFILE)
        owned = [row for row in rows if row.startswith("PRAHO_SFTP_NFT ")]
        self.assertEqual(len(owned), 3)
        self.assertFalse(any("203.0.113.0" in row for row in rows))
        self.assertFalse(any(row.startswith("PRAHO_NETWORK_NATIVE") and "praho_sftp" in row for row in rows))

    def test_another_profile_reports_a_leftover_table_for_the_judge_to_refuse(self):
        from django.core.exceptions import ValidationError  # noqa: PLC0415

        from apps.provisioning import sftp_policy  # noqa: PLC0415

        rows = self.rows(self.module.TENANT_PROFILE)
        self.assertEqual(len([row for row in rows if row.startswith("PRAHO_SFTP_NFT ")]), 3)
        self.assertFalse(any("203.0.113.0" in row for row in rows))  # its members never enter evidence
        self.assertFalse(any(row.startswith("PRAHO_NETWORK_NATIVE") and "praho_sftp" in row for row in rows))
        with self.assertRaises(ValidationError) as refused:
            sftp_policy.verify_sftp_network(rows, self.module.TENANT_PROFILE, required=False)
        self.assertIn("without customer SFTP", str(refused.exception))

    def test_every_profile_reports_its_sftp_state_so_leftovers_are_refused(self):
        from django.core.exceptions import ValidationError  # noqa: PLC0415

        from apps.provisioning import node_security_profiles as profiles  # noqa: PLC0415
        from apps.provisioning import sftp_policy  # noqa: PLC0415

        def command(argv, timeout=20):
            if argv[0] == "perl":
                return "[]"
            if argv[:2] == ["virtualmin", "list-features"]:
                return json.dumps({"data": []})
            return ""

        # A leftover helper or include without the rest is a partial installation: it reports an error row.
        leftover = ['PRAHO_SFTP_ERROR {"status":"unreviewed"}']
        for profile in sorted(self.module.PROFILES):
            for reported in ([], leftover):
                with (
                    self.subTest(profile=profile, leftover=bool(reported)),
                    patch.object(self.module, "Path", side_effect=lambda name: SimpleNamespace(exists=lambda: False)),
                    patch.object(self.module, "inspect_sftp", return_value=reported) as sftp,
                    patch.object(self.module, "inspect_tenant", return_value=[]),
                    patch.object(self.module, "inspect_crowdsec", return_value=[]),
                    patch.object(self.module, "inspect_ssh", return_value=[]),
                    patch.object(self.module, "inspect_firewall", return_value=[]),
                    patch.object(self.module, "versions", return_value={}),
                    patch.object(self.module, "command", side_effect=command),
                ):
                    services = self.module.inspect("a" * 64, profile, "b" * 64, "c" * 64)["services"]
                    sftp.assert_called_once_with(full=profiles.has_customer_sftp(profile))
                    self.assertEqual(leftover[0] in services, bool(reported))
                    if not reported:
                        sftp_policy.verify_sftp_node(services, profile, required=False)  # a clean node passes
                        continue
                    expected = "could not report" if profiles.has_customer_sftp(profile) else "without customer SFTP"
                    with self.assertRaises(ValidationError) as refused:
                        sftp_policy.verify_sftp_node(services, profile, required=False)
                    self.assertIn(expected, str(refused.exception))

    def test_nothing_installed_is_a_clean_absence(self):
        with patch.object(self.module.Path, "exists", return_value=False):
            self.assertEqual(self.module.inspect_sftp(), [])

    def test_the_loaded_units_are_projected_as_the_judge_expects_on_both_releases(self):
        from apps.provisioning import sftp_policy  # noqa: PLC0415

        def shown(key: str, argv: str, pid: int = 0) -> str:
            return (
                f"{key}={{ path={argv.split(maxsplit=1)[0]} ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] ; "
                f"stop_time=[n/a] ; pid={pid} ; code=(null) ; status=0/0 }}"
            )

        # `systemctl show` of the shipped listener as systemd 255 (24.04) and 259 (26.04) print it: one line per
        # command, properties in each release's own order, and a pid and status the projection drops.
        check, test = "/usr/local/sbin/praho-sftp-allow check --include", "/usr/sbin/sshd -t -f /etc/ssh/sshd_config_sftp"
        commands = [
            shown("ExecStartPre", check),
            shown("ExecStartPre", test),
            shown("ExecStart", "/usr/sbin/sshd -D -f /etc/ssh/sshd_config_sftp", pid=812),
            shown("ExecReload", check),
            shown("ExecReload", test),
            shown("ExecReload", "/bin/kill -HUP $MAINPID"),
        ]
        loaded = ["FragmentPath=/etc/systemd/system/sshd-sftp.service", "DropInPaths=", "NeedDaemonReload=no"]
        releases = {
            "24.04": [*commands, "KillMode=control-group", *loaded],
            "26.04": [*loaded, *commands, "KillMode=control-group"],
        }
        for release, listener in releases.items():

            def command(argv, timeout=20, limit=0, listener=listener):
                unit = argv[-1]
                if unit == "sshd-sftp.service":
                    return "\n".join(listener) + "\n"
                kill = "" if unit.endswith(".timer") else "KillMode=control-group\n"
                return f"{kill}FragmentPath=/etc/systemd/system/{unit}\nDropInPaths=\nNeedDaemonReload=no\n"

            with (
                self.subTest(release=release),
                patch.object(self.module, "command", side_effect=command),
                tempfile.TemporaryDirectory() as empty,
            ):
                projected = {unit: self.module._sftp_loaded_unit(unit, [empty]) for unit in self.module.SFTP_LOADED_UNITS}
                self.assertEqual(projected, sftp_policy.loaded_units())
        clean = sftp_policy.loaded_units()["sshd-sftp.service"]

        def listener_with(*lines: str) -> dict[str, object]:
            with patch.object(self.module, "command", return_value="\n".join(lines)), tempfile.TemporaryDirectory() as empty:
                return self.module._sftp_loaded_unit("sshd-sftp.service", [empty])

        # A planted KillMode=process drop-in, as both releases show it.
        override = "/etc/systemd/system/sshd-sftp.service.d/override.conf"
        planted = listener_with(loaded[0], f"DropInPaths={override}", loaded[2], *commands, "KillMode=process")
        self.assertEqual((planted["dropins"], planted["kill"]), (sftp_policy.fact_digest(override), "process"))
        # Whatever a drop-in runs leaves the node only as a digest: no username or network enters the evidence.
        leaking = shown("ExecStartPre", "/bin/true AllowUsers=alice@203.0.113.0/24")
        exposed = listener_with(*releases["26.04"], leaking, "DropInPaths=/etc/systemd/system/alice.conf")
        self.assertNotIn("alice", json.dumps(exposed))
        self.assertNotIn("203.0.113.0", json.dumps(exposed))
        self.assertNotEqual(exposed["exec"], clean["exec"])
        # A command record the projection cannot read is never dropped: it differs from the shipped commands.
        for record in ("ExecReload=garbage", "ExecReload=" + shown("x", check).split("=", 1)[1] + " " + shown("x", test).split("=", 1)[1]):
            with self.subTest(record=record[:40]):
                self.assertNotEqual(listener_with(*releases["24.04"], record)["exec"], clean["exec"])

    def settle(self, listener_states, took=0.0):
        """The units as the inspector reports them while the listener goes through `listener_states` (one per read;
        the last repeats), on a clock that only the inspector's sleeps and each systemctl read (`took`) advance."""
        polls = []
        clock = [0.0]

        def command(argv, timeout=20, limit=0):
            self.assertLessEqual(timeout, 20)
            clock[0] += took
            unit = argv[-1]
            if unit != "sshd-sftp.service":
                return "UnitFileState=enabled\nActiveState=active\nSubState=running\nNRestarts=0\n"
            polls.append(clock[0])
            active, sub, restarts = listener_states[min(len(polls), len(listener_states)) - 1]
            return f"UnitFileState=enabled\nActiveState={active}\nSubState={sub}\nNRestarts={restarts}\n"

        def sleep(seconds):
            clock[0] += seconds

        with (
            patch.object(self.module, "command", side_effect=command),
            patch.object(self.module.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(self.module.time, "sleep", side_effect=sleep),
        ):
            try:
                return self.module._sftp_unit_states()["sshd-sftp.service"], polls
            except ValueError as error:
                return str(error), polls

    def test_the_unit_states_are_read_once_systemd_has_settled_them_but_never_wait_out_a_crash(self):
        from django.core.exceptions import ValidationError  # noqa: PLC0415

        from apps.provisioning import sftp_policy  # noqa: PLC0415
        from tests.provisioning.test_sftp_policy import node_rows  # noqa: PLC0415

        bound = self.module.SFTP_SETTLE_SECONDS
        # A restart of the table unit returns before systemd restarts the listener after it (Requires=, After=).
        starting = [("activating", "start-pre", 0), ("activating", "start", 0), ("active", "running", 0)]
        state, polls = self.settle(starting)
        self.assertEqual((state, len(polls)), (["enabled", "active"], 3))
        state, polls = self.settle([("reloading", "reload", 0), ("active", "running", 0)])  # a push reloading it
        self.assertEqual(state, ["enabled", "active"])
        # A crash fails the inspection at once: waiting to restart, restarting again, or already up again.
        for crashed in (
            [("activating", "auto-restart", 1)],
            [("activating", "start-pre", 0), ("activating", "start-pre", 1)],
            [("activating", "start-pre", 0), ("active", "running", 1)],
        ):
            with self.subTest(crashed=crashed):
                state, polls = self.settle(crashed)
                self.assertEqual(state, "sshd-sftp.service failed and was restarted during the inspection")
                self.assertEqual(len(polls), len(crashed))
        # A start that never ends is reported as it is, and nothing is read once the bound has passed.
        state, polls = self.settle([("activating", "start", 0)])
        self.assertEqual(state, ["enabled", "activating"])
        self.assertLessEqual(polls[-1], bound)
        # Slow reads count against the same bound: a re-read that would end past it fails instead of passing late.
        late = [("activating", "start", 0), ("active", "running", 0)]
        state, polls = self.settle(late, took=6.6)  # the first read ends at 19.8 s: no time for a second one
        self.assertEqual((state, len(polls)), (["enabled", "activating"], 1))
        state, polls = self.settle(late, took=5.0)  # the second read begins at 15.25 s and runs out of time
        self.assertEqual(state, "The SFTP units did not settle within the inspection bound")
        # Whatever is still in transition, the judge refuses.
        units = dict(sftp_policy.UNIT_STATES, **{"sshd-sftp.service": ["enabled", "activating"]})
        with self.assertRaises(ValidationError) as refused:
            sftp_policy.verify_sftp_node(node_rows(**{sftp_policy.UNITS_TAG: units}), self.module.SFTP_PROFILE, required=False)
        self.assertIn('"sshd-sftp.service": ["enabled", "activating"]', str(refused.exception))
        # A crash reported by the inspection is refused too.
        with (
            patch.object(self.module.Path, "exists", return_value=True),
            patch.object(self.module, "_sftp_unit_paths", return_value=["/nonexistent"]),
            patch.object(self.module, "_sftp_unit_states", side_effect=ValueError("crashed")),
        ):
            rows = self.module.inspect_sftp()
        self.assertEqual(rows, ['PRAHO_SFTP_ERROR {"status":"unreviewed"}'])

    def test_drop_ins_are_counted_on_disk_wherever_systemd_reads_them_loaded_or_not(self):
        self.assertEqual(
            self.module._sftp_dropin_dirs("sshd-sftp.service"), ["sshd-sftp.service.d", "sshd-.service.d", "service.d"]
        )
        self.assertEqual(
            self.module._sftp_dropin_dirs("praho-sftp-check.timer"),
            ["praho-sftp-check.timer.d", "praho-sftp-.timer.d", "praho-.timer.d", "timer.d"],
        )
        with tempfile.TemporaryDirectory() as etc, tempfile.TemporaryDirectory() as run:
            for base, directory, name in (
                (etc, "sshd-.service.d", "a.conf"),
                (run, "service.d", "b.conf"),
                (etc, "sshd-sftp.service.d", "notes.txt"),  # systemd reads only .conf drop-ins
                (etc, "praho-sftp-check.service.d", "c.conf"),  # another unit's
            ):
                Path(base, directory).mkdir(exist_ok=True)
                Path(base, directory, name).write_text("[Service]\n")
            self.assertEqual(self.module._sftp_dropin_files("sshd-sftp.service", [etc, run]), 2)
            self.assertEqual(self.module._sftp_dropin_files("praho-sftp-check.timer", [etc, run]), 0)
            Path(etc, "praho-.timer.d").write_text("a file, not a directory")
            self.assertEqual(self.module._sftp_dropin_files("praho-sftp-check.timer", [etc, run]), 0)
            # A directory that cannot be read is never a clean count: the inspection reports an error instead.
            for error in (PermissionError(13, "denied"), OSError(5, "I/O error")):
                with (
                    self.subTest(error=error),
                    patch.object(self.module.os, "scandir", side_effect=error),
                    self.assertRaises(OSError),
                ):
                    self.module._sftp_dropin_files("sshd-sftp.service", [etc])
        with patch.object(self.module, "command", return_value="UnitPath=/etc/systemd/system /run/systemd/system\n"):
            self.assertEqual(self.module._sftp_unit_paths(), ["/etc/systemd/system", "/run/systemd/system"])
        for shown in ("", "UnitPath=\n", "UnitPath=relative/path\n"):
            with (
                self.subTest(shown=shown),
                patch.object(self.module, "command", return_value=shown),
                self.assertRaises(ValueError),
            ):
                self.module._sftp_unit_paths()

    def test_a_profile_without_customer_sftp_reports_only_which_leftovers_exist(self):
        from django.core.exceptions import ValidationError  # noqa: PLC0415

        from apps.provisioning import sftp_policy  # noqa: PLC0415

        # A leftover listener configuration may name customers (an explicit AllowUsers line); nothing of it is read.
        present = {"/etc/ssh/sshd_config_sftp", "/usr/local/sbin/praho-sftp-allow"}
        with (
            patch.object(self.module.Path, "exists", lambda path: str(path) in present),
            patch.object(self.module, "command", side_effect=AssertionError("nothing runs on a leftover")),
            patch.object(self.module, "_root_file", side_effect=AssertionError("nothing is read on a leftover")),
        ):
            rows = self.module.inspect_sftp(full=False)
        self.assertEqual(rows, ["PRAHO_SFTP_V1", 'PRAHO_SFTP_LEFTOVER ["/etc/ssh/sshd_config_sftp","/usr/local/sbin/praho-sftp-allow"]'])
        with self.assertRaises(ValidationError) as refused:
            sftp_policy.verify_sftp_node(rows, self.module.TENANT_PROFILE, required=False)
        self.assertIn("without customer SFTP: /etc/ssh/sshd_config_sftp, /usr/local/sbin/praho-sftp-allow", str(refused.exception))

    def test_unreviewed_listener_principals_leave_the_node_only_as_digests(self):
        config = (
            Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-sshd-config-sftp"
        ).read_bytes() + b"AllowUsers alice@203.0.113.0/24\nDenyUsers bob\n"
        shown = (
            "port 2222\nallowusers praho-sftp-nobody@127.0.0.255/32\nallowusers alice@203.0.113.0/24\n"
            "denyusers root\ndenyusers praho-*\ndenyusers bob\n"
        )
        with (
            patch.object(self.module, "_root_file", return_value=config),
            patch.object(self.module, "command", return_value=shown),
            patch.object(self.module.Path, "mkdir"),
            patch.object(self.module.Path, "write_text"),
        ):
            projection = self.module._sftp_static_projection()
        self.assertNotIn("alice", json.dumps(projection))
        self.assertNotIn("203.0.113.0", json.dumps(projection))
        self.assertNotIn("bob", json.dumps(projection))
        self.assertEqual(projection["allowusers"][0], "praho-sftp-nobody@127.0.0.255/32")
        self.assertEqual(projection["denyusers"][:2], ["root", "praho-*"])
        self.assertEqual(len(projection["allowusers"]) + len(projection["denyusers"]), 5)

    def test_inspection_runs_only_read_only_tools_never_the_installed_helper(self):
        config = (
            Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files/praho-sshd-config-sftp"
        ).read_bytes()
        calls = []

        def command(argv, timeout=20, limit=0):
            calls.append(argv)
            if argv == ["systemctl", "show", "--property=UnitPath"]:
                return f"UnitPath={units}\n"
            if argv[0] == "systemctl":
                return "UnitFileState=disabled\nActiveState=inactive\n"
            if argv[:2] == ["/usr/sbin/sshd", "-T"] and "-C" in argv:
                return "authorizedkeysfile .ssh/authorized_keys\n"
            if argv[:2] == ["/usr/sbin/sshd", "-T"]:
                return "port 2222\nusepam no\n"
            return '{"nftables": [{"set": {"elem": []}}]}'

        def root_file(path, limit=0):
            if str(path) == "/etc/ssh/sshd_config_sftp":
                return config
            if str(path).endswith("applied.json"):
                return b'{"accounts": {}}'
            return b""

        with (
            tempfile.TemporaryDirectory() as units,
            patch.object(self.module.Path, "exists", return_value=True),
            patch.object(self.module, "command", side_effect=command),
            patch.object(self.module, "_root_file", side_effect=root_file),
            patch.object(self.module.subprocess, "run", side_effect=AssertionError("no process beyond command()")),
            patch.object(self.module.Path, "mkdir"),
            patch.object(self.module.Path, "write_text"),
            patch.object(self.module, "_sftp_snapshot_lock", return_value=None),
            patch.object(self.module.Path, "stat", return_value=SimpleNamespace(st_mode=0o100600)),
        ):
            rows = self.module.inspect_sftp()
        self.assertEqual(rows[0], "PRAHO_SFTP_V1")
        self.assertTrue(calls)
        self.assertFalse(any("praho-sftp-allow" in " ".join(argv) for argv in calls))
        self.assertEqual({argv[0] for argv in calls}, {"systemctl", "/usr/sbin/sshd", "nft"})

    def test_leftover_runtime_state_is_a_partial_installation_not_an_absence(self):
        with patch.object(self.module.Path, "exists", lambda path: str(path).endswith("applied.json")):
            self.assertEqual(self.module.inspect_sftp(), ['PRAHO_SFTP_ERROR {"status":"unreviewed"}'])

    def test_hardware_backed_root_keys_are_read_like_the_deployment_checker_reads_them(self):
        blob = base64.b64encode(b"\x00\x00\x00\x1ask-ssh-ed25519@openssh.com" + b"K" * 40).decode()
        self.assertNotEqual(
            self.module._sftp_record_fingerprint(f"sk-ssh-ed25519@openssh.com {blob} yubikey"), "unparsable"
        )

    def test_an_expired_grant_still_in_the_include_is_not_clean(self):
        applied = {"accounts": {"alice": {"networks": [{"cidr": "203.0.113.0/24", "expires_at": 1}]}}, "cleanup": "done"}

        def root_file(path, limit=0):
            if str(path).endswith("applied.json"):
                return json.dumps(applied).encode()
            return b"AllowUsers alice@203.0.113.0/24\n"

        live = {"allowed4": [], "allowed6": []}
        with (
            patch.object(self.module.Path, "exists", return_value=True),
            patch.object(self.module, "_sftp_snapshot_lock", return_value=None),
            patch.object(self.module, "_root_file", side_effect=root_file),
            patch.object(self.module, "_sftp_live_union", return_value=live),
            patch.object(self.module.Path, "stat", return_value=SimpleNamespace(st_mode=0o100600)),
        ):
            state = self.module._sftp_state()
        self.assertFalse(state["include_matches"])
        self.assertTrue(state["sets_match"])  # the live sets already dropped it; the include did not

    def test_an_unfinished_cleanup_is_reported_pending(self):
        applied = {"accounts": {}, "cleanup": "pending"}
        with (
            patch.object(self.module.Path, "exists", lambda path: not str(path).endswith("pending.json")),
            patch.object(self.module, "_sftp_snapshot_lock", return_value=None),
            patch.object(self.module, "_root_file", side_effect=lambda path, limit=0: json.dumps(applied).encode() if str(path).endswith("applied.json") else b""),
            patch.object(self.module, "_sftp_live_union", return_value={"allowed4": [], "allowed6": []}),
            patch.object(self.module.Path, "stat", return_value=SimpleNamespace(st_mode=0o100600)),
        ):
            self.assertTrue(self.module._sftp_state()["pending"])
