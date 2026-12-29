"""The #787 SFTP tier never leaves its disposable VM running: teardown on failure, after success, and at expiry."""

import fcntl
import importlib.util
import json
import os
import signal
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch
from uuid import uuid4

from django.conf import settings
from django.test import SimpleTestCase

NATIVE = Path(settings.BASE_DIR).parents[1] / "tests/virtualmin_lab/native"


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, NATIVE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SftpTierTeardownTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vm = load("hosting_native_vm_sftp", "provider_vm.py")

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "vm.json"
        self.manifest = {
            "schema": 1,
            "run": str(uuid4()),
            "owner": "praho-quota-776",
            "provider": "hetzner",
            "phase": "verified",
            "expires_at": (datetime.now(UTC) + timedelta(hours=3)).isoformat(),
            "server_id": 13,
            "ipv4": "192.0.2.13",
        }
        self.write(self.manifest)

    def write(self, manifest):
        self.path.write_text(json.dumps(manifest))
        self.path.chmod(0o600)

    def lock_is_free(self) -> bool:
        lock = self.path.parent / (self.manifest["run"] + ".platform.lock")
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
        finally:
            os.close(descriptor)

    def patches(self, tier, teardown):
        return (
            patch.object(self.vm, "sftp_tier", side_effect=tier),
            patch.object(self.vm, "teardown", side_effect=teardown),
            patch.object(self.vm, "start_watchdog"),
            patch.dict("sys.modules", {"apps.infrastructure.native_lab": Mock()}),
        )

    def run_tier(self, tier, *, keep: str | None = None):
        observed = []

        def teardown(path, run):
            observed.append((self.lock_is_free(), run))
            return True

        environment = {} if keep is None else {"SFTP_TIER_KEEP": keep}
        first, second, third, fourth = self.patches(tier, teardown)
        with patch.dict(os.environ, environment), first, second, third, fourth:
            self.vm.sftp_tier_with_teardown(self.path)
        return observed

    def test_a_failed_tier_is_torn_down_after_its_lock_is_released(self):
        def fail(*_args):
            self.assertFalse(self.lock_is_free())
            raise AssertionError("listener refused a correct password")

        observed = []
        first, second, third, fourth = self.patches(
            fail, lambda _path, run: observed.append((self.lock_is_free(), run)) or True
        )
        with (
            first,
            second,
            third,
            fourth,
            patch.dict(os.environ, {"SFTP_TIER_KEEP": "1"}),
            self.assertRaisesMessage(AssertionError, "listener refused"),
        ):
            self.vm.sftp_tier_with_teardown(self.path)
        # KEEP never keeps a failed VM; teardown can take the run's lock and is bound to this run.
        self.assertEqual(observed, [(True, self.manifest["run"])])

    def test_an_interrupted_tier_is_torn_down(self):
        def interrupted(*_args):
            raise KeyboardInterrupt

        observed = []
        first, second, third, fourth = self.patches(interrupted, lambda *_args: observed.append(1) or True)
        with first, second, third, fourth, self.assertRaises(KeyboardInterrupt):
            self.vm.sftp_tier_with_teardown(self.path)
        self.assertEqual(observed, [1])

    def test_sigterm_becomes_an_exit_that_still_tears_down_and_handlers_are_restored(self):
        before = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}

        def terminated(*_args):
            os.kill(os.getpid(), signal.SIGTERM)

        with self.assertRaises(SystemExit):
            self.run_tier(terminated)
        self.assertEqual({signum: signal.getsignal(signum) for signum in before}, before)

    def test_signals_are_ignored_while_the_teardown_runs(self):
        seen = []

        def teardown(_path, _run):
            seen.append((signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)))
            return True

        first, second, third, fourth = self.patches(lambda *_args: None, teardown)
        with first, second, third, fourth:
            self.vm.sftp_tier_with_teardown(self.path)
        self.assertEqual(seen, [(signal.SIG_IGN, signal.SIG_IGN)])

    def test_a_failing_teardown_never_replaces_the_tiers_own_failure(self):
        def fail(*_args):
            raise AssertionError("the matrix failed")

        def broken(_path, _run):
            raise self.vm.subprocess.TimeoutExpired("make", 1800)

        first, second, third, fourth = self.patches(fail, broken)
        with first, second, third, fourth, self.assertRaisesMessage(AssertionError, "the matrix failed"):
            self.vm.sftp_tier_with_teardown(self.path)

    def test_without_a_watchdog_the_teardown_is_retried_now_and_reported(self):
        attempts = []

        def refuse(_path, _run):
            raise ValueError("Less than an hour remains")

        with (
            patch.object(self.vm, "start_watchdog", side_effect=refuse),
            patch.object(self.vm, "teardown", side_effect=lambda *_args: attempts.append(1) and False),
            patch.object(self.vm.Event, "wait"),
            patch.object(self.vm.sys, "stderr") as stderr,
            self.assertRaisesMessage(ValueError, "Less than an hour"),
        ):
            self.vm.sftp_tier_with_teardown(self.path)
        self.assertEqual(len(attempts), 3)
        self.assertIn("no watchdog is armed", "".join(call.args[0] for call in stderr.write.call_args_list))

    def test_a_run_replaced_before_the_watchdog_is_never_adopted_or_destroyed(self):
        replacement = {**self.manifest, "run": str(uuid4())}
        reads = iter([dict(self.manifest)])  # the tier's first read; every later read sees the new run
        with (
            patch.object(self.vm, "read_manifest", side_effect=lambda _path: next(reads, dict(replacement))),
            patch.object(self.vm.subprocess, "Popen") as popen,
            patch.object(self.vm.subprocess, "run") as make,
            patch.object(self.vm, "sftp_tier") as tier,
            self.assertRaises(self.vm.RunChangedError),
        ):
            self.vm.sftp_tier_with_teardown(self.path)
        popen.assert_not_called()
        make.assert_not_called()
        tier.assert_not_called()

    def test_the_locked_tier_refuses_a_manifest_naming_another_run(self):
        with (
            patch.object(self.vm, "owned_server", return_value=({**self.manifest, "run": str(uuid4())}, Mock())),
            patch.object(self.vm, "arm_vm_expiry") as arm,
            self.assertRaises(self.vm.RunChangedError),
        ):
            self.vm.sftp_tier(self.path, self.manifest["run"])
        arm.assert_not_called()

    def test_success_is_torn_down_unless_kept(self):
        self.assertEqual(self.run_tier(lambda *_args: None), [(True, self.manifest["run"])])
        self.assertEqual(self.run_tier(lambda *_args: None, keep="1"), [])

    def test_teardown_uses_the_runs_own_public_target(self):
        self.assertEqual(self.vm.teardown_target({"origin": "platform_fresh"}), "native-vm-fresh-destroy")
        self.assertEqual(self.vm.teardown_target({}), "native-vm-destroy")
        calls = []

        def make(argv, **kwargs):
            calls.append((argv, kwargs["env"]["NATIVE_VM_MANIFEST"]))
            self.write({**self.manifest, "phase": "destroyed"})

        with patch.object(self.vm.subprocess, "run", side_effect=make):
            self.assertTrue(self.vm.teardown(self.path, self.manifest["run"]))
            self.assertTrue(self.vm.teardown(self.path, self.manifest["run"]))  # already destroyed: no second make
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][-1], "native-vm-destroy")
        self.assertEqual(calls[0][1], str(self.path))

    def test_teardown_never_destroys_a_later_run_at_the_same_path(self):
        self.write({**self.manifest, "run": str(uuid4())})
        with patch.object(self.vm.subprocess, "run") as make, self.assertRaises(self.vm.RunChangedError):
            self.vm.teardown(self.path, self.manifest["run"])
        make.assert_not_called()
        with patch.object(self.vm.subprocess, "run") as make, patch.object(self.vm.Event, "wait"):
            self.vm.expiry_watchdog(self.path, 0, self.manifest["run"])
        make.assert_not_called()

    def test_the_locked_destroy_refuses_a_manifest_replaced_after_the_teardown_checked_it(self):
        # The window between teardown's own check and the make child's locked action.
        self.write({**self.manifest, "run": str(uuid4())})
        with (
            patch.dict(os.environ, {"PRAHO_NATIVE_EXPECT_RUN": self.manifest["run"]}),
            patch.object(self.vm, "client") as cloud,
            self.assertRaisesMessage(ValueError, "another run"),
        ):
            self.vm.destroy(self.path)
        cloud.assert_not_called()

    def test_teardown_hands_its_run_to_the_make_child(self):
        seen = []
        with patch.object(self.vm.subprocess, "run", side_effect=lambda _argv, **kw: seen.append(kw["env"])):
            self.vm.teardown(self.path, self.manifest["run"])
        self.assertEqual(seen[0]["PRAHO_NATIVE_EXPECT_RUN"], self.manifest["run"])

    def test_the_fresh_teardown_refuses_a_manifest_naming_another_run(self):
        from apps.infrastructure import native_workflow  # noqa: PLC0415

        authority = Mock(manifest={"run": str(uuid4())})
        with (
            patch.dict(os.environ, {"PRAHO_NATIVE_EXPECT_RUN": self.manifest["run"], "PRAHO_NATIVE_CLEANUP_ONLY": "1"}),
            patch.object(native_workflow, "native_authority", return_value=authority),
            patch.object(native_workflow, "native_run_lock"),
            patch("apps.infrastructure.native_fresh_workflow.destroy_fresh_vm") as destroy,
            self.assertRaisesMessage(ValueError, "another run"),
        ):
            native_workflow.run_workflow(self.path, "fresh-destroy")
        destroy.assert_not_called()

    def test_the_fresh_teardown_rereads_the_manifest_under_its_lock(self):
        from apps.infrastructure import native_workflow  # noqa: PLC0415

        # The authority was read for this run; by the time the lock is held the path names another.
        authority = Mock(manifest={"run": self.manifest["run"]})
        self.write({**self.manifest, "run": str(uuid4())})
        with (
            patch.dict(os.environ, {"PRAHO_NATIVE_EXPECT_RUN": self.manifest["run"], "PRAHO_NATIVE_CLEANUP_ONLY": "1"}),
            patch.object(native_workflow, "native_authority", return_value=authority),
            patch.object(native_workflow, "native_run_lock"),
            patch("apps.infrastructure.native_fresh_workflow.destroy_fresh_vm") as destroy,
            self.assertRaisesMessage(ValueError, "another run"),
        ):
            native_workflow.run_workflow(self.path, "fresh-destroy")
        destroy.assert_not_called()

    def test_a_teardown_that_leaves_the_run_standing_reports_it(self):
        with patch.object(self.vm.subprocess, "run"):
            self.assertFalse(self.vm.teardown(self.path, self.manifest["run"]))

    def test_the_watchdog_retries_until_the_run_is_destroyed(self):
        answers = iter([ValueError("Another controller owns this exact native VM workflow"), False, True])

        def teardown(_path, run):
            self.assertEqual(run, self.manifest["run"])
            answer = next(answers)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with patch.object(self.vm, "teardown", side_effect=teardown), patch.object(self.vm.Event, "wait") as wait:
            self.vm.expiry_watchdog(self.path, datetime.now(UTC).timestamp() + 60, self.manifest["run"])
        self.assertEqual(next(answers, "drained"), "drained")
        self.assertGreater(wait.call_args_list[0].args[0], 50)

    def test_the_watchdog_refuses_a_run_with_less_than_an_hour_left(self):
        self.write({**self.manifest, "expires_at": (datetime.now(UTC) + timedelta(minutes=30)).isoformat()})
        with patch.object(self.vm.subprocess, "Popen") as popen, self.assertRaises(ValueError):
            self.vm.start_watchdog(self.path, self.manifest["run"])
        popen.assert_not_called()

    def test_the_watchdog_is_detached_and_bound_to_the_run_and_its_expiry(self):
        expires = datetime.fromisoformat(self.manifest["expires_at"])
        with patch.object(self.vm.subprocess, "Popen") as popen:
            self.vm.start_watchdog(self.path, self.manifest["run"])
        argv, options = popen.call_args.args[0], popen.call_args.kwargs
        self.assertEqual(argv[2:5], ["expiry-watchdog", "--manifest", str(self.path)])
        self.assertEqual(float(argv[argv.index("--at") + 1]), expires.timestamp())
        self.assertEqual(argv[argv.index("--run") + 1], self.manifest["run"])
        self.assertTrue(options["start_new_session"])

    def test_the_vm_poweroff_timer_is_persistent_and_enabled(self):
        expires = datetime.fromisoformat(self.manifest["expires_at"])
        units = self.vm.expiry_units(expires)
        timer = units["/etc/systemd/system/praho-native-expiry.timer"]
        self.assertIn("OnCalendar=" + expires.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"), timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("WantedBy=timers.target", timer)
        self.assertIn("poweroff", units["/etc/systemd/system/praho-native-expiry.service"])
        commands = []

        def remote(_path, command, **_kwargs):
            commands.append(command)
            return "ActiveState=active\nUnitFileState=enabled" if command.startswith("systemctl show") else ""

        with (
            patch.object(self.vm, "owned_server", return_value=(self.manifest, Mock())),
            patch.object(self.vm, "remote", side_effect=remote),
        ):
            self.vm.arm_vm_expiry(self.path)
        self.assertTrue(any("enable --now praho-native-expiry.timer" in command for command in commands))
        with (
            patch.object(self.vm, "owned_server", return_value=(self.manifest, Mock())),
            patch.object(self.vm, "remote", return_value="ActiveState=inactive\nUnitFileState=enabled"),
            self.assertRaises(AssertionError),
        ):
            self.vm.arm_vm_expiry(self.path)

    def test_the_tier_rechecks_the_vm_timer_after_its_reboot(self):
        initial = {"boot_id": "old"}
        checks = iter([True, False])
        with (
            patch.object(self.vm, "owned_server", return_value=(self.manifest, Mock())),
            patch.object(self.vm, "arm_vm_expiry"),
            patch.object(self.vm, "ssh", return_value=MagicMock()),
            patch.object(self.vm, "remote", return_value=json.dumps(initial)),
            patch.object(self.vm, "read_manifest", side_effect=lambda _path: dict(self.manifest)),
            patch.object(self.vm, "write_manifest"),
            patch.object(self.vm, "reboot_and_wait"),
            patch.object(self.vm, "vm_expiry_armed", side_effect=lambda _path: next(checks)),
            self.assertRaisesMessage(AssertionError, "did not survive the reboot"),
        ):
            next(checks)
            self.vm.sftp_tier(self.path)


class SftpTierAcceptanceShapeTests(SimpleTestCase):
    def test_the_acceptance_script_has_its_three_phases(self):
        acceptance = load("sftp_tier_acceptance", "sftp_tier_acceptance.py")
        for phase in ("initial", "reboot", "crowdsec"):
            self.assertTrue(callable(getattr(acceptance, phase)))

    def test_crowdsec_evidence_that_cannot_be_read_is_a_failure_not_an_empty_list(self):
        acceptance = load("sftp_tier_acceptance_cscli", "sftp_tier_acceptance.py")

        def completed(code, out):
            return acceptance.subprocess.CompletedProcess([], code, out, "api unavailable")

        for answer, expected in ((completed(0, "null"), []), (completed(0, '[{"id": 7}]'), [{"id": 7}])):
            with patch.object(acceptance.subprocess, "run", return_value=answer):
                self.assertEqual(acceptance.cscli("alerts", "list"), expected)
        for answer in (
            completed(1, ""),
            completed(0, ""),
            completed(0, "  \n"),
            completed(0, '{"alerts": []}'),
            completed(0, "[1]"),
        ):
            with patch.object(acceptance.subprocess, "run", return_value=answer), self.assertRaises(AssertionError):
                acceptance.cscli("alerts", "list")

    def test_only_a_password_refusal_counts_as_refused(self):
        acceptance = load("sftp_tier_acceptance_refused", "sftp_tier_acceptance.py")
        result = acceptance.subprocess.CompletedProcess
        self.assertTrue(acceptance.refused(result([], 255, "", "u@h: Permission denied (password).")))
        self.assertTrue(acceptance.refused(result([], 255, "", "u@2001:db8::1: Permission denied (publickey,password).")))
        self.assertFalse(acceptance.refused(result([], 255, "", "Connection reset by peer")))
        self.assertFalse(acceptance.refused(result([], 255, "", "ssh: connect to host 192.0.2.1 port 2222: Permission denied")))
        self.assertFalse(acceptance.refused(result([], 0, "", "Permission denied")))

    def test_decisions_that_cannot_be_read_are_a_failure(self):
        acceptance = load("sftp_tier_acceptance_decisions", "sftp_tier_acceptance.py")
        good = [{"id": 1, "decisions": [{"type": "ban", "value": "192.0.2.1", "simulated": False}]}]
        with patch.object(acceptance, "cscli", return_value=good):
            self.assertEqual(acceptance.decisions_for("192.0.2.1")[0]["alert_id"], 1)
        for bad in ([{"id": 1}], [{"id": 1, "decisions": False}], [{"id": 1, "decisions": [{"id": 2}]}]):
            with patch.object(acceptance, "cscli", return_value=bad), self.assertRaises(AssertionError):
                acceptance.decisions_for("192.0.2.1")


class SftpTierProbingControlTests(SimpleTestCase):
    """The CrowdSec positive control must land in a Virtualmin domain's own access log (#787 VM run sftp3).

    A request for the bare IP is answered by the node's neutral default site, whose lines go to Apache's global log,
    which CrowdSec does not read: sftp3 sent 60 such probes, got 60 404s, and never saw an alert.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tier = load("hosting_native_sftp_tier_probe", "sftp_tier_acceptance.py")

    def curls(self, run: Mock) -> list[list[str]]:
        return [list(call.args) for call in run.call_args_list if call.args and call.args[0] == "curl"]

    def assert_domain_request(self, argv: list[str], domain: str, v4: str) -> None:
        self.assertIn("--resolve", argv)
        self.assertEqual(argv[argv.index("--resolve") + 1], f"{domain}:80:{v4}")
        url = argv[-1]
        self.assertTrue(url.startswith(f"http://{domain}/"), url)
        self.assertFalse(any(f"//{v4}" in part for part in argv), argv)

    def test_the_burst_names_the_domain_and_resolves_it_to_the_vm_never_the_bare_ip(self):
        tier, domain, v4 = self.tier, "sftp787-crowdsec-abc123.test", "95.216.10.20"
        alert = {"id": 9, "scenario": "crowdsecurity/http-probing", "simulated": True}
        alerts = iter([[], [alert], [alert], [alert]])
        with (
            patch.object(tier, "run", return_value=Mock(stdout="404", returncode=0)) as run,
            patch.object(tier, "wait_until_acquired") as acquired,
            patch.object(tier, "alerts_for", side_effect=lambda _address: next(alerts)),
            patch.object(tier, "decisions_for", return_value=[]),
            patch.object(tier, "kernel_banned") as banned,
        ):
            control, _seen = tier.probing_control(v4, True, domain)
        acquired.assert_called_once_with(domain, v4)
        burst = self.curls(run)
        self.assertEqual(len(burst), 60)
        for argv in burst:
            self.assert_domain_request(argv, domain, v4)
        self.assertEqual(len({argv[-1] for argv in burst}), 60, "http-probing counts distinct paths")
        self.assertEqual(control, {"scenario": "crowdsecurity/http-probing", "simulated": True})
        banned.assert_not_called()  # a simulated control bans nothing

    def test_an_enforcing_control_waits_until_the_bouncer_drops_the_revoked_ban(self):
        # The bouncer removes the kernel entry on its next stream update; the SFTP checks must not start before.
        tier, domain, v4 = self.tier, "sftp787-crowdsec-abc123.test", "95.216.10.20"
        alert = {"id": 9, "scenario": "crowdsecurity/http-probing", "simulated": False}
        alerts = iter([[], [alert], [alert], [alert]])
        ban = {"alert_id": 9, "type": "ban", "value": v4, "simulated": False}
        with (
            patch.object(tier, "run", return_value=Mock(stdout="404", returncode=0)),
            patch.object(tier, "wait_until_acquired"),
            patch.object(tier, "alerts_for", side_effect=lambda _address: next(alerts)),
            patch.object(tier, "decisions_for", side_effect=[[ban], []]),
            patch.object(tier, "kernel_banned", side_effect=[True, True, False]) as banned,
            patch.object(tier.time, "sleep"),
        ):
            control, _seen = tier.probing_control(v4, False, domain)
        self.assertEqual(control["ban"], True)
        self.assertEqual(banned.call_count, 3)

    def proc(self, root: Path, pid: int, log: Path, pos: int) -> None:
        (root / str(pid) / "fd").mkdir(parents=True)
        (root / str(pid) / "fdinfo").mkdir()
        (root / str(pid) / "fd" / "3").symlink_to("/dev/null")
        (root / str(pid) / "fd" / "7").symlink_to(log)
        (root / str(pid) / "fdinfo" / "7").write_text(f"pos:\t{pos}\nflags:\t0100000\nmnt_id:\t28\n")

    def test_the_agent_offset_is_read_from_its_open_descriptor_of_the_log(self):
        # Metrics need Prometheus, which the node role turns off: the agent's own read offset is the signal.
        tier = self.tier
        with TemporaryDirectory() as directory:
            root, log = Path(directory, "proc"), Path(directory, "x.test_access_log")
            log.write_text("line\n")
            self.proc(root, 4242, log, 5)
            with (
                patch.object(tier, "PROC", root),
                patch.object(tier, "run", return_value=Mock(stdout="4242\n", returncode=0)),
            ):
                self.assertEqual(tier.crowdsec_offset(str(log)), 5)
                self.assertIsNone(tier.crowdsec_offset(str(Path(directory, "other_access_log"))))
            with (
                patch.object(tier, "PROC", root),
                patch.object(tier, "run", return_value=Mock(stdout="0\n", returncode=0)),
                self.assertRaises(AssertionError),
            ):
                tier.crowdsec_offset(str(log))

    def test_the_burst_waits_until_crowdsec_has_read_the_domain_log_to_its_end(self):
        # CrowdSec tails a log it discovers from its end, so lines written before it does are never read: warm-up
        # requests, all for one path, go on until the agent's offset reaches the log's size.
        tier, domain, v4 = self.tier, "sftp787-crowdsec-abc123.test", "95.216.10.20"
        with TemporaryDirectory() as directory:
            logs = Path(directory)
            (logs / f"{domain}_access_log").write_text("x" * 120)
            clock = {"now": 0.0}
            # Not open for the first request's whole 5 s window, then behind, then at the end.
            offsets = [None] * 11 + [60, 120]
            with (
                patch.object(tier, "VIRTUALMIN_LOGS", logs),
                patch.object(tier, "run", return_value=Mock(stdout="404", returncode=0)) as run,
                patch.object(tier, "crowdsec_offset", side_effect=offsets) as offset,
                patch.object(tier.time, "sleep", side_effect=lambda seconds: clock.update(now=clock["now"] + seconds)),
                patch.object(tier.time, "monotonic", side_effect=lambda: clock["now"]),
            ):
                tier.wait_until_acquired(domain, v4)
        offset.assert_called_with(str(logs / f"{domain}_access_log"))
        self.assertEqual(offset.call_count, len(offsets))
        warmups = self.curls(run)
        self.assertEqual(len(warmups), 2, "a second warm-up only after the first one's window passed")
        for argv in warmups:
            self.assert_domain_request(argv, domain, v4)
        self.assertEqual(len({argv[-1] for argv in warmups}), 1, "one path: a warm-up must not look like probing")

    def test_an_agent_that_reads_each_line_late_is_waited_for_not_outrun(self):
        # Each warm-up grows the log. An agent that reads the new line only after the first sample must be polled
        # against the size captured after that request, not overtaken by the next request (review of aead51ab1).
        tier, domain, v4 = self.tier, "sftp787-crowdsec-abc123.test", "95.216.10.20"
        clock = {"now": 0.0}
        with TemporaryDirectory() as directory:
            log = Path(directory) / f"{domain}_access_log"
            log.write_text("")
            agent = {"read": 0, "seen": 0}

            def run(*argv, **_kwargs):
                if argv[0] == "curl":
                    with log.open("a") as handle:
                        handle.write("192.0.2.7 - - [29/Dec/2026] \"GET /praho-acquisition-check\" 404 196\n")
                    agent["seen"] = 0
                return Mock(stdout="404", returncode=0)

            def offset(_path):
                # The first look after a request still finds the agent behind; it has caught up by the next.
                agent["seen"] += 1
                if agent["seen"] > 1:
                    agent["read"] = log.stat().st_size
                return agent["read"]

            def sleep(seconds):
                clock["now"] += seconds

            with (
                patch.object(tier, "VIRTUALMIN_LOGS", Path(directory)),
                patch.object(tier, "run", side_effect=run) as fake,
                patch.object(tier, "crowdsec_offset", side_effect=offset),
                patch.object(tier.time, "sleep", side_effect=sleep),
                patch.object(tier.time, "monotonic", side_effect=lambda: clock["now"]),
            ):
                tier.wait_until_acquired(domain, v4)
        self.assertEqual(len(self.curls(fake)), 1, "the agent caught up on the first request's line")
        self.assertLess(clock["now"], 5)

    def test_a_domain_log_crowdsec_never_opens_fails_naming_the_log(self):
        tier, domain, v4 = self.tier, "sftp787-crowdsec-abc123.test", "95.216.10.20"
        clock = iter(range(0, 10_000, 30))
        with (
            TemporaryDirectory() as directory,
            patch.object(tier, "VIRTUALMIN_LOGS", Path(directory)),
            patch.object(tier, "run", return_value=Mock(stdout="404", returncode=0)),
            patch.object(tier, "crowdsec_offset", return_value=None),
            patch.object(tier.time, "sleep"),
            patch.object(tier.time, "monotonic", side_effect=lambda: next(clock)),
            self.assertRaises(AssertionError) as caught,
        ):
            tier.wait_until_acquired(domain, v4)
        self.assertIn(f"{domain}_access_log", str(caught.exception))
        self.assertIn("not open", str(caught.exception))

    def test_kernel_ban_membership_comes_from_the_bouncer_set(self):
        tier = self.tier
        for code, expected in ((0, True), (1, False)):
            with patch.object(tier, "run", return_value=Mock(returncode=code, stdout="", stderr="")) as run:
                self.assertIs(tier.kernel_banned("95.216.10.20"), expected)
            self.assertEqual(
                run.call_args.args, ("nft", "get", "element", "ip", "praho_crowdsec4", "bans", "{ 95.216.10.20 }")
            )


class SftpTierAddressTests(SimpleTestCase):
    """The tier reads the VM's public addresses from `ip -j` as Ubuntu 26.04 prints it (#787 VM run sftp1)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tier = load("hosting_native_sftp_tier", "sftp_tier_acceptance.py")

    def addresses(self, records: list[dict]) -> tuple[str, str | None]:
        completed = Mock(stdout=json.dumps(records))
        with patch.object(self.tier, "run", return_value=completed):
            return self.tier.public_addresses()

    def test_entries_without_a_local_address_are_skipped(self):
        # iproute2 on 26.04 with `scope global`: the addresses the filter leaves out still come through, as empty
        # objects, and an entry can carry only its lifetimes.
        records = [
            {"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK", "UP"], "addr_info": [{}, {}]},
            {
                "ifindex": 2,
                "ifname": "eth0",
                "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                "addr_info": [
                    {"valid_life_time": 4294967295, "preferred_life_time": 4294967295},
                    {"family": "inet", "local": "95.216.10.20", "prefixlen": 32, "scope": "global", "dynamic": True},
                    {},
                    {"family": "inet6", "local": "2a01:4f9:c010:1234::1", "prefixlen": 64, "scope": "global"},
                    {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"},
                ],
            },
        ]
        self.assertEqual(self.addresses(records), ("95.216.10.20", "2a01:4f9:c010:1234::1"))

    def test_a_vm_without_a_public_ipv4_is_still_refused(self):
        with self.assertRaisesMessage(AssertionError, "no public IPv4"):
            self.addresses([{"ifindex": 2, "ifname": "eth0", "addr_info": [{}, {"family": "inet6"}]}])
