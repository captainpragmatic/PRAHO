"""The #787 SFTP tier never leaves its disposable VM running: teardown on failure, after success, and at expiry."""

import fcntl
import importlib.util
import json
import os
import signal
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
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

    def run_tier(self, tier, *, keep: str | None = None):
        observed = []

        def teardown(path):
            observed.append(self.lock_is_free())
            return True

        environment = {} if keep is None else {"SFTP_TIER_KEEP": keep}
        with (
            patch.dict(os.environ, environment),
            patch.object(self.vm, "sftp_tier", side_effect=tier),
            patch.object(self.vm, "teardown", side_effect=teardown),
            patch.dict("sys.modules", {"apps.infrastructure.native_lab": Mock()}),
        ):
            self.vm.sftp_tier_with_teardown(self.path)
        return observed

    def test_a_failed_tier_is_torn_down_after_its_lock_is_released(self):
        def fail(_path):
            self.assertFalse(self.lock_is_free())
            raise AssertionError("listener refused a correct password")

        observed = []

        def teardown(path):
            observed.append(self.lock_is_free())
            return True

        with (
            patch.object(self.vm, "sftp_tier", side_effect=fail),
            patch.object(self.vm, "teardown", side_effect=teardown),
            patch.dict("sys.modules", {"apps.infrastructure.native_lab": Mock()}),
            patch.dict(os.environ, {"SFTP_TIER_KEEP": "1"}),
            self.assertRaises(AssertionError),
        ):
            self.vm.sftp_tier_with_teardown(self.path)
        # KEEP never keeps a failed VM, and teardown could take the run's lock itself.
        self.assertEqual(observed, [True])

    def test_an_interrupted_tier_is_torn_down(self):
        def interrupted(_path):
            raise KeyboardInterrupt

        observed = []
        with (
            patch.object(self.vm, "sftp_tier", side_effect=interrupted),
            patch.object(self.vm, "teardown", side_effect=lambda _path: observed.append(1) or True),
            patch.dict("sys.modules", {"apps.infrastructure.native_lab": Mock()}),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.vm.sftp_tier_with_teardown(self.path)
        self.assertEqual(observed, [1])

    def test_sigterm_becomes_an_exit_that_still_tears_down_and_handlers_are_restored(self):
        before = signal.getsignal(signal.SIGTERM)

        def terminated(_path):
            os.kill(os.getpid(), signal.SIGTERM)

        with self.assertRaises(SystemExit):
            self.run_tier(terminated)
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)

    def test_success_is_torn_down_unless_kept(self):
        self.assertEqual(self.run_tier(lambda _path: None), [True])
        self.assertEqual(self.run_tier(lambda _path: None, keep="1"), [])

    def test_teardown_uses_the_runs_own_public_target(self):
        self.assertEqual(self.vm.teardown_target({"origin": "platform_fresh"}), "native-vm-fresh-destroy")
        self.assertEqual(self.vm.teardown_target({}), "native-vm-destroy")
        calls = []

        def make(argv, **kwargs):
            calls.append((argv, kwargs["env"]["NATIVE_VM_MANIFEST"]))
            self.write({**self.manifest, "phase": "destroyed"})

        with patch.object(self.vm.subprocess, "run", side_effect=make):
            self.assertTrue(self.vm.teardown(self.path))
            self.assertTrue(self.vm.teardown(self.path))  # already destroyed: no second make
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][-1], "native-vm-destroy")
        self.assertEqual(calls[0][1], str(self.path))

    def test_a_teardown_that_leaves_the_run_standing_reports_it(self):
        with patch.object(self.vm.subprocess, "run"):
            self.assertFalse(self.vm.teardown(self.path))

    def test_the_watchdog_retries_until_the_run_is_destroyed(self):
        answers = iter([ValueError("Another controller owns this exact native VM workflow"), False, True])

        def teardown(_path):
            answer = next(answers)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with patch.object(self.vm, "teardown", side_effect=teardown), patch.object(self.vm.Event, "wait") as wait:
            self.vm.expiry_watchdog(self.path, datetime.now(UTC).timestamp() + 60)
        self.assertEqual(next(answers, "drained"), "drained")
        self.assertGreater(wait.call_args_list[0].args[0], 50)

    def test_arming_refuses_a_run_with_less_than_an_hour_left(self):
        short = {**self.manifest, "expires_at": (datetime.now(UTC) + timedelta(minutes=30)).isoformat()}
        with (
            patch.object(self.vm, "owned_server", return_value=(short, Mock())),
            patch.object(self.vm, "remote") as remote,
            self.assertRaises(ValueError),
        ):
            self.vm.arm_expiry(self.path)
        remote.assert_not_called()

    def test_arming_sets_a_vm_poweroff_and_a_detached_watchdog_at_expiry(self):
        expires = datetime.fromisoformat(self.manifest["expires_at"])
        with (
            patch.object(self.vm, "owned_server", return_value=(self.manifest, Mock())),
            patch.object(self.vm, "remote") as remote,
            patch.object(self.vm.subprocess, "Popen") as popen,
        ):
            self.vm.arm_expiry(self.path)
        command = remote.call_args.args[1]
        self.assertIn("systemctl poweroff", command)
        self.assertIn(expires.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"), command)
        argv, options = popen.call_args.args[0], popen.call_args.kwargs
        self.assertEqual(argv[2:5], ["expiry-watchdog", "--manifest", str(self.path)])
        self.assertEqual(float(argv[-1]), expires.timestamp())
        self.assertTrue(options["start_new_session"])

    def test_the_tier_arms_expiry_before_it_touches_the_vm(self):
        order = []
        with (
            patch.object(self.vm, "owned_server", return_value=(self.manifest, Mock())),
            patch.object(self.vm, "arm_expiry", side_effect=lambda _path: order.append("arm")),
            patch.object(self.vm, "ssh", side_effect=lambda _path: order.append("ssh") or (_ for _ in ()).throw(OSError())),
            self.assertRaises(OSError),
        ):
            self.vm.sftp_tier(self.path)
        self.assertEqual(order, ["arm", "ssh"])


class SftpTierAcceptanceShapeTests(SimpleTestCase):
    def test_the_acceptance_script_has_its_three_phases(self):
        acceptance = load("sftp_tier_acceptance", "sftp_tier_acceptance.py")
        for phase in ("initial", "reboot", "crowdsec"):
            self.assertTrue(callable(getattr(acceptance, phase)))
