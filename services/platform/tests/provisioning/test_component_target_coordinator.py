"""A target creation retry cannot adopt foreign state or expose an unlocked native owner."""

import hashlib
import importlib.util
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from django.conf import settings
from django.test import SimpleTestCase

from tests.provisioning.test_component_migration_manifest import component_manifest


class ComponentTargetCoordinatorTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        path = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-component-target.py"
        spec = importlib.util.spec_from_file_location("component_target_coordinator", path)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.manifest = component_manifest()
        self.operation, self.boot = str(uuid4()), str(uuid4())
        self.creation = {
            "domain": "example.test",
            "user": "customer",
            "template": "Default Settings",
            "desc": "fixture",
            **dict.fromkeys(self.module.FEATURES, ""),
        }
        self.fields = {
            "id": "987654321",
            "dom": "example.test",
            "user": "customer",
            "home": "/home/customer",
            "uid": "1201",
            "gid": "1201",
            "unix": "1",
            "dir": "1",
            "web": "1",
            "disabled": "",
        }
        self.native = self.enterContext(patch.object(self.module, "native", side_effect=self.command))
        self.enterContext(patch.object(self.module.TargetCoordinator, "_prepare_frontend_policy"))
        self.enterContext(patch.object(self.module.archives, "read_component_archive", return_value={}))
        self.namespace = self.enterContext(
            patch.object(self.module.preflight, "preflight_target", return_value={"absent": True})
        )
        self.enterContext(patch.object(self.module.archives.source.inspection, "_callbacks", return_value=({}, [])))
        self.enterContext(patch.object(self.module.preflight.mysql, "native_sql", return_value=[("localhost",)]))
        self.enterContext(
            patch.object(self.module.archives.source.inspection, "_fields", side_effect=lambda _path: self.fields)
        )
        self.shadow = self.enterContext(
            patch.object(
                self.module.archives.source.inspection, "_command", return_value="customer:!held:1:0:99999:7:::\n"
            )
        )
        self.enterContext(
            patch.object(
                self.module.pwd,
                "getpwnam",
                return_value=SimpleNamespace(pw_uid=1201, pw_gid=1201, pw_dir="/home/customer"),
            )
        )

    def command(self, program, arguments):
        if program == "disable-domain":
            self.fields["disabled"] = "unix,web,mysql"
        if program == "enable-domain":
            self.fields["disabled"] = ""
        return "987654321" if program == "list-domains" and "--id-only" in arguments else ""

    def target(self, *, checksum="b" * 64, **options):
        return self.module.TargetCoordinator(
            self.manifest,
            self.operation,
            "a" * 64,
            checksum,
            self.creation,
            state_dir=self.directory / "receipts",
            boot_id=self.boot,
            **options,
        )

    def test_prepare_is_private_owned_and_rechecks_real_suspension_on_retry(self):
        target = self.target()
        receipt = target.prepare()
        self.assertEqual(
            receipt, {"operation_id": self.operation, "target_domain_id": "987654321", "phase": "prepared"}
        )
        self.assertEqual(target.prepare(), receipt)
        self.assertEqual(sum(call.args[0] == "create-domain" for call in self.native.call_args_list), 1)
        self.assertNotIn("Qz9", target.journal.path.read_text())
        self.shadow.return_value = "customer:unlocked:1:0:99999:7:::\n"
        with self.assertRaisesRegex(ValueError, "Unix login"):
            target.prepare()

    def test_native_create_preserves_both_caps_and_suppresses_customer_mail(self):
        self.creation.update(quota="5767168", uquota="5767168", **{"no-email": ""})
        self.target().prepare()
        creation = next(call for call in self.native.call_args_list if call.args[0] == "create-domain")
        arguments = creation.args[1]
        self.assertIn("--no-email", arguments)
        for parameter in ("--quota", "--uquota"):
            self.assertEqual(arguments[arguments.index(parameter) + 1], "5767168")

    def legacy_journal(self, *, phase="prepared", child=False, limits=None):
        """Persist the exact v1 envelope used before the two protective flags existed."""
        legacy_creation = {
            **self.creation,
            **({"quota": "5767168", "bandwidth": "104857600"} if limits is None else limits),
        }
        scope = hashlib.sha256(
            json.dumps(
                [
                    "component-target-v1",
                    self.module.archives.source.authority_digest(self.manifest),
                    "a" * 64,
                    "b" * 64,
                    legacy_creation,
                ],
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode()
        ).hexdigest()
        directory = self.directory / "receipts"
        if child:
            directory.mkdir(mode=0o700, parents=True)
            directory /= "unprepared-artifacts"
        journal = self.module.journals.ComponentJournal(
            directory,
            self.manifest["source"]["domain_id"],
            {"operation_id": self.operation, "scope_digest": scope, "boot_id": self.boot},
        )
        with journal.locked():
            state = journal.create(
                {
                    "policy": "component-unprepared-artifacts-v1" if child else "component-target-v1",
                    "phase": phase,
                    "target_domain_id": "987654321",
                    "target_uid": 1201,
                    "target_gid": 1201,
                    "native_sql_owner_hosts": ["localhost"],
                }
            )
        self.fields["disabled"] = "unix,web,mysql"
        self.creation = legacy_creation
        return journal, state

    def regenerated_creation(self):
        self.creation.update(uquota=self.creation["quota"], **{"no-email": ""})

    def test_old_prepared_receipt_resumes_regenerated_flags_without_recreating_native_domain(self):
        legacy, _state = self.legacy_journal()
        self.regenerated_creation()
        target = self.target()
        receipt = target.prepare()
        self.assertEqual(receipt["phase"], "prepared")
        self.assertEqual(target.journal.identity, legacy.identity)
        self.assertEqual(target.journal.read()["scope_digest"], legacy.identity["scope_digest"])
        self.native.assert_not_called()

    def test_old_creation_envelope_gains_protective_arguments_on_resume(self):
        legacy, _state = self.legacy_journal()
        target = self.target()
        self.assertEqual(target.prepare()["phase"], "prepared")
        self.assertEqual(target.creation["uquota"], "5767168")
        self.assertEqual(target.creation["no-email"], "")
        self.assertEqual(target.journal.identity, legacy.identity)
        self.native.assert_not_called()

    def test_old_held_receipt_verifies_and_compensates_with_the_same_derived_authority(self):
        legacy, state = self.legacy_journal(phase="held")
        receipt = {"operation_id": self.operation, "target_domain_id": "987654321", "phase": "held"}
        held_digest = hashlib.sha256(
            json.dumps(
                ["component-target-v1", receipt, "a" * 64, "b" * 64, legacy.identity["scope_digest"]],
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        with legacy.locked():
            legacy.write({**state, "held_receipt_sha256": held_digest})
        self.regenerated_creation()
        target = self.target()
        web = self.enterContext(patch.object(target, "_web")).return_value
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        self.enterContext(patch.object(target, "_recovery"))
        self.enterContext(patch.object(self.module.archives.files, "repair_component_files"))
        self.enterContext(patch.object(target, "_pair"))
        self.enterContext(patch.object(target, "_assert_absent"))
        self.assertEqual(target.verify(), {**receipt, "target_receipt_sha256": held_digest})
        self.assertEqual(target.remove()["phase"], "removed")
        self.assertEqual(target.journal.identity, legacy.identity)
        self.assertEqual(target.journal.read()["held_receipt_sha256"], held_digest)
        self.native.assert_called_once_with("delete-domain", ["--domain", "example.test"])
        self.assertEqual(sql.verify.call_count, 2)
        sql.retire.assert_called_once()
        web.retire_after_domain_absence.assert_called_once()

    def test_old_unprepared_retirement_receipt_remains_terminal_with_regenerated_flags(self):
        legacy, _state = self.legacy_journal(phase="retired", child=True)
        self.regenerated_creation()
        target = self.target()
        receipt = target.retire_unprepared_archive()
        self.assertEqual(receipt, {"operation_id": self.operation, "phase": "artifacts_retired"})
        self.assertEqual(legacy.read()["scope_digest"], legacy.identity["scope_digest"])
        self.assertIsNone(target.journal.read())
        self.native.assert_not_called()
        with self.assertRaisesRegex(ValueError, "seal|retir"):
            target.prepare()

    def test_receipts_made_before_the_neutral_description_still_resume_and_compensate(self):
        for regenerated in (False, True):
            with self.subTest(regenerated_flags=regenerated):
                self.setUp()
                self.creation["desc"] = "PRAHO selected website example.test"
                limits = {"quota": "5767168", "bandwidth": "104857600"}
                if regenerated:
                    limits.update(uquota="5767168", **{"no-email": ""})
                legacy, _state = self.legacy_journal(phase="prepared", limits=limits)
                # Platform now regenerates every envelope with the neutral description.
                self.creation["desc"] = "Hosting account"
                self.regenerated_creation()
                target = self.target()
                self.assertEqual(target.prepare()["phase"], "prepared")
                self.assertEqual(target.journal.identity, legacy.identity)
                self.native.assert_not_called()

    def test_only_the_exact_historical_website_description_is_accepted(self):
        self.creation["desc"] = "PRAHO selected website other.test"
        self.legacy_journal(phase="prepared")
        self.creation["desc"] = "Hosting account"
        self.regenerated_creation()
        with self.assertRaisesRegex(ValueError, "own|scope|authority|journal"):
            self.target().prepare()

    def test_legacy_digest_alias_never_accepts_changed_approved_terms_or_identity(self):
        self.legacy_journal()
        self.regenerated_creation()
        creation, manifest = dict(self.creation), json.loads(json.dumps(self.manifest))
        original_operation, original_boot = self.operation, self.boot
        for change in (
            "quota",
            "bandwidth",
            "description",
            "manifest",
            "owner",
            "source",
            "target",
            "archive",
            "operation",
            "boot",
        ):
            with self.subTest(change=change):
                self.creation, self.manifest = dict(creation), json.loads(json.dumps(manifest))
                self.operation, self.boot = original_operation, original_boot
                target_identity, checksum = "a" * 64, "b" * 64
                if change == "quota":
                    self.creation.update(quota="1", uquota="1")
                elif change == "bandwidth":
                    self.creation["bandwidth"] = "1"
                elif change == "description":
                    self.creation["desc"] = "different approved description"
                elif change == "manifest":
                    self.manifest["paths"][0]["relative"] = "public_html/different"
                elif change == "owner":
                    self.manifest["source"]["owner"] = self.creation["user"] = "otherowner"
                elif change == "source":
                    self.manifest["source"]["connection_identity"] = "e" * 64
                elif change == "target":
                    target_identity = "e" * 64
                elif change == "archive":
                    checksum = "f" * 64
                elif change == "operation":
                    self.operation = str(uuid4())
                else:
                    self.boot = str(uuid4())
                target = self.module.TargetCoordinator(
                    self.manifest,
                    self.operation,
                    target_identity,
                    checksum,
                    self.creation,
                    state_dir=self.directory / "receipts",
                    boot_id=self.boot,
                )
                with self.assertRaisesRegex(ValueError, "another attempt, scope or source boot"):
                    target.prepare()
        self.native.assert_not_called()

    def test_legacy_unresolved_create_never_reissues_native_creation(self):
        legacy, _state = self.legacy_journal(phase="creating")
        self.regenerated_creation()
        target = self.target()
        with self.assertRaisesRegex(ValueError, "unresolved"):
            target.prepare()
        self.assertEqual(target.journal.identity, legacy.identity)
        self.assertEqual(target.journal.read()["phase"], "creating")
        self.native.assert_not_called()

    def test_new_legacy_input_uses_current_digest_and_protective_native_arguments(self):
        legacy, _state = self.legacy_journal()
        legacy.path.unlink()
        target = self.target()
        target.prepare()
        self.assertNotEqual(target.journal.identity["scope_digest"], legacy.identity["scope_digest"])
        self.assertEqual(target.journal.read()["scope_digest"], target.journal.identity["scope_digest"])
        arguments = next(call.args[1] for call in self.native.call_args_list if call.args[0] == "create-domain")
        self.assertIn("--no-email", arguments)
        self.assertEqual(arguments[arguments.index("--quota") + 1], "5767168")
        self.assertEqual(arguments[arguments.index("--uquota") + 1], "5767168")

    def test_legacy_compatibility_does_not_allow_conflicting_uid_cap_or_customer_mail(self):
        self.legacy_journal()
        for changed in ({"uquota": "1"}, {"no-email": "1"}, {"mail": ""}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "website-only creation scope"):
                self.module.TargetCoordinator(
                    self.manifest,
                    self.operation,
                    "a" * 64,
                    "b" * 64,
                    {**self.creation, **changed},
                    state_dir=self.directory / "receipts",
                    boot_id=self.boot,
                )
        self.native.assert_not_called()

    def test_legacy_unset_and_zero_caps_keep_their_distinct_meanings(self):
        original_directory, creation = self.directory, dict(self.creation)
        for index, limits in enumerate(({}, {"quota": "0", "bandwidth": "0"})):
            with self.subTest(limits=limits):
                self.directory, self.creation = original_directory / str(index), dict(creation)
                legacy, _state = self.legacy_journal(limits=limits)
                self.creation["no-email"] = ""
                if "quota" in limits:
                    self.creation["uquota"] = limits["quota"]
                target = self.target()
                self.assertEqual(target.prepare()["phase"], "prepared")
                self.assertEqual(target.journal.identity, legacy.identity)
                self.assertEqual(
                    {key: value for key, value in target.creation.items() if key in {"quota", "bandwidth"}}, limits
                )
                if not limits:
                    self.assertNotIn("uquota", target.creation)
        self.native.assert_not_called()

    def test_legacy_target_scope_preserves_the_real_nested_sql_journal(self):
        principal = {
            "user": "webapp",
            "host": "localhost",
            "plugin": "mysql_native_password",
            "authentication_string": "*" + "B" * 40,
            "alternatives": "[]",
            "grants": ["GRANT SELECT, INSERT ON `customer_web`.* TO `webapp`@`localhost`"],
        }
        approved = self.manifest["databases"][0]["principals"][0]
        approved["auth_digest"] = hashlib.sha256(
            json.dumps(
                [principal["plugin"], principal["authentication_string"], principal["alternatives"]],
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        approved["grants_digest"] = hashlib.sha256(
            json.dumps(principal["grants"], separators=(",", ":")).encode()
        ).hexdigest()
        legacy, _state = self.legacy_journal(phase="held")
        sql_scope = hashlib.sha256(
            json.dumps(
                [legacy.identity["scope_digest"], self.manifest, [["customer", "localhost"]]],
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        sql_journal = self.module.journals.ComponentJournal(
            self.directory / "receipts/sql",
            "987654321",
            {"operation_id": self.operation, "scope_digest": sql_scope, "boot_id": self.boot},
        )
        with sql_journal.locked():
            sql_journal.create({"policy": "component-target-sql-v1", "phase": "held"})
        self.regenerated_creation()
        target = self.target()
        read_text = Path.read_text

        def native_boot(path, *args, **kwargs):
            return self.boot if str(path) == "/proc/sys/kernel/random/boot_id" else read_text(path, *args, **kwargs)

        with target.journal.locked(), patch.object(Path, "read_text", native_boot):
            child = target._sql(target._state(), {"principals": [principal]})
            self.assertEqual(child._state()["phase"], "held")
        self.assertEqual(child.journal.identity, sql_journal.identity)
        self.native.assert_not_called()

    def test_unprepared_archive_retirement_seals_namespace_without_adopting_or_creating_domain(self):
        payload = b"selected private archive uploaded before native preparation"
        archive = self.directory / ("migration_" + self.operation + ".tar.gz")
        archive.write_bytes(payload)
        archive.chmod(0o600)
        target = self.target(checksum=hashlib.sha256(payload).hexdigest(), archive=archive)
        self.native.reset_mock()
        receipt = target.retire_unprepared_archive()
        self.assertEqual(receipt, {"operation_id": self.operation, "phase": "artifacts_retired"})
        self.assertFalse(archive.exists())
        self.assertIsNone(target.journal.read())
        self.assertEqual(target.retire_unprepared_archive(), receipt)
        self.native.assert_not_called()
        with self.assertRaisesRegex(ValueError, "retir|seal"):
            target.prepare()
        archive.write_bytes(payload)
        archive.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "reused"):
            target.retire_unprepared_archive()
        self.assertEqual(archive.read_bytes(), payload)

    def test_unprepared_retirement_refuses_any_native_preparation_receipt(self):
        target = self.target()
        target.prepare()
        self.native.reset_mock()
        with self.assertRaisesRegex(ValueError, "prepar|native"):
            target.retire_unprepared_archive()
        self.native.assert_not_called()

    def test_unprepared_archive_lost_unlink_reply_parks_without_adopting_absence_or_reused_name(self):
        payload = b"owned UUID selected archive"
        archive = self.directory / ("migration_" + self.operation + ".tar.gz")
        archive.write_bytes(payload)
        archive.chmod(0o600)
        target = self.target(checksum=hashlib.sha256(payload).hexdigest(), archive=archive)
        unlink = Path.unlink

        def uncertain(path, **kwargs):
            unlink(path, **kwargs)
            if path == archive:
                raise TimeoutError("Lost exact archive unlink reply")

        with patch.object(Path, "unlink", uncertain), self.assertRaises(TimeoutError):
            target.retire_unprepared_archive()
        self.assertFalse(archive.exists())
        with self.assertRaisesRegex(ValueError, "interrupted"):
            target.retire_unprepared_archive()
        archive.write_bytes(payload)
        archive.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "interrupted"):
            target.retire_unprepared_archive()
        self.assertEqual(archive.read_bytes(), payload)
        with self.assertRaisesRegex(ValueError, "seal|retir"):
            target.prepare()

    def test_unprepared_archive_replacement_after_intent_is_preserved(self):
        payload = b"same digest cannot authorize a different native inode"
        archive = self.directory / ("migration_" + self.operation + ".tar.gz")
        archive.write_bytes(payload)
        archive.chmod(0o600)
        target = self.target(checksum=hashlib.sha256(payload).hexdigest(), archive=archive)
        private = target._private_archive
        calls = 0

        def changed(expected=None):
            nonlocal calls
            calls += 1
            if calls == 2:
                archive.rename(archive.with_suffix(".original"))
                archive.write_bytes(payload)
                archive.chmod(0o600)
            return private(expected)

        with (
            patch.object(target, "_private_archive", side_effect=changed),
            self.assertRaisesRegex(ValueError, "reused"),
        ):
            target.retire_unprepared_archive()
        self.assertEqual(archive.read_bytes(), payload)
        self.assertIsNone(target.journal.read())

    def test_lost_create_response_never_repeats_creation_or_adopts_matching_identity(self):
        target = self.target()
        self.native.side_effect = lambda program, arguments: (
            (_ for _ in ()).throw(TimeoutError()) if program == "create-domain" else ""
        )
        with self.assertRaises(TimeoutError):
            target.prepare()
        self.native.reset_mock()
        with self.assertRaisesRegex(ValueError, "unresolved"):
            target.prepare()
        self.native.assert_not_called()
        self.assertEqual(target.journal.read()["phase"], "creating")

    def test_foreign_target_namespace_and_unqualified_features_refuse_before_native_creation(self):
        self.namespace.side_effect = ValueError("Foreign SQL host account")
        with self.assertRaises(ValueError):
            self.target().prepare()
        self.native.assert_not_called()
        self.assertFalse((self.directory / "receipts/123456789.json").exists())
        self.creation["mail"] = ""
        with self.assertRaises(ValueError):
            self.target()

    def activation_target(self):
        target = self.target()
        target.prepare()
        with target.journal.locked():
            state = target._state()
            state.update(phase="held", held_receipt_sha256="c" * 64)
            target.journal.write(state)
        self.enterContext(patch.object(target, "_held", return_value={"target_receipt_sha256": "c" * 64}))
        return target

    def test_activation_requires_exact_held_receipt_before_any_native_change(self):
        target = self.activation_target()
        callback = self.enterContext(patch.object(target, "_activate_native"))
        with self.assertRaisesRegex(ValueError, "receipt"):
            target.activate("d" * 64, enabled=True)
        callback.assert_not_called()
        self.assertEqual(target.journal.read()["phase"], "held")

    def test_uncertain_activation_never_replays_credentials_or_opens_ingress(self):
        target = self.activation_target()
        target.seal("c" * 64)
        callback = self.enterContext(patch.object(target, "_activate_native", side_effect=TimeoutError()))
        with self.assertRaises(TimeoutError):
            target.activate("c" * 64, enabled=True)
        self.assertEqual(target.journal.read()["phase"], "activating")
        with self.assertRaisesRegex(ValueError, "interrupted"):
            target.activate("c" * 64, enabled=True)
        callback.assert_called_once()

    def test_activation_holds_the_target_domain_with_platforms_token_and_installation(self):
        target = self.activation_target()
        target.seal("c" * 64)
        native = self.enterContext(patch.object(target, "_activate_native"))
        self.enterContext(patch.object(target, "_active", return_value={"phase": "active"}))
        hold = {"token": str(uuid4()), "generation": 3, "installation": str(uuid4())}
        target.activate("c" * 64, enabled=True, billing_hold=hold)
        self.assertEqual(
            native.call_args.kwargs["billing_hold"],
            {
                "identity": {"domain_id": "987654321", "domain": target.domain, "installation": hold["installation"]},
                "token": hold["token"],
                "generation": 3,
            },
        )

    def test_the_installed_hold_helper_loads_with_its_dataclasses(self):
        target = self.activation_target()
        helper = target._hold_module()
        self.assertTrue(callable(helper.hold_on_activation))
        self.assertTrue(hasattr(helper.Paths(), "state"))

    def test_a_malformed_hold_request_refuses_before_any_native_change(self):
        target = self.activation_target()
        target.seal("c" * 64)
        native = self.enterContext(patch.object(target, "_activate_native"))
        for bad in ({"token": "x", "generation": 3, "installation": str(uuid4())}, {"generation": 3}, "hold"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "billing hold"):
                target.activate("c" * 64, enabled=True, billing_hold=bad)
        native.assert_not_called()
        self.assertEqual(target.journal.read()["phase"], "sealed")

    def test_a_completed_activation_returns_its_stored_hold_outcome(self):
        target = self.activation_target()
        outcome = {"outcome": "not_held", "reason": "refused", "code": "global_privilege"}
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=True, billing_hold_outcome=outcome)
            target.journal.write(state)
        self.enterContext(patch.object(target, "_active", return_value={"phase": "active"}))
        self.assertEqual(target.activate("c" * 64, enabled=True)["billing_hold"], outcome)

    def test_platform_records_a_hold_only_on_an_active_target(self):
        target = self.activation_target()
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        record = {"token": str(uuid4()), "generation": 3, "held_digest": "d" * 64}
        with self.assertRaisesRegex(ValueError, "completed"):
            target.record_billing_hold(record)
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=True)
            target.journal.write(state)
        self.assertEqual(target.record_billing_hold(record)["billing_hold"], record)
        sql.record_billing_hold.assert_called_once_with(record)

    def test_held_target_cannot_activate_before_native_compensation_is_sealed(self):
        target = self.activation_target()
        callback = self.enterContext(patch.object(target, "_activate_native"))
        self.enterContext(patch.object(target, "_active", return_value={"phase": "active"}))
        with self.assertRaisesRegex(ValueError, "seal"):
            target.activate("c" * 64, enabled=True)
        callback.assert_not_called()
        self.assertEqual(target.journal.read()["phase"], "held")

    def test_target_seal_is_durable_idempotent_and_refuses_a_previously_dispatched_remove(self):
        target, web, sql, pair = self.compensation_target()
        receipt = target.seal("c" * 64)
        self.assertEqual(
            receipt,
            {
                "operation_id": self.operation,
                "target_domain_id": "987654321",
                "phase": "sealed",
                "target_receipt_sha256": "c" * 64,
            },
        )
        # Construct a fresh native coordinator as a late, already-dispatched rollback would.
        resumed = self.target()
        self.enterContext(patch.object(resumed, "_held", return_value={"target_receipt_sha256": "c" * 64}))
        self.assertEqual(resumed.seal("c" * 64), receipt)
        self.native.reset_mock()
        with self.assertRaisesRegex(ValueError, "committed"):
            resumed.remove()
        self.native.assert_not_called()
        pair.assert_not_called()
        web.release.assert_not_called()
        sql.retire.assert_not_called()

    def test_changed_target_seal_receipt_does_not_change_held_authority(self):
        target = self.activation_target()
        with self.assertRaisesRegex(ValueError, "receipt"):
            target.seal("d" * 64)
        self.assertEqual(target.journal.read()["phase"], "held")

    def test_current_policy_does_not_replay_original_credentials_or_selected_jobs(self):
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=True)
            target.journal.write(state)
        self.fields["disabled"] = ""
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        activation = self.enterContext(patch.object(target, "_activate_native"))
        recovery = self.enterContext(patch.object(target, "_recovery"))
        policy = self.enterContext(
            patch.object(
                target,
                "_policy_native",
                side_effect=lambda _state, enabled: self.command("enable-domain" if enabled else "disable-domain", []),
            )
        )
        self.native.reset_mock()
        self.assertEqual(target.reconcile_policy(enabled=False)["phase"], "active")
        self.assertTrue(self.fields["disabled"])
        self.assertEqual(target.reconcile_policy(enabled=True)["phase"], "active")
        self.assertFalse(self.fields["disabled"])
        self.native.assert_not_called()
        self.assertEqual([call.kwargs["enabled"] for call in policy.call_args_list], [False, True])
        self.assertEqual([call.kwargs["enabled"] for call in sql.reconcile_policy.call_args_list], [False, True])
        activation.assert_not_called()
        recovery.assert_not_called()

    def test_policy_retry_does_not_repeat_native_enable_after_a_lost_sql_reply(self):
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=False)
            target.journal.write(state)
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        sql.reconcile_policy.side_effect = [TimeoutError("Lost SQL policy reply"), None]
        policy = self.enterContext(
            patch.object(
                target,
                "_policy_native",
                side_effect=lambda _state, enabled: self.command("enable-domain" if enabled else "disable-domain", []),
            )
        )
        self.native.reset_mock()
        with self.assertRaises(TimeoutError):
            target.reconcile_policy(enabled=True)
        self.assertEqual(target.journal.read()["phase"], "policy_changing")
        target.reconcile_policy(enabled=True)
        self.native.assert_not_called()
        policy.assert_called_once()
        self.assertEqual(target.journal.read()["phase"], "active")

    def test_containment_disables_a_target_whose_enable_lost_its_sql_reply(self):
        # The native enable ran, the SQL step's reply was lost: the journal stays policy_changing toward enabled. The
        # worker's containment (enabled=False) must still switch the target off, never be refused as a new decision.
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=False)
            target.journal.write(state)
        self.fields["disabled"] = "unix,web"
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        sql.reconcile_policy.side_effect = [TimeoutError("Lost SQL policy reply"), None]
        policy = self.enterContext(
            patch.object(
                target,
                "_policy_native",
                side_effect=lambda _state, enabled: self.command("enable-domain" if enabled else "disable-domain", []),
            )
        )
        with self.assertRaises(TimeoutError):
            target.reconcile_policy(enabled=True)
        self.assertEqual(self.fields["disabled"], "")
        receipt = target.reconcile_policy(enabled=False)
        self.assertEqual(receipt["phase"], "active")
        self.assertTrue(self.fields["disabled"])
        self.assertEqual([call.kwargs["enabled"] for call in policy.call_args_list], [True, False])
        self.assertEqual([call.kwargs["enabled"] for call in sql.reconcile_policy.call_args_list], [True, False])
        # Only the coordinator's own containment, after its native disable, may lock over the interrupted unlock.
        self.assertEqual([call.kwargs["contain"] for call in sql.reconcile_policy.call_args_list], [False, True])
        self.assertIs(target.journal.read()["enabled"], False)

    def test_containment_disables_a_target_whose_enable_stopped_after_unlocking_the_owner(self):
        # Virtualmin's enable-domain died after enable_unix restored the owner's password and shell but before it
        # saved the domain record, which still says unix,web: the containment must still run the native disable, and
        # the target counts as contained only once its owner is locked again.
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=False)
            target.journal.write(state)
        self.fields["disabled"] = "unix,web"
        self.enterContext(patch.object(target, "_sql"))

        def native_policy(_state, enabled):
            if enabled:
                self.shadow.return_value = "customer:$6$restored:19000:0:99999:7:::\n"
                raise ValueError("Current native component policy is uncertain; preserve its exact identity")
            self.shadow.return_value = "customer:!$6$restored:19000:0:99999:7:::\n"
            self.command("disable-domain", [])

        policy = self.enterContext(patch.object(target, "_policy_native", side_effect=native_policy))
        with self.assertRaisesRegex(ValueError, "uncertain"):
            target.reconcile_policy(enabled=True)
        self.assertEqual(self.fields["disabled"], "unix,web")
        self.assertEqual(target.reconcile_policy(enabled=False)["phase"], "active")
        self.assertEqual([call.kwargs["enabled"] for call in policy.call_args_list], [True, False])
        self.assertTrue(self.shadow.return_value.split(":")[1].startswith("!"))

    def test_a_contained_target_whose_owner_is_still_unlocked_is_never_reported_contained(self):
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=True)
            target.journal.write(state)
        self.fields["disabled"] = ""
        self.enterContext(patch.object(target, "_sql"))
        # A disable that leaves the owner's login open (the record says disabled, the shadow does not).
        self.enterContext(
            patch.object(target, "_policy_native", side_effect=lambda _state, enabled: self.command("disable-domain", []))
        )
        self.shadow.return_value = "customer:$6$restored:19000:0:99999:7:::\n"
        with self.assertRaisesRegex(ValueError, "owner login"):
            target.reconcile_policy(enabled=False)

    def test_containment_is_reported_only_once_every_policy_feature_is_disabled(self):
        # An earlier containment locked the owner, then failed on web: the record lists unix only.
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="policy_changing", enabled=True, policy_enabled=False)
            target.journal.write(state)
        self.fields["disabled"] = "unix"
        self.enterContext(patch.object(target, "_sql"))
        policy = self.enterContext(patch.object(target, "_policy_native"))
        with self.assertRaisesRegex(ValueError, "contained"):
            target.reconcile_policy(enabled=False)
        # The callback ran again for the missing feature, but the record still does not list web: never contained.
        self.assertEqual([call.kwargs["enabled"] for call in policy.call_args_list], [False])

    def _sealed_with_ssl_turned_on(self):
        target = self.activation_target()
        target.seal("c" * 64)
        # The restore turned ssl on without listing it as disabled.
        self.fields.update(ssl="1", disabled="unix,web")
        self.enterContext(patch.object(target, "_sql"))
        return target

    def test_a_disabled_activation_disables_a_feature_the_restore_left_on_inside_its_journalled_activation(self):
        # The per-feature disable rewrites the native vhost, so it runs only once the journal says activating: the
        # activation re-binds the vhost digest when it releases the web fence, and a sealed target is never changed
        # behind its fence's back.
        target = self._sealed_with_ssl_turned_on()
        order = []

        def native_policy(_state, enabled):
            order.append(("policy", enabled, target.journal.read()["phase"]))
            self.fields["disabled"] = "ssl,unix,web"

        self.enterContext(patch.object(target, "_policy_native", side_effect=native_policy))
        # The native activation's first step after the policy: stop there.
        self.enterContext(patch.object(target, "_recovery", side_effect=RuntimeError("stop after the policy step")))
        with self.assertRaisesRegex(RuntimeError, "stop after the policy step"):
            target.activate("c" * 64, enabled=False)
        self.assertEqual(order, [("policy", False, "activating")])

    def test_a_death_during_the_activation_disable_leaves_both_guards_held_and_the_retry_refused(self):
        target = self._sealed_with_ssl_turned_on()

        def disabled_then_died(_state, enabled):
            self.fields["disabled"] = "ssl,unix,web"
            raise TimeoutError("Lost policy reply")

        self.enterContext(patch.object(target, "_policy_native", side_effect=disabled_then_died))
        web = self.enterContext(patch.object(target, "_web"))
        pair = self.enterContext(patch.object(target, "_pair"))
        with self.assertRaises(TimeoutError):
            target.activate("c" * 64, enabled=False)
        # An interrupted activation, as any other: never replayed, nothing released.
        self.assertEqual(target.journal.read()["phase"], "activating")
        with self.assertRaisesRegex(ValueError, "interrupted"):
            target.activate("c" * 64, enabled=False)
        web.return_value.release_after_native_change.assert_not_called()
        pair.assert_not_called()

    def test_a_disabled_activation_that_cannot_disable_every_feature_stops_before_any_guard_is_released(self):
        target = self._sealed_with_ssl_turned_on()
        self.enterContext(patch.object(target, "_policy_native"))
        recovery = self.enterContext(patch.object(target, "_recovery"))
        web = self.enterContext(patch.object(target, "_web"))
        with self.assertRaisesRegex(ValueError, "every policy feature"):
            target.activate("c" * 64, enabled=False)
        recovery.assert_not_called()
        web.return_value.release_after_native_change.assert_not_called()

    def test_a_completed_disabled_activation_keeps_its_recorded_decision_on_retry(self):
        # Recorded active before containment required every feature listed: its replay is unchanged.
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=False)
            target.journal.write(state)
        self.fields.update(ssl="1", disabled="unix,web")
        self.enterContext(patch.object(target, "_sql"))
        policy = self.enterContext(patch.object(target, "_policy_native"))
        self.assertEqual(target.activate("c" * 64, enabled=False)["phase"], "active")
        policy.assert_not_called()

    def test_a_disable_always_asks_the_node_so_a_reopened_website_is_never_taken_as_contained(self):
        # An interrupted enable reopened the owner and the website; a first containment relocked the owner and then
        # failed before the website. The record lists everything and the owner is locked: only the node's live
        # judgement of the vhost can tell the website still serves.
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="policy_changing", enabled=True, policy_enabled=False)
            target.journal.write(state)
        self.fields["disabled"] = "unix,web"
        self.enterContext(patch.object(target, "_sql"))
        policy = self.enterContext(patch.object(target, "_policy_native"))
        self.assertEqual(target.reconcile_policy(enabled=False)["phase"], "active")
        self.assertEqual([call.kwargs["enabled"] for call in policy.call_args_list], [False])

    def test_a_failed_native_containment_still_locks_the_sql_logins(self):
        # An interrupted enable had unlocked SQL; the native disable now fails. The databases are contained anyway.
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="policy_changing", enabled=False, policy_enabled=True)
            target.journal.write(state)
        self.fields["disabled"] = ""
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        self.enterContext(
            patch.object(target, "_policy_native", side_effect=ValueError("Current native component policy is uncertain"))
        )
        with self.assertRaisesRegex(ValueError, "uncertain"):
            target.reconcile_policy(enabled=False)
        self.assertEqual(
            [(call.kwargs["enabled"], call.kwargs["contain"]) for call in sql.reconcile_policy.call_args_list],
            [(False, True)],
        )

    def test_an_interrupted_disable_is_finished_before_any_enable(self):
        target = self.activation_target()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=True)
            target.journal.write(state)
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        sql.reconcile_policy.side_effect = [TimeoutError("Lost SQL policy reply")]
        self.enterContext(
            patch.object(
                target,
                "_policy_native",
                side_effect=lambda _state, enabled: self.command("enable-domain" if enabled else "disable-domain", []),
            )
        )
        with self.assertRaises(TimeoutError):
            target.reconcile_policy(enabled=False)
        with self.assertRaisesRegex(ValueError, "uncertain native policy"):
            target.reconcile_policy(enabled=True)

    def test_terminal_artifact_retirement_removes_exact_archive_and_secrets_without_native_domain_mutation(self):
        archive = self.directory / ("migration_" + self.operation + ".tar.gz")
        archive.write_bytes(b"owned selected archive")
        archive.chmod(0o600)
        target = self.target(checksum=hashlib.sha256(archive.read_bytes()).hexdigest(), archive=archive)
        target.prepare()
        with target.journal.locked():
            state = target._state()
            state.update(phase="active", enabled=True)
            target.journal.write(state)
        recovery = self.enterContext(patch.object(target, "_recovery")).return_value
        self.native.reset_mock()
        receipt = target.retire_artifacts()
        self.assertEqual(
            receipt, {"operation_id": self.operation, "target_domain_id": "987654321", "phase": "artifacts_retired"}
        )
        self.assertFalse(archive.exists())
        recovery.cleanup_staged.assert_called_once()
        self.native.assert_not_called()
        self.assertEqual(target.retire_artifacts(), receipt)
        recovery.cleanup_staged.assert_called_once()
        archive.write_bytes(b"foreign later archive")
        with self.assertRaisesRegex(ValueError, "reused"):
            target.retire_artifacts()
        self.assertEqual(archive.read_bytes(), b"foreign later archive")

    def compensation_target(self):
        target = self.activation_target()
        web = self.enterContext(patch.object(target, "_web")).return_value
        sql = self.enterContext(patch.object(target, "_sql")).return_value
        pair = self.enterContext(patch.object(target, "_pair"))
        self.enterContext(patch.object(target, "_assert_absent"))
        self.enterContext(patch.object(target, "_recovery"))
        return target, web, sql, pair

    def test_compensation_keeps_component_ingress_until_exact_native_domain_deletion(self):
        target, web, sql, pair = self.compensation_target()
        events = []
        pair.side_effect = lambda action, _state: events.append("pair_" + action)
        self.native.side_effect = lambda program, _arguments: events.append(program) or ""
        web.retire_after_domain_absence.side_effect = lambda: events.append("retire_ingress")
        receipt = target.remove()
        self.assertEqual(receipt["phase"], "removed")
        self.assertEqual(events, ["pair_release", "delete-domain", "retire_ingress"])
        self.assertEqual(target.journal.read()["phase"], "removed")
        sql.retire.assert_called_once()
        target.remove()
        self.assertEqual(events.count("delete-domain"), 1)

    def test_uncertain_native_delete_never_removes_independent_ingress_or_repeats_deletion(self):
        target, web, _sql, _pair = self.compensation_target()
        self.native.side_effect = TimeoutError("Lost native delete response")
        with self.assertRaises(TimeoutError):
            target.remove()
        self.assertEqual(target.journal.read()["phase"], "removing")
        web.retire_after_domain_absence.assert_not_called()
        self.native.reset_mock()
        with self.assertRaisesRegex(ValueError, "interrupted"):
            target.remove()
        self.native.assert_not_called()
