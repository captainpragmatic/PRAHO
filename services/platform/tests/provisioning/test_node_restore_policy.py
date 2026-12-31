"""Web-only restore dispatch must not recreate excluded native features."""

import io
import tarfile
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.utils import timezone

from apps.common.types import Err, Ok
from apps.customers.models import Customer
from apps.provisioning.virtualmin_backup_service import RestoreConfig, VirtualminBackupService, restore_domain_params
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob, VirtualminServer
from apps.provisioning.virtualmin_restore_policy import (
    erased_backup_refusal,
    inspect_web_archive,
    is_source_rollback,
    prepare_restore_params,
    restore_destination_refusal,
    validate_source_rollback,
)
from apps.provisioning.virtualmin_service import VirtualminBackupManagementService
from apps.provisioning.virtualmin_tasks import run_virtualmin_restore
from apps.provisioning.virtualmin_validators import WEB_ONLY_VIRTUALMIN_FEATURES
from tests.provisioning.test_virtualmin_tasks import VirtualminTaskTestBase


class RestoreFeatureSelectionTests(TestCase):
    def test_default_restore_selects_only_web_features_and_limits_domain_recreation(self):
        params = restore_domain_params(domain="site.example.test", source="/private/backup.tar.gz")
        self.assertNotIn("all-features", params)
        self.assertEqual(params["feature"], list(WEB_ONLY_VIRTUALMIN_FEATURES))
        self.assertEqual(params["only-features"], "")


class NativeArchiveInspectionTests(TestCase):
    domain = "site.example.test"

    def archive(self, *, fields=None, members=(), metadata=True):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "backup.tar.gz"
        content = {"dom": self.domain, **dict.fromkeys(WEB_ONLY_VIRTUALMIN_FEATURES, "1"), **(fields or {})}
        with tarfile.open(path, "w:gz") as bundle:
            rows = list(members)
            if metadata:
                rows.append(
                    (
                        f"./{self.domain}_virtualmin",
                        "\n".join(f"{key}={value}" for key, value in content.items()).encode(),
                    )
                )
            for name, data in rows:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
        return path

    def test_current_manifest_and_native_metadata_must_agree(self):
        path = self.archive()
        self.assertEqual(
            inspect_web_archive(path, self.domain, list(WEB_ONLY_VIRTUALMIN_FEATURES)), WEB_ONLY_VIRTUALMIN_FEATURES
        )
        with self.assertRaises(ValidationError):
            inspect_web_archive(path, self.domain, ["unix", "dir", "web"])

    def test_missing_manifest_feature_list_requires_actual_native_inspection(self):
        self.assertEqual(inspect_web_archive(self.archive(), self.domain), WEB_ONLY_VIRTUALMIN_FEATURES)
        with self.assertRaises(ValidationError):
            inspect_web_archive(self.archive(metadata=False), self.domain)

    def test_mixed_features_and_hidden_ancillary_members_are_refused(self):
        for feature in ("mail", "dns", "webmin", "ftp", "postgres", "unknown-plugin"):
            with self.subTest(feature=feature), self.assertRaises(ValidationError):
                inspect_web_archive(
                    self.archive(members=[(f"./{self.domain}_{feature}.tar", b"data")]),
                    self.domain,
                    list(WEB_ONLY_VIRTUALMIN_FEATURES),
                )
        for feature in ("mail", "dns", "webmin", "virtualmin-awstats", "virtualmin-goaccess"):
            with self.subTest(native_flag=feature), self.assertRaises(ValidationError):
                inspect_web_archive(self.archive(fields={feature: "1"}), self.domain)

    def test_domain_identity_layout_and_duplicate_metadata_are_preserved(self):
        for name in ("../outside", "/absolute", "other.example.test_dir.tar", ".backup/../../outside"):
            with self.subTest(name=name), self.assertRaises(ValidationError):
                inspect_web_archive(self.archive(members=[(name, b"data")]), self.domain)
        with self.assertRaises(ValidationError):
            inspect_web_archive(self.archive(fields={"dom": "other.example.test"}), self.domain)
        with self.assertRaises(ValidationError):
            inspect_web_archive(self.archive(members=[(f"./{self.domain}_virtualmin", b"duplicate")]), self.domain)

    def test_subdirectory_payload_is_not_extracted_or_confused_with_native_metadata(self):
        with self.assertRaises(ValidationError):
            inspect_web_archive(
                self.archive(members=[(f"{self.domain}_dir/etc/passwd", b"do not extract")]), self.domain
            )

    def prepare(self, archive, *, restore_configuration=False):
        server = VirtualminServer(security_state="verified_web")
        account = VirtualminAccount(domain=self.domain)
        with (
            patch("apps.provisioning.virtualmin_restore_policy.VirtualminServer.objects.get", return_value=server),
            patch("apps.provisioning.virtualmin_restore_policy.restore_destination_refusal", return_value=None),
        ):
            return prepare_restore_params(
                account,
                server,
                archive,
                {},
                source="/private/backup.tar.gz",
                force=True,
                restore_configuration=restore_configuration,
            )

    def test_every_admitted_destination_inspects_the_archive_with_no_unreviewed_shortcut(self):
        # Legacy admission let an unreviewed node restore without inspection (ADR-0078 withdrew it). Whatever admits a
        # destination now, its archive is inspected: a foreign archive is refused.
        server = VirtualminServer(security_state="unreviewed")
        with (
            patch("apps.provisioning.virtualmin_restore_policy.VirtualminServer.objects.get", return_value=server),
            patch("apps.provisioning.virtualmin_restore_policy.restore_destination_refusal", return_value=None),
            self.assertRaises(ValidationError),
        ):
            prepare_restore_params(
                VirtualminAccount(domain=self.domain),
                server,
                self.archive(fields={"dom": "other.example.test"}),
                {},
                source="/private/backup.tar.gz",
                force=True,
            )

    def test_ordinary_restore_selects_core_configuration_before_web_components(self):
        params = self.prepare(self.archive(), restore_configuration=True)
        self.assertEqual(params["feature"], ["virtualmin", *WEB_ONLY_VIRTUALMIN_FEATURES])
        self.assertEqual(params["only-features"], "")
        self.assertNotIn("all-features", params)

    def test_migration_default_keeps_its_existing_component_and_credential_scope(self):
        params = self.prepare(self.archive())
        self.assertEqual(params["feature"], list(WEB_ONLY_VIRTUALMIN_FEATURES))

    def test_native_empty_script_marker_is_admitted_without_ancillary_payloads(self):
        path = self.archive(members=[(f"{self.domain}_virtualmin_scripts", b"")])
        self.assertIn("virtualmin", self.prepare(path, restore_configuration=True)["feature"])

    def test_configuration_restore_refuses_meaningful_ancillary_bookkeeping(self):
        for suffix in ("admins", "users", "scripts", "initial", "saved_aliases", "unclassified"):
            with self.subTest(suffix=suffix), self.assertRaises(ValidationError):
                self.prepare(
                    self.archive(members=[(f"{self.domain}_virtualmin_{suffix}", b"meaningful records")]),
                    restore_configuration=True,
                )

    def test_configuration_opt_in_does_not_admit_ancillary_services(self):
        with self.assertRaises(ValidationError):
            self.prepare(self.archive(fields={"mail": "1"}), restore_configuration=True)

    def test_migration_does_not_activate_or_reinterpret_ancillary_metadata(self):
        path = self.archive(members=[(f"{self.domain}_virtualmin_admins", b"not restored by web callbacks")])
        self.assertEqual(self.prepare(path)["feature"], list(WEB_ONLY_VIRTUALMIN_FEATURES))

    def default_plan(self):
        limits = (
            "aliasdomslimit",
            "aliaslimit",
            "bwlimit",
            "capabilities",
            "dbslimit",
            "domslimit",
            "featurelimits",
            "forceunder",
            "ipfollow",
            "mailboxlimit",
            "migrate",
            "nodbname",
            "norename",
            "quota",
            "realdomslimit",
            "safeunder",
            "uquota",
        )
        return (
            "id=0\nname=Default Plan\nfile=/etc/webmin/virtual-server/plans/0\n"
            + "".join(f"{name}=\n" for name in limits)
        ).encode()

    def test_only_the_qualified_default_plan_can_accompany_configuration(self):
        plan = self.default_plan()
        path = self.archive(fields={"plan": "0"}, members=[(f"{self.domain}_virtualmin_plan", plan)])
        self.assertIn("virtualmin", self.prepare(path, restore_configuration=True)["feature"])
        for unsafe in (
            plan.replace(b"id=0", b"id=99"),
            plan.replace(b"capabilities=\n", b"capabilities=webmin\n"),
            plan.replace(b"featurelimits=\n", b"featurelimits=mail\n"),
            plan + b"unclassified=value\n",
            plan + b"id=0\n",
        ):
            with self.subTest(plan_shape=unsafe.splitlines()[-1]), self.assertRaises(ValidationError):
                self.prepare(
                    self.archive(fields={"plan": "0"}, members=[(f"{self.domain}_virtualmin_plan", unsafe)]),
                    restore_configuration=True,
                )
        with self.assertRaises(ValidationError):
            self.prepare(
                self.archive(fields={"plan": "99"}, members=[(f"{self.domain}_virtualmin_plan", plan)]),
                restore_configuration=True,
            )


class ErasedCustomerRestoreTests(VirtualminTaskTestBase):
    """#916: a backup taken before the customer's erasure must not bring their data back."""

    def setUp(self):
        super().setUp()
        self.erased_at = timezone.now() - timedelta(days=1)
        self.before = (self.erased_at - timedelta(seconds=1)).isoformat()
        self.after = (self.erased_at + timedelta(seconds=1)).isoformat()

    def erase(self):
        Customer.objects.filter(pk=self.account.service.customer_id).update(anonymized_at=self.erased_at)

    def test_only_a_backup_shown_to_postdate_the_erasure_is_allowed(self):
        self.assertIsNone(erased_backup_refusal(self.account, {"created_at": self.before}))
        self.erase()
        self.assertIsNone(erased_backup_refusal(self.account, {"created_at": self.after}))
        for created_at in (self.before, self.erased_at.isoformat(), None, "", "yesterday", self.after[:19]):
            with self.subTest(created_at=created_at):
                self.assertIsNotNone(erased_backup_refusal(self.account, {"created_at": created_at}))
        self.assertIsNotNone(erased_backup_refusal(self.account, {}))

    def test_the_gate_before_every_restore_refuses_it(self):
        self.erase()
        with self.assertRaisesRegex(ValidationError, "erased"):
            prepare_restore_params(
                self.account, self.server, Path("/nonexistent"), {"created_at": self.before}, source="x", force=True
            )

    def test_admission_refuses_it_without_creating_a_job(self):
        self.erase()
        service = VirtualminBackupManagementService(self.server)
        for manifest in (Ok({"created_at": self.before}), Err("manifest missing")):
            with (
                self.subTest(manifest=manifest),
                patch.object(VirtualminBackupService, "read_manifest", return_value=manifest),
            ):
                refused = service.create_restore_job(self.account, RestoreConfig(backup_id="old", force_restore=True))
                self.assertTrue(refused.is_err())
        self.assertFalse(VirtualminProvisioningJob.objects.filter(operation="restore_domain").exists())


class SourceRollbackAdmissionTests(VirtualminTaskTestBase):
    def setUp(self):
        super().setUp()
        self.server.security_state = "acknowledged_source_only"
        self.server.save(update_fields=["security_state"])
        self.metadata = {
            "domain": self.account.domain,
            "praho_service_id": str(self.account.service_id),
            "node_id": str(self.server.pk),
            "virtualmin_domain_id": "1234567890",
        }

    def validate(self, metadata=None, domain_id="1234567890", force=True):
        validate_source_rollback(
            self.account,
            self.server,
            self.metadata if metadata is None else metadata,
            live_domain_id=domain_id,
            force=force,
        )

    def test_original_existing_domain_can_be_restored_only_with_explicit_force(self):
        self.assertIsNone(restore_destination_refusal(self.account, self.server, force=True))
        self.validate()
        self.assertIsNotNone(restore_destination_refusal(self.account, self.server, force=False))
        with self.assertRaises(ValidationError):
            self.validate(force=False)

    def test_source_exception_does_not_allow_recreation_or_other_backup_identity(self):
        for field in self.metadata:
            with self.subTest(field=field), self.assertRaises(ValidationError):
                self.validate({**self.metadata, field: "other"})
        with self.assertRaises(ValidationError):
            self.validate(domain_id="")

    def test_an_in_place_source_rollback_completes_on_a_node_with_no_tenant_program(self):
        # The node is acknowledged as a source only: no tenant baseline, whatever its default profile says. Its
        # permitted rollback is followed from admission through the restore's own verification step.
        from apps.common.types import Ok  # noqa: PLC0415
        from apps.provisioning.virtualmin_backup_service import VirtualminBackupService  # noqa: PLC0415
        from apps.provisioning.virtualmin_node_capability import new_destination_refusal  # noqa: PLC0415
        from tests.factories.node_security_factories import tenant_node  # noqa: PLC0415
        from tests.mocks.virtualmin_mock import MockVirtualminGateway  # noqa: PLC0415

        self.assertEqual(self.server.security_policy_version, "virtualmin-web-only-v3")
        with patch(
            "apps.provisioning.virtualmin_restore_policy._live_source_domain_id", return_value="1234567890"
        ):
            params = prepare_restore_params(
                self.account, self.server, Path("/nonexistent"), self.metadata, source="/r/a.tar.gz", force=True
            )
        self.assertTrue(is_source_rollback(params))
        gateway = MockVirtualminGateway()
        gateway.seed_domain(self.account.domain, username=self.account.virtualmin_username)
        listing = Ok([{"domain": self.account.domain, "username": self.account.virtualmin_username}])
        with (
            patch("apps.provisioning.virtualmin_service.VirtualminGateway", return_value=gateway),
            patch("apps.provisioning.virtualmin_backup_service.VirtualminGateway", return_value=gateway),
            patch("apps.provisioning.virtualmin_migration_service.list_migration_domains", return_value=listing),
            patch("apps.provisioning.hosting_limit_execution.ensure_managed_limits", return_value=Ok(False)),
            tenant_node(verified=False, error="no tenant program") as node,
        ):
            verified = VirtualminBackupService(self.server)._verify_restored_domain(
                self.server, self.account, source_rollback=is_source_rollback(params)
            )
        self.assertTrue(verified.is_ok(), verified)
        node.assert_not_called()
        self.assertTrue(gateway.domain_state_of(self.account.domain).enabled)
        # The exception grants nothing else: no destination authority, and no ordinary restore to this node.
        self.assertIsNotNone(new_destination_refusal(self.server))
        self.assertIsNotNone(restore_destination_refusal(self.account, self.server, force=False))

    def test_website_repoint_revokes_original_source_rollback_authority(self):
        replacement = VirtualminServer.objects.create(hostname="replacement.example.test")
        VirtualminAccount.objects.filter(pk=self.account.pk).update(server=replacement)
        with self.assertRaises(ValidationError):
            self.validate()
        self.assertIsNotNone(restore_destination_refusal(self.account, self.server, force=True))

    def test_force_does_not_admit_an_unreviewed_new_node(self):
        VirtualminServer.objects.filter(pk=self.server.pk).update(
            security_state="unreviewed", verified_security_review=None
        )
        self.assertIsNotNone(restore_destination_refusal(self.account, self.server, force=True))

    def test_unqualified_restore_is_refused_before_queue_and_chain_mutation(self):
        VirtualminServer.objects.filter(pk=self.server.pk).update(
            security_state="unreviewed", verified_security_review=None
        )
        with patch("django_q.tasks.async_task") as enqueue:
            result = VirtualminBackupManagementService(self.server).create_restore_job(
                self.account, RestoreConfig(backup_id="backup", force_restore=True)
            )
        self.assertTrue(result.is_err())
        enqueue.assert_not_called()
        self.assertFalse(VirtualminProvisioningJob.objects.exists())

    def test_worker_rechecks_ordinary_and_pair_restores_before_reading_or_mutating(self):
        VirtualminServer.objects.filter(pk=self.server.pk).update(
            security_state="unreviewed", verified_security_review=None
        )
        for mode in ("ordinary", "pair"):
            with self.subTest(mode=mode):
                job = VirtualminProvisioningJob.objects.create(
                    operation="restore_domain",
                    account=self.account,
                    server=self.server,
                    parameters={
                        "backup_id": "backup",
                        "base_backup_id": "base",
                        "differential_backup_id": "diff",
                        "restore_mode": mode,
                        "force_restore": True,
                        "task_budget_seconds": 600,
                    },
                )
                with patch(
                    "apps.provisioning.virtualmin_backup_service.VirtualminBackupService._download_backup_to_spool"
                ) as download:
                    run_virtualmin_restore(str(job.pk))
                job.refresh_from_db()
                self.assertEqual(job.status, "failed")
                download.assert_not_called()
