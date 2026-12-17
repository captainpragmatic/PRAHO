"""
Tests for NodeDeploymentService pipeline methods.

Verifies:
- H2: Transient errors don't clear external_node_id
- H4: retry_deployment uses state machine
- H5: stop_node/start_node use state machine
- H6: destroy_node has atomic check-and-transition (TOCTOU fix)
- H7: can_be_destroyed includes "stopped"
- H8: unwrap() has is_err() guard
- H17: _mark_failed accepts and uses audit context
- M1/M4: get_next_node_number concurrency
"""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import paramiko
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from apps.common.types import Err, Ok, Retriability
from apps.infrastructure.ansible_service import AnsibleResult, AnsibleService
from apps.infrastructure.audit_service import InfrastructureAuditContext
from apps.infrastructure.cloud_gateway import STANDARD_FIREWALL_RULES, ServerCreateResult, SSHKeyResult
from apps.infrastructure.deployment_lifecycle import provider_token_fingerprint
from apps.infrastructure.deployment_service import NodeDeploymentService
from apps.infrastructure.dns_gateway import ReconcileOutcome
from apps.infrastructure.forms import NodeDeploymentForm
from apps.infrastructure.models import (
    CloudProvider,
    CloudResourceOwnership,
    NodeDeployment,
    NodeDeploymentLog,
    NodeRegion,
    NodeSize,
    PanelType,
)
from apps.infrastructure.ssh_key_manager import SSHKeyPair
from apps.infrastructure.ssh_transport import persist_verified_ssh_port, trusted_node_known_hosts
from apps.provisioning.virtualmin_models import VirtualminServer

User = get_user_model()


def _ok_dns_gateway() -> MagicMock:
    """A DNS gateway mock whose preflight zone check + reconcile both succeed.

    Deploy tests that aren't about DNS use this so the new configuring_dns stage is a
    no-op success (no records persisted) instead of a real Cloudflare call (#347 GAP 3).
    Zone name matches the test dns_zone so the fqdn-containment preflight passes.
    """
    gw = MagicMock()
    gw.get_zone_name.return_value = Ok("test.example.com")
    gw.reconcile_records.return_value = ReconcileOutcome(applied=[], error=None)
    gw.delete_owned_records.return_value = Ok([])
    gw.confirm_no_owned_records.return_value = Ok(True)
    return gw


def _create_deployment(status: str = "pending", external_node_id: str = "") -> NodeDeployment:
    """Create a minimal NodeDeployment for pipeline tests."""
    provider, _ = CloudProvider.objects.get_or_create(
        code="TST",
        defaults={
            "name": "Test Provider",
            "provider_type": "hetzner",
            "is_active": True,
            "credential_identifier": "test-cred",
        },
    )
    region, _ = NodeRegion.objects.get_or_create(
        provider=provider,
        normalized_code="tst1",
        defaults={
            "name": "Test Region",
            "provider_region_id": "tst1",
            "country_code": "de",
            "city": "Test",
            "is_active": True,
        },
    )
    size, _ = NodeSize.objects.get_or_create(
        provider=provider,
        provider_type_id="cx11",
        defaults={
            "name": "TEST",
            "display_name": "Test Size",
            "vcpus": 1,
            "memory_gb": 2,
            "disk_gb": 20,
            "hourly_cost_eur": "0.0050",
            "monthly_cost_eur": "3.29",
            "is_active": True,
        },
    )
    panel, _ = PanelType.objects.get_or_create(
        panel_type="virtualmin",
        defaults={
            "name": "Virtualmin GPL",
            "ansible_playbook": "virtualmin.yml",
            "version": "7.10.0",
            "is_active": True,
        },
    )
    user, _ = User.objects.get_or_create(
        email="deployer@test.com",
        defaults={"password": "!unusable"},
    )
    next_number = (
        NodeDeployment.objects.filter(environment="dev", node_type="sha", provider=provider, region=region).count() + 1
    )
    deployment = NodeDeployment(
        environment="dev",
        node_type="sha",
        provider=provider,
        region=region,
        node_size=size,
        panel_type=panel,
        hostname=f"dev-sha-tst-de-tst1-{next_number:03d}",
        dns_zone="test.example.com",
        node_number=next_number,
        initiated_by=user,
        status=status,
        external_node_id=external_node_id,
        ipv4_address="1.2.3.4" if status in ("completed", "stopped") else None,
    )
    deployment.save()
    return deployment


def _created_by_token(status: str, server_id: str, token: str) -> NodeDeployment:
    """A deployment whose server was created under ``token``, so that token's answers are proof."""
    deployment = _create_deployment(status, external_node_id=server_id)
    NodeDeployment.objects.filter(pk=deployment.pk).update(
        server_create_state="created", provider_token_fingerprint=provider_token_fingerprint(token)
    )
    deployment.refresh_from_db()
    return deployment


def _teardown_gateway(deployment: NodeDeployment) -> MagicMock:
    """A provider gateway for teardown: nothing else discovered, every delete confirmed."""
    gateway = MagicMock()
    gateway.find_servers_by_label.return_value = Ok([])
    gateway.find_firewalls_by_label.return_value = Ok([])
    gateway.find_ssh_keys_by_label.return_value = Ok([])
    gateway.delete_server.return_value = Ok(True)
    from tests.helpers.teardown_provider import attach_teardown_provider  # noqa: PLC0415

    attach_teardown_provider(gateway, deployment)
    return gateway


def _make_service() -> NodeDeploymentService:
    """Create a NodeDeploymentService with mocked sub-services."""
    with patch("apps.infrastructure.deployment_service.get_ansible_service", return_value=MagicMock()):
        service = NodeDeploymentService()
    service._ssh_manager = MagicMock()
    service._ssh_manager.get_deployment_key.return_value = Ok(
        SSHKeyPair(public_key="ssh-rsa AAAA", private_key="fixture-private-key", fingerprint="fixture")
    )
    service._ssh_manager.delete_deployment_key.return_value = Ok(True)
    service._ansible = MagicMock()
    service._validation = MagicMock()
    service._registration = MagicMock()
    service._registration.verify_provisioned_api.return_value = Ok(True)
    service._node_firewall_rules = MagicMock(return_value=STANDARD_FIREWALL_RULES)
    # The provider orderable check has its own tests (test_deploy_orderable_check).
    service._check_orderable = MagicMock(return_value=Ok(True))
    return service


class TestNodeSSHDatabaseState(TestCase):
    def setUp(self) -> None:
        self.deployment = _create_deployment(status="completed", external_node_id="original-vm")
        self.key = paramiko.RSAKey.generate(2048)
        self.public_key = f"{self.key.get_name()} {self.key.get_base64()}"

    def test_fresh_identity_is_durably_enrolled_once(self) -> None:
        self.deployment.ssh_host_keys = None
        self.deployment.save(update_fields=["ssh_host_keys"])
        with TemporaryDirectory() as directory:
            scan = Path(directory) / "scan"
            scan.write_text(f"1.2.3.4 {self.public_key}\n")
            rendered = trusted_node_known_hosts(self.deployment, MagicMock(return_value=scan))
            rendered.unlink()
        self.deployment.refresh_from_db()
        self.assertEqual(self.deployment.ssh_host_keys, self.public_key)
        self.assertEqual(self.deployment.ssh_port, 22)
        scanner = MagicMock()
        rendered = trusted_node_known_hosts(self.deployment, scanner)
        rendered.unlink()
        scanner.assert_not_called()

    def test_stale_provider_identity_cannot_commit_a_new_port(self) -> None:
        NodeDeployment.objects.filter(pk=self.deployment.pk).update(external_node_id="replacement-vm")
        with self.assertRaisesMessage(ValueError, "identity changed"):
            persist_verified_ssh_port(self.deployment)
        self.deployment.refresh_from_db()
        self.assertEqual(self.deployment.ssh_port, 22)

    def test_verified_port_commit_updates_the_linked_server(self) -> None:
        server = VirtualminServer.objects.create(name="ssh-state-fixture", hostname="node.example.com", api_username="root", encrypted_api_password=b"")
        self.deployment.virtualmin_server = server
        self.deployment.ssh_host_keys = self.public_key
        self.deployment.save(update_fields=["virtualmin_server", "ssh_host_keys"])
        persist_verified_ssh_port(self.deployment)
        self.deployment.refresh_from_db()
        server.refresh_from_db()
        self.assertEqual(self.deployment.ssh_port, 9876)
        self.assertEqual(server.ssh_port, 9876)
        self.assertEqual(server.effective_ssh_port, 9876)


class TestExistingServerSSHKeyPreservation(TestCase):
    def test_retry_retrieves_the_original_key_without_overwriting_the_vault(self) -> None:
        deployment = _create_deployment("pending", external_node_id="existing-vm")
        deployment.ssh_key_credential_id = "original-vault-key"
        deployment.save(update_fields=["ssh_key_credential_id"])
        service = _make_service()
        service._resolve_dns_config = MagicMock(return_value=Ok(("dns-token", "zone")))
        service._ssh_manager.get_deployment_key.return_value = Ok(
            SSHKeyPair(public_key="original-public-key", private_key="original-private-key", fingerprint="original")
        )
        gateway = MagicMock()
        gateway.get_server.return_value = Err("temporary provider failure")
        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment, credentials={"api_token": "provider-token"})
        self.assertTrue(result.is_err())
        service._ssh_manager.get_deployment_key.assert_called_once()
        service._ssh_manager.generate_deployment_key.assert_not_called()
        service._ssh_manager.get_master_key.assert_not_called()
        deployment.refresh_from_db()
        self.assertEqual(deployment.ssh_key_credential_id, "original-vault-key")

    def test_missing_existing_key_fails_before_provider_operations(self) -> None:
        deployment = _create_deployment("pending", external_node_id="existing-vm")
        service = _make_service()
        service._resolve_dns_config = MagicMock(return_value=Ok(("dns-token", "zone")))
        service._ssh_manager.get_deployment_key.return_value = Err("vault unavailable")
        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway") as gateway,
        ):
            result = service.deploy_node(deployment, credentials={"api_token": "provider-token"})
        self.assertTrue(result.is_err())
        self.assertIn("existing", result.unwrap_err().lower())
        service._ssh_manager.generate_deployment_key.assert_not_called()
        service._ssh_manager.get_master_key.assert_not_called()
        gateway.assert_not_called()


class TestSupportedNodeImagePreflight(TestCase):
    def test_a_cached_supported_provider_cannot_bypass_the_current_database_type(self) -> None:
        deployment = _create_deployment("pending")
        self.assertEqual(deployment.provider.provider_type, "hetzner")
        CloudProvider.objects.filter(pk=deployment.provider_id).update(provider_type="aws")
        service = _make_service()
        with patch("apps.infrastructure.deployment_service.get_cloud_gateway") as gateway:
            result = service.deploy_node(deployment, {"api_token": "fixture"})
        self.assertTrue(result.is_err())
        self.assertIn("Ubuntu", result.unwrap_err())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "pending")
        self.assertEqual(service._ssh_manager.mock_calls, [])
        gateway.assert_not_called()

    def test_missing_or_invalid_operator_keys_block_both_entrypoints_before_writes(self) -> None:
        from apps.audit.models import AuditEvent  # noqa: PLC0415 -- Persisted side-effect assertion.

        with TemporaryDirectory() as directory:
            key_file = Path(directory) / "operator_keys"
            for contents in (None, "", "not-a-public-key", 'command="echo unsafe" ssh-rsa AAAA'):
                with self.subTest(contents=contents):
                    if contents is not None:
                        key_file.write_text(contents)
                    deployment = _create_deployment("failed", external_node_id="existing-vm")
                    service = _make_service()
                    service._ansible = AnsibleService()
                    before = NodeDeployment.objects.values().get(pk=deployment.pk)
                    log_count, audit_count = NodeDeploymentLog.objects.count(), AuditEvent.objects.count()
                    with (
                        override_settings(PRAHO_SSH_OPERATOR_PUBLIC_KEYS_FILE=str(key_file)),
                        patch("apps.infrastructure.deployment_service.get_cloud_gateway") as gateway,
                    ):
                        for operation in (service.deploy_node, service.retry_deployment):
                            result = operation(deployment, {"api_token": "fixture"})
                            self.assertTrue(result.is_err())
                            self.assertIn("operator public keys", result.unwrap_err())
                        gateway.assert_not_called()
                    self.assertEqual(NodeDeployment.objects.values().get(pk=deployment.pk), before)
                    self.assertEqual(NodeDeploymentLog.objects.count(), log_count)
                    self.assertEqual(AuditEvent.objects.count(), audit_count)
                    self.assertEqual(service._ssh_manager.mock_calls, [])

    def test_unsupported_providers_cannot_mutate_fresh_nodes_or_retries(self) -> None:
        from apps.audit.models import AuditEvent  # noqa: PLC0415 -- Test assertion on persisted side effects.

        for kind in ("aws", "digitalocean", "vultr"):
            for status, external_id in (("pending", ""), ("failed", ""), ("failed", "existing-vm")):
                with self.subTest(provider=kind, status=status, external_id=external_id):
                    deployment = _create_deployment(status, external_node_id=external_id)
                    deployment.provider.provider_type = kind
                    deployment.provider.save(update_fields=["provider_type"])
                    service = _make_service()
                    before = NodeDeployment.objects.values().get(pk=deployment.pk)
                    log_count = NodeDeploymentLog.objects.count()
                    audit_count = AuditEvent.objects.count()
                    progress = MagicMock()
                    with patch("apps.infrastructure.deployment_service.get_cloud_gateway") as gateway:
                        result = service.deploy_node(deployment, {"api_token": "fixture"}, progress_callback=progress)
                        self.assertTrue(result.is_err())
                        self.assertIn("Ubuntu", result.unwrap_err())
                        if status == "failed":
                            retry = service.retry_deployment(deployment, {"api_token": "fixture"})
                            self.assertTrue(retry.is_err())
                            self.assertIn("Ubuntu", retry.unwrap_err())
                        gateway.assert_not_called()
                    self.assertEqual(NodeDeployment.objects.values().get(pk=deployment.pk), before)
                    self.assertEqual(NodeDeploymentLog.objects.count(), log_count)
                    self.assertEqual(AuditEvent.objects.count(), audit_count)
                    self.assertEqual(service._ssh_manager.mock_calls, [])
                    progress.assert_not_called()


# ===========================================================================
# #328-2: deploy_node must reach 'completed' through the full FSM chain
# ===========================================================================


class TestDeployNodeReachesCompletedThroughFSM(TestCase):
    """deploy_node transitions installing_panel -> configuring_backups ->
    validating -> registering -> completed. It previously skipped
    configuring_backups, so transition_to('validating') raised ValidationError
    and every deployment failed at the very end after all paid provisioning."""

    def test_happy_path_reaches_completed(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()
        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))
        service._ansible.get_playbook_order.return_value = ["base.yml", "panel.yml", "harden.yml", "backup.yml"]
        service._ansible.run_playbook.return_value = Ok(MagicMock(success=True, stderr=""))
        service._validation.validate_node.return_value = Ok(MagicMock(all_passed=True, summary="ok"))
        service._registration.register_node.return_value = Ok(MagicMock(id=1))

        gateway = MagicMock()
        gateway.upload_owned_ssh_key.return_value = Ok(SSHKeyResult(key_id="key-1", name="praho-key"))
        gateway.create_firewall.return_value = Ok("fw-1")
        gateway.create_server.return_value = Ok(
            ServerCreateResult(server_id="srv-1", ipv4_address="1.2.3.4", ipv6_address="",
                created_resources=(("primary_ip", "ip-1"),))
        )

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})

        self.assertTrue(result.is_ok(), f"deploy_node happy path must succeed, got {result}")
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "completed")
        gateway.create_firewall.assert_not_called()
        self.assertEqual(gateway.create_server.call_args.args[0].firewall_ids, [])
        self.assertEqual(set(CloudResourceOwnership.objects.filter(deployment=deployment).values_list("kind", "resource_id")),
                         {("server", "srv-1"), ("ssh_key", "key-1"), ("primary_ip", "ip-1")})

    def test_a_failed_playbook_records_its_fatal_task_not_the_leading_warnings(self) -> None:
        # Ansible prints the failing task to stdout; stderr often holds only deprecation warnings.
        deployment = _create_deployment("pending")
        service = _make_service()
        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))
        service._ansible.get_playbook_order.return_value = ["base.yml", "panel.yml"]
        warnings = "[DEPRECATION WARNING]: INJECT_FACTS_AS_VARS default to `True` is deprecated. " * 12
        fatal = 'fatal: [1.2.3.4]: FAILED! => {"msg": "the real reason"}'
        outcomes = {
            "base.yml": AnsibleResult(True, "base.yml", "ok", "", 0),
            "panel.yml": AnsibleResult(False, "panel.yml", f"TASK [Install]\n{fatal}\nPLAY RECAP\n", warnings, 2),
        }
        service._ansible.run_playbook.side_effect = lambda **kwargs: Ok(outcomes[kwargs["playbook"]])
        gateway = MagicMock()
        gateway.upload_owned_ssh_key.return_value = Ok(SSHKeyResult(key_id="key-1", name="praho-key"))
        gateway.create_server.return_value = Ok(
            ServerCreateResult(server_id="srv-1", ipv4_address="1.2.3.4", ipv6_address="", created_resources=())
        )

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})

        self.assertTrue(result.is_err())
        self.assertIn("the real reason", result.unwrap_err())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "failed")
        logged = NodeDeploymentLog.objects.filter(deployment=deployment, level="ERROR").values_list("message", flat=True)
        self.assertTrue(any("the real reason" in message for message in logged), list(logged))

    def test_uncovered_egress_logs_a_warning_and_deployment_still_completes(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()
        registered = MagicMock(id=7)
        service._registration.verify_and_activate.return_value = Ok(registered)
        gateway = TestCredentialSeamWiring._wire_happy_path(service, registered=registered)
        self.assertEqual(deployment.status, "pending")
        self.assertIsNone(deployment.operation_token)
        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
            patch(
                "apps.infrastructure.deployment_service.uncovered_platform_egress",
                return_value=["2a01:4f9:c015:4d96::1"],
                create=True,
            ) as egress,
            self.assertLogs("apps.infrastructure.deployment_service", level="WARNING") as captured,
        ):
            result = service.deploy_node(deployment, credentials={"api_token": "test-token"})
        self.assertTrue(result.is_ok(), result)
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "completed")
        egress.assert_called_once_with()
        warning = NodeDeploymentLog.objects.get(deployment=deployment, level="WARNING")
        self.assertEqual(warning.phase, "init")
        self.assertIn("2a01:4f9:c015:4d96::1", warning.message)
        self.assertIn("firewall drops Platform's connections", warning.message)
        self.assertIn("fails at hardening", warning.message)
        self.assertEqual(
            [line for line in captured.output if warning.message in line],
            [f"WARNING:apps.infrastructure.deployment_service:[Deployment:{deployment.hostname}] {warning.message}"],
        )
        gateway.create_server.assert_called_once()
        service._registration.verify_and_activate.assert_called_once_with(registered)

    def test_blesta_keeps_its_provider_firewall(self) -> None:
        deployment = _create_deployment("pending")
        deployment.panel_type, _ = PanelType.objects.get_or_create(
            panel_type="blesta", defaults={"name": "Blesta", "ansible_playbook": "blesta.yml", "is_active": True}
        )
        deployment.save(update_fields=["panel_type"])
        service = _make_service()
        gateway = TestCredentialSeamWiring._wire_happy_path(service, registered=MagicMock(id=7))
        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})
        self.assertTrue(result.is_ok(), result)
        gateway.create_firewall.assert_called_once()
        self.assertEqual(gateway.create_server.call_args.args[0].firewall_ids, ["fw-1"])
        # ADR-0076: Blesta panel hosts are the one exception to the node LTS.
        self.assertEqual(gateway.create_server.call_args.args[0].image, "ubuntu-24.04")


# ===========================================================================
# #347 GAP 1: deploy provisions a PRAHO-controlled credential, then activates
# ===========================================================================


class TestCredentialSeamWiring(TestCase):
    """The deploy pipeline generates a Virtualmin API credential, hands it to the
    panel playbook via extra_vars, registers with that ACL user (not root), and
    verifies + activates the node."""

    def test_credential_threaded_registered_and_activated(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()
        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))
        service._ansible.get_playbook_order.return_value = ["base.yml", "virtualmin.yml", "harden.yml", "backup.yml"]
        service._ansible.run_playbook.return_value = Ok(MagicMock(success=True, stderr=""))
        service._validation.validate_node.return_value = Ok(MagicMock(all_passed=True, summary="ok"))
        registered = MagicMock(id=7)
        service._registration.register_node.return_value = Ok(registered)
        service._registration.verify_and_activate.return_value = Ok(registered)

        gateway = MagicMock()
        gateway.upload_owned_ssh_key.return_value = Ok(SSHKeyResult(key_id="key-1", name="praho-key"))
        gateway.create_firewall.return_value = Ok("fw-1")
        gateway.create_server.return_value = Ok(
            ServerCreateResult(server_id="srv-1", ipv4_address="1.2.3.4", ipv6_address="")
        )

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})

        self.assertTrue(result.is_ok(), f"deploy_node should succeed, got {result}")
        # #348 finding #6: the credential goes ONLY to the panel playbook (virtualmin.yml), never
        # broadcast to base/harden/backup which don't consume it.
        calls = {c.kwargs["playbook"]: c.kwargs.get("extra_vars") for c in service._ansible.run_playbook.call_args_list}
        panel_extra = calls["virtualmin.yml"]
        self.assertEqual(panel_extra["praho_api_user"], "praho-api")
        self.assertTrue(panel_extra["praho_api_password"], "API password must be generated and threaded")
        for other in ("base.yml", "backup.yml"):
            self.assertIsNone(calls[other], f"the API credential must not reach {other}")
        self.assertEqual(calls["harden.yml"], {"praho_api_user": "praho-api"})
        service._registration.verify_provisioned_api.assert_called_once_with(deployment)
        reg_kwargs = service._registration.register_node.call_args.kwargs
        self.assertEqual(reg_kwargs["admin_username"], "praho-api")
        self.assertEqual(reg_kwargs["admin_password"], panel_extra["praho_api_password"])
        service._registration.verify_and_activate.assert_called_once_with(registered)

    @staticmethod
    def _wire_happy_path(service, *, registered) -> MagicMock:
        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))
        service._ansible.get_playbook_order.return_value = ["base.yml", "virtualmin.yml", "harden.yml", "backup.yml"]
        service._ansible.run_playbook.return_value = Ok(MagicMock(success=True, stderr=""))
        service._validation.validate_node.return_value = Ok(MagicMock(all_passed=True, summary="ok"))
        service._registration.register_node.return_value = Ok(registered)
        gateway = MagicMock()
        gateway.upload_owned_ssh_key.return_value = Ok(SSHKeyResult(key_id="key-1", name="praho-key"))
        gateway.create_firewall.return_value = Ok("fw-1")
        gateway.create_server.return_value = Ok(
            ServerCreateResult(server_id="srv-1", ipv4_address="1.2.3.4", ipv6_address="")
        )
        return gateway

    def test_redeploy_reuses_existing_vault_credential(self) -> None:
        """#348 finding #8: a re-deploy REUSES the node's existing vault credential rather than
        minting a fresh password. create-admin tolerates the already-existing praho-api user without
        resetting it, so a fresh password would desync the node (old pw) from the vault (new pw) and
        401 verify_and_activate. Convergence: the panel + registration use the REUSED vault password."""
        from apps.common.credential_vault import (  # noqa: PLC0415  # local: test-only
            CredentialData,
            CredentialVault,
        )

        deployment = _create_deployment("pending")
        CredentialVault().store_credential(
            CredentialData(
                service_type="virtualmin",
                service_identifier=deployment.fqdn,
                username="praho-api",
                password="REUSED-VAULT-PW",
            )
        )
        service = _make_service()
        registered = MagicMock(id=9)
        service._registration.verify_and_activate.return_value = Ok(registered)
        gateway = self._wire_happy_path(service, registered=registered)

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})

        self.assertTrue(result.is_ok(), f"deploy_node should succeed, got {result}")
        calls = {c.kwargs["playbook"]: c.kwargs.get("extra_vars") for c in service._ansible.run_playbook.call_args_list}
        self.assertEqual(
            calls["virtualmin.yml"]["praho_api_password"],
            "REUSED-VAULT-PW",
            "re-deploy must reuse the existing vault password, not mint a fresh one",
        )
        self.assertEqual(service._registration.register_node.call_args.kwargs["admin_password"], "REUSED-VAULT-PW")

    def test_deploy_completes_even_if_activation_raises(self) -> None:
        """#348 finding #7: verify_and_activate is best-effort. If it RAISES (e.g. a transient DB
        error), the deployment must still COMPLETE (node registered, left disabled) — never be marked
        failed and roll back the paid provisioning work."""
        deployment = _create_deployment("pending")
        service = _make_service()
        registered = MagicMock(id=11)
        service._registration.verify_and_activate.side_effect = RuntimeError("transient db error")
        gateway = self._wire_happy_path(service, registered=registered)

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_dns_gateway", return_value=_ok_dns_gateway()),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=gateway),
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})

        self.assertTrue(result.is_ok(), f"deploy must complete despite activation raising, got {result}")
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "completed")


# ===========================================================================
# H2: Transient errors must NOT clear external_node_id
# ===========================================================================


class TestTransientErrorPreservesExternalId(TestCase):
    """H2: get_server returning Err should not clear external_node_id."""

    def test_transient_error_does_not_clear_external_node_id(self) -> None:
        deployment = _create_deployment("pending", external_node_id="srv-123")
        service = _make_service()

        # SSH key succeeds
        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))

        # Mock SettingsService and cloud gateway
        mock_gateway = MagicMock()
        mock_gateway.get_server.return_value = Err("Connection timeout")

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=mock_gateway),
        ):
            result = service.deploy_node(
                deployment=deployment,
                credentials={"api_token": "test-token"},
            )

        self.assertTrue(result.is_err())
        # The key assertion: external_node_id must NOT be cleared
        deployment.refresh_from_db()
        self.assertEqual(deployment.external_node_id, "srv-123")

    def test_confirmed_not_found_clears_external_node_id(self) -> None:
        """When get_server returns Ok(None), it's safe to clear external_node_id.

        Only under the token that created the server: another token's "not found" proves nothing.
        """
        deployment = _create_deployment("pending", external_node_id="srv-456")
        NodeDeployment.objects.filter(pk=deployment.pk).update(
            provider_token_fingerprint=provider_token_fingerprint("test-token")
        )
        deployment.refresh_from_db()
        service = _make_service()

        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))

        mock_gateway = MagicMock()
        # Ok(None) = server confirmed not found
        mock_gateway.get_server.return_value = Ok(None)
        # Make upload_owned_ssh_key fail so we can check external_node_id was cleared
        mock_gateway.upload_owned_ssh_key.return_value = Err("key upload failed")

        with (
            patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True),
            patch("apps.infrastructure.deployment_service.get_cloud_gateway", return_value=mock_gateway),
        ):
            service.deploy_node(
                deployment=deployment,
                credentials={"api_token": "test-token"},
            )

        deployment.refresh_from_db()
        # external_node_id should be cleared since server was confirmed gone
        self.assertEqual(deployment.external_node_id, "")


# ===========================================================================
# H4: retry_deployment must use state machine
# ===========================================================================


class TestRetryDeploymentUsesStateMachine(TestCase):
    """H4: retry_deployment must use transition_to, not direct status assignment."""

    def test_retry_transitions_via_state_machine(self) -> None:
        deployment = _create_deployment("failed")
        service = _make_service()

        # SSH key fails to keep the test short
        service._ssh_manager.generate_deployment_key.return_value = Err("SSH not available")
        service._ssh_manager.get_master_key.return_value = Err("No master key")

        with patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True):
            result = service.retry_deployment(
                deployment=deployment,
                credentials={"api_token": "test"},
            )

        # Should have gone through transition_to("pending") first
        self.assertTrue(result.is_err())
        deployment.refresh_from_db()
        # After SSH failure, should be back in failed state
        self.assertEqual(deployment.status, "failed")
        # Retry count should have incremented
        self.assertEqual(deployment.retry_count, 1)

    def test_retry_rejects_non_failed_deployment(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()

        result = service.retry_deployment(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Can only retry failed", result.unwrap_err())


# ===========================================================================
# H5: stop_node/start_node must use state machine
# ===========================================================================


class TestStopNodeUsesStateMachine(TestCase):
    """H5: stop_node must use transition_to instead of direct status assignment."""

    @patch("apps.infrastructure.deployment_service.run_provider_command")
    def test_stop_uses_transition_to(self, mock_run_cmd: MagicMock) -> None:
        deployment = _create_deployment("completed", external_node_id="state-machine-stop-fixture")
        service = _make_service()

        mock_run_cmd.return_value = Ok(MagicMock(success=True))

        result = service.stop_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_ok())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "stopped")

    def test_stop_rejects_pending(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()

        result = service.stop_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Can only stop", result.unwrap_err())

    @patch("apps.infrastructure.deployment_service.run_provider_command")
    def test_stop_already_stopped_is_ok(self, mock_run_cmd: MagicMock) -> None:
        deployment = _create_deployment("stopped")
        service = _make_service()

        result = service.stop_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_ok())
        # Should not have called the provider
        mock_run_cmd.assert_not_called()


class TestStartNodeUsesStateMachine(TestCase):
    """H5: start_node must use transition_to instead of direct status assignment."""

    @patch("apps.infrastructure.deployment_service.run_provider_command")
    def test_start_uses_transition_to(self, mock_run_cmd: MagicMock) -> None:
        deployment = _create_deployment("stopped", external_node_id="state-machine-start-fixture")
        service = _make_service()

        mock_run_cmd.return_value = Ok(MagicMock(success=True))

        result = service.start_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_ok())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "completed")

    def test_start_rejects_completed(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()

        result = service.start_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Can only start stopped", result.unwrap_err())


# ===========================================================================
# H6: destroy_node TOCTOU — must use select_for_update
# ===========================================================================


class TestDestroyNodeAtomicTransition(TestCase):
    """H6: destroy_node must use atomic check-and-transition."""

    @patch("apps.infrastructure.deployment_service.run_provider_command")
    def test_destroy_completed_succeeds(self, mock_run_cmd: MagicMock) -> None:
        deployment = _created_by_token("completed", "srv-1", "test")
        service = _make_service()
        service._registration.unregister_node.return_value = Ok(True)

        mock_gateway = _teardown_gateway(deployment)

        with patch("apps.infrastructure.node_teardown.get_cloud_gateway", return_value=mock_gateway):
            result = service.destroy_node(
                deployment=deployment,
                credentials={"api_token": "test"},
            )

        self.assertTrue(result.is_ok())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "destroyed")

    @patch("apps.infrastructure.deployment_service.run_provider_command")
    def test_destroy_stopped_succeeds(self, mock_run_cmd: MagicMock) -> None:
        deployment = _created_by_token("stopped", "srv-2", "test")
        service = _make_service()
        service._registration.unregister_node.return_value = Ok(True)

        mock_gateway = _teardown_gateway(deployment)

        with patch("apps.infrastructure.node_teardown.get_cloud_gateway", return_value=mock_gateway):
            result = service.destroy_node(
                deployment=deployment,
                credentials={"api_token": "test"},
            )

        self.assertTrue(result.is_ok())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "destroyed")

    def test_destroy_pending_rejected(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()

        result = service.destroy_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Cannot destroy", result.unwrap_err())

    def test_destroy_already_destroying_rejected(self) -> None:
        deployment = _create_deployment("destroying")
        service = _make_service()

        result = service.destroy_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Cannot destroy", result.unwrap_err())

    def test_destroy_pins_renamed_vault_key_deletion_method_signature(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()

        result = service.destroy_node(deployment=deployment, credentials={})

        self.assertTrue(result.is_ok())
        service._ssh_manager.delete_deployment_key.assert_called_once_with(deployment, user=None)

    def test_destroy_fails_closed_when_vault_key_revocation_fails(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()
        service._ssh_manager.delete_deployment_key.return_value = Err("vault unavailable")

        result = service.destroy_node(deployment=deployment, credentials={})

        self.assertTrue(result.is_err())
        self.assertIn("vault unavailable", result.unwrap_err())
        deployment.refresh_from_db()
        self.assertNotEqual(deployment.status, "destroyed")


# ===========================================================================
# H7: can_be_destroyed includes "stopped"
# ===========================================================================


class TestCanBeDestroyedIncludesStopped(TestCase):
    """H7: can_be_destroyed must return True for stopped deployments."""

    def test_completed_can_be_destroyed(self) -> None:
        deployment = _create_deployment("completed")
        self.assertTrue(deployment.can_be_destroyed)

    def test_failed_can_be_destroyed(self) -> None:
        deployment = _create_deployment("failed")
        self.assertTrue(deployment.can_be_destroyed)

    def test_stopped_can_be_destroyed(self) -> None:
        deployment = _create_deployment("stopped")
        self.assertTrue(deployment.can_be_destroyed)

    def test_pending_cannot_be_destroyed(self) -> None:
        deployment = _create_deployment("pending")
        self.assertFalse(deployment.can_be_destroyed)

    def test_destroyed_cannot_be_destroyed(self) -> None:
        deployment = _create_deployment("destroyed")
        self.assertFalse(deployment.can_be_destroyed)


# ===========================================================================
# H8: unwrap() must have is_err() guard
# ===========================================================================


class TestUnwrapWithErrGuard(TestCase):
    """H8: get_master_public_key().unwrap() must check is_err() first."""

    def test_master_public_key_error_handled(self) -> None:
        """If both generate_key and get_master_public_key fail, error is returned gracefully."""
        deployment = _create_deployment("pending")
        service = _make_service()

        service._ssh_manager.generate_deployment_key.return_value = Err("key gen failed")
        service._ssh_manager.get_master_key.return_value = Ok("master-key")
        service._ssh_manager.get_master_public_key.return_value = Err("public key unavailable")

        with patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True):
            result = service.deploy_node(
                deployment=deployment,
                credentials={"api_token": "test"},
            )

        self.assertTrue(result.is_err())
        # Should NOT raise an exception — should return Err gracefully
        self.assertIn("SSH key generation failed", result.unwrap_err())


# ===========================================================================
# H17: _mark_failed accepts and passes audit context
# ===========================================================================


class TestMarkFailedAuditContext(TestCase):
    """H17: _mark_failed must accept and forward audit context."""

    @patch("apps.infrastructure.deployment_service.InfrastructureAuditService.log_deployment_failed")
    def test_mark_failed_passes_audit_context(self, mock_log_failed: MagicMock) -> None:
        deployment = _create_deployment("provisioning_node")
        service = _make_service()
        user, _ = User.objects.get_or_create(email="admin@test.com", defaults={"password": "!unusable"})
        ctx = InfrastructureAuditContext(user=user)

        service._mark_failed(deployment, "test error", stage="ssh_key", audit_ctx=ctx)

        mock_log_failed.assert_called_once()
        call_kwargs = mock_log_failed.call_args
        self.assertEqual(call_kwargs.kwargs.get("context"), ctx)

    @patch("apps.infrastructure.deployment_service.InfrastructureAuditService.log_deployment_failed")
    def test_mark_failed_without_context_still_works(self, mock_log_failed: MagicMock) -> None:
        deployment = _create_deployment("provisioning_node")
        service = _make_service()

        service._mark_failed(deployment, "test error")

        mock_log_failed.assert_called_once()
        call_kwargs = mock_log_failed.call_args
        # context should be None (no user info)
        self.assertIsNone(call_kwargs.kwargs.get("context"))

    def test_mark_failed_creates_log_entry(self) -> None:
        deployment = _create_deployment("provisioning_node")
        service = _make_service()

        service._mark_failed(deployment, "something broke", stage="provision_server")

        log = NodeDeploymentLog.objects.filter(deployment=deployment, level="ERROR").first()
        self.assertIsNotNone(log)
        self.assertIn("something broke", log.message)
        self.assertEqual(log.phase, "provision_server")


# ===========================================================================
# Deploy pipeline: status checks and early exits
# ===========================================================================


class TestDeployNodeStatusChecks(TestCase):
    """Deploy node rejects invalid starting states."""

    def test_deploy_rejects_completed(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()

        result = service.deploy_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Cannot deploy", result.unwrap_err())

    def test_deploy_rejects_destroying(self) -> None:
        deployment = _create_deployment("destroying")
        service = _make_service()

        result = service.deploy_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())

    @patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=False)
    def test_deploy_disabled_in_settings(self, mock_setting: MagicMock) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()

        result = service.deploy_node(
            deployment=deployment,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("disabled", result.unwrap_err())


class TestDeploymentFqdnPreflight(TestCase):
    """Deployment must fail closed before any mutation when its FQDN is unusable."""

    def test_deploy_rejects_blank_dns_zone_before_state_or_external_mutation(self) -> None:
        deployment = _create_deployment("pending")
        deployment.dns_zone = ""
        deployment.save(update_fields=["dns_zone", "updated_at"])
        service = _make_service()

        with patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test"})

        self.assertTrue(result.is_err())
        self.assertIn("node_deployment.dns_default_zone", result.unwrap_err())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "pending")
        self.assertFalse(NodeDeploymentLog.objects.filter(deployment=deployment).exists())
        service._ssh_manager.generate_deployment_key.assert_not_called()

    def test_deploy_rejects_malformed_dns_zone_before_state_transition(self) -> None:
        deployment = _create_deployment("pending")
        deployment.dns_zone = "bad..example.com"
        deployment.save(update_fields=["dns_zone", "updated_at"])
        service = _make_service()

        with patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test"})

        self.assertTrue(result.is_err())
        self.assertIn("DNS zone is invalid", result.unwrap_err())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "pending")

    def test_retry_rejects_blank_dns_zone_without_consuming_retry(self) -> None:
        deployment = _create_deployment("failed")
        deployment.dns_zone = ""
        deployment.save(update_fields=["dns_zone", "updated_at"])
        service = _make_service()

        result = service.retry_deployment(deployment=deployment, credentials={"api_token": "test"})

        self.assertTrue(result.is_err())
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "failed")
        self.assertEqual(deployment.retry_count, 0)

    def test_creation_form_rejects_blank_deployment_zone(self) -> None:
        deployment = _create_deployment("pending")
        form = NodeDeploymentForm(
            data={
                "environment": deployment.environment,
                "node_type": deployment.node_type,
                "provider": deployment.provider_id,
                "region": deployment.region_id,
                "node_size": deployment.node_size_id,
                "panel_type": deployment.panel_type_id,
                "display_name": "Guarded node",
                "backup_enabled": True,
            },
            dns_zone="",
        )

        self.assertFalse(form.is_valid())
        self.assertIn("node_deployment.dns_default_zone", str(form.non_field_errors()))

    def test_creation_form_rejects_zone_too_long_for_generated_hostname(self) -> None:
        deployment = _create_deployment("pending")
        dns_zone = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 38}"
        form = NodeDeploymentForm(
            data={
                "environment": deployment.environment,
                "node_type": deployment.node_type,
                "provider": deployment.provider_id,
                "region": deployment.region_id,
                "node_size": deployment.node_size_id,
                "panel_type": deployment.panel_type_id,
                "display_name": "Guarded node",
                "backup_enabled": True,
            },
            dns_zone=dns_zone,
        )

        self.assertFalse(form.is_valid())
        self.assertIn("too long", str(form.non_field_errors()))


class TestDeployNodeNoApiToken(TestCase):
    """Deploy node requires an API token."""

    def test_deploy_no_api_token(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()

        service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))

        with patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True):
            result = service.deploy_node(
                deployment=deployment,
                credentials={},
            )

        self.assertTrue(result.is_err())
        self.assertIn("No API token", result.unwrap_err())


# ===========================================================================
# Reboot, upgrade, maintenance: status checks
# ===========================================================================


class TestUpgradeNodeStatusCheck(TestCase):
    """upgrade_node_size only works on completed deployments."""

    def test_upgrade_rejects_pending(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()

        result = service.upgrade_node_size(
            deployment=deployment,
            new_size=deployment.node_size,
            credentials={"api_token": "test"},
        )

        self.assertTrue(result.is_err())
        self.assertIn("Can only upgrade completed", result.unwrap_err())


class TestMaintenanceStatusCheck(TestCase):
    """run_maintenance only works on completed deployments."""

    def test_maintenance_rejects_stopped(self) -> None:
        deployment = _create_deployment("stopped")
        service = _make_service()

        result = service.run_maintenance(
            deployment=deployment,
        )

        self.assertTrue(result.is_err())
        self.assertIn("Can only run maintenance on completed", result.unwrap_err())

    def test_security_action_maps_to_panel_owned_playbook(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()
        service._ansible.run_playbook.return_value = Ok(MagicMock(success=True))

        result = service.run_maintenance(deployment=deployment, playbooks=["security"])

        self.assertTrue(result.is_ok())
        service._ansible.run_playbook.assert_called_once_with(
            deployment=deployment,
            playbook="virtualmin_harden.yml",
            extra_vars=None,
        )

    def test_unknown_maintenance_action_is_rejected_before_ansible(self) -> None:
        deployment = _create_deployment("completed")
        service = _make_service()

        result = service.run_maintenance(deployment=deployment, playbooks=["../ansible.cfg"])

        self.assertTrue(result.is_err())
        self.assertIn("Unsupported maintenance action", result.unwrap_err())
        service._ansible.run_playbook.assert_not_called()


class TestDestroyClearsExternalIdForRetryIdempotency(TestCase):
    """MEDIUM-4: after the cloud VM is deleted, external_node_id must be cleared
    so a destroy retry (triggered by a later vault-revocation failure) does not
    re-invoke delete_server against an already-deleted VM."""

    def test_destroy_clears_external_node_id_after_cloud_deletion(self) -> None:
        deployment = _created_by_token("completed", "srv-123", "tok")
        service = _make_service()
        # Vault revocation FAILS after cloud deletion succeeds -> destroy returns Err.
        service._ssh_manager.delete_deployment_key.return_value = Err("vault unavailable")

        mock_gateway = _teardown_gateway(deployment)

        with patch("apps.infrastructure.node_teardown.get_cloud_gateway", return_value=mock_gateway):
            result = service.destroy_node(deployment, credentials={"api_token": "tok"})

        self.assertTrue(result.is_err())
        mock_gateway.delete_server.assert_called_once_with("srv-123")
        deployment.refresh_from_db()
        self.assertEqual(deployment.external_node_id, "")
        self.assertEqual(deployment.status, "destroying")  # resumed by the stale-destroying sweep


class TestSshKeyFallbackAggregateRetriability(TestCase):
    """An ambiguous key-generation mutation must keep the compound deploy result
    UNKNOWN — a RETRIABLE fallback failure must not mask it into a replay that
    generates the key a second time (#253/#254)."""

    def test_unknown_keygen_then_retriable_fallback_stays_unknown(self) -> None:
        deployment = _create_deployment("pending")
        service = _make_service()
        # The key-gen MUTATION timed out ambiguously — the key may exist.
        service._ssh_manager.generate_deployment_key.return_value = Err(
            "ssh key generation timed out", retriability=Retriability.UNKNOWN
        )
        # The fallback fails with a retriable signal that must NOT win.
        service._ssh_manager.get_master_key.return_value = Err(
            "master key store rate limited", retriability=Retriability.RETRIABLE
        )

        with patch("apps.infrastructure.deployment_service.SettingsService.get_setting", return_value=True):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test"})

        self.assertTrue(result.is_err())
        self.assertEqual(result.retriability, Retriability.UNKNOWN)
