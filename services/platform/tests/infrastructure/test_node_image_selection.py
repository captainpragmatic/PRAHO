"""#781 / ADR-0076: the node image is chosen by the deployment's panel, before any provider call."""

from __future__ import annotations

import argparse
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase

from apps.common.types import Ok
from apps.infrastructure.cloud_gateway import ServerCreateResult, SSHKeyResult
from apps.infrastructure.deployment_lifecycle import provider_token_fingerprint
from apps.infrastructure.management.commands.deploy_node import Command as DeployNodeCommand
from apps.infrastructure.models import NodeDeployment, PanelType
from apps.infrastructure.node_images import NODE_IMAGES
from apps.infrastructure.provider_config import PROVIDER_CONFIG
from tests.infrastructure import test_deployment_service_pipeline as pipeline

GATEWAY = "apps.infrastructure.deployment_service.get_cloud_gateway"
DNS_GATEWAY = "apps.infrastructure.deployment_service.get_dns_gateway"
SETTING = "apps.infrastructure.deployment_service.SettingsService.get_setting"


def _with_panel(deployment: NodeDeployment, panel: str) -> NodeDeployment:
    # A stored value outside PANEL_CHOICES is possible (choices are not a DB constraint).
    deployment.panel_type, _ = PanelType.objects.get_or_create(
        panel_type=panel, defaults={"name": f"Panel {panel}", "ansible_playbook": f"{panel}.yml", "is_active": True}
    )
    deployment.save(update_fields=["panel_type"])
    return deployment


def _happy_gateway() -> MagicMock:
    gateway = MagicMock()
    gateway.upload_owned_ssh_key.return_value = Ok(SSHKeyResult(key_id="key-1", name="praho-key"))
    gateway.create_firewall.return_value = Ok("fw-1")
    gateway.create_server.return_value = Ok(ServerCreateResult(server_id="srv-1", ipv4_address="1.2.3.4"))
    gateway.get_server.return_value = Ok(None)
    return gateway


def _happy_service() -> MagicMock:
    service = pipeline._make_service()
    service._ssh_manager.generate_deployment_key.return_value = Ok(MagicMock(public_key="ssh-rsa AAAA"))
    service._ansible.get_playbook_order.return_value = ["base.yml", "panel.yml", "harden.yml", "backup.yml"]
    service._ansible.run_playbook.return_value = Ok(MagicMock(success=True, stderr=""))
    service._validation.validate_node.return_value = Ok(MagicMock(all_passed=True, summary="ok"))
    service._registration.register_node.return_value = Ok(MagicMock(id=7))
    service._registration.verify_and_activate.return_value = Ok(MagicMock(id=7))
    return service


class NodeImageTableTests(SimpleTestCase):
    def test_each_panel_has_its_qualified_lts(self) -> None:
        self.assertEqual(NODE_IMAGES, {"virtualmin": "ubuntu-26.04", "blesta": "ubuntu-24.04"})

    def test_provider_config_has_no_unread_image_default(self) -> None:
        for provider, config in PROVIDER_CONFIG.items():
            with self.subTest(provider=provider):
                self.assertNotIn("image_default", config)

    def test_deploy_node_command_takes_no_image_option(self) -> None:
        parser = argparse.ArgumentParser()
        DeployNodeCommand().add_arguments(parser)
        self.assertNotIn("--image", parser._option_string_actions)


class PanelImageSelectionTests(TestCase):
    def _deploy(self, deployment: NodeDeployment, gateway: MagicMock, service: MagicMock | None = None) -> object:
        service = service or _happy_service()
        with (
            patch(SETTING, return_value=True),
            patch(DNS_GATEWAY, return_value=pipeline._ok_dns_gateway()),
            patch(GATEWAY, return_value=gateway) as get_gateway,
        ):
            result = service.deploy_node(deployment=deployment, credentials={"api_token": "test-token"})
        self.get_gateway = get_gateway
        return result

    def _assert_panel_image(self, panel: str, image: str) -> None:
        deployment = _with_panel(pipeline._create_deployment("pending"), panel)
        gateway = _happy_gateway()
        service = _happy_service()
        result = self._deploy(deployment, gateway, service)
        self.assertTrue(result.is_ok(), result)
        self.assertEqual(gateway.create_server.call_args.args[0].image, image)
        self.assertEqual(service._ansible.get_playbook_order.call_args.args, (panel,))

    def test_virtualmin_create_request_carries_ubuntu_26_04(self) -> None:
        self._assert_panel_image("virtualmin", "ubuntu-26.04")

    def test_blesta_create_request_carries_ubuntu_24_04(self) -> None:
        self._assert_panel_image("blesta", "ubuntu-24.04")

    def test_replacement_creation_uses_the_same_selection(self) -> None:
        deployment = _with_panel(pipeline._create_deployment("pending", external_node_id="srv-gone"), "blesta")
        NodeDeployment.objects.filter(pk=deployment.pk).update(
            provider_token_fingerprint=provider_token_fingerprint("test-token")
        )
        deployment.refresh_from_db()
        gateway = _happy_gateway()
        result = self._deploy(deployment, gateway)
        self.assertTrue(result.is_ok(), result)
        gateway.get_server.assert_called_once_with("srv-gone")
        self.assertEqual(gateway.create_server.call_args.args[0].image, "ubuntu-24.04")

    def test_unknown_panel_is_refused_before_any_provider_call(self) -> None:
        deployment = _with_panel(pipeline._create_deployment("pending"), "cpanel")
        service = _happy_service()
        result = self._deploy(deployment, _happy_gateway(), service)
        self.assertTrue(result.is_err())
        self.assertIn("cpanel", result.unwrap_err())
        self.assertIn("ADR-0076", result.unwrap_err())
        self.get_gateway.assert_not_called()
        service._ssh_manager.generate_deployment_key.assert_not_called()
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "pending")

    def test_a_panel_changed_after_the_preflight_is_refused_under_the_claim(self) -> None:
        deployment = _with_panel(pipeline._create_deployment("pending"), "virtualmin")
        blesta = _with_panel(pipeline._create_deployment("pending"), "blesta").panel_type
        NodeDeployment.objects.filter(pk=deployment.pk).update(panel_type=deployment.panel_type)
        service = _happy_service()

        def change_panel(*_args: object) -> object:
            NodeDeployment.objects.filter(pk=deployment.pk).update(panel_type=blesta)
            return Ok(True)

        service._check_orderable.side_effect = change_panel
        gateway = _happy_gateway()
        result = self._deploy(deployment, gateway, service)
        self.assertTrue(result.is_err())
        self.assertIn("Panel type changed", result.unwrap_err())
        gateway.create_server.assert_not_called()
        service._ansible.run_playbook.assert_not_called()
        self.assertEqual(NodeDeployment.objects.get(pk=deployment.pk).status, "pending")

    def test_retry_and_redeploy_refuse_an_unknown_panel_before_their_claim(self) -> None:
        deployment = _with_panel(pipeline._create_deployment("failed"), "cpanel")
        service = _happy_service()
        with patch(GATEWAY) as get_gateway:
            retry = service.retry_deployment(deployment=deployment, credentials={"api_token": "t"})
            superuser = pipeline.get_user_model().objects.create_superuser(email="su781@example.com", password="x")
            redeploy = service.redeploy_node(
                deployment=deployment, credentials={"api_token": "t"}, user=superuser, new_size=deployment.node_size
            )
        for result in (retry, redeploy):
            self.assertTrue(result.is_err())
            self.assertIn("ADR-0076", result.unwrap_err())
        get_gateway.assert_not_called()
        deployment.refresh_from_db()
        self.assertEqual(deployment.status, "failed")


class LegacyTerraformConfigTests(TestCase):
    """The deprecated Terraform path binds the panel to its image too (the module's precondition checks the pair)."""

    def test_generated_module_call_carries_the_panel_and_its_image(self) -> None:
        from apps.infrastructure.terraform_service import TerraformService  # noqa: PLC0415 -- deprecated path

        for panel, image in (("virtualmin", "ubuntu-26.04"), ("blesta", "ubuntu-24.04")):
            with self.subTest(panel=panel):
                deployment = _with_panel(pipeline._create_deployment("pending"), panel)
                # Text generation only: the binary is make test-terraform-legacy's concern, not this suite's.
                with patch.object(TerraformService, "_find_terraform", return_value="/nonexistent/terraform"):
                    service = TerraformService()
                main_tf = service._generate_main_tf(
                    deployment, "ssh-ed25519 AAAA", "test.example.com", "zone", {"terraform_module": "hetzner"}
                )
                self.assertRegex(main_tf, rf'\n  panel += "{panel}"\n')
                self.assertRegex(main_tf, rf'\n  server_image += "{image}"\n')


class BlestaMaintenanceTests(TestCase):
    """Existing Blesta hosts keep their maintenance: it never goes through the deployment preflight."""

    def test_security_maintenance_runs_blesta_harden_without_the_preflight(self) -> None:
        deployment = _with_panel(pipeline._create_deployment("completed"), "blesta")
        service = pipeline._make_service()
        service._ansible.run_playbook.return_value = Ok(MagicMock(success=True))
        with patch.object(service, "_deployment_preflight") as preflight:
            result = service.run_maintenance(deployment=deployment, playbooks=["security"])
        self.assertTrue(result.is_ok(), result)
        service._ansible.run_playbook.assert_called_once_with(
            deployment=deployment, playbook="blesta_harden.yml", extra_vars=None
        )
        preflight.assert_not_called()
