# Linode Provider Module for Node Deployment
# Provisions Linode instances with firewall and SSH key authentication

terraform {
  required_providers {
    linode = {
      source  = "linode/linode"
      version = "~> 2.12"
    }
  }
  required_version = ">= 1.5.0"
}

# Configure the Linode Provider
provider "linode" {
  token = var.linode_token
}

# Create SSH key resource from provided public key
resource "linode_sshkey" "node" {
  label   = "${var.hostname}-key"
  ssh_key = var.ssh_public_key
}

# Create the instance
# ADR-0076: no node image is qualified on this provider, so a server is never created here.
locals {
  qualified_node_images = []
}

resource "linode_instance" "node" {
  label           = var.hostname
  image           = var.server_image
  type            = var.type
  region          = var.region
  authorized_keys = [var.ssh_public_key]

  tags = ["praho", "deployment-${var.deployment_id}", "env-${var.environment}", "type-${var.node_type}"]

  lifecycle {
    prevent_destroy = false

    # ADR-0076: node images are qualified on Hetzner only. Refuses creating (and changing) a server here;
    # a destroy never evaluates it, so existing state can still be torn down. Covers var.server_image too.
    precondition {
      condition     = contains(local.qualified_node_images, var.server_image)
      error_message = "node images: Hetzner only (ADR-0076)"
    }
  }
}
