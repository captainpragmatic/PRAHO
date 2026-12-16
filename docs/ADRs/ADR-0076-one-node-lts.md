# ADR-0076: One Node LTS — Ubuntu 26.04 with the Distribution PHP

## Status

**Accepted** — 2026-12-16 (#781). The node baseline itself was introduced by #849 and #872; this ADR records it,
its one exception and how it is enforced.

## Date

2026-12-16

## Authors

PRAHO maintainers

## Context

Customer hosting nodes are deployed by Platform on Hetzner and configured by the node playbooks. Before #781 the image
came from a dataclass default, a Blesta panel deploy installed `php8.2-*` on whatever image that default named, a wrong
image was refused only by `virtualmin.yml` after the VM, firewall and SSH were already set up, and stale Ubuntu 22.04
selectors survived in provider configuration, the AWS gateway and the legacy Terraform modules.

Blesta is the exception. Blesta 6.x supports PHP 8.2 to 8.4, recommends 8.3 and needs the ionCube Loader v15 or later
(docs.blesta.com, installation requirements and the 6.0.0 release notes). Nothing qualifies it on PHP 8.5, and Ubuntu
26.04 ships only PHP 8.5.

## Decision

**Customer hosting nodes (Virtualmin) run Ubuntu 26.04 with the distribution PHP 8.5. Blesta panel hosts run Ubuntu
24.04 with the distribution PHP 8.3.** That is the only exception.

- **One table chooses the image.** `apps/infrastructure/node_images.py` maps the panel to its image
  (`virtualmin → ubuntu-26.04`, `blesta → ubuntu-24.04`). The deployment preflight resolves the panel once, before any
  provider call, for a fresh deploy, a retry and a redeploy. An unknown panel is refused instead of falling back to
  Virtualmin. The create request carries the image explicitly, and the deploy claim rechecks the panel under its row
  lock, as it rechecks the provider.
- **The hosts check themselves.** `virtualmin.yml` asserts Ubuntu 26.04 and PHP 8.5 before installing, and requires
  the pinned Virtualmin installer's own support text and Ubuntu version case to name 26.04 before it runs (fail closed
  on any other shape). `blesta.yml` asserts Ubuntu 24.04 and PHP 8.3 as its first task.
- **Automatic deployment is Hetzner-only.** Other providers are refused before any bookkeeping, as before. The AWS
  gateway no longer resolves an Ubuntu 22.04 AMI when given a non-AMI image; it refuses. The generic DigitalOcean,
  Vultr and AWS gateway create APIs still accept an explicit image; they are not used for nodes.
- **Legacy Terraform.** The Hetzner module takes a `panel` variable and a lifecycle precondition on the server binds
  it to the same images. It is a precondition, not a variable validation, so destroying existing state is never
  refused (`make test-terraform-legacy` proves both with Terraform 1.5.7). The DigitalOcean, Linode and Vultr modules
  are unsupported for nodes and left unchanged, so their existing state can still be destroyed; their defaults are not
  an approved image selection.

### Change together at the next LTS

`node_images.py`; the `virtualmin.yml` baseline assertion and `php_default_version` in `group_vars/all.yml`; the
installer support check (and the installer pin it reads); `praho_hosting_node.py`, `hosting_node_policy.py` and
`quota_acceptance.py` (their 26.04/8.5 qualification evidence); `crowdsec/tasks/install.yml`; the Hetzner Terraform
module's `panel_images`; the pin guard `tests/infrastructure/test_node_lts_pins.py`. The shared SSH role keeps 24.04 and
26.04, because Platform and Portal hosts use it.

### Qualification route

A new LTS is qualified by a fresh native acceptance run on a provider VM of that image, not by the Docker lab. The
Virtualmin contract suite's lab nodes (vmlab-a/b) stay on Debian 12: they prove Virtualmin's API contract, not the node
OS, and moving them needs the recordings re-made.

### Recovery paths keep their image

Adopting a server that already exists (the deployment label matches) keeps whatever it runs; the in-host assertion is
the backstop. A drift rollback rebuilds from the node's own snapshot, which is its known-good state.

## Consequences

- A Blesta panel host is a 24.04 host until Blesta is qualified on PHP 8.5.
- **Known gap:** `blesta.yml` installs no ionCube Loader. ionCube publishes only a rolling, unversioned Linux archive
  with no checksum or signature, so no verified artifact can be pinned; installing it is an operator step until one
  can be.
- Not done here, tracked on #781: the PHP 8.5 screen for migration intake (no intake app exists yet), non-Hetzner
  26.04 image identifiers, Blesta on PHP 8.5, and the nightly provider-VM acceptance with the WordPress proof.

## Numbering

ADR-0069 to ADR-0073 are reserved by open issues (#784/#785, #786, #778, #779 and #787), so this record is ADR-0076.
