# PRAHO Ansible Infrastructure

Ansible playbooks and roles for automated Virtualmin GPL installation and server configuration.

## Structure

`playbooks/virtualmin_usage.yml` installs the private usage collector on existing
nodes; `virtualmin.yml` includes the same tasks for new nodes. It preserves normal
access logs and existing Virtualmin hooks, validates Apache before reload and enables
the hourly root timer. `virtualmin_usage_read.yml` is the fixed, bounded cached export
used by Platform's enrolled SSH transport. It does not scan files during a web request.
Enable Platform polling only after verifying the collector (ADR-0068 and the deployment
guide). Helper state/logs are root-only and outside account backup homes.

```
ansible/
├── ansible.cfg                  # Ansible configuration
├── requirements.yml             # Ansible Galaxy dependencies
├── group_vars/
│   └── all.yml                  # Global variables
├── inventory/
│   └── (dynamic inventory from PRAHO)
├── playbooks/
│   ├── common_base.yml          # Base server setup
│   ├── virtualmin.yml           # Virtualmin GPL installation
│   ├── virtualmin_harden.yml    # Security hardening
│   └── virtualmin_backup.yml    # Backup configuration
└── templates/
    ├── 50unattended-upgrades.j2 # Auto-updates configuration
    └── s3_backup_sync.sh.j2     # Offsite copy of the local archives
```

## Playbook Execution Order

For a new node deployment, playbooks are executed in this order:

1. **common_base.yml** - Basic server configuration
   - Package updates and installation
   - Hostname and timezone setup
   - SSH hardening
   - Swap configuration

2. **virtualmin.yml** - Virtualmin GPL installation
   - Downloads and runs install script
   - Sets the default addresses (`defip`), the PHP-FPM limits and the PRAHO feature set
   - Creates the PRAHO API user (`files/praho-webmin-api-user.pl`)
   - Sets PHP defaults in `/etc/php/<ver>/fpm/conf.d/99-praho.ini`; `php.ini` keeps the packaged values
   - Generates Let's Encrypt certificate

3. **virtualmin_harden.yml** - Security hardening
   - Removes unused authentication services, including fail2ban. Brute-force detection comes only from
     CrowdSec, which is enabled separately: select the node's CrowdSec profile, then deploy and qualify the
     role as in `docs/security/crowdsec-operations.md`
   - UFW firewall: SSH (22) and Webmin (10000) only from `node_admin_allowed_cidrs`;
     web, mail, FTP, DNS and Usermin open; refuses an empty allowlist (ADR-0060)
   - Automatic security updates
   - Network sysctls in `/etc/sysctl.d/99-praho-net.conf` (never `/etc/sysctl.conf`)
   - The tenant isolation baseline (`virtualmin_tenant_baseline.yml`, ADR-0078):
     - installs `praho-tenant-policy` and converges every account: owner shell `/bin/false`, neutral GECOS,
       no CGI, narrowed `.htaccess` overrides, a confined PHP-FPM pool and private logs;
     - sets `/home` 0711, Apache `UMask=0027`, and dpkg statoverrides on the named SUID binaries;
     - adds the kernel tier on real hosts only (it is skipped in containers);
     - installs the repair path unit and the 15-minute retry timer, then requires the `check` report to pass.
       A second run reports `changed=0`.

Every package-mutating node playbook pauses the apt timers through the `apt-pause` role and gives each apt task
`lock_timeout: 600`. A run that stops is resumed by the timer it armed (ADR-0078).

4. **virtualmin_backup.yml** - Backup setup
   - Local backup directory creation
   - A real Virtualmin scheduled backup (`virtualmin create-scheduled-backup`):
     all servers, full, never differential
   - Removes the `sched` file and `backup_*` keys earlier versions wrote
   - Cleanup cron job for retention

### /etc history (etckeeper, ADR-0077)

`common_base.yml` installs the shared `etckeeper` role (`deploy/ansible/roles/etckeeper`). The role keeps `/etc` in a
root-only git history with apt pre/post and daily commits, ignores every private-key file, and keeps any other key
out through a commit guard that reports it. Every mutating playbook in `AnsibleService.ALLOWED_PLAYBOOKS` brackets its run: it commits
`praho: before <playbook> <run id>` after its preflight refusals, and `praho: <playbook> <run id>` at the end. The
three read-only playbooks never commit. Platform logs the run id with each run (`Running: … (run <id>)`), and
`/var/lib/praho-etckeeper/journal` on the node maps it to the run's commit span. The brackets are no-ops until the
role has run (the first deploy's firewall and SSH runs, imported servers) and in check mode. A new mutating playbook
must add both tasks: `tests/provisioning/test_etckeeper_playbook_hooks.py` fails until it does.

## Variables

### Required Variables

These are typically passed from the NodeDeploymentService:

```yaml
# Deployment identification
deployment_id: "12345"
inventory_hostname: "prd-sha-het-de-fsn1-001"

# Backup settings
backup_enabled: true
backup_storage: "local"  # or "s3" (TODO)
backup_retention_days: 7
backup_schedule: "0 2 * * *"
```

### Default Variables (group_vars/all.yml)

```yaml
# System
system_timezone: "Europe/Bucharest"
system_swap_size_mb: 2048

# SSH
ssh_permit_root_login: "prohibit-password"
ssh_password_authentication: false

# PHP: the distribution PHP of Ubuntu 26.04 (ADR-0076)
php_default_version: "8.5"
php_memory_limit: "256M"
```

### Blesta panel hosts

`blesta.yml` runs on Ubuntu 24.04 with PHP 8.3 (ADR-0076) and needs `blesta_ioncube_sha256`, the sha256 of the
ionCube loader archive an operator reviewed. It has no default; set it in `group_vars/all.yml` following the pinning
procedure in ADR-0076. Without it, or when the downloaded archive no longer matches, the play stops before installing
anything.

## Installation

Install Galaxy dependencies:

```bash
ansible-galaxy install -r requirements.yml
```

## Manual Testing

```bash
# Run against a specific host
ansible-playbook playbooks/common_base.yml -i "192.168.1.100," \
    --user root --private-key ~/.ssh/deployment_key \
    -e "inventory_hostname=test-server"

# Run full deployment
ansible-playbook playbooks/common_base.yml \
    playbooks/virtualmin.yml \
    playbooks/virtualmin_harden.yml \
    playbooks/virtualmin_backup.yml \
    -i "192.168.1.100," --user root --private-key ~/.ssh/deployment_key
```

## Pinned Versions

Virtualmin and Webmin versions are pinned in `playbooks/virtualmin.yml`:

```yaml
vars:
  virtualmin_version: "7.10.0"
  webmin_version: "2.105"
```

Update these when upgrading to new versions. Test thoroughly before deploying.

## Security Considerations

- Root login is key-only (no password)
- SSH password authentication is disabled
- Once CrowdSec is enabled and qualified on a node (`docs/security/crowdsec-operations.md`), it detects SSH,
  Webmin and Apache attacks; this sequence alone installs no brute-force protection. Blesta panel nodes keep
  an inline fail2ban jail
- UFW provides host-level firewall (backup to cloud firewall)
- Accounts are isolated from each other (ADR-0078). They cannot run CGI or shells, cannot read other homes or logs,
  and cannot list `/home`. On real hosts they also cannot see other accounts' processes. PHP stays inside the
  account's home
- Automatic security updates enabled
- Let's Encrypt certificate for Webmin HTTPS
- `/etc` history is root-only and never leaves the node through PRAHO. It holds password history (Virtualmin domain
  files, `shadow`) but no private keys; provider disk snapshots contain it like the rest of `/etc` (ADR-0077)

## TODO

- [ ] S3 backup destination support
- [ ] Multi-PHP version installation
- [ ] Custom firewall rules via variables
- [ ] Prometheus/Grafana monitoring integration
