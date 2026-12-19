# ADR-0078: Tenant Isolation on Virtualmin Nodes

## Status

**Accepted** — 2026-12-19 (#771, the node baseline). Shared with #772, which builds on the same profile and report.
Not yet built: the Platform-side verification call after create, restore, migration import, enable and recovery,
and the withdrawal of legacy destination authority (see "Not yet built").

## Date

2026-12-19

## Authors

PRAHO maintainers

## Context

A Virtualmin node isolates its customers from each other through two defaults we keep: PHP-FPM runs as the account
owner, and homes are 0750. Measured on a vanilla Virtualmin 8.3 node, the rest was open:

- owners had `/bin/bash`;
- CGI ran through a per-account fcgiwrap;
- `.htaccess` could switch on `ExecCGI`, `Includes` and `Indexes`;
- `/home` was listable and `/proc` showed every account's processes;
- PHP disabled nothing;
- logs were readable by Apache's group;
- the sysctl set covered networking only.

Measurement studies of shared hosting attribute most real compromises to patch cadence, group design, world-readable
files and SUID sprawl. Virtualmin also writes its own state back on create, restore, rename, enable and template
changes, so a one-time hardening run decays.

## Decision

### 1. One node program owns the baseline, and it converges continuously

`/usr/local/libexec/praho-tenant-policy` (root, 0700) is the single owner of the per-account baseline. Its modes:

- `apply-templates` sets PRAHO's raw template keys;
- `converge ID` repairs one account; `converge-pending` and `converge-all` repair many;
- `retry-failed` queues failed accounts again;
- `check` prints one JSON report and changes nothing;
- `mark-dirty` only records an account id.

Virtualmin's `post_command` dispatcher (`praho-usage-hook`, extended, never replaced) calls `mark-dirty` on every
native change. A systemd path unit converges dirty accounts within seconds. A 15-minute timer re-queues failed accounts
and accounts whose logs Apache or logrotate recreated, since those fire no event. Failures are durable state, never
silent drift.

Lock order everywhere: the usage lock, then the tenant lock, then Virtualmin's own locks. A repair waits, bounded, for
an account no other process holds a Virtualmin lock on: a restore fires `post_command` while it still holds the vhost.

### 2. The controls

| Control | What holds it |
|---|---|
| shell | Owners get `/bin/false` (template `defushell`). Disable and enable preserve it through `disabled_shell`. |
| gecos | GECOS is a neutral "Hosting account". Recovery seeds live in a root-only custom field `praho_seed`, never in the description Virtualmin copies into GECOS. |
| cgi | CGI mode none; the `cgi-bin` Directory blocks are removed from templates and existing vhosts; fcgiwrap and suexec are purged; `cgi`, `cgid`, `fcgid`, `suexec` and `userdir` are disabled. |
| htaccess | `AllowOverride AuthConfig FileInfo Limit Options=MultiViews,SymLinksIfOwnerMatch` on every site. An inspection walk, run as the account owner, reports any `.htaccess` (a symlinked one read through its link, as Apache does) that asks for more. |
| php_pool | Each pool sets `open_basedir`, a `disable_functions` list, `allow_url_include`/`expose_php` off, `sys_temp_dir` in the home, `.php`-only, no core dumps, a 120s request limit and `pm = ondemand`. PHP-FPM reloads wait while a component fence is active, and a shared `fpm.lock` stops a fence from starting between the check and the reload. |
| files | `/home` 0711, `/var/log` 0755, `/var/log/virtualmin` 0751, and Apache running with `UMask=0027`. |
| logs | Every site's logs are `root:<owner group>` 0640, handed to an account only when no other account's site writes to the same file. |
| suid | dpkg statoverrides strip SUID/SGID from chfn, chsh, newgrp, gpasswd, wall, at and suexec-custom. |
| kernel | Kernel sysctls, `/proc` `hidepid=invisible,gid=proc`, and logind/polkit drop-ins, on real hosts only. Containers report "skipped". |
| update_safety | Only webmin, virtualmin and usermin are held back. `apt-daily-upgrade.timer` runs, or is paused by a PRAHO run with a resume armed. |
| templates, dispatcher | The template keys and the dispatcher digest match. |

Every package-owned file stays untouched: PRAHO writes drop-ins and Virtualmin keys (`sysctl.d/99-praho-*.conf`,
`php/<ver>/fpm/conf.d/99-praho.ini`, systemd drop-ins).

### 3. Admission reads the report

The tenant profiles `virtualmin-web-only-v3` and `virtualmin-web-only-v3+crowdsec-v1` add one `PRAHO_TENANT_V1`
services row to the node's security evidence. A profile qualifies only when every control passes and no account is in
drift, dirty or failed. Duplicate JSON keys are refused, and drift is bounded to 16 entries of 64 characters. Code
branches on capabilities (`has_crowdsec`, `has_tenant_baseline`), never on one profile string.

The kernel control may be "skipped" only under `virtualmin-web-only-v3+lab-v1`, which only `config.settings.lab`
accepts. A container proof can never confer production destination authority.

### 4. Package runs never race unattended-upgrades

Every package-mutating node entrypoint pauses the apt timers through the shared `apt-pause` role, and every apt task
waits on the dpkg lock (`lock_timeout: 600`).

`praho-apt-pause` records which timers to restore, under one lock, with a generation. It arms a resume timer bound to
that generation before stopping anything, and waits through running oneshot apt jobs. A run that dies is resumed by
that timer or by the next run. A resume from an earlier generation never acts on a later pause.

## Consequences

### Positive

- Accounts cannot run another account's code, read its files or logs, list the accounts, or see their processes.
- Native operations cannot undo the baseline silently: the next event, or at the latest the 15-minute timer,
  repairs it, and a repair that fails withdraws admission.

### Negative

- The first hardening run on an existing node:
  - restarts Apache and PHP-FPM;
  - sets every owner to `/bin/false`;
  - narrows every `.htaccess` override, so sites that asked for `ExecCGI`, `Includes` or `Indexes` answer 500 until
    the file is changed;
  - rewrites every pool.
- WordPress plugins that shell out (ImageMagick through `exec`) stop working.
- Hardening refuses a node whose apt blacklist holds anything beyond the three panel packages, or whose upgrade timer
  is disabled.

## Not yet built

- The Platform-side bounded converge-and-check call after create, restore, migration import, enable, recovery and
  lost-response adoption, which would keep a failed verification from activating.
- The withdrawal of `legacy_security_admission` and of the v2 profiles' destination authority, with test fixtures
  that hold a real verified tenant proof.
- The kernel tier on a real host: written and statically tested only. No VM was approved, so sysctls, hidepid,
  persistence across reboot and the fence's namespace inspection under hidepid remain unproven.

## References

- #771 (this baseline), #772 (shared profile), #775 (patching), #776 (component fences), #777 (ADR-0077)
- ADR-0029 (drift detection, amended), ADR-0061 (account hostnames)
