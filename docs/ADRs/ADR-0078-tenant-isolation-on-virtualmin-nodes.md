# ADR-0078: Tenant Isolation on Virtualmin Nodes

## Status

**Accepted** — 2026-12-19 (#771, the node baseline), amended 2026-12-20 (lifecycle verification, legacy admission
withdrawn). Shared with #772, which builds on the same profile and report. Not yet proven: the kernel tier on a real
host (see "Not yet built").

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
- `check` prints one JSON report and changes nothing; `check-node` prints the same report with no account's drift folded
  in, the node's own verdicts;
- `mark-dirty` only records an account id.

Virtualmin's `post_command` dispatcher (`praho-usage-hook`, extended, never replaced) calls `mark-dirty` on every
native change. It also queues one /etc history marker for the etckeeper role (ADR-0077 §7). Both lines only record and
return. The tenant program pins the dispatcher's bytes, so a new dispatcher ships only through the tenant baseline,
with the program that pins it. A standalone usage run keeps a tenant node's installed dispatcher. A systemd path unit converges dirty accounts within seconds. A 15-minute timer re-queues failed accounts
and accounts whose logs Apache or logrotate recreated, since those fire no event. Failures are durable state, never
silent drift.

`converge-all` exits 1 when only accounts failed (each one is recorded as that account's failed repair) and 2 for the
node's own failure (an Apache reload still pending). Hardening fails only on the node's own failure and judges its
controls from `check-node`, so one customer's site never stops a node's hardening; the full report still withholds
admission until that account is fixed. Hardening converges the baseline only on a node whose selected profile carries
it: the reviewed transport policy always names that profile, so a re-harden of a base-profile node moves no account.

The node's own repairs (`converge-pending` from the path unit, and hardening's `converge-all`) defer any account a
component move holds still: an ingress fence that is not released, or a component target whose restored vhost is
sealed until activation. Component state that cannot be read holds every account. A deferred repair waits in
`tenant/deferred`, outside the queue the path unit watches. It is logged and counted as awaiting repair, never as
failed. The retry timer queues it again once nothing holds the account. Nothing about a held account is rewritten or
reloaded.

Lock order everywhere: the usage lock, then the tenant lock, then Virtualmin's own locks. A repair waits, bounded, for
an account no other process holds a Virtualmin lock on: a restore fires `post_command` while it still holds the vhost.

Among Virtualmin's own locks a repair never holds one while it waits for another (no hold-and-wait). No order between
them is safe, because Virtualmin takes an account's domain lock and the user-database locks (`/etc/passwd`, `shadow`,
`group`, `gshadow`) in both orders:

- `obtain_lock_unix()` takes the domain lock first: it calls `obtain_lock_anything()`, which calls `lock_domain()`,
  and only then `lock_user_files` (Virtualmin 8.3.0, `feature-unix.pl:1269-1274`,
  `virtual-server-lib-funcs.pl:20457-20460`). PRAHO's recovery helper does the same
  (`praho-recovery-credentials.pl:83,90`).
- A restore creating the owner holds the user-database locks before it takes the domain lock (observed on a lab node).

So a repair's only blocking wait is the idle wait, taken while it holds nothing. Every native lock after it is a
try-lock: the holder is looked for first (`test_lock`), and a live holder makes the attempt Contended. A Contended
attempt releases everything it holds, backs off with jitter, and starts again from a fresh read, so the owner is judged
again before any change. Every attempt on an account shares one 180-second budget. A whole repair run shares one 240-second deadline,
60 seconds inside the repair unit's 300-second `TimeoutStartSec`: no account's cooperative wait runs past it, and an
account that cannot start with 10 seconds left goes back to the queue untouched, for the next run the path unit starts.
The 60 seconds are a margin for the last account's site checks, writes and reload, not a hard bound on them (Webmin's
`lock_file` can still block, as below); a run the unit stops anyway is redone from its claims by the next run. A lock that outlasts its budget is a Busy failure, recorded like any other failure, which Platform treats
as transient. The owner's shell and description are changed with `usermod`, which takes shadow's own user-database
lock; its refusal of a held lock is contention, and any other failure records usermod's decoded status and words.
Webmin's `lock_file` has no non-blocking form and waits up to five minutes, so a lock taken between the look and the
call would block inside Webmin. That is a circular wait, not only a stall: Virtualmin's `obtain_lock_web` takes the
domain, then the vhost file, then `httpd.conf`, and an operation on another domain of the same account (a parent's
change reaching its sub-servers) can hold `httpd.conf` while it asks for the domain. So each native lock call after the
look (`lock_domain`, `obtain_lock_web`, and the locks `save_domain_cgi_mode` takes, which the repair takes for it first)
is bounded to three seconds by an alarm. Past it the attempt is Contended and gives back whatever the call had already
taken, with Virtualmin's web-lock counts restored. An alarm that lands between Webmin writing this process's PID and
recording it leaves a lock file naming a live process; this process takes it again on its next attempt, and others see
it free once the run ends. The
owner is not written through Webmin's user API: holding its user-database locks stops usermod, and on Virtualmin 8.3.0
`useradmin::modify_user` drops shadow's reserved ninth field.

### 2. The controls

| Control | What holds it |
|---|---|
| shell | Owners get `/bin/false` (template `defushell`). Disable and enable preserve it through `disabled_shell`. |
| gecos | GECOS is a neutral "Hosting account". Recovery seeds live in a root-only custom field `praho_seed`, never in the description Virtualmin copies into GECOS. |
| cgi | CGI mode none; the `cgi-bin` Directory blocks are removed from templates and existing vhosts; fcgiwrap and suexec are purged; `cgi`, `cgid`, `fcgid`, `suexec` and `userdir` are disabled. |
| htaccess | `AllowOverride AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch` on every site (Indexes: see "Deviations"). An inspection walk, run as the account owner, reports any `.htaccess` (a symlinked one read through its link, as Apache does) that asks for more. |
| php_pool | Each pool sets `open_basedir`, a `disable_functions` list, `allow_url_include`/`expose_php` off, `sys_temp_dir` in the home, `.php`-only, no core dumps, a 120s request limit and `pm = ondemand`. PHP-FPM reloads wait while a component fence is active, and a shared `fpm.lock` stops a fence from starting between the check and the reload. |
| files | `/home` 0711, kept past a reboot by `/etc/tmpfiles.d/home.conf` (it replaces the distribution's `Q /home 0755`); `/var/log` as the distribution sets it, root:root 0755 or Ubuntu's root:syslog 0775 (rsyslog creates its files there), never world-writable and never changed by PRAHO; `/var/log/virtualmin` 0751; and Apache running with `UMask=0027`. |
| logs | Every site's logs are `root:<owner group>` 0640, handed to an account only when no other account's site writes to the same file. |
| suid | dpkg statoverrides strip SUID/SGID from chfn, chsh, newgrp, gpasswd, wall, at and suexec-custom. |
| kernel | Kernel sysctls, `/proc` `hidepid=invisible,gid=proc`, and logind/polkit drop-ins, on real hosts only. Containers report "skipped". apport is purged and `apport.service` masked: it starts after systemd-sysctl and sets `fs.suid_dumpable` back to 2. |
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
that timer or by the next run.

Overlapping runs each hold the pause under their own generation, and the timers come back only when the last holder
releases. Holds live in `/run`, as long as the transient resumes that release them, so a reboot never leaves a hold
nothing will release; the record of what to restore stays durable. A last release that cannot restore keeps a resume
armed. A timer that is masked or not loaded is left alone, and a state systemd cannot report stops the pause.

### 5. Platform verifies each account before it serves

Admission covers the node. Each lifecycle step that makes one account serve also asks the node about that account:
`praho-tenant-policy verify DOMAIN OPERATION IDENTITY`, run through `virtualmin_tenant_verify.yml`
(`apps/provisioning/tenant_verification.py`). The step converges the account under the tenant lock, as a repair does.
It never marks the account dirty, so it never re-triggers the dispatcher. Then it prints one receipt.

Platform accepts the receipt only when all of these hold:

- it names this node's current connection identity, this domain and this operation;
- it has the program's exact keys;
- it says verified, with no drift;
- its node-wide verdicts (`check-node`) all pass. Nothing re-inspects a node on a schedule, so this is how a node
  whose own baseline broke since its inspection (a stopped repair path, a re-enabled CGI module) stops taking
  accounts: the next lifecycle step on it is refused.

Anything else leaves the account inactive: a refusal, a mismatch, a timeout, a transport fault, or a credential
or endpoint that changed during the call. It never counts as verified. The call is bounded at 600 seconds. On the
node, every wait shares one 300-second deadline: the usage lock, then the tenant lock behind the repair the step
itself fired (an ordinary repair waits 30), then an idle account. One converge and the SSH around it follow. Every
worker that runs the gate adds that bound to its budget. The node row is read afresh for each call, so a profile
selected after the caller loaded the node is the one judged.

A receipt that only says the node could not judge yet is not a refusal: its deadline passed on a lock, a native
operation still held the account, or a component fence was being changed. Such a result is retriable:

- a committed target is left as it is and checked again shortly;
- a create or adoption is contained and its job retried, parking for review only once its retries are spent;
- a restore stands, the account waits disabled, and a reconcile brings it back through the gated enable;
- a migration, recovery or component activation is deferred with its target inactive or contained;
- a step that has just enabled something still undoes it.

Nothing is held against the account for it, unless the undo did not take.

**The tenant hold.** An account its node refused carries the refusal in `VirtualminAccount.tenant_hold_reason`
(migration 0049). The field is set only by the tenant gate, by `set_tenant_hold`:

- on an enable the node refused, whether or not the re-disable took;
- on a refused create or adoption;
- on a restore refused or left without its limits;
- on a committed or component target refused before its enable.

A check the node could not answer yet sets nothing, and a restore onto another node leaves the account's own hold
and status alone. Only a passing receipt from the account's node clears it (`verify_account_tenancy`), and only
the hold revision that was there when the check began (`tenant_hold_generation`, advanced by every refusal, even one
with the same reason, migration 0050): a refusal recorded while the check ran is newer evidence, so it stays
and the caller does not enable. A refused enable whose re-disable did not take is recorded `active` with the hold,
so the contain branch disables it. A held account in a component move is activated disabled, and enabled only once
the check passes. Every change is audited as
`tenant_hold_set` or `tenant_hold_cleared`, in the same transaction. No lifecycle writer touches it: suspend, settle, policy records and the
OFF path write `status_message` and `status`, which are for display. While the field is set:

- every enable verifies the account while it is still disabled before it enables anything: the unsuspend and its
  same-job retry, the committed-target reconcile, and a component activation;
- a held account that is still active is disabled by the reconcile's contain branch.

A restore whose domain was disabled is recorded `suspended`, as the node now shows it, so recovery goes through the
verified enable.

| Path | Gate | When verification fails |
|---|---|---|
| Create, including a retry's settlement and a disaster-recovery rebuild (which re-runs create) | after native limits, before the account is active | the domain is kept but disabled, and the job parks in attention |
| Lost-response adoption | before settlement | the domain is disabled and the job parks in attention |
| Enable (unsuspend), first attempt and same-job retry | after `enable-domain`, before the account is active | the domain is disabled again, the job goes to attention, and the account stays suspended |
| Restore, active or suspended, archive or pair | inside restore verification | the restored domain is disabled and the account held (recorded `suspended` when the disable is confirmed), and the restore is uncertain and needs review |
| Migration import and cutover, and recovery | after native limits, before target activation | the migration goes to review, and the target is never activated |
| A committed target enabled again by policy (a hold released or payment arrived while the migration finishes) | before the enable | the target is disabled again if it was enabled, and the reconcile reports the refusal |
| A component (website) migration's target | a new activation is issued disabled (the policy it was meant to have is recorded beside it). Once `target_activate` has released the ingress fence and its checkpoint is committed, with no row locked: a read-only `check-account` pinned to the target's native domain id and owner (a receipt for any other account is refused before anything is written), then, only when the setting `provisioning.component_auto_converge_enabled` is on (default off, read once per activation and recorded with it so every resume keeps the decision), the bounded, etckeeper-bracketed verify converges the account and its receipt is checked against the pin again. With the setting off, drift on the pinned account is a refusal: the target is contained, held and goes to staff review, as this section first said. It stays off by default until the containment redesign (#920: each interruption of a native step, recorded and resumable) replaces the per-round fixes. The node itself does not enforce the pin: it converges whatever account holds the name, and a receipt for another account is refused after the fact and held. Restored `.htaccess` content that asks for more than the baseline (`htaccess_content`) is never converged. A receipt from a program before verify schema 2, which reports that content as plain `htaccess`, never has its `htaccess` drift converged. Only a passing verify lets the guarded policy step enable it, after the policy and the hold are read again. Virtualmin's enable restores what its disable saved (the owner's shell and password, the vhost's override, cron), so the configuration that then serves gets the same pinned `check-account`, with no row locked, after the enable is committed. The guard is then taken again and the lease, the committed account, the pin, the hold and its generation and the policy are read again before the activation counts; bound drift there on the pinned account gets one more pinned check and converge on the enabled target, unlocked, and its verify is the verdict; drift left after it, any other refusal, or a hold that arrived meanwhile is contained like any refusal. A hold that arrives after the verify stops the enable and is contained without being rewritten. An activation issued before this rule keeps the decision it recorded | a failed converge or drift left after it: the target is kept off and held, the activation decision and the node's confirmed activation are kept, and the migration goes to review; the operator resolves the account and the resumed activation converges and verifies again without repeating the node step. An answer the node could not give yet defers the activation, with the target kept off |

No converge or locking verify runs while a row is locked: it can take minutes, and billing, lifecycle and admin
writers would wait behind it. The committed-target reconcile and the component activation commit what they decided,
check, then lock again and re-read ownership, eligibility, other operations, the lease and the policy. They act only on
what is still true. A component target's migration lease spans the check. One exception: a component activation's
guarded policy step (`target_policy`, the enable or a containing disable) is a bounded node call made while holding the
migration and account row locks.

Every disable here counts as done only on the node's explicit success. An ambiguous answer is recorded as not
contained (`re_disabled: false`) for the operator.

A create retry whose intent was revoked takes the existing claim-bound OFF path whatever the verdict. The policy is
read after the node answers. If the intent is restored later, the account must verify before it serves.

Not gated:

- **A converge on a component (website) migration's target before its ingress fence is released.** Its vhost bytes
  are sealed for the fence from restoration to `target_activate`, and a converge then could rewrite them and strand
  the forward-only move. The node defers its own repairs of a sealed target (section 1), and Platform converges it
  only after the release (the row above). The bridge, repoint and committed-target checks stay read-only.
- **Rollback re-enables.** A failed suspend's rollback and a migration rollback's source re-enable restore a state the
  account held, verified, before the failed step.
- **An account hostname's sub-server.** It follows its parent account, whose converge covers every web domain it
  owns.

Two cases are not node receipts:

- A node on a base profile (`virtualmin-web-only-v2`, with or without CrowdSec) has no tenant program. Its admission
  says what it guarantees, so verification returns `skipped: profile`.
- While a hosting-policy execution holds the node, the transport fences every other playbook. Verification then fails
  as "not completed", so the job waits in attention and is never activated.

### 6. Admission comes only from a verified review

Legacy destination admission (`legacy_security_admission`, the `provisioning.enforce_verified_web_nodes` setting) is
withdrawn. A node is a destination only through a verified review whose policy version, identity and evidence digest
match the node as it is now.

New nodes select the tenant profile by default. Existing nodes keep the profile they selected, and with it their
connection identity, so committed work bound to it carries on: in-flight cutovers, bridges, recovery and
notifications. A node without the tenant baseline takes no NEW work, though: `new_destination_refusal` refuses it as
the target of a new account, a migration or a restore until it is moved and hardened. That check reads
the profile only. Moving a node changes
its connection identity, and four things are bound to that identity: a committed cutover waiting to activate, a
component bridge's cleanup authority, a parked hosting-policy execution, and a notification handover. A blanket
relabel would strand each of them. An operator moves each node, in this order:

1. Reconcile the node's operations:
   - let committed cutovers finish;
   - let component bridges be cleaned up;
   - resolve hosting-policy executions;
   - confirm notification ownership.
   The profile selector refuses only while a hardening attempt is unresolved, so this step is the operator's job.
2. Select the tenant profile of the same family (`virtualmin-web-only-v3`, or `virtualmin-web-only-v3+crowdsec-v1`
   with the reviewed CrowdSec digest).
3. Inspect the node's current policy, review and approve the proposed hardening, and apply it. The reviewed apply
   records the verified review itself: confirm the node is `verified_web` and admitted as a destination. A separate
   inspection after the apply would replace that review with an unapproved one.
4. For an enrolled CrowdSec node, reconfigure its Security source in place against the new identity. Approve coverage
   and scenario sharing again, and confirm synchronisation is fresh. A source bound to the old identity is refused,
   not resynchronised.

A tenant node is never moved back to a base profile.

### Deviations from #771

- The `Indexes` override class is granted (with `Options=Indexes`), against the issue's acceptance 4. `DirectoryIndex`
  belongs to that class, and WordPress and most PHP applications set it from `.htaccess`. Directory listings expose
  only what the account already serves.
- Existing nodes are not moved to the tenant profile automatically (section 6).

## Consequences

### Positive

- Accounts cannot run another account's code, read its files or logs, list the accounts, or see their processes.
- Native operations cannot undo the baseline silently: the next event, or at the latest the 15-minute timer,
  repairs it, and a repair that fails withdraws admission.

### Negative

- The first hardening run on an existing node:
  - restarts Apache and PHP-FPM;
  - sets every owner to `/bin/false`;
  - narrows `.htaccess` overrides; a site whose `.htaccess` asks for more (`ExecCGI`, `Includes`) keeps its old
    override and its account is refused, with the evidence, until the file is changed;
  - rewrites every pool.
- WordPress plugins that shell out (ImageMagick through `exec`) stop working.
- A website moved from an imported, never-hardened source is converged on the target as part of its activation: CGI
  is turned off and its PHP pool is restricted there, so a site that depended on either stops working after the move.
  Only a converge that fails or leaves drift sends the move to staff review.
- Hardening refuses a node whose apt blacklist holds anything beyond the three panel packages, or whose upgrade timer
  is disabled.

### Deploying and rolling back

Migration `provisioning.0048_tenant_profile_default_and_no_legacy_admission` makes the tenant profile the default and
drops `legacy_security_admission`. The same release adds `provisioning.0049_virtualminaccount_tenant_hold_reason`
(an empty-default column), `provisioning.0050_virtualminaccount_tenant_hold_generation` (a zero-default column)
and `audit.0027_tenant_hold_actions` (two audit action choices). Both are additive and run
in step 3 with 0048. Deploy order:

1. Hold ordinary lifecycle work: pause the scheduled producers (the reconcile, retry and divergence sweeps, the
   scheduled hosting-limit applications, the scheduled chain backups when enabled, and the dispatch of new migrations; migrations already in flight run to
   completion), let running and queued jobs drain, and resolve pending and attention jobs on each node that will be
   moved, including failed creates awaiting a retry or an ownership review. The security workers stay available for
   step 4.
   Before migrating, list the unfinished operations on every node admitted only by the withdrawn legacy grant
   (no verified review): deferred, parked or in-flight migrations, restores and recoveries. Finish or resolve them
   on the old release; after the migration such a node has no destination authority at all.
2. Stop every old Platform process, web and workers, so nothing reads the server table while its column is dropped.
3. Migrate (0048, 0049, 0050 and the audit migration together), then start Platform and its workers. Existing nodes with a valid verified review keep their base-profile
   selection and keep finishing the work bound to them; they take no new work.
4. Move nodes to the tenant profile one at a time through the reviewed hardening workflow of the new release:
   select the profile, inspect, approve and apply the reviewed hardening, then confirm the node is `verified_web`.
   Only nodes meant to host accounts are moved. A node acknowledged as a source
   only keeps that state; converting it is a separate, approved evacuation. A node that ran an earlier build of this
   baseline is re-hardened the same way. Until it is, its receipts lack node verdicts and are refused: its lifecycle
   steps wait in attention instead of serving unverified.
5. Hardening rotates the node's API credential, which changes its connection identity. Before releasing accounts on
   a re-hardened node, inspect and adopt its quota evidence again, confirm Platform notification ownership, and
   renew its CrowdSec bindings, as for any identity change.
6. Release ordinary lifecycle work and resume the scheduled producers.

Rollback is a forward fix, not a revert. The previous code still reads `legacy_security_admission` and does not
know the tenant profiles, so reverting the code alone breaks every server query, and its hardening cannot serve a
node selected for the tenant profile. A revert would need the reverse migration, which cannot recover the dropped
admission grants, and every tenant selection moved back to a base profile, which would silently downgrade verified
nodes. Neither is supported. A fault in this baseline is fixed by a new release on top of it.

## Not yet built

- The kernel tier on a real host. One entrypoint runs it on an owned, hardened VM:
  `NATIVE_VM_MANIFEST=<manifest> make test-virtualmin-kernel-tier`. It covers sysctls, hidepid with logind and polkit,
  persistence across a reboot, the SUID inventory and the apt-timer collision. Until it has run, these remain
  unproven, and so does the fence's namespace inspection under hidepid.

## References

- #771 (this baseline), #772 (shared profile), #775 (patching), #776 (component fences), #777 (ADR-0077)
- ADR-0029 (drift detection, amended), ADR-0061 (account hostnames)
