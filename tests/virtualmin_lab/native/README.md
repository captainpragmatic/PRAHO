# Owned Ubuntu native acceptance

These commands use one disposable provider VM, an isolated PostgreSQL database,
and private manifest-bound SSH/vault authority. They never select a fleet or a
customer node. Missing credentials, real test DNS, storage, or native evidence
fail the gate; no container kernel or successful DNS/provider response is substituted.

For the complete paid upgrade, renewal-boundary downgrade, warnings, temporary
relief, restore and migration journey, continue with
[commercial native acceptance](COMMERCIAL_ACCEPTANCE.md) after the foundation
qualification below. That procedure retains this original database and vault and
adds an explicitly owned second node, real Portal authentication and a private
Platform SMTP capture.

Use the root Makefile. Keep `NATIVE_VM_MANIFEST`, `NATIVE_S3_MANIFEST` and
`NATIVE_MAIL_MANIFEST` outside the checkout in a private directory. Export the
approved disposable-project `HCLOUD_TOKEN`, narrow `PRAHO_NATIVE_ADMIN_CIDR`,
`NATIVE_DNS_ZONE`, and `DB_NAME=praho_native_workflow` with its dedicated local
PostgreSQL connection. The database name must start with `praho_native_`.

Keep the original private SSH key and the private `<run>.native-crypto.json`
marker with the manifest. Field encryption, the credential vault and sessions
derive independent keys from that exact original key; the marker also binds the
isolated database name. Replacing or re-encoding the key, changing the database,
or resuming an older bound fixture without this marker refuses startup. Use a
fresh isolated fixture for an older test-key database; there is no automatic
rekey. Cleanup retains the same original crypto authority.

The complete fresh-deployment gate uses **one** VM created by the public Platform
pipeline. Export `PRAHO_NATIVE_LOCATION` and `PRAHO_NATIVE_SERVER_TYPE` explicitly,
plus the approved DNS authority references as `PRAHO_NATIVE_CLOUDFLARE_TOKEN` and
`PRAHO_NATIVE_CLOUDFLARE_ZONE_ID`. Do not print or commit their values. The DNS zone
argument must be the approved disposable zone/subzone inside that provider zone.
Use an otherwise empty isolated native database, not the registration-resume fixture's
database.

Every run spends a production Let's Encrypt certificate on the node's name: the
Virtualmin installer issues it, and no staging path exists. Because the database is
empty, the node is always number `001`, so the name depends only on the location
(`dev-sha-het-de-fsn1-001`, `dev-sha-het-de-nbg1-001`, `dev-sha-het-fi-hel1-001`, and
so on). Let's Encrypt allows five certificates per exact name per seven days. Check a
name's recent issuances (for example on crt.sh or Cert Spotter) before a run, and
choose another `PRAHO_NATIVE_LOCATION` when a name is near the limit.

Run these phases sequentially:

1. `make native-vm-fresh-intent` records only private local intent and an original
   SSH/vault identity. It creates no provider resources. Preserve this key after
   interruption; replacing it would lose access to the encrypted native database.
2. `make native-vm-migrate` initializes the isolated native database.
3. `make native-vm-fresh-deploy` first reads the approved DNS zone and synchronizes
   the real provider catalogue, then invokes `NodeDeploymentService.deploy_node()`
   with the actual provider/DNS credentials and an exact-permission fixture actor.
   The pipeline creates the VM, publishes owned DNS, runs production installation,
   validates and registers it. No existing raw-provider VM or successful fake DNS
   answer can satisfy this phase. Real create-response ownership, the billable
   lifetime and the actual completed deployment result are required before its
   exact VM/key receive lab labels. Host trust comes from the public deployment's
   durable enrollment; its original client private key stays unchanged.
4. `make native-vm-register` verifies activation and prepares reviewed inspection
   helpers through the public node-policy operation.
5. `make test-virtualmin-quotas` performs actual UID/PHP denial, a database growing
   past a full file cap with neighbor controls, provider-observed reboots, package update and isolated requalification.
6. `make test-virtualmin-native-fresh-deployment` rechecks the original database
   intent, creator credential, immutable create records, live provider identity,
   owned DNS, public SSH/port/API/TLS validation and current native quota evidence.
   An all-true manifest JSON is never deployment proof.
7. Create/verify the owned storage and mail fixtures, then run the public lifecycle
   workflow described below on this same VM. This does not create a second VM.
8. Use `make native-vm-fresh-destroy` for public exact-resource approval/teardown,
   including after authority expiry. Cleanup-only mode permits only that action.
   Workload protection remains active: remove only this run's disposable accounts
   through public lifecycle operations first. A refusal or uncertain outcome retains
   the manifest, original key and provider IDs for public reconciliation.

The older raw-provider **registration-resume** control is independent and must not
be represented as fresh provider creation. For that control, use a different run
and database and follow this sequence:

1. `make native-vm-create` records exact provider IDs/labels and generated host-key trust.
2. `make native-vm-migrate` initializes only the isolated native database.
3. `make native-vm-prepare` binds real deployment/SSH/API vault rows before installation.
   The private manifest records `platform_fixture.fqdn`. Its approved real A record
   must resolve only to the manifest VM IPv4. An unresolved name stops before installation;
   provide that test DNS fixture and rerun. This command publishes no DNS records.
4. Preparation runs production roles and the public dedicated-API credential proof
   before hardening. It resumes on the recorded SSH port and reuses the encrypted
   credential. The password reaches only the panel-install vars file and is never printed.
5. `make native-vm-register` exercises public deployment registration-resume,
   activation and explicitly reviewed helper preparation.
6. `make test-virtualmin-quotas` proves unprivileged UID/PHP denial, a database
   past a full file cap with MariaDB and a neighbor unharmed, reboot and managed-update persistence on the actual Ubuntu VM.
7. `make native-s3-create` and `make native-s3-verify` prepare the separately owned
   pinned MinIO/KMS fixture. Load its private sibling `.env` into this task's environment;
   the exact `praho-native-<run UUID>` bucket and real SSE-S3 put/get are required.
8. `make test-virtualmin-native-workflow` uses real public Platform services:
   reviewed node adoption; creation using the creation-time allowance after a catalog
   edit; a real backup; resource-only raise with saved billing unchanged; restore of
   the older archive with current limits re-verified; unprivileged marker restoration;
   and staff suspend/resume with both database and native enabled-state checks.
9. Run the separate native notification/mail-sink acceptance and inspect its evidence.
10. Keep failed/uncertain resources and private logs for reconciliation. Exact-owned
    cleanup uses `make native-s3-destroy`, the mail fixture's destroy target, and
    `make native-vm-destroy`. Expiry never authorizes cleanup of an unlabelled resource.

The raw fixture installer plus public **registration-resume** does not prove the
fresh provider-create/DNS path. Its `platform_workflow.fresh_deploy_dns` remains
`false`. The separate intent-first gate above still requires actual approved
provider/DNS authority and native execution. The PR1 workflow does not claim a
paid upgrade; commercial acceptance belongs to #840.

PostgreSQL unit controls exercise encrypted/idempotent fixture binding, changed-resource
refusal and command isolation. Their mocked provider/SSH boundaries are not native proof.
No native phase has been executed merely because those unit controls pass.

After a reboot, a prior receipt remains historical evidence. In Platform, open
the node's **Hosting policy review**, run **Inspect without changes**, review the
same installation and filesystem with the new boot, and explicitly approve
**Requalify an adopted node after reboot while preserving account holds**. Normal
adoption keeps its exclusion against account/migration work. Isolated
requalification changes no tenant/domain/bandwidth policy, restarts no panel or
mail service, releases no account/bridge/capacity hold and certifies no account
receipt. It still refuses active security, maintenance, deployment and drift
configuration writers. The queued operation retains its node-wide
exclusion if verification is uncertain; use **Reconcile held operation** for
that exact attempt before any other native work. Inspection revokes old current
verification when it observes the changed boot and never changes tenant caps.

Explicit re-adoption preserves the protected original acceptance. It checks the
current Ubuntu/PHP baseline, root ext4 layout, both active quota classes, running
MariaDB identity and capabilities, unit bounding policy and existing table storage.
It then uses a persistently reserved identity in the fixed range 2147000000–2147000031 for bounded
UID, GID and PHP EDQUOT probes under `/var/lib/praho-quota-requalification`.
The native `obtain_lock_unix` allocator lock serializes its creation with supported
account creation and restore. Protected installation-bound provenance is required;
an existing same-named account without that provenance is refused. The account has
a locked password, no home, no login shell and no mailbox. Native allocator maps
and preserved-ID restore collision checks retain that reservation. No tenant
UID/GID limit or data is changed. Verified cleanup must remove the temporary
path and the private probe journal and restore both probe caps/accounting to zero
before a fresh boot qualification is published. Ambiguous ownership, unsupported
storage, failed cleanup or missing original acceptance keeps the node unqualified.
The native VM gate performs another provider-observed reboot and this exact
recovery path after initial acceptance; it remains pending without VM credentials.

For a paused committed migration, requalify the node first, then use the existing
**Keep target** resolution to resume the migration. Its current worker lease may
carry an exactly bound, never-issued quota reservation into a new nonce/epoch
without a released-capacity gap. The old attempt remains terminal history and
cannot dispatch. Issued or uncertain mutations retain the permanent-fence path.
The resumed parent must verify current per-account storage, caps and receipt
before activation. Resolving a partially restored standalone job instead leaves
the account disabled with its existing half-restored hold.

## Database-overage acceptance (#776)

This run proves the database over-allowance feature end to end on the owned VM, with real readings and no
clock changes: an account's database grows past its allowance, an episode opens, the day-0 email reaches the
owned SMTP capture and its ticket exists, the hold applies at the real deadline (the tenant can `SELECT`,
`DELETE` and `DROP TABLE`, and `INSERT` is refused), and the day-14 notice follows. The optional `close` mode
then drops the data and waits for the episode to close after 24 observed hours under the allowance, the hold
to release and `INSERT` to work again. Migrating a held account is not part of this run.

The harness (`overage_acceptance.py`) only observes. The canary Platform's own schedules and worker take the
readings, open the episode, send the notices and apply the hold. The harness turns
`provisioning.database_overage_enabled` on and `provisioning.database_overage_grace_days` to 1, but only in the
isolated `praho_native_` database bound to this manifest. It creates its own run-owned account on a 1 GiB plan
through the public provisioning service and writes incompressible data as that tenant. The tenant's database
password stays on the node.

The run needs real time: about 26 hours for `hold` (the default) and about 50 for `close`. A run normally lasts
six hours. Choose a longer one when the run is created, with `NATIVE_LAB_LIFETIME_HOURS` (a whole number of hours,
1 to 72; anything else refuses). It is recorded in the manifest, fixed at creation and never renewed. The VM
authority, the canary Platform and the SMTP capture still stop at its `expires_at`, and the armed teardown works
from it as before. The harness refuses to start unless the remaining lifetime covers the mode (28 h for `hold`,
54 h for `close`).

```bash
# Private run environment (DB_*, HCLOUD_TOKEN, NATIVE_* paths) as for the qualification runs.
export NATIVE_LAB_LIFETIME_HOURS=30          # 56 or more for NATIVE_OVERAGE_MODE=close
make native-vm-fresh-intent
make native-vm-migrate
make native-vm-fresh-deploy
make native-vm-register
make test-virtualmin-native-workflow         # adopts the node; needs the storage and mail fixtures

# Terminal 2, for the whole run: the owned SMTP capture (clamped to the VM's expiry).
NATIVE_ACCEPTANCE_LIFETIME_SECONDS=108000 make native-smtp-serve

# Terminal 3, with PRAHO_NATIVE_SMTP_MANIFEST exported, for the whole run. Keep the Mac awake: a gap of
# more than three hours in readings resets the 24-hour close clock.
make native-virtualmin-schedules
caffeinate -i make native-worker

# Terminal 1, with PRAHO_NATIVE_SMTP_MANIFEST exported: repeats advance every 15 minutes until it stops
# waiting. It ends with 0 when the mode completed, or fails with the reason in evidence/overage-acceptance.json.
# (make native-overage-acceptance runs one advance; through make, its waiting exit 75 shows as a failure.)
make native-overage-run

make native-vm-fresh-destroy
```

Each `advance` checks every precondition again, so it is safe to stop and rerun at any point. Only one controller
works a manifest at a time: while an `advance` holds the run lock, a second one (or a native workflow on the same
manifest) is refused. The day-14 notice goes out once per episode. If a drift reconciliation holds the account
again, the run verifies the new hold and repeats the tenant checks, and the notice still counts for the hold it
reported. An account that is suspended, terminated or in error fails the run. Its evidence goes
into the manifest's directory: `logs/overage-NN-<phase>.log`, `evidence/overage-acceptance.json` and, when the
mode completes, `evidence/overage-acceptance-proof.json`, all private.

## /etc history acceptance 3 (#777, opt-in)

`make test-virtualmin-etc-history` proves ADR-0077's acceptance 3 as one chain on the owned VM. A hand edit to a
tracked file that hardening owns (`/etc/apache2/conf-available/praho-home-symlinks.conf`, one comment line), then a
`virtualmin_harden.yml` run, must give these:

- a `praho: before virtualmin_harden.yml <run>` commit naming the edited file;
- a `praho: virtualmin_harden.yml <run>` commit that puts it back, compared by blob id;
- the drift explainer, given the pre-edit head and the hardening journal, naming the before-commit as the cause.

It edits /etc, so it refuses unless `PRAHO_NATIVE_ETC_HISTORY=1` is set. It never creates a VM.

- **An already hardened node:** it refuses unless the node keeps PRAHO history, has a completed hardening run and has
  every /etc change committed, with no PRAHO run open. One path is exempt, `webmin/virtual-server/config`: Virtualmin
  8.3.0 rewrites it every 5 minutes, whatever else runs (collectinfo.pl calls `apply_letsencrypt_cert_renewals()`,
  which ends by saving `last_letsencrypt_mass_renewal`, feature-ssl.pl:3540). The dry run and the apt wait take
  longer than that, so a real node is never fully committed across them. That file joins the before-commit beside
  the hand edit, and the verdict judges the guard alone. Any other uncommitted path, with it or without it, still
  stops the check.
- **Hardening runs alone, directly:** a Security-page apply runs `virtualmin_security_enroll.yml` first, and that
  run's own before-commit would take the edit. So `provider_vm.py` runs the playbook itself, on the manifest's host
  and trust, under the run id `etchist-<hex>`.
- **With the node's own values:** `PRAHO_NATIVE_ETC_HISTORY_VARS` names a private (0600) JSON file. Write it from
  Platform's record of the node:
  - `praho_api_user`: the dedicated API login;
  - `security_policy_version`: the selected profile;
  - `node_admin_allowed_cidrs`: Platform's list;
  - `security_reviewed_firewall_hooks`: the current review's hooks, if any;
  - `crowdsec_gateway_public_key` and `security_configuration_digest`, for a CrowdSec profile.

  Nothing else is accepted: the run id, the recording id and the connection's proof are the harness's. Other values
  would converge another policy. So before anything is edited:
  - the API login must be the only Webmin login allowed in from those networks, and every other login must already
    be loopback-only;
  - the networks must be the ones the firewall lets reach SSH and Webmin, through full TCP grants as hardening writes
    them (no source port, no interface, no wider port list or range);
  - the firewall must be running with hardening's defaults (`ufw status verbose`: active, incoming denied, outgoing
    allowed). Saved rules on an inactive or unreadable firewall stand for nothing the node runs;
  - executable ufw reload hooks must be approved, by digest, in `security_reviewed_firewall_hooks`;
  - no incoming allow or limit rule may let anyone reach SSH or Webmin, in any form: any protocol, a port list or
    range, an application profile;
  - the profile must offer customer SFTP exactly when the firewall opens port 2222 to anyone, in both address
    families (a v4 profile). A v4 node opens 2222 only once its allowlist table is confirmed, so on a refusal there,
    run hardening once more first;
  - no other rule that admits TCP may reach SSH, Webmin or 2222: only the exact grants hardening writes count. A
    public UDP rule on 2222 is not checked, and hardening removes it;
  - a dry run (`--check`) with the values must report `changed=0`, or the check stops and names the changed tasks.

  The dry run alone cannot tell: the firewall activation and the Webmin login update are commands, which `--check`
  skips. Like sftp-tier, the check refuses a manifest that names another run than the one it locked. Like every
  native action, it trusts the manifest not to be replaced while it runs.
- **Inconclusive, not failed:** another writer committed the edit first (an apt run, the daily commit, a panel
  recording), or a step deferred.
- **The firewall the run left:** after the real run the check reads the node again and keeps a pass only while the
  firewall still holds the node's policy, by the same rules as before the edit (active with hardening's defaults,
  the administrative networks, and 2222 in both families exactly when the profile offers it). The activation keeps
  2222 closed, and the playbook still succeeds, when its helper cannot confirm the allowlist table, and `--check`
  skips the activation. So a clean /etc chain on a node the run left without customer SFTP is a `fail`. The
  firewall it read goes into the evidence file either way.
- **On a failure** the comment line stays in the file until the next hardening run. Any failure after the edit, an
  interrupt included, is recorded as `fail`, with its reason and what the node may still hold.

The node-side probe and the drift explainer go to the node on stdin, so nothing is left there. The verdict goes into
the manifest as `etc_history_acceptance`, with subjects and file names only, and the ansible output goes to
`<run>-etc-history-*.log` beside it. The verdict is written before the before-commit inventory, whose failure is
recorded beside it.

`make native-vm-etc-history-read` is read-only and runs beside any workflow, before teardown. It lists every
`praho: before …` commit by subject and file names, never a diff, into `<run>-etc-history-before-commits.json`. A
before-commit holds /etc changes made outside a recorded writer, so this names unknown writers, like the one sftp5 saw
between Platform's register step and the v4 inspect.
