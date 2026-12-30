# Virtualmin lab

A local, opt-in lab for testing PRAHO against real Virtualmin. It runs:
- two Virtualmin GPL nodes (`vm-a`, `vm-b`), so migration and drain can be tested between them;
- MinIO with SSE-S3, as the backup store.

It is not part of `make test`.

```bash
make virtualmin-lab-up      # build images if missing, start, register in the lab DB, inject credentials
make test-virtualmin-lab    # production-path backup + restore round trip, then the vm-b checks
make test-virtualmin-contract # every allowlisted Virtualmin program against the real node (also run by test-virtualmin-lab)
make test-virtualmin-faults # nightly: Webmin stopped, network cut and calls timed out while PRAHO backs up and restores
make test-virtualmin-node-deploy # explicit owned Ubuntu VM: fresh public deployment, kernel qualification and native lifecycle
make test-virtualmin-workflows # PRAHO's services, jobs and tasks end to end against the nodes (also run by test-virtualmin-lab)
make test-virtualmin-e2e    # Playwright smoke tests of the staff pages against the lab (own server on :8710; not part of make test-e2e)
make test-virtualmin-lab-containers # routine container suites, faults, browser and Maintenance Portal; no native qualification
make test-virtualmin-lab-full # explicit native-inclusive run: lab + owned Ubuntu node-deploy + faults + browser; every leg runs
make test-virtualmin-drift  # builds the lab from the LATEST Virtualmin, fresh every time (replaces a running lab), and runs the contract suite, recording nothing
VIRTUALMIN_LAB=1 make dev   # Platform on :8700 against the lab: starts and registers it if needed, then runs the lab server
make virtualmin-probe       # incremental-backup contract probe -> docs/domain/virtualmin-incremental-contract.md
make virtualmin-lab-down    # stop and remove containers and MinIO data
make virtualmin-lab-build   # rebuild both images
```

Requirements:
- Docker with cgroup v2. This was built on Docker Desktop on Apple Silicon (linux/arm64).
- Ansible on the host (`ansible-playbook`).
- About 3 GB of RAM for the two nodes.

If a pull hangs on the `docker-credential-desktop` helper, point `LAB_DOCKER_CONFIG` at a directory holding an empty `{}` `config.json`. If you need buildx in that directory, symlink `cli-plugins` into it as well.

## What runs where

| Service | Container | Published on 127.0.0.1 | Hostname |
|---|---|---|---|
| Virtualmin node A | `vmlab-a` | SSH `2522`, Webmin/API `10101` | `vm-a.praho.test` |
| Virtualmin node B | `vmlab-b` | SSH `2622`, Webmin/API `10102` | `vm-b.praho.test` |
| MinIO API / console | `vmlab-minio` | `19000` / `19001` | – |
| Legacy Debian diagnostic image (profile `debian-node`, `lab.sh node-up`; no managed-node qualification) | `vmlab-debian-node` | SSH `2722` | `node-c.praho.test` |

The lab nodes run Debian 12 on purpose: they prove Virtualmin's API contract, not the node OS. Real customer nodes are Ubuntu 26.04 with PHP 8.5 (ADR-0076), qualified by a native acceptance run on a provider VM; moving vmlab-a/b to Ubuntu means re-making the contract recordings.

The ports can be overridden with `LAB_A_SSH_PORT`, `LAB_A_WEBMIN_PORT`, and so on (see `compose.yml`). If you change one, change the matching `LabNode` in `virtualmin_lab_bootstrap.py` too.

The nodes run with `privileged`, `cgroup: host`, the host's `/sys/fs/cgroup` mounted rw, and tmpfs on `/run` and `/run/lock`. That is what systemd needs as PID 1 under Docker Desktop.

## Images

| Image | Dockerfile | Contents |
|---|---|---|
| `praho-virtualmin-lab:8.3.0` | `virtualmin/Dockerfile` | `debian:12-slim` (pinned by digest), systemd, OpenSSH, Virtualmin GPL |
| `praho-debian-node:12` | `debian-node/Dockerfile` | `debian:12-slim` (same digest), systemd, OpenSSH, and the Ansible prerequisites (`python3`, `iproute2`, `ca-certificates`) |

Both use `deploy/virtualmin-lab/` as the build context. Both are multi-arch clean: no architecture-specific URLs.

Each image carries OCI labels for:
- source and revision (`VCS_REF` build arg);
- version and licence.

The Virtualmin image also labels every pinned package version.

### How Virtualmin is installed

The official `virtualmin-install.sh --minimal --bundle LAMP` runs in four phases. The image reproduces phases 2 to 4 without the script, because the script expects systemd to be running.

1. **Repository (build time).**
   - The two signing keys are fetched from `keyserve.virtualmin.com`.
   - The build fails unless the primary fingerprints are exactly:
     - `F103C1A32EA75BF911C33707ECEDBFD252CAC4B4` (Virtualmin Developers);
     - `A37DB2F5499365669717F15173FE86789906C8C9` (Sentinel).
   - The repository is then written with `signed-by`, the same line the installer's `--setup` writes.
2. **Packages (build time).**
   - The installer's own commands, with recommends: first `webmin`, then `virtualmin-core` and `virtualmin-lamp-stack-minimal`.
   - Pinned versions:
     - `webmin=2.690`;
     - `webmin-virtual-server=8.3.0-1-gpl`;
     - `virtualmin-core=8.4.0-1`;
     - `virtualmin-config=8.3.0-1`;
     - `virtualmin-lamp-stack-minimal=8.4.0-1`.
   - The pinned packages are held with `apt-mark hold`.
   - A temporary `policy-rc.d` stops services from starting during the build.
3. **Configuration (first boot).** `virtualmin-lab-firstboot.service` runs the installer's phase-4 command, `virtualmin-config-system --bundle MiniLAMP`. It then writes the files the installer writes on success:
   - `/etc/virtualmin-license`;
   - `virtual-server/installed` and `virtual-server/installed-auto`.

   It takes about 30 seconds. The container is healthy once this has finished and Webmin answers on port 10000.

Everything a node needs at runtime is already in the image. `python3` and `cron` arrive through Virtualmin's own recommends, so nothing is added for Ansible.

### Nothing secret or per-node in a layer

- **Identity (at boot).** `lab-node-identity.service` generates:
  - `/etc/machine-id`;
  - the SSH host keys;
  - Webmin's TLS key pair.

  The build deletes all of these, so two nodes never share a host key or certificate.
- **Credentials (at boot).** `lab-node-credentials.service` reads two files from the read-only volume `/etc/lab-node/inject`:
  - `root_password`, applied with `chpasswd`. Webmin's root user authenticates against it, so it is also the API password;
  - `authorized_keys`, for root.

  The image's root account is locked (`*`). `lab.sh apply-credentials` re-runs this service's script on running nodes.

- **Where the credentials come from.** `manage.py virtualmin_lab_bootstrap` writes the inject files. It generates:
  - a random API password per node;
  - a managed ed25519 key per `NodeDeployment`, stored in the credential vault.

## The PRAHO side

- **Settings.**
  - `config.settings.lab` is the development settings with their own database, `services/platform/db-virtualmin-lab.sqlite3`. Your dev database is never touched.
  - `lab.sh down` (and so `make virtualmin-lab-down`) removes that database and its e2e copy with the containers, so the next `up` starts with no servers from an earlier lab.
  - Its keys come from `.state/django.env`, which `lab.sh up` generates once.
  - All lab state lives in `deploy/virtualmin-lab/.state/`, which is git-ignored.
- **`virtualmin_lab_bootstrap`.** It refuses to run unless the settings module is `config.settings.lab` and DEBUG is on. For each node it creates or refreshes:
  - a `VirtualminServer`, TLS-pinned to the node's live certificate (`ssl_cert_fingerprint`) with CA verification off;
  - a `NodeDeployment`, with a fresh managed SSH key.

  It also:
  - writes the port-keyed `known_hosts`;
  - sets `backup.s3_endpoint_url`, `backup.s3_bucket_name`, `backup.aws_*` and `provisioning.migration_spool_dir` for the lab;
  - sets `infrastructure.node_admin_allowed_cidrs` to the compose network gateway (`<gateway>/32`). Platform reaches every node through Docker's port publishing, so the nodes see all of its API and SSH traffic from that address; the nodes' own addresses stay outside the list;
  - creates the customer, service and `VirtualminAccount` for `roundtrip.praho.test`.

  Re-running it rotates the node passwords and keys, so run `lab.sh apply-credentials` afterwards. `make virtualmin-lab-up` does both.
- **`virtualmin_lab_roundtrip`** is the gate.
  - It seeds files and database rows, then runs the ordinary `manage.py virtualmin_backup backup <domain>` with the default components. That command goes through the job layer inline, which covers:
    - the remote.cgi `backup-domain` call;
    - the Ansible fetch into the spool;
    - checksum and member verification;
    - the SSE-S3 upload.
  - It checks that both S3 objects are AES256-encrypted, then mutates the data and deletes the domain.
  - It then runs `manage.py virtualmin_backup restore`, which covers:
    - the S3 download;
    - the Ansible push;
    - the `restore-domain` call;
    - verification.
  - It then requires the file checksums and the table rows to equal the pre-backup state.
  - Leg 2 changes the data again and runs `restore --force-restore` over the live domain. That covers the pre-restore safety backup and the ownership re-gate.
    - Every backed-up file and row must come back.
    - Files created after the backup survive, because Virtualmin extracts over the live tree. The gate reports them.

- **`virtualmin_lab_checks`** runs after the round trip, on vm-b, with its own domain `labcheck.praho.test`:
  1. create-domain through `VirtualminProvisioningService`: an absent domain probes as absent, the server gets the "Default Settings" template, the default features and the recovery seed as its description, and a create retry after the server vanished re-creates it;
  2. a base made by a plain full backup stays byte-identical through the ordinary full backup, the config-only backup and the migration backup parameters;
  3. the staging directory `/var/lib/praho-transfer` is root 0700, an unprivileged user cannot read a `.dom` sidecar, a verified fetch leaves nothing behind, and a world-readable staging directory makes the fetch refuse;
  4. `virtualmin_backup.yml`, applied twice, leaves one enabled, non-differential schedule that Webmin cron runs, and running it archives the domain and keeps the base;
     - chain-step checks cover base/differential fingerprints, refused stale lineage, cancellation and timeout cleanup;
     - job-state checks cover chain epochs, confirm-stopped cleanup of staged archives/sidecars, and chain invalidation on restore admission;
     - the hourly PRAHO scheduler admits nothing with its flag off, then selects a base, a due differential, and a replacement base when the node snapshot is lost. The lab executes admitted jobs inline because it has no qcluster; this checks scheduler decisions, not a running worker;
     - pair restore applies base before differential behind an HTTP/HTTPS write barrier. The probe sees maintenance responses through both legs; a stop between them leaves the domain disabled and the job awaiting resolution. Deleted-since-base files reappear, as the pair contract documents;
  5. `virtualmin.yml` on the installed node succeeds, and its API user authenticates, can disable and enable a domain, lists the templates, and runs PRAHO's backup (with `mkdir`, master-only) and restore parameters.
  6. the access lock (ADR-0060), with vm-a standing in for any host outside the allowlist:
     - the API user works from Platform; from vm-a, remote.cgi answers 403 and a login-form session gets 403 on every page; with vm-a added to the user's allow list the same calls succeed, so the refusal is the lock;
     - with UFW off, vm-a reaches vm-b:10000; after `virtualmin_harden.yml` (run twice, over SSH from Platform) it cannot, port 80 stays open, and Platform still reaches the API.

### The contract suite

`make test-virtualmin-contract` runs `tests/virtualmin_lab/contract/` against vm-b through PRAHO's own `VirtualminGateway`. There is one test per program on `VIRTUALMIN_ALLOWED_PROGRAMS` (`@covers("<program>")`). Each sends PRAHO's parameters (built by the same functions production uses) and asserts `has_explicit_success`, `explicit_rejection`, the read-only replay classification and the retriability of a refusal on the real answer: a success case and, where the lab can produce one, a refusal. The lab has no mail, BIND or public DNS, so aliases, DNS and certificate issuance are pinned by their refusals. The allowlist holds only programs that exist on Virtualmin 8.3; PRAHO calls nothing else, and the gateway refuses any other program before sending it. The suite uses its own `contract*.praho.test` domains on vm-b and removes them.

### The workflow suite

`make test-virtualmin-workflows` runs `tests/virtualmin_lab/workflows/` through PRAHO's own services, signals, jobs and tasks, not raw gateway calls. The lab has no Django-Q worker, so `Bench.run_queue` plays its part: it takes what the code under test queued from the ORM broker and calls the task by its dotted path. Each workflow asserts both ledgers: PRAHO (rows, jobs, audit events) and the node (`list-domains`, file content, database rows). It does not repeat what `virtualmin_lab_checks` proves (create-domain parameters, the chain step, the schedule, the pair restore's write barrier, the access lock); it builds on it.

| File | Workflow |
|---|---|
| `test_account_lifecycle.py` | a Service becomes active and the signal, reconcile and provisioning task create the account; staff suspend and activate through the Service (ADR-0051); a plan change; the deletion protection toggle; delete |
| `test_backup_restore.py` | full and config-only backup and restore as queued jobs; a restore of a backup that does not exist |
| `test_differential_chain.py` | base, differential and pair restore with the flag on (ADR-0059), and the end of the chain |
| `test_migration_drain.py` | migration and drain from vm-a to vm-b, data verified on vm-b; the drain moves the round-trip account too, and the test puts it back |
| `test_sync.py` | real allocated file/database growth and HTTP(S) response bytes through the private collector and hourly publisher; health/statistics and the divergence backstop |
| `test_disaster_recovery.py` | the integrity report, the dry-run plan and the refusal of a real rebuild, and recovery from a backup onto another node |

Workflow domains are `wf*.example.com`: the provisioning pipeline refuses a domain with a `test` label, so `*.praho.test` cannot go through it. The bench moves placement to vm-a by server weight, and puts weights, settings and domain counts back at the end.

Two things the workflows pinned down about today's behaviour:
- A plan change edits the Service and nothing else. No path pushes new quotas to the node ("Unsupported automated plan changes remain unavailable", docs/domain/CUSTOMER_RECOVERY_AND_SERVICE_REQUESTS.md), and the lab nodes report no quotas at all.
- `delete_account` only accepts an account that is `terminated` or in `error`. A healthy account is refused whatever its protection flag says.

### Fault injection

`make test-virtualmin-faults` (nightly) breaks the lab while PRAHO works and asserts how PRAHO reads it. Each test provisions its own `wffault*.example.com` account and puts the node back afterwards.

| Fault | When | What it asserts |
|---|---|---|
| `systemctl stop webmin` | in the middle of a backup | the job fails once with an unknown outcome; one `backup-domain` request was sent; nothing is published to the object store; the account is released; the domain is unchanged |
| `docker network disconnect` | in the middle of a backup | the same, through a read timeout |
| `systemctl stop webmin` | in the middle of a restore | the job is parked in `attention`; one `restore-domain` request was sent; no job reads as completed; backup, restore and migration admission are refused; the reconciler yields; the pushed archive is kept; an operator's resolve frees the account |
| `docker network disconnect` | in the middle of a restore | the same, through a read timeout |
| `docker pause` | a read-only program, then a mutating one | the read-only program is sent three times (`virtualmin.max_retries`), the mutation once, both with an unknown outcome (the handshake stalls, so this shows the classification, not an in-flight request) |
| a 2 s read timeout | a `backup-domain` the node runs to the end | one request was sent; the node still finished the archive; nothing sent it again |
| `docker pause` | a suspend | the account is not marked suspended; the job is not completed; the retry pool does not send `disable-domain` again |
| `docker pause` | a delete | the job is parked in `attention`; the account is not marked terminated; `delete-domain` is not sent again; the exclusion holds |

The fault is applied by a thread that watches the node (an archive appearing in the staging directory) and fires while the call is in flight; a fault that could not be applied is a failed test. The requests are counted at the gateway's transport seam, so the count is what reached the wire.

The lab is restored whatever happens: after every test, and again by the runner's trap, which unpauses and reconnects both nodes, starts Webmin, waits for them to be healthy and checks that each node still presents the certificate its `VirtualminServer` pins (`manage.py virtualmin_lab_pins`). A node restart regenerates its TLS identity and invalidates the pin, so a mismatch re-runs `virtualmin_lab_bootstrap` and `lab.sh apply-credentials`. Nothing in the suite restarts a node on purpose.

### Owned Ubuntu node deployment

`make test-virtualmin-node-deploy` requires an explicitly approved disposable
Ubuntu VM authority, real DNS and an owned storage fixture. Follow
[native acceptance](../../tests/virtualmin_lab/native/README.md) to prepare those
private inputs and complete its fresh public deployment proof first. The runner
refuses an unverified intent before any deployment action, then rechecks that
completed original deployment, registration, actual UID/GID/PHP/database quota
and reboot/update qualification, provider/DNS/SSH/API/TLS proof, storage and the
public native lifecycle. It retains the original database, private key and
provider identity through every phase. Missing authority or uncertain outcomes
fail the gate. See [CI native admission](../../docs/development/virtualmin-ci-native-gate.md)
for the separate prepared-runner requirements.

Raw-provider registration-resume uses a separate fixture/database. It does not
prove fresh public provider creation. The legacy bare Debian image remains a
diagnostic image; its Docker kernel cannot establish managed Ubuntu qualification.

Native failures retain the exact original authority and resource IDs for public
reconciliation or explicit owned teardown. They do not authorize deleting a
replacement VM, changing manifests or cleaning unrelated lab containers.

### Transport adaptations (lab only)

Both nodes publish on 127.0.0.1, which breaks four assumptions in PRAHO's production transport. `lab_transport()` in `apps/provisioning/management/commands/_virtualmin_lab.py` adapts them, and only inside the lab commands: it refuses to run at all unless the settings module is `config.settings.lab` with DEBUG on, so no other process can loosen them. `tests/provisioning/test_virtualmin_transport_guard.py` pins the production side. They are also findings about what production assumes:

1. **API hosts must resolve to global addresses.** The SSRF guard refuses private and loopback targets. The exact lab names resolve to 127.0.0.1. Every other name still goes through the real resolver and the guard.
2. **Ansible always uses port 22.** The generated inventory has no port. Each lab deployment gets its published port as `ansible_port`.
3. **`_wait_for_ssh` probes port 22.** On a Mac that is the host's own sshd. The lab version probes the lab ports instead.
4. **The known_hosts lookup is keyed by bare IP.** It never matches port-keyed entries, so it would fall back to `ssh-keyscan` on port 22 and pin the host's key. The lab known_hosts is used instead, with `StrictHostKeyChecking=yes` kept.

### Platform against the lab (`VIRTUALMIN_LAB=1 make dev`)

`manage.py virtualmin_lab_runserver` runs Django's `runserver` inside `lab_transport()` in the same process, so every request that calls a node (a health check, a backup, a suspension) works. A bare `runserver --settings=config.settings.lab` cannot: the SSRF guard refuses the loopback API hosts. Django-Q's workers are spawned processes that would lose the same adaptations, so the command also runs a worker thread that takes the hosting tasks the server queues from the ORM broker (`run_queued_once`, the same pass the workflow bench uses). `--features` switches on migration, drain and differential backups in the lab database.

- `VIRTUALMIN_LAB=1 make dev` runs `make virtualmin-lab-ensure` (it only starts and registers the lab when it is not already healthy and pinned, because registering rotates every credential) and then Platform alone on `127.0.0.1:8700`. The portal is not started: its HMAC keys come from your `.env`, which the lab settings do not read. Plain `make dev` is unchanged.
- The bootstrap creates the staff login `lab-staff@praho.test`; its random password is in `.state/staff.env`.

### Browser smoke tests (`make test-virtualmin-e2e`)

`tests/e2e/platform/test_virtualmin_lab_*.py` drive the staff pages in Chromium against a real lab account and then ask the node (`list-domains`, through the lab helper), so each check has a page half and a node half:

| File | Covers |
|---|---|
| `test_virtualmin_lab_account.py` | the server page's health check (the click that fails without the lab transport), the account page against the node, Suspend then Activate through their confirm dialogs |
| `test_virtualmin_lab_backups.py` | a full backup from the form to a completed job, the base and differential buttons, the restore-pair page's plain-language warning and a confirmed pair restore |
| `test_virtualmin_lab_jobs.py` | the migrate form and the account page's migration progress; a failed job's Retry (Webmin stopped, then started) |

`tests/virtualmin_lab/run_e2e.sh` is the runner. It copies the lab database (the lab database itself is never touched), starts the lab server on `${VIRTUALMIN_E2E_PORT:-8710}` with `--features`, runs pytest with the lab settings and stops the server in an EXIT trap. It compares the source tree before and after, like `scripts/e2e_stack.py`: a tree that changed mid-run makes the result diagnostic only. It is not the `make dev-e2e` stack (`config.settings.e2e`, portal, seeded e2e database), and the tests are never collected by `make test-e2e`: the platform conftest ignores them unless the runner set `VIRTUALMIN_E2E=1`, and a guard test (`tests/integration/test_virtualmin_e2e_excluded.py`) pins that.

The tests wait with retrying expects and polls, never a fixed sleep, and never drain the queue themselves (the server's worker does, and the test process would race it). An `hx-post` that redirects swaps the next page in without moving the address bar, so the tests read the job id from the swapped page.

### Customer maintenance Portal (`make test-virtualmin-maintenance-portal`)

This separate acceptance target starts Platform and Portal on owned loopback ports. It migrates a fresh, private seed database, copies it with SQLite's backup API, and gives Portal its own session database. It uses imported fixture servers without node or provider credentials; it does not bootstrap the shared lab nodes or change their keys. Install the normal development dependencies and Playwright Chromium before running it.

The browser uses real customer login and signed HTTP calls to Platform. It exercises manual maintenance, live status polling, operator completion, emergency notices without an ordinary policy, company selection, and move/cancel corrections through the production email templates. Email is captured locally. The optional worker checks exact task names and fixture ownership before consuming a queue row; global maintenance sweeps, cloud operations and unrelated email remain queued. This qualifies the manual workflow and customer notifications; provider restart adapters have separate tests.

Both services load one freshly generated private authority file after development defaults. The runner stops its own child processes and removes the private authority and databases on exit. Screenshots, service logs, worker outcomes and the source fingerprint are saved under `output/playwright/maintenance-lab/`. A source change during the run makes the result diagnostic and fails the target. The full lab workflow invokes it explicitly; the default lab server keeps Portal off and retains its existing worker scope.

### CI (`.github/workflows/virtualmin-lab.yml`)

| Run | When | What |
|---|---|---|
| pull request / merge queue | never: the required `pull-request` check reports success without running the lab | nothing; dispatch this workflow with `containers` to run the lab on a branch before merging |
| nightly containers | 03:30 UTC, skipped without activity in the last 24 hours; manual `containers` dispatch also supported | `make test-virtualmin-lab-containers`; container coverage only |
| explicit native full (optional) | manual `full` dispatch with a configured isolated runner and original owned native authority | native-inclusive `make test-virtualmin-lab-full`, actual fresh capability verification and Maintenance Portal; not required for a release |
| release candidate | `release-candidate.yml`, when no nightly containers run passed on the candidate's exact commit | the same `containers` suite on the candidate, through this workflow's `workflow_call`; a nightly pass on that exact commit is reused instead (`scripts/verify_release_candidate.py`) |
| nightly drift | 05:30 UTC, always, on amd64 and arm64 | `make test-virtualmin-drift`: the image is built from the latest packages and the contract suite runs without recording; the tested versions go to the job summary |

A failed scheduled run opens or updates the `virtualmin-lab-failure` issue. The setup action checks cgroup v2 and a privileged systemd container before anything starts. Every step is a make target, so it runs locally the same way. `RECORD=none` (run_contract.sh) is the no-recording mode the drift run uses; the unpinned build is `VIRTUALMIN_LAB_UNPINNED=1 VIRTUALMIN_LAB_TAG=latest lab.sh build`.

### /etc history (ADR-0077)

The lab images run Debian 12, and the lab drives playbooks through `AnsibleService`, so each run carries a Platform
run id.

**Every Virtualmin lab node already has etckeeper** (vm-a, vm-b and the mixed-source image; the bare Debian node
from `lab.sh node-up` has no Virtualmin and no etckeeper). virtualmin-core depends on it, and its package committed
/etc as "Initial commit" (`tests/virtualmin_lab/etc_history.py`). What a lab node lacks is the PRAHO part, which only
the etckeeper role installs, and the lab never runs `common_base.yml`:
- **No brackets.** Each before/after task has `removes: /usr/local/sbin/praho-etckeeper-commit`, and that helper is
  absent, so the tasks are skipped. No `praho:` commit and no journal line is made.
- **No panel commits.** Since #922 a node with the role and the current PRAHO dispatcher (which the tenant baseline
  installs) queues each Virtualmin post-change hook, and a root unit then
  commits the /etc changes still uncommitted as `virtualmin: after <action> <domain> …`, not only in the daily
  commit. Another writer may commit them first (a PRAHO run's closing commit, an apt hook, the daily commit). The
  recording is then `clean` if nothing else is uncommitted when it runs. Hardening installs that recording only where `/var/lib/praho-etckeeper/installed`
  exists. The PRAHO dispatcher queues a hook only when
  `/var/lib/praho-etckeeper/panel/pending` exists. A lab node has neither, so its Virtualmin changes wait for the
  package's next apt hook or its daily commit.

So the lab cannot show the real chains: a hand edit recorded by a run's before-commit and reverted by its own commit
(acceptance 3), or a `create-domain` committed after its hook (acceptance 4). Where they are proven:
- **The Docker role tests on Ubuntu 24.04 and 26.04,** `make test-deploy-docker FILE=tests/deploy/test_etckeeper_role_docker.py`:
  the real package, the installed helper and units, a bracketed run read back by the explainer, and a hook recorded
  through the installed units.
- **The native VM harness:** acceptance 4 was seen on a real Ubuntu node on 2026-12-29, and acceptance 3 is the
  opt-in `make test-virtualmin-etc-history` (`tests/virtualmin_lab/native/README.md`). Run it right after a
  hardening run, before any domain exists: Virtualmin gives each domain owner a Webmin login that only the next
  hardening limits to loopback, and the check refuses until then.
- **The lab's own share:** `tests/virtualmin_lab/contract/test_etc_drift_attribution.py` runs the real Security read
  and the hardening dry run against a test-owned history, which proves the attribution read, not the recording.

The lab spike for #777 used `praho-virtualmin-lab:8.3.0` to fix the ignore list:
- private keys sit in `ssl.key`, `ssl.everything`, `webmin/miniserv.pem`, `ssl/private/` and the SSH host keys;
- `ssl.combined` holds none;
- the rest of Virtualmin's churn sits in tracked files. On a node with the role it lands in the next commit (a panel
  recording, an apt hook's, a run's before- or closing commit, or the daily commit), and on a lab node in the next
  apt hook's or the daily commit.

### Tenant isolation (ADR-0078)

`tests/virtualmin_lab/contract/test_tenant_baseline.py` runs on vm-b. It hardens the node, then proves each control
against real Virtualmin operations:
- native create, modify, disable/enable, rename and fresh restore;
- an account's PHP through its real pool, and a weakened twin;
- CGI, `.htaccess` options and links an account plants;
- logs recreated by a graceful reload;
- a passwd reinstall against the SUID statoverrides;
- a hardening run that fails after pausing the apt timers.

The containers report the kernel tier as "skipped". Its sysctls and `/proc` mount belong to the machine running
Docker, so the playbook never applies them here, and only the lab profile `virtualmin-web-only-v3+lab-v1` accepts that
verdict.

## Limits

The lab is not a production node. It does not provide:
- **Mail on the two default web nodes.** The minimal LAMP bundle has no mail feature (`virtualmin list-features`: mail `No`), and neither does a node built by PRAHO's own `virtualmin.yml`, which also installs with `--minimal`.
  - The gate's default backup (email included) therefore also proves that verification expects only the components the domain has, which the manifest records as `domain_features`.
  - The separate mixed-service component fixture exercises retained SMTP/IMAP and website/DNS isolation. The owned native mail fixture separately tests notification-emitter ownership. Neither supplies Ubuntu kernel quota proof.
- **Quotas.** There are no filesystem quotas in containers.
- **DNS.** BIND is not installed, and `*.praho.test` resolves only inside PRAHO's lab transport.
- **Realistic timing, disk pressure or failure modes of real hardware.**
- **Let's Encrypt, nftables and fail2ban.** These are installed by recommends but have no effect.
- **A clean first boot.** It reports one failed unit, `fcgiwrap-vm-*-praho-test.service`, that config-system references for the host's own name. It is harmless.

Stale jobs: a failed run can park a backup or restore job for attention, and that blocks the account. The next `test-virtualmin-lab` run closes those jobs before it starts.
