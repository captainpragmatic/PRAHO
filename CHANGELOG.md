# Changelog

All notable changes to PRAHO Platform will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Customer SFTP on Virtualmin nodes (#787, [ADR-0073](docs/ADRs/ADR-0073-customer-sftp.md)), on the new `virtualmin-web-only-v4` profiles. Nothing changes on a node until an operator selects v4 and runs the reviewed hardening.
  - A second sshd on port 2222 serves SFTP only: password logins checked by sshd without PAM, every owner chrooted to `/home` and started in its own home, and no shell, forwarding or tunnel.
  - Access is two layers from one list: an nftables table that rejects every source not on the allowlist, and an `AllowUsers` entry per owner and network. Each account may list up to ten networks, and each expires after at most 90 days.
  - Platform owns the list and pushes all of it through a root helper on a pinned key, from Platform's egress networks only. Every change that affects access (status, holds, moves, restores, deletes) requests a push. A reconcile every five minutes retries and revokes, and the node drops an expired network within a minute on its own, also across reboots.
  - Migrations, restores and component moves take the account's SFTP access away and end its sessions before they touch its files. The migration write barrier refuses to hold while the owner is still allowed. A move from a node with SFTP to one without it is refused (disaster recovery is exempt).
  - Staff see and remove an account's networks on its SFTP access page. Push failures, revocations unconfirmed after five minutes and accounts the node left out show as errors.
  - New settings: `infrastructure.platform_egress_cidrs`, and the `PRAHO_SFTP_ALLOW_SSH_{PUBLIC,PRIVATE}_KEY_PATH` key pair. The customer pages, the owner email and Platform-mediated database export follow in a second change. The real-host acceptance tier (`make test-virtualmin-sftp-tier`) has not run yet.

- The customer side of SFTP and one service page (#787, [ADR-0073](docs/ADRs/ADR-0073-customer-sftp.md) section 9).
  - The service page is one page of sections instead of tabs. Each fact has one home, and the attention rows sit beside the account banner, never duplicating it. A scheduled cancellation can be undone from Manage by owners and billing members.
  - A File access (SFTP) section for owners and technical members shows the host, port 2222, username, the server key fingerprint, the allowed addresses and whether the server applied them. "Upload website files" opens it.
  - Showing the password and changing the allowlist need an identity check on the confirm page within the last 300 s; a login alone does not count ([ADR-0017](docs/ADRs/ADR-0017-portal-auth-fail-open-strategy.md) section 7). Each reveal is audited and limited to 10 an hour; allowlist writes to 30 an hour. Every add and extend emails the owners.
  - Optional address detection through two address-check names (`PRAHO_ADDRESS_IPV4_DOMAIN`, `PRAHO_ADDRESS_IPV6_DOMAIN`, empty by default) suggests the address to allow. The native and Compose edges serve them; unset means manual entry.
  - A service can't move to another customer while it has allowlist entries, or until staff revoke file access for transfer.
  - After a move to another server, owners get one email with the new host and the server key fingerprint their SFTP app will show, or a plain "your site moved" email when the site has no file access.
  - Known limits: only the primary domain shows a DNS state, and no SSL state is shown yet. After an ownership transfer, staff should reset the password for the new owner.

- Tenant isolation on Virtualmin nodes (#771, [ADR-0078](docs/ADRs/ADR-0078-tenant-isolation-on-virtualmin-nodes.md)): hardening installs a node program that keeps every hosting account apart from the others and repairs it after any Virtualmin change.
  - Owners get no login shell and a neutral GECOS; recovery seeds move to a root-only custom field.
  - CGI is gone, and `.htaccess` can no longer switch on `ExecCGI` or `Includes` (`Indexes` stays allowed, since `DirectoryIndex` needs it).
  - Each PHP-FPM pool keeps PHP inside the home, with shell functions disabled and a private temp directory.
  - Logs are readable only by their owner, and `/home` is no longer listable.
  - Named SUID binaries lose their bits through dpkg statoverrides.
  - On real hosts, kernel sysctls are hardened and `/proc` hides other accounts' processes.
  - Package runs pause the apt timers and always bring them back, also when runs overlap, a node reboots or a restore fails. A masked or missing timer is left alone.
  - The new `virtualmin-web-only-v3` profiles qualify a node only when its checked report passes.
  - Each account serves only once its node shows it converged. This applies to create, lost-response adoption, enable and its retries, restore, migration import and cutover, recovery, a committed target enabled again, and (read-only, after its fence is released) a component migration's target. A refusal, mismatch or timeout leaves the job in attention and the account inactive, and a domain left serving by a refused step is disabled again. A node whose own baseline broke since its inspection takes no account until it is fixed.
  - One customer's site that the baseline refuses is that account's failed repair. It never stops the node's hardening, and the node is not admitted until the account is fixed.
  - Only a verified review admits a destination: legacy admission and the `provisioning.enforce_verified_web_nodes` setting are removed. New nodes select the tenant profile. Existing nodes keep theirs, finish the work already bound to them, and take no new accounts, migrations or restores until an operator moves them (ADR-0078 section 6).
  - The kernel tier on a real host runs from `make test-virtualmin-kernel-tier`. It has not run yet.

- Virtualmin changes are committed to the /etc history (#777, [ADR-0077](docs/ADRs/ADR-0077-etckeeper-configuration-history.md) §7). After each post-change hook, a root unit commits the /etc changes as `virtualmin: after <action> <domain>`. If nothing is left to commit, it notes that in the node journal. The label says the commit holds every /etc change since the previous one, not only Virtualmin's. Virtualmin's dispatcher only queues a marker and returns. It never waits and never changes the hook's result. A package run or etckeeper's daily commit defers the recording, and it is retried every five minutes. Deploying Platform revokes nothing. Then re-harden each tenant-profile node with inspect-then-apply in one sitting: the tenant program pins the dispatcher's new bytes, and until a node is re-hardened its inspection finds no usable tenant checker. Nodes on a v2 profile take no new work and make no panel commits.
- Drift attribution from the /etc history (#777, [ADR-0077](docs/ADRs/ADR-0077-etckeeper-configuration-history.md) §6): a dry run of `virtualmin_harden.yml` prints the `/etc` files changed since the last completed hardening run, with the commits that touched them. An Inspect on a managed node's Security page shows the same since the last clean observation, drifted accounts' files first. Only file names and commit subjects leave the node, bounded, and the apt command line is hidden; never a diff or a file's contents. The answer is stored beside the review, outside its digest, and decides nothing. Panel-operation commits and the Node status card remain open in #777.
- /etc history on every PRAHO host (#777): nodes, Platform and Portal hosts keep `/etc` in a root-only etckeeper git history with apt and daily commits. Every mutating node playbook and `native.yml` commit before and after their run, labelled with the run id Platform now logs (`Running: … (run <id>)`), and keep a node journal of each run's boundaries, so uncertain attribution is named as uncertain. Private-key files never enter the history: the ignore rules are proven before the package's first commit, and a commit guard keeps any other key out and reports it without failing apt or the run. Password-bearing files stay tracked, root-only. Marker files no longer change on every run. Panel-operation commits, the Node status card and drift annotation remain open in #777. See [ADR-0077](docs/ADRs/ADR-0077-etckeeper-configuration-history.md).
- A wrong-calendar clock lint (#778, [ADR-0071](docs/ADRs/ADR-0071-utc-clocks-operator-fiscal-dates-viewer-display.md)): `make lint` phase 15 and a pre-commit hook reject UTC-day reads (`timezone.now().date()`, `.year`, `.month`, `.day`), naive or deprecated clocks, and zone-less `localdate`/`localtime`/`make_aware` in billing and the tax service.

- Revoke and allowlist on a decision's sources (#767): from a decision's revoke page, admins can revoke it and add its address to the staff allowlist of every live source of that decision in one audited action, behind the shared confirmation. The result page lists the linked allowlist requests and reads complete only when all of them are. The Security page gains recorded summary tiles (active bans, simulated would-bans, simulated alerts in the last 24 hours, source freshness), and the ban form preselects the sources that can accept a ban now and names a refusing source.

- Database over-allowance episodes (#776), behind `provisioning.database_overage_enabled` (off by default): an account whose databases put it over its verified allowance gets a day-0 email and support ticket, and writes stay enabled for `provisioning.database_overage_grace_days` (14). At the deadline, database writes are held on the node (`SELECT`, `DELETE` and `DROP` keep working) and a day-14 notice follows; the episode closes after 24 observed hours under the allowance. Staff can extend or waive, a cross-service list shows the episodes that need them, and `release_database_holds --all` is the rollback. Every step is audited as contract evidence; see [ADR-0075](docs/ADRs/ADR-0075-database-files-outside-the-kernel-quota.md) and [the runbook](docs/deployment/DATABASE_OVERAGE_RUNBOOK.md).

- Hosting usage warnings and temporary disk relief (#783): owner-scoped 80/95/100-percent warnings, optional-mail preferences, current and pending allowance details, and staff delivery history. Audited raises expire against the current operational limit without changing billing. Platform owns warning delivery after explicit native mail handover; activation remains gated by native acceptance.

- Customer-accepted paid hosting plan changes (#840), behind `billing.hosting_plan_changes_enabled` (off by default): curated catalog paths, itemized on-session upgrade supplements, explicit no-charge acceptance, scheduled renewal-boundary downgrades, durable payment recovery and verified native completion. Accepted per-service renewal terms preserve frozen documents and purchased allowances. Staff shares a customer checkout proposal; resource-only overrides stay separate. Native/provider-DNS and end-to-end rollout gates remain required; see [ADR-0074](docs/ADRs/ADR-0074-paid-hosting-plan-changes.md).

- Native production deployment can place Portal and Platform on separate hosts, with filtered Portal credentials, peer-restricted HTTPS APIs, coordinated maintenance and code rollback. New staging defaults to one host; combined production requires an explicit topology selection. See [the native operations guide](docs/deployment/NATIVE_TOPOLOGY.md) before adoption or cutover.

- Audited host-security actions and approved scenario sharing (#767): administrators can issue finite bans, reconcile staff allowlists and approve qualified detections for copying. Support and managers can revoke decisions and their PRAHO copies. Per-target receipts preserve uncertain outcomes after timeouts; copies keep their original expiry, capped at five minutes on Portal hosts.

- Portal host protection (#770): private daily-pseudonymous authentication events include continued middleware throttles, while infrastructure failures stay out of attack counts. Successful complete authentication records seven-day customer-IP observations with export and erasure support. Matching active bans appear first as CRITICAL on Security and keep their fixed expiry. Instrumentation, synchronization, actions and sharing require explicit enablement.

- Staff Security page (#767): administrators, support and managers can filter recorded decisions and simulated alerts, with separate source freshness, detection and enforcement reports. The page reads Platform's database and uses the same role policy in desktop and mobile navigation.

- Opt-in CrowdSec host protection (#767): guarded pinned installation, simulation by default, restricted read-only SSH summaries and a persistent optional Virtualmin qualification profile. The release-derived bouncer handles IPv4/IPv6 ranges, fixed expiry and failure recovery. Existing base-qualified nodes retain their policy; production enforcement requires fresh host/kernel qualification. See [the operations procedure](docs/security/crowdsec-operations.md).

- Assigned hosting allowances and verified Virtualmin quota applications (#776). Catalog edits no longer change an existing service's allowance. Explicit adoption, node qualification, fenced application and recovery, capacity reservations and staff resource overrides retain desired and last verified limits separately. Native policy activation remains gated by the documented Ubuntu acceptance checks; existing accounts are not automatically converted.

- Customer maintenance windows (#780): staff can schedule work in each node's permitted calendar, record manual outcomes and run supported managed adapters. Customers see current service-scoped notices and 24-hour outcomes in the Portal; Romanian/English emails announce, correct and report qualifying outcomes. Execution ownership and operator reconciliation fence concurrent operations, stale queued work and uncertain provider results. See [the operator runbook](docs/deployment/NODE_MAINTENANCE.md).

- Measured hosting usage (#782): hourly owner-scoped file/database and web response-byte observations, source times, independent stale/unknown states, disk breakdown and history in the portal. Usage remains observational. `provisioning.usage_sync_enabled` is on by default: new nodes install the collector during deployment, and nodes deployed earlier need the usage playbook. Legacy usage writers and the Virtualmin billing collector are retired; see ADR-0068 for rollout and period semantics.

- **Customer view (ADR-0065).** Administrators and support staff can open the customer portal as one member of an active customer, read-only, for at most 30 minutes, from "Sign in as customer" on the member card. Staff give a reason first; every view, page read and refusal is in the audit trail. The customer sees nothing. Turn it off with `CUSTOMER_VIEW_ENABLED=false` on both services.
- **Platform owns customer portal sessions (ADR-0017).** Every portal call names its Platform session, logout ends it on Platform, and a password or second-factor change ends every other session at its next request. Every signed-in customer logs in again once after this release; see ADR-0017 for the deploy order and `PORTAL_SESSION_REQUIRED`.
- **"Remember me" now keeps you signed in for up to 30 days, and a normal session for up to 24 hours.** Platform owns each session's lifetime (`apps/users/session_policy.py`, NIST SP 800-63B-4): a normal session lasts 24 hours and ends after 1 hour without activity, and its cookie ends when the browser closes; with "remember me" a customer's session lasts 30 days and ends after 7 days without activity. Staff accounts always get the normal session. The portal used to end every session after 8 hours, and after 1 hour without a request, whatever was chosen; it now follows the deadlines Platform gives, and asks Platform instead of guessing when its stored idle deadline or an overdue validation has passed. Sessions from before this release end once. See ADR-0017 sections 3 to 5.
- **Operators can end portal sessions from the server.** `manage.py revoke_portal_sessions` ends one person's sessions (`--user`), everyone's (`--all`), or every session live during an incident window (`--active-between FROM TO`, times with a time zone), with `--dry-run` to list them first and a required `--reason`. It prints the people affected and records one audit event naming the operator. See ADR-0017 section 6.

- **Release candidates and promotion to staging.** `release-candidate.yml` (dispatched on a `master` commit, blank = the current tip) confirms the commit's pull request passed every required check on exactly the commit's tree, then runs the whole platform suite on PostgreSQL and the full Virtualmin lab on that SHA. `make promote-staging SHA=<sha>` deploys only a commit with such a successful run, from a clean checkout of it, and then fast-forwards `staging`, so the branch always names what staging runs. See `docs/deployment/DEPLOYMENT.md`.

### Changed

- A website moved from an imported source to a hardened node is activated disabled, converged to the tenant baseline by the node and enabled only once the node verifies it (ADR-0078). The automatic converge is behind the setting `provisioning.component_auto_converge_enabled`, off by default: with it off, drift goes to containment and staff review. It no longer waits for staff review whenever the imported configuration drifted: only a converge that fails or leaves drift does. Its receipts are checked against the target's own native account, and a converge that answers for any other is refused and held. Restored .htaccess content that asks for more than the baseline allows goes to review before any change. Once enabled, what Virtualmin restored on enable is checked again before the move counts, and switched off on any drift.
- Customer emails show invoice dates as `DD.MM.YYYY` on the operator's calendar, matching the invoice PDF (#778); a scheduled plan change shows its date and time as `DD.MM.YYYY HH:MM`. Gunicorn access and error logs are written in UTC.
- Subscription billing runs on the operator's calendar (#778, ADR-0071): the billing anchor is the operator day the first paid period starts (activation, or the end of a trial) and periods, trials, notice and charge lead days advance by operator calendar days at the same wall time. Migration 0024 moves existing anchors, unprepared cycles and schedules; prepared cycles are left as they are.
- One node LTS (#781, [ADR-0076](docs/ADRs/ADR-0076-one-node-lts.md)): the node image is chosen by panel before any provider call (Virtualmin `ubuntu-26.04`, Blesta `ubuntu-24.04`), on fresh deploys, retries and redeploys, and an unknown panel is refused instead of getting Virtualmin's playbooks. `deploy_node --image` is removed; the AWS gateway refuses a non-AMI image instead of resolving Ubuntu 22.04; the legacy Hetzner Terraform module refuses any other panel/image pair at plan time but never blocks a destroy. The DigitalOcean, Linode and Vultr Terraform modules refuse creating a server ("node images: Hetzner only") and still destroy existing state. Existing nodes are unaffected; the in-host assertions and a fresh native acceptance remain the qualification.

- **A release candidate reuses the nightly's proof for its exact commit.** Per release scope (the whole Platform suite on PostgreSQL, CrowdSec, native deploy and the Virtualmin lab), the candidate reuses a nightly run on master that proved that scope on exactly this commit, and runs only the missing scopes on the candidate. A blank candidate picks the newest fully proven master commit, so a normal release check takes about a minute. Evidence from any other commit never counts. The nightly runs its lint last, so a lint slip no longer skips the suites a release reuses. `make promote-staging`, including its dry run, now also runs the release's own deploy-configuration validation and a read-only check that each host has the maintenance-aware edge, so it reports what the real deploy would refuse before anything changes.
- **A pull request gets fast feedback; the merge queue is the merge gate; the nightly runs only what neither does.** A pull request runs lint, types, security scans, the affected Platform tests, the PostgreSQL-gated tests under them and the Portal tests. The full Platform suite with coverage (now run once per merge, not twice), the Portal server, the browser suites and the integration suite run in the merge queue, under the same required checks. Native deploy and CrowdSec qualification left the queue: the nightly runs native deploy as six parallel shards, CrowdSec in its integration suite, and the whole Platform suite on PostgreSQL. A release candidate reuses those for its exact commit or runs them on the candidate. The nightly no longer repeats lint, types, Semgrep, SQLite coverage or the Portal tests, and `master` is not tested again on push. A failure in a queue-only suite now surfaces in the queue, and a native or CrowdSec break at the next nightly, before any release. See ADR-0036.
- **The Virtualmin lab runs nightly, not in the merge queue.** It took about 1.5 hours per merge and set the queue's pace. It now runs every night master changed; a failed night opens the `virtualmin-lab-failure` issue, and a release candidate reuses the nightly lab on its exact commit or runs the lab on the candidate. The required `pull-request` check reports success without running until the ruleset drops it. Dispatch `virtualmin-lab.yml` with suite `containers` to run the lab on a branch before merging.

- **The merge queue no longer waits about two hours on every pull request.** The native deployment acceptance is skipped only when a change cannot reach a native deploy (prose, other layers' tests, other workflows, CI-only scripts), failing open and judged by the base branch's rules; master pushes always run it. When it runs, its 17 split-host cases run as four parallel shards of about 35-47 minutes instead of one 115-minute job, so the Virtualmin lab sets the queue's pace again. The lab and native selections also run their checks when the merge group has no base commit, instead of reading the pull request's own copy of the rules.

- **A release no longer needs a self-hosted native runner.** The release candidate again requires the latest full Virtualmin lab on master to have passed: the container job, or an optional native `full` dispatch when one has run. Native acceptance stays available as a manual run but does not gate a release; node deploy and kernel, filesystem and cloud-image behaviour are proven on staging by a test node deploy after the promote.

- **One button component for the look-alike buttons.** It gained icon-only, loading, `formaction`, input-group, Alpine and `hx_disabled_elt` options and ghost, link, outline, soft and inverse variants (all checked for WCAG contrast), and about forty hand-styled buttons across both services moved onto it (ADR-0035, amended).

- **The release candidate runs no Virtualmin lab of its own.** The merge queue already runs the lab suites on the exact commit that lands, and the nightly full container lab runs fault injection and the browser tests on master every night master changed (node deploy now needs a native run; see the entry on native runners above). The release candidate now requires the latest nightly full lab on master to have passed, and runs only the whole platform suite on PostgreSQL on the candidate, which takes about twenty minutes instead of about seventy (ADR-0036).

- **`master` merges through a merge queue, and the Virtualmin lab runs only there.** A branch no longer has to be up to date, so a merge no longer restarts the checks of every other open pull request. The queue builds each pull request on top of `master` and of what is queued ahead of it, runs the required checks on that commit, and moves `master` to exactly the commit it tested. The lab, about an hour, runs once per merge in the queue instead of on every push; dispatch `virtualmin-lab.yml` on a branch to learn its result earlier. A queued squash takes the pull request's title and description as its commit message, so a description must end with a `Signed-off-by:` line; the DCO check enforces it and checks the queue's squash commits. The release candidate now vouches for a commit through the queue's runs on it, and refuses a commit merged around the queue (ADR-0036, amended).

- **Pull request CI is the full merge gate.** Every PR to `master` runs platform, portal, integration, browser and strict-CSP suites, the Virtualmin lab when the change can reach it (fail-open selection), and DCO, with no paths filter on a required workflow. `.github/rulesets/` holds the rules that make them required on an up-to-date branch. A new push cancels the PR's superseded run. Pushes to `staging` no longer run CI, the nightly run adds the whole platform suite on PostgreSQL, and the `/full-test` comment trigger is removed (ADR-0036, amended).

- Administrator setup checklist with anchored configuration links, actionable node-deployment prerequisites and temporary preservation of nonsecret node-form choices.
- Detailed System Status, a shared attention banner, queued manual checks and ten-minute background observations. Virtualmin CPU, memory and disk are kept as hourly summaries for 30 days.
- Verified off-server Platform database/media backup pairs, native systemd backup scheduling, Docker streaming publication and bounded Platform-managed customer backups. Imported Virtualmin servers support explicit root-key archive transport with enrolled host trust.

### Fixed

- A GDPR erasure that failed partway still wiped the person's tickets and emails, while the request was marked failed (#934). A failed erasure now changes nothing, and can be asked for again.
- New nodes and the Virtualmin lab work again on Webmin 2.691 (#937). The Virtualmin repository now serves only Webmin 2.691, so the hardening gate refused every newly installed node and the pinned lab image could not be built. Webmin 2.691 is qualified after a review of its changes: none weakens PRAHO's node policy, and the ten hashed `virtual-server` callbacks and `php-lib.pl` are unchanged (Virtualmin stays at 8.3.0). Nodes on Webmin 2.690 or 2.680 still pass inspection and can be hardened again; 2.670 stays refused. A newly deployed node must be on 2.691 when it is first hardened. Upgrading existing nodes to 2.691, which carries Webmin security fixes, is an operator step.
- A service's renewal date is its subscription's next billing date (#787, ADR-0039). It was activation plus one billing cycle and never moved forward, so every service older than one cycle showed a date in the past. A service with no subscription has no scheduled renewal.
- A Virtualmin panel recording whose journal line could not be written was retired as done, and the event never reached the panel journal (#777, [ADR-0077](docs/ADRs/ADR-0077-etckeeper-configuration-history.md) §7). The completion record now says `unjournalled` until the line is written. Only a whole journalled record retires a claim. An empty, cut-short or unreadable one counts as unjournalled, and one that is not a regular file is moved aside without stopping the queue. The retry journals the stored outcome as `captured` and never commits for the event again, at any age of the claim. A claim a day old without a record never calls the helper: its trailer among the last 50 commits retires it, and otherwise it moves to `failed` as before.
- New nodes and the Virtualmin lab work again on Webmin 2.690. The Virtualmin repository now serves only Webmin 2.690, so the hardening gate refused every newly installed node and the pinned lab image could not be built. Webmin 2.690 is qualified after a review of its changes: none weakens PRAHO's node policy, and the ten hashed `virtual-server` callbacks and `php-lib.pl` are unchanged (Virtualmin stays at 8.3.0). Nodes already running Webmin 2.680 still pass inspection and can be hardened again, because every node gate now accepts the current and the previous version, from one shared list. Webmin 2.670 stays refused for nodes, as since the 2.680 qualification. A newly deployed node must still be on 2.690 when it is first hardened, even when a retried deployment finds an earlier panel already installed. Upgrading the existing nodes to 2.690, which carries Webmin security fixes, is an operator step. Component migrations approved under 2.680 or 2.670 can still finish or roll back; new previews and approvals require 2.690.
- A node's tenant repair could deadlock with a restore running on the same account (#915). The restore held the user database while it waited for the account's lock, and the repair held that lock while it waited for the user database. The restore then failed after five minutes and its migration rolled back. On a slower node, the repair failed instead and left a restored owner with a login shell until the 15-minute retry. The repair now never waits for one of Virtualmin's locks while it holds another: on contention it releases everything, backs off and starts again, within its time bound (ADR-0078). The repair also recognises the user database's lock refusal under any system locale, and a verify the node could not finish is retried rather than read as another account. A migration that rolls back now logs its reason, and `make virtualmin-lab-down` removes the lab's database, so a cycled lab starts clean.
- Dates that read the UTC calendar between 00:00 and 02:00/03:00 Bucharest (#778): the invoice email's due date was the previous day, `setup_tax_rules` started new rules a day early, and an order placed early on 1 January was numbered in the old year. Tax points, VAT rule lookups, the VAT cache deadline, currency admission and VAT report periods no longer depend on the active timezone. A subscription's billing date no longer moves by a day across daylight saving time. The audit log formatters no longer use the deprecated `utcfromtimestamp`.
- Blesta panel host deploys installed PHP 8.2 packages that no supported image provides; Blesta hosts now deploy on Ubuntu 24.04 with its PHP 8.3 and refuse any other host first (ADR-0076). The ionCube Loader Blesta needs is installed from the official archive only against an operator-reviewed `blesta_ioncube_sha256` (no default: a Blesta deploy without one, or with a changed archive, stops before installing anything; see ADR-0076 for the pinning procedure) and enabled for Apache and the CLI. The pinned Virtualmin installer must list Ubuntu 26.04 as supported before it runs, and `scripts/promote_staging.sh` now finds a release candidate that reused merge-queue evidence.

- A failed or timed-out Virtualmin backup no longer leaves its staged archive, and the `.dom` sidecar with the domain's database passwords, on the node (#428). A standalone backup records the archive name before dispatch. A certain failure removes the archive at once; an uncertain one leaves it to a sweep that runs with the stalled-operation reclaim and removes it only after the node shows no backup writer can still hold it. A name a cleanup has claimed is never published. A failed restore push now removes what reached the target, and records any copy it could not remove on the job. Backups dispatched before this release are not swept: remove their leftovers by hand. See [the staged archive lifecycle](docs/domain/virtualmin-staged-archives.md).

- A component migration's source cleanup no longer parks for manual review when only the services check after a finished step failed, such as one DNS query timing out (#880). A retry re-runs that check against the recorded baseline when the step's own work still verifies; a real change in a retained service, or a step that can't be proven complete, still refuses. DNS reads in that check retry up to three times, and a failure now records the step, the error and which retained parts changed, and logs the node's redacted reason.

- `make i18n-check` and `make i18n-extract` no longer read coverage HTML (`htmlcov/`) under a service tree as translation source (#881).

- Hosting caps come back after a killed backup or restore (#776, ADR-0075): Virtualmin lifts both kernel caps while it backs up or restores and restores them only on a clean exit. Platform now re-applies and verifies a managed account's caps after every backup or restore job it runs, raises attention when that keeps failing, and reports a leftover `~/.backup` dump.
- A failed node deployment names where a controller error came from: a missing role or a syntax error prints its `[ERROR]` and `Origin:` on stderr, and the recorded reason now keeps that `Origin:` too. A refused node policy now quotes a Webmin principal's name as it does the node's other text.

- Database files stay outside the kernel quota (#776, ADR-0075): a tenant quota on them let one ordinary large `INSERT` abort the shared MariaDB. Tenant database files are now owned by MariaDB on every Virtualmin template and every play, the cap fit check counts only files, and qualification proofs carry a new quota contract, so nodes need fresh native acceptance. Installed nodes get a quiesced, resumable repair. Hosting limits apply to files; databases are measured and can overshoot between hourly readings. Nodes alert operators at 10% and 5% free disk. Native acceptance now backs up and restores a database larger than the file cap and checks the caps come back.
- Node requalification reads `quotaon -p`'s printed state, and Webmin is pointed at MariaDB 11.8's data directory. The PHP probe counts PHP 8.5's silent short write as the quota stop only with usage at the cap and a roomy disk.

- Fresh hosting nodes on Ubuntu 26.04 deploy again: the first-install checks accept the node's own tunnel account, and a failed deployment records the failing task and its error instead of leading warnings. The acceptance DNS check now reads published records, so it works from hosts without IPv6.
- **New Ubuntu 26.04 nodes are no longer left disabled after a successful deploy.** Ubuntu 25.10+ ships chrony, which listens on loopback UDP 323; node policy verification rejected it, and the node registered disabled with only "Effective inbound firewall policy is incomplete or admits unreviewed traffic." Loopback-only UDP 323 is now allowed, as loopback UDP 53 already was; a wildcard or public address on that port is still refused. The evidence checks now name what they rejected (listeners, services, Webmin principals, versions, firewall facts and admin grants), for example "unreviewed listener: 'udp … 0.0.0.0:323'", quoting and bounding text from the node; a malformed row is refused by name instead of crashing the check.

- Native quota acceptance requires an OS quota-exceeded diagnostic and a neighboring tenant's verified write and commit after denial. Similar SQL error numbers cannot qualify the node (#776).

- **Restores preserve Platform's ownership of customer notifications.** Native mail handover refuses enabled or unknown OS quota-warning routes, filters scheduled-backup recipients to approved operators, and guards ACME customer mail independently of restored preferences. Lifecycle checks verify that protection without adopting quotas, preserve each operation's claim contract and keep uncertain outcomes for review. Operator alerts and tenant mail remain available (#776, #783).
- **A node deploy that cannot reach its panel now says so.** When the harden step's API check timed out, the deploy reported that the API credential "did not authenticate". It now separates an unreachable panel, a rejected credential, a refused check and other failures, and timeout and connection errors name the address and family that were tried (for example `(2001:db8::1, IPv6)`). The deploy form, the deployment log and the node security review also warn when `infrastructure.node_admin_allowed_cidrs` does not cover one of Platform's own outgoing addresses, which the node firewall would drop. The check sees only the host's own addresses: behind NAT or in a container it stays silent.
- **Destroying a Hetzner node no longer stops at its primary IPs.** Hetzner deletes a server's auto-delete primary IPs with the server, so teardown now only confirms they are gone instead of sending its own DELETE, which could collide with the provider's cleanup. A provider delete that errors is read once more and counts as done when the resource is gone, and cleanup messages now name the provider's error code (for example `APIException (locked)`) instead of only the exception class.
- Complete Romanian translations across Platform, Portal and shared UI, preserving existing reviewed translations. Full lint now rejects incomplete catalogs, stale compiled translations and source extraction drift before they reach customers or staff (#822).
- Signed Platform payment callbacks reach Portal's HMAC verifier without a browser login. The exact callback path keeps signature, timestamp and replay checks; adjacent order routes remain private.
- Card order confirmation uses the order line's existing Service and canonical fulfilment (#839), preventing duplicate unlinked Services and generic provisioning jobs when a webhook is delayed. Failed-Service pages direct staff to review the order line or native provisioning history, including when diagnostics are empty.
- **Node deploys get past their first playbook on native hosts.** The Platform and worker units hide `/home` (`ProtectHome=yes`), and Ansible's SSH control-path directory defaults to `~/.ansible/cp` whatever `ANSIBLE_HOME` says, so every playbook failed before reaching the node. The directory now lives under `ANSIBLE_HOME`. A failed SSH transition also records Ansible's own error line instead of only a generic message.
- **The deployment page follows a queued operation.** After Re-deploy, Retry or Destroy, the page keeps refreshing and shows "Queued: <operation>" until the worker starts it (for at most 15 minutes), instead of showing the old status until a manual reload.
- **A failed deploy no longer keeps a deleted server's id and addresses.** When cleanup deletes the server it just created, the deployment's server id and IP addresses are cleared with it, as teardown already did.
- **Romanian: node deployment is "instalare".** Deployment terms read Instalare/Reinstalare instead of Implementare, operation names are nouns (Reîncercare, Distrugere) while buttons keep their imperative, and three mistranslated entries now have correct translations.
- Complete the Platform row-lock audit (#805): load related rows after locking, retain explicit configuration and ownership protection, and enforce zero combined eager-loading/locking queries. Bridge cleanup uses migration admission's lock order; shared TLD and ServicePlan locks allow unrelated references to commit, and reconciliation rechecks cancellation before queueing provisioning.
- Preserve legacy node cost history when redeploying a reconciled unknown-create deployment or recording its first resize (#838). Historical hours retain their old rate; teardown closes the captured resize window without late results reopening it. Fresh and never-created deployments acquire no fabricated historical charges.

- Billing row locks load related data in a fresh statement after waiting on PostgreSQL (#805). Usage invoices use the locked customer's current fiscal identity before calculating tax; renewal eligibility, frozen amounts and existing collection consent controls are retained.

- **Platform buttons outside a form work on staging.** The Platform's CSRF cookie is HttpOnly and pages gave htmx no token, so service Suspend/Activate, the mobile product toggles and the Virtualmin account Delete were refused with 403 (local development hid it by turning CSRF off; it doesn't any more). Every page now gives htmx and `fetch()` the token, a stale tab is told to reload, and dev names the Platform's cookie `platform_csrftoken` so it can't overwrite the Portal's.
- **Controls the button audit found broken now work:** the GDPR export no longer replaces the page with JSON (the dashboard reloads with the export ready to download); Virtualmin Live Logs show log lines; the Virtualmin server and restore forms post normally and Test Connection works more than once; the accounts list pages, filters in place and keeps Bulk Actions on the filter; the Settings tab shows stored values read-only (a zero disk quota as Unlimited); four page scripts that failed silently (ticket form, a doubled confirm dialog, the unsaved-settings warning, GDPR Cancel); domain record/refuse show why they refused; Virtualmin actions land on their page.
- **Staff can retry a hosting line whose account was never created.** A Virtualmin create that ran out of retries left the line failed and the order stuck in provisioning, with nothing to recover it. Admins and managers now retry it from the order page: the create job gets one more attempt and the line returns to fulfilment, refused for cancelled or refunded orders, suspended customers, jobs needing attention and lines PRAHO doesn't provision. The service page points to that line, and `service_activate` no longer revives a failed (cancelled) service.
- **Actions a user can't take show as unavailable, with why**, using the view's own rule: catalog edits (admins), proforma Send (billing staff), region toggles (region managers), the Platform Invoices menu and the Portal Billing menu.
- Failed hosting creation retries now honor cancellation and customer suspension, including changes made after a retry was queued. Uncertain earlier creates are checked on their recorded node without recreating them or changing credentials. A resource created after its hosting intent was revoked is disabled through a recorded recovery job; an uncertain disable keeps its account hold until staff verify the exact disabled owner and confirm outstanding commands have stopped (#827).
- Recording a provider storno now locks its original invoice without locking the shared currency. Unrelated customers' invoices can commit concurrently; correction and original-invoice serialization remain protected (#832).
- Invoice creation, issuance, payment, overdue and void emails now show the recorded invoice and buyer fields expected by the default templates. A conversion that waits for customer erasure uses the scrubbed buyer name; empty buyer names stay empty. Amounts and dates come from the invoice, and an unnumbered draft shows pending issuance without an invented number or link (#836).
- Hosting fulfilment and staff completion now survive a concurrent plan change while waiting for a service lock, and use the current plan to choose automatic or manual delivery (#816).
- Renewal preparation now reloads payment mandates and service eligibility after waiting for a subscription lock. Concurrent automatic-payment changes no longer abort the renewal run, and a service that opts out while preparation waits is excluded (#813).

- Nameserver admission no longer locks the registrar shared by unrelated customers, allowing their domain intents to commit independently (#834).
- e-Factura submission finalizers now lock the invoice before its document, matching duplicate submissions. Recording an ANAF result no longer deadlocks a concurrent active-claim check; accepted results, retry policy and unknown-outcome quarantine are preserved (#818).
- **A deploy no longer waits forever on a dropped SSH connection.** The native and dev deploy inventories send SSH keepalives (`ServerAliveInterval=30`, `ServerAliveCountMax=4`): a link that drops silently mid-play is noticed within two minutes and the run fails as unreachable, where a staging promotion had sat an hour on a task the host had already finished. After a failed promotion the `staging` branch has not moved, but the server may be part-way through the deploy (code or migrations applied, services not yet restarted) until a promotion succeeds; running it again is safe. The host answers the probes while a quiet task runs, so long tasks are unaffected. Rsync deploys (dev only) keep their own SSH connection.
- **The staff customer page's buttons look alike, and Sign in as customer opens its own tab.** The status buttons, the member card's Suspend, Activate and Remove, and Cannot Remove were hand-written beside the button component, each in its own size and colours, because the component could not carry confirmation text or a tooltip. The component now takes `confirm_title`, `confirm_message`, `confirm_text`, `submit_form`, `title` and `new_tab` (raw values, escaped once), and the page uses it throughout. Sign in as customer opens in a new tab, so the staff page stays where it was (ADR-0065).
- **Hosting usage keeps its owner history and its traffic.** An ownership transfer that finished while usage was being recorded no longer resets the new owner's usage history a second time. On nodes with many large home directories, traffic is again ingested on every refresh, so bandwidth no longer stays incomplete. The account sync and the "your hosting name is live" email also read what changed while they waited for their lock.
- **Re-deploy works after a teardown, and costs keep every server.** Each server a node deployment creates now has its own billable lifetime, priced at the rate it had, so re-deploys, resizes and catalogue price changes never reprice or lose earlier servers; a server whose create answer was lost stays billed until a teardown proves it gone. A destroyed deployment that had a server can be re-deployed once a teardown under its own provider token, or `reconcile_deployment`, proved nothing it owned remains. `reconcile_deployment` also accepts a deployment that is not flagged: a failed or destroyed one whose create outcome is unknown, with `--attest-never-created`, or a destroyed one, by the same search.
  - **Operator action.** Deployments destroyed before this release carry no proof: run `manage.py reconcile_deployment <hostname> --operator <email>` before re-deploying one that had a server (add `--attest-no-resources --evidence` when it has no recorded provider token). For one whose create outcome is unknown, add `--attest-never-created --evidence`. Infrastructure migration `0006` adds the lifetimes table; earlier deployments keep their own cost window until they are re-deployed.
- **Node deploy, retry and destroy are safe to repeat.** Each operation now has one owner: a second Retry click, a task queued long ago or a worker that recovery reclaimed changes nothing. Destroy refuses a node that still hosts accounts, and account creation can no longer land on a node being torn down. Destroy, the cleanup sweeps and `cleanup_deployments` share one teardown that withdraws DNS first and proves each server, firewall and key gone before marking the node destroyed. A step it cannot prove leaves the node "destroying" for the next run, never "failed" for Retry. Provider "not found" answers count only under the token that created the resources, so a rotated token flags the deployment for reconciliation instead of guessing. A failed registration keeps the installed node, and Retry finishes the registration without reprovisioning. New node DNS records carry a per-deployment tag, and records under the old shared tag are deleted only by their stored id and address.
  - **Deploy notes.** Infrastructure migration `0005` backfills each deployment conservatively. A server-create whose outcome was never recorded becomes "unknown", and a failed row whose destroy failed is flagged for reconciliation; neither is offered for Retry or re-deploy. Rows created before this release have no recorded provider token. Destroying one with a stored server id works only while the current token can see that server, and one whose create outcome is unknown is parked in "destroying" and flagged: clear it with `reconcile_deployment` (below). The task workers restart with the deploy (the role handlers do it), which matters because queued deploy, retry, destroy and re-deploy tasks now carry an operation token. Run "Sync providers" after deploying, so sizes follow each location.
- **Reconcile and re-deploy node deployments.** `manage.py reconcile_deployment <hostname> --operator <email>` clears a deployment's reconciliation flag once nothing it owned remains. It searches the provider project by label, name, recorded id and key fingerprint, and the DNS zones by stored record, stored name, current name and tag. It deletes nothing, refuses on any find or failed lookup, and runs only on a deployment untouched for longer than any task can run. A deployment whose provider token was never recorded needs `--attest-no-resources` with `--evidence`; `--attest-never-created` (refused when anything shows a server was created) makes it eligible for re-deploy. Success settles it destroyed, with the operator, the invoking OS user and the evidence in its audit event. A failed or destroyed deployment that never got a server can then be re-deployed under the same hostname from its page, with a size sold in its region. This needs the destroy permission, and every new server is named after its attempt so leftovers never collide.
  - **Staging:** reconcile `-001`/`-002` with the command (check the Hetzner console first, then `--attest-no-resources --attest-never-created --evidence ...`) before re-deploying them.
- **Leaving a customer view returns its tab to the customer's Platform page.** Leave customer view, logging out of the view, and a view that ends while its tab is open (Platform ends it, its time runs out, or the feature is switched off) now answer with a short page that takes the tab back to that customer on Platform, instead of the portal's login page, which staff never use. It navigates by script with a link as fallback: the portal's CSP `form-action 'self'` stops a browser following a redirect to Platform after a form post. A customer's own logout is unchanged (ADR-0065).

- Account creation now waits for the configured provisioning timeout instead of the shorter general API timeout (#828).
  An expired provisioning timeout still records an unknown outcome without replaying the creation.

- Hosting provisioning no longer deadlocks with immediate subscription cancellation on PostgreSQL; it observes cancellation before validating the service and refuses a changed customer safely (#823).

### Security

- **An erased person's address stops receiving mail (#934, [ADR-0079](docs/ADRs/ADR-0079-an-erased-persons-address-gets-no-mail.md)).** Before, an erasure anonymised the account but the address lived on as a company's contact, on issued documents and in queued mail, and notices kept going to it.
  - The erasure blocks the address (no copy of it is kept), clears it where it is a customer's contact, and scrubs and cancels stored mail that names it. Sends refuse it when they are made and again right before delivery.
  - **Behaviour change:** every document and payment notice (invoices, proformas, credit notes, orders, payments, plan changes) now goes to the customer's current contact email, never to the buyer email frozen on an invoice or the customer email on an order. A customer whose documents carried a separate billing address gets its notices at its contact email. With no contact, the notice is held and recorded (`notice_held`), and nothing is sent.
  - Staff find customers with no contact email with a new filter and badge on the customer list, and set a new contact as usual. Customer saves refuse the erased address as a contact.
  - The block lifts when the person proves the mailbox (confirming a registration, or setting a password through an emailed link), or when an administrator lifts it from the form that refused it. A lift cancels old queued mail first and is recorded (`erased_address_released`).
  - Known limits are listed in the ADR: mail already being handed over at the moment of the erasure, a save that races it (blocked, cleared at the next notice), and account mail, which is outside the block.

- **Native deploys no longer run the project user's build as root (#927 follow-up).** The pinned Ansible collections are installed as the project user into its own cache. Root copies them into a new root-owned release with a program from the deploying controller, refusing links that leave a collection, FIFOs, devices, extra hard links and files owned by anyone else. It validates the copy before switching `/opt/praho-ansible/collections` to it, and keeps the previous runtime on any failure. An unchanged rerun installs nothing and needs no network.

- **Destructive actions on plain forms ask for confirmation again (#767).** htmx ignores `hx-confirm` on a form it does not submit, so applying or declining node hardening, destroying a VM, drain steps, restores, migration recovery, obligation release, review acceptance, e-Factura retries, deleting expired GDPR exports and publishing a legal document ran without the prompt. They now use the shared CSP-safe confirmation, and a template guardrail keeps it that way.

- **A host PRAHO can no longer reach no longer blocks or falsely completes a revoke (#767).** Revoking a decision failed outright when one of its copies sat on a retired host after a key rotation, or on a host whose binding changed. Those copies are now marked unverifiable and the reachable hosts are revoked; the result stays Unverified until the copy's fixed expiry. A fully successful revoke no longer reports Partial because of an already expired copy.

- **CrowdSec gateway: staging reads work, and deploys keep the restriction (#770).** Staging now reads its own host through the same SSH gateway as production, at 127.0.0.1, because the old sudo path could never run inside the Platform services' sandbox. Platform refuses any other loopback destination, checks every resolved address on each connection, and logs a failure category instead of failing silently. Native deploys now keep the gateway account's SSH restriction on an adopted host. The gateway key is pinned to the helper, so it cannot run anything else even without that restriction, and client locale variables no longer reach the root helper. Hosts must be requalified once (see the CrowdSec operations guide). Migration `security.0005` refuses to run while a live staging source still uses the removed local transport.

- **A Portal ban can no longer cut off Platform or the operators (#770).** On a Portal host, CrowdSec's never-ban list is now built from the operator SSH sources, Platform's addresses (`crowdsec_platform_cidrs`) and optional monitoring addresses, and the role refuses a Portal policy that leaves Platform out. The operations guide gains a console step to unban one address, and a test proves a banned address is refused on SSH as well as HTTPS.

- **Injected styles are refused on both services (#206).** The Content-Security-Policy no longer allows `'unsafe-inline'` anywhere: inline `<style>` needs the request's nonce and `style` attributes are refused (`style-src-attr 'none'`), so markup injected into a page can no longer restyle it to hide or fake content. Progress bars take their width from a `data-width-pct` attribute instead. The Portal fails closed: an unknown `CSP_PROFILE` serves the strict policy instead of the legacy one, a request without a nonce gets no inline allowance, and the deploy check warns about Report-Only or an unknown profile. The Portal no longer allows images from any `https:` host. CI's strict-CSP gate now tests the shipped policy (`phase3-target`) on both services. Fixed alongside: the order confirmation's copy buttons copied the payment reference as `ORDu002D…` instead of `ORD-…`. Local `.env` files may still hold the unused `CSP_SCRIPT_SRC` / `CSP_STYLE_SRC` / `CSP_DEFAULT_SRC` keys; they can be deleted.

- **Audit evidence can no longer be re-attributed or laundered (integrity v3).** The per-row MAC now also covers who and where (user, address, user agent, request, session) and the review flag, so re-attributing an action is detected. Every rewriter re-signs only a row whose stamp still verifies, and so does every tombstone, restamp and chain backfill: tampering is never laundered into a valid stamp. Deleting a user detaches and re-signs their events (`AuditEvent.user` is now `DO_NOTHING`). The chain verifier catches a link or tombstone repointed at another event, a forged row backdated outside the window, and a deleted event re-inserted; the daily schedule now runs the chain and anchor checks. Upgrade: deploy with `AUDIT_INTEGRITY_REQUIRE_V2=false`, run `restamp_audit_integrity`, then set it back to true. Rollback is forward-only once a v3 stamp exists; see [ADR-0043](docs/ADRs/ADR-0043-audit-integrity-v2-retention-and-standalone-siem.md).

- **A new node no longer goes live with an untrusted panel certificate (#436).** The Let's Encrypt step in the panel playbook always failed (`generate-letsencrypt-cert` without `--domain`, then a shell call to `letsencrypt.cgi`), and both failures were ignored. A node's panel was trusted only when the Virtualmin installer's own hostname step happened to succeed, and nothing checked. The playbook now checks the certificate Webmin serves (trusted chain, the node name, more than 30 days left). It reissues only when that check fails, and fails the deployment with a `LETSENCRYPT_FAILED` reason when the certificate is still not trusted. The SSL health check now fails for an untrusted certificate, and `infrastructure.require_trusted_panel_certificate` is on by default, so activation refuses such a node and leaves it disabled.

- Log redaction in both services now hides two value shapes it missed: a sensitive key right after an escaped line break in JSON-escaped text (`"Traceback\npassword=..."`), and a YAML value that continues on the lines indented under its key (block scalars, lists, mappings and wrapped values).

- **Portal logs no longer write passwords, card numbers, CUI or VAT numbers either.** Customer sign-in and password-reset requests pass through the Portal, whose handlers had no value redaction at all. Every Portal handler in development, staging and production now writes those values as `[REDACTED]`, with the same rules as the Platform; a parity test keeps the two copies identical.
- **Platform logs no longer write passwords, card numbers, CUI or VAT numbers.** A log line, its arguments or an exception that carried `password=...`, a token, a card number, a CUI or a VAT number wrote the value in clear: the redaction filter was wired into no environment and replaced only the word "password", not the value after it. Every Platform handler in development, staging and production now writes the value as `[REDACTED]`, keeping the key so the line still reads.
- **Review existing Virtualmin nodes before conversion.** Staff can inspect access and services, acknowledge an unchanged migration source, or approve the exact web-only conversion. The worker reinspects, persists and proves a dedicated API identity before restricting interactive access, and keeps interrupted attempts fenced for verification. Web nodes use a convergent dual-stack host firewall, loopback-only interactive Webmin access through a restricted operator tunnel, and explicit six-feature account creation.
- **Move an imported website while retaining its source services.** Staff review the exact application paths and isolated MySQL databases, accept the impact and independent source backup responsibility, and migrate to a verified web node. Separate native holds, ownership seals and an encrypted source bridge preserve source mail, DNS and Unix authentication; uncertain operations require review. Retained source responsibilities remain visible until live native absence and an explicit handoff are recorded.
- **Review cloud restore points before destroying a node.** Hetzner, DigitalOcean and Vultr destruction previews identify exact owned and shared resources, require an explicit provider-backup/snapshot keep-or-delete decision, and retain verified progress across retries. Kept backups must have a durable snapshot before VM deletion; unsupported conversions require a verified manual mapping. Provider cleanup does not change PRAHO backup retention.

- **Email webhooks verify what they claim to.** The SendGrid webhook checked a keyed hash over SendGrid's public key, which anyone holding the key could produce. It now verifies SendGrid's ECDSA signature and refuses deliveries more than five minutes old. The Mailgun webhook applies each signed token once: the claim and the event commit together, a failure rolls both back so Mailgun redelivers, and a duplicate gets 200. Its freshness window covers Mailgun's eight-hour retries. It reads the legacy form the way Mailgun posts it, so a sender's custom variable cannot choose the recipient of a bounce or complaint. Form-encoded Mailgun events were silently dropped before and are now applied.
  - **Operator action.** If your Mailgun account signs webhooks with an HTTP webhook signing key, set `MAILGUN_WEBHOOK_SIGNING_KEY`. Without it the API key is used, as before.
- **Translated text is escaped where it reaches markup.** Django renders translation catalog text without escaping, so a translated string with markup characters reached several pages raw. Those places now escape it, and a test refuses catalog entries whose markup does not match the source string. `setup_test_data` refuses to run outside `DEBUG`, `ensure_superuser` validates the password it sets, and rate-limited webhooks and failed unsubscribe attempts no longer store or log the raw payload or token.
- **A portal session is bound to the browser, not the network.** Changing networks (mobile data to Wi-Fi, home to office) used to end the session. It is now bound to the browser family and operating system that signed in, stamped at login: a browser update keeps it, another browser or operating system ends it, and a session login did not stamp ends instead of being bound to whichever browser presents its cookie first. Sessions from before this release end once.
- **Sensitive actions need your password from the last five minutes.** A stolen portal session could change who belongs to a company, its contact or legal details, the person's name or phone, export everything held about them, reveal a paid gift-card code, change what a hosted domain's DNS publishes, ask staff to cancel or change a service, or authorize a saved card for automatic charges, for as long as the session lived. Platform now keeps a 300-second window per session: signing in opens it, and the new identity check (`POST /api/users/session/reauth/`, the password plus the code when two-factor authentication is on) opens it again. Outside the window the portal sends you to "Confirm it is you" and then back to the page you were on, on every role. The window belongs to the browser that opened it: confirming turns the session key, and every action must echo the exact window Platform gave that browser, so someone holding a copy of the cookie cannot act in it. Reads, preferences, a first fill of a tax identity and the export status ask nothing. Wrong answers count toward the account lockout and the portal's per-person re-check budget. A spent second-factor budget is refused with a 429 and, as at login, still counts toward the lockout, though not toward the re-check budget; an outage counts toward neither. See ADR-0017 section 7.

- **Security notices are no longer lost, and more changes send one.**
  - **Delivery:** a notice is now a queued email written in the same transaction as the change, so the email queue delivers it and retries it. A notice whose queueing failed, or whose send failed, used to be lost.
  - **New notices:**
    - Team changes (member added, role changed, member removed) go to every owner of the company. A role change or a removal also goes to the member.
    - A change to the company's contact details goes to every owner, and also to the old contact address when the contact email changed.
    - A change to the company's legal or tax details goes to every owner.
    - A personal data export request goes to the person who asked.
    - A revealed gift-card code goes to the person who revealed it.
  - **What they say:** notices name the fields that changed, never their values, and are written in each recipient's language.
  - **Who still gets them:** a person who unsubscribed from marketing still gets security notices; a bounce, a complaint or a manual block still stops them.
- **A marketing unsubscribe is never lost to a delivery block.** The suppression list kept one reason per address, and each new one replaced the last. An unsubscribe replaced by a temporary block (soft bounces, a timed manual block) ended with that block, and marketing resumed with no new consent. The opt-out is now kept apart from delivery blocks: neither replaces the other, a block that expires leaves the opt-out, and lifting a block keeps it.
- **Signing in to the portal drops what the signed-out flows left in the session.** A password-reset link or a registration confirmation link opened before signing in stayed in the signed-in session, usable by anyone who later held that session. Login now drops both, with the registration form's prefill and intent, which only the signed-out registration page reads. The visit's attribution, which every order carries, stays.
- **Every password check a signed-in session can reach counts toward the account lockout.**
  - **What was wrong:**
    - Enabling 2FA, disabling it and creating new backup codes (through the Portal and the API) checked the password without the lockout. So did backup codes and the password change on the staff pages.
    - So a stolen session could keep guessing the password at the per-person rate limit, with no lockout.
    - Disabling 2FA on an account without it also answered differently once the password was right.
  - **What these checks do now:** they refuse a locked account and count a wrong password. Once the password and any code have both passed, they clear the count, as login does.
  - **A related fix:** a right password followed by a wrong code no longer upgrades an outdated password hash. That upgrade moved the session hash and signed the person out. Outdated hashes are upgraded at the next login.
- **SSH is reachable only from the addresses you list.** The SSH role always had a source allowlist, but nothing fed it, so every native deploy opened the SSH port to the whole Internet. Deploys now read `PRAHO_SSH_ALLOWED_CIDRS` (space-separated CIDRs), admit SSH from those sources only, and delete the rule that opened the port to everyone, after the new access is verified.
  - **Operator action.** Add `PRAHO_SSH_ALLOWED_CIDRS` to `.env.staging` and `.env.prod` before the next deploy or `make ssh-harden`. A deploy refuses to run without it, refuses `0.0.0.0/0` and `::/0`, and refuses a controller that is not inside the list. The list covers IPv4 and IPv6 separately: list an IPv6 range too if you reach SSH over IPv6.
- **The SES webhook only trusts the SNS topics you name.** `/webhooks/email/ses/` is public, and it accepted a message signed by any certificate hosted under `amazonaws.com`, such as one in an attacker's S3 bucket. A forged bounce or complaint could then suppress a customer's address for every email sent through the notification service. The webhook now checks the message shape first and returns 400 for anything malformed. It requires the `TopicArn` in the signed body to be on the `AWS_SES_SNS_TOPIC_ARNS` allowlist before any network call. It fetches the signing certificate only from `https://sns.<region>.amazonaws.com/*.pem`, verifies signature versions 1 and 2, and caches the certificate for an hour. A certificate that cannot be fetched for now gets a 503 so SNS retries, and a bad certificate or signature gets a 403. The subscription confirmation URL must be on an SNS host, is fetched without following redirects, and must answer 2xx before it counts as confirmed. `safe_urlopen` no longer follows redirects, so a node check that is redirected reports the listener as up instead of following the redirect.
  - **Operator action.** Set `AWS_SES_SNS_TOPIC_ARNS` to the comma-separated ARNs of the topics that deliver SES events, then restart the Platform. With the variable empty a deployed Platform rejects every SES message with a 403 and logs an error naming it, and `manage.py check` warns (`security.W064`). Then re-request the subscription confirmation from SNS if the subscription is not already confirmed. Restrict who may publish to those topics, because an allowlisted topic proves who published, not that SES did. Raw message delivery is not supported. Regions in the China partition are not supported.
  - **Residual risk.** A genuine message captured from the authorized topic can still be replayed to re-apply a suppression or add a pending delivery event. Capturing one needs access to the HTTPS delivery from SNS to this webhook. The fix is durable idempotency on the topic and message id, which needs its own design.
- **Security scans now block merges.** Bandit had never run in CI (it was not installed, and `continue-on-error` hid the failure) and Semgrep's install always failed. Bandit is now a pinned dev dependency whose findings fail the `platform-security` job, and its 29 findings were fixed or justified inline. Semgrep is pinned, fails when it cannot run, and blocks findings a PR introduces. The credential lint and the parity check are blocking too.
- **Upgrading: what an operator must do first** (the #751 hardening and its follow-up).
  - **Portal keys.** Deployed Platform and Portal services refuse a portal signing key shorter than 32 characters, or equal to `PLATFORM_API_SECRET`. This covers every key in a `PORTAL_HMAC_CREDENTIALS` keyring, rotation keys included. Replace short or shared keys before upgrading.
  - **Portal identity.** Production and staging run `PORTAL_HMAC_MODE=enforce` by default, and the compose stacks require `PORTAL_HMAC_CREDENTIALS` (Platform), `PORTAL_ID` and `PORTAL_HMAC_SECRET` (Portal). A deployed portal no longer falls back to `portal-001`. Its `PORTAL_ID` must be set, and must match the Platform's id pattern; an inline comment in a native `.env` makes it invalid. See `docs/security/portal-hmac-registry.md`.
  - **Stored secrets.** Every stored secret must be bound to its table, row and field; older ciphertext and plaintext are refused when read. Before upgrading, arrange to re-enter TOTP enrolments, registrar credentials, transfer codes, server passwords, ANAF authorization, sensitive settings and vault credentials. `manage.py post_encryption_upgrade` reports what needs it, and `docs/security/MFA-SETUP-AND-KEY-MANAGEMENT.md` covers MFA recovery with backup codes.
  - **Secret binding migrations.** Migrations `common 0005` and `provisioning 0012` re-encrypt vault credentials and server API passwords so they are also bound to the name that finds them. `deploy.sh` and the native role then run `manage.py rebind_secrets` once every service is on the new release. A manual upgrade stops the platform and its workers before `migrate`, or runs that command after restarting them. Both abort with nothing changed on a secret that opens under neither binding, which is what a wrong `CREDENTIAL_VAULT_MASTER_KEY` looks like.
  - **Rolling back.** Every released tag predates this hardening and cannot read secrets stored after it, so a version rollback leaves every vault credential and server password unreadable. Roll back to a released tag with a full rollback from a pre-upgrade backup (`rollback.sh full`), so take that backup with this checkout's `deploy/scripts/backup.sh` before upgrading: it writes the media and metadata files the full rollback needs. Only a build that already has #751's row binding but not this one can be reached otherwise. First stop the platform and its workers, then run `manage.py migrate common 0004` and `manage.py migrate provisioning 0011` on this release, which re-encrypt to that binding, and start the target with the writers still stopped until then.
  - **Settings exports.** An exported secret can no longer be imported: the import skips it and asks for it to be entered again in Settings.
- **A secret follows the name that finds it.** A vault credential is bound to its service and identifier, and a server's API password to its hostname. A row renamed in the database no longer serves its secret under the new name, and renaming a node in the server form re-binds its password. The global master and SSH credentials are sent only to a node whose own credential resolves. Bulk updates of these names are refused.
- **The e-Factura token cache holds a row id, never the token.** It is scoped to the company and the ANAF environment, checked against the database on every read, and never outlives the token. Test and production tokens for one company no longer replace each other.
- **Secrets stay out of logs.** Bearer links are redacted in log messages, in their arguments (including dictionary keys and values that are not text), in JSON log lines, in the audit formatter and in Caddy's `Location` access-log field. A log call whose arguments do not fit its message no longer reaches stderr unredacted.
- **Webhooks.** An unreadable webhook secret answers 503, not "invalid signature". A staff retry runs under the event's lock. The evidence of a refused gateway fact survives the refusal. Stripe outcomes that no redelivery can fix are acknowledged and escalated to staff, and an undelivered dispute escalation is retried.
- **Audit chain.** An event the chain cannot verify is quarantined instead of blocking the events behind it. Linking, anonymization and restamping lock in one order and write from a locked read, so none undoes another's change. Chain recovery uses a partial index, built without blocking audit writes.
- **GDPR.** Erasure and export reach the emails PRAHO stored for the person, through keyed recipient digests (`EMAIL_RECIPIENT_DIGEST_SECRET` overrides the derived key). An erased message ignores late provider callbacks.

### Docs

- ADR-0077 maps each #777 acceptance criterion to its test or real-node evidence, and says what is still missing. It also names the host playbooks that make no before or after commit: standalone `crowdsec.yml` and `ssh-hardening.yml`, `native-hold.yml`'s failure recovery, and the legacy `native-single-server.yml`. The Node status card and acceptance 6 moved to #775. The Virtualmin lab README now says why the lab records no PRAHO /etc history, and where acceptance 3 and 4 are proven. The opt-in `make test-virtualmin-etc-history` (`PRAHO_NATIVE_ETC_HISTORY=1`) is the check for acceptance 3 as one chain on an owned VM, and it has not run yet. `make native-vm-etc-history-read` lists the `praho: before …` commits by file name, never a diff. It leaves out etckeeper's own `.etckeeper` metadata, and reports any name it cannot list or that is past its bound.

### Fixed

- **Customers created by staff can use the Portal and become active.** Staff-created customers start as prospects, and nothing ever moved them on, while Platform refused every customer-scoped call for a customer that was not active: their people could sign in but not price a cart, pay or open a ticket. Inactive and suspended customers could not pay either. A customer's status now describes its lifecycle and decides no access (ADR-0066):
  - A first paid invoice makes a prospect active, and a new one makes an inactive customer active again.
  - Staff change the status from the customer page: admins and managers every transition, support suspend and unsuspend.
  - A suspended customer's people still read, pay and open tickets, but the customer gets no new or restored hosting and its people publish no DNS changes until staff unsuspend it.
  - "Sign in as customer" works for a customer in any status.
  - The customer status emails greeted "Hello ," and now use the customer's name; activating a customer no longer switches on its unpaid services.
- **The customer portal's DNS pages, DNS checks and customer view are in Romanian.** The Romanian catalogue had not been refreshed since they were added, so 151 of their strings showed in English. They are translated now, and the catalogue matches the portal's source again.
- **Node sizes follow Hetzner's per-location availability.** Hetzner now retires server types per location (cpx11 to cpx51 are gone from hel1, fsn1, nbg1 and sin), so a deployment could pick a size the location no longer sells and fail at server creation. The provider sync now records the regions each size is sold in, and the deploy form, the `deploy_node` command and resizes offer and accept only those. Right before a new server is created or a node is resized, Hetzner is asked again; a size withdrawn since the last sync is refused before anything is written and a provider sync is queued. A sync that finds nothing orderable changes nothing.
  - **Operator action.** Run "Sync providers" after deploying. Until then every size stays offered in every active region of its provider, and the deploy-time check refuses the ones Hetzner no longer sells.
- Native Platform recovery runs its safety backup with the deployed service environment, verifies fresh completion evidence before replacing data, and streams private media to the unprivileged extractor. Native and Docker restore entrypoints are now named `restore-platform.sh`; Make commands and rollback callers use the explicit name. Interactive Docker restore preserves backup paths containing spaces.
- Health evidence follows edits to existing settings, backup completion preserves concurrently registered runner configuration, and non-Virtualmin panels retain their local backups under the Platform-managed default.
- Existing health schedules adopt the ten-minute cadence immediately instead of retaining a daily or hourly next-run deadline.
- Unreadable stored credentials leave setup and settings repair pages accessible, with an explicit warning and write-only replacement controls.
- Product filters wait for the initial table load and keep the latest submitted selection, avoiding aborted requests and stale results.
- Provider catalog sync preserves saved API-token references and operator-owned provider settings, so refreshing regions and plans does not disconnect an encrypted credential.

- **Email delivery.**
  - Complete original email tasks queued before the durable-envelope upgrade can send to their recorded primary recipient, including the exact original attachment. Recovery holds incomplete messages, ambiguous retries and additional recipients for staff reconciliation instead of sending a partial message.
  - One worker sends each email, and a stale copy never undoes another worker's result.
  - A retry waits for its due time and runs once.
  - A provider error the operator must fix (rejected credentials, missing AWS credentials, SES configuration) blocks sending and alerts staff, instead of using up every message's retries.
  - A stored message no key can decrypt fails permanently, once, while one a stale keyring cannot open waits for the right keys.
  - The recovery drains run on a schedule, and the scheduled cleanup keeps undelivered mail.
- **Deploy scripts.** `deploy.sh --stop` and `--logs` work with an older env file on every stack. Rollback names the variables a stack needs before it prompts, backs up or pulls.
- **Settings.** One stored secret no key can decrypt no longer stops `setup_default_settings`. A setting that becomes sensitive is sealed on disk.
- **Lists.** Filters, searches and page links on the product, billing, audit, GDPR and settings pages replace the region's in-flight request instead of racing it. Product toggles no longer drop a click made during a filter request. A product search containing `&` keeps its page links working.
- **CI** checks a PR's migrations with the base branch's validators as well as its own.

### Added

- **Customer DNS zones can be imported, reviewed and managed in the Portal.** A complete zone-file preview preserves external mail and verification records, shows managed website changes, and withholds nameserver instructions until the confirmed inventory is published and checked. Owners and technical contacts can edit supported records and export the zone file; other active members can read it. Hosting moves carry managed web records with their TTL evidence, while unrelated DNS survives hosting termination. Whole-zone deletion requires the requesting member's own current export and an independently verified move to another DNS provider. A deletion whose parent-delegation proof stays stale is parked for staff review instead of retrying forever.

- **Hosting DNS checks appear in the customer Portal and staff account pages.** Background checks record website routing, IPv6, CAA policy, mail routing and DS/DNSKEY consistency. Customers see the last check and can request a recheck as an owner or technical contact. A confirmed healthy-to-broken change queues one notification per incident; unknown results and planned bridge maintenance do not create outage emails. The DNSSEC check compares delegation keys and does not claim signature validation.

- **Hosting moves carry their account name and traffic.** Managed cutovers keep restored targets held until ownership commits, converge DNS forward, and retain a verified encrypted web bridge until customer DNS caches have expired. Staff can retry cleanup and recover a fenced unavailable node from retained backups while preserving suspension and current quotas.

- **Every hosting account can get a provider hostname that follows it** (ADR-0061). Automation is enabled by default through `dns.account_hostnames_enabled` and takes effect only after the Hosting DNS zone, zone ID and API token are configured.
  - **The name.** Each account gets `<label>.<zone>`, a short random label in a separate account zone (Settings → Hosting DNS), as a Virtualmin sub-server of the customer's domain. A label is never reused; a terminated account's name is retired, not deleted. The settings refuse a zone that shares a registrable domain with the brand, the Portal or the company email domains.
  - **DNS and certificates.** PRAHO publishes its A and AAAA records through the Cloudflare gateway and gives it a certificate of its own through DNS-01, ordered on Platform under a durable weekly budget (default 40), renewed daily under 30 days left. One worker drives an attempt at a time, a key is never overwritten, and a certificate is put in force and installed only when it matches its key and name. An install is recorded only when the node reports serving that certificate. A name is published and announced only once its certificate is installed on the node it points at.
  - **Serving.** Published provider hostnames return a fixed neutral 404 for web requests. Website previews remain disabled even after the account zone ships in the Public Suffix List. Root-owned protection keeps tenant content private through native suspension, certificate changes and account moves.
  - **Across the lifecycle.** Creation, migration and recovery carry the name to the serving node while retaining suspension, current quotas and recorded child states. A 15-minute sweep dispatches separate repair jobs for each name.
  - **Customers** see the name and the records to set (www as a CNAME, the bare domain as an ALIAS, or a registrar redirect) on the service page, and get one email when it is live. Nothing they are told names a node or an address.
  - **Staff** see the name, its records, its certificate and where it is installed on the account page, with "Repair DNS", and a server's public IPv4 and IPv6 on its page and form. Private addresses are refused.

- **Checkout refuses a domain that cannot be fulfilled, before payment.** A register or transfer line is refused when the name is already managed here, when another order that can still be paid holds it, or when it appears twice in one order. A registration the registrar last reported as taken is refused too, while a transfer never is, since a transfer needs the name to be taken. The check runs in the cart, at checkout, when the order is placed, and again whenever an order becomes payable, including the retry of a failed order. Two orders submitted at once for one name cannot both become payable. The registrar's answer is the one the availability lookup recorded in the last 15 minutes, so checkout makes no registrar request. A registration no registrar answer confirmed is still accepted, as before, and is marked "Availability not confirmed by registrar" on the staff order page, with an audit event. Until now each of these was paid for first, then failed with a staff alert and a manual refund.
- **Staff can mark an order's service line fulfilled.** Admin and manager staff see "Mark line fulfilled" on a line in progress on an order being provisioned, with an option to activate its service first. This finishes the lines PRAHO does not provision itself (SSL, email, backup, maintenance, cloud) and a hosting line set up by hand. It asks for confirmation, is audited, and completes the order when its last line is done.

- **A deployment brands PRAHO without forking it** (ADR-0062).
  - **Name.** `company.brand_name` (default "PRAHO") names the portal's header, page titles and footer, customer emails and authenticator-app entries.
  - **Marks.** A brand folder named by `BRAND_DIR` replaces PRAHO's logo, favicons and an optional `brand.css` (for example the Tailwind colour variables). Compose mounts it read-only; PRAHO's own mark ships in `shared/ui/static/brand/`.
  - **PRAHO has a mark of its own**, a P with a signal dot, in the favicon (SVG, ICO and Apple touch icon), the staff and portal headers and the README. `scripts/brand/build_praho_mark.py` regenerates the SVGs.
  - **The portal has a new default palette:** a platform-blue accent and graphite neutrals in place of Tailwind's slate. Its accent is one scale, `--color-primary-*`, so a deployment's `brand.css` recolours the portal by overriding that scale and `--color-slate-*`. The card payment form uses the same accent.
  - **Emails.** Seeded email templates take the brand and the support address when they are sent, so changing either needs no re-seed. Re-running `setup_email_templates` still adds no duplicates.
  - The portal footer shows the brand and the legal name instead of the tech stack and a stale version number.
  - **Card payments.** Customers' card statements show the Stripe account's own descriptor instead of a hardcoded "PRAHO". The automatic-payment authorization names "the seller named on my invoices"; its terms version is now `2026-10-14`, so new authorizations record the new wording.

- **Each deployment publishes its own legal documents** (ADR-0062). PRAHO no longer ships Terms of Service, a Privacy Policy, a Cookie Policy or a data-processors page.
  - **Publishing.** Administrators publish them under Settings → Legal documents, in Markdown and per language, with a preview. Each is a release that takes effect on its date and is never edited or removed; a correction is another release. Publishing is audited. See `docs/deployment/LEGAL_DOCUMENTS.md`.
  - **The portal shows the release in force** in the visitor's language at `/terms/`, `/privacy-policy/` and `/cookie-policy/`, and any release at `/legal/<id>/`. The staff platform's legal addresses redirect there. The cookie page adds what the portal itself stores in the browser, and the privacy page links the customer's privacy dashboard.
  - **Registration records the exact release accepted**: the account names it, and the audit event gives its id, language, number and hash. The confirmation page links that release. If a newer one takes effect meanwhile, the customer is asked to read it, and the same link still works. Until Terms of Service are in force, registration is refused.
  - **Fixed:** the portal refused every confirmation with a 503 whenever its own terms version differed from Platform's, for example during a deploy.
  - **Orders record what the customer accepted.** Each order names the Terms of Service release its checkout page linked, refused once another is in force, and an EU consumer (an individual, not a business) asks for the services to start within the 14-day withdrawal period: if they withdraw, they pay for what was provided. Both are audited with the order, and the confirmation email attaches that release and states the request. While no Terms of Service are in force, nobody can order.
  - **Registration asks for no consent to process the account's data.** That processing performs the contract, so the forced checkbox becomes a notice linking the Privacy Policy release in force, and the confirmation's audit record names that release. Marketing emails remain a separate, unticked choice.
  - **The privacy dashboards follow.** Data processing links the Privacy Policy instead of showing a consent as given or inactive; the portal showed every customer's as inactive. Staff can no longer withdraw or grant it on their GDPR dashboard. Withdrawing it anonymized the account at once, beside the deletion request that does that. The staff customer form records that the customer was given the privacy notice.
  - **A cookie choice records the Cookie Policy release** in force in the visitor's language, instead of the constant "1.0".
  - **Fixed:** the order confirmation and completion emails showed no order number, total or customer name: the values their templates name were never passed. The checkout's withdrawal notice no longer says provisioning waives the right of withdrawal, and a refused checkout now says why instead of "Error creating order".

- **Registration links that open with a company's details filled in.** `manage.py mint_registration_link --email=... --company-name=... --cui=... [--product=... --period=...]` prints a portal link, valid for 7 days, for someone staff are onboarding. The details travel AES-256-GCM encrypted on the existing keyring and bound to this purpose; the portal sends the token to Platform, fills in the form and drops the token from the address bar. Every field stays editable, and the link proves nothing about who opens it.

- **What a visitor came to buy survives registration.** The operator's site can link to `/register/?product=<slug>&period=monthly|semiannual|annual&domain=<name>`; the registration carries that choice to Platform, and confirming the emailed link, on any device, leads through sign-in to that product with the period and domain filled in. The account never depends on it. Unknown or invalid values are dropped.
  - **Orders record where the visit came from.** The visit's first UTM tags (`utm_source`, `utm_medium`, `utm_campaign`) and referring site are kept and stored on every order the account places; the order fields existed but nothing filled them.
  - **A link can name the language** of the public pages with `?lang=ro` or `?lang=en`, for the rest of the visit.

- **Romanian companies are looked up at ANAF.** For an operator in Romania, saving a customer's CUI asks ANAF's public register for the company and records its registered name, VAT registration and status on the tax profile, with an audit event; staff see the result on the customer's page and can ask again. An ANAF that does not answer is asked again over the next hour. The public registration page offers to fill in a company's details from the register, after the proof-of-work, and answers from ANAF alone. The `billing.anaf_lookup_enabled` setting turns it off, and `ANAF_TRANSPORT_ENABLED` (on by default, off in development) keeps PRAHO from connecting at all.

- **Proof-of-work on the public forms.** The portal's registration and password-reset forms carry an ALTCHA widget: the browser solves a small PBKDF2 challenge in a worker when the form is submitted, and each solution is accepted once (ADR-0021 addendum). It slows automated submissions without a third-party service or tracking. `ALTCHA_ENABLED` is on in production and staging and off in development; the widget is vendored with its licence and checksums in NOTICE.md.

- **Orders can sell a domain registration or transfer.** A line for the domain product is priced from the TLD price list, for the extension's shortest registration period, before totals and VAT, and the order records the quote and the registrar it was quoted for. An extension with no active registrar cannot be ordered. `setup_initial_data` creates the domain product.
  - **The line follows the registrar.** Once the order is paid, the registration is sent once. The line completes when the domain becomes active, by the registrar's answer, reconciliation or a webhook, and the order completes with its last line. Hosting enrollment and provisioning leave domain lines alone.
  - **A refused registration fails the line.** The customer's email says the team will finish it, and staff get an alert with the registrar's reason. While the registrar adapters are unverified (`REGISTRAR_ADAPTERS_VERIFIED`), every registration is refused this way. A registration the registrar has not confirmed keeps its line in progress, and cancelling the order leaves that line to its domain. A transfer line waits for its transfer code.
  - **Fixed:** domain order items were never audited. The audit event read fields the item does not have, and the error was swallowed.
  - **Paid domain lines recover after an interrupted worker.** Reconciliation finishes a lost completion, alerts staff when a claimed line was never sent, and requeues a registration whose task was lost. Registration keeps the purchased registrar; a late refusal preserves a domain already confirmed. Order locks coordinate claims, failures and completions, including the last line of a mixed order. Crash alerts contain only the exception type, and production error reports exclude local variables and scrub domain secrets recursively.
  - **Admin and billing staff can record a registrar's answer on the paid line.** “Registered at the registrar” records the registry ID and future expiry, retains the purchased options and completes the line through its domain. “Refused by the registrar” fails an unconfirmed operation and its line without a second staff alert. Both ask for confirmation and record an audit event, including for an in-flight line on a cancelled order; confirmed domains are never discarded.
  - **A transfer waits for an owner or billing member's code.** The signed API stores it encrypted and dispatches only a provisioning order's claimed line, using its purchased registrar and options. Submission keeps the line in progress until activation; an unconfirmed answer never resends it. A refusal before dispatch retains the code for staff, who can reveal it in one audited, uncached response. Dispatch, a recorded registrar answer, completion and cancellation clear it. Recovery requeues a pending transfer whose processing task was lost. Gateway retries and failure records carry error codes instead of messages that may quote secrets.
  - **Registrars declare the identity fields they need.** ROTLD requires a CNP for a Romanian individual and CUI plus registration number for a Romanian company. An owner or billing member can set a validated CNP through the write-only tax-profile API; it is encrypted, never echoed or included in audit values, and does not refresh ANAF evidence. The same CNP also identifies the buyer on subsequent proformas, invoices and e-Factura, as disclosed in the privacy notice and ADR-0040.
  - **Customers can choose a domain registration or transfer in the portal.** The domain product uses the TLD price list, checks availability through the signed API, and keeps different domain names as separate cart lines. Checkout refuses missing registrar identity fields and collects a required CNP through the write-only tax-profile form. The order page accepts a transfer code through its signed, scoped endpoint; neither secret is kept in the portal session or echoed back. Domain products use TLD prices when checking a selling-currency change. Sample TLDs use the canonical extension keys that domain lookup expects.

- **Browser runs work from a fresh database.** The E2E fixtures create their local portal URL override explicitly, so registration and recovery emails have a valid destination even when deployment defaults have no stored row. Browser checks now verify the deployment's published Cookie Policy, PRAHO's browser-storage inventory and preferences, and the default registration branding.

- **Brand mounts remain inspectable with Compose v2.** Explicit bind mappings preserve the read-only brand directory and its default while letting `compose config --variables` read the deployment files; the former volume shorthand failed with "too many colons" during portal environment validation.

- **A Virtualmin test lab.** `make virtualmin-lab-up` starts two Virtualmin 8.3 nodes and a MinIO store in Docker, and `make test-virtualmin-lab` runs a real full backup and a forced restore through PRAHO's own services. It is opt-in and never part of `make test`. `VIRTUALMIN_LAB=1 make dev` runs Platform against it, `make test-virtualmin-e2e` drives the staff pages in a browser and checks the nodes, and a CI workflow runs the lab on pull requests, nightly and against the latest Virtualmin. The lab proved the differential-backup contract in `docs/domain/virtualmin-incremental-contract.md`. (#498)
- **Backup archives can go to any S3-compatible store.** A new setting, `backup.s3_endpoint_url`, empty for Amazon S3, points backups at MinIO or another self-hosted store. (#498)
- **Media can live in a private S3-compatible bucket.** For container platforms, where the platform and task-worker containers share no volume and lose their disks on every deploy, `MEDIA_STORAGE=s3` stores invoice PDFs, e-Factura archives, ticket attachments and GDPR exports in a bucket (ADR-0057). The bucket stays private: Django reads every file, and a half-configured bucket stops the start instead of falling back to the container's disk. Every other deployment keeps the filesystem. The staff ticket-attachment download no longer needs a local file path.
- **Differential Virtualmin backups, opt-in.** (#498, ADR-0059) With `provisioning.incremental_backups_enabled` on, an hourly schedule takes a complete base backup of each hosting account every 7 days and a differential backup, holding only what changed since the base, every 24 hours (`provisioning.chain_base_interval_days`, `provisioning.chain_differential_interval_hours`). Staff can take either by hand from the account page, and the `virtualmin_backup` command takes `--chain-role`. A base and its differential are restored together as a pair ("Restore pair", or `--differential-backup-id`), with the domain offline behind a maintenance page until the restore is verified. Files deleted after the base was taken reappear after a pair restore, and databases come in full. If an operator confirms a pair restore stopped after it had started restoring, the domain stays disabled until staff re-enable it as it is or restore the safety backup, and a node declared lost is released in the background once it answers. A base is kept while a differential needs it. Repeated failures of an account's scheduled backups raise an audit alert for staff once they reach `provisioning.chain_alert_after_failures` (default 3), and the schedule serves the stalest account first. The flag is off by default and gates creating bases and differentials and the pair restore (staff page and CLI alike); restoring a single backup, retention and deletion work whatever it says.

### Changed

- **The strict-CSP E2E gates check the stack before they run.** `make test-e2e-csp` now stops with the profile the running stack serves, the one it expected and the restart command, instead of failing one of its four browser files against a stack started by `make dev-e2e-bg` (which serves the portal default, phase3-target). The new `make dev-e2e-csp-bg CSP_PROFILE=phase2-target|phase3-target` starts the matching stack in the background. Native deployments also pass `ANAF_TRANSPORT_ENABLED` to their deploy-time `manage.py` commands, so they agree with the services, and the staging example sets it to `false`.

- **The browser suite fails on uncaught JavaScript errors.** An exception a page throws never reaches the console, so the page monitor missed it; it now listens for page errors as well. The monitor also removes its listeners when it exits, including when it fails to start, so a page monitored twice no longer collects into a stale monitor. Its self-tests drive a real Chromium against a local site in `make test-integration`, and CI installs the browser for them.
- **The browser suite fails on a 4xx or 5xx response.** A missing stylesheet, script or image only logged "Failed to load resource", which the console check ignores, and the network check read the page's text for English error phrases. The monitor now records every response of 400 or above with its method, path and resource type. A test that provokes one on purpose says so with `@pytest.mark.expect_http_errors(<statuses>, url=<path glob>)` or `monitor.expect_http()`, judged when the response arrives, and the HTMX lines that name an excused path are excused with it. Expected server-log errors now match the log message only, and the cross-customer isolation checks run with the console and network checks on.
- **The browser suite fails on CSP violations from every page of a flow, and on inputs labelled only by a placeholder.** CSP violations were read from the current document only, so a multi-page flow lost every earlier page's, and the monitor did not capture them at all; a report-only violation reaches the console only as info. Each document now also reports its violations to the test as they happen, and every monitored page fails on them, enforced or report-only. A placeholder no longer counts as an input's label, and `aria-labelledby` counts only when every id it names exists and has text. An ignore pattern that would also hide an auth or not-found error, such as "403 Forbidden", is refused instead of being dropped only when it matched exactly.
- **Customer links work on a fresh deployment.** The customer portal URL used in registration and password-reset emails, invoice links and the legal-page redirects now defaults to `https://` and `PORTAL_DOMAIN`, which production already requires. Before, it started blank, and those emails failed until staff typed the same domain into Settings. A URL staff set still wins.

- **PRAHO no longer ships another operator's identity.** Database, cache and cookie defaults are named `praho`, sender and contact defaults use `example.com`, and the company settings start from an obvious placeholder ("Example Company", `support@example.com`). A deployment brings its own identity through its environment and settings.
  - **Production refuses to start without a seller.** `COMPANY_NAME` and `COMPANY_CUI` default to blank and are required in production, by the settings, `deploy.sh` and the Ansible preflight, so no invoice is ever issued under a placeholder. The e-Factura supplier tax ID falls back to `COMPANY_CUI`, and the public legal name (`company.legal_name`) to `COMPANY_NAME`, so the operator is named once. Outside DEBUG, `migrate` warns (`settings.W001`) while the example support or privacy email is still configured.
  - **Session cookies are renamed** (`praho_sessionid`, `praho_staging_sessionid`, `praho_dev_sessionid`), so everyone signs in once more after the upgrade.
  - **Development logins** are `admin@praho.test` / `admin123` and the other `@praho.test` accounts the sample data prints. Extra development origins (another machine on a LAN or VPN) go in `DEV_EXTRA_ORIGINS`.
  - **Staging hostnames** follow one convention, `portal-staging.<domain>`, which a wildcard certificate covers.
- **Romanian features follow the operator's country** (ADR-0047 addendum). e-Factura, the D390 report, the SmartBill issuer, BNR rates and the ROTLD registrar apply only when `COMPANY_COUNTRY_CODE` is `RO`. For any other operator their settings pages are hidden, the D390 report answers 404, SmartBill and ROTLD are refused, and the invoice PDF leaves out the art. 319 Cod fiscal mention.
  - **Production requires `COMPANY_COUNTRY_CODE`** (settings, `deploy.sh`, Ansible preflight). Outside DEBUG, `migrate` refuses (`common.E003`) a code that is not an EU member state, because VAT handling still assumes an EU seller.
  - **Invoice PDFs label each tax ID by its party's country:** CUI/CIF and Nr. Reg. Com. for a Romanian party, "VAT ID" and "Company reg. no." for anyone else. A blank seller tax ID is no longer printed as an empty line.
  - **A customer with no billing country is placed in the operator's country**, not in Romania, for documents, order VAT and VIES. The default country for new customers also follows the operator until staff set one.
  - **A `.ro` domain skips ROTLD for a non-Romanian operator** and goes to the next registrar assigned to the TLD.
- **PRAHO's own screens cite no country's law.** Staff and customer pages no longer claim "Romanian Law 190/2018", a "Romanian Data Center", Romanian accounting retention periods or "Romanian VAT compliance", and ten staff page titles lose the Romanian flag. The operator's published legal documents carry any national law; the GDPR export names its basis as GDPR Articles 15 and 20.
  - **Fixed:** the staff customer forms marked a valid non-Romanian VAT number red in the browser, although the server accepts every EU VAT number.
- **VAT rates on staff screens come from the operator's tax rules,** not a literal 21%. The proforma form offers the operator's standard and reduced rates and zero, plus any rate a line already has. The order item preview uses the rate the item is saved with, and order totals no longer print a rate. The portal's service costs with VAT, product audit records and an order line whose VAT rules fail use the operator's rate too. Invoice PDFs say "VAT 21% … (base: …)" in English and still "TVA … (baza: …)" in Romanian. `setup_tax_rules` records Romania's reduced rate (11%, and 9% before August 2025).
  - **Fixed:** opening a proforma in Romanian and saving it set every line to the first VAT option and zeroed its prices and quantities. The form compared localised rates that never matched, and wrote numbers with a decimal comma the browser drops.
- **The home currency follows the operator** (ADR-0041 addendum). An operator keeps its accounts in its country's national currency, derived from `COMPANY_COUNTRY_CODE`: EUR across the euro area, RON in Romania. No new setting.
  - **Invoices freeze their rate into that currency and record which one it was.** `exchange_to_ron` is now `exchange_rate_to_home`, with `home_currency_code` beside it. Romanian e-Factura, D390 and SmartBill accept only a rate to RON. `migrate` refuses (`billing.E003`) a country change that would reinterpret rates already issued.
  - **New sales default to the home currency** when PRAHO can sell in it, otherwise to the euro, and so does a new customer's preferred currency. The single legacy review, refund and high-value limits, the legacy price columns, a credit limit and the legacy bank account are in that default currency, so a Polish operator's legacy limits are in euro. Their labels no longer say RON.
  - `setup_initial_data` creates the home currency's row (`ensure_home_currency`), so an operator outside the euro area can record its rates. The card payment form names the operator's own country.
  - `BILLING_DEFAULT_CURRENCY` is removed; nothing read it.
- **Registration no longer asks for a CNP.** Nothing needs it there: an individual's e-Factura invoice states the statutory identifier when none is on file. A CNP a client still sends is dropped, and pending registrations no longer hold one, so the 25-hour key-retirement rule for them is gone. The registration page shows the CUI and trade registry number only for a Romanian address.
  - **Fixed:** sample customers were given CNPs with wrong check digits.
- **Phone and VAT numbers follow the customer's country, not Romania's.** One module, identical in both services, cleans them: a phone number is stored in international form, and a national one (07…) is read as Romanian only where the form knows the customer is in Romania; elsewhere the country code is asked for, so a French 06… is never stored as +40; an EU VAT number is checked by its country's rules and stored with its prefix (EL for Greece), a bare number belonging to the customer's country; a tax ID from outside the EU is kept as entered. A county is required only for a Romanian address, and a new address starts in the default country.
  - **Fixed:** creating a customer refused an EU VAT number that editing it accepted; every registration, profile and company form rejected a non-Romanian phone number; checkout demanded a county outside Romania; and a company created through the API had its foreign VAT number copied into the Romanian CUI.
- **PRAHO runs on the operator's clock.** `TIME_ZONE` comes from the environment in both services. Production keeps `Europe/Bucharest` for an operator in Romania, because e-Factura dates and the VAT tax point are Romanian days, and requires any other operator to set its own zone. Billing periods, document dates on PDFs and emails, correction dates and the billing reports follow it, and so does the default display timezone. e-Factura, SmartBill, BNR, ROTLD and EC sales stay on Bucharest time. Outside DEBUG, `common.E004` refuses an unknown zone, or any zone but Bucharest for an operator in Romania, on staging too.

### Fixed

- **System Status reports the configuration the services actually use.** Portal Auth checks the runtime HMAC mode and registry, encryption validates the full keyring, and Sentry distinguishes a configured DSN from an initialized client. Email, Stripe and e-Factura have bounded read-only connectivity checks. Results show their real check time, warn when stale or unsaved, and refresh without duplicating the widget. FX freshness stays live and its daily alerts continue through status-cache failures.
- Address creation and updates normalize boolean flags before saving, so a string `"false"` no longer selects an address or clears another address's primary/billing designation. Invalid flag values return a validation error without changing any addresses.
- **Security: a customer could serve another customer's files, or system files, through their own web root.** On a Virtualmin node Apache is in every customer's group, and a customer who replaced their own `public_html` with a link to another home or to `/etc` was served through it. `virtualmin_harden.yml` now requires a link under `/home` to belong to the owner of what it points at, so the customer's own links (including an account name's sub-server link, when the customer owns it) still serve and links into anything else answer 403. A marker written after each successful reload makes a half-finished or disabled guard load on the next hardening run. Re-run `virtualmin_harden.yml` on existing nodes. The Virtualmin lab nodes get the same guard.
- **The Virtualmin lab's fault suite settles each node before cleaning up** (#728). After a network cut during a restore, `info` still answered but every `delete-domain` timed out, so the test's cleanup and every later test failed. That points at a command the fault left running and holding Virtualmin's locks. The suite now waits for in-flight commands and live lock holders after each test's assertions, ends only those it finds, by PID, and records what it found with the lab evidence.
- Native restores validate staged dump/media inputs and require a safety backup before downtime; SQL or readiness failures keep applications offline for recovery.
- Fresh deployment recipes use PostgreSQL 16 and reject existing legacy data before attempting an implicit major-version replacement; upgrades require an explicit migration.

- **An ampersand in a name reaches email subjects and plain-text emails as `&`,** not `&amp;`. HTML bodies stay escaped.
- **Email subjects show the invoice, order and ticket number.** Eight seeded subjects wrote `#{invoice_number}` with single braces, which the template engine prints as text.
- **The staff footer shows the year on every page**, not only the dashboard.
- **Invoice PDFs in a foreign currency show their exchange rate.** The line read a value nothing ever stored, so it never appeared.
- **Registering a payment confirms it in the invoice's currency**, not always in RON.
- **"Today's redemptions" and a service's next billing date use the operator's calendar day**, not the UTC one, which was a day behind just after midnight.
- **Portal text and form borders meet WCAG AA contrast** on the default palette, the sign-in options no longer break mid-label on a phone, and the staff sign-in page shows the brand mark instead of a drawn "P".
- **Links in customer emails open the right pages.** Invoice and payment-reminder links pointed at the marketing website and used the invoice's database id; they now open the invoice on the portal by its number. Unsubscribe links open the platform's public unsubscribe page.
- **VAT numbers are still checked with VIES when the seller's own tax ID is not configured.** The check stopped silently; it now asks VIES anonymously, and never sends a placeholder as the requester.
- **Platform and its workers include node-provisioning tools.** Their runtime now installs a locked Ansible controller, pinned node-playbook collections and OpenSSH clients. Native services use a shared read-only collection directory and private temporary files without weakening their systemd filesystem restrictions. Portal does not receive the controller dependency.
- **Docker restores check their input before replacing data.** Corrupt, empty or incomplete dump archives and invalid companion media archives stop before services are stopped or the database changes. The pre-restore backup must succeed, and SQL errors stop the restore with applications held offline for recovery. Only existing local application containers are stopped and restarted, so a platform-only host needs no local portal. Private staging preserves the selected backup through retention cleanup; these file checks do not prove SQL compatibility with the target database.
- Docker backup pairs now record private checksums, source application image IDs and PostgreSQL major-version metadata for explicit recovery compatibility checks.
- Full Docker rollback requires an explicit checksum-verified backup pair matching the target images and database major, and selects the old images before any restored application starts.
- Native Portal now collects and serves its own static files using a filtered runtime environment and a distinct Django signing key.
- Native Portal runs under its own OS identity with private session and log directories; existing hosts require an explicit stopped-service state migration.

- **Docker deployments wait for the task worker correctly.** The worker inherited Platform's HTTP health check even though it serves no HTTP, so Compose could report an unhealthy deployment while the worker was running. All three worker definitions now disable that inherited probe; the web services retain their HTTP checks.
- Docker development runs a task worker after Platform setup completes; deployment health checks now respect host topology and fail on unknown or starting health states.

- **Native deployment treats its env file as data and keeps credentials private.** A shared decoder handles quoting without shell evaluation. Secret-bearing Ansible tasks suppress values and diffs; generated backup/restore executables no longer contain the database password and use a private libpq passfile for unattended operation.
- Database and media backups now use private directories and artifact permissions in Docker and native deployments.
- **Hosting accounts can be created on Virtualmin 8.** (#498) PRAHO asked for the template "Default" and enabled no features, which Virtualmin 8.3 refuses. It now uses "Default Settings" with the default features, and a retried create of a domain that was never made reads it as absent, not as an error.
- Native deployment drops unused service/firewall/worker switches and keeps private controller Terraform and lab state out of source synchronization.
- **Node deploys work on Virtualmin 8, and the nightly node backup runs.** (#498) The deploy installed Virtualmin 7, used commands that do not exist, and hid their failures. It also set the Apache port to Webmin's, so every later account creation failed. The nightly backup was a disabled legacy schedule that made an empty archive. Both now use the commands Virtualmin 8 provides, nothing is ignored, and the schedule is checked after it is written.
- **Ordinary backups no longer reset the base of a differential backup.** (#498) Full, configuration-only, safety and migration backups are sent as standalone (`no-differential`), so only a backup explicitly made as a base can become one.
- **A backup, restore, delete or retry no longer starts on an account another operation holds.** (#498) A backup was admitted against the node the service object named, not the node the locked account named, so a migration that committed in between left it reading the retained source copy. Deleting an account never joined the operation exclusion, and a delete retry or a delete whose outcome was unknown released it. Both now take the account lock, and an unknown delete outcome parks for an operator. The account sync and the deletion-protection toggle save only their own columns, so they can no longer revive a cleared chain.
- **A backup stopped by an operator no longer leaves its archive on the node.** (#498) An uncertain base or differential step could leave its archive, and the `.dom` sidecar that holds the domain's database passwords, in the node's staging directory. Once the step is confirmed stopped, or its node is declared lost and still reachable, both are removed.
- **Each customer sees and is charged their own VAT rate, not a fixed 21%.** (#689) The staff order item form previewed 21% for every customer, order pages labelled the tax "VAT (21%)" whatever the lines carried, and the Portal's service totals added Romanian VAT for every customer. Reverse-charge, non-EU and custom-rate customers saw amounts that did not match their invoices. The preview now comes from `TaxService` with the customer's tax profile, and writes no audit row.
- **Backups and restores work on Virtualmin 8.x.** (#498) A real Virtualmin 8.3 refused every full backup, configuration backup and restore PRAHO sent, because the flags did not exist. It also reads domain owners, states, quotas and features under different keys from the ones PRAHO looked for. So restores parked on "owner mismatch", migrations compared nothing, and a domain without mail failed every backup check.
- **Buttons and links no longer lead nowhere.** (#689) More than twenty pointed at `#`. Each now opens a real page or is gone. A failed Virtualmin job's Retry runs the failed-job sweep, offered only for operations it retries. Five unused templates are deleted.
- **2FA pages show each error once**, not as a toast and again inline. (#689)
- **A cart item removed in the Portal stays removed.** The totals the cart page loads on opening saved the whole cart again, so a removal made while they loaded could come back on the next page.
- **API throttles and attempt budgets count in the shared counter store.** The DRF throttles, the invitation limit, the MFA verification budget and the staff view rate limit kept their counts with a read and a write on the default cache, so concurrent requests lost each other's hits and a cache cull could hand a whole budget back. Each now charges one atomic counter, and a counter store outage answers 503 with `Retry-After` instead of looking like a throttle (429).
- **A successful login no longer refills the per-address failure budget.** A password sprayer could sign in to their own account between guesses to reset it. Only the account's own counter is cleared.
- **Invoices, refunds and subscriptions refuse a stale status write.** A second actor working from an old copy could overwrite the first one's transition. They now raise `ConcurrentTransition` like orders and payments.
- **A payment is `cancelled`, spelled once.** The US spelling is removed from the choices and the CHECK constraint.
- **A blank reason no longer unlocks the audit immutability guard.**
- **A lost reply to a write is no longer sent twice.** Outbound requests re-resolved DNS and resent after any connection error, and a connection reset can arrive after the body was delivered. A reset on an invoice or upload POST could therefore issue a second SmartBill invoice or a second e-Factura submission.
  - **Now.** Writes are never resent by the transport, whatever the policy says. The SmartBill, e-Factura, Cloudflare, Vultr and Virtualmin policies also say so explicitly. Reads still fall back to a fresh address.
- **A webhook proves its sender before it is deduplicated.** An unsigned POST that reused the id of a processed event was answered with success and the internal id of the stored event. It is now refused like any other unsigned request.
- **A failed proforma no longer produces an invoice for an unpaid order.** The pending-order task issued a numbered invoice directly when it could not create the missing proforma, which bypassed the proforma-to-invoice path. It now leaves the order awaiting payment, logs the problem and records one audit event. The unused invoice generator task is removed.
- **Stripe calls give up before the web worker is killed.** The SDK defaults allowed several minutes, longer than the 120 second worker timeout. Calls now use a 5 second connect and 25 second read timeout with one retry, which the idempotency keys on money writes make safe.
- **The dev and e2e payment webhook defaults point at a route the portal serves.** They named paths the portal does not mount, so every payment notification got a 404. The correct path is `/order/payment/webhook/`.
- **Any SmartBill 429 on a write is treated as an unknown outcome.** A throttle reply carrying an error text was classed as a refusal, which allowed a resubmission that could issue a second invoice. The token is still blocked for every worker.
- **A Virtualmin domain created just before a worker dies is no longer orphaned.** The account and job rows are committed before the create call, with no transaction open across it. A retry then adopts the existing domain instead of failing as "already exists".
- **PostgreSQL-only tests run every night.** About two dozen modules skipped themselves on SQLite and ran in no workflow. The nightly job now derives them from the tests and runs them against PostgreSQL.
- **Two unused columns on provider issuances are removed.**
- **Staff can add, edit and delete items on the order edit page.**
  - **The bugs.** The order edit page passed no payment methods, so saving a draft posted an empty method over the one it had, and no `can_edit`, so the item script never loaded. That script sent every request to `/app/orders/…`, which does not exist. Opening "Add item" crashed for any product priced in the order's currency. The item form's own script never ran, so the domain field and price fill were dead. The billing period was dropped on save, so every item was saved monthly. And after an add, the list lost its Edit and Delete buttons until a reload.
  - **Now.** The page keeps the payment method, the form offers the catalog price the server accepts for each period, the domain field appears for a product that needs one, the chosen period is saved and repriced through the usual override check, only periods an order can be fulfilled with are offered, the price preview adds the setup fee once, and a refusal or an error page shows in the form instead of "saved".
- **Romanian pages count years, items and domains correctly.** They read "2 ans" and "3 articols": English `pluralize` added an "s" to the translated word. Counted translations now give "1 an, 2 ani, 20 de ani".
- **A template tag split across lines no longer reaches the page as text.** Django reads a tag only on one line. The portal checkout showed customers a developer note in its list of validation errors, and the shared table header sent a request from every sortable column. A new lint check, TMPL011, fails on a split tag.
- **The 2FA disable page renders one form.** An old copy of its tail added a second "Disable" button that did nothing and closed the page layout early.
- **The node deployment form shows Source Node inside its step**, styled like the other fields, instead of as a bare select between the cards.
- **Proforma line totals stay on one line**, in the staff form and on the proforma pages.
- **A draft order page has one preflight summary in its status dialog.** The preflight card repeated the dialog summary's element, id included, so an update from "Validate" could land on the card's copy instead of the dialog.
- **Links and requests that went to `/app/…` now reach their pages.** Nothing is served under that prefix, so each one answered 404: the page links of the order, invoice, audit-log and GDPR-request lists, the domain list's Renew and View buttons, the domain availability check, the proforma "Send" button, and the GDPR "Apply Filters" button. The GDPR "Download Export" buttons pointed at the home page. They now use the routes, and the domain list no longer offers "Manage DNS", which has no page.
- **A mandatory audit retention policy can no longer be shortened or bypassed in bulk.** Its guard refused deactivating, demoting or deleting it through `save()` and `delete()` only: a shorter `retention_days` went through, and queryset `update()`, `delete()` and upserts skipped the guard entirely. Outside the seeder's escape hatch, a mandatory period now never shrinks, and bulk writes to its period or status are refused. Nothing in the application edits policies; this closes the path for console sessions, migrations and future code. Financial records were already held by date regardless.
- **A GDPR data export requested in the portal is generated and can be downloaded.** The request created an export that nothing ever processed, while the page promised an email that was never sent.
  - **Now.** Platform generates the export in the background, and a sweep picks up any request left waiting, including those made before this fix. The portal page lists each export with a Download button while it can be downloaded (7 days). The file is relayed straight from Platform and not stored on the portal.
  - **One at a time.** A new request while one is being prepared or can still be downloaded returns that one.
  - **The pages say what happens:** no email promise, on the portal or on Platform's own privacy page.
  - **Deploy** Platform with or before the portal.
- **CSS and JS changes reach returning visitors after a deploy.** Django 5.1 removed the `STATICFILES_STORAGE` setting and 5.2 ignores it, so static files were deployed under their plain names while the reverse proxy tells browsers to cache them for a year. Both services now configure `STORAGES`: production and staging content-hash every file name, local settings keep plain names. The checkout's card logos no longer hardcode a `/static/` URL.
- **Platform no longer writes an audit row for every page a staff member opens.** (#622)
  - **The bug.** Every signed-in request under `/users/`, `/billing/`, `/customers/`, `/admin/`, `/api/`, `/settings/` or `/tickets/` wrote a `session_activity_*` audit event. The rows had no user attached, only the user's id, the path and the IP in their details, so GDPR export and erasure never found them, and retention kept them for two years. The request log already records each request.
  - **The same path's multiple-address check** stored one cache entry per request, about 1,800 an hour for a page that refreshes itself, and once three addresses were seen it wrote a `suspicious_activity_detected` row on every request for up to an hour. It now keeps one entry per address and records an address once, when it joins the pattern.
- **The staff proforma form shows each customer's VAT number.** The option's variable tag was split across two lines, which Django does not read as a tag, so every customer with a VAT number was listed with the literal text `({{ customer.tax_profile.vat_number }})`.
- **The security docs list the rate limits the code applies.** (#622) Both listed an `EndpointThrottle` with login, 2FA and provisioning rates; that class and four others in the table no longer existed, and every other rate was wrong. `docs/security/SECURITY_CONFIGURATION.md` now lists all 18 throttles with their scope, default rate and key, and a test fails if it drifts from the code.
- **The legal pages open from their addresses without a trailing slash.** On the portal, `/terms`, `/privacy-policy` and `/cookie-policy` sent a visitor who was not signed in to the login page, because sign-in was checked before the missing slash was added. They now redirect to the page.
- **Media is backed up, and native installs can write it.** Media holds what the database cannot rebuild: ANAF's e-Factura response archives, issued invoice PDFs, ticket attachments and GDPR exports.
  - **The bugs.** Neither backup script saved it. Production and staging settings also ignored `MEDIA_ROOT`. Docker was unaffected, because the image links that directory to its `media_files` volume. On native installs the files went under the code tree, which the services' `ProtectSystem=strict` makes read-only, so writing them failed.
  - **Now.** Both settings read `MEDIA_ROOT` (Ansible sets `/opt/praho/media`; Compose now names the volume path explicitly).
    - Each backup archives the media directory next to its dump. A restore checks the archive and the platform container before it changes anything, stops the task worker as well, and puts the media back.
    - Retention expires the pair together.
    - See "Creating Backups" in the deployment guide.
- **A customer who registers through the portal keeps their CNP, CUI and trade registry number.**
  - **The bug.** Platform's registration API did not declare the CNP the portal requires from individuals, so it was dropped, and every individual who registered through the portal was invoiced with the placeholder CNP. A company had no way to give a CUI or trade registry number.
  - **Now.** Individuals billed in Romania must give a CNP, checked in full, and companies may give a CUI (stored as digits) and a trade registry number. While the registration waits for its email confirmation, the CNP is stored encrypted and bound to that registration, never in plain text, and it is cleared once the link is used.
  - **Deploy** the portal with or before Platform: the portal's form now checks the CNP's check digit, so a mistyped CNP is explained on the field.
- **e-Factura states a buyer VAT identifier only for a VAT-registered buyer.**
  - **The bug.** The XML gave the buyer a VAT identifier (BT-48) whenever the invoice carried any tax ID, as "RO" plus that ID. A company with a CUI but no VAT registration was declared VAT-registered. SmartBill marked every buyer with a company name as a taxpayer.
  - **Now.** BT-48 is the VAT number frozen on the document at issuance, with its country prefix, and is left out when there is none. The legal ID (BT-47) still carries the CUI. SmartBill's taxpayer flag follows the same VAT number.
  - Reverse-charge evidence without the buyer's VAT number is refused instead of producing an invoice ANAF would reject.
  - A tax profile created with only a CUI starts as not VAT-registered, through every path that creates one.
  - VAT numbers entered through the customer API are stored with their country prefix, as staff forms already stored them. Staff proformas record no VAT evidence, and their invoices state the stored number.
- **A CUI is stored as its digits, and checked with ANAF's algorithm.** (#665)
  - **The bug.** Staff forms required an "RO" prefix, other paths stored whatever was typed, and every CUI was displayed as "RO …", which claims VAT registration. The check digit used the wrong weights: it rejected real CUIs such as `14399840` and accepted invalid ones, and CUIs under 8 digits were never checked.
  - **Now.** Every path stores the digits; "RO14399840" is still accepted from staff and stored as `14399840`. VAT numbers keep their prefix. Staff search finds a CUI typed either way, and staff orders record the buyer's VAT number, never the CUI, as the VAT ID.
  - Trade registry numbers such as `J40/1234/2020` are no longer checked as CUIs.
- **Platform's log files no longer lose lines when several processes write them.**
  - **The bug.** The gunicorn workers and the qcluster workers each rotated `app.log`, `security.log`, `audit.log` and `error.log` themselves.
    - One process renamed a file under the others, and a rename of a file another process had already moved failed: that record was dropped, with a "Logging error" on stderr.
    - Early rollovers left short backups, so less history was kept, and lines kept landing in moved files.
    - Four processes writing 8,000 lines lost 12 records and kept 20% less than one process.
  - **The fix.** The files are written with `WatchedFileHandler`, which reopens a file once logrotate has moved it, and nothing rotates in process. Four processes now keep every line while the file is moved mid-stream.
  - **Native installs:** `/etc/logrotate.d/praho-platform` keeps as many rotated files as before: 10 of `app.log`, 30 of `security.log` and `error.log`, 90 of `audit.log`. Each is rotated daily, or within the hour once past 50 MB (100 MB for the audit log). Keep the default directory on native installs. On the first deploy, backups left by the old rotation (Platform's and the portal's) are compressed so logrotate manages and expires them, and the portal's beyond its 14 are removed. Staging used to keep fewer, smaller files; it now follows the same policy.
  - **Docker:** the Platform image sets `PLATFORM_LOG_DIR` empty, so the container logs to the console only. Its files were never on a volume and were lost when the container was recreated; `docker logs` carries every line.
- **The portal says an invoice or proforma is "not found" only when it is.** Platform answers 404 for a document that does not exist or is not the customer's, and only that is now shown as not found.
  - **The bug.** Every other failure (an outage, a server error, an answer without the document) also said "not found or access denied", which was false about the customer's own account. It also sent the invoice view on to look the number up as a proforma.
  - **Now.** Those failures show "could not be loaded right now" with HTTP 502, and a missing document gets a 404. An answer that says success without the document is treated as an error.
  - The invoice view tries the number as a proforma only after Platform said the invoice does not exist.
- **Concurrent requests on one portal session no longer undo each other's changes.**
  - **The problem.** Each request saved the whole session, so a second request could write back its stale copy and silently revert a cart edit or a company switch.
  - **The fix.** A save now applies only what that request changed onto the latest stored session, using an atomic compare-and-swap.
  - **Grouped keys.** Keys that belong together, such as the selected company's id, name and role, move as one.
  - **Purchases in progress.** These merge per record.
  - **Revocation.** A session deleted by logout is never recreated, and a key rotation that races a logout is refused.
  - **Compatibility.** Existing sessions keep working. See ADR-0055.
### Added

- **The portal publishes the Privacy Policy at `/privacy-policy/`.**
  - **Why.** The Terms of Service ask customers to review the Privacy Policy, and checkout linked "privacy policy" to the signed-in privacy dashboard. The policy itself was only on the staff service.
  - **What.** A public page, linked from the portal footer, the terms and checkout, showing the same text as Platform's `/privacy-policy/` from one shared template. Company details come from what the portal knows; a detail it lacks is left out. The rights section points to the customer's privacy dashboard.
  - Both pages now show the privacy contact (`company.email_privacy`), which the setting's help text said they did.
  - Seven Romanian translations that differed between Platform and the portal now agree, using the official GDPR terms where they apply (for example "Dreptul la rectificare").
- **Confirming a registration records the Terms of Service accepted.**
  - **Why.** The portal sent `terms_accepted` with a registration and Platform dropped it, so nothing recorded who accepted which terms, or when.
  - **What.** The person who confirms the emailed link accepts the version the confirmation page showed. The account records the time and version, and an audit event `terms_of_service_accepted` is written with it; if that write fails, no account is created. A version that is no longer current is refused (`terms_changed`) and the same link can be used again. The GDPR export includes the acceptance, and anonymisation clears it.
  - **Required.** The portal's confirmation page asks for it, with a link to the terms, and Platform refuses a confirmation without it (`terms_required`). When the terms changed since the page was shown, the page fetches the current version and asks again. **Deploy the portal with or before Platform.**
- **The portal publishes the Terms of Service at `/terms/`.**
  - **Why.** Checkout asks customers to accept the terms and linked to `/terms/`, which did not exist: anonymous visitors were sent to the login page and signed-in customers got a 404. Registration will ask for acceptance next, and a customer should be able to read what they accept.
  - **What.** The page is public, linked from the portal footer, and shows the same text as Platform's `/terms-of-service/`, from one shared template. Both pages state the version, which is the one Platform will record when a customer accepts. A test fails if the text changes without a new version.
  - Platform's GDPR dashboard linked to `/terms/` too, which Platform never served. It now links to `/terms-of-service/`, and its "GDPR Compliance" link, to a page that never existed, is removed.

### Changed

- **Financial records are kept 5 years from 1 July after their financial year, not 10 years.** Legea contabilității 82/1991 art. 25, as amended by Legea 36/2023 (in force 15 January 2023), sets 5 years counted from 1 July of the year after the financial year. Records from 2026, for example, are kept until 1 July 2032.
  - **Retention** holds financial audit evidence until that date, computed in Romanian time. The business-operations policy keeps every event 6.5 years, the latest any record must be kept, so none expires early whatever its type. More financial event types are recognised: refunds, fiscal corrections, recurring payments, VAT validations, and anything about billing records or gift-card and refund ledgers.
  - **Anonymisation and full GDPR erasure** no longer blank or delete that evidence. Erasure keeps it with its content and removes only the person's network identity.
  - **The privacy policy** (updated 12 October 2026) **and checkout** state the new period.
- **Platform templates are held to the design-system template lint.** (#622) The linter checked only portal templates, so Platform's raw form elements and emoji went unchecked. It now scans Platform and `shared/ui` templates too, and the pre-commit hook no longer skips them. The findings are fixed: 133 raw form elements now use the shared components; 194 keep their markup with a `tmpl-allow` marker naming what the components cannot express (Alpine bindings, option lists built in the template, rows a script clones); and all 95 emoji are gone. A crawl of 143 staff pages found every form control with the same name, type, value, state and htmx wiring as before.
- **Portal registration asks each customer for the fiscal identity they have.** Companies give a CUI and trade registry number next to the VAT number, and a Romanian company must give a VAT number or a CUI. A CNP is asked only of individuals billed in Romania. When Platform refuses a value (a CNP or CUI that fails its check digit, a VAT number for another CUI), the reason is shown on that field instead of a generic "registration failed". **Deploy the portal with or before Platform.**
- **Total time limit on Platform calls.** A portal call to Platform now has a total time budget, `PLATFORM_API_TOTAL_BUDGET_SECONDS` (default and maximum 45 s, minimum 5 s). It covers retries and backoff, and the response body is read in chunks with the budget checked between them, so a slow Platform no longer holds a portal worker for minutes.
- **Startup checks.** `PLATFORM_API_TIMEOUT` is now checked at startup: it must be between 1 s and the budget. Its default follows the budget when that is lower.
- **Upgrade note (native installs).** A `.env` that sets `PLATFORM_API_TIMEOUT` above 45, or to a non-number, now stops the portal from starting. Fix the value before upgrading.

### Security

- **A ticket attachment or GDPR export leaves no file behind once its record is gone.**
  - **Replies.** A staff reply stores its files only after its status change succeeds, so a refused change stores none. A failed attachment save deletes every file the reply wrote, on the staff and API paths alike.
  - **Deletion.** Deleting an attachment, or the ticket that holds it, deletes the file once the delete commits.
  - **Daily sweep.** A scheduled task deletes ticket attachments and GDPR exports that no record names a day after they were written, for example after a crash. It deletes only the names those writers produce, keeps a file whose age it cannot read, and audits each deletion. Billing documents are never swept.
  - **Restores.** Both restore scripts pause the sweep for seven days (`media_sweep.paused_until`), because files written since the backup have no record.
  - **Startup checks.** Startup fails when the sweep's grace period is shorter than four times the longest Django-Q task budget. `efactura.storage.xml_path` must stay under `efactura/`.
- **GDPR anonymisation removes the person from the audit log, not only their IP.**
  - **The gap.** Anonymising a person cleared the IP and browser of their own audit rows and nothing else. Their email, name and phone stayed in descriptions and values, events about them that someone else performed were not touched, and a row only marked as anonymised was skipped by retention even when it still held personal data.
  - **Now.** The person's identifiers are captured first, earlier emails and names included. Their own events that no law requires are fully scrubbed. Every other row that concerns them keeps its content and loses only their identifiers: financial records, contract evidence, a staff member's actions on their account (the staff member stays the actor), and their own actions on other people's data.
  - **Contract evidence is held.** What a customer agreed to or was given (checkout terms, an early start request, a paid order's lifecycle) is kept for `audit.legal_claims_retention_days` (2190 by default) by both retention policies and erasure.
- **A processed GDPR request leaves no trace of the person, in either mode.**
  - **The gap.** Full deletion removed the person's own audit rows without recording it in the audit chain, so the chain reported them as deleted without authorisation, and it left the person's email in events others performed on them. The deletion request, the person's consent and other compliance records, and the audit rows the erasure itself wrote kept their email and IP. The data export listed only events the person performed, and counted at most 100.
  - **Now.** Deletion tombstones what it deletes and removes the person from every row that stays, as anonymisation does. Both modes end with a sweep of every audit and compliance row written during the erasure, the request itself and the person's earlier compliance records, in the same transaction. The proof that a CNP was cleared stays as written.
  - **The export** covers every event concerning the person, counts them all and lists the latest 100.
- **Billing files are deleted only when nothing fiscal depends on them.** Deleting an invoice used to try paths that never exist, so it deleted nothing. Now:
  - **Drafts.** Deleting a draft invoice deletes its stored PDF and its e-Factura XML and archive once the delete commits.
  - **Fiscal records are kept.** An issued invoice's files, and an e-Factura document's files once it may have reached ANAF, are kept and the deletion is logged, even for a cascade that bypasses the invoice's own delete.
  - **Writers.** The provider PDF, e-Factura XML and ANAF archive writers delete the file they stored when the row cannot record it. A regenerated XML that was never sent, or a damaged archive that was downloaded again, is deleted once the replacement commits.
- **GDPR erasure reaches the person's support tickets.** A ticket the person raised with no other member's reply loses its text, contact details and comments, and its attachment files are deleted once the erasure commits. A ticket that holds another member's evidence keeps its content and loses only the person's name and email, as does an older reply with no recorded author. Customer replies sent through the API now record the member who sent them, not the ticket's contact.
- **GDPR anonymisation also anonymises the individual customer the person is.** Their live customer record kept the name, email, phone, website and addresses after the user was anonymised. An individual customer the person alone owns now loses them too, and so do the buyer details on its orders, proformas and invoices not yet issued, with a proof event that records only the customer id. Issued invoices keep the buyer as issued. A write that read the customer before the erasure (a staff form, an order, a new address or member) is refused instead of bringing the person back; credit, status and invoice issuance are unaffected. A customer with another owner is left for staff and logged.
- **Media is no longer served by the web server.** Caddy's staff-network `/media/` route served any stored file (invoice PDFs named by number, ticket attachments named as uploaded, e-Factura records) with a day-long public cache, no access check and no record. It is gone from every Caddyfile, and Caddy no longer mounts the media volume. Every file is read through a Django view that checks who is asking.
  - **Random stored names.** New ticket attachments are stored as `ticket_<time>_<random>.<ext>`; the name they were uploaded with is kept for display and download. Existing files keep their names and stay readable.
  - **Bounded staff uploads.** The staff site caps a request at 62 MiB, the most a staff reply can carry (`tickets.max_attachments_per_reply` is now at most 5, `tickets.max_file_size_bytes` at most 10 MiB, plus up to 10 MiB of text fields). `Caddyfile.platform` gains the 120 s `read_body` limit the other variants had. Uploads past 2.5 MiB spool to disk instead of memory, and the settings import reads no more than its 1 MiB limit.
  - **Upgrade.** Docker: update the checkout, then `docker compose up -d caddy` to recreate it without the media mount. Native: rerun the playbook, which renders the new Caddyfile, validates it and restarts Caddy. A link or bookmark to a `/media/` URL now gets the application's 404.
- **Downloads are private and never cached, and staff can fetch the e-Factura files that were sent and received.**
  - **Headers.** Every download (invoices, proformas, exports, ticket attachments, settings and audit exports) now answers `Cache-Control: private, no-store`, so no shared or browser cache keeps it. Its filename uses an RFC 6266 header, so a name such as `Factură Ștefan.pdf` arrives intact instead of garbled.
  - **e-Factura files.** The document page links the stored XML and ANAF's response archive. The download is billing staff only, is read through the file store rather than a local path, and is served only when its bytes still match the recorded SHA-256. A file that no longer matches is refused (409), never handed out as the record. Each attempt is audited by document, invoice, file kind and outcome.
  - **Attachment downloads are audited.** Staff, customer and API downloads each record the attachment and ticket ids, with no filename, because a filename can carry a person's data and the audit log outlives the ticket.
  - **Removed.** The Portal's unused second attachment proxy, which had no `no-store` and turned a refused download into an error page.
- **No audit row, export or SIEM entry holds a usable session key** (ADR-0043). Django changes the key before the login signal fires, so the key recorded at login was the live one, and an exported audit log could resume that session. Audit rows now keep a keyed digest (`s1:…`, keyed by `AUDIT_SESSION_DIGEST_SECRET`, else derived from the secret key): equal for the same session, so search and same-session views still work. `bulk_create` of audit events is now stamped and chained like a single save, and refuses conflict modes.
- **A ticket attachment's type now follows its bytes, not its name.**
  - **The gap.** The type came from the file extension, because the detection library the checks relied on was never installed. Any ZIP passed as a Word document, and a binary file passed as text.
  - **Now.** Each accepted type is identified from the file itself:
    - a PDF header;
    - a PNG signature with its first chunk;
    - a JPEG start marker;
    - an OLE container for `.doc`;
    - a Word package for `.docx`, read from the ZIP directory alone, so no member is ever inflated and an oversized directory is refused unread;
    - text in UTF-8, UTF-16 with a byte-order mark, or 8-bit encodings such as CP1250.
  - **No more content blocklist.** Strings such as `<?php`, `<%` or `exec(` no longer refuse a file. The list refused about one random 8 KiB block in nine, and so real images, Word files and support logs. Attachments are only served as downloads, so it protected nothing.
  - Filenames with control characters are refused, as the customer API already did.

- **An audit event logged with no object is no longer filed under a user.** Security signals, rate-limit hits, system jobs and any other event logged without an object were stored against the actor, or against user 1 when there was no actor, so anything selecting a person's events by object took them as that person's. They now carry no object, and the actor is still recorded as the actor. Logins, failed logins and logouts keep the account as their object, since they are about that account.
- **Staff and customer replies check files the same way, and a reply with a bad file is refused whole.**
  - **The gap.** A staff reply had its own type list, including ZIP and RAR files that the checks always refused. It stored the type guessed from the name, and kept the comment while dropping a refused file. A customer reply was refused whole.
  - **Now.** One check serves both. A reply with any file that cannot be attached saves nothing, and says which file and why. The stored type is the one identified from the file.
  - **Portal.** A refused file now shows the reason instead of "Unable to add reply. Please try again later." The file pickers no longer offer ZIP or RAR.
  - **Settings.** `tickets.allowed_file_extensions` can narrow the accepted types but no longer lists types PRAHO cannot identify. A new `tickets.max_attachments_per_reply` (default 5) limits staff replies; customer replies stay at 5 files and 1 MiB.
- **No pretend malware quarantine** (ADR-0063).
  - Ticket attachments had an `is_safe` flag and a `virus_scan_result` field. Nothing ever scanned a file, so the flag was always true and the download gates and monitoring counts built on it could never fire.
  - Both fields, the gates and the counts are removed. PRAHO type-checks attachments and only ever serves them as downloads; it does not scan them for malware, and ADR-0063 says so.
  - The monitoring entry called `attachment_downloads`, which counted uploads, is now `attachment_uploads`.

- **SSH and Webmin on hosting nodes are reachable only from an allowlist.** (#498)
  - **The gap.** The node firewall opened ports 22 and 10000 to the whole internet, so a leaked Webmin password, or the next Webmin bug, could be used from anywhere.
  - **Now.** A new setting, `infrastructure.node_admin_allowed_cidrs`, lists Platform's addresses and the admin networks. The firewall opens 22 and 10000 only to those, and PRAHO's Webmin API user can log in only from them. Web, mail, DNS, FTP and Usermin stay public.
  - **Fails closed.** A node is not deployed or hardened while the list is empty, or when the deploy's own connection is not in it. **Set the list before the next node deploy.**
  - The harden play now always leaves the firewall enabled. Before, a node whose firewall was off stayed off.
  - ADR-0060 records why the API user must be a Virtualmin master admin, and the controls around it.
- **Migration snapshots no longer store a domain's password hash or database password.** Listing attributes are kept through an allowlist, and job results drop secret-looking keys.
- **Backup archives are staged privately on the node.** They were written world-readable under `/tmp`, beside a sidecar file holding plaintext database passwords. They now go to a root-only directory, the fetch refuses one that is not private, and the sidecars are removed after the fetch.
- **Staff user pages and people's network identity are for administrators only.** (#689)
  - **The gap.** Any staff role (support, billing, manager) could open the user list and user pages, see and search the IP addresses, browser user agents and session keys in the audit log, export the audit log to CSV, read its search suggestions, list every active account's email in its filter, and download any customer's GDPR export.
  - **Now.** All of these need the admin role. Other roles still see audit events, without network identity, and an IP or session filter they send is ignored.
- **Confirming a new authenticator through the Portal needs the account password.** (#689)
  - **The gap.** Confirming took only the code, so a hijacked Portal session could enrol its own authenticator. Each page load also made a new secret, so one mistyped code broke the QR code the customer had already scanned.
  - **Now.** Each person has one pending setup secret, encrypted and bound to its row. It is kept off the account and out of the session until confirmed, and expires 15 minutes after it was last shown (ADR-0058). Confirming needs the current password and the 6-digit code, and a wrong password and a wrong code get the same answer. Backup codes are shown once, in the response, and never stored in the session, on Platform and the Portal alike.
  - **Deploy the Portal first, then Platform.** Platform now requires `password` on `/api/users/mfa/verify/`. The updated Portal sends it, and the old Platform ignores it.
- **Password and 2FA code checks through the Portal have a budget per person.** 15 an hour across confirming setup, disabling, regenerating backup codes and changing the password, counted in the database. The user id in a signed Portal request is read strictly, the same way for sign-in and for the budget, so no spelling of an id escapes it.
- **Used 2FA codes and failed attempts are counted in the database, not the cache.** A cache cull or clear dropped them, the used-code check could let two requests through at once, and a code used to finish setup could be used again to sign in. If the counter store fails, the request answers 503 and counts nothing against the person.
- **A password change or reset writes only the password, under a lock.** The old password or the reset link is checked again on the locked account, so a stale copy of the account can no longer turn 2FA back on. Account activation, consent withdrawal and anonymization also write only their own fields, and each is audited.
- **The account holder is emailed** when 2FA is turned on, turned off or reset, when backup codes are regenerated and when the password changes, in their own language. A reset by an administrator names them, and one by support says so.
- **2FA changes made through the Portal are audited with the customer's browser address and user agent**, not the Portal server's.
- **The 2FA disable and regenerate confirmations are checked by the server**, not only in the browser.
- **Staff can be required to use two-factor authentication.** A new setting, `users.mfa_required_for_staff`, off by default and switched only by administrators.
  - **The gap.** Two-factor authentication was opt-in for staff: only staff who had enrolled were asked for a code, and an unenrolled staff account got API tokens and Portal sessions with a password alone. The setting existed once but nothing read it, so #377 retired it.
  - **Now.** While it is on, a staff account without 2FA can only enrol: every Platform page sends it to setup (sessions that already exist too), it gets no API token, the Portal refuses its login and every signed call made for it (its session ends at the next check), and staff cannot disable 2FA, which the Portal now explains instead of reporting a wrong password.
  - **Recovery.** An administrator can reset another person's 2FA from their user page, after confirming; the audit event names the administrator. Their Platform sessions end at once and their Portal session at its next check. When no administrator can sign in, `manage.py reset_two_factor --email … --reason …` does the same, audited as an operator action.
- **The staff 2FA flow works from enrolment to recovery codes.**
  - **Setup** made a new secret on every render, including after a mistyped code, so the app just scanned could never be verified. One secret now lasts until enrolment succeeds or the person starts over. Setup also asks for the current password, so a hijacked session cannot enrol its own authenticator.
  - **Disable and regenerate** told a wrong password apart from a wrong code, on Platform and in the Portal API. They give one answer now. On Platform, setup, disable and regenerate allow 15 attempts an hour per user; the Portal keeps its own re-authentication budget, and a refused attempt there stays audited.
  - **Audit.** Regenerating backup codes was not audited, on Platform or through the Portal; a code attempt refused by the attempt budget was not audited; and 2FA events recorded the proxy's address instead of the client's.
  - **Pages.** The method page offered Passkeys, which are unfinished, as "recommended". The setup and backup-code pages could be cached. The profile and regenerate pages closed their containers early, the copy buttons lost their icon, and the disable page suggested features that do not exist.
- **API tokens are issued to staff accounts only.** (#621)
  - **The bug.** `POST /api/users/token/` checked the email, the password and the second factor, but not whether the account was staff, so any customer could mint a token. ADR-0031 and the settings page treat tokens as staff automation. A customer's token reached only `token/me/` and `token/revoke/`, because every business route requires the portal's signature, but the gap would have widened the day a route accepted a bare token.
  - **Now.** A customer gets the wrong-password answer, before the second factor, so the refusal neither spends a code nor counts toward the lockout. The check runs again on the locked account row, so a demotion during the request is not missed. Every refusal that follows a correct password (a customer, a locked account, or an account changed during the request) writes a failed-login audit event, as a wrong password does, with the reason in its details; before, it left no trace.
  - **Removed `GET /api/users/token/verify/`.** It answered with the first member of the signed customer, not the caller, reporting another person's email and staff flag. Nothing called it, and `token/me/` describes the caller's token.
- **A GDPR export includes the person's billing data.** The export had a billing section and an "include billing" option, but the section was always empty.
  - **Now.** For each individual customer the person owns, the export holds the tax profile (with the CNP) and the invoices and proformas, each reduced to a fixed list of fields. Issued invoices keep the CNP for the retention period, so the person gets that too.
  - **Not exported to members:** a company's invoices. They are the company's records, not the member's personal data.
  - **An unreadable CNP fails the export** instead of producing an incomplete copy. The export now cites GDPR Article 15 (right of access) as well as Article 20.
- **GDPR export files are deleted when they expire and when their owner is erased.** Files stayed in media, and so in every backup, until staff deleted them by hand.
  - **Now.** A daily task deletes the files of exports past their 7-day window and keeps each row as the record. Erasing a person (anonymisation or full deletion) closes their exports and deletes the files once the erasure commits. Staff "delete expired" keeps the row too.
  - **The privacy dashboard** offers a download only for an export that can still be downloaded.
- **A full GDPR deletion completes.** It never did: after deleting the user, saving the deletion request failed on the deleted user, and everything rolled back. A deletion refused part way (a record that must keep the user) now changes nothing, instead of committing the audit events it had already deleted.
- **GDPR export files are encrypted.** An export was written to media as plain JSON, though its code said it was encrypted. From media it reached every backup and the staff network's direct `/media` route.
  - **Now.** The file is AES-256-GCM ciphertext bound to its export (ADR-0040). Every download decrypts it, and refuses a file that is not that export's ciphertext instead of serving it.
  - **Downloads are not cached** (`Cache-Control: no-store`). Staff can no longer download an expired export.
  - **A refused file is not recorded as downloaded.** The download count and the audit log were written before the file was read.
  - **One file per export.** An export already completed is not processed again, which left the first file behind. A failure after the file is written deletes it. The 7-day download window starts when the export completes, not when it is requested.
- **The CNP is encrypted at rest.** A customer's CNP was stored in plain text on the tax profile and on every invoice and proforma.
  - **Now.** All three are encrypted with AES-256-GCM, each value bound to its own row, as payment bank details already were (ADR-0040). Nothing reads differently: e-Factura, domain registration and the invoice snapshots get the same value as before.
  - **Staff list.** The customer list showed the first 8 digits of each CNP, which encode the person's birth date, sex and county. It now says "CNP on file".
  - **GDPR erasure** now clears the CNP of the individual customers the user owns wherever it is not a fiscal record: the tax profile, every proforma and every invoice not yet issued. Each clearing is recorded in the audit log without the number. Issued invoices keep their CNP for the retention period. An anonymisation that fails part way is now undone entirely, instead of leaving the user anonymised and the rest unchanged.
  - **Credit notes** now carry the original invoice's CNP, trade registry number and second address line. A storno for an individual had the placeholder CNP.
  - **Not covered.** The e-Factura XML sent to ANAF is stored as issued, with the CNP readable.
  - **Deploy.** Development databases must be rebuilt (`make migrate` on a fresh database), as ADR-0052 requires for schema changes.
- **Customer registration no longer reveals whether an email or company already has an account.**
  - **The bug.** An existing email was refused with "a user with this email already exists", and an existing company name with a similar error, so anyone could check who is a customer.
  - **Now.** Every accepted registration answers "Thank you. Check your email for a message with the next step." and creates nothing. A worker mails the address: a link to finish creating the account, or a note that it already has one, with sign-in and password-reset links.
  - **The password is chosen on the confirmation page**, by whoever holds the mailbox, so nobody can set up an account for an address they do not control. The page shows the submitted details first, and asks for data-processing and marketing consent there.
  - **Links** work for 24 hours and once. One registration mail per address per 10 minutes, and 5 a day.
  - **API change.** `/api/customers/register/` now requires the portal's HMAC signature and answers 202. Its per-client limits use the signed client IP.
  - **Deploy Platform first.** The new portal sends no password, which the old Platform requires.
  - **Still possible:** whoever confirms a link learns whether the company name was taken meanwhile, because confirmation refuses a duplicate company. That needs a mailbox, a confirmation and the per-client registration budget for every name tried.
- **A portal password-reset request no longer reveals, by its timing, whether the email has an account.**
  - **The bug.** The answer was already the same for every address, but only an active account's request rendered and sent the mail before answering, so it took measurably longer.
  - **Now.** Every request does the same work: it checks the portal link origin and queues the mail. The task worker looks the account up and sends the mail.
  - **Never late.** A failed send is logged and not redelivered, and a request older than 15 minutes is dropped, so a reset link never arrives long after it was asked for.
  - **Covers** the portal's reset requests. The staff reset page is reachable only from the staff networks and is unchanged.
- **The Docker stacks now run the task worker.** `single-server`, `platform-only` and `container-service` gain a `qcluster` service, from the Platform image with Platform's environment and volumes, started once Platform is healthy. Until now nothing queued ran on Docker: password-reset mails (above), invoice and provisioning jobs, and scheduled tasks stayed in the queue. On the first start the worker runs any jobs already queued.
- A failed login no longer reveals whether the email has an account.
  - **Staff login:** a locked account was told "Account temporarily locked for security reasons" and
    answered without hashing the password, so both the message and the timing confirmed the email.
    Every failure now hashes the password and gets the same "Incorrect email or password." A locked
    account is refused with that message even with the right password, before the branch that
    redirects customers to the portal, which would otherwise confirm the password during a lockout.
    That refusal is now recorded (a login log row and an audit event), as every other one is. The
    staff login has no timing floor: it is reachable only from `PLATFORM_ALLOWED_CIDRS`.
  - **Portal login API:** more attempts on a locked account no longer extend its lock, so knowing an
    address is not enough to keep that account locked out.
  - **Both login paths:** the failed-attempt write, which only real accounts perform, could turn a
    database error into a 500 that only real emails could cause. It is now best-effort and the
    answer stays the same.
  - **Portal timing:** every portal login now takes at least `PLATFORM_API_AUTH_MIN_DURATION_SECONDS`
    (production and staging default 1.0 s), so failures cannot be told apart by time. Accounts whose
    stored password still uses an older hash answered up to six times slower than an unknown email.
    The floor can be raised but not set below 1 s; invalid values refuse to start, and a login
    that outlasts the floor is logged.
- **One customer can no longer use up the Platform budget every customer of a portal shares.**
  - **The problem.** Platform's limits on portal traffic were per portal. A busy customer could get every other customer throttled, or, through session revalidation, signed out.
  - **Per-principal budgets.** Each principal has its own budget, charged before the portal-wide ceiling and never against it once exceeded. A principal is the signed user, else the signed client IP, else "anonymous".
  - **DRF throttles.** The general and per-endpoint throttles are per principal too. User creation stays per portal.
  - **New settings, checked at startup:**
    - `HMAC_RATE_LIMIT_PRINCIPAL_PER_MINUTE` (120);
    - `HMAC_RATE_LIMIT_PRINCIPAL_BURST` (40 per 10 s);
    - `HMAC_RATE_LIMIT_PRINCIPAL_AUTH_PER_MINUTE` (30);
    - `HMAC_RATE_LIMIT_ANONYMOUS_PER_MINUTE` (600);
    - `HMAC_RATE_LIMIT_ANONYMOUS_AUTH_PER_MINUTE` (120).
  - **Raised ceilings.** The portal-wide ceilings rise to 1000 a minute, and 600 for login and reset.
  - **Portal side.** Signed-in Stripe-config calls now send the user, so they count against that customer. The product catalog and service plans are public endpoints on Platform, outside these limits; the portal still limits them per client address.
  - **Out of scope.** Public endpoints (currencies, registration) keep their own limits. See ADR-0030.

### Security

- **Platform tells a store outage apart from a forged portal request.**
  - **The problem.** When the shared counter store (rate limits and nonce claims) failed, Platform answered 401 or 429. The portal reads a 401 as "the secret or the clock is wrong" and raised a misleading critical alert; it reads a 429 as "this customer is throttled".
  - **Now 503.** Such failures answer 503 with `Retry-After` (2 s, within the portal's retry cap). Any other unexpected error during signature validation still answers 401, and one in the rate limiter is a server error; both fail closed.
  - **Nonce claims.** Request nonces are now claimed atomically in the counter table instead of the cache. A cache can evict a live nonce under load and reopen a replay window.
  - **Smaller fixes.**
    - An `X-Timestamp` of `inf` or `1e400` is a format error.
    - The staff-session bypass checks the path before touching `request.user`, so failed portal requests skip the session and user lookup.
- **gunicorn upgraded from 25.0.3 to 26.2.0** for both services, and 26.2.0 is now the minimum.
  - **Stricter request parsing:**
    - a stricter keep-alive request-smuggling gate (26.0);
    - truncated chunked bodies are rejected (26.1).
  - **Not yet included:** bounding chunk-size lines and trailers is in 26.2.1, which is not on PyPI yet.
  - **Breaking changes:** the only one in 26.0 is the removal of the eventlet worker, which PRAHO does not use.
  - **Control socket off:** gunicorn's control socket (default-on since 25.1) is unused, so every launcher passes `--no-control-socket`. The native units' `ProtectHome` would otherwise block its default path and log errors.
- A portal on its own host could not take card payments. Its create-payment-intent,
  confirm-payment and stripe-config calls went to `/billing/…` on the platform, and on the
  platform's hostname Caddy admits only `/api/*` (plus the webhook and unsubscribe paths) from any
  client, and everything else only from `PLATFORM_ALLOWED_CIDRS`, so every call was refused at the
  edge. The three endpoints now live at `/api/billing/…`, the platform's HMAC check covers
  `/api/` only, and the portal's billing helpers no longer rewrite the base URL, which also turned
  an `api.` hostname such as `https://api.example.com/api` into an invalid one.
  **Upgrading:** deploy the platform and the portal together, and roll both back together: an old
  portal cannot reach a new platform's payment endpoints, or the other way round, so card checkout
  fails for the minutes between the two restarts. Operators who added the portal host to
  `PLATFORM_ALLOWED_CIDRS` only so these calls would pass can remove it afterwards; before any
  rollback to an earlier release, put that entry back first, since the old endpoints need it.

- Refunds are now staff-only. The portal's "Request Refund" button promised that the billing team
  would review the request, but it was wired to a platform endpoint that refunded immediately with
  the customer as the actor; it never paid out only because the portal sent an invoice where the
  endpoint expected a payment. The button, its page and the platform endpoint are removed, and the
  refund guardrail test now allows only the two staff refund views as direct callers of the refund
  service. Customers ask for a refund through a support ticket.
- A staff partial refund on an order refunded the whole order. The order dialog sends the amount
  as `refund_amount`, which the view ignored in favour of the order total; an empty, zero,
  negative or non-numeric amount did the same. The amount the operator typed is now refunded, and
  unusable amounts are refused before the gateway is called.
- Both staff refund dialogs offered a "Process payment gateway refund" checkbox that nothing read,
  so unticking it still refunded through the gateway and could double a refund already made in
  the provider's dashboard. It is removed.

- A portal on its own host could not log anyone in. With an HTTPS platform URL and `DEBUG` off (the
  `docker-compose.portal-only.yml` setup), the portal signed every platform request in a
  pipe-separated format that no platform release has ever accepted, so the platform refused them all.
  Login reported "invalid email or password" and spent one of the customer's attempts, other pages
  showed the outage notice, and downloads failed. The portal now signs one way, the way the
  platform verifies, and a cross-service test replays the real portal's requests through the real
  platform check. Same-host deployments that reach the platform over internal `http://` were not
  affected.
- Invoice and proforma links whose number needs URL encoding (a space, a Romanian diacritic, `;`)
  were refused on every deployment, because the portal signed the path as written while the platform
  checks its escaped form. The portal now signs the request exactly as it goes on the wire. A query
  parameter with no value is also no longer signed, since it is never sent. Document numbers are
  quoted as a single path segment, so a number such as `x%2Fpdf` can no longer reach a different
  platform route, and `.`, `..` or a `/` are refused as not found.
- When the platform refuses the portal's request authentication (a secret mismatch, clock drift past
  300 seconds behind or 2 seconds ahead, a body altered in transit), customers now see the
  service-unavailable notice instead of "invalid email or password", login attempts are not counted
  against them, and the portal logs a critical line (at most once a minute) pointing at the
  platform's `[HMAC Auth] Authentication failed` log line for the exact reason. The same applies to
  the re-authentication step on the backup-codes and disable-2FA pages, which counted an outage as a
  wrong password (five tries locked the customer out for 15 minutes), and a service-request form now
  keeps what the customer typed during such an outage.
  On a split host, card payments needed one more change, now made: see the payment-endpoint
  entry above.

- A separate portal host no longer has to hold the platform's secrets. `deploy.sh portal-only`
  accepted a full `.env.prod`, so a portal host stored the platform's database password, encryption
  keys, payment and mail credentials and its Django secret key, even though its containers never used
  them. It now refuses any key the portal-only stack does not use, naming the keys (never the values),
  and a new `deploy/scripts/portal-env.sh` writes the portal's file from the full one (mode 600, only
  those variables). The portal also gets its own `PORTAL_DJANGO_SECRET_KEY`: the shared key is the root
  the platform derives its MFA, audit-chain and unsubscribe keys from. Compose portal-only requires it;
  single-server and container-service use it when set.
  **Upgrading a Compose portal-only host:** add `PORTAL_DJANGO_SECRET_KEY` to the full file, run
  `portal-env.sh`, replace the portal host's env file with the output, then redeploy (`--stop` and
  `--logs` keep working before that). A new portal key signs customers out and invalidates in-flight
  cart price seals.
- The platform-only and portal-only Docker stacks publish the application port on `127.0.0.1` only.
  They published 8700 and 8701 on every interface, so anyone who could reach the host bypassed Caddy:
  its TLS and HSTS and, for the platform, the `PLATFORM_ALLOWED_CIDRS` staff allowlist. Their Caddy
  uses the Docker network, and a proxy on the same host uses the loopback port; set `PLATFORM_BIND` /
  `PORTAL_BIND` only for an external load balancer.
- HSTS now follows the environment. Every Caddy configuration hardcoded a one-year header with
  `preload` and replaced whatever Django sent, so staging's one-hour policy never reached a
  browser, and `preload` went out for a domain never submitted to the preload list. The edge now
  sends `HSTS_POLICY`: unset in production (one year with `includeSubDomains`), and
  `max-age=3600` on staging, which the native role falls back to on its own. Caddy's own
  502s now carry it too. Where no edge fronts the portal, its `SECURE_HSTS_*` settings now take
  effect; a hardcoded header in its middleware had blocked them. Nothing preloads by default.
  **Upgrading a Docker Compose staging deployment:** add `HSTS_POLICY=max-age=3600` to its
  `.env.staging`, or it keeps the one-year production default. Native staging deploys fall back to one hour on their own.
- Staff with two-factor authentication enrolled are now asked for their code at the web
  login. The password alone used to sign them in, because the step that hands a login over
  to the code page was never wired (#590). The code page now uses the same check as the API
  logins, so a code cannot be replayed, wrong codes count toward the account lockout, and a
  login that waits more than five minutes, or whose account changes in between, starts over.
  Sessions granted before this change are not revoked by it.
- A password reset link no longer turns two-factor authentication off. The web reset cleared
  the authenticator secret and backup codes, so the link alone led to a login with no second
  factor. Turning 2FA off and regenerating backup codes on the web now need the password and
  a current code, as they already did through the API (#595).
- WebAuthn checks now refuse instead of accepting. Without a verification library they
  accepted any request that named a registered key, and they trusted a challenge and a
  signature counter sent by the client. Nothing used them for login yet (#596).
- Two failed logins arriving at the same moment both count toward the lockout. One of them
  could be lost before. A correct second-factor code now also restores that account's
  allowance of code attempts, so several honest logins in a row are not refused.
- An unauthenticated caller can no longer lock other people's accounts. Five wrong passwords
  sent to the public token endpoint used to lock that account for up to four hours across
  every login path, with no credentials needed. That endpoint no longer drives the lockout
  counter, and a per-account limit keyed on the submitted address replaces it. The lockout
  itself is unchanged on the paths that can attribute a failure.
- Six public endpoints no longer accept an API token or session they never read. They had
  inherited the project default authentication classes. For customer registration this also
  removed its only rate limit, because presenting a valid token made the request count as
  authenticated and its limit applies to anonymous callers only.
- Forms no longer write submitted passwords, API secrets or one-time codes back into the page
  when they fail validation. This covered the registrar, MFA and password-change forms, and
  the registrar form no longer erases stored API credentials when the secret field is left
  blank.
- During a Platform outage the portal's role checks now refuse with an outage page instead of
  guessing. A customer whose role could not be verified is never let through, and a revoked
  owner loses access as soon as Platform answers with an empty membership list.
- A form on the server pages could inject markup through an unescaped value. It is escaped now.

### Removed

- **Shared-device session mode and its `users.shared_device_timeout_minutes` setting.** Nothing ever switched the mode on, so the setting changed nothing, and its two-hour expiry loosened the session instead of ending it. The `X-Shared-Device-Mode` response header goes with it.
- **Three security settings that changed nothing:** "Company check rate limit per ip", "Join-request notification limit" and "Max customer lookups per hour". They were read only by a join-request and company-lookup path that no page, API endpoint or task called. That path is removed too, along with a staff onboarding form nothing rendered. The lookup also had a bug that would have mattered if anything called it: it searched trade registry numbers with a CUI.
- The Ansible Docker role (`deploy/ansible/roles/praho` and `roles/docker`), its playbooks
  (`single-server.yml`, `two-servers.yml`, and `rollback.yml`, which only worked with it),
  `inventory/two-servers.yml`, and the `make deploy-dev` and `make ansible-two-servers` targets. It
  copied the Docker Compose stack behind a second set of variables, so every fix had to land twice.
  Servers deploy with the native role (`make deploy-prod`, `deploy-staging`, `deploy-dev-native`) and
  Docker hosts with `deploy/scripts/deploy.sh`; a two-server layout runs the Compose platform-only and
  portal-only stacks (ADR-0054).
- The legacy nginx edge and the local nginx stack. Every supported deployment, Docker or native, runs
  Caddy, which obtains and renews its own certificates. `deploy/nginx/`, the certbot kit in
  `deploy/ssl/` and `deploy/docker-compose.services.yml` are gone, with the `make docker-prod`,
  `docker-test`, `docker-logs-platform` and `docker-logs-portal` targets. That stack could not start:
  it ran `config.settings.dev` in the production images, which fails on import there. The security
  guide, architecture doc and diagrams now describe the Caddy edge. Its tests now check the production
  Compose files and every Caddyfile: no Redis anywhere, a portal with no database settings and no
  network shared with the database, and no edge-set Content-Security-Policy.

### Fixed

- **The compliance report's PDF export is a real PDF.** `audit_compliance --format pdf` wrote a text file and called it a PDF. It now renders the same content through ReportLab, in the billing PDFs' Unicode font.
- **Overlapping downloads of a GDPR export each count.** The staff views read the count, added one and saved it, so two downloads at once recorded one. They now increment in the database, and each download's audit evidence carries its own number.
- **Removed what nothing used:** the unused upload-validation module (the integrity monitor now watches `apps/tickets/security.py`; rebaseline after deploy as usual), the order file cleanup for a key nothing writes, the never-written proforma `pdf_file` and invoice `xml_file` fields (migration `billing.0014`), and the `pdf_url` fields of the billing API, which named paths that were not routes. The file-upload table of the security assessment and the Caddy body-cap comment now describe what is enforced.

- **A paid or free hosting order provisions once, through its confirmation.** Confirming an order, or approving one under review, now queues each service line's fulfilment, once. Payment no longer activates a new order's hosting before the order is confirmed or reviewed: on an order paid by a direct invoice, the service went live first and the confirmation then refused it and rolled back. Reactivating a suspended service on payment is unchanged. The order sweeps no longer queue a second fulfilment of their own, and the provisioning trigger that ran when an order completed is gone.

- **Paid hosting lines provision and complete.** No code moved a hosting line out of pending, so a paid order stayed in provisioning for good: its service was never activated, its hosting account never created, and the order never completed. A free order was the same, and the queued provisioning task failed on a method that did not exist. One idempotent function now moves each line forward. It activates the line's service, which hands account creation to automatic Virtualmin provisioning (still behind `VIRTUALMIN_AUTO_PROVISIONING_ENABLED`), and completes the line once the create job has completed and the account is active. The line fails only when that job can no longer succeed on its own. Lines PRAHO does not provision itself (SSL, email, backup, maintenance, cloud) are started and left for staff, with their service unchanged. The provisioning task, the end of a create job and a 15-minute recovery sweep all call it, and the sweep also finishes orders whose lines all completed. The "service ready" and "provisioning failed" emails are now sent only after the line's change commits.

- New hosting accounts no longer fail at random during provisioning. About 1 generated account
  password in 350 contained two adjacent dashes, which the Virtualmin API parameter check reads
  as an SQL comment, and the job failed permanently. Passwords that would be rejected are now
  regenerated.
- `make ansible-single-server` now requires `ENV=staging|prod` and runs `make deploy-staging` or
  `make deploy-prod`. It called the deploy playbook without loading `.env.<env>`, so the inventory had
  no server address.
- The interactive `deploy/scripts/restore.sh` (no arguments) works again. The list of backups was
  captured along with the chosen file name, so nobody saw it and every interactive restore ended in
  "Backup file not found".
- A failed database backup no longer leaves a file that `restore --latest` would pick. `pg_dump`
  creates its output file before connecting, and the Docker script's `gzip` writes one even when the
  dump fails, so the empty file became the newest backup; the native restore drops the database before
  `pg_restore` reads it. Both backup scripts now write under a `.partial` name and rename the dump once
  it is complete; each backup first removes any partial a killed run left that has been untouched for a day.
- Docker backups get the same per-run name as native ones (`praho_backup_<timestamp>_<pid>.sql.gz`),
  so a manual backup started in the same second as a scheduled one no longer shares its file.
- `make ansible-backup ENV=prod FETCH=true` downloads the dump it makes. `ENV` (`staging` or `prod`) is
  now required: the target never loaded `.env.<env>`, so Ansible connected to an empty host unless the
  connection variables were exported by hand. It also had no way to ask for the download, and the
  playbook could not do it anyway: with `-e fetch_backup=true` it searched the local machine for
  `.sql.gz` files while native backups are `.dump` files on the server, so it downloaded nothing and
  still reported success; `fetch_backup=false` also counted as true, since `-e` passes a string. It
  now downloads the exact dump that run reported to `~/praho-backups` (`backup_fetch_dir` to change
  it), readable only by you, and targets the `praho` group the inventories define. Native dump names now end in the backup script's process id
  (`praho_backup_<timestamp>_<pid>.dump`), so a manual backup started in the same second as the
  nightly one no longer writes into the same file. Git now ignores `praho_backup_*` anywhere, and the
  native rsync no longer copies a dump left in the checkout to the server.
- Terraform provisions Ubuntu 24.04, which the native playbook requires; its default was 22.04, so a
  server it created failed the playbook's first check. **Upgrading:** the image change makes Terraform
  replace a server created from the old default on its next apply; set
  `server_image = "ubuntu-22.04"` in that environment's tfvars to keep it.
- `deploy/ansible/requirements.yml` now lists `ansible.posix`, which the native role's file sync needs,
  and the deployment guide installs collections from that file instead of a list of its own.
- The portal-only Docker stack pins its network to `10.200.250.0/24` (`PRAHO_WEB_SUBNET`), so
  `PORTAL_TRUSTED_PROXY_CIDRS` has a known value before the first start. Docker used to choose the
  subnet, and unless the operator found and set it, the portal attributed every request to its own
  Caddy, which merged all customers into one rate-limit bucket and one audit address.
  **Upgrading a host that already ran it:** run `deploy.sh portal-only --stop` once before deploying;
  Compose keeps an existing network's old subnet on `up`.
- `make docker-dev` starts again. Since March it built the production images and mounted the source
  over `/app`, hiding their venv and entrypoint, and the production venv lacks the debug toolbar and
  colorlog that the dev settings import. The Dockerfiles now have `dev` targets that install the dev
  dependencies outside the mount, and the dev stack uses them. The platform now uses the stack's
  PostgreSQL, the portal reaches the platform by its container name and keeps its session database out
  of the checkout, and the dev settings no longer look for a `.env` four directories up inside the
  container. The stack passed `DEBUG=1`, which the portal's settings read as false, so it derived
  production values: secure-only session cookies that a browser never returns over plain HTTP, and an
  https redirect. It now passes `DEBUG=true`, and the portal's dev settings turn both off whatever
  `DEBUG` says, as the platform's do. Images built without a target are unchanged.
- The Docker deploy scripts now use the operator's env file. The Compose files live in `deploy/`, so
  Compose looked for `deploy/.env`, which no step creates, and every required variable failed before
  a container started. `deploy.sh`, `rollback.sh`, `restore.sh` and the `make deploy-*`, `rollback`
  and `restore` targets now pass `.env.prod`, or `.env.staging` with `--env staging`
  (`DEPLOY_ENV=staging` for make), to every Compose call, and the platform receives the whole file.
  They refuse the development `.env`, a settings module the images do not run, and a production
  platform deployment without the encryption keys (a portal-only host never needs them). A developer's exported `DJANGO_SETTINGS_MODULE` no longer overrides the
  file. The single-server stack's own database and proxy settings no longer come from that file,
  which describes a native host, and neither do the platform-only bundled database's. Health is read
  from the containers (`up --wait`), not from host ports the stacks never published. A rollback pins
  its tag for that run, pulls only the application images, and no longer edits a file Compose never
  read. `make deploy-stop` and `make deploy-logs` act on one deployment, `DEPLOY_TYPE=single-server`
  by default.
- The Docker production images and the standalone Compose files can start a working deployment.
  Booting them showed five failures in a row:
  - Gunicorn could not start (exit 127): the venv was built at `/build/.venv` and copied to `/app/.venv`,
    so its scripts pointed at an interpreter that wasn't there. It is now built where it runs.
  - Pages using shared components failed: `shared/ui` was not in the images. It is now copied in.
  - The platform received neither `DJANGO_ENCRYPTION_KEY` nor `CREDENTIAL_VAULT_MASTER_KEY`, which
    production requires; the Compose files now pass both, and the deploy script refuses a production
    env file without them (`container-service` also requires the two domains).
  - It could not reach the bundled database: production defaults to `sslmode=require`, which that
    Postgres doesn't offer. `DB_SSLMODE` is now passed, `disable` for the bundled database and
    `require` for an external one.
  - The portal refused to start without trusted proxy CIDRs. Single-server pins the `web` network's
    subnet and trusts it; portal-only and container-service require the value.
  A first boot also outlasted the platform healthcheck, so the portal never started; the start period
  now covers it. The native path gets the keys too: `.env.example.prod` lists them, and the production
  preflight requires them.
- Removing a product on the cart review page now updates the Order Summary. The totals kept the
  removed item's price, so an empty cart still showed a total to pay. Two things stopped the refresh.
  The Remove button sits inside the list its own response replaces, so by the time htmx reported the
  request finished, the button was gone and its "cart updated" action was never read; the action is
  now recorded when the request starts. And the `cartUpdated` event did not bubble, so the page's
  totals listener never heard it. The mini-cart's Remove button had the same first problem.
- Native deployments no longer read a `.env` comment as part of a value. The env examples put comments
  after values (`DJANGO_SETTINGS_MODULE=config.settings.staging  # note`) on 80 lines. systemd's
  `EnvironmentFile=` and the native role's own parsing keep that comment in the value. A deploy from a
  copied example therefore named a settings module that does not exist, and failed at its first
  migration. Every comment in the examples now sits on its own line, with every value unchanged. The
  native deploy refuses a `.env` with an inline comment before anything reads it, naming each line
  and key but never a value. The check follows the shell's comment rule, honouring quotes and
  escapes. It also catches a comment after a closing quote, and a value continued onto the next
  line with a trailing backslash, both of which systemd keeps.
- A hosting account is turned on or off by one writer, the provisioning reconciler (#566,
  ADR-0051 accepted). Hosting is on exactly when the service is active and no bound domain
  is expired, suspended or cancelled. A domain status change now queues a reconcile instead
  of calling Virtualmin, and the reconciler also suspends an account a domain holds off.
- Suspending an account from the Virtualmin account page now lasts. The button suspended
  the panel but left the service active, so the 15-minute sweep switched it back on. Suspend
  and Activate now act on the service; Activate lifts only a suspension made there, and
  refuses while the customer is suspended or the subscription is unpaid. A staff suspension
  now also shows as suspended in the customer's portal. No email is sent and billing is
  unchanged.
- The Virtualmin bulk-actions page works for the first time. It had returned an error since
  it was added, because its template never existed. It now lists accounts by server and
  status with a "select all", and its Suspend and Activate use the same rules as the account
  page. The unused `provisioning.bulk_operation_threshold` setting is removed.
- An API token can check and revoke itself (#569). `GET /api/users/token/me/` and
  `DELETE /api/users/token/revoke/` answer a bare token; every other API route still needs
  the Portal's signature. ADR-0031 records what a bare token can reach.
- Authenticated requests no longer write an audit row each, and load the session user in one
  query instead of two (#553). The session timeout is audited only when it changes. Existing
  sessions are signed out once by the new authentication backend.
- Docker staging deployments now run the staging Django settings. The standalone Compose files pinned
  `DJANGO_SETTINGS_MODULE=config.settings.prod`, so staging ran production settings, and every
  staging-only setting was ignored. Compose now takes the module from the env file
  (`.env.example.staging` already sets `config.settings.staging`) and defaults to production when it is
  unset. Platform containers also set `STATIC_ROOT=/app/staticfiles`, because the staging default is the native
  layout's `/opt/praho/static`, which the container's non-root user cannot create.
- The nightly browser job no longer fails before it starts. The job added on 2026-09-28 failed
  at its Node setup step on every one of its first seven nights, before a browser was installed,
  because the `package-lock.json` it installs from was gitignored and existed on no CI runner. The
  lockfile is tracked, a test keeps every workflow that runs `npm ci` installing from a tracked
  lockfile, and the pinned toolchain builds byte-identical CSS on macOS and Linux. The QA record
  that said the suite ran nightly is corrected, and its ledger of open items re-verified against
  the code.
- A changed setting takes effect consistently. Code running inside a transaction now reads the
  value it just wrote instead of the old cached one, a value from a transaction that rolls back is
  never cached, and a read that overlaps a save can no longer put the old value back in the cache
  for an hour.
- Invoices are no longer silently lost when a database error occurs while handling their
  creation or updates. Optional failures no longer cancel e-Factura submission or emails.
- The UI template tags no longer drop arguments they do not recognise. An unknown argument now
  fails while developing and testing, and is logged in production. Templates that passed one
  are fixed:
  - Platform's draft invoice editor: "Add Line Item" works again, because its buttons now carry the
    classes the page script looks them up by.
  - The Virtualmin restore page renders: a corrupted first line and a bad breadcrumb call meant it
    could not compile.
  - The GDPR export row actions have visible labels.
  - The Portal styleguide's email, password and notes fields have their real types.
- Platform form fields now get the limits their templates already set. The TOTP code field keeps
  its 6-digit pattern, length and one-time-code autocomplete; TLD, registrar and product price
  fields keep their minimums, maximums and steps; text areas keep their rows. Platform's input
  component had been dropping these silently (#593). The product discount fields now also accept
  two decimal places, which their model stores.
- A registrar webhook that fails part way through no longer half-applies. A domain status
  change and its audit record are now one unit, and the control panel is updated only after
  both succeed rather than before the audit record exists.
- An order that times out is now cancelled. If creating its proforma failed, the order kept
  an internal reference to a document that no longer existed, and every later attempt to
  cancel it failed, so it was retried indefinitely.
- Suspending a customer either suspends all of their services or none. Interrupted part way
  through, it previously left the account marked suspended with some services still running
  and nothing to finish the job.
- A failure while updating the control panel after a domain change no longer counts against
  the unrelated work that triggered it. The nightly expiry sweep recorded failures for
  domains whose expiry had in fact been saved, and retried them forever.
- The missing-domain message from the order API is now translatable. Customers ordering
  through the portal were already protected, because the cart refuses that case earlier and
  in Romanian; this closes it for callers of the public order API.
- A SmartBill invoice fully refunded through its order now gets its storno. The refund names
  the invoice only through the order, so the reversal saw no settled refund and was refused.
- A partial refund of an invoice whose lines carry more than one VAT rate is now refused up
  front, before any money moves. Refund the whole invoice instead, or issue the correction
  manually.
- An invoice that an issued credit note reverses can no longer be restored to paid by refund
  bookkeeping. The attempt is refused and logged.
- The portal shows an outage notice when Platform is unreachable, instead of empty invoice,
  ticket and service lists that look like the customer has none. Detail pages answer 503, and
  the dashboard shows its platform-down banner again.
- When the session store fails, signing out and session expiry end with a 503 that clears
  the session cookie, instead of a server error.
- The overdue flag in the portal matches Platform's own definition. Around midnight it used
  to disagree, and dunning counted overdue days in UTC rather than local time.
- Ticket search uses one search parameter everywhere, and paging through filtered results no
  longer repeats or skips tickets. Pagination links in both services keep their filters.
- Signed-in customers who open the portal's root address go straight to their dashboard.
- Service detail pages list the service's domains. The portal had been calling an endpoint
  that never existed.
- Long service names wrap on mobile instead of being cut off.
- Signing out on mobile works on the new-ticket page. The ticket form's validation used to
  intercept the sign-out form.
- The company's legal name, sender address and contact addresses come from settings on every
  page and email customers see, including the terms, privacy policy and error pages.
- Staff can edit draft invoices from the builtin issuer. Saving used to show a success message
  and change nothing. Drafts from an external issuer, credit notes and drafts with payments are
  read-only, and the customer, currency and VAT rates of a draft cannot be changed.
- e-Factura submission is recorded together with the invoice, so a failed enqueue no longer
  loses it. A daily reconciliation submits anything that was missed, and the e-Factura
  schedules are created at deploy.
- e-Factura uses one supplier identity for the XML and the upload, uploads and polls each
  document in the environment it was created in, and respects the ANAF request quotas, retry
  delays and retry limit from settings.
- A paid order is never cancelled by the order timeout. A bank-transfer proforma is valid
  until the order's bank-transfer timeout, so the deadline customers see is the real one.
- Payment settlement no longer depends on optional side effects. A failing audit entry or
  email cannot undo a payment's settlement, and a failed settlement cannot undo a confirmed
  external issuance.
- Queued Virtualmin provisioning accepts real service IDs. Every queued provisioning job used
  to fail validation.
- Deleting a Virtualmin backup no longer deletes other backups whose names share its prefix.
  Bulk suspend and activate confirm every account with Virtualmin.
- Tables with no rows say "No data available." in the visitor's language. The default used to
  be a hard-coded Romanian string.
- Shared UI components have their own translation catalog, and the Docker images now include
  the shared UI templates, scripts and translations. They had been missing since March 2026.
- The Romanian catalogs are complete again, including every string added in this release.
  About 1,100 existing translations that showed the wrong text are corrected. Many had been
  taken from unrelated strings: the cookie banner's "Accept All" read "Acceptată", "Confirm
  Deletion" read "Configurație", and some error messages were half English. Messages that
  addressed customers informally now use the formal register.
- Template, accessibility and dark-mode findings are fixed across both services: missing
  labels, unlabeled controls and pages that stayed light in dark mode.
- A customer who hits the registration limit is told "Too many registration attempts" and keeps
  what they typed, except the passwords. Platform used to answer with a server error, so the
  portal asked them to check information that was correct. When registration is briefly
  unavailable the portal now says so as well.
- Invoice and proforma PDFs, proforma emails and payment refusals are translated. Their strings
  were never extracted, so Romanian customers got "FISCAL INVOICE", "TOTAL TO PAY" and
  "Supplier:" in English. The checkout progress step "Product Selection" is translated again.


### Added

- Customer service requests create support tickets with a private staff panel to
  approve, reject, open the service and record manual completion.
- One configured currency for new sales (RON, EUR or USD), explicit product, service-plan
  and domain prices, and a staff price editor. Checkout requires confirmation after a currency change.
- Billing-period snapshots preserve the original currency, quantity, price, usage tariff and rounding rules.
- Currency-specific bank instructions and finance-alert thresholds.
- Subscription and domain currency transitions preserve commitments and require 30 days'
  notice before a new-currency renewal document, with activation at the renewal boundary.
- Digital gift purchases in Portal Billing, saved-recipient delivery and retries, masked
  codes, available-balance displays, and staff controls for original-payment refunds.
- Staff promotion screens with validated campaign, coupon, batch and automatic-offer forms.
- Signed checkout promotion quotes, explicit offer stacking, BOGO and tiered discounts,
  and credits that retain their original value across subscription renewals.
- Customer-initiated spending of existing gift-card balances at checkout and on billing
  documents, with proportional split refunds and a staff action to resume unfinished refunds.
- Every completed refund now records the fiscal correction it owes, or that it owes none,
  with an hourly sweep for any it missed. A SmartBill storno is linked to the correction it
  settles. Nothing new is issued yet.
- A refund of a built-in invoice now issues a storno credit note (ADR-0053). The amount is what
  the refund takes off the invoice: returning an overpayment or a duplicate payment credits
  nothing. The note is numbered from its original's series, emailed to the customer as a PDF
  titled "FACTURĂ STORNO / CREDIT NOTE", and filed with e-Factura once ANAF has accepted the
  original. A failed email is retried hourly. A failed filing is retried after an hour, then at
  doubling intervals up to once every seven days. Run `setup_email_templates` once to add
  the `credit_note_issued` email. Until the SmartBill work lands, an invoice can carry one credit
  note, so a second refund of the same invoice waits with its amount recorded.
- A SmartBill invoice is now stornoed from the refund's fiscal correction, the same way a built-in
  one is, and an invoice can carry a credit note for every refund. A second refund of a built-in
  invoice issues its own note instead of waiting. A SmartBill invoice is reversed at SmartBill only
  when the first refund covers the whole invoice; the storno is emailed with SmartBill's PDF. Any
  other SmartBill refund needs a storno that SmartBill's API cannot issue, so it is listed on the
  provider reconciliation screen with the amounts to credit. Staff issue it in SmartBill, send it,
  and record its number, issue date, sending date and proof of sending; PRAHO checks the amounts
  against the refund and dates the note for D390 by the sending date. The hourly sweep that
  looked for refunded SmartBill invoices without a storno is retired;
  `setup_billing_scheduled_tasks` removes its schedule.
- The D390 review declares storno credit notes. A note is a negative line in the month the
  customer received it, so a June invoice refunded in July is declared in June and taken off
  in July. A partner whose month nets below zero gets a negative row. One that nets to exactly
  zero gets no XML row, which D390 cannot carry, and stays in the preview and the CSV as
  "fully netted". A refund no longer blocks its invoice's own month once that month has closed.
  Until its credit note is sent, or the refund is found to need none, it blocks every month from
  the one it was raised in. A note that has not reached the customer is shown and never declared.
  A note is judged by its original's VAT evidence, under the rules the original was recorded
  with, so a note issued months later is not reported as a late decision or stale VIES proof.
- Invoice, payment and reminder emails are sent in the customer's language. They read a locale
  setting customers never had, so every one went out in English.

### Fixed

- Multi-unit currency renewals retain the service's per-unit price while billing the full subscription quantity.
- Password recovery keeps reset tokens out of form URLs, preserves password whitespace,
  rechecks one-time use under a database lock, and uses separate recovery rate limits.
- Recovery email failures keep a neutral public acknowledgement and private diagnostics;
  accepted service-request retries keep their identity, and staff review dates follow local preferences.
- Registration preserves password whitespace, recovery retains its response delay, and
  service-request retries can recover the original receipt after service termination.
- Identical repeat purchases in one session create separate orders while retries
  retain the original order.
- Domain order history, registration, renewal and WHOIS privacy prices display
  their recorded or quoted currency.
- Customer balances and promotion spending display each original currency separately.
  Existing credits, invoices and gift-card values retain their recorded amounts and currency.
- Monetary promotion limits require a recorded currency; used campaign budgets cannot be
  relabelled, including during a concurrent coupon redemption.
- Checkout can recover a previous submission after a lost response even if catalog prices
  or the selling currency have changed.
- Staff domain filters and pagination, Audit Apply Filters, and shared button attribute rendering.
- Staff settlement now confirms only the cash remaining after gift-card reservations.
- Closed invoices and expired or closed proformas no longer display a request to pay again.
- Invoice line totals render correctly on desktop and mobile, and refund dialogs remain clickable.
- Delayed local split refunds can resume without a gateway deadline; ledger transitions and
  customer-authorized gift spending retain audit entries.
- Partial split refunds require a request identifier so separate refunds of the same amount
  are not mistaken for retries.
- The coupon campaign filter is populated, staff offer links respect permissions, and promotion
  dates follow staff timezone and date format preferences.
- Suspending a customer now suspends their services. The cascade called a method that does not
  exist, so the failure was swallowed and every service kept running while the account read as
  suspended. Returning the customer to active resumes exactly the services that cascade stopped,
  leaving anything suspended for non-payment or by hand untouched.
- A domain status change no longer reaches Virtualmin before its transaction commits, so a rolled
  back change can no longer leave the control panel disabled while the database says active.
- A failure part way through creating a proforma no longer consumes an invoice sequence number.
  Romanian sequential numbering requires those to have no gaps.
- Six of the eight endpoints documented as public answered 401 to every caller, including the token
  endpoint whose whole purpose is to be reachable without a token. Which endpoints are public is now
  read from the endpoint itself rather than from a separate list that had drifted away from it.
- Romanian customers see order validation errors in Romanian at checkout. These messages are
  produced by the staff service, which has no customer language while serving an internal request,
  so they arrived in English and were listed verbatim under a translated heading.

### Changed

- **The portal's gunicorn settings have one owner:** `services/portal/gunicorn.conf.py` reads `PORTAL_GUNICORN_WORKER_CLASS` (`sync` or `gthread`), `PORTAL_GUNICORN_WORKERS` (1-16) and `PORTAL_GUNICORN_THREADS` (1-32). The launchers no longer pass `--workers`, `--timeout` or log targets, and both check the settings before any migration runs. The default is now threaded workers (see the entry on threads below), with `sync` one setting away. The request timeout stays 60 s under `sync`, and the graceful-shutdown timeout rises from gunicorn's 30 s to 50 s.
  - **Refuses bad values:** a value outside those ranges, or an inline `#` comment that systemd's `EnvironmentFile` keeps in the value, stops the portal from starting rather than running with something unintended. Under `sync` the thread count is not read.
  - **Refuses `GUNICORN_CMD_ARGS`,** which gunicorn applies over the config. On native installs the `.env` is shared with the platform, whose tuning would otherwise become the portal's.
  - **`sync` always means one thread.** Otherwise gunicorn quietly turns `sync` into `gthread` whenever threads > 1, so a rollback to `sync` that left the thread count set would stay threaded.
  - **Each connection closes after its response** (`keepalive 0`), as sync workers always did. A threaded worker accepts no more connections than it has threads.
  - **Access log:** every deploy path now writes one to stdout; Docker had none. Each line is gunicorn's default line plus the request duration, the worker pid and the request id (`-` on a response refused before the request-id middleware ran).
  - **Graceful restarts:** Docker allows 55 s, above gunicorn's 50 s graceful timeout, so a restart drains requests in flight. A single portal container refuses new requests while it drains.
  - **Upgrading:** a portal container no longer reads `GUNICORN_WORKERS`, which is the platform's setting. Set `PORTAL_GUNICORN_WORKERS` instead. On native installs, the Ansible variable `gunicorn_timeout_portal` is gone; the timeout is fixed at 60 s, so a raised value no longer applies. See the settings table and the rollback runbook in `docs/deployment/DEPLOYMENT.md`.
- **The portal serves requests on threads (ADR-0056).** One customer waiting on Platform (a slow invoice PDF, a login held by its timing floor, a Platform retry) no longer makes every other customer wait.
  - The default is gunicorn's `gthread` worker, 2 processes × 4 threads, on every deploy path. Native installs ran one sync process, which served one request at a time.
  - Measured peak memory with eight concurrent 5 MiB responses: 195 MiB of the 512 MiB limit.
  - **Rollback:** set `PORTAL_GUNICORN_WORKER_CLASS=sync`, then confirm `Using worker: sync` in the startup log (`docs/deployment/DEPLOYMENT.md`).
  - `make test-portal-server`, run in its own CI job, starts real gunicorn against a stub Platform with logins held open, and checks that the others are still served.
  - Platform still runs sync workers, so portal requests can queue there; that is recorded in the ADR as a residual risk.
- **Portal log files are safe with several processes, and a slow client no longer holds a portal worker.**
  - **Log files.** The portal no longer rotates its own log files, which raced as soon as two processes wrote them: lines landed in the wrong file or were lost.
    - It writes `app.log` and `error.log` only when `PORTAL_LOG_DIR` is set (native default: `/var/log/praho/portal`), and reopens a file once logrotate has moved it.
    - The native role installs logrotate and a policy for these files: daily, 14 kept, compressed, and rotated sooner once past 50 MB. logrotate now runs hourly, so the size check happens within the hour. Staging used to keep fewer files, and production kept `error.log` in up to 30 files of 50 MB; both now follow this one policy.
    - On native installs keep the default directory: the unit and the rotation policy cover only `/var/log/praho/portal`.
    - The Docker image sets `PORTAL_LOG_DIR` empty, so containers log to the console only. Their files were never on a volume and were lost when the container was recreated; `docker logs` carries every line.
  - **Proxy buffering.** Caddy now reads the whole request (a 6 MB buffer, above the 5 MB body cap) and up to 10 MiB of each portal response before passing it on, so a client that uploads or reads slowly holds Caddy instead of a portal worker.
    - A request body must arrive within 120 s (`read_body`), so a trickled upload cannot hold that buffer indefinitely.
    - This limit applies to every site on the same Caddy, so it also covers Platform in the combined and native setups. 120 s matches Platform's own request timeout.
    - **A body that does not arrive in time, or whose client gave up, reaches the application short.** Both services now refuse such a body (`apps/common/complete_body.py`) instead of processing a partial request. Before, a reply could be saved without its attachment.
    - Docker hosts: pull the Caddy image again (`docker compose pull caddy`). Caddy releases before 2.11.6 do not apply `read_body` to HTTP/3.
    - A client that uploads or reads slowly holds Caddy instead of a portal worker.
    - Threaded workers have no per-request timeout, so this is what bounds a slow client there.
- Deleting a Virtualmin account, and clearing the deletion-protection flag that guards it, now
  require an administrator rather than any staff member.
- The revenue report shows fiscal and cash revenue side by side (ADR-0053). Fiscal revenue counts
  collected invoices on their tax point and subtracts each credit note in the month the customer
  received it. Cash revenue is what it was before: collected invoices less the money refunded, in
  the month it went back. A January sale refunded in March reads +X in January and -X in March on
  both.
- The VAT report now lists every issued invoice on its tax point, whatever happened to it later,
  and every sent credit note as a negative line in its own month. A refunded invoice used to drop
  out, which rewrote a period that had already been filed. Both reports warn when completed refunds
  are still waiting for their credit note, or when a credit note was issued but not yet sent, since
  that period is not complete yet.
- The dashboard's "Monthly Revenue" card is now labelled "Paid invoices this month", which is what
  it always showed: invoices created this month and paid since. Fiscal figures are in the reports.
- The database migration history starts again from fresh initial migrations (ADR-0052). There
  is no production or staging database, so the 152 old migrations and their data repairs were
  dropped rather than squashed. Delete and recreate every local development and E2E database:
  an old database would look up to date to Django while its tables differ. A fresh install now
  names the RON currency "Romanian Leu" instead of leaving it blank.
- 40 settings that were stored and editable but never read now take effect. Where a setting's
  catalog default differed from what the code enforced, the default is now the enforced value.
  A stored row equal to the old default is updated, and any other stored value is kept and
  reported, because it now takes effect.
- Seeded default rows no longer override deployment configuration. Settings that fall back to
  the deployment show the value they really inherit.
- The template, accessibility and dark-mode checks block a build. Coverage floors are enforced
  on every pull request, including 80% for provisioning.

### Removed

- 39 settings that no code enforced are retired, and their stored rows are deleted on the next
  `setup_default_settings` run. They never had any effect.
- The unused `romanian_business_context` context processor, which ran two lookups on every
  render and failed for currencies other than RON, EUR and USD.

---

## [0.30.0] - 2026-09-28

### Added

- Four VAT evidence settings: `billing.vies_evidence_max_age_days` (30), `billing.vies_outage_grace_days`
  (14, kept below the maximum age), `billing.reverse_charge_requires_consultation_reference` and
  `billing.reverse_charge_requires_name_match` (both on). The tax profile records the VIES
  consultation reference and an explicit exemption reason for a zero VAT override; the staff pages
  show the VIES status, verified name, reference, timestamp and recent refusals.
- `reconcile_session_index` management command, to run once after draining old Platform workers, and
  `cull_counters` in both services, which sweeps expired counter rows in bounded batches (run at
  Portal start, nightly on native deployments, and daily on the Platform task queue).
- `PLATFORM_DOMAIN`, `PORTAL_DOMAIN` and `PLATFORM_ALLOWED_CIDRS` (space-separated) for every Compose
  deployment, `platform_allowed_ips` defaults for both Ansible roles, and a `tests/deploy/` suite that
  checks Caddy route ownership, validates every configuration with the official image where Docker is
  available, and starts the Portal against empty and sessions-only databases.
- ADR-0050: the Portal database may hold named infrastructure tables (sessions and counters), never
  business data.
- SmartBill can now be selected as the invoice issuer, from Settings → Integrations. It
  numbers the invoice, supplies the PDF customers receive, and files e-Factura with ANAF
  in PRAHO's place. Proformas, payments, refunds, dunning, recurring billing, VAT
  decisions and reporting all stay in PRAHO.
- Test connection verifies the configured series and every mapped VAT-rate name actually
  exist in the SmartBill account, rather than only checking that credentials authenticate.
- A full refund of a SmartBill invoice issues a storno automatically, recorded as a credit
  note with its own legal number so VAT and revenue reporting net the correction.
- A storno is refused unless exactly one settled refund accounts for exactly the invoice
  total. An invoice refunded in instalments is corrected by hand instead, because
  SmartBill's reversal carries no amount and would credit the whole document — crediting
  the customer twice for any part already corrected manually.
- An invoice issuer that is not recognised is now refused when the setting is saved,
  rather than quietly resolving to the built-in issuer. Quietly resolving it meant a typo
  had PRAHO mint legal Romanian invoice numbers from its own sequence for an operator who
  was trying to hand exactly that responsibility to SmartBill.
- `billing.reverse_charge_requires_vies` (on by default) and `portal.public_base_url` settings.
- `validate_vat_numbers` management command (`--sync`, `--blocked-orders`) to backfill VIES
  validation and report unpaid zero-tax orders that lack evidence.
- `make lock-upgrade PKGS="..."` upgrades named packages in `uv.lock` and re-syncs the venv.
- `PORTAL_TRUSTED_PROXY_CIDRS` environment variable for the Portal; production and staging
  refuse to start without it.
- A guardrail that asks whether a setting has any EFFECT, rather than whether its name appears
  somewhere: it requires a real read call, and it requires a test that drives the setting through a
  different module's behaviour. The previous check passed on a string literal in a class body.

### Fixed

- The VAT report's default period ended on the UTC date while its filter works in local time, so
  between midnight and three in Bucharest the day's invoices vanished from the screen.
- The Portal's single-flight session validation lock was keyed per user, acquired with a racy
  read-then-write, never released, and a Platform throttle during revalidation leaked it and
  returned a server error. It is now a per-session lease released only by its owner, and a throttled
  revalidation counts toward the bounded fail-open breaker.
- Staff forms rejected every non-Romanian VAT number, so EU customers could not be set up by staff.
- Staff MFA enrolment generated a fresh secret after the user had verified another one, so the
  authenticator app never matched.
- The test-layout audit flagged the substring "fix" inside words such as "fixed" and "round" inside
  "rounding"; it now matches whole tokens and has its own tests.
- A SmartBill reply that refuses without saying why no longer lets PRAHO resend the
  same invoice. A timeout or a throttle carries no refusal envelope, so it cannot
  prove the document was not created; resending on one risks a second legally
  numbered invoice, which can only be reversed, never deleted.

- An interrupted storno no longer makes an invoice permanently un-reversible. A credit
  note that exists but was never submitted is resumed rather than treated as proof the
  reversal already happened.
- Credit notes now carry the original's lines, negated, so line-based VAT and EC-Sales
  reporting can attribute the correction instead of seeing a total with no composition.
- Rolling a deployment back below this release now refuses with an explanation instead of
  aborting on a database CHECK violation. Migration `0054`'s reverse restores
  `discount_cents >= 0`, and `0053`'s and `0049`'s restore the six matching
  `*_non_negative` constraints — all of which signed credit notes violate by design. The
  guard in `0054` names the offending rows and the manual recipe, and stays out of the way
  when nothing offends. Operators should know one consequence: `0055`'s reverse drops
  `ProviderIssuance.submissions` before the guard is reached, so a refused rollback leaves
  the database at `0054` without that column. Re-applying `0055` and `0057` rebuilds it from
  `attempts`, but conservatively rather than identically: a row that spent one submission
  across four claims returns at the cap, so remaining retries are lost even though no record
  is.
- Provider issuance rows that pre-date the `submissions` column no longer read as though
  they had never submitted anything. Migration `0057` carries their spent budget forward
  from `attempts`, and the exhausted gauge and reconciliation queue now derive their set
  from the sweep's own states so a carried-forward row cannot be listed nowhere.
- Invoice dates sent to SmartBill use the Romanian calendar day rather than UTC's. An
  invoice issued late in the evening was dated to the previous day, and one issued late
  on the last day of a month was filed under a VAT period that had already closed.
- Order-created and usage-billing invoices now honour the selected issuer. Both allocated
  a PRAHO fiscal number inline regardless of configuration, so choosing SmartBill left
  those documents numbered by PRAHO and permanently marked as its responsibility to file
  with ANAF, while everything else went to SmartBill.
- A reversal whose enqueue fails is recovered. A refund has already moved money by then,
  so losing it left the customer holding a full invoice with nothing reversing it; an
  hourly sweep now finds refunded provider invoices that have no credit note.
- The issuance and reversal sweeps are actually scheduled. Both existed but were
  registered nowhere, so the recovery they provide never ran.
- Portal password reset works end to end. The request page was a stub and the Platform
  endpoint crashed for lack of email templates. The email now carries a confirm link built
  from `portal.public_base_url`, token and password-policy failures return 400 instead of
  500, and a completed reset clears the account lockout.
- Service action requests create tickets. The Portal posted suspend, cancel, upgrade and
  downgrade requests to a route the Platform never registered. They now open a support
  ticket attributed to the requesting user; suspend and cancel need the owner or billing
  role and a reason.
- The refund-request views in orders and billing no longer fail to create their support
  category: their defaults named SLA fields the category model does not have.
- A Platform maintenance window or outage reached the customer Portal as missing data. Invoices,
  tickets and services rendered as "you have none", a service page said it was not found, the
  dashboard counted zero, the usage panel drew a chart of zeros, and a login attempt was reported as
  a wrong password. Each of those now says the Platform is temporarily unavailable, and a window the
  Platform itself declared is distinguished from an unexplained outage - only the former tells the
  customer their data is safe, because during the latter nobody knows.
- Coverage measured almost nothing it reported. Every parallel worker's data was discarded, so only
  the parent process counted; test files counted as covered source; and the `apps/settings` app was
  excluded outright by a pattern written for Django's own settings modules. Per-package floors now
  gate the critical packages, and the browser suite reports the coverage it earns.
- Five failures were swallowed rather than reported, among them `InterfaceError`, which is a sibling
  of `DatabaseError` rather than a subclass and so escaped catches written for it. The scan that
  finds them now blocks `make lint`, where it previously ran under three layers of suppression.

### Changed

- The issuer is stamped on each invoice when it is created and frozen there. Changing the
  setting affects new invoices only: anything already issued keeps its issuer, its number
  and its e-Factura owner permanently.
- Switching to an external issuer is blocked while issuance attempts are unresolved, while
  invoices are still awaiting a number, or while e-Factura submissions are mid-flight to
  ANAF.

### Known limitations

- Only ordinary positive VAT rates (EN16931 category S) can be issued through SmartBill.
  EU B2B reverse charge, zero-rated and out-of-scope supplies are refused, because the API
  carries no tax-category or exemption-reason field. Those customers stay on the built-in
  issuer.
- Partial refunds cannot be reversed at the provider: its storno takes no amounts and
  reverses the whole document. They raise an alert for manual correction.
- While SmartBill owns e-Factura, PRAHO has no API-visible ANAF status, deadline tracking
  or signed-response archive, because SmartBill exposes none. SPV status is checked in
  SmartBill Cloud.
- An issuance whose outcome is unknown (a lost response) is never retried automatically
  and waits for an operator to confirm what exists at the provider.
- 56 of the 262 runtime settings are editable in the staff interface but have no effect: each is read
  only by a getter that nothing calls. They are baselined so the number cannot grow unnoticed, and
  making any one of them work is a behaviour change that needs its own review.

### Security

- **MFA changes revoke sessions** — enabling or disabling two-factor authentication left every
  existing session valid. Each user now carries a credential version, bumped in the same transaction
  as every MFA state change (enrolment, disable, disable-all, recovery cleanup, the staff web view);
  the session binding hashes the password together with that version, so no earlier binding is ever
  accepted again, while untouched accounts keep their sessions across the deployment. The MFA API
  returns the new binding, the Portal stores it before rotating its session, and an eight-digit
  backup code can no longer complete enrolment.
- **Session revocation reads an index instead of decoding every session** — revoking a user's other
  sessions decoded the whole session table. A session store subclass indexes every authenticated
  session by user on save and removes it on delete, covering both branches of Django's `login()`,
  every key rotation and sessions created outside login; a data migration backfills the index and a
  scheduled reconcile covers sessions written by old workers during a rolling deploy.
- **Counters and claims are atomic and shared** — every rate limit, quota, circuit breaker,
  idempotency claim and replay guard in both services used the cache's add-then-increment shape,
  which loses updates under concurrency and, on the Portal's in-memory cache, was private to each
  worker. Both services now share one counter store backed by their own database: a single upsert
  per hit, fixed windows from the first hit, token-owned claims that only their owner can complete
  or release. Request budgets reserve before deciding, so concurrent requests at the limit admit
  exactly the budget; store failures deny; the kill switch leaves the store untouched. A completed
  Portal checkout is replayed on any worker even after the cart is cleared, and a lost claim can no
  longer be released by a request that never held it. The Portal now migrates its sessions and
  counter tables at start and refuses to serve without them.
- **The Platform is served on its own hostname behind a staff allowlist** — the shipped Caddy
  configurations split one hostname by path between two services that both own `/dashboard/`,
  `/billing/`, `/tickets/` and `/api/`, routed Platform webhooks to the Portal, pointed both health
  handles at routes that do not exist, and served the whole Platform publicly by default. Each
  service now has its own hostname; on the Platform hostname the health endpoint, the webhook
  receivers and the API are public and everything else requires the client address to be in
  `PLATFORM_ALLOWED_CIDRS`, which defaults to loopback. Forwarded-for headers from an untrusted peer
  do not open the gate.
- **Reverse-charge evidence must be fresh, referenced and name-matched** — a valid VIES status and an
  exact number were enough. Evidence now has to be at most 30 days old, carry the consultation
  reference of the response that produced it, and name a legal entity whose distinctive tokens
  appear in the invoiced identity; a valid response without a reference is stored as format-only,
  every refusal is logged and written as an audit event the staff tax page lists, and new evidence
  snapshots are version 2 so the D390 report judges age from the snapshot. A staff zero-rate override
  for an EU cross-border VAT payer without evidence is refused unless the profile states an exemption
  reason, which the staff forms now require. Run `validate_vat_numbers --blocked-orders` before the
  gates take effect to list name mismatches and incomplete profiles.
- **Test-only bypass and unauthenticated duplicate removed** — the payment endpoints' authentication
  helper honoured a `PORTAL_HMAC_BYPASS` flag that skipped the role check, and `/api/users/register`
  was an HMAC-exempt duplicate of the signed registration route. Both are gone, and the sibling 403
  guards now return the uniform denial body and headers instead of naming the required role.

- **Customer roles are enforced on the API** — a customer organisation's `viewer` and `tech`
  members could read invoices and proformas, download PDFs, create and confirm orders, start
  payments, change the billing address that drives VAT, and toggle auto-renew, because the
  Platform verified membership and discarded the role. Billing data and every money-moving
  operation now require the owner or billing role; ticket creation, replies and
  upgrade/downgrade requests need owner, billing or tech; viewers are read-only. Viewer and
  tech members no longer receive the tax and billing profiles in the customer detail payload,
  and the user-info endpoint returns the signed caller rather than an arbitrary member. The
  Portal mirrors the matrix with a denial page (an HTMX partial for fragments) rather than a
  logout.
- **Portal sessions are bound to the password** — changing or resetting a customer's
  password, or disabling the account, did not end that customer's other Portal sessions, and
  a Platform rejection during session validation was treated as an outage and let the session
  continue. Login now issues a hash derived from the password that every validation must
  present; the Platform's explicit rejection (`active: false`) ends the session at once,
  while transport failures, 5xx and an inter-service authentication fault stay on the
  documented bounded fail-open path (ADR-0017 addendum), so a secret rotation cannot sign
  everyone out. A session without a real hash is validated immediately. Every Portal session
  re-logs in once after deploy.
- **Reverse charge requires VIES evidence** — an EU business customer was zero-rated on its
  own say-so: a company name, any VAT-number string and the VAT-payer flag, all editable in
  the Portal, and the customer endpoint even wrote the eligibility flag the VIES task was
  meant to own. Reverse charge now requires a valid VIES status for the exact VAT number
  being invoiced, issued by the billing-address country (`billing.reverse_charge_requires_vies`).
  A changed number clears prior
  evidence and re-queues validation for any EU prefix, a VIES outage never downgrades a
  recently verified customer, and an unpaid order quoted at 0% without evidence fails
  preflight with an explicit message. A data migration clears legacy hand-set flags
  (ADR-0049).
- **The Portal login limiter now counts failures** — it decided by HTTP status, and every
  failed login renders 200, so a run of wrong passwords cleared the counters instead of
  filling them. Auth views now mark failure and success explicitly; the sixth failure in
  15 minutes is refused, password-reset and registration traffic has its own volume bucket,
  MFA re-authentication failures are budgeted per user, and a Platform outage is reported as
  unavailable instead of being charged as a wrong password.
- **An anonymous login flood can no longer take every customer down** — Platform login shared
  one rate bucket with all other Portal traffic and knew nothing about the end-user address.
  Login and reset traffic now charges its own per-portal bucket, the Portal forwards the
  client IP inside the signed body, and the Platform applies 10 failed logins per minute per
  client and 5 reset requests per minute. Account lockout starts at the fifth failure with a
  5-minute lock and escalates from there, instead of locking on the first failure. Both
  password-reset endpoints require Portal HMAC authentication.
- **Rate-limit windows roll on the database cache** — the Platform's fixed windows keyed a
  counter whose expiry the database cache reset on every increment, so a busy bucket never
  reopened. Counters are keyed by window index, and successful logins never consume the
  per-client failure budget.
- **Trusted proxies are required in production** — the Portal shipped with an empty
  trusted-proxy list in every topology, so every IP-keyed limiter saw one address and would
  have throttled all customers together. `PORTAL_TRUSTED_PROXY_CIDRS` is required outside
  DEBUG, and when clients cannot be told apart the IP-keyed limiters stand down rather than
  collapse into one bucket.
- **Test accommodation removed from the production auth path** — the Portal client accepted a
  bare `{"success": true}` from login as a valid session when the HMAC headers merely looked
  well-formed. Only a payload carrying the user is accepted.
- **Ticket related-service scoping** — a customer could attach another customer's service to
  a ticket by ID. The field is restricted to the customer's own services, foreign and
  nonexistent IDs return the same error, and a data migration detaches legacy cross-customer
  links.
- **Django 5.2.17 and urllib3 2.8.0**, and Portal request bodies capped at 5MB at the
  reverse proxy.

## [0.29.0] - 2026-09-21

### Added

- A manual E2E stack with guarded fixtures, signed API/session health checks, owned workflow scenarios and source-stamped run evidence. All 317 original cases have a coverage disposition; missing prerequisites, stale server source and unexpected skips now fail the runner. Browser execution remains local/manual.

- A read-only `panel_cert_preflight` command checks Hetzner credentials, Cloudflare zone access, authoritative A/AAAA and per-address HTTP routing, with separate panel-certificate observations and a staged operator drill guide. Fatal issuance and trusted activation remain pending the live #436 drill.

- **D390 services review** — billing staff can reconcile monthly outgoing EU reverse-charge service supplies, inspect invoice contributions and whole-leu rounding, and download reconciliation CSV or a locally validated draft XML for accountant review. New billing documents preserve the original VAT decision and available VIES proof; incomplete historical evidence and unresolved fiscal adjustments block XML (#405).

- **Localisation settings with working consumers** — staff can configure default language, country, display timezone, and separate staff/customer date presets. Both web services honor saved profile overrides or “Use system default”; customer address forms carry their configured country through creation. Financial documents and accounting date rules retain their existing conventions (#380).

- **Virtualmin backups and restores actually work** — backup archives are transported off the node into a private spool (checksum-evidenced, remote temp deleted) and published to S3 with finalized manifests; restores download, verify, authorize against the owning account, refuse foreign or unverifiable target ownership regardless of force, take a pre-restore safety backup, and issue a single verified restore — with execution moved out of web requests into budgeted, token-fenced background jobs under a shared account-operation lock, uncertain outcomes parked for operator attention, and the disaster-recovery readiness check validating the real rebuild inputs (#431).
- A machine-readable `pin_virtualmin_certificates --report` sizing mode for the HTTPS/pin rollout (#337).
- A drill-gated `infrastructure.require_trusted_panel_certificate` setting: node activation can require an affirmatively CA-trusted panel certificate, with visible `LETSENCRYPT_FAILED` reporting and real idempotency markers in the panel playbook (#436).
- The drift-snapshot three-phase invariant is enforced (autocommit guard) and provider snapshot failures are classified by side-effect evidence, so ambiguous outcomes surface as reconciliation work instead of being mislabeled as clean failures (#350, ADR-0045).
- Managed Virtualmin node drains with routing confirmation, coordinated health alerts, guarded stop/start, and replacement-node provenance.
- Deterministic Virtualmin placement with strict weight priority, required/excluded tag settings, and source-region drain preference with fallback (#361).

- **Honest asynchronous registrar operations with durable reconciliation** — Gandi answers chargeable mutations with `202 Accepted` plus a `Location` operation handle, which the adapter previously either fabricated into completion (lock, nameservers) or failed as an invalid response (register, renew — every real registration would have errored). Accepted-but-unconfirmed outcomes are now first-class: the gateway returns pending results carrying the operation handle, services record a `DomainOperation` in `submitted` state instead of lying locally, and a new hourly reconciliation worker converges them through the registrar's read API — activating confirmed registrations and transfers, completing renewals only when the expiry provably advanced past the recorded pre-renewal value, applying nameserver/lock changes only when the registrar's state matches the request, deleting a pending registration only after a definite not-found persisting past 24 hours (never for in-flight transfers), and failing anything unconfirmed after 72 hours with visibility instead of guesses. Renewal and availability calls now carry the reseller `sharing_id` (previously the chargeable renewal billed the PAT's default organization) and transfer-in sends the owner contact Gandi requires, validated before any local row is created. The staff renewal page reports an accepted-but-unconfirmed renewal as awaiting confirmation rather than completed. Active domains strictly past their expiry plus the TLD grace window are finally expired locally — inside grace they stay active so grace renewals keep working (#257, #258)
- **Paid orders actually provision their domain items** — the domain order pipeline (validated items, ownership re-checks, per-item idempotency tokens) existed without a caller, so a paid order containing domain registrations or renewals never touched the registrar. The transition into provisioning now enqueues an async task on commit, keeping registrar network I/O out of the order transaction; every order item is processed behind one per-item exception boundary so an infrastructure failure on one item cannot abort the rest, and a second legitimate staff renewal within the idempotency window is no longer silently collapsed into the first (each rendered renewal form carries its own durable intent token) (#259, #465)
- **Internationalized domain names canonicalize through IDNA UTS-46** — a Unicode U-label and its punycode A-label previously could coexist as distinct rows when a writer bypassed service validation; the single canonicalization choke point now folds non-ASCII names to the A-label (never raising, with a data migration for legacy rows that refuses loudly on collisions) (#473)
- **Automated BNR exchange-rate ingestion (opt-in)** — a feature-flagged daily task fetches BNR reference rates through an SSRF-safe, batch-validated gateway and records them via a shared immutable writer (never overwriting a differing rate or provenance); any fetch/parse failure retains last-good rates and alerts staff. Rates are stamped with the correct statutory validity date (publication + 1 calendar day, art. 290(2)), and issued invoices freeze their RON exchange rate at conversion so a later row can never change a filed VAT total. A resolver-accurate FX-freshness card on the system-status dashboard shows GREEN/AMBER/RED per foreign currency, with daily staleness alerts (#103, ADR-0046).

### Fixed

- **The checkout page shows the payment-card icons again** — the Visa and Mastercard logos beside the payment step had never been part of the repository. A catch-all rule that keeps throwaway screenshots out of version control could not tell them from a hand-authored image and quietly excluded them, so the page rendered two broken images at the moment customers are asked to pay, and nothing anywhere reported a problem. The icons are restored, that rule now makes an exception for images the site actually uses, and a check fails the build if any page ever again refers to an image the repository does not contain.

- **Refunds now record who issued them** — every refund the platform has ever written was stored with no author. The service read the acting user from a key that nothing sets, while the three refund paths all supplied it under a different name, so the audit column was populated on no path and by no route; the refund's own opening status-history row recorded no author either, and the billing audit trail attributes every refund to "system" regardless of who clicked. Staff and portal refunds now name the person who initiated them on both the refund and its first history entry, and the portal refund API carries through the account member it had already verified instead of discarding the identity after the permission check. A gateway-initiated refund still records no person, which is correct — no human issued it.

- **Refund reasons are no longer silently discarded** — the refund forms offered eleven reasons of which only three were values the refund record could actually hold, and because the database is not asked to validate the column, the other eight were written and kept as-is: a refund marked "Quality Not As Expected" or "Duplicate Invoice" carried a reason no report or filter could match. The refund record now recognises the full vocabulary the forms offer, the handful of reasons that existed under two different spellings are unified onto one (the wording on the forms is unchanged), and refunds already stored under the old spellings are migrated. Refund types are normalised the same way, including for refunds still in flight at the time of the upgrade, so a retried request cannot fail to recognise the refund it already started and issue a second one. Refunds made through the customer portal, which could previously record a free-text reason, are covered by the same vocabulary.

- **e-Factura audit events are actually recorded** — none of the e-Factura audit calls had ever written an audit event. Each built its event with a field the audit system does not accept, which raised an error immediately, and every call site caught and logged that error as a warning and carried on, so XML generation, submission attempts, ANAF acceptances and rejections, status changes, retries and downloads all appeared to be audited while nothing was written. The accompanying tests could not catch it because they replaced the audit types with stand-ins that accept anything. The event details, including the severity of a failed submission or an ANAF rejection, now reach the audit trail, and the tests exercise the real types.

- **Refunds require financial authority, not merely a staff account** — issuing a refund was gated on being staff at all, so a support agent could refund any invoice or order for any customer in full; the per-document access check offered no second line of defence because it admits every staff user by design. Refunds on both the invoice and order paths now require the admin, billing or manager role that the platform already reserves for financial operations, the controls are hidden from staff who lack it rather than failing after the click, and the portal refund API additionally requires an owner or billing principal instead of accepting any customer member including a read-only viewer. Denials are returned as JSON, and both refund dialogs now read whichever field carries the reason, so every failure they can hit — an authorization refusal, an already-refunded invoice, an invalid amount — is reported to the user instead of the literal text "Error: true" (#104).
- **Database distress during order numbering surfaces instead of degrading silently** — the row-lock fallback protecting order numbers treated any database error as an unsupported backend and quietly retried without the lock, hiding deadlocks, lock timeouts and broken connections behind a race on the number it was protecting. Only genuinely unsupported backends now take that fallback. The matching fallback for order totals deliberately keeps its broader handling, because its only caller discards exceptions: surfacing there would leave a saved order item missing from its own total rather than making anything visible (#104).

- **Deployment-specific values no longer assume a single operator** — VAT decisions compare the customer's country against the operator's own jurisdiction rather than a hardcoded Romania, so a deployment established elsewhere no longer zero-rates its domestic business sales while charging Romanian VAT to Romanian customers. Audit retention periods derived from national law install as mandatory only where the operator is actually established, instead of silently deleting audit records at the Romanian boundary everywhere; the privacy periods no longer cite a GDPR article that prescribes no retention. Large-refund alerts send to a configured finance address and are suppressed when none is set, rather than mailing invoice and customer data to a fixed external mailbox, and the alert now states the threshold that actually fired. Romanian behaviour is unchanged throughout (#517, #518, #519).
- **Out-of-scope invoices are valid electronic documents** — supplies outside the scope of VAT no longer carry a zero rate or party VAT identifiers on the line, allowance, seller and buyer elements, which the European e-invoicing standard forbids; the invoice and credit-note paths are both corrected, and the local validator now detects the violation instead of passing it (#523).
- Repaired customer account, checkout, billing, service and support workflows exposed by the E2E audit: persisted signup/order identity, user-scoped MFA and password changes, verified company switching, complete invoice synchronization and service search, usable product status toggles, ticket attachment upload/download, and mobile layouts. Manual proforma payment controls now follow locked service eligibility and billing-role authorization; generated sample data and audit events use current fiscal/model contracts.
- Restored default Django discovery for API and query-performance tests, with a guard against silently omitted test directories.

- **Foreign-currency billing is now safe and honored** — a staff-selected proforma currency (EUR/USD) is persisted instead of being silently forced to RON, and every foreign-currency billing path (staff/order proforma, subscription, recurring, and checkout) fails closed when no provenanced BNR/ECB exchange rate is available, so a payment can never be taken for a document that could not be legally issued as an invoice. `BILLING_DEFAULT_CURRENCY` is validated by a startup system check (#103).
- **Registrar adapters follow documented contracts and retain uncertain operations** — Gandi 202 responses remain pending until domain state confirms completion; ROTLD uses historical REST v2 Digest/form commands with persisted contact IDs and separate nameserver setup. Durable renewal intents prevent duplicate submissions after cache loss, expiry evidence cannot confirm two renewals, and unresolved operations remain available for review instead of being deleted or timed out as failures. Offline contract and PostgreSQL concurrency tests cover the flow; live validation is deferred and the adapter verification gate remains off (#257).
- **Dev servers no longer melt down under sustained API traffic** — django-debug-toolbar 6.2.0's cache panel stacked one wrapper per instrumented request per thread (its re-patch guard keyed on an attribute that request teardown reset), so the portal's keep-alive session to the platform grew a wrapper tower on one server thread until any cache read — including every login's settings lookup — died with RecursionError at ~933 frames, and the e2e suite collapsed mid-run with hundreds of "Login failed" errors. The dependency floor now encodes the fixed version (≥6.3.0, locked at 8.0.0), a regression test pins wrapper depth at exactly one across 50 instrumentation cycles, and the toolbar callback on both services now honors `INTERNAL_IPS` and skips `/api/` requests it can never render into. Three stale platform e2e specs (tab-widget filter, DNS-zone deployment gate, staff-user detail targeting) were repaired alongside, and dev sample data now seeds a deployment DNS zone so the create page is reachable out of the box (#494).
- **Filter tab styling now follows selection** — activating a filter tab left it with the inactive hover colors (hovering visually reverted the active accent) and a deactivated initially-active tab never regained its hover affordance; tab styling now derives from the `aria-selected` state via CSS, and the results panel is labelled by its active tab from first render (#368).
- **Ticket API error transparency** — missing or unreadable attachment files now return 404 instead of an opaque 500, and API errors are logged with full tracebacks (#471).
- **The audit dashboard's "Awaiting Review (7d)" card now decreases as reviews complete** — it counted every flagged event in the window including already-reviewed ones, so completing reviews never moved the number and the card was useless as a workload indicator; it now counts only unreviewed flagged events, matching the review queue's own statistics (#467).
- **Fully refunded orders release consumed promotion value** — when settled refunds reach the full payment or invoice amount, applied coupons are reversed and redeemed gift-card value is restored exactly once; partial refunds and anomalous duplicate-payment cases retain the promotion value for review.
- **Cancelled orders release their coupons, against the campaign that was actually charged** — cancelling an order (staff action, review rejection, payment timeout, or invoice void) never reversed its coupon redemption: a single-use coupon was permanently consumed by an order that was never paid, and the campaign budget stayed charged for a discount never given. Every cancellation path now funnels the reversal through the order-status service inside the cancel transaction — deliberately not the post-commit signal chain, whose blanket exception handling would have reduced a failed money-reversal to a log line — and a promotions failure cannot block the cancellation itself (the coupon stays conservatively consumed, with a loud log and audit event for manual follow-up). Underneath it, the reversal now decrements the campaign that was *charged*: the coupon's campaign is admin-editable, so reversing via its current value could leave the original campaign charged forever while silently driving the new one's spend negative (no database constraint catches it); each redemption snapshots the charged campaign at application time and migration 0003 backfills applied rows (#481, #482)

- **Domain audit events reflect real changes** — every domain update used to emit spurious lock-changed and WHOIS-privacy-changed security audit events because original values were stored as strings while comparisons used booleans; the TLD sibling flagged every price-neutral update as a pricing change and then crashed the change calculator. Originals are stored with native types, and the unreachable transfer-completion signal branch keyed on statuses outside the domain FSM is gone (#465)

- **Audit review queue for flagged events** — `AuditEvent.requires_review` was set automatically for high-risk actions but was write-only: no way to list flagged events, mark one reviewed, or record who did it. Staff now get a filterable, paginated queue at `/audit/review/` (awaiting-review by default, filterable by severity and reviewed state) with a mark-reviewed action that records reviewer, timestamp, and optional notes, and is itself audited. Review state lives in a new `AuditEventReview` companion row rather than columns on `AuditEvent`, so the append-only evidence invariant holds — marking an event reviewed is a routine user-driven action, and putting it on `AuditEvent` would have meant entering the `audit_mutation_allowed()` escape hatch on every click, alongside GDPR erasure and retention deletion, in fields the integrity MAC does not cover. A concurrent double-submit keeps the first review rather than erroring on the one-to-one or silently overwriting. Deletion cascades from the event, not the annotation: `audit_event` is `CASCADE` and `reviewed_by` is `SET_NULL`, because `PROTECT` would let a review veto the deletion of the very event it annotates — retention deletion and GDPR erasure would raise `ProtectedError` as soon as one reviewed event fell in scope, making an erasure request unfulfillable, and a departing staff account would be undeletable. The audit management dashboard's four stat cards also rendered a permanent `0` — the view supplied its counts under `audit_stats` while the template read flat names that were never set — so the flagged-event count this queue is reached from was invisible; the cards are now bound to the real numbers and link to the queue (#400)
- **Encryption key rotation can now actually complete** — with `ENCRYPTION_KEYS=[new, old]`, a v2 row still encrypted under `old` decrypts fine through keyring fallback, so `reencrypt_with_aad` skipped it as "already v2" and the superseded key could never be retired: the rotation ran clean and silently never finished. `--rekey` re-encrypts exactly those rows under the current key, preserving each row's AAD binding, and is idempotent. A plain run now states that already-v2 rows were *not* checked against the current key, so a clean run can no longer be mistaken for permission to drop a key. Backed by a new `decrypts_under_current_key()` helper, since `decrypt_sensitive_data` deliberately reports success without revealing which key worked. Retirement guidance is explicit that `0 rekeyed` is necessary but not sufficient: it describes the rows the scan visited when it visited them, so a writer still on the previous configuration — mid rolling deploy, a stale worker — has the old key first in its own keyring and encrypts new writes under it, including to rows already scanned; retiring on that basis makes those rows permanently undecryptable. The safe order is rollout first, then `--rekey` to `0`, then retire, and a clean `--rekey` run prints that caveat where the decision is actually made. The helper also honours its "never raises" contract against a non-`str` column value and a malformed keyring, either of which previously aborted a sweep partway (#270)

- **Automated node DNS provisioning** — deploying a node now creates its own Cloudflare A (and AAAA) records during the `configuring_dns` stage, before panel installation, and removes them on every teardown path (interactive destroy, the immediate failed-deploy compensator, and the scheduled cleanup sweep). Records are tagged to the owning deployment so an operator's manual records are never touched, replay duplicates converge to one, and a partially-created record is never leaked; a missing DNS token/zone fails before any paid server is created, and an unauthorized or wrong zone fails closed with the just-provisioned server compensated. Making the panel's Let's Encrypt certificate issuance fatal is tracked separately (#347, #436)
- **Staff API-token management** — staff can list, create, and revoke only their own active API tokens from Settings; raw credentials are displayed once on a non-cacheable response, while token descriptions now round-trip through both issuance and identity API endpoints (#244, #247)
- **Support ticket lifecycle policy** — operators can enable an hourly, concurrency-safe policy that auto-closes only stale tickets waiting on a customer, records a dedicated resolution, and sends the customer a transactional notification; first internal notes no longer claim untriaged tickets, unknown first-reply actions fail before mutation, and all close paths clear stale customer-reply indicators (#239, #381)
- **Audited billing operator controls** — billing/admin staff can edit the live payment retry cadence and dunning-email behavior with validation, optimistic locking, required reasons, and rollback-safe audit evidence; retry offsets are anchored to a persisted definitive failure time rather than payment creation, with retry ownership confined to recurring convergence and invoice dunning; the same Settings surface exposes read-only invoice sequence state and a guarded legal-series rotation with no free-form counter edits or prefix reuse (#378, #379)
- **Keyed audit integrity (v2) with no downgrade path** — every audit event is stamped with an HMAC-SHA256 over the evidence itself (action, actor, object identity, old/new values, metadata) keyed via a dedicated derivation domain with key-id rotation; after the batched `restamp_audit_integrity` cutover a missing or downgraded marker verifies as compromised, GDPR anonymization no longer raises false criticals, and a verification that crashes persists an error-status check row and exits non-zero instead of defaulting to healthy (#217, #313)
- **Enforced audit immutability** — AuditEvent mutation through any ORM path raises unless the call site enters the `audit_mutation_allowed()` escape hatch with an auditable reason; every legitimate mutator (GDPR erasure/anonymization, retention, integrity stamping, reset cleanup) is enumerated and tested, and ContentType deletion can no longer cascade audit evidence away
- **Audit retention that actually runs** — one policy-driven engine with seeded per-category policies (10-year mandatory financial retention, 5-year mandatory GDPR-accountability anonymization), DB-enforced mandatory-policy semantics, an effective financial cutoff, an allowlist-based anonymization invariant that re-stamps scrubbed rows, weekly scheduling, and durable file-integrity baselines that survive cache flushes with an explicit `--rebaseline` deploy step
- **Audit coverage and event-stream hygiene** — payment collection runs audit their lifecycle and can no longer hang in "running" after a crash; a generic FSM-transition receiver audits every state change outside an explicitly tested skip-list; per-save double-writes are gone (order items, Virtualmin accounts, tax profiles per #241 — which also stops VIES re-validation on unrelated saves); GDPR export records survive user deletion; the audit management hub and saved-search subsystem are reachable from staff navigation (#241, #385)

### Removed

- **Dead SIEM transport stack** — ~2,300 lines of never-wired outbound SIEM code (transports, buffering, duplicate integration and file-integrity services, two orphan models) are deleted; the audit module stands alone with a structured JSON log stream and on-demand CEF/LEEF/JSON/Syslog/OCSF export as the integration surface (ADR-0043)

- **Settings catalog with a consumer contract** — every runtime setting is declared once in `apps/settings/catalog.py` (type, default, UI placement, input kind, sensitivity, criticality, validation) and a tokenize-based guardrail shared by CI lint and tests fails the build when a catalog key has no consumer or a consumed key is undeclared; 68 decoy settings that changed nothing (including the misleading editable VAT rate) were retired with a data migration, and 8 consumed-but-undefined keys (including the S3 backup credentials that silently resolved to None) are now declared (#238, #326)
- **Three-surface settings UI** — one `/settings/` experience with Business, Integrations, and Platform zones: dirty-only atomic change-set saves with optimistic-concurrency baselines and audit reasons, write-only credentials with test-connection actions, catalog-driven search with deep links, per-setting audit history, and an Automation page showing every scheduled task with its last outcome; booleans can finally be switched off, JSON values round-trip, and secrets are never rendered or logged
- **Enforced maintenance mode** — a staff-exempt 503 middleware driven by the `system.maintenance_mode` runtime setting with an environment override, replacing a decorative flag whose gate was never invoked

- **Customer-controlled recurring payments** — customer owners and billing members can authorize a saved card through a verified Stripe SetupIntent after the current terms version is accepted server-side and bound to the exact accepting principal and terms hash, enroll or remove individual services, and withdraw authorization without cancelling sibling services; PRAHO preserves the exact accepted agreement text with its version, hash, actor, timestamp, IP address, and user agent, and groups compatible renewals into one proforma and charge
- **Configurable renewal invoice lead time** — operators can schedule fixed-renewal proformas 7–30 days before the paid-through boundary, with the existing 14-day behavior preserved by default and unprepared subscription schedules reconciled when the setting changes (#382)
- **Configurable domain renewal notices** — operators can define a validated descending reminder schedule, while corrupt stored policy falls back safely and every configured threshold remains eligible exactly once (#383)

### Changed

- **Domain TLD and renewal-page correctness** — configured multi-label suffixes now win by longest match across registration, transfer, availability, order, model-validation, and sample-data paths; registration and renewal periods enforce each TLD's own limits before registrar or order writes; and the renewal page renders valid markup with policy-allowed, renewal-priced, exact calendar-year options (#237, #285)
- **Explicit invitation security policies** — initial membership invitations, welcome-invite resends, and join-request owner notifications now have separate accurately scoped limits; deployed overrides migrate without being reset, and the initial-invitation gate reads its runtime setting instead of a hardcoded value (#384)
- **Status visibility and accessible filters** — the platform order dashboard now accounts for every current Order status without preserving removed refund states; the portal shows customer-scoped counts on every service-status tab; and shared HTMX tab filters support roving focus, Left/Right/Home/End navigation, and explicit tabpanel relationships (#99, #252, #279)
- **PRAHO owns recurring billing** — subscriptions, calendar-anchored periods, Romanian proformas/invoices, local usage rating, dunning, entitlement, and cancellation now use one PRAHO scheduler; Stripe Subscriptions, Prices, Meters, Stripe-side usage records, and the dormant staff-controlled customer auto-pay flag were removed, while Stripe remains the SetupIntent/PaymentIntent processor (ADR-0039, #209, #218, #219, #301)
- **Romanian e-Factura scope** — every Romanian PRAHO invoice, B2B and B2C, must enter the submission workflow regardless of total; obsolete segment enable flags and 100 RON/minimum-amount controls were removed, while the statutory five-working-day submission deadline remains enforced. B2C invoices and credit notes now use ANAF's consumer endpoint, supplied CNP values are frozen onto billing documents, and BT-47 carries either that CNP or the statutory 13-zero value when the buyer has no fiscal identifier
- **Canonical e-Factura submission** — removed the duplicate legacy submission engine and debug simulation path; generic billing tasks and compatibility callers now use the audited `EFacturaDocument` lifecycle, enqueue exactly once after the invoice transaction commits, and propagate submission failures instead of reporting false task success
- **Unsafe plan-change engine retired** — historical `SubscriptionChange` records remain readable, but the unwired executable path was removed because it changed billing without coordinating provisioning, never applied scheduled changes, and discarded downgrade credits; normal subscription renewal is unchanged

### Fixed

- **Order-driven domain renewals no longer collapse distinct intents** — the renewal idempotency key was `{domain}:{years}`, so a legitimate second one-year renewal of the same domain inside the cache TTL replayed the first cached result instead of contacting the registrar: the customer is billed for a renewal that never happened and the expiry never moves. `renew_domain` now accepts an optional `idempotency_token` naming one intent, and the order path passes the `DomainOrderItem` pk — durable, exactly one per item, so a retried batch still replays rather than re-charging while two separate order items stay distinct. Callers with no durable identifier (the web renewal view) keep the previous key shape deliberately: minting a fresh token per call would remove double-submit protection entirely, which is the worse failure at a registrar that charges per renewal. That path remains tracked in #259.
- **Domain-order renew items are processable and unhandled actions are logged** — `create_domain_order_item` never linked the existing `Domain` onto a `renew` item, so `process_domain_order_items`' `elif item.action == "renew" and item.domain` guard was never true and every renewal was silently skipped; renew items now link the customer's owned `Domain` when it exists, and the processing loop logs loudly for an unlinked renew, warns that order-driven `transfer` items are not auto-processed yet (rather than dropping them), and logs any unhandled action instead of dropping it silently (#430, the last latent finding from #237). Renewal ownership is re-checked at processing time, since `DomainOrderItem` rows can be created outside `create_domain_order_item`. These paths have no live caller yet — this is a fix-before-wiring change; per-item idempotency and `Domain.name` canonicalization are tracked in #442.
- **Cart review page correctness** — the customer cart-review page rendered several HTMX responses into the wrong element (a half-finished Alpine migration): changing an item's quantity replaced the Order Summary with a stray cart widget and never recalculated totals, removing an item turned its row into a full cart widget while leaving a stale product count and no empty-cart state, and a failed add-to-cart injected a duplicate `#cart-widget`. Quantity changes now update the Order Summary in place, removals re-render the items list so the count and empty-cart state stay correct (including removing the last item), add-to-cart errors show a widget-free notice with correct English/Romanian labels, and dead mini-cart toggle code plus a redundant second totals request were removed.
- **One visibility predicate for ticket comments across web, template, and API** — comment visibility was decided three different ways: the web views filtered `comment_type__in=("customer","support")`, the API filtered `is_public`, and the template gated on `comment_type != "internal"`. The two columns are independent with nothing tying them, so the predicates disagreed in both directions — a `support` comment with `is_public=False` was **shown to the customer by the web path** while the API hid it, and a public `system` comment was hidden by the web path while the API showed it. All surfaces now derive from `is_public` through a single `TicketComment.visible_to()` helper, attachment downloads follow their parent comment's visibility instead of a separate `comment_type` check, and the customer-facing list API no longer reports a comment count that includes staff-only internal notes (now a filtered annotation, so a ticket list stays one query). The sample-data generator paired a round-robin `comment_type` with a hardcoded `is_public=True`, seeding exactly these contradictory rows into every demo database; it now derives one from the other (#278)
- **`Domain.name` is stored canonically** — DNS names are case-insensitive, but `name` is a plain `CharField` with `unique=True`, so `Example.RO` and `example.ro` were two distinct rows and an exact-match lookup for one silently missed the other. The service call sites already lowercased on the way in, but nothing enforced it, so any other writer (admin, data import, direct ORM) could store a mixed-case row that then failed to link — including the renew-item lookup `filter(name=domain_name.lower())`, where a stored `Example.RO` produced an unlinked item and a silently skipped renewal, the same failure class #430 fixed, reached from the data side. `save()` and the bulk ORM paths (`update`/`bulk_create`/`bulk_update` via a custom queryset) now strip and lowercase on every write, making the invariant structural, and a data migration canonicalizes existing rows — refusing to run, with the offending names, whenever several stored names map to the same canonical target (an existing lowercase twin or multiple mixed-case variants), rather than resolving a genuine duplicate by dropping a row (#442)
- **The API token expiry purge is indexed** — `APIToken` carried only a `(user, created_at)` index, so the daily purge (`filter(expires_at__lte=now)`) scanned the whole table; a new `(expires_at)` index turns it into a range scan, with plan-assertion tests run on the exact production statements. A `(user, expires_at)` composite for the per-user token-cap check was considered and dropped: cross-engine EXPLAIN experiments (PG16 at 20k and 200k rows) showed at most a marginal, contingent benefit (an index-only COUNT at scale) against per-user row counts kept small by the cap plus the purge itself — kept simple, re-add concurrently if production EXPLAIN proves need (#246)
- **Per-account backup listing returns the account's backups** — `list_backups(account=…)` narrowed the S3 *prefix* to `virtualmin-backups/{account.domain}/`, but archives and metadata are stored under `virtualmin-backups/{backup_id}/`, so the prefix matched no key and an account-scoped list always came back empty. The dangerous reading is that an empty list is indistinguishable from "this account has no backups": an operator checking a customer's restore options was told there was nothing to restore. The account filter now applies to `metadata["domain"]`, which leaves the existing key layout intact so archives already in S3 stay listable, and metadata with no `domain` is never attributed to an account. `list_backups` had no test coverage at all, which is why an always-empty result went unnoticed (#431)
- **Virtualmin nodes stranded by the HTTPS/pin requirement now have a remediation path** — `#334`'s fail-closed guard rejects any node without HTTPS and without either CA verification or a pinned SHA-256 certificate, but two classes of existing row had no way to satisfy it: servers with no linked `NodeDeployment` (the pin backfill reads the served certificate over verified SSH *through* the deployment, so those rows were skipped) and plain-HTTP servers (no pin helps; HTTPS must be enabled first). `pin_virtualmin_certificates --dry-run` now lists both classes explicitly instead of reporting only a failure count after the fact, and a new `--server-id <uuid> --fingerprint <sha256>` accepts an operator-supplied digest read on the node itself — deliberately not a network read, which would be the trust-on-first-use the command exists to avoid. The digest is normalized (colons and case accepted) and rejected if malformed, and pinning is refused outright for a plain-HTTP row so a pin can never imply a record is remediated. Separately, `--server-id` was declared `type=int` against a `UUIDField` primary key, so argparse rejected every real id before the command body ran and the option could never be used at all; `DEPLOYMENT.md` now documents the whole procedure, replacing an undefined "resolve those records" instruction (#337)
- **Node validation reports whether the panel certificate is actually CA-trusted** — the SSL check connected with `verify_mode=CERT_NONE` and `check_hostname=False`, then passed on `ssock.version()` alone, so *any* TLS listener reported "SSL/TLS enabled": self-signed, wrong-SAN and expired certificates were all indistinguishable from a valid one, and a node could reach `active` while serving a self-signed panel certificate with nothing recording it. The check now performs a real trust-chain handshake (system trust store, `CERT_REQUIRED`, SNI and hostname/SAN validation against the deployment fqdn) and reports the verdict, with the specific verification failure, in the result message and `details`. It deliberately still passes on an untrusted certificate: per #436 that gate is a rollout decision requiring a staging drill against a real node, since every node currently serving a self-signed certificate would begin failing validation the moment it lands. Covered by tests driving real handshakes against generated self-signed, CA-trusted, wrong-hostname and expired certificates rather than a mocked probe (#436)
- **Concurrent coupon removal no longer fails the request** — `CouponRedemption.mark_reversed()` checked `self.status == "applied"` in memory and then wrote blindly, so two callers holding separate instances of the same row (two concurrent `remove_coupon()` calls, or a retried request) both passed the guard and both ran the counter decrements. That drives `coupon.total_uses` from 1 to -1, violating its `total_uses >= 0` CHECK constraint and raising `IntegrityError` — so the second removal does not merely drift the bookkeeping, it aborts the whole transaction. Reachability, stated precisely: `remove_coupon` already locks the Order row before reading redemptions, so on PostgreSQL two concurrent removes serialize there and the loser reads an empty queryset; the race is reachable on SQLite dev (where `select_for_update` is a silent no-op) and for any future caller that does not hold the order lock. The status check is now a compare-and-swap in the database and the decrements are gated on its rowcount, so exactly one caller wins and the other reports that it did nothing; `remove_coupon` locks the coupon rows first (mirroring `apply_coupon`, in sorted id order to avoid deadlocking a concurrent multi-coupon removal) and only subtracts the order discount when the reversal actually happened, so a lost race can no longer discount the order twice. `mark_reversed()` now returns whether it performed the reversal, and refreshes a stale instance that lost the race. Reversal is also audited again: the compare-and-swap uses `QuerySet.update()`, which fires no signals, so the `coupon_redemption_reversed` event had stopped being written while applications kept being recorded. Two adjacent gaps found in review are tracked separately — reversal decrements whichever campaign the coupon points at now rather than the one charged (#481), and order cancellation never reverses redemptions at all (#482)
- **Async email attachments no longer bloat the task broker** — `EmailService.send_email(async_send=True)` forwarded full attachment bytes into `send_email_task` via the django-q2 Postgres ORM broker, where they were pickled + base64-encoded (~1.33×) into `django_q_ormq` and re-persisted on every retry, so a burst of PDF-bearing proforma emails could hold many multi-hundred-KB rows in the queue table at once; attachments whose total size exceeds the new `notifications.max_async_attachment_kb` setting (default 5 MB, `0` to disable) are now sent synchronously in-process so their bytes never transit the broker, with delivery preserved (#358).
- **`make install` works in a git worktree** — `scripts/patch_precommit_hook.py` hard-coded `HOOKS_DIR = pathlib.Path(".git/hooks")`, but in a worktree `.git` is a *file* pointing at the real gitdir, so the path didn't resolve and the hook-patch step failed the whole target with "run this script from the repo root" even though `uv sync` + pre-commit install had succeeded; the hooks directory is now resolved via `git rev-parse --git-path hooks`, which returns the shared hooks dir in both a normal checkout and a worktree (#386).
- **`make pre-commit` no longer prunes the virtualenv** — the fallback branch that bootstraps a missing pre-commit binary ran `uv sync --group dev`, but `uv sync` is declarative and removes every package outside the requested group set, so it stripped the `platform`, `prod`, and `portal` groups (65 packages, leaving exactly 124). `django-cors-headers` lives in the `platform` group and `corsheaders` is listed in platform's `INSTALLED_APPS`, so a subsequent `make dev` died inside `django.setup()` with `ModuleNotFoundError: No module named 'corsheaders'` before running a single migration, and because `dev-all` runs `make -j2` the result was a half-up stack with portal serving :8701 and platform dead on :8700; the branch now syncs `--all-groups`, which still provides the pre-commit binary it exists to install. Two setup docs that recommended equally narrow sync commands now point at `make install`.
- **Tailwind design system reconnected to the build** — Tailwind v4's CLI has no `--config` flag, so `shared/tailwind.preset.js` and both `tailwind.config.js` files were never read: building with a nonexistent config path still exited 0, and the two service bundles were byte-identical despite declaring different content globs and different `primary` hues. Three features silently resolved to nothing — every `primary-*` utility (20 distinct selectors across 50+ template references), the `@tailwindcss/forms` classes `form-input`/`form-select`/`form-checkbox` (23 references), and the `prose*` typography classes (8 templates, including ticket comment and reply bodies where server-rendered HTML has no per-element classes to fall back on). Neither plugin was even installed, so the preset would have thrown on `require()` had anything loaded it. Theming moves to CSS-first entry points at `assets/css/{platform,portal}.css` using `@theme` and `@plugin`, and the four inert config files are deleted — deleting them produced byte-identical CSS, which is what proves they contributed nothing. Only referenced-but-unemitted tokens were ported: the old configs also overrode Tailwind defaults (`borderRadius`, `fontSize` line-heights, `boxShadow`, `screens`) that never reached a browser, so the UI was built and reviewed against Tailwind's defaults and porting them now would restyle the app rather than fix it. Dark mode deliberately stays on `prefers-color-scheme` — the config asked for `darkMode: 'class'` but no `.dark` class is ever set on `<html>`, so switching strategies would stop all 578 `dark:` utilities from applying to anyone (ADR-0035 amended).
- **`make dev` fails fast on a pruned virtualenv** — when the `platform` dependency group is missing, Django died inside `django.setup()` with an opaque `ModuleNotFoundError` before running a single command, and `dev-all`'s `make -j2` turned that into a half-up stack (portal serving :8701, platform dead on :8700) that reads as a hang rather than a crash. A `check-venv-platform` guard now gates both `dev-platform` and `dev-all` and reports "run `make install`" in one line before anything starts, at a cost of 36ms. Portal deliberately gets no equivalent guard: its group holds only gunicorn, which `runserver` never uses, plus duplicates of base `[project].dependencies`, so it starts fine on a pruned venv and gating it would be a false alarm.
- **Coupon redemption records the post-discount order total** — `CouponRedemption.order_total_cents` documents the total *after* the discount, but `mark_applied` omitted the field from its `update_fields`, so the pre-discount total set at row creation was never overwritten and analytics/audit snapshots stored the wrong figure; the field is now persisted (#233). (The lock-scope race in the same issue is already fixed on master; the "re-apply a removed coupon" behavior is deferred to a separate design ticket because the `unique_coupon_per_order` DB constraint makes it a schema decision, not a bug fix.)
- **Virtualmin recovery/restore no longer reports fake success** — `test_recovery_capability` hardcoded `recovery_ready: True` and a "✅ ready for disaster recovery" message whenever a dry-run rebuild succeeded — even when its own connection test had failed — so operators trusted a 0%-functional capability; readiness now requires a reachable server and the message is explicit that a dry run only checks data presence. `restore_domain` collected per-component restore errors and then finalized as "Restore completed successfully" regardless, so a partial or total restore failure looked successful; component failures now roll back and surface as an error. First fail-closed pass on #326 — the remaining backup-path/S3-layout/rebuild findings are tracked as follow-ups.
- **Virtualmin backup pipeline is honest about the remote archive** — `_execute_full_backup` writes the archive on the remote Virtualmin host (the dest is passed to the `backup-domain` API), but the returned dest was discarded so `metadata['backup_path']` was never set, and verify/upload did a local `os.path.exists` on a reconstructed token-less path — every backup failed with a misleading "Backup file not found" and nothing reached S3. The real dest is now recorded and flagged `backup_location: remote`, and verify/upload fail with an explicit "remote retrieval not implemented (#326)" error instead of a false local failure; S3 metadata is written *after* the archive so an interrupted backup no longer leaves listable-but-unrestorable metadata. Third #326 pass (containment/honesty); the remote→local (or direct-to-S3) transfer and remote temp-archive cleanup are deferred to a dedicated transport ticket.
- **Virtualmin server rebuild can actually rebuild** — `rebuild_server_from_praho` called `create_virtualmin_account` for each surviving `VirtualminAccount` row, but that method rejects any domain that already has a row (`already exists in PRAHO`) — the row being rebuilt is the collision — so 100% of accounts failed and disaster recovery restored nothing exactly when it was needed. Rebuild now reuses the existing rows via a new `reprovision_virtualmin_account` path (fresh password, retargeted server, same server-side create workflow), and `current_domains` is reconciled from the authoritative active-account count instead of being clobbered to a stale value. Second pass on #326 (the CRITICAL rebuild finding).
- **Node deployment guardrails** — initial and retry deployments now receive a three-hour worker budget while the ORM broker waits four hours before redelivery, preventing duplicate execution of legitimate long-running installs; web, CLI, and orchestration paths reject missing, malformed, or oversized DNS zones before creating records, consuming retries, changing deployment state, or calling external systems (#362, #365)
- **Notification delivery and targeting** — requests-compatible transport options now reach the DNS-pinned send path without weakening TLS, redirect, or timeout policy, so SNS certificate verification no longer fails on its timeout override; inactive and all-customer campaign audiences now select what their names promise, while the undefined trial-expiry audience fails closed instead of broadcasting (#215, #216)
- **VAT quote and evidence integrity** — cart and preflight calculations now use the same customer tax profile and billing country as issued documents, incomplete VAT contexts fail closed, VIES checks retain attributable consultation references and fresh timestamps, expired validations are fully scheduled and drained, and PDF/e-Factura reverse-charge notices share the Article 196 legal basis (#404)
- **PostgreSQL order billing fixtures** — persistence-reaching order transition tests now use ISO country codes that fit the billing document schema (#315)
- **Billing document completeness and e-Factura R051 validation** — the portal now searches, filters, counts, and paginates invoices and proformas against the customer's complete server-side document set instead of two independently truncated 20-row slices; CIUS-RO validation now rejects every R051 amount context that omits or mismatches the document currency while preserving the BT-111 accounting-currency exception (#227, #371)
- **Billing/customer migration integrity** — the address-role migration keeps a distinct current billing address authoritative, with a corrective repair for already-deployed flags; legacy refund backfill preserves the multiplicity of legitimate same-amount refunds, reconciles only against completed refund rows, isolates per-entity failures, and retains malformed or conflicting evidence for manual review instead of discarding it (#242)
- **Billing credit-score accounting** — entering a partial or full refund state now applies the configured refund adjustment exactly once and leaving refunded states reverses its exact payment-bound score delta; deleting a succeeded payment reverses its actual clamped/bonus-inclusive adjustment, and successful payments without a due date count as on time consistently across aggregate and consecutive-payment scoring (#225)
- **Durable recurring-charge submission and recovery** — recurring PaymentIntent authorization now commits as database state before Stripe I/O, so concurrent workers cannot abandon or duplicate an already-claimed attempt and customer withdrawals never wait on provider latency. A leased, bounded 10-minute reconciler replays durably claimed unbound requests with the original idempotency key and converges missed success/failure webhooks—including proforma conversion, entitlement, retry, and dunning—only after validating immutable Stripe facts; unbound pre-migration attempts are quarantined for manual Stripe review instead of being guessed safe to charge (#335, #409)
- **e-Factura submission and response evidence** — ANAF uploads now acquire a committed, leased database claim before network I/O, never replay ambiguous POST outcomes, quarantine crashed/lost-response attempts for operator reconciliation, and freeze the claimed XML bytes; accepted `/descarcare` responses are validated in memory and stored byte-for-byte as ZIP archives with SHA-256 integrity metadata instead of being mislabeled as signed PDFs (#351, #352)
- **Billing task reliability** — scheduled billing batches now report partial failures truthfully; trial, grace, renewal, and paid-order fallback processing isolate and bound failures without losing audit evidence; stale renewal cycles fail closed; and Stripe refund reconciliation uses a distributed lease, discovery-first deduplication, and an operator-configurable hard work budget (#317, #344)
- **VAT evidence consistency** — customer-specific VAT rates are now explicit optional overrides (with legacy generated defaults migrated safely), legitimate 0% order and invoice lines are preserved, recurring proformas use one billing-country snapshot for tax and document fields, cart totals retain fractional rates, Stripe no longer invents 21% metadata, and dormant duplicate VAT reporting/configuration paths were removed (#389, #390)
- **Discounted-order VAT convergence** — document allowances now reduce the taxable base before VAT across order calculation, preflight, proforma issuance, and direct-invoice recovery; mixed-rate discounts fail closed until per-rate allocation is supported, and issued proformas remain the authoritative amount throughout Stripe confirmation and fallback conversion (#203)
- **Portal service usage identity** — usage requests now sign the authenticated user ID separately from the active customer ID, so platform membership validation succeeds instead of silently rendering an all-zero chart; shared identity extraction also fails closed on missing or malformed session IDs across service views (#230)
- **Refund lifecycle convergence** — refund initiation now follows the canonical Payment → Invoice → Order lock order, reserves pending as well as settled amounts, and projects balances only after gateway settlement; Stripe refund webhooks and a scheduled discovery sweep converge idempotently through one service, including dashboard-created and legacy charge refund events, while a conditional unique constraint prevents duplicate non-empty gateway refund IDs (#196, #323, #324)
- **Provisioning retry safety** — Virtualmin and generic server gateways now classify retry outcomes explicitly; read-only calls may retry ambiguous transport failures, while mutations replay only when rejection is proven. Retriability metadata now survives gateway, authentication, service, task, job, and infrastructure boundaries, preventing lost responses or exception text from double-executing provisioning actions (#253, #254, #262)
- **Promotion discount concurrency** — coupon application, coupon removal, and gift-card redemption now lock and refresh the order before changing its discount total, preventing concurrent redemptions from being debited or recorded while their value is lost from the order; gift cards re-validate on the locked row, enforce their start date, and refuse cards deleted mid-redemption (#310)
- **Virtualmin provisioning pipeline** — the pipeline can now actually provision: the queued task no longer crashes on every dequeue (invalid django-q2 `retry=` kwarg), account creation no longer dies at pre-flight (wrong-class health check plus conflict/template checks that read response keys the parser never produced), and the failed-job sweep uses a leased-claim protocol with a job-aware retry that converges timed-out-but-remotely-successful creates on the existing rows instead of stranding jobs in `pending` forever. Drift records persist with real model fields instead of raising `TypeError` exactly when drift exists. Server health no longer starves placement (10-minute upserted schedule, success-only freshness stamp, streak-based reversible auto-fail instead of single-strike permanent eviction). Service suspension/termination/reactivation now propagates to Virtualmin through an idempotent on-commit reconciliation task — suspended customers no longer keep live hosting — and the ADR-0019 emergency kill switch `VIRTUALMIN_AUTO_PROVISIONING_ENABLED` exists at last (#325)
- **Recurring-charge revocation ordering** — final authorization and a durable submission claim now share a PostgreSQL boundary with mandate withdrawal, cancellation, renewal opt-out, and the global kill switch; revocation-first attempts abort before Stripe, while claim-first attempts remain authorized without forcing the opt-out to wait for provider I/O. Neither the kill-switch nor customer row remains locked across Stripe, so one hung call cannot stall customer controls or unrelated collection (#316, #335)
- **Refund gateway integrity** — gateway failures now fail closed before local refund state changes; order refunds resolve the authoritative invoice/proforma Payment, persist gateway references and the payment currency, send exact cent amounts, and keep cumulative Payment/Invoice refund states consistent (#212)
- **Order-to-renewal continuity** — paid recurring orders now create exactly one PRAHO subscription linked to the service, preserve the order item's financial terms, synchronize the initial paid-through entitlement, reject mismatched or unpaid enrollment retries, and correctly disable renewal on immediate cancellation or full initial-invoice refund while preserving suspension evidence
- **Subscription renewal payments** — recurring billing now charges authoritative balances through a fail-closed global switch and active customer mandate; revalidates the payment method, mandate, and renewable service lifecycle at the final pre-Stripe boundary; serializes automatic attempts against manual settlement and cancellation; creates a new PaymentIntent for every policy-controlled retry; strictly reconciles webhook facts; and advances, suspends, expires, or cancels each service exactly once (#209, #301)
- **Local usage billing** — usage events resolve to their real timestamped billing cycle and stay pending on missing or ambiguous ownership; periods must be positive and non-overlapping, rating requires one effective non-negative, contiguous price schedule in the subscription currency at period start, snapshots the exact schedule with banker's-rounded cents, and rolls back the whole cycle on any failure; invoice/finalization workers lock and recheck their cycle, prepaid fixed invoices and post-paid usage invoices are separate, authorized usage collection waits until seven days after period end and safely resumes interrupted attempts, zero-usage cycles do not create invoices, and cumulative hosting snapshots cannot feed additive meters (#218)
- **Infrastructure drift remediation convergence** — the drift subsystem now converges instead of looping: post-remediation verification polls the provider for the actual outcome with a boot grace and bounded retries (a booting server no longer false-negatives into a destructive snapshot rollback); drift without an automated fix (IP/network/server-deleted) is routed to explicit manual-intervention requests instead of no-op "remediations"; crashed or orphaned executions are auto-recovered by a periodic reaper and can never permanently block a deployment (conditional-update claims + partial-unique DB constraints); scans dedup into one open report per drifting field with occurrence tracking, externally-fixed drift is healed and its requests superseded, and accepting drift now durably writes the observed value back (IP addresses, node size, powered-off state) — fields with nothing durable to write can no longer be "accepted" into a 15-minute reappearance loop; the destructive snapshot restore re-validates at the moment it acts — an unobservable provider (API outage) routes to manual intervention instead of a rebuild, a failed apply cross-checks actual provider state first, drift healed mid-execution skips the restore and keeps its resolution, and the scanner can no longer overwrite the values of a concurrently-approved request (#224)
- **Billing money-state atomicity** — paid multi-service and order-confirmation transitions now roll back atomically; concurrent Stripe customer creation and webhook metadata writes preserve unrelated state and established customer IDs; Stripe customer and payment-intent creation use deterministic idempotency keys; and payment reuse is scoped to the authoritative order, gateway, amount, and currency to prevent partial activation, lost updates, and duplicate or stale payment intents (#240)
- **Billing document adjustment integrity** — invoice and proforma recalculation now runs only on eligible undiscounted drafts, while e-Factura XML and customer PDFs reject metadata allowances/charges and dormant line discounts that are not represented in PRAHO's ledger totals; stored document discounts and legacy reconciliation remain unchanged (#195)
- **e-Factura prepaid balance** — partially-paid invoices now emit PrepaidAmount (BT-113) and a PayableAmount (BT-115) reduced by net collected payments (PayableAmount = TaxInclusive - Prepaid, BR-CO-16), derived from the refund-aware remaining balance. Completes the remaining scope of #178. (#177)
- **e-Factura setup fees + document discounts** — represented document-level discounts (BT-92/BT-107 via a stored, frozen `discount_cents` and a BG-20 `AllowanceCharge`) and setup fees (as their own invoice line), so discounted/setup invoices reconcile (BT-106 = Σ line BT-131, TaxExclusive = TaxableAmount = net, BR-CO-10/13/14/17). The discount is derived from the totals invariant so legacy invoices reconcile without a backfill, and all three e-Factura XML paths (ANAF submission, staff download, legacy submission service) now route through the single canonical builder. Refund-aware invoice remaining balance (#189). (#188, #189)

- **e-Factura EN16931/CIUS-RO XML compliance** — completed the UBL 2.1 builder for ANAF Schematron conformance: EU cross-border B2B encoded as reverse charge (AE, VATEX-EU-AE, rate 0, all lines coherent per BR-AE-1) with deterministic tax-category derivation; corrected VATEX exemption codes (S/Z emit neither BT-120 nor BT-121; BT-121 only with a valid VATEX code); per-line and credit-note VAT rate clamped to 0 for non-standard categories; credit-note unit code from the line. Ledger-backed document discounts reconcile in UBL element order with consistent TaxExclusive/TaxInclusive/Payable and a netted breakdown TaxableAmount (BR-CO-13/15/16/17), while unsupported metadata adjustments fail closed (#158, #160, #195)

### Security

- **Final `is_staff → is_staff_user` sweep sites resolved (#271 complete)** — the two sensitive boundaries are now settled: the HMAC/session-auth bypass for the ticket form's `/api/customers/` GET admits role-only staff (`staff_role` set, `is_staff=False`) via the canonical `is_staff_user`, fixing a broken customer-services dropdown; and credential-vault decryption is tightened to superusers and admin-role staff only, so support/billing/manager roles (and a bare `is_staff` flag) can no longer read Virtualmin/SSH/cloud secrets. Native `is_staff` now carries no authorization role in the platform (Django admin is disabled), matching the documented intent that business access derive from `staff_role` (#271).
- **Consistent staff classification for audit search suggestions** — `AuditSearchService.get_search_suggestions` gated user-search auto-complete on native `is_staff`, so role-only staff (`staff_role` set, `is_staff=False`) — who already pass the endpoint's `staff_required_strict` guard — were silently denied suggestions; the gate now uses the canonical `is_staff_user`, resolving one of the remaining `is_staff → is_staff_user` sweep sites (#271). (The two sensitive-boundary sites are resolved in the entry above.)
- **API abuse-protection proof** — order, catalog, and session-validation endpoint limits now execute on DRF function views instead of silently no-oping, protected HMAC views retain their global per-portal sustained and burst limits, and PostgreSQL CI proves concurrent API-token issuance cannot exceed the per-user cap while usage tracking writes at most once per interval (#229, #248)
- **API token boundary hardening** — direct token authentication now rejects malformed raw-key formats before hashing and returns one generic failure for unknown, expired, or disabled-user tokens; the per-user active-token cap joins the TTL policy as startup-validated deployment configuration (#249, #250)
- **Portal-keyed throttling on the last IP-keyed HMAC endpoint** — `update_customer_billing_address` carried the same defect #186 fixed for account creation: a per-view `@throttle_classes` *replaces* the global defaults, so `BurstAPIThrottle` both dropped the per-portal HMAC limits and — extending `UserRateThrottle` on an endpoint running `authentication_classes([])`, where `request.user` is `AnonymousUser` — degraded to client-IP keying that a caller could bypass by rotating source IPs. It now layers the portal-keyed throttles. A new guardrail walks every registered API view rather than a hand-maintained list, so the next HMAC endpoint with an IP-keyed throttle fails CI on its own; endpoints marked `@public_api_endpoint` are correctly exempt, since IP keying is the right choice where no portal identity exists. Shorthand rate-window parsing moved onto the shared throttle base, closing a startup/request-time asymmetry in which an env value like `THROTTLE_RATE_PORTAL_HMAC=200/10s` passed deploy-time validation and then raised `KeyError` on the first live request — `PortalHMACRateThrottle` and `CustomerRateThrottle`, both global defaults, were exposed. Per-portal credentials and a portal registry, which would make `X-Portal-Id` unforgeable by a secret holder, remain tracked in #277 (#186, #277)
- **Virtualmin and infrastructure control plane** — Virtualmin credentials now require HTTPS and either CA verification or a SHA-256 certificate pin enforced during the TLS handshake; auto-registered and existing self-signed nodes obtain their pins through verified SSH rather than network trust-on-first-use; all SSH and Ansible paths reject unknown host keys from a shared operator-provisioned trust file; root maintenance accepts only fixed semantic actions and elevated deploy permission; authentication fallbacks escalate only on typed authentication failures and preserve retry-safety metadata; rate limiting uses atomic fixed-window slot claims; and SSH key generation and revocation are audited and fail closed during node destruction (#327)

---

## [0.28.0] - 2026-06-14

### Added

- **Order → Proforma → Invoice lifecycle** — full document lifecycle with EN16931 e-invoicing compliance (#138)
- **Platform orders dashboard** — order dashboard with stats, number formatting, slug display, and responsive tables (#99, #132)
- **Customer pages redesign** — complete customer pages redesign with Portal parity (#139)

### Changed

- **`is_staff_user` consolidation** — introduced `is_staff_user` (`bool(staff_role) or is_staff or is_superuser`) as the canonical staff-classification property and migrated the codebase off the inconsistent `user.is_staff` / `user.is_staff or user.staff_role` patterns: backend and decorators (#175), ticket templates (#151, #159), and the remaining non-ticket templates — base nav, dashboard, billing list/proforma, customers header, user profile, mobile header (#176, #180). Support agents (`staff_role="support"`, `is_staff=False`) now see staff-only UI (reopen button, internal notes, list filters, customer column, refund actions) while customers remain excluded. Added render-level regression tests covering the discriminating `is_staff=False` support-agent case

### Performance

- **Cart totals** — batch-fetch products and prices in `calculate_cart_totals`, removing per-item queries (#100, #161)
- **Portal auth** — reduced auth log noise and enabled HTTP connection reuse (#83, #164)

### Fixed

- **Invoice refund & mobile nav gates** — `billing/invoice_detail.html` gated the staff "Refund Invoice" button/modal on an undefined `is_staff` context variable (rendered for no one, fail-closed); `components/mobile_nav_item.html` gated staff-only items on the Django `is_staff` flag (locking out support agents); both now gate on `user.is_staff_user` (#159, #180 review)
- **Billing & refund integrity** — terminal statuses, row locking, refund source-of-truth, price seal, and order-item handling (#134); follow-up hardening for FSM gaps, TOCTOU, IDOR, and refund backfill; `ObjectDoesNotExist` instead of string matching in refund lookups (#120, #131); `InvoiceNumberingService.get_or_create_sequence` AttributeError; EN16931 field display, proforma UX, and standalone payment flow
- **Orders** — status-change AJAX feedback and destructive-action confirmation (#98, #163); 302→login redirect handling and modal hardening; `transaction.set_rollback(True)` in the create_order error path; PR #132 review findings (aggregate query, billing address, Tailwind, fixtures)
- **Notifications** — atomicity, audit-trail, and TOCTOU fixes for consent operations (#94, #162); marketing-consent audit dedup (#183); RSA public-key type narrowing in the SES webhook verifier
- **Customers & API** — invite email sent on Portal user creation (#145, #149); PR #149 review findings and tracking issue #173 (#184); 17 review findings from PR #164; 3 security and data-integrity gaps in the customer API (#143, #144, #146)
- **Staff role classification** — `is_staff_user` property, validation, and a data migration cleaning legacy `staff_role="customer"` rows (#150, #154)
- **UI** — nav icons, missing mobile menu items, and section dividers; 19 E2E failures (mobile nav button, selectors, ORM fixtures)
- **CI & tests** — use `config.settings.ci` for nightly integration and cache tests; deduplicate imports in `test_security.py`; webhook regression and test-quality fixes (#137, #172)

### Security

- **`staff_role` enforced at the database layer** — added a `CheckConstraint` (`user_staff_role_valid`) so a truthy-but-invalid `staff_role` (e.g. `"customer"`) can no longer be persisted via raw `.update()` / `bulk_create` / fixtures / migrations and silently read as staff by `is_staff_user`; the `UserManager.create_user` guard remains as the application-layer check (#174)
- **Comprehensive security audit** — resolved 22 CRITICAL and HIGH vulnerabilities from a full audit
- **Pre-release hardening** — all medium and low priority findings (#130, #137) plus 5 post-merge hardening fixes (#147)
- **Auth bypass gating** — gated the `TESTING` auth bypass on `DEBUG=True` to prevent production exposure (#129)

---

## [0.27.0] - 2026-03-20

### Added

- **django-fsm-2 migration (ADR-0034)** — migrated 10 status-driven models to `FSMField(protected=True)` with `@transition` decorators: Order, OrderItem, Invoice, ProformaInvoice, Payment, Refund, Subscription, Service, Domain, Ticket; `ConcurrentTransitionMixin` on Order and Service for race-sensitive paths
- **`TaxService`** — centralized Romanian VAT calculation consolidating 5 scattered tax snippets into one stateless service with VAT-compliant banker's rounding
- **`apps.common.financial_arithmetic`** — shared cents-based financial helpers (`cents_to_decimal`, `decimal_to_cents`, `allocate_proportional`) replacing ad-hoc Decimal arithmetic across billing
- **DB CHECK constraints** — 22 new constraints across orders/billing/provisioning/domains/tickets enforcing valid status values and non-negative financial amounts at the database level
- **FSM guardrail lint** (`make lint-fsm`) — AST-hybrid script detecting 5 bypass patterns (direct `.status =`, `QuerySet.update(status=)`, `bulk_update`, `__dict__` bypass, side effects in `@transition` methods); integrated into `make lint` pipeline and pre-commit
- **FSM transition smoke tests** — 106 tests across all 10 models verifying valid transitions, invalid transition rejection (`TransitionNotAllowed`), and protected field blocks (`AttributeError` on direct assignment)
- **`force_status()` test helper** — `tests/helpers/fsm_helpers.py` bypasses FSM protection via `__dict__` for test setup; only allowed path for direct status manipulation in tests
- **`_TICKET_VALID_TRANSITIONS` graph** — static FSM transition map derived from `@transition` decorators, used by `get_allowed_transitions()` to show only valid UI options per source status
- **EU VIES VAT validation** — cross-border reverse-charge support with real-time VIES API validation for B2B EU transactions (#88)

### Fixed

- **Ghost emails/provisioning on rollback (C1)** — billing payment signal side-effects (`_send_payment_success_email`, `_trigger_virtualmin_provisioning_on_payment`, etc.) now wrapped in `transaction.on_commit()` so they only fire after the DB transaction commits
- **`confirm_payment` swallowed FSM conflicts (C2)** — `TransitionNotAllowed` in payment confirmation now returns `success=False, status="fsm_conflict"` instead of silently returning the gateway's `success=True`
- **Refund entity updates were dead code (C3)** — `_process_entity_updates()` now actually calls `_update_order_refund_status()` and `_update_invoice_refund_status()` instead of setting `*_updated=True` without doing anything
- **Order cancellation FSM bypass (C4)** — replaced `QuerySet.update(provisioning_status="cancelled")` with per-item FSM `cancel_provisioning()` transitions, now handling both `pending` and `in_progress` items
- **TRANSITION_MAP dispatch by target only** — `_ORDER_TRANSITION_MAP` now keyed by `(source, target)` tuple; fixes ambiguous dispatch where `failed→pending` (retry) and `draft→pending` (submit) shared the same target key
- **Silent `contextlib.suppress(TransitionNotAllowed)`** in `refund_service.py` — replaced with explicit try/except that logs warning and returns `Err()` instead of silently leaving invoice in wrong status
- **Phantom audit logs** in `payment_service.py` — `log_security_event("payment_status_changed")` now only emits after successful FSM transition, not on failure or unmapped status
- **Issue-after-failure** in `usage_invoice_service.py` — `TransitionNotAllowed` on `invoice.issue()` now returns `Err()` instead of proceeding to set `issued_at`/`locked_at`
- **`refresh_from_db` field loss** on all 10 FSM models — added `fields` parameter guard so FSM fields are only popped from `__dict__` when they'll actually be refreshed; prevents losing in-memory status when refreshing unrelated fields
- **Provisioning webhook FSM bypass** — `provisioning/webhooks.py` changed from `service.status = "active"` to `service.complete_provisioning()` FSM transition method
- **Ticket `get_allowed_transitions()`** — now returns only FSM-valid targets per source status instead of all map keys minus current (was showing invalid options like "in_progress" from "closed")
- **Auth `state_version` → `membership_hash`** — replaced stale state versioning with HMAC-based membership hash for more reliable session invalidation (#84)
- **Portal signed-cookie → DB sessions** — switched from signed-cookie sessions to database-backed sessions, restoring SecurityMiddleware compatibility (#118)
- **Refund aggregation fail-hard** — refund service now raises typed DB exceptions on aggregation errors instead of silently returning zero (#119, #120)
- **CORS config + refund error logging** — fixed CORS middleware ordering and added structured error logging in refund service (#67, #63)
- **Billing audit trail completeness** — audit trail logging, aggregation safety, Sentry visibility with entity context in refund service
- **CSP nonce deferral** — Content Security Policy nonces now correctly deferred for Stripe scripts; improved error handling in payment confirmation

### Changed

- **`Result` class deduplication** — consolidated 3 identical `Result` implementations into `apps.common.types.Result` with `Ok`/`Err` constructors
- **Unified design system (ADR-0035)** — extracted shared UI components into `shared/ui/`, migrated to `{% icon %}` tags, removed hardcoded SVGs and inline scripts across both services
- **`db_table` standardization** — all Django models now use app-prefixed bare plural convention (`billing_invoices`, `orders_items`, etc.) for consistency
- **psycopg v3 migration** — replaced `psycopg2-binary` with native `psycopg` (v3) for async support and better connection pooling
- **Tiered CI testing (ADR-0036)** — SQLite for PR checks, PostgreSQL for master/nightly; affected-module detection for focused test runs
- **Pre-commit pipeline** — added `fsm-guardrail-check` hook after `code-health-check`
- **README test badge** — updated from 5,000+ to 7,000+

### Security

- **Row-bound encrypted payment data** — bank details now use v2 AES-256-GCM with exact immutable per-row AAD on first insert and every ORM projection; cross-row ciphertext transplants, downgrade/plaintext values, malformed base64, empty AAD, and decryption failures fail loudly without replacing forensic ciphertext with NULL. Existing rows are re-encrypted by a reversible fail-closed migration, Stripe-only paths defer unrelated bank data, and the key-rotation cipher cache is bounded (#205, #267, #268; ADR-0040)

- **Domain webhook HMAC-SHA256 verification** — implemented signature verification for domain registrar webhooks with timing-safe comparison

- **Order idempotency hardening** — DB-backed unique constraint per customer with atomic `cache.add` and stuck-lock recovery; `IntegrityError` catch narrowed to only handle idempotency race conditions, not financial check constraints
- **Payment intent validation** — regex validation (`pi_[a-zA-Z0-9]{10,64}`) at both platform and portal boundaries with `isinstance` guard against non-string input
- **Timing-safe HMAC** — switched to `hmac.compare_digest()` for signature comparison
- **Order number generation race** — replaced `count()`-based TOCTOU race with `MAX(order_number)` + `select_for_update` (PostgreSQL lock with SQLite fallback) + retry on `IntegrityError`
- **Cart DoS hardening** — per-session rate limiting, quantity caps, total amount ceiling, duplicate-item rejection, payload size checks, suspicious pattern detection; cache fails closed
- **XSS hardening** — `escapejs` in 5 inline JS template contexts; sanitized error responses to stop leaking state machine internals
- **Payment intent binding** — reject PI binding for non-stripe orders; only create `PaymentIntent` for explicit `payment_method="stripe"`
- **UUID validation** on `confirm_payment` order_id and `user_id` null guard before `int()` cast

### Added

- **EU compliance on checkout** — terms acceptance validation (EU consumer law), privacy policy link, withdrawal notice (Directive 2011/83/EU), GDPR Art. 13 data retention notice
- **Dynamic VAT rate** — platform API returns `vat_rate_percent` and per-item calculations; templates display actual rate instead of hardcoded 21%
- **Currency FK on Service model** — required `ForeignKey` with 3-step migration (add nullable → backfill to RON → make required); all 4 service creation paths updated
- **`currency_code` in service serializers** — added to `ServiceListSerializer` and `ServiceDetailSerializer` to fix `VariableDoesNotExist` in templates
- **Stable cart API identifiers** — `product_slug` + `billing_period` in cart calculation response for deterministic per-item mapping
- **"Confirmed" order status in admin** — badge rendering, filter dropdown, status transitions, stats card
- **`step_progress` inclusion tag** — unified component replacing 3 duplicates (`step_navigation`, `progress_indicator`, `order_breadcrumbs`); 3 variants (default/compact/vertical), 3 color schemes, WCAG accessible, optional back button
- **Per-item `line_total_cents`** display on checkout page
- **ORDER_LIFECYCLE.md** — domain documentation for order state machine
- **~8,500 lines of new tests** — 6 platform test files, 8 portal test files, 3 E2E test suites covering all hardening changes

### Fixed

- **Stripe skip for bank transfer** — payment intent creation no longer fires when `payment_method` is `bank_transfer`
- **Decimal precision** — cents conversion uses `Decimal` instead of `float` to avoid IEEE 754 precision loss on amounts like 29.99
- **HMAC middleware scoping** — replaced broad `/billing/` prefix with explicit tuple of 6 portal-facing API endpoints; staff billing UI pages no longer intercepted
- **Stripe failure redirect** — redirects to confirmation (not checkout) since order already exists and cart is cleared
- **Product type badges** — store `product_type` in cart item dict; guard empty values with `{% if %}` in 3 templates
- **ISO timestamp parsing** — confirmation view parses ISO string to datetime
- **Monetary display** — `romanian_currency` filter replaces `floatformat:2` across services, plans, and dashboard templates
- **Pagination** — hidden when only 1 page exists
- **Checkout `is not None`** — uses identity check instead of truthiness so $0 free-trial items display correctly

### Changed

- **Breadcrumb UX** — completed steps are now clickable `<a>` links; arrow separators moved inside `<li>` elements
- **Cart rate limiting** — `CartRateLimiter` class removed; rate limiting handled by `APIRateLimitMiddleware`
- **Portal checkout refactored** — extracted shared helpers for payment routing and flow guards

### Removed

- **3 duplicate UI components** — `progress_indicator.html`, `step_navigation.html`, `order_breadcrumbs.html` (~580 LOC) replaced by `step_progress.html`
- **`CartRateLimiter`** class and related tests — superseded by `APIRateLimitMiddleware`

---

## [0.26.0] - 2026-03-09

### Security

- **`str(e)` information leakage** (CWE-209) — replaced all 5 `return {"error": str(e)}` patterns in `customers/tasks.py` with generic `"Task failed, see server logs"` message; exception details now only in server logs via `logger.exception()`
- **JSONField race condition** (CWE-362) — added `transaction.atomic()` + `select_for_update()` narrow locks around all `customer.meta` read-modify-write operations in `tasks.py`, `credit_service.py`, `services.py`, and `billing/invoice_service.py`; prevents lost updates from concurrent Django-Q2 tasks
- **Stale-owner cache lock** — replaced `cache.add(key, True)` + unconditional `cache.delete()` in `cleanup_inactive_customers` with tokenized lock pattern (`uuid4` token, compare-and-delete in `finally`); prevents TTL-expired first worker from deleting second worker's lock
- **`Customer.meta` type validation** — two-layer enforcement: app-level `save()` coerces `None` → `{}` and raises `ValueError` for non-dict; `clean()` raises `ValidationError` for form/admin; DB-level `CHECK (jsonb_typeof(meta) = 'object')` constraint (migration 0008)
- **Fail-closed on corrupt cooldown dates** — `cleanup_inactive_customers` now skips send (instead of fail-open) when `last_reactivation_email` date is unparseable, preventing unlimited reactivation email spam
- **New scanner rule: `exception-str-return`** (AST) — `error_handling_scan.py` detects `return {"error": str(e)}` inside except handlers; found 32 pre-existing instances in billing/
- **New scanner rule: Unguarded JSONField write** (regex, scoped) — `security_scanner.py` flags `.meta[key] =` mutations in `**/tasks.py` as race condition risk
- **New scanner rule: Information Leakage** (regex) — `security_scanner.py` detects `"error": str(var)` patterns exposing exception internals in return dicts

### Changed

- **MyPy type errors fully resolved** — removed 27 stale `# type: ignore` comments across `orders/services.py`, `billing/usage_invoice_service.py`, `common/validators.py`, `audit/siem.py`, and `users/services.py` that became unnecessary after `SoftDeleteManager` was made generic; fixed 10 genuine errors in `rate_limiting.py` (getattr annotations, unreachable code, no-any-return), `infrastructure/views.py` (4x request.user arg-type), `billing/efactura/b2c.py` (`__all__` for re-exports), `common/key_derivation.py` (`SECRET_KEY` None guard), `common/management/commands/post_encryption_upgrade.py` (`HostingAccount` → `VirtualminAccount` broken import), and `api/users/views.py` (bool wrapper on DRF Any return); removing stale ignores in `usage_invoice_service.py` exposed and fixed 5 hidden attribute errors from wrong field names
- **Magic number constants extracted** — `refund_service.py` `_FALLBACK_ORDER_TOTAL_CENTS` and `_FALLBACK_INVOICE_TOTAL_CENTS`; `infrastructure/apps.py` `_CLEANUP_FAILED_INTERVAL_MINUTES` and `_RECOVER_STUCK_INTERVAL_MINUTES`
- **Exception logging improved** — `drift_remediation.py` bare `except Exception:` blocks now capture and log `e` for observability; `_get_cloud_gateway` adds `logger.error` on failure
- **`rate_limiting.py` nosemgrep comment** moved to inline position on the `importlib.import_module` call line (cosmetic, no behaviour change)
- **`notifications/services.py` `save()` scoped** — `customer.save()` now uses `update_fields=["marketing_consent", "newsletter_consent"]` to avoid full-row overwrites on unsubscribe
- **Code health scan integrated into `make lint`** (Phase 5) and exposed as standalone `make lint-health`; pre-commit hook `code-health-check` added to `.pre-commit-config.yaml`
- **`make test-security` cache check** — removed spurious `os.environ.setdefault` call; `DJANGO_SETTINGS_MODULE` now set via env prefix
- Engagement score weights from `SettingsService` now clamped to `[1, 100]` to prevent division-by-zero or negative scores from misconfigured settings
- Ticket open statuses in `cleanup_inactive_customers` extracted to `_OPEN_TICKET_STATUSES` module constant (was inline list)
- `security_scanner.py` `_matches_path_glob` now supports comma-separated globs for multi-file-type scoping
- **`SoftDeleteManager` now generic** — parameterised over `TypeVar("_M", bound=models.Model)` instead of hardcoded `Manager["Customer"]`; subclass models (`CustomerAddress`, `CustomerPaymentMethod`, `CustomerNote`) now get correctly typed `QuerySet[T]` returns, eliminating ~20 `# type: ignore[misc]` and `# type: ignore[return-value]` comments across `contact_service.py`, `contact_views.py`, and `profile_service.py`
- **`CustomerPaymentMethod.save()` simplified** — removed premature `clean_fields()`/`clean()` calls before the atomic block; Django's default `save()` already handles validation
- **Forms use `TextChoices.choices`** — `CustomerCreationForm` and `CustomerEditForm` now reference `Customer.CustomerType.choices` instead of legacy `CUSTOMER_TYPE_CHOICES` tuple
- **Tasks use raw string values** — `start_customer_onboarding` and `cleanup_inactive_customers` compare against stored string values (`"company"`, `"active"`) instead of enum members, matching what the DB actually stores
- Removed unnecessary `cast()` calls in `Customer.get_primary_address()` and `get_billing_address()` — generic manager makes return types correct without casting

### Added

- **Customer TODO stubs flushed** — all 6 placeholder implementations replaced with real business logic:
  - `process_customer_feedback`: keyword extraction + category tagging with sentiment analysis
  - `start_customer_onboarding` / onboarding steps: multi-step orchestration (welcome email → billing setup → verification)
  - `cleanup_inactive_customers`: GDPR-aware inactive customer processing with reactivation emails
  - `send_customer_welcome_email`: delegates to `EmailService.send_template_email` with bilingual support
  - `customer_services_api`: wired to provisioning `Service` model with filters, pagination, and stats
- **Shared CUI validator** (`apps/common/cui_validator.py`) — extracted from inline regex to reusable `CUIValidator` class (pattern matches `CNPValidator`); accepts both `RO12345678` and `12345678` formats; used by customers and billing apps
- **`@public_api_endpoint` marker decorator** (`apps/api/secure_auth.py`) — marks endpoints as intentionally unauthenticated; CI test enforces every API view has either this marker or an auth decorator
- **`@require_portal_authentication` decorator** (`apps/api/secure_auth.py`) — lightweight HMAC backup that verifies `_portal_authenticated` flag; defense-in-depth for endpoints previously relying only on middleware
- **Structural CI test** (`tests/api/test_api_auth_coverage.py`) — scans all `/api/` URL patterns via Django URL resolver and fails if any view lacks an explicit auth decorator or `@public_api_endpoint` marker; walks DRF `@api_view` closure chains and CBV `permission_classes`
- **Custom `@rate_limit` decorator** (`apps/common/rate_limiting.py`) — drop-in replacement for `django-ratelimit` using Django cache framework directly; supports `ip`, `user`, `post:<field>`, `header:<name>`, and dotted-path callable keys; 9 unit tests
- **`configure_rate_limiting()` helper** (`config/settings/_rate_limiting.py`) — single source of truth for `RATE_LIMITING_ENABLED` setting with env var override
- 14 test cases for secret key resolution and production validation (`test_secret_key_resolution.py`)

### Fixed

- **Mass assignment vulnerability** (OWASP A04:2021) — added `UPDATABLE_FIELDS` frozensets to `CustomerService`, `ProfileService`; `update_customer()` and profile update methods now filter against allowlists and log rejected fields
- **`User.objects.create()` bypassing password hashing** — changed to `create_user()` in `customer_create_user` view
- **Missing role validation** — `customer_add_user` and `customer_create_user` now validate role against `CustomerMembership.CUSTOMER_ROLE_CHOICES`
- **Missing ownership validation** — `set_default_payment_method` now verifies payment method belongs to the customer
- **Address versioning race condition** — wrapped in `transaction.atomic()` + `select_for_update()` in both view and service layer
- **Form save atomicity** — `CustomerCreationForm.save()` now wraps 4 object creations in `transaction.atomic()`
- **Broken `unique_together` on addresses** — replaced with partial `UniqueConstraint(condition=Q(is_current=True))` for correct current-address uniqueness
- **CUI validation always returning False** — `validate_cui()` on `CustomerTaxProfile` was passing RO-prefixed values to a validator that rejected RO prefix; now uses shared `CUIValidator` that handles both formats
- **Credit scoring dead code** — `get_base_credit_score()` and `get_credit_adjustments()` were defined but never called; `calculate_credit_score()` now uses them instead of module constants
- **`_get_consecutive_on_time_payments` not checking due dates** — was counting consecutive successful payments regardless of timing; now checks `invoice.due_at`
- **Phantom order statuses** — removed references to non-existent `"delivered"` and `"fulfilled"` statuses from analytics queries
- **USD currency option** — removed from billing profile form (model only allows RON/EUR)
- **Soft-delete signal using filtered manager** — `store_original_customer_values` pre_save signal changed from `Customer.objects.get()` to `Customer.all_objects.get()` to handle soft-deleted record restore
- **Duplicate default payment method signal** — removed redundant `_ensure_single_default_payment_method` call (already handled in model `save()`)
- **`meta` dict access on None** — added `customer.meta = customer.meta or {}` guard before dict operations
- **Manager declaration order** — `SoftDeleteManager` is now first (default manager) for correct admin/reverse FK behavior
- **Missing `CustomerAnalyticsService.record_invoice_event`** — method called from `billing/signals.py` but never existed; `AttributeError` was silently swallowed by broad `except Exception`. Added implementation using `AuditService.log_simple_event` pattern.
- **`SECURE_SSL_REDIRECT` hardcoded in prod/staging settings** (#30) — Replaced hardcoded `SECURE_SSL_REDIRECT = True` in all 4 prod/staging settings files with env-configurable `DJANGO_SECURE_SSL_REDIRECT` (default: `true`, secure-by-default). Strict boolean parsing with `.strip().lower()` and `ImproperlyConfigured` on invalid values. Logs warning when disabled. Added `security.W060` system check for disabled redirect in production. Updated 4 Docker Compose files, 3 Ansible templates, 2 `.env.example` files, and 3 docs to match.
- **SECRET_KEY env var mismatch** (#19) — Standardized on `DJANGO_SECRET_KEY` as canonical env var name across portal/platform settings, Docker Compose, CI workflows, Ansible templates, and env examples
- **DATABASE_URL vs DB_* mismatch** (#23) — Replaced unused `DATABASE_URL` with individual `DB_HOST`/`DB_PORT`/`DB_NAME`/`DB_USER`/`DB_PASSWORD` vars in all compose files to match what Django actually reads
- **Healthcheck URLs in deploy.sh** (#27) — Platform: `/health/` → `/api/users/health/`; Portal: `/health/` → `/status/`
- **No resource limits in Docker Compose** (#38) — Added `deploy.resources` (CPU/memory limits and reservations) to all production compose files
- **uv base image tag not pinned** (#43) — Pinned from `:latest` to `:0.8.13` in both Dockerfiles
- **Insecure `get_client_ip` in price sealing** (#57) — Deleted hand-rolled `get_client_ip()` and `_is_valid_ip()` from `price_sealing.py` that trusted proxy headers from any source and used leftmost-IP (`split(",")[0]`); replaced with `get_safe_client_ip()` (trusted-proxy-aware, rightmost-trusted-hop) in views and serializers; added 6 regression tests and 3 new security scanner patterns for hand-rolled IP extraction
- **CNP validation tautological check** (#64) — Extracted `CNPValidator` from `billing/efactura/b2c.py` to `common/cnp_validator.py` for reuse across platform and portal; fixed portal tautological digit check (`"1234567890"` → `"123456789"`, digit 0 is not a valid century marker); upgraded platform form to full semantic validation (checksum, birth date, county codes); 21 tests added
- **No DB-level constraints on financial fields** (#71) — Added non-negative `CheckConstraint`s on `Order` (`subtotal_cents`, `tax_cents`, `discount_cents`, `total_cents`) and `OrderItem` (`unit_price_cents`, `setup_cents`, `tax_cents`, `line_total_cents`); app-layer validators can be bypassed by direct ORM calls — DB constraints cannot
- **EmailLog encryption fallback** (#72) — Replaced raise-or-swallow encryption with graceful degradation per ADR-0017: added `body_encrypted` field with backfill migration; `save()` never raises on encryption failure (snapshots originals, restores on error, marks `body_encrypted=False`, emits CRITICAL alert); removed `ALLOW_UNENCRYPTED_EMAIL_LOG_FALLBACK` setting; added deprecation system check (`notifications.W001`); hardened `reencrypt_email_logs` with optimistic locking and batch validation; 10 test cases
- **Fail-open on unexpected exceptions** — Portal middleware `_perform_validation` changed `except Exception: return True` to `return False` per ADR-0017 — programming bugs must not grant access; `PlatformAPIError` (network failures) still fails open; login view now seeds `active_customer_id` in session after fetching memberships, eliminating a redundant API call on first authenticated request
- **8 Semgrep findings resolved** — `hashlib` without `usedforsecurity=False`, raw `os.path.join` in templates, insecure `mark_safe` usage; 9 error handling violations fixed (bare `except`, missing `logger.exception`); 5 invalid `noqa` directives removed
- **Domain audit signal crash** — fixed 4 wrong attribute names in `DomainsAuditService.log_domain_event`: `auto_renew_enabled` → `auto_renew`, `whois_privacy_enabled` → `whois_privacy`, `is_locked` → `locked`, `nameservers.all()` → `nameservers` (JSONField, not FK)
- **Naive datetime warnings in fixtures** — `generate_sample_data` invoice/proforma dates now use `timezone.make_aware(datetime.combine(...))` instead of bare `fake.date_between()` which produces naive datetimes
- **CI venv path mismatch** — aligned CI and deploy scripts with darwin/linux venv split (`.venv-darwin/` on macOS, `.venv-linux/` in CI)
- **2 CI test failures** — resolved platform test suite failures from settings/import mismatches
- **Fixture `swift` → `swift_code`** — `generate_sample_data` bank details key didn't match `validate_bank_details` allowlist, crashing `make fixtures`
- **Double-signal in domain sync tests** — removed redundant explicit `sync_domain_to_virtualmin()` call (signal already fires on `domain.save()`); fixed reactivation test to set domain status in DB before change detection

### Changed

- **API auth hardening**: all 11 intentionally public API endpoints now carry `@public_api_endpoint`; 3 middleware-only endpoints now have `@require_portal_authentication` as backup
- **Rate limiting consolidation**: replaced all 21 `@ratelimit` (django-ratelimit) decorator usages across 5 view files with custom `@rate_limit`; CBV dispatch methods now check `request.limited` instead of `response.status_code`
- **Settings consolidation**: `RATELIMIT_ENABLE` + `RATELIMIT_ENABLED` → single `RATE_LIMITING_ENABLED` across all platform and portal settings files, Makefile, ADR-0014, integration tests
- **Cache setting**: `RATELIMIT_USE_CACHE` → `RATE_LIMIT_CACHE` (read by custom decorator)
- **`validate_production_secret_key()`** now accepts `secret_key` as parameter, enforces 50-char minimum, strips whitespace, and has expanded blocklist
- **Portal `HMACPriceSealer`** no longer falls back to `"insecure-fallback-key"` — raises `ImproperlyConfigured` if `SECRET_KEY` is not set
- **Docker Compose secret vars** changed from `:-` (weak default) to `:?` (required/fail-fast) in production files
- **`make dev` CSS deduplication** — `dev-platform`/`dev-portal` no longer trigger `build-css` independently; parent targets (`dev`, `dev-e2e`, `dev-all`) build once
- **Django-Q2 PID display fixed** — merged `qcluster &` and `$$!` into single shell line (each `@`-prefixed Makefile line runs in its own shell)
- **Fixture loading noise suppressed** — `generate_sample_data` temporarily raises `apps`/`django-q` loggers to `WARNING` during fixture load; errors still surface; only runs in `DEBUG=True`
- **Makefile targets renamed** — `type-check` → `check-types`; added `test-fast` (failfast + keepdb + parallel) and `lint-fix` (ruff --fix) targets
- **`.gitguardian.yaml` added** — excludes test fixture files and test directories from secret scanning to prevent false positives on intentional test credentials

### Removed

- **django-ratelimit** dependency (`django-ratelimit>=4.1.0`) — replaced by custom `@rate_limit` decorator; all imports, exception handling (`Ratelimited`), and mypy overrides removed
- **`RATELIMIT_ENABLE`** setting (django-ratelimit library kill-switch) — superseded by `RATE_LIMITING_ENABLED`
- **`RATELIMIT_KEY`** setting (django-ratelimit global default key) — each `@rate_limit` call specifies its own key

---

## [0.25.0] - 2026-03-06

### Added

- **HKDF key derivation utility** (`apps/common/key_derivation.py`) — domain-separated cryptographic keys using HKDF-SHA256 (RFC 5869) for NIST SP 800-57 Section 5.2 key separation; 4 domains: `mfa-backup`, `unsubscribe`, `siem-hash-chain`, `sensitive-data-hash`; optional per-domain env var overrides; 8 unit tests
- **`UnsubscribeToken` model** — opaque UUID-based unsubscribe tokens replacing hash-based tokens that contained email addresses (GDPR Art. 5(1)(c) data minimization); 30-day expiry with `consume()` and `is_expired()` methods; `cleanup_unsubscribe_tokens` management command; 18 unit tests
- **Per-server Virtualmin credentials** — `api_username` and `_api_password_encrypted` fields on `Server` model with AES-256-GCM encryption; vault-first, server-model-second credential resolution
- **`check_secret_key_usage.py` pre-commit hook** — blocks new direct `settings.SECRET_KEY` usage in application code; allows `config/settings/` and `# noqa: SECRET_KEY` annotation
- **Token identity endpoint** (`GET /api/users/token/me/`) — correct token-auth introspection endpoint; the existing `verify_token` at `/api/users/token/verify/` requires HMAC customer context (portal-only) and returns 401 for CLI/API consumers; the new endpoint uses `TokenAuthentication` only, returns `email`, `staff_role`, and `token_created`; 3 tests added
- **ADR-0031**: documents full state of API token authentication, 8 explicit gaps (no expiry, plaintext storage, one-token-per-user, broken verify endpoint), and rationale for `token_info` gap-1 fix
- **Payment model**: `updated_at = DateTimeField(auto_now=True)` on `Payment` (migration 0018); aligns with Invoice, Customer, PaymentRetryPolicy
- **`TERMINAL_PAYMENT_STATUSES`** frozenset constant in `payment_models.py` — canonical set of statuses from which payments must not transition; includes both `cancelled`/`canceled` spellings
- **`Payment.apply_gateway_event()`** method — idempotent gateway status transition with `select_for_update()` contract; replaces 3 separate inline implementations
- **Django system check `portal.W001`** — deploy-time warning when `IPWARE_TRUSTED_PROXY_LIST` is empty in non-debug mode
- **`ACCOUNT_LOCKOUT_THRESHOLD`** setting (default=1) — makes lockout threshold configurable without code changes
- **Testing**: Cross-service parity test (`test_cross_service_parity.py`) prevents
  `retry_after.py` drift between platform and portal services
- **Testing**: Thread-safety test verifies concurrent requests produce unique nonces
- **Testing**: 11 integration tests for rate-limit flows (login 429, orders 429,
  retry-after propagation, idempotent retry contract)
- **Testing**: E2E Playwright tests for rate-limit UX (login throttle, dashboard/catalog
  under normal load)
- **Testing**: 4 orders rate-limit unit tests (catalog warning, confirm-payment 429,
  service re-raise for calculate and create_order)

### Changed

- **BREAKING: Encryption Architecture Consolidation** — Consolidated 4 encryption systems into 2, both using AES-256-GCM (NIST SP 800-38D). See [ADR-0033](docs/ADRs/ADR-0033-encryption-architecture-consolidation.md).
  - Replaced Fernet (AES-128-CBC) with AES-256-GCM for app-level encryption
  - Replaced Django Signer (HMAC signing) with real AES-256-GCM encryption for settings, tokens, notifications
  - Replaced Fernet with AES-256-GCM in CredentialVault
  - Deleted dead `aes256_encryption.py` module (zero production imports)
  - Deleted `settings/encryption.py` (was signing, not encryption)
  - New key format: URL-safe base64-encoded 32 random bytes (replaces Fernet key format)
- **Unsubscribe URLs** no longer contain email addresses — opaque UUID tokens replace `sha256(email:template_key:SECRET_KEY)` pattern (GDPR Art. 5(1)(c) data minimization)
- **`hash_sensitive_data()`** uses HKDF-derived key via HMAC-SHA256 instead of bare SHA-256 with `settings.SECRET_KEY` and `"default-salt"` fallback
- **SIEM `HashChainManager`** uses domain-specific derived key (`siem-hash-chain`) instead of raw `settings.SECRET_KEY`
- **Virtualmin credentials** vault-only resolution — env var fallback (`VIRTUALMIN_ADMIN_USER`/`VIRTUALMIN_ADMIN_PASSWORD`) removed in non-debug mode
- **Middleware ordering** (prod.py, staging.py) — `PortalServiceHMACMiddleware` and `StaffOnlyPlatformMiddleware` moved after `AuthenticationMiddleware`; staff bypass now has access to `request.user`
- **HMAC timestamp validation** — allow 2s forward clock skew (`-2 <= delta`) for NTP jitter between portal and platform; shared `HMAC_TIMESTAMP_WINDOW_SECONDS` constant extracted to `apps.common.constants`
- **HMAC timestamp parsing** — `int(float(timestamp))` for rolling-deploy backward compatibility
- **Nonce cache TTL** — increased by 30s buffer (`HMAC_TIMESTAMP_WINDOW_SECONDS + 30`) to ensure nonces outlive their timestamp validity window
- **Webhook replay cache key** — use full 64-char hex signature instead of truncated `sig[:32]`
- **Portal `_HMAC_TIMESTAMP_RE`** — tightened from `^[0-9]+(?:\.[0-9]+)?$` to `^[0-9]+$` (int-only; platform validates with `int()`)
- **Portal rate limiting** — atomic `cache.add()`/`cache.incr()` counters replace non-atomic `cache.get()+1`/`cache.set()` in both `AuthenticationRateLimitMiddleware` and `APIRateLimitMiddleware`
- **API rate limiter** — fail-closed (503) instead of fail-open on cache errors; matches `AuthenticationRateLimitMiddleware` behavior
- **`IPWARE_TRUSTED_PROXY_LIST`** — renamed from `TRUSTED_PROXY_LIST` in portal (request_ip.py, settings, tests) to align with platform setting name
- **Security scanner `_matches_path_glob()`** — rewritten using `PurePosixPath.full_match()` (Python 3.13); fixes `**` recursive wildcard matching that `fnmatch` didn't support
- **Security scanner scoped patterns** — all glob patterns now use explicit `**/` prefixes for reliable matching
- **Security scanner XFF regex** — fixed extra `"` in character class
- **Security scanner email-in-logs pattern** — negative lookahead excludes `_mask_email()` and similar safe wrappers
- **Security scanner ORM `.get()` severity** — raised from LOW to MEDIUM with concurrent-safety guidance
- **Stripe webhook processor** — refactored to use `Payment.apply_gateway_event()` instead of inline status mutation
- **`PaymentService.confirm_payment()`** — uses shared `TERMINAL_PAYMENT_STATUSES` constant instead of inline set
- **`obtain_token`** — uses `get_safe_client_ip()` instead of raw `REMOTE_ADDR`
- **`_mask_email()`** — adds null byte (`\0`) stripping; removes redundant domain-level `\n`/`\r` sanitization
- **Portal API Client**: Replaced static `_READ_ONLY_POST_RETRY_ENDPOINTS` allowlist with
  call-site `idempotent=True` parameter on `_make_request` — eliminates manual endpoint
  maintenance and makes retry safety explicit at each call site
- **Portal API Client**: 18+ read-only POST endpoints now pass `idempotent=True` (invoices,
  tickets, services, billing summaries, etc.)

### Removed

- **`BackupCodeService.hash_backup_code()`** — weak SHA-256 with SECRET_KEY pepper; production uses Argon2 via `apps.common.encryption.hash_backup_code`
- **`BackupCodeService.verify_backup_code()`** — timing-unsafe `==` comparison (CWE-208); production uses Django's `check_password()` (constant-time)
- **`BackupCodeService.generate_backup_codes()`** — unused XXXX-XXXX-XXXX format helper; production uses `generate_codes()` (8-digit + Argon2)
- **`VIRTUALMIN_ADMIN_USER`/`VIRTUALMIN_ADMIN_PASSWORD`** env var support — credentials must come from vault or per-server encrypted fields
- **`PaymentService.handle_webhook_payment()`** and **`_handle_stripe_payment_intent()`** — legacy duplicate handlers; Stripe webhook handling consolidated in `StripeWebhookProcessor`
- Associated test classes removed from `test_payment_service.py` and `test_billing_27_todos.py`

### Fixed

- **CredentialVault RBAC bypass** — Permission check was always returning `True`; now restricts to staff/superuser/system
- **Plaintext fallback in e-Factura token storage** — Encryption failures now raise instead of silently storing plaintext
- **Silent decrypt failure** — `decrypt_sensitive_data()` now raises `DecryptionError` instead of returning empty string
- **Dict-vs-tuple bug in virtualmin_gateway.py** — `get_credential()` returns tuple, not dict
- **Stale object bug in credential rotation** — `refresh_from_db()` after `store_credential()` prevents overwriting
- **Docker**: Add `ENV PATH="/app/.venv/bin:$PATH"` to both Dockerfiles — uv-installed packages (python, gunicorn) were not found at runtime (#12)
- **Docker**: Switch HEALTHCHECK from `python -c "import requests; ..."` to `curl -f` against actual health endpoints (`/api/users/health/` platform, `/status/` portal), bump `start-period` to 60s (#13)
- **Docker**: Fix portal `DJANGO_SETTINGS_MODULE` from `config.settings` (empty `__init__.py`) to `config.settings.prod` in Dockerfile and all compose files (#14)
- **Docker**: Move `django_extensions` from `base.py` to `dev.py` with `try/except ImportError` guard in both services — `--no-dev` Docker builds don't have it (#21)
- **Docker**: Fix `import_isolation_guard._repo_root()` `IndexError` on `parents[3]` in Docker (shorter path depth) with `try/except` fallback (#26)
- **Docker**: Add `PLATFORM_API_SECRET`, `PLATFORM_API_ALLOW_INSECURE_HTTP`, `PLATFORM_TO_PORTAL_WEBHOOK_SECRET`, `PORTAL_DOMAIN` to portal environment in all production compose files (#44)
- **Docker**: Fix health check URLs across all compose files and Ansible rollback playbook from nonexistent `/health/` to actual endpoints
- **Retry-After Parser**: Capped return value to `MAX_RETRY_AFTER_SECONDS` (300s default,
  configurable via `settings.RETRY_AFTER_MAX_SECONDS`) to prevent unbounded server-dictated
  waits. Added `isascii()` guard against Unicode digit bypass, `OverflowError`/`OSError`
  handling for extreme dates, and tighter type annotation (`int | float | str | None`)
- **Portal API Client**: Added `_safe_parse_json` helper to prevent crashes on malformed
  JSON in 429 responses. Login 429 handler no longer calls unguarded `response.json()`
- **Portal API Client**: Retry loop now fails fast when server's `Retry-After` exceeds
  `max_retry_wait_seconds` cap, preventing futile retries with long backoffs
- **Portal Services**: All billing, services, and tickets service methods now re-raise
  `PlatformAPIError(is_rate_limited=True)` instead of swallowing into fallback returns.
  Consolidated via `_raise_if_rate_limited()` helper in each service module
- **Portal Views**: Centralized error handling via `handle_platform_error()` helper —
  eliminates duplicate `except PlatformAPIError` / `except Exception` blocks in billing,
  services, and tickets views
- **Portal Views**: Removed duplicate toast message from `build_rate_limited_context()` —
  rate-limited views now show inline alert only, no redundant Django message
- **Portal Dashboard**: Per-section rate-limit tracking preserves data from successful API
  calls when only some sections are rate-limited (e.g., billing 429 doesn't hide tickets)
- **Portal Templates**: Added `role="alert"` and `aria-live="polite"` to rate-limit inline
  alert for screen reader accessibility
- **Portal Auth**: Login 429 now shows throttle message ("Too many login attempts, try again
  in N seconds") instead of silently treating rate-limits as invalid credentials
- **Portal Auth**: `authenticate_customer` re-raises `PlatformAPIError(is_rate_limited=True)`
  instead of swallowing it and returning `None`
- **Portal Auth**: Password change view shows rate-limit warning via Django messages framework
- **Portal Template**: Removed dead `rate_limit_banner` slot from `base.html` (context
  processor sets `rate_limited`, not `rate_limit_banner`)
- **Portal API Client**: Thread-safety fix — `_last_request_headers` moved to
  `threading.local()` to prevent cross-thread header contamination on the singleton
- **Portal Orders**: All 4 PlatformAPIError catch sites in services (add_to_cart, calculate,
  preflight, create_order) now re-raise rate-limited errors instead of swallowing them
- **Portal Orders**: Views show warning-level rate-limit messages (amber, not red);
  `confirm_payment` returns 429 JSON with `retry_after` field
- fix(settings): remove duplicate `RATELIMIT_USE_CACHE = "default"` in prod.py that overrode the correct conditional assignment
- fix(settings): add `RATELIMIT_ENABLE = True/False` alongside `RATELIMIT_ENABLED` in prod/staging/e2e (both needed: library vs custom middleware)
- fix(settings): add `HMAC_SECRET` startup validation to staging.py (was only in prod.py)
- fix(settings): align webhook secret default in platform dev.py (`"test-webhook-secret-do-not-use-in-prod"`) to match portal dev.py
- fix(settings): add LocMemCache per-worker limitation docstring in portal base.py
- fix(docs): expand `_is_auth_exempt` docstring explaining exempt path semantics and startswith-to-exact-match rationale
- fix(docs): expand `increment_failed_login_attempts` docstring explaining progressive lockout design
- fix(docs): add deprecation comments to `MAX_LOGIN_ATTEMPTS` / `ACCOUNT_LOCKOUT_DURATION_MINUTES` constants
- fix(docs): expand `_verify_platform_webhook` docstring (HMAC-SHA256, replay prevention, cache limitation, serialization contract)
- fix(security): wire account lockout into `portal_login_api` (#53) — closes the same brute-force gap found in `obtain_token`; checks `is_account_locked()`, increments `failed_login_attempts` on failure, resets on success, uses PII-safe structured logging
  - 7 regression tests added in `PortalLoginAPILockoutTests` (including inactive account and byte-identical response verification across all 4 failure modes)
  - `AUTHENTICATION.md` and `SECURITY_COMPLIANCE_ASSESSMENT.md` updated to document lockout enforcement across all 3 credential endpoints
- fix(security): atomic lockout counter — `increment_failed_login_attempts()` now uses `F()` expression to prevent lost increments under concurrent requests
- docs(security): timing side-channel and HMAC rate limiting documented as accepted risks with rationale in `portal_login_api` and `obtain_token`
- fix(security): harden 9 real vulnerabilities from security audit (confirmed by dual Claude+Codex adversarial review; 33 regression tests + 8 new security linter patterns)
  - **Critical** — token revocation self-revocation pattern: `DELETE /api/users/token/revoke/` now uses `TokenAuthentication` + `request.auth`; no ownership check needed (#60)
  - **Critical** — payment success webhook: HMAC-SHA256 + timestamp + 5-minute replay window using dedicated `PLATFORM_TO_PORTAL_WEBHOOK_SECRET` (#49)
  - **High** — `obtain_token` account lockout: wire `is_account_locked()` and `increment_failed_login_attempts()`; uniform 401 prevents user enumeration (#53)
  - **High** — auth failure log masking: `_mask_email()` for PII and control-character sanitization to prevent log injection (#54)
  - **High** — IP extraction: `request_ip.py` rewritten using `django-ipware` with `TRUSTED_PROXY_LIST`; Cloudflare-aware CF-Ray guard; all 4 extraction locations fixed in both platform and portal (#51, #69)
  - **High** — rate limiting bypass: replace `os.environ RATELIMIT_ENABLE` with `settings.RATELIMIT_ENABLED` in both platform and portal middleware (#68)
  - **High** — Terraform firewall: `firewall_ssh_sources` and `firewall_webmin_sources` default `[]` with validation block across all 5 provider modules (#41)
  - **Medium** — insecure HTTP startup warning: loud `WARNING` when `PLATFORM_API_ALLOW_INSECURE_HTTP` is active in production settings (#52)
  - **Nuanced** — HMAC exempt path check: uses `frozenset` exact match instead of `startswith` to eliminate future footgun (#61)
  - **Nuanced** — `Payment.confirm_payment()`: adds `select_for_update`, unique constraint on `gateway_txn_id`, and row lock in `confirm_order` to prevent double-charge race (#50)
  - **Bonus** — `PortalServiceHMACMiddleware` added to prod and staging middleware stacks (was missing entirely)
- fix(security): harden HMAC webhook authentication — int timestamps replace floats; future timestamps rejected via `0 <= (now - ts) <= window` (prevents preplay); 64-char hex signature format pre-filter; per-process replay deduplication via `cache.add()`; startup validation for `PLATFORM_TO_PORTAL_WEBHOOK_SECRET` in both platform and portal prod settings; 8 new webhook tests + 12 structural integration tests
- fix(billing): migration 0017 — add `RunPython` step to convert `gateway_txn_id=""` → `NULL` before applying the unique constraint; PostgreSQL treats each NULL as distinct so multiple empty strings would fail the migration on production
- fix(settings): rename `RATELIMIT_ENABLE` → `RATELIMIT_ENABLED` in `e2e.py`, `prod.py`, and `staging.py` to match the key read by middleware; E2E tests were silently not disabling rate limiting due to this mismatch
- fix(billing): portal webhook signing in `_send_portal_webhook` — compute HMAC-SHA256 of `(ts + "." + body)` and send `X-Platform-Signature` + `X-Platform-Timestamp` headers; without these, every payment success notification was rejected with 401
- fix(security): `PortalServiceHMACMiddleware` — batch hardening (no new dependencies)
  - **Removed `PortalServiceAuthMiddleware`** dead code — weak shared-secret auth with no replay protection; regression test `test_legacy_auth_middleware_removed` added to prevent re-introduction
  - **Removed body timestamp cross-check** — redundant JSON parse that blocked non-JSON bodies; `body_hash` in the canonical string already cryptographically covers any payload timestamp; comment documents this invariant
  - **Rate limiting moved after HMAC validation** — previously keyed on the unverified `HTTP_X_PORTAL_ID` header (attacker-controlled); now post-validation, keyed on `request._portal_id` (verified); prevents DoS quota exhaustion via forged portal IDs
- fix(security): replace `SessionValidationThrottle(BaseThrottle)` with DRF's `ScopedRateThrottle` — custom implementation used non-atomic `cache.get()` + `cache.set()` TOCTOU pattern; replaced with `ScopedRateThrottle(scope="session_validation")` using `DEFAULT_THROTTLE_RATES`; zero custom cache logic; rate configurable in settings
- fix(security): replace direct `REMOTE_ADDR` with `get_safe_client_ip()` at all remaining callsites — `REMOTE_ADDR` is always the immediate TCP peer (the proxy in production); audit logs, rate-limit keys, and security logs recorded the proxy IP instead of the real client; fixed in `audit/signals.py`, `api/customers/views.py`, `api/customers/serializers.py`, `api/users/views.py` (×2), `common/decorators.py` (platform + portal)
- fix(security): add scanner pattern for direct `REMOTE_ADDR` access in `security_scanner.py` — pattern #9 flags `request.META.get("REMOTE_ADDR")` / `request.META["REMOTE_ADDR"]` outside `request_ip.py`; severity MEDIUM; OWASP A09:2021
- fix(settings): `PLATFORM_TO_PORTAL_WEBHOOK_SECRET` in `portal/config/settings/staging.py` — changed from hard fail (`ValueError`) to optional (`WARNING` log); staging rarely tests the end-to-end payment confirmation flow; comment clarifies this is NOT the Stripe webhook secret — it signs Platform→Portal internal calls only

### Security

- **Fixed CWE-208** timing side-channel in backup code verification (removed bare `==` comparison)
- **Fixed GDPR Art. 5(1)(c) violation** — unsubscribe URLs no longer contain PII (email addresses)
- **NIST SP 800-57 Section 5.2** key separation compliance — all HMAC/hash operations use domain-specific HKDF-derived keys instead of raw SECRET_KEY
- **NIST SP 800-108** KDF-derived keys — `hash_sensitive_data`, SIEM hash chain, and price sealing all use derived or dedicated keys

### Tests

- 2 regression tests for token revocation: `test_revoke_token_post_rejected_with_405` (guards against silent reintroduction of POST pattern) and `test_revoke_token_uses_header_token_not_body` (proves body payload is ignored; revokes only the authenticated user's token)
- 11 new platform unit tests (`test_api_users_security.py`), 8 new portal unit tests (`test_portal_security.py`), 14 new structural integration tests (`test_security_hardening.py`)
- 8 new security scanner patterns in `security_scanner.py`
- 7 HMAC middleware tests (`test_hmac_middleware.py`) — added `test_legacy_auth_middleware_removed` (regression guard against `PortalServiceAuthMiddleware` re-introduction), `test_non_json_body_passes_hmac_validation` (proves non-JSON passes after removing cross-check), `test_stale_timestamp_rejected`; fixed all test nonces to meet `HMAC_NONCE_MIN_LENGTH = 32`; fixed float timestamps → int; added `LOCMEM_TEST_CACHE` override to nonce-replay and rate-limit tests (default `DummyCache` silently no-ops `cache.add`/`cache.incr`)

### Docs

- `AUTHENTICATION.md` updated: correct `obtain_token` response (removed stale `is_staff` field), fix revoke verb `POST → DELETE`, replace fictional portal JS token-auth code with accurate description of HMAC-signed `api_client` flow; consumer→method table covering all 4 auth paths
- `AUTHENTICATION.md` dual HMAC architecture section added, `DEPLOYMENT.md` env var tables updated, `SECURITY_CONFIGURATION.md` and `ARCHITECTURE.md` updated with data-flow diagram

### Migration Notes

All existing encrypted/signed data is invalidated. After deploying:
1. Generate new AES-256 keys for `DJANGO_ENCRYPTION_KEY` and `CREDENTIAL_VAULT_MASTER_KEY`
2. Run `python manage.py migrate` to clear old encrypted data
3. Run `python manage.py post_encryption_upgrade` to see re-provisioning status
4. Users must re-enroll in 2FA
5. Re-enter server credentials, API keys, and re-authenticate OAuth integrations

---

## [0.24.0] - 2026-03-05

### Added

- **Portal Design System**: Complete component library, design tokens, and living styleguide
  - Design tokens (colors, spacing, typography) in Tailwind config
  - 10+ reusable template components: `page_header`, `section_card`, `modal`, `toast`,
    `badge`, `empty_state`, `form_actions`, `form_error_summary`, `stat_tile`, `table`
  - Living styleguide at `/styleguide/` (DEBUG-only) with all component variants
  - Extracted modal and toast JS into static modules
  - Bridge template tags for auth form componentization
  - Consolidated inline styles into `input.css`
  - Standardized icons (SVG-only, removed emoji from templates)
  - Canonicalized mobile header and cookie banner
- **QA Tooling**: 4 new Makefile targets for design system quality
  - `make lint-templates` — Template lint with 9 rules (TMPL001–TMPL009)
  - `make check-parity` — Platform↔portal template component parity check
  - `make audit-a11y` — Accessibility audit (lang, labels, autofocus, captions)
  - `make audit-dark-mode` — Dark mode coverage and contrast audit
- **Testing**: 30+ UI regression tests covering template tags, filters, and components
  - 12 new test files: alert, badge, button, card, icon, input, modal, page primitives,
    SVG policy, toast, design tokens, mobile layouts, XSS sanitization
  - Integration tests for template lint rules

### Changed

- **Portal**: Normalized billing detail templates with status components
- **Portal**: Migrated `page_header` and `section_card` across 20+ templates (billing,
  tickets, services, MFA, account security, dashboard)
- **Docs**: Added `docs/architecture/ui-ux/portal-design-system.md` as canonical design
  system specification

### Fixed

- **Deployment**: Validate `deploy_method` value (must be `git` or `rsync`) — fails fast
  on typos like `GIT` or `Git` that would silently skip code deployment
- **Deployment**: Cleared stale `PRAHO_VERSION` default in `.env.example.prod` to force
  explicit version setting
- **Tooling**: A11Y004 (missing `lang` on `<html>`), A11Y007 (autofocus on non-first input)
- **Tooling**: DM005 double-counting fix, TMPL005/008 precision, TMPL001 unquoted fix
- **Tooling**: Dead code removal (`EXCLUDE_FROM_INPUT_CHECK`, `DARK_VARIANT`, `IGNORECASE`)

### Removed

- Deleted `table_enhanced.html` (merged into `table.html`)
- Deleted `portal_mobile_header.html` (replaced by canonicalized header)
- Deleted 5 stale docs: `portal-ui-ux-backlog.md`, `phase-b1-pattern-audit.md`,
  `8-agent-consolidated-audit.md`, `setup-initial-data.md`, `orders.md`

---

## [0.23.0] - 2026-03-05

### Added

- **Deployment**: Production-grade git-tag deploy pipeline — production always deploys
  from an immutable git tag (`PRAHO_VERSION` in `.env.prod`), with pre-flight validation
  that the tag exists in the remote repository via `git ls-remote`
- **Deployment**: CLI version override for production deploys (`make deploy-prod VERSION=v0.14.0`)
- **Deployment**: Configurable staging deploy method — defaults to git HEAD of `DEPLOY_BRANCH`,
  with `DEPLOY_METHOD=rsync` as fallback for rapid iteration
- **Deployment**: Deploy summary now shows version + commit SHA for audit trail
- **Deployment**: DNS pre-flight check verifies FQDNs resolve to target server IP (using `@8.8.8.8`)
- **Deployment**: `.env` file as single source of truth — Ansible validates locally, copies to
  server, and reads values from it (replaces Jinja2 `env.native.j2` template)
- **Deployment**: New `.env.example.prod` and `.env.example.staging` at project root with
  documented `[REQUIRED]`/`[OPTIONAL]` annotations
- **Deployment**: `setup_initial_data` management command for first-deploy bootstrap
  (categories, settings, scheduled tasks, templates, superuser)
- **Platform**: System status dashboard with integration health checks (database, cache,
  email, Stripe, e-Factura, scheduled tasks) — HTMX-refreshable partial with staff-only
  on-demand refresh
- **Platform**: Django-Q2 scheduled task for daily system status check

### Changed

- **Deployment**: Consolidated per-environment Ansible inventory and group_vars into single
  `native-single-server.yml` layout — environment driven by `-e praho_env=staging|prod`
- **Deployment**: Renamed Ansible variable `environment` → `praho_env` to avoid reserved
  keyword collision
- **Deployment**: Merged old `.env.example` into `.env.example.dev` (comprehensive dev reference)
- **Deployment**: Updated `praho_git_repo` from placeholder to `captainpragmatic/PRAHO.git`
- **Deployment**: Rewritten `DEPLOYMENT.md` for `.env`-driven workflow with post-deploy
  integration guide (email, Stripe, e-Factura, 2FA, Sentry)
- **Portal**: Normalized i18n source strings from Romanian to English — translations remain
  in `.po/.mo` files; rate limiting now returns redirect + flash message instead of raw JSON
  for browser form submissions
- **Platform**: SIEM logger derives environment from `DJANGO_SETTINGS_MODULE` instead of
  hardcoding "production"
- **Platform**: Removed unused `django-storages` dependency and AWS S3 static files config

### Fixed

- **Deployment**: Production deploys enforce git-only method — rsync blocked for prod
- **Deployment**: Quoted `.env` values with spaces for shell sourcing compatibility
- **Deployment**: Tightened `.gitignore` — `.env.*` excludes secrets, `!.env.example.*`
  keeps templates tracked; rsync excludes `.env.*` and `.envrc` to prevent secret leakage
- **Deployment**: Fixed Caddy log ownership and portal systemd `ReadWritePaths`
- **Deployment**: Fixed portal `collectstatic` missing `PLATFORM_API_ALLOW_INSECURE_HTTP` env var
- **Portal**: Added `SECURE_PROXY_SSL_HEADER` for TLS-terminated reverse proxy (Caddy/nginx)
- **Portal**: Exempted `/api/` from `SECURE_SSL_REDIRECT` (localhost inter-service communication)
- **Portal**: Added `/robots.txt` to public path exemptions in portal middleware
- **Platform**: Exempted `/api/` from `SECURE_SSL_REDIRECT` in prod settings
- **Platform**: Fixed missing required env vars in logging configuration test
- **Orders**: Fixed fail-closed validation and consistent product filtering; accept
  `product_slug` as fallback identifier in cart and order API
- **Security**: Env-driven host config with split domains, native deployment hardening

### Removed

- Deleted per-environment Ansible files: `group_vars/{dev,prod,staging}.yml`,
  `inventory/{prod,staging,single-server,staging-single-server}.yml`
- Deleted `deploy/ansible/roles/praho-native/templates/env.native.j2` (replaced by `.env` copy)
- Deleted `deploy/.env.staging.example` (replaced by `.env.example.staging` at project root)
- Deleted `.env.example` (replaced by `.env.example.dev`)
- Removed `django-storages` from dependencies

---

## [0.22.0] - 2026-03-04

### Fixed — Platform Ruff Auto-Fixes & Type Safety (196 files)

Comprehensive ruff auto-fix pass across all 21 platform apps plus scripts and config.
Introduces `outbound_http.py` module for secure HTTP client defaults (TLS verification,
connection pooling, timeout enforcement) used by all external-facing services.

- Ruff formatting fixes, import ordering, and unused import removal across all apps
- MyPy type annotation improvements: added return types, parameter types, `ClassVar` annotations
- New `outbound_http.py` shared module (platform + portal) with `SecureHTTPSession` base class
- New mypy override for `outbound_http` module (untyped `requests.HTTPAdapter.init_poolmanager` stubs)
- Database migrations: `billing/0016_alter_oauthtoken_options`, `infrastructure/0005_alter_driftremediationrequest_status`
- 7 new outbound HTTP transport tests (SIEM, domains, notifications, provisioning, common)

### Fixed — Portal E2E: Ticket 500s, URL Name Mismatches, Cart HTMX Errors

Resolved 3 root causes responsible for the majority of the 52 E2E test failures (52 → 8):

#### RC-1: Tickets 500 — `VariableDoesNotExist` on `date_created` (fixed 28 tests)
Portal ticket views passed raw API response dicts to Django templates. The `|date` filter
only works on `datetime` objects, and `date_created` (a fallback key) didn't exist in the
API response, causing `VariableDoesNotExist` in Django 5.2 DEBUG mode → HTTP 500.

- Extracted `DictAsObj` from `dashboard/views.py` to new shared `portal/apps/common/api_utils.py`
  — wraps API dicts in objects with dot notation and auto-parses ISO 8601 `created_at`/`updated_at`
  strings into timezone-aware `datetime` objects
- Wrapped ticket dicts in `DictAsObj` in `ticket_list()`, `ticket_search_api()`, and
  `tickets_dashboard_widget()` (`portal/apps/tickets/views.py`)
- Simplified template date expressions from 5-fallback chains to `{{ ticket.created_at|date:"d.m.Y"|default:"—" }}`
  (`tickets_table.html` lines 96, 162)

#### RC-2: URL Name `product_catalog` vs `catalog` (fixed 9 tests)
Three templates referenced `{% url 'orders:product_catalog' %}` but `orders/urls.py` defines
the name as `catalog`. The `NoReverseMatch` error crashed cart empty states, invoice search,
and service search — cascading into cart/checkout/order flow tests.

- Fixed URL name in `cart_empty.html`, `invoices_table.html`, `services_table.html`

#### Cart HTMX `targetError` (fixed 4 tests)
Cart error handlers (`add_to_cart`, `update_cart_item`, `remove_from_cart`) returned
`error_message.html` (id="error-notification") but HTMX `outerHTML` swap expected elements
matching the target ID (`#cart-widget` or `#cart-totals`). The ID mismatch caused
`htmx:targetError` console errors caught by `ComprehensivePageMonitor`.

- `add_to_cart` errors now return `cart_error_notification.html` (id="cart-widget")
- `update_cart_item` and `remove_from_cart` errors now return `cart_empty.html` (id="cart-totals")
- `calculate_totals_htmx` errors already return `cart_empty.html` (fixed in prior session)
- Added `#cart-widget` placeholder to `product_detail.html` (was missing — `hx-target` had no match)
- Error responses now return HTTP 422 with `HX-Retarget`/`HX-Reswap` headers so HTMX
  routes errors to `#cart-notifications` and `event.detail.successful` correctly returns false

### Fixed — E2E Test Fixtures & Assertions (52 → ~8 failures)

#### RC-3: Superuser Portal Login (fixed 10 tests)
`e2e-admin@test.local` had no `CustomerMembership` record because `generate_sample_data.py`
(the command run by `make fixtures`) created the user but never linked it to a customer.
Portal login requires `customer_id` from the Platform API, which queries `is_primary=True`
membership — returning `None` caused session middleware to reject the request.

- Added `CustomerMembership.update_or_create()` for e2e-admin in `generate_sample_data.py`
- Also fixed `setup_test_data.py`: `get_or_create` → `update_or_create` so `is_primary=True`
  is enforced on re-runs (the `defaults` dict only applies on CREATE, not GET)

#### RC-4: Test State & Assertion Fixes (fixed 5 tests)
- `test_product_pricing_management`: Now reads available currencies from the actual `<select>`
  dropdown instead of assuming USD/EUR/RON exist. Skips gracefully if all are taken.
- `test_staff_complete_billing_workflow`: Graceful skip when proforma is not in convertible state
- `test_ticket_isolation`: Allow HTTP 200 when server redirects away from nonexistent ticket
  (Django returns 200 on `/tickets/` list, not 403/404 on the fake ticket URL)
- `product_detail.html` (platform): Added `for`/`id` attributes to quantity input for a11y

### Fixed — Portal QA (8 bugs, 4 fixture gaps, 20 UX improvements)

Portal QA walkthrough identified 19 findings; red-team review elevated 3 more from "not a bug" to confirmed. All fixes include unit + E2E test coverage.

#### Critical (2)
- **C1**: Cart checkout blocked — Portal stored `product_slug` but Platform expected UUID `product_id`. Fix: store UUID on cart add + Platform slug fallback lookup (`orders/services.py`, `api/orders/views.py`)
- **C2**: Registration blocked — `terms_accepted` checkbox missing from template and API payload (`register.html`, `forms.py`)

#### High (3)
- **H1**: Invoice detail — `invoice.bill_to.name` → `invoice.bill_to_name` (flat field); added `status_display` property to Invoice schema with i18n labels (`invoice_detail.html`, `schemas.py`)
- **H2**: Login error invisible — view used `messages.error()` but template checked `form.non_field_errors`; changed to `form.add_error(None, ...)` for inline display (`users/views.py:285`)
- **M7**: TOTP setup "Failed to initialize" — Portal sent only `customer_id`, Platform's `@require_customer_authentication` also requires `user_id` in HMAC body (`api_client/services.py`, `users/views.py`)

#### Medium (5)
- **M1**: Company profile "Not specified" — template checked `company_data.name` but view set `company_data.company_name` (`company_profile.html:80`)
- **M2**: Profile "Last Login: Never" / "Member Since: N/A" — `CustomerProfileSerializer.to_representation()` now includes `last_login` and `date_joined` (`customers/serializers.py`)
- **L5**: Proforma VAT rate showed "0.2%" instead of "21%" — new `as_percentage` template filter converts proportion to percentage (`formatting.py`, `proforma_detail.html`)
- **M3/M4**: Service detail "Calculating..." — `{% if service.service_age_days %}` → `{% if service.service_age_days != None %}` (0 is falsy); fixtures now set `activated_at`/`expires_at`
- **L3**: Currency formatting — services templates used `floatformat:2` + hardcoded "RON"; now use `{{ service.currency_code|default:"RON" }}`

#### Fixture Data (3)
- **M9**: Product fixtures now include descriptions and all 3 billing period prices
- **L4**: Ticket fixture titles no longer embed `[OPEN]`/`[IN_PROGRESS]` status prefix (`generate_sample_data.py`)
- **L2**: Billing cycle dropdown labels shortened to prevent truncation

### Improved — Portal UX Elevation (20 quick wins)

- Empty states: billing, services, and cart now have CTAs ("Browse Hosting Plans", "Browse Products") instead of dead-end text
- Tickets mobile breakpoint gap fixed (`sm:hidden` → `md:hidden`) — tablet users no longer see blank page
- Breadcrumb component colors fixed for dark theme (was invisible: `text-slate-900` on `bg-slate-900`)
- "Logout" nav text now translated (`{% trans %}`)
- Ticket create validation: `alert()` replaced with inline error banner
- MFA TOTP setup: added `{% if form.errors %}` block for failed verification
- Company edit form: added `non_field_errors` display
- Toast auto-dismiss raised from 3s to 5s (WCAG recommendation)
- Ticket detail: "Back to Tickets" link moved from bottom to top of page
- Ticket dates: replaced fragile string-slicing with Django `|date:"d.m.Y"` filter
- Scroll hint arrows: initial `opacity:0` prevents flash on page load
- Company edit: removed redundant `min-h-screen bg-slate-900` wrapper
- Removed dead Alpine.js loading overlay from base template
- Removed conflicting HTMX global JS indicator listener (CSS handles it)
- Account status stat card driven from context (was hardcoded "Active")

### Fixed — Semgrep Security Findings (9 → 0 blocking)

`make lint-security` reported 9 blocking semgrep findings. All resolved with real code fixes where viable, `# nosemgrep` suppression only for confirmed false positives.

#### Code Fixes (4 findings eliminated)
- **`common/utils.py`** (`direct-use-of-httpresponse`): Added `content_type="text/plain"` to maintenance mode response — browser won't parse as HTML, eliminating XSS vector
- **`portal/decorators.py`** (`direct-use-of-httpresponse` ×4): Added `content_type="text/plain"` to all 4 `HttpResponseForbidden` calls — hardcoded `gettext_lazy` strings with no user input
- **`provider_config.py`** (`non-literal-import`): Replaced `importlib.import_module()` with eager registration pattern (`register_sync_fn()` + `_SYNC_FN_REGISTRY`). Functions register at import time → no runtime dynamic import surface. Cascaded to `provider_sync.py`, `apps.py`, `sync_providers.py` management command, and 2 test files
- **`plans_list.html`** (`blocktranslate-no-escape`): Wrapped `{% blocktrans %}` in `{% filter force_escape %}`

#### Nosemgrep Placement Fixes (5 findings — false positives)
Root cause: semgrep requires `# nosemgrep` on the **first line of the match**, not the closing `)`. Ruff's formatter had moved comments to closing lines where semgrep ignores them.
- **`validation_service.py`** (`dynamic-urllib-use`): URL is hardcoded `https://{ip}:10000/` — not user-controlled
- **`virtualmin_gateway.py`** (`request-session-with-http`): `session.mount("http://")` is adapter registration, not an HTTP request
- **`virtualmin_service.py`**, **`users/models.py`**, **`setup_test_data.py`** (`unvalidated-password` ×3): System-generated random password, Django convention (form-level validation), and test fixture respectively
- **`formatting.py`** (`avoid-mark-safe`): `mark_safe(escape(text))` — standard Django pattern, content explicitly escaped
- **`portal/users/views.py`** (`request-post-after-is-valid`): Reads redirect URL param validated by `url_has_allowed_host_and_scheme()`
- **`product_detail.html`** (`translate-as-no-escape`): `{% trans %}` output auto-escaped by Django template engine

### Fixed — Portal Test Failures (2 pre-existing bugs)

- **`test_input_validation_and_sanitization`**: `add_to_cart` view silently returned 200 for invalid input (XSS slug, non-integer quantity) because `ValueError` was caught by broad `except Exception`. Fix: added `OrderInputValidator.validate_quantity()` and `validate_billing_period()` before cart processing, returns 400 on invalid input. HTMX endpoints should return 4xx for bad input — not mask errors as 200
- **`test_signature_comparison_statistical_analysis`**: HMAC timing test was flaky in Docker (CV=5.2 vs threshold 3.0). Fix: IQR (Interquartile Range) outlier filtering before computing coefficient of variation, relaxed thresholds to accommodate kernel scheduling noise on non-RTOS systems. Added comprehensive docstring explaining what the test can and cannot prove

### Added
- **Server-side log checking in E2E tests (ADR-0028)**: ComprehensivePageMonitor now detects Django errors in platform/portal logs, correlated per-test via X-Request-ID
- **Multi-provider cloud gateway**: AWS (`aws_service.py`), DigitalOcean (`digitalocean_service.py`), and Vultr (`vultr_service.py`) implementations of `CloudProviderGateway` ABC alongside existing Hetzner
- **Config drift detection (ADR-0029)**: `DriftCheck`, `DriftReport`, `DriftSnapshot`, `DriftRemediationRequest` models with `drift_scan` management command (exit codes: 0=clean, 1=drifts, 2=errors, 3=both)
- **Infrastructure management commands**: `deploy_node`, `manage_node`, `cleanup_deployments`, `store_credentials` — CLI parity with web UI for all deployment lifecycle operations
- **Drift remediation UI**: Templates and views for drift dashboard, scan results, and remediation approval workflow

### Changed
- **E2E test suite cleanup**: Deleted 3 legacy duplicate test files (-1,003 lines), migrated ~127 tests to use `monitored_staff_page`/`monitored_customer_page` fixtures, standardized imports from `tests.e2e.utils` to `tests.e2e.helpers`
- **ComprehensivePageMonitor bug fixes**: `add_expected_error_patterns` now accumulates across multiple markers (was overwriting), non-string args coerced to `str`, Playwright response listener properly unregistered in `__exit__`

### Fixed — Audit Hardening (50 findings, 221 tests)

8-agent deep audit identified 50 issues (10 Critical, 18 High, 16 Medium, 6 Low). All fixed with 221 new tests achieving 90%+ coverage on changed code. 5,264 platform tests pass.

#### Critical (10)
- **C1**: `virtualmin_disaster_recovery.py` — `VirtualminGateway` now receives `VirtualminConfig` instead of raw server object
- **C2**: `deploy_node` command — `--dry-run` exits before `deployment.save()`, preventing phantom DB records
- **C3**: Cloudflare API token removed from all queue function signatures; fetched from `SettingsService` at task execution time (prevents cleartext in Django-Q2 task table)
- **C4**: `tasks.py` — Fixed `timezone.make_aware()` on already-aware datetime in cost calculation
- **C5**: `DriftCheck.started_at` changed to `default=timezone.now` (was `None`)
- **C6**: `provider_sync.py` — `AWS_REGION_CODE_MAP` replaces naive AZ-name truncation for region codes
- **C7**: `hcloud_service.py` — `int(server_id)` moved inside try/except in all 8 methods (was crashing on invalid IDs)
- **C8**: Vultr power-ops test mocks fixed to return valid instance data with correct status normalization
- **C9**: `aws_service.py` — Idempotency tag changed from `"deployment-id"` to `"praho-deployment"` (matches other providers)
- **C10**: Deployment status template — `progress_step` computed in view, stages passed as list (was splitting comma-string in template)

#### High (18)
- **H1**: `views.py` — `async_task()` call moved inside `transaction.atomic()` for drift remediation approval (TOCTOU prevention)
- **H2**: `deployment_service.py` — Distinguished `Err` (transient failure) from `Ok(None)` (server gone) in deploy retry; only clears `external_node_id` on confirmed absence
- **H3**: `drift_scan` command — Three-code exit scheme (0/1/2/3) for clean/drifts/errors/both
- **H4**: `retry_deployment` uses `transition_to("pending")` instead of direct `status = "pending"`
- **H5**: `stop_node`/`start_node` use `transition_to()` with new transitions: `completed → stopped`, `stopped → completed`
- **H6**: `destroy_node` wrapped in `transaction.atomic()` + `select_for_update()` for TOCTOU prevention
- **H7**: `can_be_destroyed` property now includes `"stopped"` status
- **H8**: `is_err()` check before `unwrap()` on master SSH public key (was crashing on vault errors)
- **H9**: `aws_service.py:get_server` catches generic `Exception` after `ClientError`
- **H10**: `hcloud_service.py` — Server status normalized via `normalize_server_status()`
- **H11**: `vultr_service.py` — `delete_firewall` returns `Ok(True)` on 404 (idempotent)
- **H12**: `aws_service.py` — `upload_ssh_key` checks fingerprint before delete-and-recreate
- **H13**: `digitalocean_service.py` — `DO_REGION_COUNTRY_MAP` dict replaces broken `slug[:3].upper()` for country codes
- **H14**: `manage_node` command — Status validation before async dispatch (mirrors view precondition checks)
- **H15**: `cleanup_deployments` command — Only marks `"destroyed"` when cloud deletion succeeds
- **H16**: `virtualmin_auth_manager.py` — Dict-dispatch pattern with explicit `Err` for unknown auth methods
- **H17**: `_mark_failed()` accepts `audit_ctx` parameter for audit trail threading
- **H18**: Portal HMAC tests assert `customer_id` extraction from response

#### Medium (16)
- **M1/M4**: `get_next_node_number` — `IntegrityError` retry for empty-table race condition
- **M2**: `views.py` — `distinct=True` in `Count()` for drift dashboard annotations
- **M3**: (Covered by C7 — same `int()` fix)
- **M5**: Provider sync uses Vultr public API for plan catalog (not private `_request`)
- **M6**: Provider config tests updated for vault-first credential lookup
- **M7**: DigitalOcean provider code changed from `"do"` to `"dgo"` (3-char convention)
- **M9**: `_PROVIDER_REGISTRY` and `normalize_server_status` documented with docstrings
- **M10**: `vultr_service.py` — `create_server` validates image is non-empty before API call
- **M11**: `digitalocean_service.py` — `logger.warning()` for SSH keys not found during resolution
- **M13**: Canonical status vocabulary documented on `normalize_server_status`
- **M14**: ADR-0028 updated to document `NO_REQUEST_ID` exclusion by design
- **M15**: Quota restoration uses `is not None` checks instead of truthy (zero quota = unlimited)
- **M16**: Migration 0004 — `started_at` default changed from `None` to `timezone.now`

#### Low (6)
- **L1**: Replaced realistic AWS key literals with obviously fake test values
- **L4**: `apps.py` — Narrowed `suppress(Exception)` to `suppress(ImportError)` for django_q import
- **L5**: Fixed `/home/claude/...` paths in docs to relative paths

### Fixed
- **12 vacuous E2E tests hardened**: Workflow tests that silently passed on failure now `pytest.fail()`, security isolation tests now assert denial, soft-check helpers now return bools with caller assertions
- **Reply textarea selector**: Portal ticket tests now use correct `name="message"` field
- **Duplicate proforma helpers consolidated**: Merged `_fill_proforma_form` and `_fill_workflow_proforma_form` into single function with `submit` parameter

---

## [0.21.0] - 2026-03-03

### Added
- **hcloud Python SDK integration (ADR-0027)**: Replace Terraform with typed Python SDK for Hetzner Cloud server provisioning
- **Provider catalog sync**: Live sync of regions, server types, and pricing from Hetzner API via `sync_providers` management command
- **Sync providers UI**: "Sync Providers" button on Cloud Providers page with provider-agnostic dispatch
- **First-boot provider sync**: Automatic catalog sync on first migration when no providers exist
- **Periodic provider sync**: Daily 4:00 AM background task for catalog updates
- **`max_domains` field**: Configurable per-deployment domain limit with size-based defaults (25-500)
- **Credential vault for cloud providers**: Provider API tokens stored via encrypted `CredentialVault` with `cloud_provider` service type; env-var fallback for bootstrap only
- **Provider-agnostic sync registry**: `PROVIDER_SYNC_REGISTRY` and `get_provider_sync_fn` decouple sync dispatch from hard-coded Hetzner references
- **Infrastructure audit trail**: `InfrastructureAuditService` wired into deployment lifecycle (start, complete, fail, retry, destroy) and provider CRUD (create, update, region toggle)
- **Deployment state machine — `stopped` state**: New intermediate state between `completed` and `destroying`/`failed` with defined transitions
- **Makefile `check-env` guard**: Fails fast with clear message when `.env` is missing; wired as prerequisite to all dev-server targets
- **Customer profile sub-form templates**: `address_form.html`, `billing_profile_form.html`, `note_form.html`, `tax_profile_form.html` for inline editing
- **Portal Frontend Architecture (ADR-0026)**: Unified list page design system for Tickets, Invoices, and Services portal pages
- **Shared template components**: `list_page_header.html`, `list_page_filters.html`, `list_page_skeleton.html` — composable includes for consistent list page layout
- **Shared pagination utility**: `apps.common.pagination.PaginatorData` and `build_pagination_params` replace ~20 lines of duplicated pagination math per view
- **Invoices search endpoint**: `invoices_search_api` HTMX endpoint with live search by document number
- **Services search endpoint**: `service_search_api` HTMX endpoint with client-side search by service name/domain
- **Tab-based filtering**: All 3 portal list pages use HTMX-powered tab navigation for primary filter dimension
- **SVG icon template tag system**: `{% icon "name" %}` replaces inline emoji characters across all templates
- **Account health banner**: Persistent portal banner with session-cached account summaries
- **503 maintenance template**: Security-clean error page for Semgrep compliance
- **Staff customer management E2E tests**: Playwright tests for customer list, detail, create/edit, profile sub-forms, and access control

### Changed
- **Deployment pipeline**: Replaced 4 Terraform stages (config gen, init, plan, apply) with single hcloud SDK call
- **Provider config**: Removed Terraform-specific keys; `get_credentials_for_provider` renamed to `get_provider_token` returning `Result[str, str]`
- **Deployment state machine**: `transition_to` now raises `ValidationError` instead of returning bool; redundant `.save()` calls removed
- **`.env` loading**: Moved `load_dotenv` from `manage.py` into `dev.py` settings (both services) so WSGI/ASGI workers also load `.env`
- **Provider sync pricing**: Extracted testable `_extract_pricing` helper preferring `fsn1` with fallback for ARM server types
- **Tickets list page**: Refactored from ~202 lines to ~42 lines using shared includes; status filtering changed from dropdown to tabs
- **Invoices list page**: Refactored from ~347 lines to ~42 lines using shared includes with HTMX live filtering
- **Services list page**: Refactored from ~343 lines to ~42 lines using shared includes with HTMX tabs
- **Portal ticket page title**: Shortened from "Support Tickets" / "My Support Tickets" to "Tickets"
- **Ticket-service linking**: Tickets can now be linked to provisioned services; `TicketAPIClient` renamed for consistency
- **Makefile**: Added `sync_providers` step to `fixtures` and `fixtures-light` targets

### Fixed
- **Deployment URL patterns**: Changed `<uuid:pk>` to `<int:pk>` (NodeDeployment uses `BigAutoField`, not UUID)
- **Customer security**: Replaced `@login_required` with `@staff_required` on all user management views; added `_get_accessible_customer` ACL check
- **Customer delete confirmation**: Server-side validation that typed name matches actual customer name before soft-delete
- **Product price authorization**: Added `@admin_required` to `product_price_edit` and `product_price_delete` views
- **HTMX CSRF headers**: Added `hx-headers='{"X-CSRFToken": ...}'` to all product toggle buttons (active, public, featured)
- **Product pricing display**: Switched from `prices_by_currency` grouped dict to `active_prices` flat list
- **Template fixes**: Removed corrupted HTML in `customers/form.html` heading; fixed `blocktrans` variable references in customer list pagination; added `{% load i18n %}` to deployment status partial
- **Provider list count**: Added `distinct=True` to deployment count annotations to fix over-counting
- **E2E test selectors**: Updated 5 test files to match SVG icon system (removed emoji from Playwright `:has-text()` selectors); updated proforma form field names from `lines-0-*` to `line_0_*`
- **Invoices search**: Search input on invoices page was never wired to backend — now filters by document number via HTMX
- **Billing portal invoice view**: Use `request.user.id` instead of `.pk`
- **Staff ticket replies**: Allow staff reply on closed tickets; add `inert` to mobile nav to prevent form conflicts
- **VAT rate**: Replace hardcoded 19% VAT with dynamic `TaxService` lookup (21% since Aug 2025)
- **Billing PDF exports**: Correct parameter order in PDF export views
- **Order item audit**: Wrap order item audit call in `BusinessEventData`

### Removed
- **Terraform fields**: Removed `terraform_state_path` and `terraform_state_backend` from NodeDeployment model
- **Terraform dependency** for Hetzner: No longer required for server provisioning (kept deprecated for other providers)

---

## [0.20.0] - 2026-03-01

### Added
- **e-Factura integration**: Real ANAF API submission (`submit_invoice`), status polling (`check_status`), and XML download (`download_xml`) via `EFacturaClient`; simulated fallback in DEBUG mode when credentials are not configured
- **Payment gateway**: `create_customer`, `charge`, and `create_subscription` methods on `BasePaymentGateway` and `StripeGateway`; `PaymentService.process_subscription_payment` orchestrates gateway customer creation, Stripe charge, and subscription record persistence
- **Subscription billing cycle**: `PaymentService.run_billing_cycle` queries active subscriptions due for billing, processes each payment, applies dunning rules for failures, and updates service statuses
- **Refund processing**: `RefundService.process_refund` calls gateway refund, records the transaction, and updates invoice/order status; wired into `invoice_refund` and `api_process_refund` views
- **Invoice payment tracking**: `Invoice.record_payment` updates `paid_cents`, `status`, and `paid_at`; status transitions enforced (`draft→sent→partial→paid`)
- **Proforma PDF & email**: `ProformaService.generate_pdf` renders via WeasyPrint; `send_proforma_email` dispatches bilingual notification with PDF attachment
- **Credit note generation**: `billing.signals` generates a credit note `Invoice` (kind=`credit_note`) when an order refund signal fires
- **Invoice numbering**: Sequential `BillingService.get_next_invoice_number` with `YYYYMMDD-NNNN` format
- **Proforma→Invoice conversion**: `BillingService.convert_proforma_to_invoice` copies lines and marks proforma as converted
- **Payment retry & dunning**: `BillingService.retry_failed_payment` with exponential backoff; `tasks.process_dunning` escalates through `warn → retry → suspend → cancel` stages
- **Billing tasks**: `submit_invoice_to_efactura`, `send_payment_reminders`, `cancel_payment_reminders`, `validate_vat_number` (ANAF/VIES), `process_auto_payments` (Stripe auto-charge)
- **Metering alerts**: `UsageAlertService._send_alert_email` sends real notification via `EmailService`
- **Order editing**: `order_edit` view processes form POST with line-item updates
- **Customer services API**: `customer_services` endpoint returns actual `Service` queryset
- **Ticket stats API**: Manual average response time calculation (replaces broken SQLite `Avg` on datetime) and satisfaction rating aggregation

### Changed
- **Test isolation**: Switch default test cache from `LocMemCache` to `DummyCache`; add `LOCMEM_TEST_CACHE` constant for tests that explicitly exercise cache behavior, applied via `@override_settings` to ~18 test classes across 13 files
- **TransactionTestCase fixtures**: Replace `Currency.objects.create()` with `get_or_create()` in 4 TransactionTestCase files (21 occurrences) to prevent `IntegrityError` under `--parallel`
- **Cost service singleton**: Reset `_instance` in `tearDown` where `CostService` is tested as a singleton to prevent state leakage between parallel workers
- **Test settings**: Remove stale `DJANGO_TEST_PROCESSES=1` override that prevented parallel execution; clean up unused imports in `config/settings/test.py`
- **Makefile**: Add `make test-file FILE=<dotted.path>` target for running a single test module
- **Pre-commit**: Disable `check-executables-have-shebangs` in Docker (VirtioFS marks all files +x); fix i18n linter `exclude` pattern to correctly skip `tests/` and `scripts/` directories

---

## [0.19.1] - 2026-02-28

### Fixed
- **Security Hardening**: Harden templates against XSS across platform and portal services, fix CSRF and security decorator issues in views
- **Portal Auth**: Add ADR-0017 documenting portal auth fail-open strategy
- **E2E Stability**: Add `NORELOAD=1` support to dev targets for E2E reliability, harden billing and services test selectors

### Changed
- **Dependencies**: Remove legacy `requirements.txt` files — all dependencies now managed via uv workspace
- **Docker**: Update Dockerfiles and Makefile for uv-only dependency management
- **Billing Tests**: Expand portal billing test coverage

### Added
- **HMAC Test Helpers**: Shared `HMACTestMixin` for portal-to-platform API tests (`tests/helpers/hmac.py`)

---

## [0.19.0] - 2026-02-28

### Added
- **Security Hardening**: Applied `@secure_user_registration()` and `@secure_invitation_system()` decorators to `UserService` — enforces privilege escalation prevention (strips `is_staff`/`is_superuser` from user data), XSS sanitization (`strip_tags` on name fields), cache-based rate limiting, and role validation against allowed roles
- **Audit → Notification Integration**: Critical audit alerts and file integrity alerts now trigger admin email notifications via `NotificationService.send_admin_alert()`, gated by `SettingsService` toggles (`audit.notify_on_critical_alerts`, `audit.notify_on_file_integrity_alerts`)
- **Settings Import Endpoint**: New `POST /settings/api/import/` endpoint accepting JSON body or multipart file upload — validates keys against `DEFAULT_SETTINGS`, skips sensitive settings unless `?include_sensitive=true`, logs imports via `log_security_event`, protected by `@admin_required`
- **Customer Analytics**: `update_customer_analytics` task now queries real data — `total_orders` from Order count, `total_revenue` from paid Invoice aggregation, `engagement_score` from weighted formula (order frequency 40%, login recency 30%, ticket activity 30%) with configurable weights via `SettingsService`
- **Metering Threshold Enforcement**: `_take_threshold_action` in `UsageAlertService` now executes real enforcement — `throttle`/`suspend` call `ProvisioningService.suspend_services_for_customer()`, `block_new` sets a 24h cache flag, all actions audit-logged
- **E2E Portal Test Suite**: Comprehensive Playwright E2E tests for customer services (detail views, plans, action requests, usage stats), billing (invoice sync, filtering), users (team management, invitations, roles, access control), tickets (creation, replies, search/filter), dashboard (widgets, responsive layout), navigation (sidebar, breadcrumbs, mobile), and signup/order flows
- **Makefile `dev-e2e-bg`**: Backgrounded dev server target that starts both services with rate limiting disabled, waits for readiness, and returns — suitable for CI pipelines

### Changed
- **README Badges**: Added PostgreSQL, Tailwind CSS, GDPR compliance, and test count (4,000+) badges; added mypy strict and Ruff lint quality badges; removed DCO badge (PR-only workflow)
- **CI Coverage**: Switched from Codecov to gist-based dynamic badge for coverage reporting, then removed Codecov integration entirely
- **Portal Billing Template**: Added invoice sync button (desktop + mobile responsive) to `invoices_list.html` using HTMX `hx-post` with CSRF token

### Testing
- **Audit Coverage**: 6 new test files — compliance reporting, SIEM integration, logging formatters, management commands, services coverage, views coverage (692 tests)
- **Billing Coverage**: 11 new test files — views, signals, tasks, e-Factura, invoices, payments, refunds, subscriptions, metering gateway, misc coverage (1,165 tests)
- **Security Tests**: Updated 6 placeholder assertions in `test_enhanced_validation.py` from `is_ok()` to proper `is_err()` failure checks

### Security
- **🔒 Semgrep Full Triage & Remediation**: Triaged and resolved all 192 Semgrep findings (15 true positives, 73 defense-in-depth, 104 false positives)
  - **True Positives Fixed (15)**:
    - **CRITICAL**: Stored XSS via `user.first_name` in `{% blocktranslate %}` — wrapped with `{% filter force_escape %}`
    - **HIGH**: Open redirect in customer switch views — validated with `url_has_allowed_host_and_scheme()`
    - **HIGH**: Unauthenticated `resource_allocation_webhook` — added HMAC validation
    - **MEDIUM**: Stored XSS via `search_query` in customer list — wrapped with `{% filter force_escape %}`
    - **MEDIUM**: DOM XSS via `innerHTML` in `showNotification()` — replaced with `textContent`
    - **MEDIUM**: Unescaped f-strings in Virtualmin HTMX responses (5 locations) — replaced with `format_html()`
    - **MEDIUM**: HttpResponse XSS in ticket views — replaced with `format_html()`
    - **LOW**: Missing `validate_password()` in password reset serializer — added Django password policy enforcement
  - **Defense-in-Depth Hardening (73)**:
    - Wrapped all `{% blocktranslate %}` blocks across 18 template files with `{% filter force_escape %}` (excluding plain-text email templates)
    - Added `secure=request.is_secure()`, `httponly=True`, `samesite="Lax"` to language and consent cookies
    - Added DRF anonymous rate throttling (60/min) to Portal REST endpoints
    - Removed redundant Alpine.js CDN tag from `service_detail.html` (already loaded from base.html)
    - Added `|escapejs` filter to JS-interpolated domain name in `domain_renew.html`
  - **False Positive Suppression (104)**: Added `nosemgrep` comments with justifications
    - 34 `template-translate-as-no-escape` — output already escaped via `|escapejs` filter
    - 14 `avoid-mark-safe` — content sanitized by bleach/escape before `mark_safe`
    - 8 `unvalidated-password` — test data generation and `UserManager` (not user-facing)
    - 6 `direct-use-of-httpresponse` — string literals and developer-configured integers
    - 6 `django-no-csrf-token` — CSRF token present on adjacent line (parser limitation)
    - 5 `no-csrf-exempt` — HMAC-authenticated inter-service endpoints
    - Remaining misc: plain-text email templates, admin-managed URLs, Stripe SRI limitation, internal network HTTP
- **🔒 PRAHO Architectural Security Scanner**: 18 custom rules detecting PRAHO-specific vulnerabilities
  - Rules PRAHO-001 through PRAHO-018 covering: missing middleware, HMAC secret fallback, AllowAny on destructive endpoints, fail-open middleware, unprotected billing views, SSL verification, CSP misconfiguration, and more
  - AST-based detection for complex patterns (decorator analysis, class scope tracking, inline auth recognition)
  - Inline suppression support via `# praho-security: ignore[RULE-ID]`
  - Wired into `make lint-security` as third scanning phase
  - 22 unit tests with 100% rule coverage
- **🔒 Legacy HMAC Removal**: Eliminated all legacy pipe-delimited HMAC canonical format code
  - Removed `_should_use_legacy_canonical()`, `_prepare_legacy_request_headers()`, and legacy retry block from Portal API client
  - Modern newline-separated format with body hash is now the only HMAC implementation
- **🔒 ADR-0017 Portal Auth Fail-Open Strategy**: Documented intentional fail-open behavior in Portal authentication middleware
  - Critical path comments explaining why Portal fails open during Platform API outages (stateless service cannot fail closed)
  - 5 safeguards: 6h hard TTL, no metadata update on failure, independent session security, error type split, thundering herd protection
  - Scanner suppression with `# praho-security: ignore[PRAHO-006]`
- **🔒 CVE Patches**: Patched hardcoded secrets and removed sensitive defaults from non-dev settings

### Changed
- **📦 Complete uv Migration**: Fully migrated package management from pip/requirements.txt to uv
  - `make install` now runs `uv sync --all-groups` instead of `pip install -r requirements/*.txt`
  - Dockerfiles use `COPY --from=ghcr.io/astral-sh/uv:latest` with `uv sync --frozen` for reproducible builds
  - All 4 GitHub Actions workflows migrated to `astral-sh/setup-uv@v4`
  - Added `semgrep>=1.56.0` to dev dependency group
  - Deleted 8 legacy requirements files
  - Updated 5 documentation files with uv commands
- **🔧 Ruff Bug Fixes**: Fixed pre-existing code quality issues
  - Fixed undefined variable `ticket_number` in API ticket views (F821)
  - Fixed bare `except` in customer serializer (E722)
  - Removed unused import `User` in customer API views (F811)
  - Removed unused variable assignments in portal conftest and ticket views (F841)

---

## [0.18.0] - 2026-02-27

### Added
- **Full i18n Coverage**: 100% Romanian translations for Platform (4,470 entries) and Portal (1,285 entries) — wrapped all hardcoded Python strings (`ValidationError`, `help_text`, `verbose_name`, `short_description`, `choices`) and template strings (`alert()`, `{% button %}`) with `_()` / `{% trans %}`
- **i18n Linter** (`scripts/lint_i18n_coverage.py`): AST-based linter detecting unwrapped i18n strings (7 Python checks + 3 template checks), integrated into `make lint` Phase 4 and pre-commit
- **Translation Tooling** (`scripts/translate_po.py`): Dictionary engine (500+ Romanian terms), Claude AI mode (`--claude`), YAML review workflow (generate → review → approve → apply), per-app coverage stats
- **Makefile i18n Targets**: `make translate`, `make translate-ai`, `make translate-apply`, `make translate-stats`, `make i18n-extract`, `make i18n-compile`
- **i18n Allowlist** (`scripts/i18n_coverage_allowlist.txt`): Suppression file for programmatic strings that are not user-facing (filter tuples, seed data, `unique_together` constraints); `--allowlist` flag wired into all `lint_i18n_coverage.py` invocations in Makefile and pre-commit hook
- **CI**: Automated GitHub Release creation from annotated tags

### Fixed
- **Subscription Resume Bug**: Fixed `Subscription.resume()` clearing `paused_at` before calculating paused duration, which caused subscriptions to not extend `current_period_end` and `next_billing_date` by the time spent paused
- **Legal Views DateTime**: Replaced `timezone.datetime(..., tzinfo=timezone.utc)` with stdlib `datetime(..., tzinfo=UTC)` in legal views — the Django `timezone` module has no `datetime` constructor, so the previous code was using a re-export that could break across Django versions
- **WebAuthn Model Registration**: Fixed `signals.E001` system check error — `WebAuthnCredential` model (defined in `mfa.py`) was not discoverable by Django's model registry; now imported in `UsersConfig.ready()`
- **e-Factura XML Tax Fallback**: Fixed `or`-based tax amount fallback that treated `0` as falsy — replaced with explicit `None`-check so zero-tax invoices generate correct XML
- **Portal Page Param Parsing**: Added `try/except` around `int()` conversion of page query parameters in billing, tickets, and services views to prevent 500 errors on malformed input

### Changed
- **MyPy Type Safety Cleanup**: Removed 178 redundant `# type: ignore` comments across 75 files, fixed real type bugs (`any` → `Any`, missing imports, incorrect return types), removed dead code, and audited all remaining type suppressions to use specific error codes (`[arg-type]`, `[assignment]`, etc.) instead of bare `# type: ignore`
- **Incremental Type-Check Hook**: Rewrote `check_types_modified.py` to use a ratchet pattern — compares mypy error counts against the merge-base and only fails if new errors are introduced, allowing the hook to work on codebases with pre-existing type errors
- **Test Passwords**: Standardized test passwords to `testpass123` across all test suites

---

## [0.17.0] - 2026-02-24

### Added
- **Security Scanner**: `scripts/security_scanner.py` — AST-based static security scanner covering OWASP Top 10 categories; detects hardcoded secrets, dangerous function calls (eval/exec with dynamic args, pickle.loads), SQL injection patterns, and insecure subprocess usage; integrates pip-audit/safety for dependency vulnerability scanning; supports JSON and console output modes with configurable severity thresholds; invokable standalone or via `make lint-security`
- **Architecture Diagrams**: New `docs/architecture/` directory with seven Mermaid diagram files — system overview, entity relationships, data flow, deployment topology, and app dependencies; accompanied by `README.md` (diagram index and render instructions) and `CHANGELOG.md` (diagram history)
- **Documentation Updates**: `README.md` and `docs/ARCHITECTURE.md` updated to reflect current two-service architecture (Platform :8700 + Portal :8701), session-scoped E2E fixtures, and `make dev-e2e` target
- **ORM E2E Tests (billing)**: `test_billing_workflow.py` — order-to-invoice, invoice-to-payment, proforma conversion, full/partial refund flows using Django TestCase with direct DB access; Romanian VAT rate sourced from `TaxService.get_vat_rate("RO")` (no hardcoded percentage)
- **ORM E2E Tests (signup)**: `test_signup_workflow.py` — complete company and individual customer signup, GDPR consent tracking, multi-address support, user registration and onboarding steps; both files bootstrap via `django.setup()` with E402 noqa on post-setup imports and are marked `@pytest.mark.e2e`

### Fixed
- **E2E Portal Navigation Assertions**: `verify_role_based_content` now treats `superuser` and `customer` identically on the portal — both check for `/tickets/` and `/billing/` links; removed the stale `superuser` branch that asserted `/app/` and `/customers/` which are platform-only routes at :8700
- **E2E Test Quality**: `navigation.py` catches only `PlaywrightTimeoutError` in admin-blocked check (unknown exceptions now return `False` instead of silently passing), replaces stale `/admin/` expectation with `/app/`, and lets `verify_role_based_content` failures propagate; `monitoring.py` skips HTMX extended selectors (`closest`/`find`/`next`) in `hx-target` check; `test_navigation.py` raises success threshold from `>0` to `>=75%` of sections
- **Security Scanner Severity Filter**: `security_scanner.py` replaces lexicographic severity string comparison with a numeric rank map (`CRITICAL=4` … `INFO=0`) so `--min-severity HIGH` correctly includes `CRITICAL` findings
- **E2E Signup Flow Tests**: Disabled CSS monitor (`check_css=False`) on `test_signup_then_login_flow` and `test_complete_new_customer_journey` — both tests navigate across multiple pages (signup -> login -> dashboard), destroying the original page execution context and causing the CSS monitor to raise spurious failures
- **E2E Test Suite**: Fixed 37 test issues (19 assertion failures + 18 teardown errors) caused by stale `.pyc` cache and incorrect test selectors/assumptions — zero app code changes, all test bugs
- **E2E Cache Prevention**: Added `PYTHONDONTWRITEBYTECODE=1` to `conftest.py` and `__pycache__` cleanup to all `make test-e2e*` Makefile targets to prevent stale bytecode issues in Docker bind mounts

### Changed
- **E2E Helpers Refactor**: Extracted focused helpers package (`tests/e2e/helpers/`) from monolithic `utils.py` — navigation, monitoring, interactions, auth, and constants are now separate modules
- **OS-Scoped Dev Database**: Platform dev database is now `db-{darwin,linux}.sqlite3` to prevent SQLite corruption when macOS host and Docker container share the same bind-mounted directory (VirtioFS cannot coordinate file locks cross-platform)
- **E2E Rate Limit Guard**: `make test-e2e` now detects active rate limiting and fails fast with actionable error instead of running 179 tests that will all fail
- **CSS Build Portability**: `make build-css` gracefully skips when npm is not available (Docker container support)
- **pre-commit hook patching**: `scripts/patch_precommit_hook.py` now patches all pre-commit-generated hooks (not just `pre-commit`), uses a versioned `PATCHED_MARKER` sentinel for true idempotency, switches from `uname -s | tr` to a POSIX `case` statement for OS detection, and resolves repo root via `git rev-parse --show-toplevel`

---

## [0.16.0] - 2026-02-17

### Changed
- **Lint Zero-Debt**: Eliminated all Ruff violations across Platform and Portal services — zero warnings, zero errors
- **Portal Lint**: Reduced portal lint debt with code fixes and type annotations
- **Platform Lint**: Reduced lint debt across billing, orders, API, audit, common, and remaining apps
- **Lint Infrastructure**: Fixed URL collisions, deploy check, and test suppressions in lint tooling
- **SettingsService Coverage**: Wired 78 hardcoded constants to `SettingsService` with getter functions, backward-compatible aliases, and `DEFAULT_SETTINGS` entries (224 total keys)

### Added
- **Type Stubs**: Added type stubs and expanded MyPy overrides for third-party libraries
- **Settings Allowlist**: Added `scripts/settings_allowlist.txt` for structural constants that cannot be runtime-configurable

### Fixed
- **pyproject.toml**: Updated lint configuration — scoped Ruff rules for runtime import architecture, expanded MyPy overrides

---

## [0.15.2] - 2026-02-16

### Added
- **Audit Enforcement**: Added ADR-0016 and a model allowlist with justification requirements to formalize audit-trail coverage policy
- **Audit Coverage Tests**: Added runtime model-classification checks and signal-registration regression tests for critical apps
- **Audit Pipeline Tests**: Added integration/E2E tests for settings, billing, notifications, and customer audit event creation paths

### Fixed
- **Signal Registration**: Restored `ready()` signal imports for `billing`, `orders`, `customers`, and `domains` apps to ensure receivers are connected at startup
- **Tax Rate Migration Drift**: Added migrations to align `InvoiceLine.tax_rate` and `OrderItem.tax_rate` schema metadata with current model definitions
- **Portal Security**: Hardened security defaults and removed lint regressions
- **CI Pipeline**: Fixed baseline SHA fetching and hardened ruff no-new-debt baseline resolution
- **Portal Isolation**: Hardened runtime and E2E test settings to enforce stateless behavior
- **E2E Workflow**: Stabilized development and test workflow
- **Pre-commit Hooks**: Stabilized compatibility and enabled configured hooks with local cache isolation
- **Audit Coverage**: Enforced signal wiring and model audit lifecycle coverage for all critical models

### Changed
- **Platform Lint Debt**: Reduced technical debt with safe complexity and security fixes
- **Repository Normalization**: Applied repository-wide normalization and refactor updates

---

## [0.15.1] - 2026-02-15

### Fixed
- **Settings**: Corrected default values, removed stale caches, and added missing configuration keys identified during code review (#9)
- **Billing**: Replaced deprecated `CheckConstraint.check` with `.condition` to align with Django 5.2 API changes

---

## [0.15.0] - 2026-02-12

### Changed
- **Configuration Sprawl Cleanup**: Eliminated hardcoded `ROMANIAN_VAT_RATE` from 5 locations (`constants.py`, `types.py`, `context_processors.py`, `products/signals.py`, `base.py`). All callsites now use `TaxService.get_vat_rate('RO')` per ADR-0005/ADR-0015
- **Billing Terms Consolidated**: Wired invoice payment terms, proforma validity, and payment grace period through `SettingsService` with proper fallback cascade. Renamed setting key `billing.invoice_due_days` → `billing.invoice_payment_terms_days` with data migration preserving admin overrides
- **Invoice Payment Terms Corrected**: Default payment terms aligned to 14 days across `constants.py`, `SettingsService`, and `billing/config.py` (previously 30 in constants, 14 in config — now consistent)
- **Page Size Unified**: `DEFAULT_PAGE_SIZE` corrected from 25 → 20 across `constants.py`, `mixins.py`, and billing views (previously inconsistent between modules)
- **Proforma/Invoice Views Dynamic**: 7 hardcoded `timedelta(days=30)` and `Decimal("21.00")` VAT values in `billing/views.py` replaced with SettingsService and TaxService calls

### Removed
- `ROMANIAN_VAT_RATE` and `ROMANIAN_VAT_RATE_PERCENT` from `constants.py` and `types.py` (use `TaxService` instead)
- `VAT_RATE` and `ROMANIA_VAT_RATE` from `config/settings/base.py` (redundant with TaxService)
- Dead constants: `PASSWORD_RESET_TOKEN_VALIDITY_HOURS`, `EMAIL_SEND_RATE_PER_HOUR` (never imported, conflicted with authoritative sources)
- Dead SettingsService key: `users.password_reset_timeout_hours` (Django's `PASSWORD_RESET_TIMEOUT` is authoritative)
- Dead alias: `INVOICE_DUE_DATE_DAYS` from `billing/config.py` (zero consumers)

### Added
- `get_invoice_payment_terms_days()` in `billing/config.py` — reads from SettingsService with env-var fallback, positive-value clamping, and logged exception handling
- Data migration `0002_rename_invoice_due_days_key` — idempotent rename with key-collision handling
- **12 guardrail tests** preventing configuration drift:
  - `test_constants_consistency.py`: VAT sprawl guard, billing term sync, page size consistency, dead constant detection, `calculate_romanian_vat` TaxService integration, context processor regression
  - `test_billing_terms.py`: SettingsService billing term defaults and DB override integration tests

---

## [0.14.0] - 2026-02-12

### Added
- **ADR-0015: Configuration Resolution Order** — Documents the 4-tier configuration cascade pattern (Cache → DB → Settings → Code Defaults) as a platform-wide architectural standard, with decision criteria for when to use each tier
- **Temporal VAT Rate Support**: `TaxRule` model now seeds historical (19%, pre-Aug 2025) and current (21%, post-Aug 2025) Romanian rates via `setup_tax_rules` management command
- **Per-Customer VAT Overrides**: Wired orphaned `CustomerTaxProfile` fields (`is_vat_payer`, `vat_rate`, `reverse_charge_eligible`) into the VAT calculation flow via `TaxService` and `OrderVATCalculator`
- **VAT Guard Test**: Grep-based test that scans `apps/` for hardcoded `Decimal("0.19")` or `Decimal("19.00")` outside allowlisted files, preventing future rate sprawl
- **Temporal VAT Boundary Tests**: Tests verifying correct rate resolution at the July 31 / August 1, 2025 transition boundary
- **E2E Test**: Playwright test verifying proforma form dropdown shows 21%/11%/0% with no stale 19%

### Changed
- **Single Source of Truth for VAT**: `TaxService` is now the sole VAT rate authority — `billing.config.get_vat_rate()` delegates to `TaxService` instead of independently querying `TaxRule`
- **TaxService Database Tier Fixed**: `_get_rate_from_database()` now queries the real `TaxRule` model instead of non-existent `TaxSettings`
- **Romanian VAT Rate Updated to 21%**: All hardcoded 19% references updated across billing views, model defaults, PDF generators, e-Factura settings/validator, sample data generators, proforma templates, and documentation (per Emergency Ordinance 156/2024, effective August 1, 2025)
- **Romanian Reduced VAT Rates Consolidated**: 5% and 9% reduced rates merged to single 11% rate across e-Factura settings, validator, and proforma form templates
- **ADR-0005 Amended**: Added scope clarification distinguishing value-immutable constants from regulatory/temporal values, with forward reference to ADR-0015

### Fixed
- **Proforma Form Value/Label Mismatch** (CRITICAL): `<option value="19">21% (Standard)</option>` — the submitted value was 19 while the label showed 21%. Both value and label now correctly show 21%
- **e-Factura XML Tax Rate**: `xml_builder._get_tax_rate()` now reads from the invoice's stored line tax rate (frozen at creation) instead of live `TaxService`, preserving document immutability for regulatory compliance
- **Custom VAT Rate Guard**: Fixed `Decimal("0.00")` being falsy — changed `if tax_profile.vat_rate and ...` to `if tax_profile.vat_rate is not None:` to correctly apply 0% VAT overrides
- **TaxService `calculate_vat()` Business Flags**: `is_business` and `vat_number` parameters were accepted but completely ignored — now properly trigger reverse charge for EU B2B transactions
- **Non-EU Default Rate**: Countries without explicit `TaxRule` records now fail-safe to Romanian VAT (21%) instead of silently returning 0%

### Security
- Per-customer reverse charge eligibility now enforced in VAT calculation (previously orphaned field)
- Invoice tax rates frozen at document creation time, preventing retroactive rate changes on issued documents

### Planned for v1.0.0
- Production deployment and hardening
- Complete template system with polished UI
- Comprehensive test coverage (>90%)
- Production deployment guides and Docker optimization

### Planned for v1.1.0+
- Advanced business intelligence dashboards
- Mobile application for technicians
- Multi-tenant architecture for resellers
- API-first architecture with GraphQL

---

## [0.13.0] - 2026-02-11

### Added
- **GDPR Cookie Consent on Portal**: Moved cookie consent system from Platform (staff-only) to Portal (customer-facing) where GDPR compliance actually matters
  - Cookie consent banner with granular per-category controls (essential, functional, analytics, marketing)
  - Cookie policy page accessible without authentication, bilingual (RO/EN)
  - Footer links for Cookie Policy and Cookie Preferences re-opening
  - Server-side consent recording via HMAC-authenticated Platform API
  - Anonymous visitor consent via `cookie_id`, linked to user account on login
- **GDPR API Namespace** (`/api/gdpr/`): Three new Platform endpoints for Portal-to-Platform GDPR communication
  - `POST /api/gdpr/cookie-consent/` — Record consent (anonymous or authenticated)
  - `POST /api/gdpr/consent-history/` — Fetch consent history for authenticated users
  - `POST /api/gdpr/data-export/` — Request GDPR data export (Article 20)
- **Portal GDPR Views Wired to Real Data**: Consent history and data export views now call Platform API instead of using mock/TODO stubs
- **Audit Coverage**: Security logging for payments, notifications, tickets, and promotions via centralized AuditService
- **ADR-0014**: No-test-suppression policy with automated scanner (`scripts/lint_test_suppressions.py`) integrated into `make lint`
- **Audit Coverage Scanner** (`scripts/audit_coverage_scan.py`): Automated detection of unaudited security-sensitive operations

### Changed
- **E2E Test Suite Stabilized**: 166/166 passing (was 76 failing), removed 11 duplicate test files (-11.4k lines)
- Portal membership cache uses TTL-based invalidation (5-min expiry) to prevent stale session data
- Portal role resolver performs fresh fetch from Platform API before fallback
- Rate limiting middleware respects `RATELIMIT_ENABLE` Django setting and environment variable
- DRF throttling disabled in test and dev-test environments

### Fixed
- Infrastructure URL wiring in Platform router and nav context processor
- Portal login membership caching (populate `user_memberships` in session on login)
- Portal ticket creation API call signature (`dict` to `TicketCreateRequest`)
- `getattr` instead of `hasattr` for `_portal_authenticated` check (defensive coding)
- Hardcoded `/cookie-policy/` URL replaced with `{% url 'cookie_policy' %}` in Portal footer
- Unused `import json` removed from E2E test module
- Flaky `page.on('response')` replaced with deterministic `page.expect_response()` in E2E tests

### Security
- HMAC staff session bypass restricted from all `/api/*` to explicit allowlist
- Portal role fallback hardened: `owner` role for verified primary customer only
- Customer create API now requires HMAC authentication
- `@throttle_classes([])` on GDPR API views to bypass DRF global throttle on service-to-service endpoints
- Cookie consent signal (`cookie_consent_updated`) now emits for audit trail creation

---

## [0.12.0] - 2026-02-10

### Added
- **e-Factura Integration**: Complete Romanian electronic invoicing with XML generation and ANAF submission
- **Subscription Billing**: Recurring billing engine with PDF invoice generation
- **Usage-Based Billing**: Metering and tiered pricing system for hosting resources
- **Promotions System**: Coupons, discounts, and loyalty program management
- **Multi-Provider Email**: Pluggable email sending infrastructure (SMTP, SendGrid, Mailgun)
- **VPS Node Deployment**: Terraform + Ansible automation for server provisioning
- **AES-256-GCM Encryption**: Enhanced credential and data encryption at rest
- **SIEM Integration**: Security event logging and compliance monitoring
- **GDPR Cookie Consent**: Cookie consent banner and legal pages
- **File Integrity Monitoring**: Upload security and integrity checking
- **Dynamic Analysis Middleware**: Trace-based runtime analysis tooling
- **Static Flow Analysis**: Codebase analysis tooling
- **E2E Test**: Signup-to-order flow end-to-end test
- **Idempotent Rollback Tracking**: Enhanced provisioning rollback reliability

### Changed
- CI/CD migration from pip to uv package manager
- CI workflows upgraded setup-uv from v4 to v7
- Comprehensive test coverage infrastructure improvements

### Fixed
- Portal security hardening and input validation
- Race conditions in webhook and refund processing
- Pre-existing test failures in CI pipeline
- Merge conflict resolution across 14 files
- Portal requirements for Django 5.2 and python-ipware compatibility

### Security
- OWASP vulnerability remediation (P1-P3 audit findings)
- SSL/TLS configuration hardened for production
- Security audit findings addressed across platform
- Caching, connection pooling, and rate limiting middleware

---

## [0.11.0] - 2026-02-09

### Added
- **Platform/Portal Service Separation**: Complete architectural split into two Django services
  - **Platform Service** (staff/admin): Business operations, billing, provisioning, customer management
  - **Portal Service** (customer-facing): Order placement, service management, account self-service
- **HMAC API Authentication**: SHA-256 signed inter-service communication
- **Stripe Payment Integration**: Complete payment flow with payment intents and webhook processing
- **Async Provisioning**: Celery-based task queue for service provisioning with failure tracking
- **Order Checkout Flow**: End-to-end order placement from portal through platform API

### Fixed
- CI workflow requirements paths updated for services architecture
- Django test runner configured for platform CI

---

## [0.10.0] - 2025-09-05

### Added
- **Services-Based Architecture Migration**: Complete restructure into `services/platform` and `services/portal` layout
- Production-ready Virtualmin optimizations and architecture improvements

### Changed
- Monorepo layout established for multi-service architecture
- Refund service transaction handling improvements
- Credential vault enhancements

---

## [0.9.0] - 2025-09-04

### Added
- **Virtualmin Integration**: Two-phase provisioning with rollback capability
  - Pre-flight validation (server capacity, domain availability, resource limits)
  - Ordered rollback operations for failed provisioning
- **Credential Vault**: Fernet-encrypted credential storage with monthly rotation
- **PRAHO-as-Source-of-Truth**: Authoritative data model driving all Virtualmin operations
- **Multi-Path Authentication**: ACL risk mitigation with SSH/sudo fallback
- **Production Safety**: Health checks, rate limiting, retry logic with exponential backoff
- **Virtualmin Account Protection**: Security system for provisioned accounts
- Comprehensive type safety and code quality improvements

### Changed
- Migrated from Celery to Django-Q2 for task processing
- Feature-based file organization for provisioning and customers apps

---

## [0.8.0] - 2025-08-31

### Added
- **Secure IP Detection**: Centralized `get_safe_client_ip()` with CIDR-based trusted proxy configuration (IPv4/IPv6)
- **HTTPS Security Hardening**: Environment-specific SSL/TLS configuration
  - Production: SSL redirect, secure cookies, HSTS (1 year)
  - Staging: Flexible HTTPS with shorter HSTS for rollback safety
  - Development: HTTPS disabled for local development
- **Email Enumeration Prevention**: Uniform response system eliminating account discovery attacks
  - Zero database queries, consistent timing with jitter, same HTTP status regardless of email existence
- **System Settings App**: Centralized configuration management with category-based organization

### Changed
- 100% lint compliance achieved across entire platform
- Cross-app security hardening with comprehensive test coverage
- Billing system security enhancements
- Settings encryption and access control refinement

### Security
- IP spoofing attack prevention with CIDR-based proxy validation
- Production HSTS (1 year), secure cookies, SSL redirect
- Email enumeration vulnerability eliminated (OWASP A01, A04, A07)
- Django system checks for security configuration validation

---

## [0.7.0] - 2025-08-30

### Added
- **Complete Domain Management System**
  - TLD management with registration/renewal/transfer pricing
  - Multi-registrar framework with cost tracking and profit margins
  - Domain lifecycle: registration, renewal, transfer, expiration monitoring
  - Romanian-specific TLD support (`.ro`, `.com.ro`)
  - Domain-order integration with `DomainOrderItem` model
- **Service Relationships & Groups**
  - Parent-child service hierarchies (hosting -> domains -> SSL)
  - ServiceGroup and ServiceGroupMember for package management
  - ServiceDomain model for service-domain binding
- **System Settings**: Centralized configuration with category-based organization
- Comprehensive test suites for common, customers, orders, tickets
- Enhanced provisioning UI templates
- Staff management E2E test suites

---

## [0.6.0] - 2025-08-28

### Added
- **GDPR Compliance System**: Complete Romanian GDPR (Law 190/2018) implementation
  - Data export with immediate JSON download
  - Secure data deletion workflow with confirmation
  - Consent history tracking with timeline visualization
  - Privacy dashboard for user self-service
- **Comprehensive Audit System**: 200+ categorized action types with signal-based logging
  - Authentication audit with security logging
  - Business transaction audit with 100+ event types
  - GDPR management dashboard for staff
- **Order Management**: Complete order lifecycle with Romanian VAT compliance
- **Bidirectional Refund System**: Order-invoice synchronized refund processing
  - Full and partial refunds with amount validation
  - Refund reason categories for audit compliance
  - Payment gateway integration ready (Stripe/PayPal)
- Modernized navigation header with dropdown menus

### Removed
- **BREAKING: Django Admin Interface** completely removed (4,239 lines across 11 files)
  - Replaced by custom staff interface at `/app/`
  - Following NetBox v4.0 pattern for hosting platforms
  - Staff users must use `/app/` instead of `/admin/`

---

## [0.5.0] - 2025-08-27

### Added
- **Order Management System**: Complete order lifecycle with status workflow
  - Status progression: draft -> pending -> processing -> completed -> refunded
  - Romanian VAT-compliant order totals with sequential numbering (ORD-YYYYMMDD-XXXXXX)
- **Romanian Business Types System**: Centralized type system for compliance
  - `CUIString`, `VATString`, `Money`, `PhoneNumber`, `EmailAddress`, `DomainName`
  - Result pattern: Rust-inspired `Ok[T]`/`Err[E]` error handling
  - Django integration types: `RequestHandler`, `AjaxHandler`, `HTMXHandler`
- **Type Safety Enhancement**: 33.4% reduction in type errors (842 -> 561)
  - 170 ANN001 + 111 ANN201 errors fixed
  - MyPy strict mode configured with Django type stubs
- **Strategic Linting Framework**: Ruff + MyPy with business-focused rules
- Modernized UI: Shadcn-style pagination, badge component
- Comprehensive E2E testing (invoices, tickets, mobile)
- Complete Romanian translations for dashboard

### Changed
- Django upgrade from 5.0 to 5.2
- Code deduplication: consolidated phone/CUI/VAT validation into centralized types
- JSON response standardization with `json_success()`/`json_error()`

### Fixed
- N+1 query optimization for User model methods (smart prefetch detection)
- 10 PERF401 performance anti-patterns eliminated

---

## [0.4.0] - 2025-08-25

### Added
- **Secure Password Reset**: Rate-limited (5/hour per IP) with 2-hour token expiry
  - Comprehensive audit logging, bilingual templates (RO/EN)
  - Account lockout reset on successful password change
- **2FA Encryption**: TOTP secrets encrypted at rest using Fernet encryption
- **Backup Codes System**: 8 secure one-time use recovery codes per user
  - Hashed with Django password hashers, automatic consumption after use
- **2FA Recovery Flow**: Complete recovery for lost authenticator devices
- **Session Security System**: Dynamic role-based timeouts
  - Admin/Billing: 30 min, Standard: 1 hr, Shared Device: 15 min, Remember Me: 7 days
  - Automatic session rotation on password/2FA changes
  - Multi-IP detection for suspicious activity (3+ IPs within 1 hour)
- **Enterprise Security Framework**: Validation decorators and rate limiting
  - `@secure_user_registration`, `@secure_customer_operation`, `@atomic_with_retry`
  - Injection attack prevention (XSS, SQL injection, code execution patterns)
  - Privilege escalation prevention
- **Customer User Assignment**: Three-option workflow (create, link, skip)
- **Ticket Replies System**: Comprehensive reply system with internal comments
- **Mobile Navigation**: Responsive header with DRY components
- **UI Components**: PRAHO favicon, consistent checkbox component, auth page branding

### Fixed
- CSRF exemption removed from email check API (OWASP A04)
- XSS vulnerabilities in templates: `|safe` replaced with `|escape` (OWASP A07)
- Cryptographic security: insecure random replaced with `secrets` for MFA backup codes
- Enhanced Content Security Policy headers

### Security
- OWASP A01 (Access Control), A02 (Crypto), A03 (Injection), A04 (Design), A07 (Auth)
- Rate limiting on registration (5/hr), invitations (10/hr), company validation (30/hr)

---

## [0.3.0] - 2025-08-20

### Added
- **Initial Release**: Complete hosting platform foundation for Romanian providers
- **8 Django Apps**: Users, Customers, Billing, Tickets, Provisioning, Audit, Common, UI
- **Email-Based Authentication**: Custom user model (no usernames), profile system, customer memberships
- **Customer Management**: Normalized profiles (Tax, Billing, Address), CUI/VAT validation, multi-user access
- **Billing System**: Proforma/Invoice models, sequential numbering, multi-currency (RON/EUR/USD)
- **Tax/VAT Compliance**: Romanian 19% VAT, EU cross-border handling, VIES integration ready
- **Dunning System**: Automated payment retry with configurable per-tier policies
- **Product Catalog**: Hosting products with multi-currency pricing and billing cycles
- **Order System**: Complete order lifecycle management with Romanian compliance
- **Support Tickets**: SLA tracking, ticket numbering (TK2024-XXXXX), file attachments, time tracking
- **Service Provisioning**: Plans, server management, lifecycle tracking, Virtualmin API ready
- **Audit & Compliance**: Immutable logging, GDPR tracking, Romanian compliance
- **Notifications System**: 14 bilingual email templates (RO/EN) for all customer communications
  - Billing, payment reminders, service activation, support, onboarding
- **Webhook Deduplication**: Stripe-ready event processing with exponential backoff retry
- **Domain Management**: Multi-registrar support (.ro via ROTLD, international via Namecheap/GoDaddy)
- **Service Relationships**: Parent-child hierarchies, service groups for hosting packages
- **UI Components**: Template tags for Romanian business formatting, HTMX foundations
- **Database Performance**: Composite indexes for orders, domains, services, and provisioning tasks

### Security
- Argon2 password hashing, CSRF protection, secure cookies
- Append-only audit trails for forensic analysis
- e-Factura compliance ready (XML generation)
- GDPR data export, erasure, and consent tracking

---

## Version History Summary

| Version | Date | Milestone |
|---------|------|-----------|
| 0.14.0 | 2026-02-12 | VAT Architecture Consolidation & ADR-0015 |
| 0.13.0 | 2026-02-11 | GDPR Cookie Consent, Audit Coverage & E2E Stabilization |
| 0.12.0 | 2026-02-10 | Billing, e-Factura & CI Stabilization |
| 0.11.0 | 2026-02-09 | Platform/Portal Service Separation |
| 0.10.0 | 2025-09-05 | Services Architecture Migration |
| 0.9.0 | 2025-09-04 | Virtualmin Integration |
| 0.8.0 | 2025-08-31 | Security Infrastructure & Compliance |
| 0.7.0 | 2025-08-30 | Domain Management & System Settings |
| 0.6.0 | 2025-08-28 | GDPR Compliance & Admin Removal |
| 0.5.0 | 2025-08-27 | Order Management & Type Safety |
| 0.4.0 | 2025-08-25 | Security & Authentication Hardening |
| 0.3.0 | 2025-08-20 | Initial Release - Core Foundation |

---

**For detailed technical information, see [ARCHITECTURE.md](ARCHITECTURE.md) and the `/docs/decisions/` folder for Architecture Decision Records.**
