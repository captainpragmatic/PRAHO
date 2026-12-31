# ADR-0073: Customer SFTP on Virtualmin Nodes

## Status

**Accepted** — 2026-12-25 (#787). The node listener, its allowlist and the Platform side shipped first. The customer
side (section 9: the portal's File access section, Show, address detection, the owner email, ownership transfer and
the server-key notice) followed on 2026-12-30. Platform-mediated database export follows separately and will extend
this record. Not yet proven on a real host: the checks listed under "Proof".

## Date

2026-12-25

## Authors

PRAHO maintainers

## Context

Customers can't reach their files. Owners have `/bin/false` shells (ADR-0078), the admin sshd on 9876 admits only
the administrative networks and the operator keys, and ProFTPd is gone (node security decisions, 2026-10-28). The
plan was always "SFTP, with a per-account address allowlist", but a node shares one kernel, one `/home` and one
firewall between hundreds of tenants, so the listener has to be as narrow as the baseline around it:

- only the account owner, only into its own files, only from the networks it listed;
- revocation must not wait for Platform: an expired or removed grant has to stop working on the node itself;
- the listener must never run PAM's session stack: `pam_systemd` starts a `systemd --user` manager outside the chroot,
  and that manager runs units PHP can plant in `~/.config/systemd/user/`;
- a migration or restore must be able to take an account's access away before it touches the account's files;
- whatever the node reports about all this is evidence Platform judges, never a claim it trusts.

## Decision

### 1. A capability profile, never dropped

A new family, `virtualmin-web-only-v4`, `v4+crowdsec-v1` and `v4+lab-v1`, adds `has_customer_sftp` on top of the
tenant baseline (#772 treats v4 as tenant; the CrowdSec variant keeps CrowdSec). New nodes still default to v3;
operators move a node by the reviewed hardening of ADR-0078 §6. The playbooks read one shared profile list
(`playbooks/vars/node_security_profiles.yml`) and a test refuses a profile string anywhere else.

The capability is never dropped automatically: the selector refuses v4 → any profile without it, and an account move
from a v4 source to a target without it is refused for migration, restore elsewhere and component moves. Disaster
recovery is exempt: getting the site back matters more than SFTP. A recovered account keeps its entries, inactive,
and the staff view says "SFTP unavailable on this node". Customer SFTP needs a managed node deployment: an imported
server can't select v4, because Platform has no managed transport to its helper.

### 2. The listener

A second sshd, `sshd-sftp.service`, on port 2222, from `/etc/ssh/sshd_config_sftp`:

- `UsePAM no`, `PasswordAuthentication yes`, `PubkeyAuthentication no`, `AuthenticationMethods password`. sshd checks
  the shadow hash itself and still refuses `!`-locked and expired accounts; no PAM session, so no user manager;
- `ChrootDirectory /home`, `ForceCommand internal-sftp -d /%u`, `Subsystem sftp internal-sftp`;
- `PermitRootLogin no`, `DenyUsers root praho-*`; forwarding, agent, X11, tunnels, TTY and user rc all off;
- a static `AllowUsers praho-sftp-nobody@127.0.0.255/32` sentinel **before** the include, so an empty or lost include
  admits nobody (OpenSSH silently skips an `Include` that matches no file); an include that still parses but differs
  from the applied state is caught by the minute check;
- `Include /var/lib/praho/sftp/allow-users.conf`, one `AllowUsers user@cidr` token per line;
- `SyslogFacility LOCAL5`, so the admin sshd's CrowdSec scenarios never see 2222 failures.

Every start and reload first runs `praho-sftp-allow check --include`: the include must exist, be root 0600, hold only
canonical one-token lines, and no drift may be recorded. The unit stops with the default control-group kill, so a
stop ends every session. `Type=notify`: a start returns once sshd listens.

Hardening enables the unit (`praho_sftp_listener_enabled`, on by default since the migration fence below exists) and
writes `listener: true` to `/etc/praho-sftp/policy.json`; the helper starts it at the first clean apply, so a node
hardened before its first push reports it enabled and inactive. Platform accepts a push only when the helper reports
the listener active: stopped or disabled is a push failure the reconcile retries and the staff page shows.

**The shared `/home` chroot.** Every owner is chrooted to the same `/home` and starts in its own home. Isolation comes
from the modes ADR-0078 already keeps: `/home` is 0711 root:root and every home is 0750 owned by its account, so an
owner can't list `/` or open another home. The node check stops the listener when any entry under `/home` gains
"other" bits or an allowed home changes owner. A per-account chroot would need root-owned homes, which Virtualmin
doesn't support; the play refuses a node whose Virtualmin home layout differs (`home_format` empty, `home_style=0`,
`home_base=/home`, `hashpass=1`).

### 3. Two layers from one applied state

The allowlist exists twice, built by one root helper from one applied state:

- the `inet praho_sftp` nftables table: sets `allowed4`/`allowed6` holding the union of every allowed network, and an
  input chain (priority -5) that returns 2222 traffic from the sets and resets the rest;
- the sshd include, binding each network to its account, so an address one account allowed can't log in as another.

The table loads at boot (`praho-sftp-firewall.service`) before UFW restores its rules and before the listener can
start. During hardening it loads before the host firewall converges, and the firewall adds its 2222 allowance (on a v4
node only) once the helper confirms the loaded table is exactly the reviewed one with the applied members. Hardening
restarts that unit when the table changes, and systemd restarts the listener with it (`Requires=`). Boot still never
assumes the listener is down. It first records the applied list without expired networks, together with every cleanup
it owes (a pending cleanup, an unpromoted transition, the owners of expired networks), and only then publishes that
list. If that took access away and systemd does not confirm the listener is stopped, boot stops it and records drift,
as the minute check does; Platform's next push starts it again. Then it ends the owed sessions.

### 4. The helper and its pinned key

`/usr/local/sbin/praho-sftp-allow` (root 0700) is the only writer of `/var/lib/praho/sftp`. Platform reaches it through
one root `authorized_keys` record, `restrict,from="<Platform egress>",command="/usr/local/sbin/praho-sftp-allow"`, and
one JSON request on stdin. `from=` is the setting `infrastructure.platform_egress_cidrs`, which the settings chokepoint
keeps a non-empty subset of `node_admin_allowed_cidrs` (both ways, under one lock order). The key is its own: the
hardening refuses a helper key that is an operator, deployment, CrowdSec or controller key, pins it exactly once
across root's effective key files, removes any earlier helper record (a rotation included) with a timed restore
armed, and keeps the change only after a fresh controller connection.

The helper:

- checks every account against Virtualmin's domain file and NSS (`{domain_id, user, uid, home}`, a top-level owner,
  never root or `praho-*`) and omits, with a reason, any that doesn't match; one bad network rejects that account's
  whole list and nobody else's;
- accepts only canonical, public networks (IPv4 /24-/32, IPv6 /48-/128; lab nodes may allow private ones);
- records every transition as pending, with every uid whose sessions it may end, before anything live changes; then
  writes both layers, verifies them, promotes, and ends the sessions the change took away, inside the listener's
  cgroup only (a uid change counts as a removal); an interrupted transition is undone before the next one;
- refuses a lower generation and reports the applied one; an identical retry gets the same generation, digest and
  omissions back, with the accounts and listener state as they are now (a local revocation may have narrowed them);
- answers with one line and exit 0 only when the outcome is certain; anything else is exit 75, uncertain.

### 5. The node enforces expiry and drift on its own

`praho-sftp-check.timer` runs the helper's check every minute. It revokes expired networks and changed or vanished
owners locally, then compares the table, the sets, the include and the homes with the applied state. Any drift, or any
failure it can't finish, stops the listener, records why, and is uncertain unless systemd confirms the unit down. The
check never repairs and never starts a stopped listener; only a clean Platform push clears the drift and starts it.

Revocation bounds: a node-local expiry takes effect at the next minute check (about a minute, plus scheduling and any
transition holding the helper's lock), whatever Platform's state; a Platform-driven revocation within 5 minutes while
the node is reachable (the reconcile task pushes the full list every 5 minutes when
anything is unacknowledged, and at least hourly).

### 6. Platform owns the list and pushes all of it

Each account's networks (at most ten, 90-day expiry, added and removed through one chokepoint under the account lock,
every write audited) and each node's push state live in Platform. Who gets access is one predicate: the account
belongs to the node, is active and enabled (ADR-0051), has no tenant or restore hold, isn't the source of a migration
past `quiescing`, and, for a component move, has passed its target's tenancy check. Every writer of those inputs marks
the node's desired revision inside its own transaction and enqueues a push on commit; a push is acknowledged only for
the generation and revision it carried. A push that fails on a committed target leaves the target serving with an
empty list: access fails closed and the reconcile retries.

### 7. Fences before files change

- **Migrations (both contracts):** after the migration state commits and before the write barrier or the legacy
  disable, Platform pushes the source without the account and ends its sessions; it accepts only "applied ≥ mine, and
  the account absent". The node barrier records a durable fenced marker before `disable-domain` and ends the owner's
  listener sessions through the helper's `drop-user`; it refuses to report itself held without the marker, while the
  helper's applied list still names the owner, while the loaded sets differ from what the remaining users grant, or
  while any process of the owner survives. A node without the helper keeps the earlier barrier.
  - **Known limit (the barrier verify window).** `praho-write-barrier.sh`'s verify kills the owner's processes once
    at apply, then accepts any php-fpm or fcgiwrap process started within a second of the kill, and reads a failing
    `ps` as "no processes" (:497-502, :600). So a tenant program that renames itself and keeps re-forking can survive
    while the barrier reports that it holds.
- **Restores:** the same synchronous fence runs before the destructive dispatch; a refusal fails the job, an uncertain
  outcome parks it.
- **Component moves:** the source is fenced the same way before the read-only bind.

### 8. Evidence, judged exactly

On a v4 node the inspector reads nftables with `-t` (no set members) and reports the `praho_sftp` objects as owned
rows, plus bounded rows of facts and verdicts: the digests of the shipped listener files; each unit's state; the
listener's static `sshd -T` settings, taken from a copy whose include is empty and only when the managed include is
the configuration's sole `Include`; whether the include and the live sets equal the applied state (with the helper's
expiry rule, under a shared hold on its lock); modes; drift and pending state; and every record in root's effective
key files (fingerprints, and a digest of any helper record's options). No allowlist entry or username leaves the node,
and the inspector runs nothing installed by PRAHO.

`sftp_policy` judges it: preflight accepts a clean absence and validates whatever exists; final verification
requires the exact table, the shipped files, the reviewed unit states, clean state, the reviewed static settings and
the reviewed helper key exactly once, and on v4 the firewall judge requires 2222 from anywhere. A profile without
customer SFTP may show none of it. Final verification also re-checks that the egress and helper key are still the
ones the approved preview recorded.

### 9. The customer side

- **Who sees it.** The service page's File access section is for owners and technical members only, and never in a
  customer view (ADR-0065): Platform's routes require `TECH_ROLES`, the customer-view policy has no File access route,
  and the portal renders "Ask an account owner" or the customer-view line on the server without calling Platform. A
  refusal degrades the section, never the page.
- **What it shows.** Where to connect: the account's hosting name while it is live on the account's server, else the
  server's hostname; port 2222; the username. Also the server key's SHA256 fingerprint, read from the ed25519 key
  Platform enrolled for that machine (never from the node's own report), and the allowed networks with their expiry.
  Platform says whether the node applied them, from the node's acknowledged state for this machine and grant version.
  It stays "revoking" while a removal is unconfirmed, and the portal then says a removed address may still connect.
  An account that can't take file access (unsupported, inactive, held, moving, disabled) gets its reason and its
  networks, so a removal stays possible, but no login facts.
- **Show and the allowlist need a confirmed identity check** (ADR-0017 section 7): a check made on the confirm page
  within the last 300 s, not a login. Platform re-reads ownership, the requester's active technical membership and
  the window under the account lock, audits every reveal (`sftp_password_shown`), and limits reveals to 10 an hour and
  allowlist writes to 30 an hour per customer and service. The portal stores a one-shot intent when Platform asks for
  the check: the company, the service, what was asked and a random attempt that travels in the confirm page's `next`.
  Only the matching confirm arms it, any other confirm or a company switch drops it, and only a return carrying that
  attempt uses it, taking it before acting. The password exists only in the reveal's `no-store` answer, never in the
  service page. The allow step comes back with the same choices and adds nothing by itself.
- **The owner email.** Every add and extend emails the active owners ("an address was allowed for file access"),
  through the essential, gated send path. Removal and expiry send nothing.
- **Address detection.** Two names, one with only an A record and one with only AAAA, each answer `GET /` at the edge
  with the caller's address as the edge saw it, and nothing else. They are deployment config, empty by default
  (`PRAHO_ADDRESS_IPV4_DOMAIN`, `PRAHO_ADDRESS_IPV6_DOMAIN`), and stay DNS-only. The browser asks them only when both
  are valid names and the portal has a trusted proxy list. Only then does the CSP name them. The browser keeps a public
  address of its family, the portal checks it again, Platform says whether a live network covers it, and the portal
  suggests the address (IPv4) or its /64 (IPv6). Unset names mean manual entry. On staging the native sites answer
  only the operator allowlist.
- **Ownership transfer** is refused in both ownership fences while the account has allowlist entries, or until staff
  revoke file access for transfer. That step pushes the node without the account and records a marker only if nothing
  granted access meanwhile (`sftp_grant_version`), and any add, extend or move clears it. Saves that don't name these
  fields never write them (`LOCKED_WRITER_FIELDS`).
- **The server-key notice.** Each committed move (a cutover of either contract, a legacy repoint, a component move, a
  recovery) records one `ServerKeyNotice` per account and cause, only when the account's server really changed. The
  notice pass decides from current facts: a newer move or a server change supersedes it; it expires after 30 days; an
  inactive account or a missing address waits; an account without customer SFTP gets the plain "your site moved"
  email; otherwise the email carries the new host and the fingerprint the 2222 listener presents. The email pipeline
  owns delivery and retries behind a final dispatch policy (`server_key_dispatch_allowed`). Just before each send it
  re-checks the notice, the branch and key, the current customer and address, and a live delivery block. A failed
  email is replaced only for a new address. An erased email or customer is never mailed, and a soft-deleted customer
  waits.

## Consequences

### Positive

- Customers get file access without a shell, PAM or a second account database.
- Every access decision has two independent layers, and the node enforces expiry and drift without Platform.
- Migrations, restores and component moves take access away before files change, on every contract.
- The evidence carries no customer data and is bounded however long the lists grow.

### Negative

- Password authentication only; keys would need per-account key files sshd reads outside the chroot.
- `UsePAM no` puts account locking on shadow alone: a lock that lives only in PAM wouldn't apply. Virtualmin locks
  through shadow (`!`), which sshd honours.
- One more root helper and one more key on every v4 node.
- A reload is acknowledged once sshd has validated the new configuration and been signalled; a revoked user's login in
  the moment before sshd re-executes is ended by the post-promotion cleanup.
- **Known limits of the customer side:**
  - After an ownership transfer the old owner has seen the password. No code forces a reset: without an allowlist
    entry, which only the current owner can add, the password is useless. The staff transfer form carries a checklist
    line recommending a reset for the new owner.
  - Only the primary domain shows a DNS state; addon domains show "unknown", and no SSL state is claimed.
  - Detection is off where Docker's published port rewrites the client's source address; the docs say to leave the
    names unset there.
  - A revealed password stays in the open page until the person leaves or reloads it.

### Deploying and rolling back

- Set `infrastructure.platform_egress_cidrs` and the two `PRAHO_SFTP_ALLOW_SSH_{PUBLIC,PRIVATE}_KEY_PATH` files before
  any node moves to v4. Nothing changes on a node until an operator selects v4 and runs the reviewed hardening.
- Rolling back is a forward fix: a v4 node can't select a lower profile.
- The customer side adds only additive migrations (users `0014` `confirmed_at`; audit `0029`; provisioning `0055`
  `applied_accounts`, `0056` `sftp_grant_version` and `sftp_transfer_fence`, `0057` `ServerKeyNotice`) and needs no
  node change. Deploy Platform and the portal together; notices start with the next committed move, and nothing is
  sent by hand.
- Rolling the customer side back: first hold or fail every outstanding `site_moved_server_key` and
  `site_moved_no_file_access` email (queued, retry-scheduled or sending). Older workers have no move-notice dispatch
  policy, so they would send them unchecked, even if `0057` is reversed. Then roll back the portal and Platform. The
  migrations can stay.

## Proof

Real password logins against the listener on Ubuntu 24.04 and 26.04 containers cover the allowed and every refused
case, the sentinel, a lost or hand-edited include, a drift stop ending live sessions, and the inspector feeding the
judge. The lab contract and the real-VM tier (OpenSSH 10, a reboot across an expiry, the `UsePAM no` matrix including
"no `user@UID.service` starts", CrowdSec seeing no 2222 failures) run before this record's proof is complete.

## Out of scope

- A CrowdSec scenario for 2222 failures.
- Making v4 the default profile for new nodes.
- A per-account chroot or a non-default Virtualmin home layout (refused instead).

## References

- ADR-0051 (hosting account enabled state), ADR-0059 (backups and the write barrier), ADR-0060 (the API identity),
  ADR-0061 (account hostnames), ADR-0067 (CrowdSec), ADR-0078 (tenant isolation and the reviewed hardening)
- `infrastructure/ansible/playbooks/files/praho-sftp-allow.py`, `virtualmin_customer_sftp_table.yml`,
  `virtualmin_customer_sftp.yml`, `apps/provisioning/sftp_policy.py`, `sftp_keys.py`, `node_helper_transport.py`
- The customer side: `apps/provisioning/sftp_customer.py`, `sftp_transfer.py`, `server_key_notice.py`,
  `apps/api/services/files_views.py`; the portal's `apps/services/files_views.py`, `step_up_intents.py` and
  `apps/common/address_names.py`; the address sites in `deploy/caddy/Caddyfile{,.portal}` and `Caddyfile.native.j2`
