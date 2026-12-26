# ADR-0029: Config Drift Detection & Remediation

**Status:** Proposed
**Date:** 2026-03-03
**Authors:** PRAHO Development Team
**Related:** ADR-0027 (hcloud SDK provisioning)

## Context

ADR-0027 replaced Terraform with direct hcloud SDK calls, making the PRAHO database the single source of truth for infrastructure state. However, there is currently **zero reconciliation** between what the database says and what actually exists in the cloud.

Three layers of drift can occur:

1. **Cloud Provider** -- Someone resizes a server in the Hetzner console, deletes it, or changes firewall rules. The database still shows the old state.
2. **OS/Network** -- The server becomes unreachable (network issue, kernel panic), IP changes, or SSH access is lost.
3. **Application (Virtualmin)** -- An admin adds domains directly in Virtualmin, changes PHP versions, or modifies server configs outside PRAHO.

Without detection, PRAHO's database silently becomes stale. Operations like upgrades, destroy, or new domain placement rely on accurate state and will fail or produce incorrect results when drift exists.

## Decision Drivers

1. **Data accuracy** -- operations must work from correct state
2. **Early warning** -- detect problems before customers report them
3. **Safe remediation** -- fix drift without causing more damage
4. **Auditability** -- full trail of what changed, when, and who approved the fix
5. **Low noise** -- auto-handle trivial drift, only escalate what matters

## Decision

Hosting quota drift compares the node with the Service's assigned and last
verified allowance, never an edited shared catalog default. Discovery and drift
observation cannot adopt an account, initialize quotas or mark an application
verified. Corrections use the explicit qualified-node quota application and
fencing services (#776); ambiguous native outcomes retain their reservation and
require reconciliation. No drift remedy enables a suspended service implicitly.

Temporary relief adds an independently versioned, expiring overlay to that base.
Drift compares the actual composed cap and both UID/GID identities, while retaining
desired and operational base states separately. A later pending paid assignment
cannot authorize its larger cap during cleanup of an older operational raise.
Expiry removes only the authorized overlay on the current canonical node; it does
not restore a historical catalog default, undo a newer applied base or change
billing. Current protocol-2 evidence and native fencing remain required.
Usage warning thresholds continue to use purchased operational allowances, not
the composed enforcement cap; stale warning context cannot certify native state.
See [the warning and relief runbook](../deployment/HOSTING_USAGE_WARNINGS.md).

Account usage is reconciled separately by the hourly, observational
`virtualmin-usage-sync` task (ADR-0068). Missing or unassigned account observations
raise staff attention; they do not import customers, change quotas or remediate
nodes. This does not implement the proposed cloud/OS remediation system below.

Implement a three-layer config drift detection and remediation system with:

1. **Periodic scanning** via Django-Q2 scheduled tasks (every 15 minutes for active deployments)
2. **Severity-based classification** (CRITICAL / HIGH / MODERATE / LOW / INFO)
3. **Smart auto-resolution** for low-risk drift (update DB to match reality)
4. **Admin approval workflow** for high-risk remediation (with snapshot safety net)
5. **Snapshot-based rollback** for failed remediations

### Design Choices

**Polling over webhooks.** Not all providers support webhooks for all change types. Polling is universal, predictable, and simpler to test. The 15-minute interval balances timeliness against API rate limits (~96 calls/day/deployment).

**Snapshot before remediate.** Cloud snapshots cost approximately EUR 0.01/GB/month. The cost of NOT having a rollback point when remediation fails is server downtime and potential data loss. Every remediation that modifies server state takes a snapshot first.

**Admin approval for HIGH/CRITICAL only.** LOW drift auto-syncs the database silently. MODERATE drift auto-resolves with a notification. This keeps the admin queue focused on decisions that actually need human judgment.

**Separate restart approval.** Server restarts affect all hosted domains. Even within an approved remediation, restart is a separate gate.

**Reuse CloudProviderGateway.** Drift detection and remediation use the same provider abstraction (ADR-0027). Snapshot methods are added to the ABC -- works for all providers that implement it.

**Audit everything.** Every drift detection, auto-resolution, remediation request, approval, execution, and rollback creates an audit event. Full traceability via the existing audit infrastructure (ADR-0016).

### Severity Classification

| Severity | Examples | Auto-action | Admin action |
|----------|---------|-------------|--------------|
| CRITICAL | Server deleted, IP changed, unreachable 3+ consecutive checks | Alert immediately, block operations | Must approve remediation |
| HIGH | Server resized externally, firewall rules changed | Create remediation request | Must approve |
| MODERATE | Virtualmin config changed, extra domains added | Auto-resolve + notify admin | Review notification |
| LOW | Disk/bandwidth stats differ, metadata mismatch | Auto-sync DB silently | None (logged) |
| INFO | No drift detected | None | None |

### New Models

**DriftCheck** -- represents a single scan execution for one deployment.

**DriftReport** -- individual drift finding within a check. One check can produce multiple reports (e.g., server type changed AND firewall rules changed).

**DriftRemediationRequest** -- tracks the approval workflow for fixing HIGH/CRITICAL drift. Links to a DriftReport and records who requested, who approved, snapshot taken, and execution result.

**DriftSnapshot** -- tracks cloud snapshots created for rollback safety. Snapshots auto-expire after 7 days.

### CloudProviderGateway Additions

Four new abstract methods on the existing ABC:

- `create_snapshot(server_id, name) -> Result[str, str]` -- returns snapshot ID
- `restore_snapshot(server_id, snapshot_id) -> Result[bool, str]`
- `list_snapshots(server_id) -> Result[list[dict], str]`
- `delete_snapshot(snapshot_id) -> Result[bool, str]`

### Task Schedule

| Task | Interval | Purpose |
|------|----------|---------|
| `run_drift_scan_task` | Every 15 min | Scan all active deployments |
| `apply_scheduled_remediations_task` | Every 5 min | Execute due remediations |
| `check_remediation_health_task` | Every 5 min | Verify recently remediated deployments |
| `cleanup_old_snapshots_task` | Daily | Delete snapshots older than 7 days |

## Consequences

### Positive

- Infrastructure state in the database stays accurate
- Problems detected before customers report them
- Safe remediation with snapshot rollback
- Full audit trail for compliance
- Low admin noise -- only HIGH/CRITICAL require approval

### Negative

- API rate limit consumption from polling (~96 calls/day/deployment at 15-min intervals)
- Snapshot storage costs (mitigated by 7-day auto-cleanup)
- Added complexity in the infrastructure app (4 new models, 2 new services)

### Neutral

- Existing deployment and destroy workflows are unchanged
- Providers that don't support snapshots can skip remediation (detection still works)

## Amendment (2026-12-18, ADR-0077): attribution of host configuration changes

Every PRAHO-managed host now keeps `/etc` in an etckeeper git history, and PRAHO playbook runs bracket their changes
(`praho: before <playbook> <run id>`, `praho: <playbook> <run id>`), with a node journal of each run's boundaries.
Host-configuration drift found by check mode can therefore be explained as well as detected: an apt run, a PRAHO run
or a change outside any run. Reading that history from Platform (#775) and annotating drift findings with it (#771)
remain to be built. Status unchanged.

## Amendment (2026-12-19, ADR-0078): tenant baseline drift is detected and repaired on the node

The application layer's per-account security drift no longer waits for a Platform poll. On a tenant-profile node:
- `praho-tenant-policy` converges an account after every native change Virtualmin reports through `post_command`;
- a 15-minute timer re-queues failed repairs and logs recreated by Apache or logrotate;
- `check` reports any remaining drift, dirty or failed account in the node's security evidence, which withdraws
  destination admission.

Remediation is the node program's own repair, not a Platform playbook re-run. Full check mode of `virtualmin.yml`
stays out of scope. A second `virtualmin_harden.yml` run on a converged node reports `changed=0`. Status unchanged.

## Amendment (2026-12-25, ADR-0077 §6): drift findings name the commits behind them

- A dry run of `virtualmin_harden.yml` now prints the `/etc` files touched since the last completed hardening run, and
  the commits that touched them (subjects and file names only).
- An Inspect on a managed node stores the same answer beside the security review, measured from the last stable
  observation with a clean tenant baseline. The Security page shows it.
- The answer is a display aid, outside the evidence digest. It never decides admission or remediation.

Status unchanged.

## References

- ADR-0027: hcloud SDK Infrastructure Provisioning
- ADR-0016: Audit Trail Enforcement
- ADR-0020: Async Task Processing Architecture (Django-Q2)
