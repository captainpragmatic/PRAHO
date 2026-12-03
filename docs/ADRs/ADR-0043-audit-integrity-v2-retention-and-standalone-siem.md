# ADR-0043: Audit Integrity v2, Retention Enforcement, and the Standalone-SIEM Contract

**Status**: Accepted
**Date**: 2026-07-23
**Deciders**: Platform Engineering
**Related**: ADR-0016 (audit service layer), ADR-0034 (FSM transitions), issues #217, #241, #313, #385

## Context

A full audit-module review found the module's three core promises broken:

1. **Integrity was theater.** Events carried an *unkeyed* SHA-256 over a field
   subset that excluded the evidence (`old_values`/`new_values`/`metadata`) but
   included `user_id`/`ip_address` — so GDPR anonymization produced false
   CRITICALs while an attacker with UPDATE access could recompute hashes or
   strip markers to demote rows to "legacy". Two verifiers lied outright: the
   SIEM-side one read a hash nothing ever wrote ("VERIFIED" vacuously), and a
   crashed verification defaulted to healthy.
2. **Retention did not exist.** Two duplicate engines, no seeded policies, no
   scheduler, a placeholder `archive` action that flipped a metadata flag while
   claiming cold storage, and an `is_mandatory` flag that short-circuited the
   legally mandated deletion instead of protecting the policy.
3. **~2,300 lines of SIEM code had no callers**: outbound transports,
   buffer/flush machinery, a duplicate integration service, a duplicate
   file-integrity service, and two models nothing wrote.

## Decision

### 1. Keyed v2 integrity MACs, no downgrade path

Every `AuditEvent` is stamped at creation with an HMAC-SHA256 over a canonical
JSON payload covering the **evidence**: `action`, `actor_type`, `is_sensitive`,
object identity, `description`, `old_values`, `new_values`, `category`,
`severity`, and `metadata` minus the reserved marker keys
(`integrity_hash`, `integrity_hash_version`, `integrity_key_id`).

- `user_id` and `ip_address` were **deliberately excluded**: GDPR
  anonymization cleared them, and v1's coverage of them made every anonymized
  row a false critical. Withdrawn by the 2026-12 amendment below (v3).
- Keys resolve through the key-derivation registry (domain `audit-integrity`;
  env `AUDIT_INTEGRITY_SECRET` overrides HKDF-over-`SECRET_KEY`). Rotation:
  move the old secret to `AUDIT_INTEGRITY_SECRET_PREVIOUS` — it derives under
  the *same* domain, so stamped history stays valid. Key ids are persisted per
  stamp; verification is constant-time against current + previous keys.
- **Post-cutover, a missing, v1, or unknown marker verifies as COMPROMISED**
  (`AUDIT_INTEGRITY_REQUIRE_V2`, default on). A stripped marker is a downgrade
  attack, not legacy. The migration window (setting off) verifies v1 rows
  under the legacy algorithm.
- Cutover runbook: provision `AUDIT_INTEGRITY_SECRET` → deploy (all v1
  writers gone) → `manage.py restamp_audit_integrity` (pk-batched, resumable,
  idempotent, self-asserting) → `manage.py audit_compliance verify-integrity`.
- #313's chaining tier is shipped separately from this keyed tier: the
  append-only `AuditChainLink` ledger, and `AuditChainAnchor`, the local record
  of each chain head published to an external sink under the separate
  `audit-anchor` key domain.

### 2. Immutability enforced, not described

`AuditEventQuerySet` blocks `update()`/`bulk_update()`/`delete()` and the model
blocks save-on-existing/delete unless the call site entered
`audit_mutation_allowed(reason)`. Legitimate mutators are enumerated: GDPR
anonymize/erase, retention delete/anonymize, password-reset cleanup, integrity
stamping, and the restamp command. Framework FK cascades stay on the plain base
manager **deliberately** — user deletion must not explode on its audit trail,
and `user_id` sits outside the MAC payload. The guard is ORM-layer defense;
raw SQL bypasses it, which is what the MAC exists to catch.

`AuditEvent.content_type` is `on_delete=PROTECT`: running
`remove_stale_contenttypes` against a type with audit history now requires an
explicit retention decision (delete/anonymize the events first) instead of
silently cascading evidence away.

### 3. Honest checks

`verify_audit_integrity` persists a `status="error"` check row *outside* the
failed transaction when it crashes; an empty verification window is a
`warning` with an explicit finding, never silent health. Commands exit
non-zero on compromised/error; the compliance report renders a verification
that failed to run as non-compliant (ISO 27001 A.12.4.2).

### 4. Retention that runs

One engine (`AuditRetentionService`), policy rows seeded by
`setup_audit_retention_policies` (10y mandatory delete for business
operations per Legea contabilității; 5y mandatory anonymize for
privacy/data_protection on GDPR Art. 5(1)(e) storage limitation with Art. 5(2)
accountability — note this bounds settings-change history at its category's
policy; 2–3y elsewhere), scheduled weekly by the consolidated scheduler.

**Amended (#517).** Two corrections to the above. First, the privacy and
data-protection periods were originally justified by GDPR Art. 7(1); that
article governs the conditions for demonstrating consent and prescribes no
retention period, so it could not support a five-year value. They are
operator-configurable reference periods, not statutory terms. Second, a period
derived from one country's national law is now tagged with its jurisdiction and
seeds as mandatory only where the operator is actually established
(`COMPANY_COUNTRY_CODE`, resolved by `apps.common.localisation.operator_country`);
`--force` installs it anyway. The Romanian accounting minimum previously
installed itself as a mandatory executing delete on every deployment, and
because the action executes and mandatory rows resist deactivation, that was
harder to undo than to do. Romania remains the reference jurisdiction, not a
default that fits every deployment (ADR-0047).

- `archive` is **removed**, not implemented: a no-op that claims cold storage
  is worse than absence. Real cold-storage archive is future work.
- `is_mandatory` semantics: DB constraints (`mandatory ⇒ active`, one active
  policy per scope) plus model guards against deactivation/demotion/deletion.
  The action *executes* — mandatory protects the policy, not the data from
  the policy.
- Financial guard is an effective cutoff: a financial event is removable only once both the
  policy window and the legal cutoff (`AuditRetentionService.financial_retention_cutoff`) have
  passed it. Amended 2026-10-12: Legea contabilității 82/1991 art. 25, as amended by Legea
  36/2023 (in force 2023-01-15), keeps records 5 years counted from 1 July of the year after the
  financial year (2026 records until 2032-07-01), replacing the earlier 10-year term. The cutoff is
  computed in Romanian time, not as a day count. The business-operations policy is 2,374 days
  (6.5 years, the latest any record from a calendar year must be kept), so no business event
  expires before its legal date whatever its classification. The anonymisation branch and
  full GDPR erasure hold the same evidence (financial and within its legal period); erasure keeps
  it with its content and scrubs only the network identity, and deletes the person's other events,
  business ones included.
- Anonymization is an explicit invariant: identity fields cleared,
  person-bearing object references replaced with a sentinel, evidence
  stubbed, metadata reduced to an **allowlist**, then re-stamped with a fresh
  v2 MAC. Idempotent across runs.

### 5. Durable file-integrity baselines

`FileIntegrityBaseline` rows replace evictable-cache baselines. Checks diff
baseline vs disk both ways and never mutate baselines;
`run_integrity_check --rebaseline` atomically replaces the set. Deploy
runbook: rebaseline after every release.

### 6. Standalone-SIEM contract

The audit module stands alone. Integration surface: the structured JSON log
stream (`SIEMJSONFormatter`) for any log shipper, and on-demand export
(`audit_compliance export-siem`, CEF/LEEF/JSON/Syslog/OCSF renderers in
`apps/audit/siem.py`). Real-time in-app push is deliberately not implemented;
delivery guarantees belong to the log-shipping layer. The dead transport
stack, duplicate services, and orphan models are deleted.

**Amended 2026-10-17: session identifiers are digests.** An audit row, and so
every export and SIEM entry made from it, never holds a usable session key.
Django cycles the key before `user_logged_in` fires, so a key recorded at login
is the live one, and an exported log was a way to resume that session. The
`session_key` column, and every session identifier in the description, metadata
and values, store `s1:` plus the first 32 hex characters of HMAC-SHA256 under the
dedicated `audit-session-digest` key (`AUDIT_SESSION_DIGEST_SECRET` when set,
else derived from `SECRET_KEY`; `apps/audit/session_digest.py`). The digest is
equal for the same session, so search and same-session correlation keep working,
and it is idempotent: an `s1:` value and a short `abcd1234...` prefix are left
as they are. Searches digest their input, so a pasted raw key and a stored digest
both match. SIEM `session_id` carries the digest. `bulk_create` digests, stamps
and chains like `save()`, and refuses conflict modes, since an upsert rewrites a
row and an ignored conflict would chain an existing id twice.

### 7. Coverage guardrails that cannot rot

The model-coverage test now requires a receiver's defining module to reference
the audit API by NAME token (tokenize — comments cannot fake it); every
"audited via X" allowlist justification must cite a mechanism that greps in
`apps/`; the ADR-0016 scanner flags any resurrection of the retired
`audit_service.*` proxy; and a generic `post_transition` receiver audits every
FSM transition outside an explicitly tested skip-list.

## Amendment (2026-12): integrity v3, and no signing of unverified rows

**What changed in §1.** The exclusion of `user_id` and `ip_address` from the MAC is withdrawn. Its reason
was that anonymization cleared them unsigned. Anonymization and identity removal now both re-stamp, so
the reason no longer holds, and the exclusion left "who did it, from where" editable by anyone with
database write access. v3 (`HASH_VERSION = 3`) adds to the payload:

- `user_id`, `ip_address`, `user_agent`, `request_id` and `session_key`;
- `requires_review`.

Each is taken in the form the database stores:

- a blank address is NULL;
- IPv6 is canonical;
- the session key is digested;
- the user agent is capped.

**What changed in §2.** `AuditEvent.user` is `on_delete=DO_NOTHING`, not SET_NULL. A `pre_delete` receiver on
User (`detach_deleted_user_from_audit_events`) does the following:

- locks the user row, then the chain head, then the events;
- detaches every event that names the user;
- marks each one `actor_deleted_at`;
- re-stamps it.

An event naming the user that it missed fails the delete at commit, instead of being nulled unsigned. The
framework cascade therefore no longer writes this column.

**One rule for every writer: nothing re-signs a row that does not verify.** `_is_authentic` gates all of
these:

- anonymization;
- identity removal;
- the user-delete detach;
- tombstones;
- `restamp_audit_integrity`;
- `backfill_audit_chain`.

A tampered row is still scrubbed, detached or deleted where the law or policy requires it, but it keeps its old
stamp, gets no tombstone, or stays unlinked, so it remains a finding.

- v1 (unkeyed) and unmarked rows are never authentic. The restamp stamps them only with `--adopt-legacy`,
  an explicit decision to trust them.
- A v2 stamp is authentic only while `AUDIT_INTEGRITY_REQUIRE_V2` (now "require the current version") is
  off. v2 MACs survive in every chain link, and replayed onto an upgraded row they would vouch for identity
  fields v2 never covered.

**Upgrade order:**
1. deploy with `AUDIT_INTEGRITY_REQUIRE_V2=false`;
2. run `restamp_audit_integrity`, which verifies each v2 row before upgrading it;
3. set the flag back to true;
4. restart web and Django-Q workers together.

Until step 3, an attacker holding an old v2 MAC can replay it on that row. This is the accepted window.

**Rollback is forward-only** once any v3 stamp exists. The previous release cannot verify v3, and it would
restore SET_NULL without the detach. Recovery is a forward fix on this line, and the old restamp must never be
used to "repair" rows: it signs whatever it reads.

**Ledger checks** (`docs/security/audit-chain-ledger.md`):
- A link must point at the event its MAC committed to, and a tombstone at none.
- An unlinked event whose stamp does not verify is critical however its timestamp is backdated.
- A live event whose id carries a tombstone is a re-inserted deletion.
- The daily schedule runs the chain and anchor verifiers whenever the chain is on.

## Consequences

- Verification failures are now *visible* (error rows, non-zero exits,
  dashboard counts) — expect alerts from environments where verification was
  silently broken.
- `AUDIT_INTEGRITY_SECRET` must be provisioned and the restamp run per the
  runbook before `AUDIT_INTEGRITY_REQUIRE_V2` environments report clean.
- Anything mutating `AuditEvent` outside the enumerated paths now raises —
  new mutators must adopt `audit_mutation_allowed()` with a reason.
- Retention actually deletes/anonymizes once seeded: environments relying on
  infinite audit history must adjust policies before running the seeder.
