# Architecture Decision Records

This folder contains all Architecture Decision Records (ADRs) for the PRAHO platform.
ADRs document significant architectural decisions, their context, and consequences,
providing a historical record of why the system is built the way it is.

> **Platform**: PRAHO v0.30.0 · **Stack**: Django 5.2 · Python 3.13 · PostgreSQL · HTMX
> **Architecture**: Two-service split (Platform :8700 + Portal :8701)
> See also: [Architecture docs](../architecture/) for diagrams and deep-dives.

---

## How to Create a New ADR

1. Create a new file: `ADR-XXXX-short-descriptive-title.md`
2. Use the next available number, listed under **Next available** in the Statistics section below
3. Follow the standard format: Status, Date, Authors, Context, Decision, Consequences
4. Set status to **Proposed** initially, then update to **Accepted** after team review

### Status Lifecycle

| Status | Meaning |
|--------|---------|
| **Proposed** | Under discussion, not yet approved |
| **Accepted** | Approved and in effect |
| **Implemented** | Accepted and fully deployed in code |
| **Partially Superseded** | Core idea still valid; specific aspects replaced by a newer ADR |
| **Superseded** | Fully replaced by a newer ADR (kept for historical context) |
| **Historical Reference** | Pre-implementation design artifact; actual code has diverged |

---

## ADR Index

### 🟢 Active Decisions

| # | Title | Status | Date |
|---|-------|--------|------|
| [ADR-0079](ADR-0079-an-erased-persons-address-gets-no-mail.md) | An erased person's address gets no mail | Accepted | 2027-01-02 |
| [ADR-0077](ADR-0077-etckeeper-configuration-history.md) | /etc configuration history with etckeeper | Accepted | 2026-12-18 |
| [ADR-0073](ADR-0073-customer-sftp.md) | Customer SFTP on Virtualmin nodes | Accepted | 2026-12-25 |
| [ADR-0078](ADR-0078-tenant-isolation-on-virtualmin-nodes.md) | Tenant isolation on Virtualmin nodes | Accepted | 2026-12-19 |
| [ADR-0076](ADR-0076-one-node-lts.md) | One node LTS: Ubuntu 26.04 with the distribution PHP | Accepted | 2026-12-16 |
| [ADR-0071](ADR-0071-utc-clocks-operator-fiscal-dates-viewer-display.md) | UTC clocks, operator fiscal dates, viewer display | Accepted | 2026-12-18 |
| [ADR-0075](ADR-0075-database-files-outside-the-kernel-quota.md) | Database files stay outside the kernel quota | Accepted | 2026-11-10 |
| [ADR-0074](ADR-0074-paid-hosting-plan-changes.md) | Paid hosting plan changes | Proposed | 2026-11-04 |
| [ADR-0067](ADR-0067-crowdsec-independent-host-protection.md) | CrowdSec independent host protection and Platform pull | Accepted design; simulation qualification | 2026-11-03 |
| [ADR-0068](ADR-0068-observational-hosting-usage.md) | Observational hosting usage | Proposed | 2026-10-30 |
| [ADR-0001](ADR-0001-pytest-playwright-for-e2e-testing.md) | pytest-playwright for E2E Testing | Accepted | 2025-08-25 |
| [ADR-0002](ADR-0002-strategic-linting-framework.md) | Strategic Linting Framework | Accepted | 2025-08-25 |
| [ADR-0004](ADR-0004-custom-2fa-implementation.md) | Custom 2FA Implementation vs django-otp | Accepted | 2024-08-24 |
| [ADR-0005](ADR-0005-single-constants-file-architecture.md) | Single Constants File Architecture | Accepted | 2025-08-26 |
| [ADR-0006](ADR-0006-security-warning-configuration.md) | Security Warning Configuration Strategy | Accepted | 2025-08-26 |
| [ADR-0007](ADR-0007-function-level-cross-app-imports.md) | Function-Level Cross-App Imports | Accepted | 2025-08-26 |
| [ADR-0009](ADR-0009-pragmatic-mypy-strategy.md) | Pragmatic MyPy Configuration Strategy | Accepted | 2025-08-27 |
| [ADR-0010](ADR-0010-django-admin-type-annotations.md) | Django Admin Type Annotations Strategy | Accepted | 2025-08-28 |
| [ADR-0011](ADR-0011-feature-based-test-organization.md) | Feature-Based Test Organization | Accepted | — |
| [ADR-0012](ADR-0012-internal-app-organization.md) | Internal App Organization (Feature-Based Files) | Accepted | 2025-01-02 |
| [ADR-0013](ADR-0013-uv-package-manager-migration.md) | Migration to uv Package Manager | Accepted | 2026-01-03 |
| [ADR-0014](ADR-0014-no-test-suppression-policy.md) | No Test Suppression Policy | Accepted | 2026-02-11 |
| [ADR-0015](ADR-0015-configuration-resolution-order.md) | Configuration Resolution Order (CRO) | Accepted | 2026-02-12 |
| [ADR-0016](ADR-0016-audit-trail-enforcement.md) | Audit Trail Enforcement | Accepted | 2026-02-15 |
| [ADR-0017](ADR-0017-portal-auth-fail-open-strategy.md) | Portal Sessions and Authentication Fail-Open | Accepted (revised 2026-10-28) | 2026-02-28 |
| [ADR-0019](ADR-0019-virtualmin-automatic-provisioning.md) | VirtualMin Automatic Provisioning System | Accepted | 2025-09-04 |
| [ADR-0020](ADR-0020-async-task-processing-architecture.md) | Async Task Processing Architecture | Accepted | 2025-09-02 |
| [ADR-0021](ADR-0021-email-enumeration-prevention.md) | Email Enumeration Prevention | Implemented | 2025-01-08 |
| [ADR-0025](ADR-0025-monetary-amounts-in-cents.md) | Store Monetary Amounts in Cents | Accepted | 2025-08-19 |
| [ADR-0026](ADR-0026-portal-frontend-architecture.md) | Portal Frontend Architecture | Accepted | 2026-03-02 |
| [ADR-0027](ADR-0027-hcloud-sdk-infrastructure-provisioning.md) | Infrastructure Provisioning via hcloud Python SDK | Accepted | 2026-03-03 |
| [ADR-0028](ADR-0028-server-log-checking-e2e.md) | Server Log Checking in E2E Tests | Accepted | 2026-03-03 |
| [ADR-0029](ADR-0029-config-drift-detection.md) | Config Drift Detection & Remediation | Proposed | 2026-03-03 |
| [ADR-0030](ADR-0030-rate-limiting-architecture.md) | Rate Limiting Architecture and Single Source of Truth | Accepted | 2026-03-05 |
| [ADR-0031](ADR-0031-api-token-authentication-strategy.md) | API Token Authentication Strategy | Accepted | 2026-03-06 |
| [ADR-0032](ADR-0032-dual-hmac-inter-service-authentication.md) | Dual HMAC Inter-Service Authentication | Accepted | 2026-03-06 |
| [ADR-0033](ADR-0033-encryption-architecture-consolidation.md) | Encryption Architecture Consolidation (4→2 Systems) | Accepted | 2026-03-06 |
| [ADR-0034](ADR-0034-django-fsm2-state-machines.md) | Adopt django-fsm-2 for State Machines | Active | 2026-03-10 |
| [ADR-0035](ADR-0035-unified-design-system.md) | Unified Design System Architecture | Active | 2026-03-17 |
| [ADR-0036](ADR-0036-tiered-ci-testing-strategy.md) | Tiered CI Testing Strategy | Active (amended 2026-10-28) | 2026-03-20 |
| [ADR-0037](ADR-0037-psycopg-v3-migration.md) | psycopg v3 Migration | Active | 2026-03-20 |
| [ADR-0038](ADR-0038-proforma-payment-convergence.md) | Proforma Payment Convergence Architecture | Accepted | 2026-03 |
| [ADR-0039](ADR-0039-praho-owned-recurring-billing.md) | PRAHO-Owned Recurring Billing | Accepted | 2026-07 |
| [ADR-0040](ADR-0040-row-bound-encrypted-json-fields.md) | Row-Bound Encrypted JSON Fields | Accepted | 2026-07 |
| [ADR-0041](ADR-0041-foreign-currency-efactura-accounting.md) | Foreign-Currency e-Factura Accounting | Accepted | 2026-07 |
| [ADR-0042](ADR-0042-settings-catalog-and-consumer-contract.md) | Settings Catalog, Three-Surface UI, and Consumer Contract | Accepted | 2026-07-22 |
| [ADR-0043](ADR-0043-audit-integrity-v2-retention-and-standalone-siem.md) | Audit Integrity v2, Retention Enforcement, and the Standalone-SIEM Contract | Accepted | 2026-07-23 |
| [ADR-0044](ADR-0044-virtualmin-placement-policy.md) | Virtualmin Placement Policy | Accepted | 2026-09-08 |
| [ADR-0045](ADR-0045-committed-side-effect-boundaries.md) | Committed Side-Effect Boundaries for Provider Mutations | Accepted | 2026-09-08 |
| [ADR-0046](ADR-0046-automated-fx-ingestion.md) | Automated FX Ingestion, Freshness Surface, and Currency Admission | Accepted | 2026-09-14 |
| [ADR-0047](ADR-0047-jurisdiction-tax-policy.md) | Jurisdiction-Parameterised Tax Policy and the Fiscal-Data Boundary | Accepted | 2026-09-15 |
| [ADR-0048](ADR-0048-external-invoice-issuer.md) | External Invoice Issuer (SmartBill) | Accepted | 2026-09-22 |
| [ADR-0049](ADR-0049-reverse-charge-requires-vies-evidence.md) | Reverse Charge Requires VIES Evidence | Accepted | 2026-09-27 |
| [ADR-0050](ADR-0050-portal-infrastructure-tables.md) | Portal Infrastructure Tables | Accepted | 2026-09-28 |
| [ADR-0051](ADR-0051-hosting-account-enabled-state-ownership.md) | Hosting Account Enabled-State Ownership | Accepted | 2026-10-01 |
| [ADR-0052](ADR-0052-disposable-databases-and-migration-reset.md) | All Databases Are Disposable Until the First One That Must Be Preserved | Accepted | 2026-10-02 |
| [ADR-0053](ADR-0053-every-settled-refund-issues-a-storno.md) | Every Settled Refund Issues a Storno Credit Note | Accepted | 2026-10-03 |
| [ADR-0054](ADR-0054-supported-deployment-paths.md) | Two Supported Deployment Paths, Native Ansible and Docker Compose | Accepted | 2026-10-07 |
| [ADR-0055](ADR-0055-portal-sessions-merge-concurrent-writes.md) | Portal Sessions Merge Concurrent Writes | Accepted | 2026-10-10 |
| [ADR-0056](ADR-0056-portal-serves-requests-on-threads.md) | The Portal Serves Requests on Threads | Accepted | 2026-10-10 |
| [ADR-0057](ADR-0057-media-storage-filesystem-or-private-bucket.md) | Media Lives on the Filesystem, or in a Private Bucket on Container Platforms | Accepted | 2026-10-12 |
| [ADR-0058](ADR-0058-pending-totp-enrolment.md) | A TOTP Secret Waiting for Its First Code Lives in Its Own Row | Accepted | 2026-10-13 |
| [ADR-0059](ADR-0059-differential-virtualmin-backups.md) | Differential Virtualmin Backups Are a Chain PRAHO Tracks and Fences | Accepted | 2026-10-15 |
| [ADR-0060](ADR-0060-virtualmin-api-user-is-a-locked-down-master-admin.md) | The Virtualmin API User Is a Master Administrator, Locked Down | Accepted | 2026-10-14 |
| [ADR-0061](ADR-0061-account-hostnames-follow-the-account.md) | Account Hostnames, Customer DNS and Mail Follow the Account Across Nodes | Proposed | 2026-10-14 |
| [ADR-0062](ADR-0062-deployment-branding-layer.md) | Deployment Layer — Brand, Company Identity, Fiscal Identity and Legal Documents | Accepted | 2026-10-14 |
| [ADR-0063](ADR-0063-no-malware-scanning.md) | PRAHO Does No Malware Scanning of Attachments | Accepted | 2026-10-17 |
| [ADR-0064](ADR-0064-setup-and-bounded-system-status.md) | Setup Configuration and Bounded Operational Status | Accepted | 2026-10-27 |
| [ADR-0065](ADR-0065-customer-view.md) | Customer View | Accepted | 2026-10-28 |
| [ADR-0066](ADR-0066-customer-status-is-a-lifecycle-label.md) | Customer Status Is a Lifecycle Label | Accepted | 2026-10-29 |

### 🟡 Partially Superseded

| # | Title | Status | Superseded By |
|---|-------|--------|---------------|
| [ADR-0003](ADR-0003-comprehensive-type-safety-implementation.md) | Comprehensive Type Safety Implementation | Partially Superseded | Typing strategy → [ADR-0009](ADR-0009-pragmatic-mypy-strategy.md); Romanian business types still valid |

### 🔴 Superseded / Historical

| # | Title | Status | Notes |
|---|-------|--------|-------|
| [ADR-0008](ADR-0008-mypy-removal.md) | MyPy Removal | Superseded | Replaced by [ADR-0009](ADR-0009-pragmatic-mypy-strategy.md) (pragmatic approach instead of full removal) |
| [ADR-0018](ADR-0018-django-encryption-key-management.md) | DJANGO_ENCRYPTION_KEY Management for 2FA | Superseded | Replaced by [ADR-0033](ADR-0033-encryption-architecture-consolidation.md) (AES-256-GCM consolidation) |
| [ADR-0022](ADR-0022-project-structure-strategic-seams.md) | Project Structure - Strategic Seams | Superseded | Described original single-service monolith; platform migrated to two-service split |
| [ADR-0023](ADR-0023-database-structure.md) | Database Structure — Table Naming Convention | Accepted | Canonical reference for all 119 `db_table` values and schema design decisions |
| [ADR-0024](ADR-0024-user-role-clarification.md) | User Model Design: is_staff vs admin_role | Superseded | Proposed `admin_role` rename was not implemented; actual field is `staff_role` |

---

## Cross-Reference Map

Key relationships between ADRs for quick navigation:

```
Type Safety Chain
  ADR-0003 (types) ──superseded by──▶ ADR-0009 (pragmatic mypy)
  ADR-0008 (mypy removal) ──superseded by──▶ ADR-0009
  ADR-0009 ──related──▶ ADR-0010 (admin type annotations)

Security & Auth
  ADR-0004 (custom 2FA) ──related──▶ ADR-0033 (encryption consolidation)
  ADR-0018 (encryption key mgmt) ──superseded by──▶ ADR-0033 (AES-256-GCM)
  ADR-0017 (portal fail-open) ──related──▶ ADR-0004, ADR-0033, ADR-0021
  ADR-0021 (email enumeration) ──standalone──

Configuration & Organization
  ADR-0005 (constants) ──related──▶ ADR-0015 (CRO), ADR-0016 (audit)
  ADR-0011 (test organization) ◀──mirrors──▶ ADR-0012 (app organization)
  ADR-0015 (CRO) ──related──▶ ADR-0016 (audit trail)

Infrastructure & Provisioning
  ADR-0019 (virtualmin) ──related──▶ ADR-0020 (async tasks / Django-Q2)
  ADR-0027 (hcloud SDK) ──related──▶ ADR-0029 (config drift detection)
  ADR-0013 (uv migration) ──standalone──

Platform Traffic Management
  ADR-0030 (rate limiting architecture) ──related──▶ ADR-0017 (portal fail-open)

Token & Inter-Service Auth
  ADR-0031 (API token auth) ──related──▶ ADR-0017, ADR-0024
  ADR-0032 (dual HMAC) ──related──▶ ADR-0017, ADR-0031

Encryption Architecture
  ADR-0033 (AES-256-GCM consolidation) ──extended by──▶ ADR-0040 (row-bound encrypted JSON)

Virtualmin Backups
  ADR-0059 (differential chain) ──related──▶ ADR-0051 (enabled-state ownership), ADR-0060 (API user)

Node Access
  ADR-0060 (locked-down master-admin API user) ──related──▶ ADR-0033 (vault-held API credential)

Billing Ownership
  ADR-0025 (amounts in cents) ──related──▶ ADR-0038 (proforma convergence)
  ADR-0038 ──extended by──▶ ADR-0039 (PRAHO-owned recurring billing)
  ADR-0039 ──related──▶ ADR-0034 (FSM lifecycle)
  ADR-0025 ──extended by──▶ ADR-0041 (foreign-currency e-Factura accounting)
```

---

## Categories

### 🧪 Testing & Quality
- [ADR-0001](ADR-0001-pytest-playwright-for-e2e-testing.md) — E2E testing with Playwright
- [ADR-0002](ADR-0002-strategic-linting-framework.md) — Ruff linting strategy
- [ADR-0014](ADR-0014-no-test-suppression-policy.md) — No skipping/suppressing tests
- [ADR-0028](ADR-0028-server-log-checking-e2e.md) — Backend log verification during E2E
- [ADR-0036](ADR-0036-tiered-ci-testing-strategy.md) — Tiered CI: every PR runs the required full gate; PostgreSQL full suite and the full lab run nightly and per release candidate

### 🔒 Security & Authentication
- [ADR-0004](ADR-0004-custom-2fa-implementation.md) — Custom TOTP 2FA
- [ADR-0006](ADR-0006-security-warning-configuration.md) — Security warning config
- [ADR-0017](ADR-0017-portal-auth-fail-open-strategy.md) — Portal sessions: no business data on the portal, credential binding, fail-open, and the NIST/OWASP session policy
- [ADR-0018](ADR-0018-django-encryption-key-management.md) — Encryption key management (superseded by ADR-0033)
- [ADR-0033](ADR-0033-encryption-architecture-consolidation.md) — Encryption architecture consolidation
- [ADR-0040](ADR-0040-row-bound-encrypted-json-fields.md) — Exact row binding and fail-loud encrypted JSON reads
- [ADR-0058](ADR-0058-pending-totp-enrolment.md) — a TOTP secret waiting for its first code lives encrypted in its own row, reused while fresh; recovery codes are shown once and stored nowhere
- [ADR-0060](ADR-0060-virtualmin-api-user-is-a-locked-down-master-admin.md) — the Virtualmin API user must be a master administrator; it is limited to the virtual-server module and locked by a per-user IP allow list and a firewall to the node admin allowlist
- [ADR-0063](ADR-0063-no-malware-scanning.md) — attachments are type-checked from their bytes and only ever served as downloads; PRAHO does no malware scanning, and the quarantine fields that implied it are gone
- [ADR-0079](ADR-0079-an-erased-persons-address-gets-no-mail.md) — an erasure blocks the person's address (an `erased` suppression, hashed, no copy kept), clears it as a contact and scrubs its stored mail; notices go to the customer's current contact or are held with an event, never to an address frozen on a document; the block lifts only when the mailbox is proven or an administrator lifts it
- [ADR-0021](ADR-0021-email-enumeration-prevention.md) — Email enumeration prevention
- [ADR-0030](ADR-0030-rate-limiting-architecture.md) — Throttle architecture and startup validation
- [ADR-0031](ADR-0031-api-token-authentication-strategy.md) — Token auth gaps and roadmap

### 🏗️ Architecture & Code Organization
- [ADR-0005](ADR-0005-single-constants-file-architecture.md) — Constants file pattern
- [ADR-0007](ADR-0007-function-level-cross-app-imports.md) — Circular import prevention
- [ADR-0011](ADR-0011-feature-based-test-organization.md) — Test file structure
- [ADR-0012](ADR-0012-internal-app-organization.md) — App file structure
- [ADR-0015](ADR-0015-configuration-resolution-order.md) — Configuration resolution
- [ADR-0016](ADR-0016-audit-trail-enforcement.md) — Audit trail enforcement
- [ADR-0026](ADR-0026-portal-frontend-architecture.md) — HTMX and component architecture for Portal
- [ADR-0034](ADR-0034-django-fsm2-state-machines.md) — django-fsm-2 state machines for status-driven models
- [ADR-0035](ADR-0035-unified-design-system.md) — Unified shared component design system

### 🔧 Type Safety & Tooling
- [ADR-0003](ADR-0003-comprehensive-type-safety-implementation.md) — Type safety (partially superseded)
- [ADR-0009](ADR-0009-pragmatic-mypy-strategy.md) — Pragmatic MyPy config
- [ADR-0010](ADR-0010-django-admin-type-annotations.md) — Admin type annotations
- [ADR-0013](ADR-0013-uv-package-manager-migration.md) — uv package manager
- [ADR-0037](ADR-0037-psycopg-v3-migration.md) — psycopg v3 PostgreSQL adapter
- [ADR-0052](ADR-0052-disposable-databases-and-migration-reset.md) — Disposable databases, migration reset, append-only history afterwards

### 🚀 Deployment
- [ADR-0054](ADR-0054-supported-deployment-paths.md) — native Ansible for servers, Docker Compose for Docker hosts, one operator env file; the Ansible Docker role is retired
- [ADR-0055](ADR-0055-portal-sessions-merge-concurrent-writes.md) — portal session saves merge concurrent writes by compare-and-swap; key groups, record maps, revocation preserved
- [ADR-0056](ADR-0056-portal-serves-requests-on-threads.md) — gunicorn gthread, 2 processes × 4 threads, so one customer waiting on Platform does not make the others wait; sync is the rollback
- [ADR-0057](ADR-0057-media-storage-filesystem-or-private-bucket.md) — `MEDIA_STORAGE=s3` puts media in a private bucket for container platforms; filesystem stays the default; reads only through Django, fails closed
- [ADR-0061](ADR-0061-account-hostnames-follow-the-account.md) — every hosting account gets an opaque provider hostname that follows it across nodes; customer domains point at it (our nameservers, ALIAS, or a www redirect), never at a node IP; mail follows the same name (proposed; phase 1 built behind a flag that stays off until phase 2)
- [ADR-0076](ADR-0076-one-node-lts.md) — customer nodes run Ubuntu 26.04 with distribution PHP 8.5, chosen by panel before any provider call; Blesta panel hosts are the one exception (Ubuntu 24.04, PHP 8.3); legacy Terraform binds image to panel without blocking teardown
- [ADR-0077](ADR-0077-etckeeper-configuration-history.md) — every PRAHO host keeps `/etc` in an etckeeper history; private-key files are ignored and any other key is kept out by a commit guard, passwords stay root-only; PRAHO runs bracket their changes with a run id and name uncertain attribution as uncertain
- [ADR-0073](ADR-0073-customer-sftp.md) — customer SFTP on v4 nodes: a second sshd on 2222 without PAM, chrooted to `/home`; a per-account allowlist Platform pushes in full to a pinned root helper, enforced twice (an nftables set union and `AllowUsers user@cidr`); node-local expiry and drift stops; fences before migrations, restores and component moves; evidence judged exactly
- [ADR-0078](ADR-0078-tenant-isolation-on-virtualmin-nodes.md) — one root node program converges each account's shell, GECOS, CGI, `.htaccess`, PHP pool and logs after every native change and reports one checked row that admission requires; files, SUID, the kernel tier (real hosts only) and apt-timer pausing complete the baseline
- [ADR-0062](ADR-0062-deployment-branding-layer.md) — a deployment is env + settings + a brand folder: brand (`company.brand_name`, `BRAND_DIR`), public company identity, the env-only fiscal seller that production requires, and legal documents staff publish as immutable releases

### 💰 Business & Domain
- [ADR-0071](ADR-0071-utc-clocks-operator-fiscal-dates-viewer-display.md) — fiscal dates are the operator's calendar whatever zone is active (`operator_today()`); subscription anchors are written once and periods advance on the operator calendar in UTC instants; logs are UTC; a lint enforces it
- [ADR-0019](ADR-0019-virtualmin-automatic-provisioning.md) — VirtualMin provisioning
- [ADR-0020](ADR-0020-async-task-processing-architecture.md) — Django-Q2 async tasks
- [ADR-0025](ADR-0025-monetary-amounts-in-cents.md) — Monetary amounts in cents
- [ADR-0027](ADR-0027-hcloud-sdk-infrastructure-provisioning.md) — Hetzner SDK provisioning
- [ADR-0029](ADR-0029-config-drift-detection.md) — Drift detection and remediation workflow
- [ADR-0038](ADR-0038-proforma-payment-convergence.md) — Atomic proforma payment and invoice convergence
- [ADR-0039](ADR-0039-praho-owned-recurring-billing.md) — PRAHO-owned subscriptions, consent, collection, and usage billing
- [ADR-0074](ADR-0074-paid-hosting-plan-changes.md) — customer-accepted supplement payments, scheduled downgrades, historical coverage and separately verified native fulfilment
- [ADR-0041](ADR-0041-foreign-currency-efactura-accounting.md) — provenanced FX snapshots and multi-currency e-Factura VAT
- [ADR-0053](ADR-0053-every-settled-refund-issues-a-storno.md) — every settled refund issues a storno credit note: amount, allocation, numbering, communication, e-Factura gate
- [ADR-0059](ADR-0059-differential-virtualmin-backups.md) — differential Virtualmin backups: a chain tracked on the account with epoch-fenced transitions, node-side binding under a lock with fingerprints, a two-layer write barrier for pair restores, retention that keeps bases, an hourly scheduler; the flag gates creation only

---

## Statistics

- **Total ADRs**: 76 (ADR-0001 through ADR-0068, ADR-0071, ADR-0073 to ADR-0079)
- **Active**: 70 (in the Active Decisions table: Accepted, Active, Implemented or Proposed)
- **Partially Superseded**: 1
- **Superseded / Historical**: 5
- **Next available**: ADR-0080 (ADR-0069, ADR-0070 and ADR-0072 are reserved by #784/#785, #786 and #779)
