# PRAHO Security Configuration Guide

Production deployment security settings and operational reference for PRAHO platform.

---

## 1. Environment Variables

Set these environment variables for production deployment:

```bash
# CRITICAL: Secure SECRET_KEY (50+ chars)
DJANGO_SECRET_KEY="your-secure-random-key-here-50-plus-characters"

# AES-256-GCM Encryption Key (for 2FA secrets, settings, tokens)
DJANGO_ENCRYPTION_KEY="base64-encoded-32-byte-key"
# Generate: python -c "import secrets, base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"

# Credential Vault Master Key (AES-256-GCM, for encrypted credential storage)
CREDENTIAL_VAULT_MASTER_KEY="base64-encoded-32-byte-key"
# Generate: python -c "import secrets, base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"

# SSL/TLS Configuration
ALLOWED_HOSTS="yourdomain.com,www.yourdomain.com"
DOMAIN="yourdomain.com"

# Database Security (with SSL)
DB_NAME="your_production_db"
DB_USER="your_db_user"
DB_PASSWORD="secure_db_password"
DB_HOST="localhost"
DB_PORT="5432"
DB_SSLMODE="require"

# Inter-Service HMAC Authentication
HMAC_SECRET="portal-to-platform-hmac-secret"
# Generate: python -c "import secrets; print(secrets.token_urlsafe(32))"
PLATFORM_TO_PORTAL_WEBHOOK_SECRET="platform-to-portal-webhook-hmac-secret"

# Cache: the Platform uses Django's DatabaseCache (ADR-0020). Redis is not
# supported, and production settings refuse to start if REDIS_URL is set.

# Email Security
EMAIL_HOST="smtp.your-provider.com"
EMAIL_PORT="587"
EMAIL_HOST_USER="your-email@domain.com"
EMAIL_HOST_PASSWORD="your-email-password"
EMAIL_USE_TLS="true"
```

Managed nodes with customer SFTP (ADR-0073) also need the allowlist helper's own key pair,
`PRAHO_SFTP_ALLOW_SSH_PUBLIC_KEY_PATH` and `PRAHO_SFTP_ALLOW_SSH_PRIVATE_KEY_PATH`, and the
setting `infrastructure.platform_egress_cidrs` (see `docs/deployment/MANAGED_NODE_SSH_PLAN.md`).

> See `.env.example.prod` for the full variable list.

---

## 2. Encryption at Rest

PRAHO uses **AES-256-GCM** authenticated encryption with two independent keys to limit blast radius:

| System | Key | Purpose |
|--------|-----|---------|
| App-level encryption | `DJANGO_ENCRYPTION_KEY` | Model field data: 2FA secrets, registrar credentials, EPP codes, OAuth tokens, server management credentials |
| Credential vault | `CREDENTIAL_VAULT_MASTER_KEY` | Infrastructure identity: VirtualMin root creds, cloud provider tokens (HCloud), SSH keys |

**Key format**: 32 random bytes, URL-safe base64 encoded. No PBKDF2 — random keys are used directly with AESGCM.

```bash
# Generate either key:
python -c "import secrets, base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

**Wire format**: `"aes:" + base64url(NONCE[12B] + CIPHERTEXT + TAG[16B])`

**Fail mode**: `ImproperlyConfigured` if keys are missing (fail-closed).

> For standards rationale (NIST SP 800-38D, RFC 5116, ISO 19772, GDPR mapping), see [ADR-0033: Encryption Architecture Consolidation](../ADRs/ADR-0033-encryption-architecture-consolidation.md).

**Binding**: each stored secret is bound (AES-GCM associated data) to its table, field and row. Vault credentials
are also bound to the `(service_type, service_identifier)` they are found by, and a Virtualmin node's or server's
API password to its `hostname`. A value copied to another row, or a row renamed in the database, no longer
decrypts. The global master and SSH credentials are only used for a node whose own credential resolves.

- Rename a node through the application (the server form): its API password is re-bound to the new hostname.
- Never `UPDATE` a vault credential's `service_identifier` or a server's `hostname` in SQL, and never bulk-update
  them (the ORM refuses): store the credential again under the new name instead.
- Upgrading to the release that adds this binding re-encrypts existing secrets (migrations `common 0005`,
  `provisioning 0012`). A process still on the previous release writes the old binding, and cannot read the new
  one, until it restarts: `deploy.sh` and the native role run `manage.py rebind_secrets` (idempotent) once every
  service runs the new release. A manual upgrade stops the platform and its workers before `migrate`, or runs
  `rebind_secrets` after restarting them. Both abort with nothing changed on a secret that opens under neither
  binding (a wrong `CREDENTIAL_VAULT_MASTER_KEY` looks the same).
- Rolling back: an older release ignores these applied migrations and cannot read re-bound secrets. Every released
  tag also predates the row binding itself, so roll back to one with a full rollback from a pre-upgrade backup
  (`rollback.sh full`); take that backup with this checkout's `deploy/scripts/backup.sh` before upgrading, which
  writes the media and metadata files the full rollback needs. Only a build that has the row binding but not the natural-key binding can be reached by
  reversing: stop the platform and its workers, run `manage.py migrate common 0004` and
  `manage.py migrate provisioning 0011` on this release, and keep the writers stopped until the target starts.

### 2.1 Key Isolation (HKDF Domain Separation)

Beyond the two AES-256-GCM encryption keys, PRAHO derives **domain-specific keys** using HKDF-SHA256 (RFC 5869) for HMAC operations and non-encryption crypto. This implements NIST SP 800-57 Part 1 Section 5.2 (key separation) — a compromise of one derived key does not affect others.

| Domain | Purpose | Optional env var override |
|--------|---------|--------------------------|
| `mfa-backup` | MFA backup code pepper | `MFA_BACKUP_CODE_PEPPER` |
| `unsubscribe` | Unsubscribe token generation | `UNSUBSCRIBE_TOKEN_SECRET` |
| `siem-hash-chain` | SIEM audit log hash chain | `SIEM_HASH_CHAIN_SECRET` (recommended for production) |
| `sensitive-data-hash` | HMAC for sensitive data hashing | `SENSITIVE_DATA_HASH_KEY` |
| `email-recipient-digest` | Keyed digests of stored email recipients, for GDPR erasure and export | `EMAIL_RECIPIENT_DIGEST_SECRET` |

**How it works**: `apps/common/key_derivation.py` uses `HKDF(SHA256, length=32, info=f"praho-{domain}")` with `settings.SECRET_KEY` as input key material. If a domain-specific env var is set (>= 32 chars), it is used directly instead of HKDF derivation.

**GDPR Art. 5(1)(c) compliance**: Unsubscribe URLs use opaque UUID tokens (`UnsubscribeToken` model) instead of hash-based tokens. No email addresses or PII appear in unsubscribe URLs, satisfying the data minimization principle.

---

## 3. TLS/SSL Configuration

### Protocol Versions

| Setting | Value | Notes |
|---------|-------|-------|
| Minimum TLS | TLS 1.2 | For compatibility |
| Preferred TLS | TLS 1.3 | Modern security |
| SSL Redirect | Enabled (default) | Configurable via `DJANGO_SECURE_SSL_REDIRECT`. Set `false` behind TLS proxy. |

### Cipher Suites

Neither Caddy config sets `protocols` or `ciphers`, so Caddy's defaults apply. Check what a live
host offers with `nmap --script ssl-enum-ciphers -p 443 <domain>`.

### HSTS Configuration

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

Django settings (`config/settings/prod.py`):
- `SECURE_HSTS_SECONDS = 31536000` (1 year)
- `SECURE_HSTS_INCLUDE_SUBDOMAINS = True`
- `SECURE_HSTS_PRELOAD = False` in both services

Behind Caddy, the edge owns the header: every Caddy config sends `HSTS_POLICY` and replaces
Django's. Production leaves it unset (the value above); staging sets `max-age=3600`. The Django
settings apply only where no edge fronts the service. See `docs/deployment/HTTPS_DEPLOYMENT_CHECKLIST.md`.

### Certificates

Caddy obtains and renews the certificates for `PORTAL_DOMAIN` and `PLATFORM_DOMAIN` itself, over
ACME (Let's Encrypt by default), with `ACME_EMAIL` as the account contact. Both edge configs do
this: Docker's `deploy/caddy/Caddyfile` and the native role's `Caddyfile.native.j2`. There is no
certbot step and no renewal timer to install.

> For full TLS rollout procedures, see [HTTPS Deployment Checklist](../deployment/HTTPS_DEPLOYMENT_CHECKLIST.md).

---

## Caddy hostname routing and staff access

Caddy requires two distinct bare hostnames: `PORTAL_DOMAIN` and `PLATFORM_DOMAIN`.
Both services own `/dashboard/`, `/billing/`, `/tickets/`, `/i18n/`,
`/cookie-policy/` and `/api/`. One hostname cannot serve both sets of routes.
The former path split never made the complete staff and customer UIs reachable together.

| Hostname | Path | Edge policy and owner |
|----------|------|-----------------------|
| Portal | `/static/*` | Portal static files |
| Portal | `/status/` | Public Portal health |
| Portal | All other paths, including `/api/*` | Portal, with a 5 MB request body cap |
| Platform | `/api/users/health/*` | Public Platform health |
| Platform | `/integrations/webhooks/*` | Platform; provider authentication remains in Django |
| Platform | `/api/*` | Platform; application authentication remains in Django |
| Platform | All other paths, including static/media and staff login | Staff CIDR allowlist, otherwise 403 |

The API is intentionally reachable independently of the staff CIDR gate.
`PortalServiceHMACMiddleware._AUTH_EXEMPT_EXACT_PATHS_RAW` currently exempts
`/api/users/health` and `/api/orders/products` (with trailing-slash normalization). Its authenticated staff-session GET exception
under `/api/customers/` also remains reachable through the public API handle.
Caddy does not replace these application authentication rules.

### Upgrade / PR deploy notes

- Set DNS and certificates for both hostnames before switching the Caddy config. Caddy
  refuses to start when either domain variable is unset; there is no fallback hostname.
  Pass both domain variables to both Django services and include each public
  hostname in that service's `ALLOWED_HOSTS`. Production settings derive CSRF
  trusted origins from those hosts and absolute URLs from the domain variables.
- Standalone Compose accepts `PLATFORM_ALLOWED_CIDRS="127.0.0.1/32 ::1/128"`.
  CIDRs are **space-separated**; commas make Caddy validation fail.
  Replace/add the actual staff or VPN networks before deploying.
  `PORTAL_TRUSTED_PROXY_CIDRS` is a separate, comma-separated Django setting.
- Existing Ansible installations must set `platform_allowed_ips` in inventory
  host_vars/group_vars at upgrade. The native role defaults to
  `["127.0.0.1/32", "::1/128"]`; an empty list also falls back to loopback.
  The standalone Compose environment variable does not configure Ansible.
- `DOMAIN` remains a legacy fallback for the Portal in combined/Portal-only
  Compose and for the Platform in Platform-only Compose. Set both explicit domain
  variables when deploying; the combined Platform default is `platform.localhost`.
- Update external monitors to Portal `/status/` and Platform
  `/api/users/health/`. Remove the old `/health/` and `/portal-health/` URLs.
  Update bookmarks and integrations that relied on the former shared hostname.
- Caddy must be the edge. Its [remote_ip matcher](https://caddyserver.com/docs/caddyfile/matchers#remote-ip)
  uses the immediate peer; client-supplied `X-Forwarded-For` and `X-Real-IP`
  do not grant staff access. [Sibling handles](https://caddyserver.com/docs/caddyfile/directives/handle)
  keep the public routes outside the staff gate.
- Verify the peer observed through Docker's published port before trusting the
  allowlist. If distinct clients appear as the same bridge/proxy address, allowing
  that address admits all of them. Fix ingress source preservation or enforce the
  staff boundary at the preceding ingress; do not allow a shared gateway blindly.
- The File access address check (ADR-0073 section 9) relies on the same source
  preservation: each address-check name answers with the peer Caddy saw. Leave
  `PRAHO_ADDRESS_IPV4_DOMAIN` and `PRAHO_ADDRESS_IPV6_DOMAIN` unset wherever
  distinct clients appear as one address, or a customer would allow everyone
  behind it. The portal also offers detection only with a non-empty
  `PORTAL_TRUSTED_PROXY_CIDRS`. Detection only fills in a suggestion: the
  customer still confirms their identity, and Platform checks every network.
- Prevent direct access to Django from bypassing Caddy. Platform-only Compose
  still publishes port 8700; restrict it with the deployment firewall/private
  network. Portal-only also publishes 8701.

### Routing acceptance

Run `pytest -o addopts='' tests/deploy/test_caddy_routing.py -m 'not docker'`
for template, defaults, host propagation and route structure contracts.
Run `pytest -o addopts='' tests/deploy/test_caddy_routing.py -m docker -s`
with a working Docker daemon and the official `caddy:2-alpine` image.
These checks validate all three static configs and both rendered templates,
reject comma-separated CIDRs, and exercise the actual Caddy proxy and allowlist.
The HTTP routing fixture substitutes observable upstreams; it retains the
production matchers, sibling handles and gate. It checks an allowed loopback
peer, a separate container peer and traffic through the published Docker port,
including spoofed forwarding headers. Record the reported peer addresses.

Container routing probes do not establish Django login or CSRF correctness.
Before rollout, start real Platform and Portal services behind a local Caddy
container using the two hostnames and trusted local HTTPS certificates. Set
`DEBUG=False`, the domains, host lists, Portal proxy trust and shared HMAC secrets.
From a non-loopback customer connection, log in at the Portal hostname, open
the dashboard, and submit a real form such as a language change at
`/i18n/setlang/` with its CSRF token; verify the resulting saved/session state.
From an explicitly allowed staff connection, log in at the Platform hostname
and open the staff dashboard. From an untrusted connection, verify staff login
and dashboard return 403 even with spoofed forwarding headers, while both
health endpoints and a correctly signed API request remain reachable.
Record these results in the deployment/PR evidence before approval.

---

## 4. Security Headers

### Django SecurityHeadersMiddleware

Source: `apps/common/middleware.py` — `SecurityHeadersMiddleware`

| Header | Value |
|--------|-------|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `X-XSS-Protection` | `1; mode=block` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` |

### Content Security Policy (CSP)

Both services send a nonce-only policy: `script-src` and `style-src` carry the request's nonce,
`script-src-attr` and `style-src-attr` are `'none'`, and neither `'unsafe-inline'` nor `'unsafe-eval'`
appears (#284, #206). A request without a nonce fails closed. The exact policies, the Portal's
`CSP_PROFILE` / `CSP_REPORT_ONLY` settings and the verification procedure are in
[Template and CSP Security](../development/TEMPLATE-AND-CSP-SECURITY.md#content-security-policy-csp).

### Edge Headers (Caddy)

Source: `deploy/caddy/Caddyfile` (Docker) and
`deploy/ansible/roles/praho-native/templates/Caddyfile.native.j2` (native). Both sites in both
configs set the same headers:

| Header | Value |
|--------|-------|
| `Strict-Transport-Security` | `HSTS_POLICY` (see [HSTS Configuration](#hsts-configuration)) |
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |
| `Server` | removed |

The edge sets no `Content-Security-Policy`: each service's middleware owns CSP, and
`tests/integration/test_security_hardening.py::TestProxyCSPOwnership` keeps it that way.

### Production Cookie Security

Source: `config/settings/prod.py`

| Setting | Value |
|---------|-------|
| `CSRF_COOKIE_SECURE` | `True` |
| `CSRF_COOKIE_HTTPONLY` | `True` |
| `SESSION_COOKIE_SECURE` | `True` |
| `SESSION_COOKIE_HTTPONLY` | `True` |
| `SESSION_COOKIE_SAMESITE` | `Lax` |

---

## 5. Authentication and Session Security

### Password Hashing

Primary: **Argon2id** (memory-hard). Fallbacks: PBKDF2-SHA256, BCrypt.

Source: `config/settings/base.py` — `PASSWORD_HASHERS`

### Account Lockout

- `ACCOUNT_LOCKOUT_THRESHOLD = 5` — lockout starts at the fifth consecutive failure for Portal and staff web logins
- The ladder starts at the threshold: failures 5/6/7/8/9/10+ lock for 5/15/30/60/120/240 minutes
- Staff web login calls `increment_failed_login_attempts` through `_handle_failed_login`; its POST decorators enforce `rate_limit(key="ip", rate="15/m")` and `rate_limit(key="post:email", rate="8/m")`
- Platform Portal-login limit: 10 failures/minute per valid forwarded client IP in an HMAC-signed body; the budget is checked before password verification and charged only for rejected credentials, locked/inactive accounts or failed MFA
- Platform password reset request and confirmation limit: 5 requests/minute shared per valid forwarded client IP
- Missing or malformed forwarded IPs skip only the per-client limit; the per-portal auth bucket still applies
- Both password reset endpoints require Portal HMAC authentication
- Tracked via `failed_login_attempts` and `account_locked_until` fields on User model


### Session Security

Source: `config/settings/prod.py`

| Setting | Value |
|---------|-------|
| `SESSION_COOKIE_AGE` | `3600` (1 hour) |
| `SESSION_EXPIRE_AT_BROWSER_CLOSE` | `True` |
| `SESSION_COOKIE_NAME` | `praho_sessionid` |
| `SESSION_SAVE_EVERY_REQUEST` | `True` |
| `SECURE_PROXY_SSL_HEADER` | `("HTTP_X_FORWARDED_PROTO", "https")` |

### Login Rate Limiting

- Portal login: 5 failures per IP per 15 minutes and 5 failures per email per 30 minutes; successful login clears these counters
- Portal MFA reauthentication: 5 failures per session user per 15 minutes, checked only for POSTs under `/mfa/`
- Denied customer switches do not consume authentication budgets
- Registration and password reset requests use a separate Portal IP volume budget of 10 POSTs per 15 minutes
- Platform outages and transport failures do not consume Portal login failure budgets
- Staff web login: 15 POSTs/minute per IP and 8 POSTs/minute per submitted email, plus the account lockout above

### Portal Proxy Trust

Set `PORTAL_TRUSTED_PROXY_CIDRS` to a comma-separated list of trusted reverse
proxy CIDRs. Production and staging refuse to start with an empty list.
The deployment check reports `portal.E001` outside DEBUG and `portal.W001` in DEBUG.

For native Caddy on the same host, use `127.0.0.1/32,::1/128`. For Docker,
use the Compose network subnet containing the proxy; `172.16.0.0/12` is an
example range and should be narrowed to the actual project subnet. Managed
container deployments must use their ingress proxy's CIDRs. Native deployments
copy the operator env file documented by the root `.env.example.*` files.

If custom settings run outside DEBUG without proxy trust, Portal authentication
IP and volume buckets are disabled and a security warning is logged once per
process. The email and MFA user budgets remain active. Login requests omit
`client_ip` from their signed body, so Platform also skips its forwarded-IP
login budget. With configured trust, only headers from trusted proxy addresses
are used to resolve the client IP.

> For MFA setup and key management details, see [MFA Setup and Key Management](MFA-SETUP-AND-KEY-MANAGEMENT.md).

---

## 6. Inter-Service Security

Portal authenticates to Platform using HMAC-SHA256 signed requests. No JWT.

### HMAC Authentication Protocol

Source: `apps/common/middleware.py` — `PortalServiceHMACMiddleware`

**Canonical string** (signed payload):
```
METHOD\n
NORMALIZED_PATH\n
CONTENT_TYPE\n
BODY_HASH\n
PORTAL_ID\n
NONCE\n
TIMESTAMP
```

| Component | Details |
|-----------|---------|
| Body hash | SHA-256 of request body, base64-encoded |
| Signature | HMAC-SHA256 of canonical string, hex-encoded |
| Timestamp window | 300 seconds (5 minutes) |
| NTP skew tolerance | 2 seconds forward |
| Nonce length | 32-256 bytes |
| Nonce deduplication | Atomic claim in the counter table (`counters.claim`), TTL = timestamp window + 30s |
| Comparison | `hmac.compare_digest()` (timing-safe) |

### HMAC Rate Limiting

- **Per principal first** (ADR-0030): each request's principal (`user:<id>` from the
  signed body, else `ip:<addr>` from the signed `client_ip`, else `anonymous`) has its own
  buckets, `hmac_rl:{portal_id}:principal:{principal}[:burst|:auth]:{window_index}`. Defaults
  per minute: 120 plus 40 per 10 s for a customer, 600 for anonymous, 30 per principal on the
  auth paths and 120 for anonymous auth traffic. A principal over its budget is refused
  without charging the portal-wide buckets below.
- **Portal-wide ceilings**: `hmac_rl:{portal_id}:{client_ip}:{window_index}` (default 1000 per
  minute) and, for login, password reset and reset confirmation,
  `hmac_rl:{portal_id}:{client_ip}:auth:{window_index}` (default 600). `client_ip` here is the
  transport/proxy-resolved IP, usually the Portal container's, not the end user's.
- Settings, all environment-overridable and validated at startup (each principal budget below
  its ceiling): `HMAC_RATE_LIMIT_MAX_CALLS`, `HMAC_RATE_LIMIT_MAX_AUTH_CALLS`,
  `HMAC_RATE_LIMIT_PRINCIPAL_PER_MINUTE`, `HMAC_RATE_LIMIT_PRINCIPAL_BURST`,
  `HMAC_RATE_LIMIT_PRINCIPAL_AUTH_PER_MINUTE`, `HMAC_RATE_LIMIT_ANONYMOUS_PER_MINUTE`,
  `HMAC_RATE_LIMIT_ANONYMOUS_AUTH_PER_MINUTE`. `HMAC_RATE_LIMIT_WINDOW` is 60 seconds.
- Public endpoints (`@public_api_endpoint`, e.g. currencies and the product catalog) are not
  portal-authenticated, skip this limiter and keep their own per-view limits.
- Login, both password-reset endpoints, and `/api/customers/register/` require
  HMAC authentication. The duplicate `/api/users/register/` route has been removed.
- Registration (`/api/customers/register/`) creates nothing. It stores a pending registration,
  answers 202 for every accepted request, and a worker mails the address either a confirmation
  link or a note that it already has an account. It never looks up the address, the company or
  the VAT number, so it cannot tell anyone whether they exist. Its per-client limits are
  `RegistrationClientIPThrottle` (`auth_register_ip`, `5/minute`) and the
  `security.registration_rate_limit_per_ip` budget, both keyed on the signed `client_ip`; the
  path is charged to the middleware's authentication buckets.
- Fixed-window counters include `window_index = int(now // window)` in their
  keys. Window rollover therefore works with DatabaseCache even when incrementing
  a counter changes its expiry. Retry-After reports the time until the next boundary.
- `LoginClientIPThrottle` carries `auth_login_ip` (`10/minute`) through startup
  validation. The plain Django `portal_login_api` view uses `fixed_window_limited`
  with `login_ip:{client_ip}:{window_index}`, peeking before authentication and
  charging only failures.
- `ResetClientIPThrottle` (`auth_reset_ip`, `5/minute`) is attached to both password
  reset endpoints. Its per-client budget becomes active when Portal forwards
  `client_ip` on those calls; that forwarding is scheduled for a later package.
- `RegistrationConfirmClientIPThrottle` (`auth_register_confirm_ip`, `5/minute`) is attached
  to `/api/users/register/confirm/` and `/api/users/register/pending/` (which shows a link's
  holder what confirming would create). Both require HMAC authentication and are charged to
  the middleware's authentication buckets, like login and password reset.
- `MFACredentialThrottle` (`mfa_credential`, `15/hour`) charges each person for every password
  or second-factor check through the Portal, before the view runs, through
  `fixed_window_limited`. Authentication accepts a user id only in the spelling the HMAC
  middleware counts and only for the person it counted, so a body naming two users, or an id
  spelled `"+7"`, is refused rather than going uncounted.
- `CustomerSecretRevealThrottle` (`customer_secret_reveal`, `10/hour`) and
  `CustomerSftpAllowlistWriteThrottle` (`customer_sftp_allowlist_write`, `30/hour`) charge the
  customer the HMAC middleware verified in the signed body, per service in the URL, through
  `fixed_window_limited` before the view runs (#787). Showing the SFTP password and changing who
  may reach a site's files each need an identity check made on the confirm page, and a window
  stays open for 300 seconds, so each reveal and each write is budgeted and audited. A counter
  store that cannot be reached answers 503.
- Forwarded-IP limits accept only a valid IP string in an HMAC-authenticated body.
  Missing or malformed IPs skip that limit without falling back to the transport IP.


### CSRF and Host Validation

- `CSRF_TRUSTED_ORIGINS` derived from `ALLOWED_HOSTS`
- `ALLOWED_HOSTS` validated at startup: raises `ImproperlyConfigured` if contains `*` wildcard

---

## 7. Rate Limiting

Source: `apps/common/performance/rate_limiting.py`

Each throttle's rate comes from its scope in `THROTTLE_RATES` (`config/settings/base.py`). The
defaults below are `DEFAULT_THROTTLE_RATES`; three can be overridden from the environment.
`tests/api/test_throttle_architecture_guardrails.py` fails if this table and the code disagree.

| Throttle class | Scope | Default rate | Keyed by | Used by |
|---|---|---|---|---|
| `PortalHMACRateThrottle` | `portal_hmac` | `200/minute` | Verified portal and the signed principal; not applied to other traffic. Env `THROTTLE_RATE_PORTAL_HMAC` | DRF default; HMAC views |
| `PortalHMACBurstThrottle` | `portal_hmac_burst` | `100/10s` | Verified portal and the signed principal; not applied to other traffic | DRF default; HMAC views |
| `PortalHMACCreateUserThrottle` | `portal_hmac_create_user` | `30/min` | Verified portal only. Env `THROTTLE_RATE_PORTAL_CREATE_USER` | `customer_users_create` |
| `CustomerRateThrottle` | `customer` | `200/minute` | Current customer, else user, else client IP; skips portal traffic. Env `THROTTLE_RATE_CUSTOMER` | DRF default |
| `BurstRateThrottle` | `burst` | `60/10s` | User, else client IP; skips portal traffic | DRF default |
| `StandardAPIThrottle` | `sustained` | `2000/hour` | User, else client IP | `token/me/`, `token/revoke/` |
| `BurstAPIThrottle` | `api_burst` | `120/min` | User, else client IP | `token/me/`, `token/revoke/` |
| `AuthThrottle` | `auth` | `10/minute` | Client IP | `obtain_token` |
| `TokenRequestAccountThrottle` | `token_request` | `5/minute` | Hash of the submitted email | `obtain_token` |
| `LoginClientIPThrottle` | `auth_login_ip` | `10/minute` | End-user IP in the Portal's signed body | Startup validation only; `portal_login_api` applies the rate through `fixed_window_limited` |
| `ResetClientIPThrottle` | `auth_reset_ip` | `5/minute` | End-user IP in the Portal's signed body | Both password-reset endpoints |
| `RegistrationClientIPThrottle` | `auth_register_ip` | `5/minute` | End-user IP in the Portal's signed body | `/api/customers/register/` |
| `RegistrationConfirmClientIPThrottle` | `auth_register_confirm_ip` | `5/minute` | End-user IP in the Portal's signed body | `/api/users/register/pending/`, `/api/users/register/confirm/` |
| `PublicLookupClientIPThrottle` | `public_lookup_ip` | `10/minute` | End-user IP in the Portal's signed body | `/api/customers/company-lookup/` (ANAF register; also a global `20/m` cap on calls to ANAF), `/api/users/register/prefill/` |
| `MFACredentialThrottle` | `mfa_credential` | `15/hour` | The person the HMAC middleware read from the signed body, in the database counter store; not applied to other traffic | 2FA enrolment verify, disable and backup-code regeneration, and password change |
| `CustomerSecretRevealThrottle` | `customer_secret_reveal` | `10/hour` | The customer in the signed body and the service in the URL, in the database counter store; not applied to other traffic | `/api/services/<id>/files/password/` |
| `CustomerSftpAllowlistWriteThrottle` | `customer_sftp_allowlist_write` | `30/hour` | The customer in the signed body and the service in the URL, in the database counter store; not applied to other traffic | `/api/services/<id>/files/networks/` add, extend and remove |
| `OrderCreateThrottle` | `order_create` | `20/min` | Portal for HMAC traffic, else user, else client IP | Order creation |
| `OrderCalculateThrottle` | `order_calculate` | `60/min` | Portal for HMAC traffic, else user, else client IP | Cart totals and preflight |
| `OrderListThrottle` | `order_list` | `200/min` | Portal for HMAC traffic, else user, else client IP | Order list, detail and confirmation |
| `ProductCatalogThrottle` | `product_catalog` | `400/min` | Portal for HMAC traffic, else user, else client IP | Product catalog |
| `SessionValidationThrottle` | `session_validation` | `60/min` | Portal for HMAC traffic, else user, else client IP | `validate_session_secure` |

The order and session throttles subclass `EndpointRateThrottle`, and the four client-IP throttles
subclass `ForwardedClientIPThrottle`; neither base has a scope of its own. The `anon` scope
(`40/minute`) has no class: it exists so DRF's built-in anonymous throttle validates at startup.

Portal traffic is limited a second time, before any view, by `PortalServiceHMACMiddleware`'s
per-principal and portal-wide budgets (the `HMAC_RATE_LIMIT_*` settings above).

> See [ADR-0030: Rate Limiting Architecture](../ADRs/ADR-0030-rate-limiting-architecture.md) for design rationale.

---

## 8. Outbound HTTP Security

All outbound HTTP requests **must** use the helpers in `apps.common.outbound_http` to prevent SSRF.

### API Functions

| Function | Service | Purpose |
|----------|---------|---------|
| `safe_request(method, url, policy=...)` | Platform | DNS-pinned `requests`-compatible API |
| `safe_urlopen(url, policy=...)` | Platform | `urllib` wrapper for callsites needing `HTTPResponse` |
| `portal_request(method, url, ...)` | Portal | Thin wrapper enforcing HTTPS/timeout/no-redirects |

### Pre-Built Policies

| Policy | HTTPS Required | Redirects | Timeout | DNS Pinning | Retries |
|--------|---------------|-----------|---------|-------------|---------|
| `STRICT_EXTERNAL` (default) | Yes | No | 30s (10s connect) | Yes | 0 |
| `TRUSTED_PROVIDER` | Yes | No | 60s | Yes | 3 |
| `INTERNAL_SERVICE` | No (HTTP allowed) | No | 30s | No | 0 |

### SSRF Prevention

- **DNS pinning**: Resolved IPs checked against private ranges before connection
- **Private IP blocking**: RFC 1918, loopback, link-local, RFC 6598 ranges blocked
- **Dangerous ports blocked**: FTP(21), SSH(22), Telnet(23), SMTP(25), DNS(53), RPC(135), NetBIOS(139), SMB(445), MSSQL(1433), Oracle(1521), MySQL(3306), RDP(3389), PostgreSQL(5432), Redis(6379), Elasticsearch(9200), Memcached(11211), MongoDB(27017)

### Adding a New Outbound Integration

1. Define an `OutboundPolicy` with appropriate `allowed_domains`, `timeout_seconds`, and `verify_tls`
2. Call `safe_request(method, url, policy=your_policy, ...)`
3. Add tests verifying private IP rejection and redirect blocking
4. Never use raw `requests.get/post` or `urllib.request.urlopen` outside the helper module

`safe_request()` accepts normal request-construction options plus the transport
options `timeout`, `stream`, and `cert`. Transport options are applied only after
DNS pinning. A caller timeout may tighten the policy timeout but cannot increase
it; caller-supplied `verify` and `allow_redirects` values never override the
selected `OutboundPolicy`. Caller-supplied proxies are rejected because they
would bypass the DNS-pinned connection guarantee.

---

## 9. Production Validation

### Secret Key Validation

`validate_production_secret_key()` in `config/settings/base.py` raises `ValueError` if `SECRET_KEY` starts with `django-insecure-` prefix.

### ALLOWED_HOSTS Enforcement

Production settings (`config/settings/prod.py`) parse `ALLOWED_HOSTS` from environment and raise `ImproperlyConfigured` if the value contains a `*` wildcard.

### Django Deploy Check

```bash
python manage.py check --deploy
# Expected: "System check identified no issues"
```

### Pre-Deploy Security Commands

```bash
# Static security analysis (Semgrep + credential scanning)
make lint-security

# Service isolation validation
make test-security

# Django deployment checks
python manage.py check --deploy
```

---

## 9. TLS Certificates

Caddy issues and renews the certificates automatically; see [Certificates](#certificates).

### Certificate Verification

```bash
# Check certificate expiry
echo | openssl s_client -connect yourdomain.com:443 2>/dev/null | openssl x509 -noout -dates

# Test TLS configuration
curl -I https://yourdomain.com
```

### Security Headers Enabled

The platform automatically applies these security headers:

- **HSTS**: HTTP Strict Transport Security (1 year)
- **CSP**: Content Security Policy
- **X-Frame-Options**: DENY (prevents clickjacking)
- **X-Content-Type-Options**: nosniff
- **X-XSS-Protection**: 1; mode=block
- **Referrer-Policy**: strict-origin-when-cross-origin

### Authentication Security

- Secure Password Hashing: Argon2 (industry standard)
- Two-Factor Authentication: TOTP with encrypted secrets
- Account Lockout: Progressive delays (5min → 4hr)
- Rate Limiting: Three-layer protection (portal middleware + platform global DRF + platform per-view DRF)
- Session Security: Secure, HttpOnly cookies
- CSRF Protection: Enabled for all user endpoints

Rate-limit scopes are centrally configured via `THROTTLE_RATES` and validated at startup.
Platform responses standardize `429` handling with parseable error payloads and `Retry-After`.

---

## 10. OWASP Top 10 Compliance

| Vulnerability | Status | Implementation |
|---------------|--------|----------------|
| A01 - Broken Access Control | Mitigated | Role-based permissions (7 decorators), object-level checks |
| A02 - Cryptographic Failures | Mitigated | AES-256-GCM encryption, Argon2 hashing — see [ADR-0033](../ADRs/ADR-0033-encryption-architecture-consolidation.md) |
| A03 - Injection | Mitigated | Django ORM, parameterized queries, no raw SQL |
| A04 - Insecure Design | Mitigated | CSRF protection, HMAC inter-service auth, strategic seams pattern |
| A05 - Security Misconfiguration | Mitigated | Hardened settings, security headers, `check --deploy` validation |
| A06 - Vulnerable Components | Mitigated | UV lockfile, Semgrep SAST, pre-commit credential scanning |
| A07 - Auth Failures | Mitigated | Argon2 hashing, MFA (TOTP + WebAuthn), progressive lockout |
| A08 - Software Integrity | Mitigated | Package verification, Docker non-root user, portal isolation |
| A09 - Logging Failures | Mitigated | 180+ audit event types, SIEM-ready JSON formatting, rotating file handlers |
| A10 - SSRF | Mitigated | `safe_request()` with DNS pinning, private IP blocking, dangerous port list |

---

## 11. Pre-Deployment Checklist

- [ ] Set secure `DJANGO_SECRET_KEY` (50+ characters, not `django-insecure-` prefix)
- [ ] Set `DJANGO_ENCRYPTION_KEY` and `CREDENTIAL_VAULT_MASTER_KEY`
- [ ] Configure distinct `PORTAL_DOMAIN` and `PLATFORM_DOMAIN`, pass both to both services, and include each public hostname in its service's `ALLOWED_HOSTS` (no wildcards)
- [ ] Set staff/VPN CIDRs before upgrade: space-separated `PLATFORM_ALLOWED_CIDRS` for Compose or `platform_allowed_ips` for Ansible; empty Ansible lists no longer allow public staff access
- [ ] Validate all four Caddy configurations and confirm comma-separated staff CIDRs fail validation
- [ ] Record non-loopback peer addresses through Docker's published port and verify spoofed forwarding headers cannot grant staff access
- [ ] Verify real Portal login/form submission and allowed staff login through local Caddy with `DEBUG=False`
- [ ] Restrict direct Django ports and update monitors/bookmarks for the two hostnames and actual health URLs
- [ ] Enable SSL/TLS with valid certificate
- [ ] Set secure database passwords with `DB_SSLMODE=require`
- [ ] Configure email with TLS encryption
- [ ] Set `HMAC_SECRET` for portal-platform communication
- [ ] Set `PORTAL_TRUSTED_PROXY_CIDRS` on the Portal (production and staging refuse to start without it)
- [ ] Set `portal.public_base_url` in Settings before customers use password reset
- [ ] Run `python manage.py validate_vat_numbers --blocked-orders` right after `migrate` on the first deploy with the VIES gate (`billing.reverse_charge_requires_vies`)
- [ ] Review [HTTPS Deployment Checklist](../deployment/HTTPS_DEPLOYMENT_CHECKLIST.md) for TLS rollout
- [ ] Run `make lint-security` before deploy
- [ ] Run `python manage.py check --deploy`
- [ ] Verify rate limiting is working
- [ ] Test MFA functionality
- [ ] Check security headers in browser DevTools

---

## Host /etc history (ADR-0077)

Every PRAHO host keeps `/etc` in an etckeeper git history: `/etc/.git` and `/etc/.etckeeper` are root-only
(`core.sharedRepository=0600`, checked by the play), with apt, daily and PRAHO-run commits.

- **Ignored:** every private-key file (`*.key`, `*.p12`, `*.pfx`, `*.ppk`, `ssl/virtualmin/*/ssl.everything`, `ssl/private/`, the SSH host keys,
  `webmin/miniserv.pem`, `usermin/miniserv.pem`, `praho/keys/`, certbot's `letsencrypt/archive/`, `keys/` and `accounts/`). The ignore rules are in place, and proven, before the
  package's first commit.
- **Commit guard:** `40praho-private-key-guard`, in etckeeper's `commit.d` and `pre-commit.d`, keeps any other
  staged PEM private key, text or binary, out of every commit (apt, daily, PRAHO, or a hand-run `git commit`). It
  excludes the file and reports it in syslog and in `/var/lib/praho-etckeeper/refused-keys`, without failing apt or
  the run.
- **Tracked, root-only:** password-bearing files (Virtualmin domain files, `shadow`, `mysql/debian.cnf`,
  `/etc/praho-blesta-config`, the CrowdSec credentials). Their history is password history.
- **Never pushed off the host.** It is inside provider disk snapshots like the rest of `/etc`.
- **Existing repositories:** the role refuses one whose history or index already holds a secret path or any blob with
  a PEM private key, and it never rewrites history.
- **What leaves the host:** only drift attribution (ADR-0077 §6), on a managed node's Inspect: file names and commit
  subjects, bounded to 10 files and 3 commits each. Paths and subjects are printable ASCII. The quoted apt command
  line becomes `"..."`, and `.etckeeper` is never listed. Never a diff or a file's contents. Platform re-validates the
  answer and stores it beside the security review, outside its digest. The explainer only reads: it never takes git's
  index lock.

## Related Documents

- [ADR-0033: Encryption Architecture Consolidation](../ADRs/ADR-0033-encryption-architecture-consolidation.md) — standards compliance mapping
- [MFA Setup and Key Management](MFA-SETUP-AND-KEY-MANAGEMENT.md) — TOTP/WebAuthn setup and key operations
- [Template and CSP Security](../development/TEMPLATE-AND-CSP-SECURITY.md) — secure template patterns and CSP guidance
- [Security Compliance Assessment](SECURITY_COMPLIANCE_ASSESSMENT.md) — full compliance posture assessment
- [ADR-0030: Rate Limiting Architecture](../ADRs/ADR-0030-rate-limiting-architecture.md) — rate limiting design
- [HTTPS Deployment Checklist](../deployment/HTTPS_DEPLOYMENT_CHECKLIST.md) — TLS rollout procedures
- [Audit System Guide](../domain/AUDIT_SYSTEM_GUIDE.md) — audit trail details

---

**Last Updated**: March 2026
**Review Schedule**: Quarterly
