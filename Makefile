# ===============================================================================
# PRAHO PLATFORM - SERVICES ARCHITECTURE MAKEFILE 🏗️
# ===============================================================================
# Enhanced for Platform/Portal separation with scoped PYTHONPATH security

.PHONY: help install lock-upgrade check-env check-venv-platform dev dev-e2e dev-e2e-bg dev-e2e-csp dev-e2e-csp-bg dev-platform dev-portal dev-all test test-fast test-file test-platform test-platform-fast test-ci test-ci-focused test-portal test-portal-server test-integration test-e2e test-with-e2e test-e2e-platform test-e2e-portal test-e2e-file test-e2e-csp test-e2e-orm test-security test-cache show-test-deps install-frontend build-css watch-css check-css-tooling migrate check-migrations fixtures fixtures-light clean-cache clean-dist clean-db-and-logs clean-nuke lint lint-fix lint-platform lint-portal lint-security lint-health lint-credentials lint-audit lint-fsm lint-imports lint-test-layout check-types check-types-platform check-types-portal pre-commit infra-init infra-plan infra-dev infra-staging infra-prod infra-destroy-dev deploy-staging deploy-prod i18n-extract i18n-compile translate translate-platform translate-portal translate-ai translate-ai-platform translate-ai-portal translate-review translate-apply translate-diff translate-stats translate-stats-platform translate-stats-portal audit-a11y audit-a11y-strict audit-dark-mode audit-dark-mode-strict lint-error-handling lint-assertion-quality virtualmin-lab-build virtualmin-lab-up virtualmin-lab-down test-virtualmin-lab test-virtualmin-contract test-virtualmin-workflows test-virtualmin-node-deploy test-virtualmin-faults test-virtualmin-e2e test-virtualmin-lab-full test-virtualmin-drift virtualmin-lab-ensure dev-platform-lab virtualmin-probe ansible-collections

# ===============================================================================
# SCOPED PYTHON ENVIRONMENTS 🔒
# ===============================================================================

# Detect OS for platform-specific venv (shared macOS/Linux volume support).
# Produces: .venv-darwin (macOS host) or .venv-linux (container/CI).
UNAME_S  := $(shell uname -s | tr '[:upper:]' '[:lower:]')
VENV_DIR := .venv-$(UNAME_S)
export UV_PROJECT_ENVIRONMENT := $(VENV_DIR)

# Platform-specific Python with scoped PYTHONPATH (database access)
PYTHON_PLATFORM = cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python
PYTHON_PLATFORM_MANAGE = $(PYTHON_PLATFORM) manage.py

# Portal-specific Python (NO PYTHONPATH - cannot import platform code).
# Defaults to config.settings.dev; override PORTAL_DJANGO_SETTINGS_MODULE only
# for an explicitly selected portal runtime, such as the CSP E2E gate.
PORTAL_DJANGO_SETTINGS_MODULE ?= config.settings.dev
PYTHON_PORTAL = cd services/portal && PYTHONPATH= PYTHONNOUSERSITE=1 DJANGO_SETTINGS_MODULE="$(PORTAL_DJANGO_SETTINGS_MODULE)" $(PWD)/$(VENV_DIR)/bin/python
PYTHON_PORTAL_MANAGE = $(PYTHON_PORTAL) manage.py

# Shared Python for workspace-level tasks
PYTHON_SHARED = $(VENV_DIR)/bin/python

# ===============================================================================
# HELP & SETUP 📖
# ===============================================================================

help:
	@echo "🚀 PRAHO Platform - Services Architecture"
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🏗️  DEVELOPMENT SERVICES:"
	@echo "  make dev             - Run all services (platform + portal)"
	@echo "  make dev-e2e         - Run all services with rate limiting disabled (foreground)"
	@echo "  make dev-e2e-bg      - Same as dev-e2e but backgrounded (waits until ready, returns)"
	@echo "  make dev-e2e-csp     - Run E2E services with an enforced strict portal CSP (CSP_PROFILE=phase3-target default, or phase2-target)"
	@echo "  make dev-e2e-csp-candidate-bg - Background E2E stack reporting (not enforcing) the strict style CSP"
	@echo "  make dev-e2e-csp-bg  - Same as dev-e2e-csp but backgrounded (for make test-e2e-csp)"
	@echo "  make dev-platform    - Run platform service only (:8700)"
	@echo "  make dev-portal      - Run portal service only (:8701)"
	@echo ""
	@echo "🧪 TESTING (SERVICE-ISOLATED):"
	@echo "  make test              - Full test suite (all 5 phases, no failfast)"
	@echo "  make test-fast         - Full test suite (all 5 phases, failfast + parallel)"
	@echo "  make test-platform     - Platform tests only (parallel, no keepdb)"
	@echo "  make test-platform-fast - Platform tests only (failfast + keepdb + parallel)"
	@echo "  make test-ci           - Platform tests with PostgreSQL via Docker (auto start/stop)"
	@echo "  make test-ci-focused MODULES='tests.X tests.Y' - Focused CI test run"
	@echo "  make test-file FILE=tests.X.test_Y - Run a specific test file"
	@echo "  make test-platform-pytest - Test platform service with pytest"
	@echo "  make test-platform-pytest-only - Run the plain Test* classes the Django runner skips"
	@echo "  make test-portal       - Test portal service (NO DB access)"
	@echo "  make test-integration  - Test platform→portal API communication"
	@echo "  make test-e2e          - All E2E tests (requires both services)"
	@echo "  make test-with-e2e     - Alias for make test-e2e"
	@echo "  make test-e2e-platform - Platform staff E2E tests (:8700)"
	@echo "  make virtualmin-lab-up   - Opt-in Docker Virtualmin lab (2 nodes + MinIO); virtualmin-lab-down stops it"
	@echo "  make test-virtualmin-lab - Opt-in production-path backup/restore round trip against the lab (+ the contract suite)"
	@echo "  make test-virtualmin-contract - Opt-in: every allowlisted Virtualmin program against the lab node"
	@echo "  make test-virtualmin-workflows - Opt-in: provision, suspend, backup, restore, migrate, drain and recover through PRAHO's own services against the lab"
	@echo "  make test-virtualmin-node-deploy - Explicit owned Ubuntu VM: fresh public deployment, kernel qualification and native lifecycle"
	@echo "  make test-virtualmin-faults - Nightly, opt-in: stop Webmin, cut the network and time calls out while PRAHO backs up and restores"
	@echo "  make test-virtualmin-e2e - Opt-in: Playwright smoke tests of the staff pages against the lab (starts and stops its own server; not part of make test-e2e)"
	@echo "  make test-virtualmin-lab-containers - Routine container suites, faults, browser and Maintenance Portal; no native qualification"
	@echo "  make test-virtualmin-lab-full - Explicit native-inclusive run: lab + owned Ubuntu node-deploy + faults + browser"
	@echo "  make test-virtualmin-drift - Opt-in: build the lab from the LATEST Virtualmin (replaces a running lab) and run the contract suite, recording nothing"
	@echo "  VIRTUALMIN_LAB=1 make dev - Platform on :8700 against the Docker Virtualmin lab (starts and registers it if needed)"
	@echo "  make virtualmin-probe   - Opt-in incremental-backup contract probe (writes docs/domain evidence)"
	@echo "  make test-e2e-portal   - Portal customer E2E tests (:8701)"
	@echo "  make test-portal-checkout-browser - Opt-in Chromium checkout boundary acceptance (Platform/Stripe doubled)"
	@echo "  make test-portal-hosting-warnings-browser - English/Romanian warning, relief and preference browser checks"
	@echo "  make test-hosting-plan-checkout-full - Real Portal/Platform payment journey (isolated PostgreSQL, synthetic provider)"
	@echo "  make test-e2e-csp      - Verify the strict-CSP browser violation oracle (needs make dev-e2e-csp-bg)"
	@echo "  make test-e2e-orm      - ORM E2E subset (requires the healthy owned stack)"
	@echo "  make test-security     - Validate service isolation"
	@echo "  make show-test-deps    - Print the test dependency graph"
	@echo "  make qa-settings-sweep - Change, verify, audit and restore every setting (needs make dev)"
	@echo ""
	@echo "🔧 DATABASE & ASSETS:"
	@echo "  make migrate         - Run platform database migrations"
	@echo "  make check-migrations - Verify model and migration state match"
	@echo "  make check-currency  - Check stored selling currency and FX in the selected Platform database"
	@echo "  make fixtures        - Load comprehensive sample data (platform only)"
	@echo "  make fixtures-light  - Load minimal sample data (fast, platform only)"
	@echo "  make install-frontend - Install Node.js dependencies"
	@echo "  make build-css       - Build Tailwind CSS assets for all services"
	@echo "  make watch-css       - Watch and rebuild CSS during development"
	@echo ""
	@echo "🧹 CODE QUALITY:"
	@echo "  make lint            - Lint all services"
	@echo "  make lint-platform   - Lint platform service only"
	@echo "  make lint-portal     - Lint portal service only"
	@echo "  make lint-fsm        - FSM guardrail lint (ADR-0034)"
	@echo "  make lint-imports    - Cross-app model import lint (ADR-0007)"
	@echo "  make lint-security   - Security vulnerabilities (Semgrep + credentials)"
	@echo "  make lint-health     - Code health anti-pattern scan"
	@echo "  make check-types     - Type check all services"
	@echo "  make pre-commit      - Run pre-commit hooks"
	@echo ""
	@echo "🔒 SECURITY:"
	@echo "  make test-security   - Validate service isolation"
	@echo "  make lint-credentials - Check for hardcoded credentials"
	@echo ""
	@echo "🐳 DOCKER (Dev):"
	@echo "  make docker-build    - Build platform + portal Docker images"
	@echo "  make docker-dev      - Start development services with hot reload"
	@echo "  make docker-stop     - Stop all Docker services"
	@echo "  make docker-clean    - Clean up Docker containers and images"
	@echo ""
	@echo "🚀 PRODUCTION DEPLOYMENT (reads .env.prod; DEPLOY_ENV=staging reads .env.staging):"
	@echo "  make deploy-single-server  - Deploy all services on single server"
	@echo "  make deploy-platform       - Deploy platform service only"
	@echo "  make deploy-portal         - Deploy portal service only"
	@echo "  make deploy-container-service - Build for DigitalOcean/AWS"
	@echo "  make deploy-stop           - Stop a deployment (DEPLOY_TYPE=single-server by default)"
	@echo "  make deploy-status         - Show deployment status"
	@echo "  make deploy-logs           - Follow a deployment's logs (DEPLOY_TYPE as above)"
	@echo ""
	@echo "💾 BACKUP & RESTORE:"
	@echo "  make backup          - Create database backup"
	@echo "  make backup-list     - List available backups"
	@echo "  make restore         - Interactive restore from backup"
	@echo "  make restore-latest  - Restore latest backup"
	@echo ""
	@echo "⏪ ROLLBACK:"
	@echo "  make rollback VERSION=X - Roll back to version X"
	@echo "  make rollback-db        - Restore latest database backup"
	@echo "  make rollback-full VERSION=X BACKUP=PATH - Restore a verified pair with its application images"
	@echo "  make health-check       - Check service health"
	@echo ""
	@echo "☁️  INFRASTRUCTURE (Terraform → Hetzner):"
	@echo "  make infra-init            - Initialize Terraform"
	@echo "  make infra-plan ENV=dev    - Plan infrastructure changes"
	@echo "  make infra-dev             - Provision dev server"
	@echo "  make infra-staging         - Provision staging servers"
	@echo "  make infra-prod            - Provision production servers"
	@echo "  make infra-destroy-dev     - Destroy dev server"
	@echo ""
	@echo "🚀 ENVIRONMENT DEPLOYMENT (Ansible):"
	@echo "  make deploy-dev-native     - Deploy PRAHO to dev (native, no Docker)"
	@echo "  make deploy-staging                - Deploy to staging (git HEAD of DEPLOY_BRANCH, or rsync)"
	@echo "  make promote-staging SHA=<sha>     - Deploy a green release candidate to staging, then move the staging branch (DRY_RUN=1)"
	@echo "  make deploy-prod                   - Deploy to production (git tag from PRAHO_VERSION)"
	@echo "  make deploy-prod VERSION=v0.14.0   - Deploy specific version to production"
	@echo ""
	@echo "📜 ANSIBLE (generic):"
	@echo "  make ansible-single-server - Same as deploy-staging / deploy-prod (ENV=staging|prod)"
	@echo "  make ansible-backup        - Remote backup via Ansible (ENV=staging|prod, FETCH=true downloads it)"
	@echo ""
	@echo "⚙️  SETUP & MAINTENANCE:"
	@echo "  make install         - Set up development environment"
	@echo "  make lock-upgrade    - Upgrade packages in uv.lock (PKGS=\"django urllib3\")"
	@echo "  make clean           - Clean build artifacts"

# ===============================================================================
# DEVELOPMENT ENVIRONMENT SETUP 🔧
# ===============================================================================

install:
	@echo "🔧 Setting up PRAHO services development environment ($(UNAME_S))..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@if ! command -v uv >/dev/null 2>&1; then \
		echo "📦 Installing uv..."; \
		curl -LsSf https://astral.sh/uv/install.sh | sh; \
	fi
	@if [ -d .venv ] && [ ! -L .venv ]; then \
		echo "🗑️  Removing legacy .venv/ (migrating to $(VENV_DIR)/)..."; \
		rm -rf .venv; \
	fi
	@echo "📦 Syncing all dependency groups via uv → $(VENV_DIR)/..."
	uv sync --all-groups
	@echo "🌐 Installing Chromium for the page-monitor self-tests and the e2e suite (skipped when cached)..."
	$(VENV_DIR)/bin/playwright install chromium
	@echo "🔗 Installing pre-commit hooks..."
	$(VENV_DIR)/bin/pre-commit install
	@echo "🔧 Patching pre-commit hook for cross-platform dynamic resolution..."
	$(VENV_DIR)/bin/python scripts/patch_precommit_hook.py
	@echo ""
	@if [ ! -f .env ]; then \
		echo ""; \
		echo "⚠️  No .env file found. Before running services:"; \
		echo "   cp .env.example.dev .env"; \
		echo "   Then edit .env with your credentials."; \
	fi
	@echo "✅ Environment ready! 🐍 $(VENV_DIR)/ | 🔒 Portal cannot import platform code"

# Upgrade named packages in uv.lock without editing the constraints in
# pyproject.toml, then re-sync the venv so the tree matches the lockfile.
# Uses make's foreach (no shell loop) to build one --upgrade-package per name.
# Usage: make lock-upgrade PKGS="django urllib3"
lock-upgrade:
	@if [ -z "$(PKGS)" ]; then \
		echo "🚨 Usage: make lock-upgrade PKGS=\"django urllib3\""; \
		exit 1; \
	fi
	@echo "🔒 Upgrading in uv.lock: $(PKGS)"
	uv lock $(foreach pkg,$(PKGS),--upgrade-package $(pkg))
	@echo "📦 Re-syncing $(VENV_DIR)/ to the new lockfile..."
	uv sync --all-groups
	@echo "✅ Lockfile upgraded. Review with: git diff --stat uv.lock"

check-env:
	@if [ ! -f .env ]; then \
		echo ""; \
		echo "🚨 Missing .env file!"; \
		echo "   cp .env.example.dev .env"; \
		echo "   Then edit .env with your values."; \
		echo ""; \
		exit 1; \
	fi

# Platform's INSTALLED_APPS imports third-party apps from the `platform` dependency
# group. uv sync is declarative — any sync narrower than --all-groups (a bare
# `uv sync`, or `uv sync --group dev`) prunes that group. Django then dies inside
# django.setup() with an opaque ModuleNotFoundError before a single command runs,
# and because dev-all uses -j2 the result is a half-up stack: portal serving :8701
# while platform is dead on :8700. corsheaders is the first such import Django
# reaches, so it doubles as the group's canary.
#
# Portal deliberately has no equivalent guard: its group holds only gunicorn (which
# runserver never uses) plus duplicates of base [project].dependencies, so portal
# starts fine on a pruned venv and gating it would be a false alarm.
check-venv-platform:
	@if [ ! -x "$(VENV_DIR)/bin/python" ]; then \
		echo ""; \
		echo "🚨 No virtualenv at $(VENV_DIR)/"; \
		echo "   Run: make install"; \
		echo ""; \
		exit 1; \
	fi
	@if ! "$(VENV_DIR)/bin/python" -c "import corsheaders" >/dev/null 2>&1; then \
		echo ""; \
		echo "🚨 $(VENV_DIR)/ is missing the 'platform' dependency group!"; \
		echo "   Something ran a sync narrower than --all-groups and pruned it."; \
		echo "   Run: make install"; \
		echo ""; \
		exit 1; \
	fi

# ===============================================================================
# DEVELOPMENT SERVERS 🚀
# ===============================================================================
#
# Convention: NORELOAD=1 disables Django's auto-reloader (used by E2E targets).
# All dev-* targets share the same runserver recipes; E2E targets just set the flag.

RUNSERVER_FLAGS := $(if $(NORELOAD),--noreload,)

dev-platform: check-env check-venv-platform
	@echo "🏗️ [Platform] Starting admin platform service..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "📍 PYTHONPATH: services/platform (scoped)"
	@echo "🗄️ Running migrations..."
	@$(PYTHON_PLATFORM_MANAGE) migrate --settings=config.settings.dev
	@echo "🎯 Setting up initial data..."
	@$(PYTHON_PLATFORM_MANAGE) setup_initial_data --settings=config.settings.dev
	@echo "🔧 Loading dev sample data..."
	@$(PYTHON_PLATFORM_MANAGE) generate_sample_data --customers 2 --users 3 --services-per-customer 2 --orders-per-customer 1 --invoices-per-customer 2 --proformas-per-customer 1 --tickets-per-customer 2 --settings=config.settings.dev
	@$(PYTHON_PLATFORM_MANAGE) qcluster --settings=config.settings.dev > django_q.log 2>&1 & \
	QCLUSTER_PID=$$!; \
	echo "🚀 Django-Q2 workers started (PID: $$QCLUSTER_PID)"; \
	echo "🌐 Starting platform server on :8700$(if $(NORELOAD), (no-reload),)..."; \
	trap 'echo "🛑 Stopping Django-Q2 workers..."; kill $$QCLUSTER_PID 2>/dev/null || true' EXIT; \
	$(PYTHON_PLATFORM_MANAGE) runserver 0.0.0.0:8700 --settings=config.settings.dev $(RUNSERVER_FLAGS)

dev-portal: check-env
	@echo "🌐 [Portal] Starting customer portal service..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🔒 NO PYTHONPATH - portal cannot import platform code"
	@echo "🔍 Validating portal configuration..."
	@$(PYTHON_PORTAL_MANAGE) migrate --noinput
	@$(PYTHON_PORTAL_MANAGE) check
	@echo "✅ Portal configuration valid"
	@echo "🌐 Starting portal server on :8701$(if $(NORELOAD), (no-reload),)..."
	@$(PYTHON_PORTAL_MANAGE) runserver 0.0.0.0:8701 $(RUNSERVER_FLAGS)

dev-all: check-venv-platform build-css
	@echo "🚀 [All Services] Starting platform + portal..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(MAKE) -j2 dev-platform dev-portal

# VIRTUALMIN_LAB=1 make dev: Platform against the Docker Virtualmin lab (see deploy/virtualmin-lab/README.md).
# Plain `make dev` is the recipe below the else, unchanged.
ifeq ($(VIRTUALMIN_LAB),1)
dev: virtualmin-lab-ensure
	@$(MAKE) dev-platform-lab
else
dev:
	@$(MAKE) dev-all
endif

# E2E uses dedicated settings/databases and an owned supervisor in both modes.
dev-e2e: check-venv-platform build-css
	@$(PYTHON_SHARED) scripts/e2e_stack.py serve

dev-e2e-csp: CSP_PROFILE ?= phase3-target
dev-e2e-csp: check-venv-platform build-css
	@[ "$(CSP_PROFILE)" = "phase2-target" ] || [ "$(CSP_PROFILE)" = "phase3-target" ] || { echo "Invalid CSP_PROFILE"; exit 2; }
	@CSP_PROFILE="$(CSP_PROFILE)" CSP_REPORT_ONLY=false $(PYTHON_SHARED) scripts/e2e_stack.py serve

# Serves the portal's default CSP (phase3-target, enforced) unless CSP_PROFILE or CSP_REPORT_ONLY
# is exported in the calling shell. For the strict-CSP gates, start dev-e2e-csp-bg instead.
dev-e2e-bg: check-venv-platform build-css
	@$(PYTHON_SHARED) scripts/e2e_stack.py start

# The background twin of dev-e2e-csp: the profile make test-e2e-csp expects, enforced.
dev-e2e-csp-bg: CSP_PROFILE ?= phase3-target
dev-e2e-csp-bg: check-venv-platform build-css
	@[ "$(CSP_PROFILE)" = "phase2-target" ] || [ "$(CSP_PROFILE)" = "phase3-target" ] || { echo "Invalid CSP_PROFILE"; exit 2; }
	@CSP_PROFILE="$(CSP_PROFILE)" CSP_REPORT_ONLY=false $(PYTHON_SHARED) scripts/e2e_stack.py start

# Candidate launch (#206): the strict phase3-target policy goes Report-Only beside an enforced policy
# that keeps the old style allowance, so `make test-e2e` lists every inline style the strict policy
# would refuse without breaking the pages. It only finds stragglers; blocking is proven by the
# enforced run (dev-e2e-csp-bg + test-e2e-csp), which refuses this stack.
.PHONY: dev-e2e-csp-candidate-bg
dev-e2e-csp-candidate-bg: check-venv-platform build-css
	@CSP_PROFILE=phase3-target CSP_REPORT_ONLY=false CSP_CANDIDATE_REPORT_ONLY=1 $(PYTHON_SHARED) scripts/e2e_stack.py start

# Stripe test mode (#206, opt-in): the stack takes the Stripe TEST keys exported in this shell
# (STRIPE_PUBLISHABLE_KEY=pk_test_..., STRIPE_SECRET_KEY=sk_test_..., optional STRIPE_WEBHOOK_SECRET),
# never from a file; live keys are refused. The enforced phase3-target policy, as shipped.
.PHONY: dev-e2e-stripe-bg test-e2e-stripe
dev-e2e-stripe-bg: check-venv-platform build-css
	@PRAHO_E2E_STRIPE=1 CSP_PROFILE=phase3-target CSP_REPORT_ONLY=false $(PYTHON_SHARED) scripts/e2e_stack.py start

test-e2e-stripe:
	@EXPECTED_CSP_PROFILE=phase3-target $(PYTHON_SHARED) scripts/e2e_stack.py csp-check
	@PRAHO_E2E_STRIPE=1 EXPECTED_CSP_PROFILE=phase3-target $(PYTHON_SHARED) scripts/e2e_stack.py test tests/e2e/portal/stripe_payment_element_gate.py

.PHONY: stop-e2e check-e2e
stop-e2e:
	@$(PYTHON_SHARED) scripts/e2e_stack.py stop

check-e2e:
	@$(PYTHON_SHARED) scripts/e2e_stack.py check

# Start both services and write logs to files via tee
.PHONY: dev-with-logs
dev-with-logs: check-env build-css
	@echo "🚀 [All Services] Starting platform + portal with logs..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@mkdir -p logs
	@echo "🧹 Killing anything bound to :8700/:8701 (if any)"
	@-lsof -tiTCP:8700 -sTCP:LISTEN | xargs -r kill -9 >/dev/null 2>&1 || true
	@-lsof -tiTCP:8701 -sTCP:LISTEN | xargs -r kill -9 >/dev/null 2>&1 || true
	@echo "📜 Logs: logs/platform_dev.log, logs/portal_dev.log"
	@echo "🏗️  Starting platform (port :8700)..."
	@sh -c '$(MAKE) dev-platform 2>&1 | tee logs/platform_dev.log' & echo $$! > logs/platform_dev.pid
	@sleep 2
	@echo "🌐 Starting portal (port :8701)..."
	@sh -c '$(MAKE) dev-portal 2>&1 | tee logs/portal_dev.log' & echo $$! > logs/portal_dev.pid
	@echo "📍 Follow logs:"
	@echo "  tail -f logs/platform_dev.log logs/portal_dev.log"

# ===============================================================================
# TESTING WITH SERVICE ISOLATION 🧪
# ===============================================================================

test-platform:
	@echo "🧪 [Platform] Testing with database cache (no Redis)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_PLATFORM_MANAGE) test tests --settings=$(PLATFORM_TEST_SETTINGS) --verbosity=2 --parallel
	@echo "✅ Platform tests completed successfully!"

test-file:
	@echo "🧪 [Platform] Running specific test: $(FILE)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_PLATFORM_MANAGE) test $(FILE) --settings=config.settings.test --verbosity=2
	@echo "✅ Test completed!"

test-platform-pytest:
	@echo "🧪 [Platform] Testing with pytest (database cache)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python -m pytest -v
	@echo "✅ Platform pytest tests completed successfully!"

test-portal:
	@echo "🧪 [Portal] Testing without database access (strict isolation)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_PORTAL) -m pytest -v
	@echo "✅ Portal tests completed - database access properly blocked!"

# Real gunicorn with the shipped config and production settings, against a stub Platform whose logins
# can be held open: one customer waiting on Platform must not make the others wait (ADR-0056). The
# normal portal run deselects these (pytest.ini: -m "not server"); this target selects only them.
test-portal-server:
	@echo "🧪 [Portal] Server acceptance tests (real gunicorn, threaded workers)..."
	@cd services/portal && PORTAL_SERVER_TESTS=1 PYTHONPATH= PYTHONNOUSERSITE=1 DJANGO_SETTINGS_MODULE="$(PORTAL_DJANGO_SETTINGS_MODULE)" $(PWD)/$(VENV_DIR)/bin/python -m pytest -m server --no-cov -v tests/server
	@echo "✅ Portal server acceptance tests completed!"

# Real Portal HTTP/render/CSRF/JavaScript, with explicit Platform DTO and Stripe SDK doubles.
# This is browser boundary acceptance; the separate signed API and native gates remain required.
.PHONY: test-portal-checkout-browser
CHECKOUT_BROWSER_ARGS ?=
test-portal-checkout-browser: build-css
	@$(PYTHON_PORTAL) -m pytest -o addopts= -m browser --no-cov -v tests/browser/test_plan_change_checkout.py $(CHECKOUT_BROWSER_ARGS)

.PHONY: test-portal-hosting-warnings-browser
HOSTING_WARNING_BROWSER_ARGS ?=
test-portal-hosting-warnings-browser: build-css
	@$(PYTHON_PORTAL) -m pytest -o addopts= -m browser --no-cov -v tests/browser/test_hosting_warning_surfaces.py $(HOSTING_WARNING_BROWSER_ARGS)

# Real Portal password/session/HMAC + Platform/finance/webhook, synthetic provider only.
# This target can create/drop only hosting_browser/test_hosting_browser on loopback PostgreSQL.
.PHONY: test-hosting-plan-checkout-full
HOSTING_BROWSER_DB_PORT ?= 35476
HOSTING_FULL_ARGS ?=
HOSTING_FULL_ENV = HOSTING_CHECKOUT_FULL=1 DB_NAME=hosting_browser DB_HOST=127.0.0.1 DB_PORT=$(HOSTING_BROWSER_DB_PORT) DB_USER=praho_hosting_test DB_PASSWORD=praho_hosting_local_fixture PRAHO_SKIP_DOTENV=1 PYTHONDONTWRITEBYTECODE=1
test-hosting-plan-checkout-full: build-css
	@$(HOSTING_FULL_ENV) $(PYTHON_SHARED) services/platform/tests/browser/bootstrap_database.py
	@cd services/platform && $(HOSTING_FULL_ENV) PYTHONPATH=$(PWD)/services/platform:$(PWD) $(PWD)/$(VENV_DIR)/bin/python manage.py test tests.browser.test_plan_change_full_chain --settings=tests.browser.full_checkout_driver_settings --noinput --verbosity=2 $(HOSTING_FULL_ARGS)

# ===============================================================================
# TEST COVERAGE 📊
# ===============================================================================
# The invocation lives here and nowhere else, because two things were wrong in CI and
# both are easy to get wrong again.
#
# 1. Coverage does NOT walk up for its config. Run from `services/platform`, it found no
#    `[tool.coverage.*]` at all - so `source`, the `omit` of tests and migrations, and
#    `branch` were all silently inactive, and test files were counted as covered source.
#    `COVERAGE_RCFILE` is what points it at the repo-root config.
# 2. Django's `--parallel` forks workers through multiprocessing. Without
#    `concurrency = multiprocessing` their data is discarded and only the parent is
#    measured - which imports everything and executes almost no test code. Per-process
#    files must then be merged with `combine` before any report.
#
# Together those produced a reported 28% on every PR. Portal is deliberately NOT routed
# through here: its `--cov=apps` flag in `services/portal/pytest.ini` already scopes it
# correctly, pytest-cov does its own combining, and forcing this config on it would risk
# a number that is currently right.
COVERAGE_BIN = $(PWD)/$(VENV_DIR)/bin/coverage
COVERAGE_RC = COVERAGE_RCFILE=$(PWD)/pyproject.toml
# Global floor. Measured 2026-10-07: 80.26%; the previous 70% floor sat over 10 points
# below reality. Set just under the real figure so it ratchets. Raise it as the number
# climbs; never lower it to make a run pass.
PLATFORM_COVERAGE_FLOOR ?= 78
# Packages that carry money, provisioning and access decisions get their own floor, because
# a healthy global average can hide a weak one.
# Measured 2026-10-07: billing 89.51, settings 84.69, users 83.52, provisioning 88.39.
# Provisioning now clears the agreed 80% target; keep the other package floors unchanged.
# Raise a floor when the number rises; never lower one to make a run pass.
PLATFORM_PACKAGE_FLOORS = billing:85 settings:75 users:70 provisioning:80

# Read canonical floors from workflows without duplicating their values.
print-%:
	@printf '%s\n' '$($*)'

.PHONY: coverage-platform coverage-platform-packages coverage-portal coverage-portal-unit

coverage-platform:
	@echo "📊 [Platform] Coverage over apps/ and config/ — tests and migrations excluded..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@cd services/platform && rm -f .coverage .coverage.*
	@cd services/platform && $(COVERAGE_RC) PYTHONPATH=$(PWD)/services/platform $(COVERAGE_BIN) run manage.py test tests --settings=$(PLATFORM_TEST_SETTINGS) --verbosity=2 --parallel
	@cd services/platform && $(COVERAGE_RC) $(COVERAGE_BIN) combine
	@cd services/platform && $(COVERAGE_RC) $(COVERAGE_BIN) xml -o coverage-platform.xml
	@cd services/platform && $(COVERAGE_RC) $(COVERAGE_BIN) report --show-missing --fail-under=$(PLATFORM_COVERAGE_FLOOR)
	@echo "✅ Platform coverage complete (floor $(PLATFORM_COVERAGE_FLOOR)%)."

coverage-platform-packages:
	@echo "📊 [Platform] Per-package floors for the packages that carry money and access..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@cd services/platform && failed=""; \
	for pair in $(PLATFORM_PACKAGE_FLOORS); do \
		pkg="$${pair%%:*}"; floor="$${pair##*:}"; \
		pct=$$($(COVERAGE_RC) $(COVERAGE_BIN) report --include="*/apps/$$pkg/*" 2>/dev/null \
			| awk '/^TOTAL/ { gsub("%","",$$NF); print $$NF; exit }'); \
		if [ -z "$$pct" ]; then \
			printf "  %-14s %8s   floor %3s%%   NO DATA\n" "$$pkg" "-" "$$floor"; \
			failed="$$failed $$pkg(no-data)"; \
		elif awk -v p="$$pct" -v f="$$floor" 'BEGIN { exit !(p+0 < f+0) }'; then \
			printf "  %-14s %7.2f%%   floor %3s%%   BELOW\n" "$$pkg" "$$pct" "$$floor"; \
			failed="$$failed $$pkg"; \
		else \
			printf "  %-14s %7.2f%%   floor %3s%%   ok\n" "$$pkg" "$$pct" "$$floor"; \
		fi; \
	done; \
	if [ -n "$$failed" ]; then echo "❌ Below floor:$$failed"; echo "   (reads the combined data — run 'make coverage-platform' first)"; exit 1; fi; \
	echo "✅ Every critical package is at or above its floor."

# Measured 2026-10-07: portal unit coverage 79%, independently of the browser union.
PORTAL_UNIT_COVERAGE_FLOOR ?= 79

coverage-portal: coverage-portal-unit

coverage-portal-unit:
	@echo "📊 [Portal] Unit coverage over apps/ — already scoped by pytest.ini --cov=apps..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_PORTAL) -m pytest -q --cov-fail-under=$(PORTAL_UNIT_COVERAGE_FLOOR) --cov-report=xml:coverage-portal.xml
	@echo "✅ [Portal] Unit coverage complete (floor $(PORTAL_UNIT_COVERAGE_FLOOR)%)."

# Portal's real figure is the UNION of two datasets that cover different code: the unit suite
# (no database, platform unimportable, most files mocked) and the browser suite (a live portal
# against a live platform over real HMAC). Measured 2026-09-26: units 63%, browser 57.31%,
# union 72.02% - so neither dataset alone is the answer, and reporting either as "portal
# coverage" understates it by ~9 to ~15 points. Measured 2026-10-08: units 79%, browser 55.77%,
# union 81.26%; the floor is the union rounded down.
PORTAL_COVERAGE_FLOOR ?= 81
# Each half of the union must have measured SOMETHING. `coverage report` exits 0 on a dataset whose
# files are all at 0%, so "the dataset is readable" was never evidence that the suite ran under the
# tracer: a browser half that measured nothing passed, and the union silently became the unit half
# alone - the exact failure this target exists to prevent. Reproduced with a dataset reporting 0.00%.
# 1% is deliberately far below either half's real figure (units ~63%, browser ~39% from ONE test
# file), so this can only fire when a half genuinely measured next to nothing.
COVERAGE_HALF_MIN ?= 1
# Overridable so the gate itself can be tested with synthetic halves. A gate whose ability to FAIL
# is never exercised is the same problem as no gate: this target runs only in nightly, so without
# this its failure path had never been executed anywhere.
PORTAL_UNIT_COVERAGE ?= services/portal/.coverage
PORTAL_E2E_COVERAGE ?= output/playwright/coverage/.coverage.portal

.PHONY: coverage-portal-union
coverage-portal-union:
	@echo "📊 [Portal] Union of the unit and browser suites — the honest figure..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@units="$(PORTAL_UNIT_COVERAGE)"; e2e="$(PORTAL_E2E_COVERAGE)"; \
	missing=""; \
	[ -f "$$units" ] || missing="$$missing unit-data(run make coverage-portal)"; \
	[ -f "$$e2e" ]   || missing="$$missing browser-data(run make test-e2e-coverage)"; \
	if [ -n "$$missing" ]; then echo "❌ Missing:$$missing"; exit 1; fi; \
	echo "  unit data   $$(date -r "$$units" '+%Y-%m-%d %H:%M')"; \
	echo "  browser data $$(date -r "$$e2e" '+%Y-%m-%d %H:%M')"; \
	echo "  (both are reported so a stale half cannot pass unnoticed)"; \
	echo "  (and each is reported ALONE first: existence is not usability)"; \
	dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	cp "$$units" "$$dir/.coverage.units" || { echo "❌ Cannot read the unit dataset"; exit 1; }; \
	cp "$$e2e" "$$dir/.coverage.browser" || { echo "❌ Cannot read the browser dataset"; exit 1; }; \
	for half in units browser; do \
		cp "$$dir/.coverage.$$half" "$$dir/.probe"; \
		if ! (cd services/portal && $(COVERAGE_RC) COVERAGE_FILE="$$dir/.probe" $(COVERAGE_BIN) report --fail-under=$(COVERAGE_HALF_MIN) > "$$dir/$$half.txt" 2>&1); then \
			echo "❌ The $$half dataset is unreadable, empty, or measured under $(COVERAGE_HALF_MIN)%, so the union would silently be the other half alone:"; \
			sed 's/^/   /' "$$dir/$$half.txt" | tail -3; exit 1; \
		fi; \
	done; \
	cd services/portal && $(COVERAGE_RC) COVERAGE_FILE="$$dir/.coverage" $(COVERAGE_BIN) combine --quiet || { echo "❌ coverage combine failed"; exit 1; }; \
	$(COVERAGE_RC) COVERAGE_FILE="$$dir/.coverage" $(COVERAGE_BIN) xml -o coverage-portal-union.xml || { echo "❌ coverage xml failed"; exit 1; }; \
	rc=0; $(COVERAGE_RC) COVERAGE_FILE="$$dir/.coverage" $(COVERAGE_BIN) report --fail-under=$(PORTAL_COVERAGE_FLOOR) > "$$dir/report.txt" || rc=$$?; \
	tail -2 "$$dir/report.txt"; \
	if [ "$$rc" -ne 0 ]; then echo "❌ Portal union below the $(PORTAL_COVERAGE_FLOOR)% floor."; exit "$$rc"; fi; \
	echo "✅ Portal union at or above the $(PORTAL_COVERAGE_FLOOR)% floor, with both datasets verified present."

coverage: coverage-platform coverage-platform-packages coverage-portal
	@echo "✅ Coverage measured for both services."

.PHONY: test-deploy test-deploy-docker test-terraform-legacy test-ssh test-ssh-docker test-crowdsec test-crowdsec-platform test-crowdsec-docker test-crowdsec-patch build-crowdsec-patched crowdsec-ssh crowdsec-adopt format-python ssh-harden
export CROWDSEC_INVENTORY CROWDSEC_LIMIT CROWDSEC_POLICY

crowdsec-ssh crowdsec-adopt:
	@set -eu; \
		: "$${CROWDSEC_INVENTORY:?Set CROWDSEC_INVENTORY to an explicit inventory file}"; \
		: "$${CROWDSEC_LIMIT:?Set CROWDSEC_LIMIT to the reviewed host}"; \
		: "$${CROWDSEC_POLICY:?Set CROWDSEC_POLICY to the reviewed YAML variables file}"; \
		ANSIBLE_CONFIG=deploy/ansible/ansible.cfg $(VENV_DIR)/bin/ansible-playbook \
			--inventory "$$CROWDSEC_INVENTORY" --limit "$$CROWDSEC_LIMIT" \
			--extra-vars "@$$CROWDSEC_POLICY" deploy/ansible/playbooks/$(if $(filter crowdsec-ssh,$@),ssh-hardening,crowdsec).yml

format-python:
	@$(if $(FILE),$(VENV_DIR)/bin/ruff format $(FILE),$(error Provide FILE= with the Python paths to format))

.PHONY: migration-checksums-extend
migration-checksums-extend:
	@$(PYTHON_SHARED) scripts/migration_checksums.py --base-ref "$(or $(BASE_REF),origin/master)" --extend

test-crowdsec-platform:
	@$(PYTHON_PLATFORM) -m pytest --nomigrations --ds=config.settings.test -o addopts= $(if $(FILE),$(FILE),tests/provisioning/test_crowdsec_qualification.py) -q

test-crowdsec-patch:
	@deploy/crowdsec/build-patched/build.sh test

build-crowdsec-patched:
	@deploy/crowdsec/build-patched/build.sh build

test-crowdsec:
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) -m pytest -o addopts= tests/deploy/test_crowdsec*.py -m 'not docker' -q

.PHONY: prepare-crowdsec-test-artifacts
prepare-crowdsec-test-artifacts:
	@if [ -z "$${CROWDSEC_BOUNCER_BINARY:-}" ] && [ "$${CROWDSEC_BOUNCER_REJECTED_PACKAGE:-0}" != 1 ] && \
		{ [ ! -f build/crowdsec-patched/crowdsec-firewall-bouncer-amd64 ] || [ ! -f build/crowdsec-patched/crowdsec-firewall-bouncer-arm64 ]; }; then \
		$(MAKE) build-crowdsec-patched; \
	fi

test-crowdsec-docker: prepare-crowdsec-test-artifacts
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) -m pytest -o addopts= tests/deploy/test_crowdsec*_docker.py -m docker -q

test-ssh:
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) -m pytest -o addopts= tests/deploy/test_ssh_hardening.py -q

test-ssh-docker:
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) -m pytest -o addopts= tests/deploy/test_ssh_hardening_docker.py -m docker -q

ssh-harden:
	@case "$(ENV)" in staging|prod|dev) ;; *) echo "Usage: make ssh-harden ENV=staging|prod|dev"; exit 1 ;; esac
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env "$(ENV)" --ssh-only

.PHONY: deploy-caddy
deploy-caddy:
	@case "$(ENV)" in staging|prod|dev) ;; *) echo "Usage: make deploy-caddy ENV=staging|prod|dev"; exit 1 ;; esac
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env "$(ENV)" --caddy-only

test-deploy:
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) -m pytest -o addopts= $(if $(FILE),$(FILE),tests/deploy/ tests/integration/test_deploy_scripts.py tests/integration/test_media_root.py tests/integration/test_restore_safety.py) --ignore=tests/deploy/test_native_acceptance.py -m 'not docker and not terraform' -q

# ADR-0076: the legacy Hetzner module's panel/image precondition and teardown safety, with the real Terraform binary.
# test-native-infra runs it where CI installs Terraform (nightly combined-prod, release candidate); test-deploy and
# test-integration leave the marker out.
# Offline with TERRAFORM_PROVIDER_MIRROR=<unpacked provider mirror>; the hcloud provider is verified against
# deploy/terraform/.terraform.lock.hcl either way.
test-terraform-legacy:
	@PYTHONPATH=$(PWD)/services/platform $(PYTHON_SHARED) -m pytest -o addopts= tests/deploy/test_legacy_terraform_node_images.py -m terraform -q

test-deploy-docker:
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) -m pytest -o addopts= $(if $(FILE),$(FILE),tests/deploy/test_caddy_routing.py tests/deploy/test_native_edge_policy.py) -m docker -q

.PHONY: test-native-infra test-native-deploy rollback-native check-native-adoption-plan
check-native-adoption-plan:
	@test -n "$(PLAN)" || { echo "PLAN=<saved plan> and TOPOLOGY=split|combined are required"; exit 1; }
	@$(PYTHON_SHARED) deploy/scripts/check_native_adoption_plan.py --plan "$(PLAN)" --existing-topology "$(TOPOLOGY)"
test-native-deploy:
	@PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test $(PYTHON_SHARED) scripts/run_native_acceptance.py

rollback-native:
	@case "$(ENV)" in staging|prod|dev) ;; *) echo "Usage: make rollback-native ENV=staging|prod|dev VERSION=<revision>"; exit 1 ;; esac
	@test -n "$(VERSION)" || { echo "VERSION is required for coordinated native rollback"; exit 1; }
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env "$(ENV)" --version "$(VERSION)" --rollback

test-native-infra:
	@terraform -chdir=deploy/terraform fmt -check -recursive
	@terraform -chdir=deploy/terraform init -backend=false -input=false
	@terraform -chdir=deploy/terraform validate
	@terraform -chdir=deploy/terraform test
	@$(PYTHON_SHARED) scripts/check_native_destroy_protection.py
	@$(MAKE) --no-print-directory test-terraform-legacy

# CROWDSEC_DOCKER=0 (the merge queue, integration.yml) neither builds the patched CrowdSec bouncer nor
# collects its Docker suites; they run nightly and in a release candidate (ADR-0036). Anything else,
# the default included, keeps them, as a local run and the nightly expect.
CROWDSEC_DOCKER ?= 1
ifeq ($(CROWDSEC_DOCKER),0)
INTEGRATION_PREREQUISITES :=
INTEGRATION_PYTEST_IGNORE := '--ignore-glob=tests/deploy/test_crowdsec*_docker.py'
else
INTEGRATION_PREREQUISITES := prepare-crowdsec-test-artifacts
INTEGRATION_PYTEST_IGNORE :=
endif

test-integration: $(INTEGRATION_PREREQUISITES)
	@echo "🔄 [Integration] Testing services communication and cache functionality..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🧪 Running counter store tests on the configured database..."
	@$(PYTHON_PLATFORM) -m pytest tests/common/test_counters.py \
		--ds="$${DJANGO_SETTINGS_MODULE:-config.settings.test}" -o addopts= -v
	@echo "🧪 Running integration, parity and deploy tests..."
	# The parity file is no longer named here: it moved into tests/integration/, which this glob
	# already covers. Master reached the same "nothing collects it" conclusion and fixed it by adding
	# the explicit path; keeping both would be a hardcoded path that breaks on the next move - and it
	# DID break here, silently. The Makefile auto-merged with no conflict, so git gave no warning and
	# only running the suite on the merged tree found the target pointing at a deleted file.
	@PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python -m pytest \
		tests/integration/ tests/deploy/ --ignore=tests/deploy/test_native_acceptance.py $(INTEGRATION_PYTEST_IGNORE) \
		-m 'not terraform' -v
	@echo "✅ Integration tests completed!"

test-cache:
	@echo "💾 [Cache] Testing database cache functionality (post Redis removal)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python -m pytest tests/integration/test_database_cache.py -v -m cache
	@echo "✅ Database cache tests passed!"

test-security:
	@echo "🔒 [Security] Validating service isolation (no Redis dependencies)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🧪 Testing portal cannot import platform-specific modules..."
	@cd services/portal && \
		if PYTHONPATH= PYTHONNOUSERSITE=1 $(PWD)/$(VENV_DIR)/bin/python -c "import apps.customers.customer_models" 2>/dev/null; then \
			echo "❌ SECURITY BREACH: Portal can import apps.customers.customer_models"; \
			exit 1; \
		fi && \
		if PYTHONPATH= PYTHONNOUSERSITE=1 $(PWD)/$(VENV_DIR)/bin/python -c "import apps.billing.invoice_models" 2>/dev/null; then \
			echo "❌ SECURITY BREACH: Portal can import apps.billing.invoice_models"; \
			exit 1; \
		fi && \
		if PYTHONPATH= PYTHONNOUSERSITE=1 $(PWD)/$(VENV_DIR)/bin/python -c "import apps.orders.signals_extended" 2>/dev/null; then \
			echo "❌ SECURITY BREACH: Portal can import apps.orders.signals_extended"; \
			exit 1; \
		fi && \
		echo "✅ Portal properly isolated from platform modules"
	@echo "🧪 Testing platform uses database cache (base settings, not dev override)..."
	@cd services/platform && DJANGO_SETTINGS_MODULE=config.settings.base PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python -c "import django; django.setup(); from django.conf import settings; cache_backend = settings.CACHES['default']['BACKEND']; assert 'DatabaseCache' in cache_backend, f'Should use database cache, got: {cache_backend}'; print('✅ Platform base settings use database cache')"
	@echo "🧪 Testing portal has no business database access..."
	@cd services/portal && DJANGO_SETTINGS_MODULE=config.settings.dev PYTHONPATH= PYTHONNOUSERSITE=1 $(PWD)/$(VENV_DIR)/bin/python -c "import django; django.setup(); from django.conf import settings; db = settings.DATABASES.get('default', {}); is_sqlite = 'sqlite3' in db.get('ENGINE', ''); assert is_sqlite, f'Portal must use SQLite, got: {db}'; from django.apps import apps; assert {model._meta.label for model in apps.get_models()} == {'sessions.Session', 'common.Counter'}; print('✅ Portal database contains only session and counter models')"
	@echo "🧪 Running portal database access prevention test..."
	@cd services/portal && DJANGO_SETTINGS_MODULE=config.settings.dev PYTHONPATH= PYTHONNOUSERSITE=1 $(PWD)/$(VENV_DIR)/bin/python -m pytest tests/security/test_import_isolation_guard.py::test_db_access_blocked -v
	@echo "🎉 All security isolation tests passed!"

test-e2e:
	@$(PYTHON_SHARED) scripts/e2e_stack.py test

test-with-e2e: test-e2e

# The browser suite is where the portal's real behaviour lives - 179 unmocked tests driving a
# live portal against a live platform over real HMAC - and it earned no coverage credit at all,
# because the app executes inside the `runserver` subprocesses rather than the pytest process.
# Portal unit tests are structurally capped (no database, platform unimportable, most files
# mocked), so this is the only route to the portal target.
#
# Opt-in rather than folded into `test-e2e`: coverage tracing slows every request and these
# tests have timeouts, so a default-on tracer would trade suite stability for a number.
#
# E2E_PATHS scopes it, e.g. make test-e2e-coverage E2E_PATHS=tests/e2e/portal/
E2E_PATHS ?=

# Drives every setting in the catalog through the real save endpoints of a running dev platform
# (make dev), checks it is persisted, delivered and audited, then restores it. Writes and restores
# the dev database's settings, so it is a manual QA instrument, never part of make test.
.PHONY: qa-settings-sweep
qa-settings-sweep: check-venv-platform
	@$(PYTHON_SHARED) scripts/qa_settings_sweep.py

.PHONY: test-e2e-coverage
test-e2e-coverage: check-venv-platform build-css
	@echo "🎭 [E2E] Browser suite with server-side coverage..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@E2E_COVERAGE=1 $(PYTHON_SHARED) scripts/e2e_stack.py start
	@rc=0; $(PYTHON_SHARED) scripts/e2e_stack.py test $(E2E_PATHS) || rc=$$?; \
		if ! $(PYTHON_SHARED) scripts/e2e_stack.py stop; then \
			echo "⚠️  [E2E] stack stop reported a failure"; \
			if [ "$$rc" -eq 0 ]; then rc=1; fi; \
		fi; \
		echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; \
		if grep -q "^E2E coverage: OK" logs/e2e-supervisor.log 2>/dev/null; then \
			grep "^E2E coverage" logs/e2e-supervisor.log; \
		else \
			echo "❌ [E2E] no usable server-side coverage — which is the entire point of this target:"; \
			grep "^E2E coverage" logs/e2e-supervisor.log 2>/dev/null || echo "   (no coverage lines at all)"; \
			if [ "$$rc" -eq 0 ]; then rc=1; fi; \
		fi; \
		exit $$rc

test-e2e-platform:
	@$(PYTHON_SHARED) scripts/e2e_stack.py test tests/e2e/platform/

test-e2e-portal:
	@$(PYTHON_SHARED) scripts/e2e_stack.py test tests/e2e/portal/

test-e2e-file:
ifndef FILE
	$(error FILE is required. Usage: make test-e2e-file FILE=tests/e2e/platform/test_x.py[::test_name])
endif
	@$(PYTHON_SHARED) scripts/e2e_stack.py test $(FILE)

test-e2e-csp: CSP_PROFILE ?= phase3-target
test-e2e-csp:
	@[ "$(CSP_PROFILE)" = "phase2-target" ] || [ "$(CSP_PROFILE)" = "phase3-target" ] || { echo "❌ CSP_PROFILE must be phase2-target or phase3-target; got '$(CSP_PROFILE)'"; exit 2; }
	@echo "🔒 [CSP E2E] Verifying the $(CSP_PROFILE) browser violation oracle..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@# Stop before any browser starts when the running stack serves another policy.
	@EXPECTED_CSP_PROFILE="$(CSP_PROFILE)" $(PYTHON_SHARED) scripts/e2e_stack.py csp-check
	@EXPECTED_CSP_PROFILE="$(CSP_PROFILE)" $(PYTHON_SHARED) scripts/e2e_stack.py test tests/e2e/portal/csp_violation_oracle_gate.py tests/e2e/portal/csp_alpine_interactions_gate.py tests/e2e/portal/csp_altcha_widget_gate.py tests/e2e/portal/test_domain_checkout_flow.py
	@echo "✅ Strict-CSP violation oracle verified!"

test-e2e-orm:
	@echo "🎭 [E2E ORM] Running ORM-based E2E tests (no server needed)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@find tests/e2e/ -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	@E2E_STRICT=1 DJANGO_SETTINGS_MODULE=config.settings.e2e PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python -m pytest tests/e2e/orm/ -v
	@echo "✅ ORM E2E tests completed!"

.PHONY: ci-postgres-start ci-postgres-stop
CI_POSTGRES_IMAGE_TAG ?= 16
ci-postgres-start:
	@./scripts/start_ci_postgres.sh "$(CI_POSTGRES_IMAGE_TAG)"

ci-postgres-stop:
	@./scripts/start_ci_postgres.sh --stop

# Platform test classes that are not unittest.TestCase subclasses are skipped by the Django runner
# that `make test-platform` uses, so they only run under pytest. This runs exactly the modules
# holding them, found by scanning the tests. POSIX sh on purpose (see the target below).
.PHONY: test-platform-pytest-only
test-platform-pytest-only:
	@echo "🧪 [Platform] Plain Test* classes (pytest-only, derived from the tests themselves)..."
	@modules=$$($(PWD)/$(VENV_DIR)/bin/python scripts/plain_test_class_modules.py) || exit 1; \
	if [ -z "$$modules" ]; then echo "🔥 [Platform] The plain-test-class scan found no modules" >&2; exit 1; fi; \
	cd services/platform && PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.test \
		$(PWD)/$(VENV_DIR)/bin/python -m pytest -o addopts= --nomigrations --tb=short -q $$modules

# Every platform test module that only means something on PostgreSQL, found by scanning the
# tests. Needs a running PostgreSQL (`make ci-postgres-start`, or DB_* pointing at one).
# PG_GATED_AFFECTED keeps only the modules under those labels (a pull request's affected modules,
# from scripts/affected_test_modules.py); FULL runs them all, and empty runs none.
# POSIX sh on purpose: the Makefile sets no SHELL, and /bin/sh is dash on Ubuntu runners.
PG_GATED_AFFECTED ?= FULL
.PHONY: test-platform-postgres-gated
test-platform-postgres-gated:
	@echo "🐘 [Platform] PostgreSQL-gated tests (derived from the tests themselves)..."
	@modules=$$($(PWD)/$(VENV_DIR)/bin/python scripts/pg_gated_test_modules.py --affected "$(PG_GATED_AFFECTED)") || exit 1; \
	if [ -z "$$modules" ]; then if [ "$(PG_GATED_AFFECTED)" = FULL ]; then echo "🔥 [Platform] The PostgreSQL-gated scan found no modules" >&2; \
		exit 1; fi; echo "✅ [Platform] No PostgreSQL-gated module under the affected modules: $(PG_GATED_AFFECTED)"; exit 0; fi; \
	cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python manage.py test $$modules \
		--settings=config.settings.ci --verbosity=2 --noinput $(POSTGRES_TEST_FLAGS)

# The whole platform suite on PostgreSQL, for the nightly run and every release candidate (PRs run
# the full suite on SQLite plus test-platform-postgres-gated). Needs a running PostgreSQL, as above.
.PHONY: test-platform-postgres-full
test-platform-postgres-full:
	@echo "🐘 [Platform] Whole platform suite on PostgreSQL..."
	@cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python manage.py test tests \
		--settings=config.settings.ci --parallel --verbosity=1 --noinput $(POSTGRES_TEST_FLAGS)


test:
	@echo "🔄 [All Tests] Running comprehensive test suite (post Redis removal)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "📋 Phase 1: Platform service tests (database cache)"
	@$(MAKE) test-platform
	@echo "📋 Phase 2: Portal service tests (database access blocked)"
	@$(MAKE) test-portal
	@echo "📋 Phase 3: Integration tests (services communication)"
	@$(MAKE) test-integration
	@echo "📋 Phase 4: Database cache functionality"
	@$(MAKE) test-cache
	@echo "📋 Phase 5: Security validation (service isolation)"
	@$(MAKE) test-security
	@echo "🎉 All test phases completed successfully!"

PLATFORM_TEST_SETTINGS ?= config.settings.test

test-fast:
	@echo "⚡ [All] Fast test suite (failfast + parallel, all phases)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "📋 Phase 1: Platform service tests (failfast + parallel)"
	@$(PYTHON_PLATFORM_MANAGE) test tests --settings=$(PLATFORM_TEST_SETTINGS) --verbosity=2 --failfast --parallel
	@echo "📋 Phase 2: Portal service tests"
	@$(PYTHON_PORTAL) -m pytest -v --maxfail=5
	@echo "📋 Phase 3: Integration tests"
	@PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/python -m pytest tests/integration/ -v --maxfail=5
	@echo "📋 Phase 4: Database cache tests"
	@$(MAKE) test-cache
	@echo "📋 Phase 5: Security validation"
	@$(MAKE) test-security
	@echo "🎉 All fast test phases completed!"

test-platform-fast:
	@echo "⚡ [Platform] Fast local run (failfast + keepdb + parallel)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ifdef FILE
	@$(PYTHON_PLATFORM_MANAGE) test $(FILE) --settings=config.settings.test --verbosity=2 --failfast --keepdb
else
	@$(PYTHON_PLATFORM_MANAGE) test tests --settings=config.settings.test --verbosity=2 --failfast --keepdb --parallel
endif
	@echo "✅ Fast platform tests completed!"

test-ci-focused:
	@echo "🎯 [Platform] Focused CI test run: $(MODULES)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ifndef MODULES
	$(error MODULES is required. Usage: make test-ci-focused MODULES="tests.billing tests.common")
endif
	@$(PYTHON_PLATFORM_MANAGE) test $(MODULES) --settings=$(PLATFORM_TEST_SETTINGS) --verbosity=2 --failfast --parallel
	@echo "✅ Focused tests completed!"

show-test-deps:
	@$(PYTHON_SHARED) scripts/affected_test_modules.py --show-graph

test-ci:
	@echo "🐘 [Platform] CI test run (PostgreSQL via Docker, serial)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "📦 Starting PostgreSQL container..."
	@docker run --name praho-test-pg -d --rm \
		-e POSTGRES_USER=test -e POSTGRES_PASSWORD=test -e POSTGRES_DB=postgres \
		-e POSTGRES_INITDB_ARGS="--nosync" \
		-p 5432:5432 --tmpfs /var/lib/postgresql/data --shm-size=256m \
		postgres:16-alpine >/dev/null 2>&1 || true
	@echo "⏳ Waiting for PostgreSQL to be ready..."
	@for i in 1 2 3 4 5 6 7 8 9 10; do \
		docker exec praho-test-pg pg_isready -U test >/dev/null 2>&1 && break; \
		sleep 1; \
	done
	@echo "🧪 Running platform tests against PostgreSQL (no --parallel)..."
	@cd services/platform && DB_NAME=postgres DB_USER=test DB_PASSWORD=test DB_HOST=localhost \
		PYTHONPATH=$$(pwd) $(PWD)/$(VENV_DIR)/bin/python manage.py test tests \
		--settings=config.settings.ci --verbosity=2; \
		EXIT=$$?; \
		docker stop praho-test-pg >/dev/null 2>&1 || true; \
		exit $$EXIT

# ===============================================================================
# DATABASE & ASSETS 🗄️
# ===============================================================================

migrate:
	@echo "🗄️ [Platform] Running database migrations..."
	@$(PYTHON_PLATFORM_MANAGE) makemigrations --settings=config.settings.dev
	@$(PYTHON_PLATFORM_MANAGE) migrate --settings=config.settings.dev
	@echo "🗄️ [Portal] Migrating sessions and infrastructure tables..."
	@$(PYTHON_PORTAL_MANAGE) migrate sessions --noinput --settings=config.settings.dev
	@$(PYTHON_PORTAL_MANAGE) migrate common --noinput --settings=config.settings.dev

MIGRATION_BASE_REF ?= origin/master

check-migrations:
	@$(PYTHON_SHARED) scripts/migration_checksums.py --base-ref "$(MIGRATION_BASE_REF)"
	@$(PYTHON_SHARED) -m scripts.check_new_model_schema --base-ref "$(MIGRATION_BASE_REF)"
	@echo "🔎 [Platform] Checking model and migration state..."
	@$(PYTHON_PLATFORM_MANAGE) makemigrations --check --dry-run --settings=config.settings.test
	@echo "🔎 [Portal] Checking model and migration state..."
	@$(PYTHON_PORTAL_MANAGE) makemigrations --check --dry-run --settings=config.settings.dev

.PHONY: check-currency
check-currency:
	@$(PYTHON_PLATFORM_MANAGE) check --tag billing_currency --database default

portal-clearsessions:
	@echo "🧹 [Portal] Clearing expired sessions..."
	@$(PYTHON_PORTAL_MANAGE) clearsessions --settings=config.settings.dev

fixtures:
	@echo "📊 [Platform] Loading comprehensive sample data..."
	@echo "🎯 Setting up initial data (core + business)..."
	@$(PYTHON_PLATFORM_MANAGE) setup_initial_data --include-business --settings=config.settings.dev
	@echo "🌐 Syncing infrastructure providers..."
	@$(PYTHON_PLATFORM_MANAGE) sync_providers --settings=config.settings.dev || echo "⚠️ Provider sync skipped"
	@$(PYTHON_PLATFORM_MANAGE) generate_sample_data --settings=config.settings.dev

fixtures-light:
	@echo "📊 [Platform] Loading minimal sample data (fast)..."
	@echo "🎯 Setting up initial data (core + business)..."
	@$(PYTHON_PLATFORM_MANAGE) setup_initial_data --include-business --settings=config.settings.dev
	@echo "🌐 Syncing infrastructure providers..."
	@$(PYTHON_PLATFORM_MANAGE) sync_providers --settings=config.settings.dev || echo "⚠️ Provider sync skipped"
	@$(PYTHON_PLATFORM_MANAGE) generate_sample_data --customers 2 --users 3 --services-per-customer 2 --orders-per-customer 1 --invoices-per-customer 2 --proformas-per-customer 1 --tickets-per-customer 2 --settings=config.settings.dev

# ===============================================================================
# CODE QUALITY 🧹
# ===============================================================================

lint-platform:
	@echo "🏗️ [Platform] Comprehensive code quality check..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🔍 1/6: Performance & Security Analysis (Ruff)..."
	@cd services/platform && $(PWD)/$(VENV_DIR)/bin/ruff check . --statistics || echo "⚠️ Ruff check skipped"
	@echo ""
	@echo "🏷️  2/6: Type Safety Check (MyPy)..."
	@cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/mypy apps/ --config-file=../../pyproject.toml 2>/dev/null || echo "⚠️ MyPy check skipped"
	@echo ""
	@echo "📊 3/6: Django Check..."
	@$(PYTHON_PLATFORM_MANAGE) check --settings=config.settings.dev
	@echo ""
	@echo "🔒 4/6: Audit Coverage Check..."
	@$(PYTHON_SHARED) scripts/audit_coverage_scan.py --min-severity=medium --exclude-tests services/platform/apps
	@echo ""
	@echo "⚙️ 5/6: Settings Coverage Check..."
	@$(PYTHON_SHARED) scripts/lint_settings_coverage.py --fail-on medium
	@echo ""
	@echo "🌐 6/6: i18n Coverage Check..."
	@$(PYTHON_SHARED) scripts/lint_i18n_coverage.py --fail-on high --allowlist scripts/i18n_coverage_allowlist.txt services/platform/apps services/platform/templates
	@echo "✅ Platform linting complete!"

lint-audit:
	@echo "🔒 [Audit] Coverage scanner..."
	@$(PYTHON_SHARED) scripts/audit_coverage_scan.py --min-severity=medium --exclude-tests services/platform/apps
	@echo "✅ Audit coverage check complete!"

lint-test-layout:
	@echo "🧪 [Test Layout] Auditing naming drift and duplicate tests..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_SHARED) scripts/audit_test_layout.py --strict --json > test-layout-audit.json
	@echo "✅ Test layout audit complete (report: test-layout-audit.json)"

lint-portal:
	@echo "🌐 [Portal] Code quality check (NO database access)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🔍 1/3: Performance & Security Analysis (Ruff)..."
	@cd services/portal && $(PWD)/$(VENV_DIR)/bin/ruff check . --statistics || echo "⚠️ Ruff check skipped"
	@echo ""
	@echo "📊 2/3: Django Check (NO DB)..."
	@$(PYTHON_PORTAL_MANAGE) check
	@echo ""
	@echo "🌐 3/3: i18n Coverage Check..."
	@$(PYTHON_SHARED) scripts/lint_i18n_coverage.py --fail-on high --allowlist scripts/i18n_coverage_allowlist.txt services/portal/apps services/portal/templates
	@echo "✅ Portal linting complete!"

lint: lint-row-locks
ifdef FILE
	@echo "🔍 [Lint] Checking: $(FILE)"
	@$(VENV_DIR)/bin/ruff check $(FILE) --config=pyproject.toml
else
	@echo "🔄 [All Services] Comprehensive linting..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "📋 Phase 0: Ruff no-new-debt gate"
	@BASE_REF=$$(git merge-base HEAD origin/master 2>/dev/null || git rev-parse HEAD~1 2>/dev/null || echo HEAD); \
		echo "🔍 Comparing new Ruff violations against: $$BASE_REF"; \
		$(VENV_DIR)/bin/python scripts/ruff_new_violations.py --baseline-ref "$$BASE_REF"
	@echo "📋 Phase 1: Platform service"
	@$(MAKE) lint-platform
	@echo "📋 Phase 2: Portal service"
	@$(MAKE) lint-portal
	@echo "📋 Phase 3: Test layout audit"
	@$(MAKE) lint-test-layout
	@echo "📋 Phase 4: Test suppression scan (ADR-0014)"
	@$(VENV_DIR)/bin/python scripts/lint_test_suppressions.py --fail-on critical
	@echo "📋 Phase 5: i18n coverage scan"
	@$(PYTHON_SHARED) scripts/lint_i18n_coverage.py --fail-on high --allowlist scripts/i18n_coverage_allowlist.txt services/platform/apps services/portal/apps services/platform/templates services/portal/templates
	@$(MAKE) i18n-check
	@echo "📋 Phase 6: Code health scan"
	@$(VENV_DIR)/bin/python scripts/code_health_scan.py --min-severity=high --exclude-tests --allowlist=scripts/code_health_allowlist.txt services/platform/apps
	@echo "📋 Phase 7: FSM guardrail lint (ADR-0034)"
	@$(MAKE) lint-fsm
	@echo "📋 Phase 8: Cross-app model import lint (ADR-0007)"
	@$(MAKE) lint-imports
	@echo "📋 Phase 9: Error handling risk scan"
	@$(MAKE) lint-error-handling
	@echo "📋 Phase 10: Status-only test assertion ratchet"
	@$(MAKE) lint-assertion-quality
	@echo "📋 Phase 11: Template design-system lint"
	@$(MAKE) lint-templates
	@echo "📋 Phase 12: Accessibility audit (critical, serious)"
	@$(MAKE) audit-a11y
	@echo "📋 Phase 13: Dark-mode audit (blockers)"
	@$(MAKE) audit-dark-mode
	@echo "📋 Phase 14: Runtime media tracking check"
	@$(MAKE) lint-runtime-media
	@echo "📋 Phase 15: Wrong-calendar clock lint (ADR-0071)"
	@$(MAKE) lint-fiscal-dates
	@echo "🎉 All services linting complete!"
endif

.PHONY: lint-runtime-media
lint-runtime-media:
	@$(PYTHON_SHARED) scripts/lint_runtime_media.py

.PHONY: lint-fiscal-dates
lint-fiscal-dates:
	@$(PYTHON_SHARED) scripts/lint_fiscal_dates.py

lint-fix:
ifdef FILE
	@echo "🔧 [Lint Fix] Auto-fixing: $(FILE)"
	@$(VENV_DIR)/bin/ruff check $(FILE) --fix --config=pyproject.toml || true
	@echo "✅ Auto-fix complete — review changes before committing."
else
	@echo "🔧 [All Services] Auto-fixing safe lint issues..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "📋 Platform:"
	@cd services/platform && $(PWD)/$(VENV_DIR)/bin/ruff check . --fix --config=../../pyproject.toml || true
	@echo "📋 Portal:"
	@cd services/portal && $(PWD)/$(VENV_DIR)/bin/ruff check . --fix --config=../../pyproject.toml || true
	@echo "✅ Auto-fix complete — review changes before committing."
endif

# All Platform apps, excluding migrations; no permanent joined-lock exceptions.
ROW_LOCK_SCOPE ?=
.PHONY: lint-row-locks row-lock-census
lint-row-locks:
	@$(PYTHON_PLATFORM) -m apps.common.row_lock_scanner --scope "$(ROW_LOCK_SCOPE)"

row-lock-census:
	@$(PYTHON_PLATFORM) -m apps.common.row_lock_scanner --inventory $(ROW_LOCK_CENSUS_ARGS)

lint-health:
	@echo "🏥 [Health] Code health scan..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/code_health_scan.py --min-severity=medium --exclude-tests --allowlist=scripts/code_health_allowlist.txt services/platform/apps

lint-fsm:
	@echo "🔒 [FSM] FSM guardrail lint (ADR-0034)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/lint_fsm_guardrails.py

lint-imports:
	@echo "🔗 [Architecture] Cross-app model import lint (ADR-0007)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/lint_cross_app_model_imports.py $(if $(PRINT_BASELINE),--print-baseline)

# Two Django rules flag every {% trans ... as %} and {% blocktranslate %}, because Django prints a
# translated template literal unescaped. Escaping every site is not practical; the control is the
# catalog guard (tests/integration/test_translation_catalog_markup.py), which fails when any
# translation adds markup its source string does not have.
SEMGREP_EXCLUDE_RULES := \
	--exclude-rule=python.django.security.audit.xss.template-translate-as-no-escape.template-translate-as-no-escape \
	--exclude-rule=python.django.security.audit.xss.template-blocktranslate-no-escape.template-blocktranslate-no-escape

lint-security:
	@echo "🔒 [Security] Static security analysis..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@SEMGREP_BIN=""; SEMGREP_EXIT=0; SEMGREP_ENV_ISSUE=0; SEMGREP_TMP="$$(mktemp)"; \
	if [ -x "$(PWD)/$(VENV_DIR)/bin/semgrep" ]; then \
		SEMGREP_BIN="$(PWD)/$(VENV_DIR)/bin/semgrep"; \
	elif command -v semgrep >/dev/null 2>&1; then \
		SEMGREP_BIN="$$(command -v semgrep)"; \
	else \
		echo "❌ semgrep not found (.venv or PATH)"; \
		echo "👉 Install with one of:"; \
		echo "   uv pip install semgrep"; \
		echo "   brew install semgrep"; \
		exit 1; \
	fi; \
	SEMGREP_CACHE_DIR="$(PWD)/.cache/semgrep"; \
	mkdir -p "$$SEMGREP_CACHE_DIR" "$$SEMGREP_CACHE_DIR/xdg_config" "$$SEMGREP_CACHE_DIR/xdg_cache"; \
	CERT_PATH="$$( $(PWD)/$(VENV_DIR)/bin/python -c 'import certifi; print(certifi.where())' 2>/dev/null || true )"; \
	SEMGREP_BASELINE_ARGS=""; \
	if [ -n "$${SEMGREP_BASELINE_REF:-}" ]; then \
		SEMGREP_BASELINE_ARGS="--baseline-commit=$${SEMGREP_BASELINE_REF}"; \
		echo "🔎 Reporting only findings introduced since $${SEMGREP_BASELINE_REF}"; \
	fi; \
	echo "🔎 Using Semgrep: $$SEMGREP_BIN"; \
	echo "🧪 1/2: Semgrep scan (blocking)..."; \
	if [ -n "$$CERT_PATH" ]; then \
		XDG_CONFIG_HOME="$$SEMGREP_CACHE_DIR/xdg_config" \
		XDG_CACHE_HOME="$$SEMGREP_CACHE_DIR/xdg_cache" \
		SEMGREP_LOG_FILE="$$SEMGREP_CACHE_DIR/semgrep.log" \
		SEMGREP_SETTINGS_FILE="$$SEMGREP_CACHE_DIR/settings.yml" \
		SEMGREP_ENABLE_VERSION_CHECK=0 \
		SSL_CERT_FILE="$$CERT_PATH" \
		REQUESTS_CA_BUNDLE="$$CERT_PATH" \
		timeout 300 "$$SEMGREP_BIN" scan --config=auto --exclude=tests $(SEMGREP_EXCLUDE_RULES) --error $$SEMGREP_BASELINE_ARGS services/platform services/portal >"$$SEMGREP_TMP" 2>&1 || SEMGREP_EXIT=$$?; \
	else \
		XDG_CONFIG_HOME="$$SEMGREP_CACHE_DIR/xdg_config" \
		XDG_CACHE_HOME="$$SEMGREP_CACHE_DIR/xdg_cache" \
		SEMGREP_LOG_FILE="$$SEMGREP_CACHE_DIR/semgrep.log" \
		SEMGREP_SETTINGS_FILE="$$SEMGREP_CACHE_DIR/settings.yml" \
		SEMGREP_ENABLE_VERSION_CHECK=0 \
		timeout 300 "$$SEMGREP_BIN" scan --config=auto --exclude=tests $(SEMGREP_EXCLUDE_RULES) --error $$SEMGREP_BASELINE_ARGS services/platform services/portal >"$$SEMGREP_TMP" 2>&1 || SEMGREP_EXIT=$$?; \
	fi; \
	cat "$$SEMGREP_TMP"; \
	if [ $$SEMGREP_EXIT -ne 0 ]; then \
		if [ $$SEMGREP_EXIT -eq 124 ] || grep -Eq "empty trust anchors|Failed to create system store X509 authenticator|Operation not permitted: '.*/\\.semgrep/semgrep\\.log'|NameResolutionError|Failed to resolve 'semgrep.dev'|Max retries exceeded with url: /c/auto|requests\\.exceptions\\.ConnectionError" "$$SEMGREP_TMP"; then \
			if [ "$${SEMGREP_STRICT:-0}" = "1" ]; then \
				echo "❌ Semgrep could not run (timeout or rule registry unreachable); SEMGREP_STRICT treats that as a failure."; \
			else \
				echo "⚠️ Semgrep environment bootstrap issue detected; continuing with credential checks and internal scanners."; \
				SEMGREP_ENV_ISSUE=1; \
				SEMGREP_EXIT=0; \
			fi; \
		fi; \
	fi; \
	rm -f "$$SEMGREP_TMP"; \
	echo "🧪 2/2: Hardcoded credentials check..."; \
	$(MAKE) lint-credentials || exit $$?; \
	if [ $$SEMGREP_EXIT -ne 0 ]; then \
		echo "❌ Semgrep reported findings (exit $$SEMGREP_EXIT)."; \
		exit $$SEMGREP_EXIT; \
	fi; \
	if [ $$SEMGREP_ENV_ISSUE -ne 0 ]; then \
		echo "⚠️ Semgrep auto-config was skipped due local environment constraints."; \
	fi
	@echo "🔒 [Security] PRAHO architectural security scan..."
	@$(VENV_DIR)/bin/python scripts/security_scanner.py services/ --min-severity HIGH || true
	@echo "🔒 [Security] Error handling risk scan..."
	@$(MAKE) lint-error-handling
	@echo "✅ Security linting complete!"

# Blocking on purpose, and it is the point of the target. This scan previously ran with `|| true`
# inside lint-security, which itself runs with `continue-on-error: true` in both workflows that call
# it - three layers of suppression over a scanner that was reporting five HIGH findings. A gate that
# cannot fail is a getter nobody calls. It sits in `make lint` too, so the lint gate blocks on it
# without needing semgrep.
lint-error-handling:
	@echo "🧯 [Error Handling] Scanning for swallowed failures..."
	@$(VENV_DIR)/bin/python scripts/error_handling_scan.py services/ --exclude-tests --min-severity high

# Blocking on purpose. This is a ratchet against a baseline (scripts/status_only_test_baseline.txt),
# not a count-based gate: it can only fail on a NEW status-only test, or on a baselined one that grew
# a real assertion and was not removed from the list. It cannot fail merely because debt exists, so
# there is no `|| true` here — unlike a raw violation count, a ratchet at zero current drift is safe
# to block builds on from day one.
lint-assertion-quality:
	@echo "🔬 [Assertion Quality] Scanning for tests that assert only HTTP 200..."
	@$(VENV_DIR)/bin/python scripts/audit_test_assertion_quality.py

lint-credentials:
	@echo "🔑 [Credentials] Hardcoded credentials security check..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🏗️  Platform service:"
	@cd services/platform && $(PWD)/$(VENV_DIR)/bin/ruff check . --select=S105,S106,S107,S108 --output-format=concise
	@echo ""
	@echo "🌐 Portal service:"
	@cd services/portal && $(PWD)/$(VENV_DIR)/bin/ruff check . --select=S105,S106,S107,S108 --output-format=concise
	@echo "✅ Credentials check complete!"

# ===============================================================================
# DESIGN SYSTEM CHECKS 🎨  (Phase C.3, C.4, D.1)
# ===============================================================================

check-pysyntax:
ifdef FILE
	@echo "🐍 [Syntax] Checking: $(FILE)"
	@$(VENV_DIR)/bin/python -c "import ast; ast.parse(open('$(FILE)').read())" && echo "✅ $(FILE) — valid syntax" || { echo "❌ $(FILE) — syntax error"; exit 1; }
else
	@echo "🐍 [Syntax] Checking Python syntax across all services..."
	@errors=0; \
	for f in $$(find services/platform services/portal -name '*.py' -not -path '*/migrations/*' -not -path '*/.venv*'); do \
		$(VENV_DIR)/bin/python -c "import ast, sys; ast.parse(open('$$f').read())" 2>/dev/null || { echo "  ❌ $$f"; errors=$$((errors+1)); }; \
	done; \
	if [ $$errors -eq 0 ]; then echo "✅ All Python files have valid syntax!"; else echo "❌ $$errors file(s) with syntax errors"; exit 1; fi
endif

check-parity:
	@echo "🔍 [Parity] Checking component parity: portal ↔ platform..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/check_component_parity.py
	@echo "✅ Component parity check complete!"

css-audit:
	@echo "📦 [CSS Audit] Measuring portal CSS bundle size..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@CSS_FILE="services/portal/static/css/tailwind.min.css"; \
	if [ ! -f "$$CSS_FILE" ]; then \
		echo "⚠️  $$CSS_FILE not found — run 'make build-css' first."; \
		exit 0; \
	fi; \
	SIZE_RAW=$$(wc -c < "$$CSS_FILE"); \
	SIZE_GZIP=$$(gzip -c "$$CSS_FILE" | wc -c); \
	SIZE_GZIP_KB=$$((SIZE_GZIP / 1024)); \
	echo "📄 Raw size:    $$(echo "scale=1; $$SIZE_RAW / 1024" | bc) KB"; \
	echo "🗜️  Gzipped:     $$SIZE_GZIP_KB KB"; \
	if [ $$SIZE_GZIP_KB -le 50 ]; then \
		echo "✅ Gzipped size $$SIZE_GZIP_KB KB is within target (≤ 50 KB)"; \
	else \
		echo "⚠️  Gzipped size $$SIZE_GZIP_KB KB exceeds target (50 KB) — consider PurgeCSS"; \
	fi
	@echo ""
	@echo "📜 Top 10 largest Tailwind utility classes by selector count:"
	@if command -v grep >/dev/null 2>&1; then \
		grep -oP '\.([\w-]+)' "services/portal/static/css/tailwind.min.css" 2>/dev/null \
		| sort | uniq -c | sort -rn | head -10 || echo "  (selector analysis unavailable)"; \
	fi

lint-templates:
	@echo "🎨 [Templates] Scanning for design-system violations..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/lint_template_components.py

lint-templates-strict:
	@echo "🎨 [Templates] Strict scan (all codes block)..."
	@$(VENV_DIR)/bin/python scripts/lint_template_components.py \
		--fail-on TMPL001,TMPL002,TMPL003,TMPL004,TMPL005,TMPL006,TMPL007,TMPL008,TMPL009,TMPL011,TMPL_ALLOW_STALE,TMPL_ALLOW_NO_REASON

audit-a11y:
	@echo "♿ [A11Y] Accessibility audit (WCAG AA)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/audit_accessibility.py --verbose

audit-a11y-strict:
	@echo "♿ [A11Y] Strict accessibility audit..."
	@$(VENV_DIR)/bin/python scripts/audit_accessibility.py --verbose --fail-on critical,serious

audit-dark-mode:
	@echo "🌙 [DarkMode] Dark mode completeness audit..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VENV_DIR)/bin/python scripts/audit_dark_mode.py --verbose

audit-dark-mode-strict:
	@echo "🌙 [DarkMode] Strict dark mode audit..."
	@$(VENV_DIR)/bin/python scripts/audit_dark_mode.py --verbose --fail-on blocker

# ===============================================================================
# TYPE CHECKING 🏷️
# ===============================================================================


check-types:
ifdef FILE
	@echo "🏷️ [Type Check] $(FILE)"
	@cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/mypy $(FILE) --config-file=../../pyproject.toml --follow-imports=silent
else
	@echo "🏷️ [All Services] Comprehensive type checking..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(MAKE) check-types-platform
	@$(MAKE) check-types-portal
	@echo "🎉 All services type checking complete!"
endif

check-types-platform:
	@echo "🏷️ [Platform] Type checking..."
	@cd services/platform && PYTHONPATH=$(PWD)/services/platform $(PWD)/$(VENV_DIR)/bin/mypy apps/ --config-file=../../pyproject.toml

check-types-portal:
	@echo "🏷️ [Portal] Type checking..."
	@cd services/portal && PYTHONPATH=$(PWD)/services/portal $(PWD)/$(VENV_DIR)/bin/mypy apps/ --config-file=../../pyproject.toml

# ===============================================================================
# PRE-COMMIT HOOKS 🔗
# ===============================================================================

pre-commit:
	@echo "🔗 Running pre-commit hooks across services..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@if ! command -v $(VENV_DIR)/bin/pre-commit >/dev/null 2>&1; then \
		echo "❌ pre-commit not found. Installing..."; \
		uv sync --all-groups; \
		$(VENV_DIR)/bin/pre-commit install || echo "⚠️ Pre-commit config not found"; \
	fi
	@$(VENV_DIR)/bin/pre-commit run --all-files || echo "⚠️ Pre-commit hooks skipped"
	@echo "✅ Pre-commit completed!"

# ===============================================================================
# INTERNATIONALIZATION 🌍
# ===============================================================================

PLATFORM_PO = services/platform/locale/ro/LC_MESSAGES/django.po
PORTAL_PO   = services/portal/locale/ro/LC_MESSAGES/django.po
SHARED_UI_PO = shared/ui/locale/ro/LC_MESSAGES/django.po
PYTHON_I18N = uv run python

i18n-extract:
	@echo "🌍 Extracting translatable strings..."
	@cd shared/ui && DJANGO_SETTINGS_MODULE=config.settings.dev PYTHONPATH="$(PWD)/services/platform" "$(PWD)/$(VENV_DIR)/bin/django-admin" makemessages -l ro -e html,txt --no-wrap --ignore=htmlcov
	@cd services/platform && PORTAL_IMPORT_ISOLATION_BYPASS=true $(PWD)/$(VENV_DIR)/bin/python manage.py makemessages -l ro --no-wrap --ignore=htmlcov --settings=config.settings.dev
	@cd services/portal && PORTAL_IMPORT_ISOLATION_BYPASS=true $(PWD)/$(VENV_DIR)/bin/python manage.py makemessages -l ro --no-wrap --ignore=htmlcov --settings=config.settings.dev
	@echo "✅ Strings extracted for shared UI and both services."

i18n-compile:
	@echo "🌍 Compiling translation files..."
	@cd shared/ui && DJANGO_SETTINGS_MODULE=config.settings.dev PYTHONPATH="$(PWD)/services/platform" "$(PWD)/$(VENV_DIR)/bin/django-admin" compilemessages
	@cd services/platform && $(PWD)/$(VENV_DIR)/bin/python manage.py compilemessages --settings=config.settings.dev
	@cd services/portal && $(PWD)/$(VENV_DIR)/bin/python manage.py compilemessages --settings=config.settings.dev
	@echo "✅ Translations compiled."

.PHONY: i18n-check test-i18n-guards test-i18n
i18n-check:
	@PRAHO_SKIP_DOTENV=1 PYTHONDONTWRITEBYTECODE=1 $(PYTHON_SHARED) scripts/translate_po.py check

# The checker runs only these guards in its snapshot; including checker fixtures here recurses.
test-i18n-guards:
	@PRAHO_SKIP_DOTENV=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$(PWD)/services/platform $(PYTHON_SHARED) -m pytest -o addopts= --no-cov -p no:cacheprovider tests/integration/test_platform_error_localisation.py tests/integration/test_translation_catalog_markup.py -q

test-i18n:
	@PRAHO_SKIP_DOTENV=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$(PWD)/services/platform $(PYTHON_SHARED) -m pytest -o addopts= --no-cov -p no:cacheprovider tests/integration/test_translation_catalog_check.py tests/integration/test_translate_po.py tests/integration/test_platform_error_localisation.py tests/integration/test_translation_catalog_markup.py tests/integration/test_notification_gettext_extraction.py $(I18N_TEST_ARGS) -q

translate-stats:
	@echo "📊 Translation coverage stats (both services)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🏗️  Platform:"
	@$(PYTHON_I18N) scripts/translate_po.py stats $(PLATFORM_PO)
	@echo ""
	@echo "🌐 Portal:"
	@$(PYTHON_I18N) scripts/translate_po.py stats $(PORTAL_PO)

translate-stats-platform:
	@$(PYTHON_I18N) scripts/translate_po.py stats $(PLATFORM_PO)

translate-stats-portal:
	@$(PYTHON_I18N) scripts/translate_po.py stats $(PORTAL_PO)

translate:
	@echo "📖 Generating review YAML (dictionary mode)..."
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PLATFORM_PO) -o i18n-review-platform.yaml $(TRANSLATE_ARGS)
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PORTAL_PO) -o i18n-review-portal.yaml $(TRANSLATE_ARGS)
	@$(PYTHON_I18N) scripts/translate_po.py generate $(SHARED_UI_PO) -o i18n-review-shared.yaml $(TRANSLATE_ARGS)
	@echo "✅ Review files: i18n-review-platform.yaml, i18n-review-portal.yaml, i18n-review-shared.yaml"

translate-platform:
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PLATFORM_PO) -o i18n-review-platform.yaml $(TRANSLATE_ARGS)

translate-portal:
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PORTAL_PO) -o i18n-review-portal.yaml $(TRANSLATE_ARGS)

translate-ai:
	@echo "🤖 Generating review YAML (Claude AI mode)..."
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PLATFORM_PO) --claude --model haiku -o i18n-review-platform.yaml
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PORTAL_PO) --claude --model haiku -o i18n-review-portal.yaml
	@echo "✅ AI review files: i18n-review-platform.yaml, i18n-review-portal.yaml"

translate-ai-platform:
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PLATFORM_PO) --claude --model haiku -o i18n-review-platform.yaml

translate-ai-portal:
	@$(PYTHON_I18N) scripts/translate_po.py generate $(PORTAL_PO) --claude --model haiku -o i18n-review-portal.yaml

translate-review:
	@echo "📝 Review YAML files to edit:"
	@ls -la i18n-review-*.yaml 2>/dev/null || echo "No review files found. Run 'make translate' or 'make translate-ai' first."

translate-apply:
	@echo "📥 Applying approved translations..."
	@for f in i18n-review-*.yaml; do \
		if [ -f "$$f" ]; then \
			echo "Applying $$f..."; \
			$(PYTHON_SHARED) scripts/translate_po.py apply "$$f" --compile; \
		fi; \
	done
	@echo "✅ Translations applied and compiled."

translate-diff:
	@echo "🔍 Preview of changes (dry-run)..."
	@for f in i18n-review-*.yaml; do \
		if [ -f "$$f" ]; then \
			echo "--- $$f ---"; \
			$(PYTHON_SHARED) scripts/translate_po.py apply "$$f" --dry-run; \
		fi; \
	done

# ===============================================================================
# BUILD & ASSETS 🎨
# ===============================================================================

install-css:
	@echo "📦 Installing frontend dependencies..."
	npm install

install-frontend: install-css

check-css-tooling:
	@if ! command -v npm >/dev/null 2>&1; then \
		echo "⚠️  npm not found — skipping CSS build (using pre-built assets)"; \
	else \
		npm ls --depth=0 @tailwindcss/cli >/dev/null 2>&1 || ( \
			echo "❌ Missing Tailwind CLI package: @tailwindcss/cli"; \
			echo "   Run: npm install --save-dev @tailwindcss/cli"; \
			exit 1; \
		); \
	fi

build-css: check-css-tooling
	@command -v npm >/dev/null 2>&1 || exit 0; \
	echo "🎨 Building Tailwind CSS assets for all services..."; \
	echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; \
	log=$$(mktemp) || exit 1; \
	trap 'rm -f "$$log"' EXIT; \
	for service in portal platform; do \
		echo "🏗️  Building $$service CSS..."; \
		npx --no-install @tailwindcss/cli -i assets/css/$$service.css -o services/$$service/static/css/tailwind.min.css --minify > "$$log" 2>&1; \
		rc=$$?; \
		if [ "$$rc" -ne 0 ]; then cat "$$log"; echo "❌ $$service CSS build failed (exit $$rc)"; exit "$$rc"; fi; \
		grep -v -E 'warning|all.*vars|Unexpected token|ring-inset|[│┆]|^$$' "$$log" || true; \
		echo "" >> services/$$service/static/css/tailwind.min.css; \
	done; \
	echo "✅ CSS build complete!"

watch-css: check-css-tooling
	@echo "👀 Watching CSS changes for development..."
	npx --no-install @tailwindcss/cli -i assets/css/portal.css -o services/portal/static/css/tailwind.min.css --watch &
	npx --no-install @tailwindcss/cli -i assets/css/platform.css -o services/platform/static/css/tailwind.min.css --watch

# ===============================================================================
# DOCKER SERVICES DEPLOYMENT 🐳
# ===============================================================================

DOCKER_IMAGE_TAG ?= latest

docker-build:
	@echo "🐳 [Docker] Building services images..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@echo "🏗️  Building Platform service..."
	@docker build -f deploy/platform/Dockerfile -t praho-platform:$(DOCKER_IMAGE_TAG) .
	@echo ""
	@echo "🌐 Building Portal service..."
	@docker build -f deploy/portal/Dockerfile -t praho-portal:$(DOCKER_IMAGE_TAG) .
	@echo "✅ All service images built successfully!"

docker-dev:
	@echo "🚀 [Docker] Starting development services (no Redis)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@docker compose -f deploy/docker-compose.dev.yml config --format json | python3 deploy/scripts/check_postgres_version.py
	@docker compose -f deploy/docker-compose.dev.yml up --build

docker-stop:
	@echo "🛑 [Docker] Stopping all services..."
	@docker compose -f deploy/docker-compose.dev.yml down || true

docker-clean:
	@echo "🧹 [Docker] Cleaning up containers and images..."
	@docker compose -f deploy/docker-compose.dev.yml down --volumes --rmi all || true
	@docker system prune -f

# ===============================================================================
# VIRTUALMIN LAB 🧪 (opt-in; two Docker Virtualmin nodes + MinIO, see deploy/virtualmin-lab/README.md)
# ===============================================================================

VIRTUALMIN_LAB_SH = deploy/virtualmin-lab/lab.sh
PYTHON_PLATFORM_LAB_MANAGE = cd services/platform && PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.lab $(PWD)/$(VENV_DIR)/bin/python manage.py

virtualmin-lab-build:
	@echo "🐳 [Virtualmin lab] Building praho-virtualmin-lab and praho-debian-node images..."
	@$(VIRTUALMIN_LAB_SH) build

.PHONY: virtualmin-lab-component-source-up
virtualmin-lab-component-source-up: virtualmin-lab-ensure
	@$(VIRTUALMIN_LAB_SH) ensure-image
	@docker build -f deploy/virtualmin-lab/mixed-source/Dockerfile -t praho-virtualmin-lab-mixed-source:8.3.0 deploy/virtualmin-lab
	@$(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_component_source

.PHONY: test-virtualmin-components
test-virtualmin-components: virtualmin-lab-component-source-up
	@PYTHONPATH=$(PWD)/services/platform:$(PWD) DJANGO_SETTINGS_MODULE=config.settings.lab $(PYTHON_SHARED) -m pytest -c tests/virtualmin_lab/pytest.ini tests/virtualmin_lab/components $(COMPONENT_ARGS)

virtualmin-lab-up:
	@echo "🧪 [Virtualmin lab] Starting nodes vm-a, vm-b and MinIO..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(VIRTUALMIN_LAB_SH) up
	@$(PYTHON_PLATFORM_LAB_MANAGE) migrate --noinput
	@$(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_bootstrap
	@$(VIRTUALMIN_LAB_SH) apply-credentials
	@$(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_qualify
	@echo "✅ [Virtualmin lab] Ready. Gate: make test-virtualmin-lab | Probe: make virtualmin-probe"

# Start and register the lab only when it is not already usable: registering rotates every node credential.
ansible-collections:
	@echo "📦 [Ansible] Installing the collections the node playbooks load..."
	@scripts/install-ansible-collections.sh $(PWD)/$(VENV_DIR)/bin

virtualmin-lab-ensure:
	@if $(VIRTUALMIN_LAB_SH) healthy >/dev/null 2>&1 \
		&& [ -f deploy/virtualmin-lab/.state/staff.env ] \
		&& ( $(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_pins >/dev/null 2>&1 ); then \
		echo "✅ [Virtualmin lab] Already up and registered"; \
	else \
		$(MAKE) --no-print-directory virtualmin-lab-up; \
	fi

# Platform on :8700 under the lab settings, inside the lab transport, with a queue worker (VIRTUALMIN_LAB=1 make dev).
# The portal is not started: its HMAC keys come from your .env, which the lab settings do not read.
dev-platform-lab: check-venv-platform build-css
	@echo "🏗️ [Platform] Starting Platform against the Virtualmin lab..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_PLATFORM_LAB_MANAGE) migrate --noinput
	@echo "🔑 Staff login: $$(sed -n 's/^LAB_STAFF_EMAIL=//p' deploy/virtualmin-lab/.state/staff.env)  (password: deploy/virtualmin-lab/.state/staff.env)"
	@echo "🌐 http://127.0.0.1:8700 - migration, drain and differential backups are switched on in the lab database"
	@$(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_runserver 127.0.0.1:8700 --features

virtualmin-lab-down:
	@echo "🛑 [Virtualmin lab] Stopping and removing lab containers..."
	@$(VIRTUALMIN_LAB_SH) down

test-virtualmin-lab:
	@echo "🧪 [Virtualmin lab] Production-path backup + restore round trip (needs make virtualmin-lab-up)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_roundtrip
	@echo "✅ [Virtualmin lab] Round trip passed"
	@$(MAKE) --no-print-directory test-virtualmin-contract
	@$(MAKE) --no-print-directory test-virtualmin-workflows
	@echo "🧪 [Virtualmin lab] Provisioning, differential-base, staging and node-playbook checks on vm-b..."
	@$(PYTHON_PLATFORM_LAB_MANAGE) virtualmin_lab_checks
	@echo "✅ [Virtualmin lab] Checks passed"
	@$(MAKE) --no-print-directory test-virtualmin-components

test-virtualmin-contract:
	@echo "🧪 [Virtualmin lab] Contract suite: every allowlisted program against the real node (needs make virtualmin-lab-up)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@VENV_DIR=$(VENV_DIR) tests/virtualmin_lab/run_contract.sh

.PHONY: test-virtualmin-quota-sql
test-virtualmin-quota-sql:
	@$(PYTHON_SHARED) -m pytest -c /dev/null --rootdir="$(PWD)" -p no:django tests/virtualmin_lab/native/test_quota_sql.py -q

# The database write hold against a disposable MariaDB 11.8.3 (#776): -s keeps the USER_PRIVILEGES evidence.
.PHONY: test-virtualmin-database-hold-sql
test-virtualmin-database-hold-sql:
	@$(PYTHON_SHARED) -m pytest -c /dev/null --rootdir="$(PWD)" -p no:django tests/virtualmin_lab/native/test_database_hold_sql.py -q -s

# The same hold on a stock Virtualmin 8.3.0 lab node (needs make virtualmin-lab-build); prints its USER_PRIVILEGES.
.PHONY: test-virtualmin-database-hold-node
test-virtualmin-database-hold-node:
	@$(PYTHON_SHARED) -m pytest -c /dev/null --rootdir="$(PWD)" -p no:django tests/virtualmin_lab/native/test_database_hold_virtualmin.py -q -s

# A provider-owned Ubuntu kernel is required for enforcement/reboot proof. This
# private manifest is explicit so a typo cannot select a customer or fleet node.
NATIVE_VM_MANIFEST ?=
NATIVE_DNS_ZONE ?=
export NATIVE_VM_MANIFEST NATIVE_DNS_ZONE NATIVE_S3_MANIFEST NATIVE_MAIL_MANIFEST

# These are paths and scalar arguments, including literal dollar signs. Keep
# GNU Make from interpreting imported values as recursive Make expressions.
NATIVE_PEER_MANIFEST ?=
PRAHO_NATIVE_SMTP_MANIFEST ?=
NATIVE_UI_AUTHORITY ?=
NATIVE_SMTP_EMAIL_LOG_ID ?=
NATIVE_BOUNDARY_MINUTES ?= 75
NATIVE_ACCEPTANCE_LIFETIME_SECONDS ?= 10800
NATIVE_OVERAGE_MODE ?= hold
NATIVE_OVERAGE_RETRY_SECONDS ?= 900
override NATIVE_VM_MANIFEST := $(value NATIVE_VM_MANIFEST)
override NATIVE_PEER_MANIFEST := $(value NATIVE_PEER_MANIFEST)
override PRAHO_NATIVE_SMTP_MANIFEST := $(value PRAHO_NATIVE_SMTP_MANIFEST)
override NATIVE_UI_AUTHORITY := $(value NATIVE_UI_AUTHORITY)
override NATIVE_SMTP_EMAIL_LOG_ID := $(value NATIVE_SMTP_EMAIL_LOG_ID)
override NATIVE_BOUNDARY_MINUTES := $(value NATIVE_BOUNDARY_MINUTES)
override NATIVE_ACCEPTANCE_LIFETIME_SECONDS := $(value NATIVE_ACCEPTANCE_LIFETIME_SECONDS)
override NATIVE_OVERAGE_MODE := $(value NATIVE_OVERAGE_MODE)
override NATIVE_OVERAGE_RETRY_SECONDS := $(value NATIVE_OVERAGE_RETRY_SECONDS)
export NATIVE_PEER_MANIFEST PRAHO_NATIVE_SMTP_MANIFEST NATIVE_UI_AUTHORITY NATIVE_SMTP_EMAIL_LOG_ID
export NATIVE_BOUNDARY_MINUTES NATIVE_ACCEPTANCE_LIFETIME_SECONDS NATIVE_OVERAGE_MODE NATIVE_OVERAGE_RETRY_SECONDS

# The Platform runner changes cwd. Export the absolute manifest as data before
# entering it; shell expansion cannot execute metacharacters inside its value.
define NATIVE_WORKFLOW_ENV
case "$$NATIVE_VM_MANIFEST" in /*) ;; *) NATIVE_VM_MANIFEST="$$PWD/$$NATIVE_VM_MANIFEST" ;; esac; \
export NATIVE_VM_MANIFEST PRAHO_NATIVE_LAB=1;
endef

# Resolve optional paths before PYTHON_PLATFORM_MANAGE changes directory. No
# eval or unquoted argument expansion is used for manifest names or log IDs.
define NATIVE_ACCEPTANCE_ENV
$(NATIVE_WORKFLOW_ENV) \
case "$$NATIVE_PEER_MANIFEST" in ''|/*) ;; *) NATIVE_PEER_MANIFEST="$$PWD/$$NATIVE_PEER_MANIFEST" ;; esac; \
case "$$PRAHO_NATIVE_SMTP_MANIFEST" in ''|/*) ;; *) PRAHO_NATIVE_SMTP_MANIFEST="$$PWD/$$PRAHO_NATIVE_SMTP_MANIFEST" ;; esac; \
case "$$NATIVE_UI_AUTHORITY" in ''|/*) ;; *) NATIVE_UI_AUTHORITY="$$PWD/$$NATIVE_UI_AUTHORITY" ;; esac; \
export NATIVE_PEER_MANIFEST PRAHO_NATIVE_SMTP_MANIFEST NATIVE_UI_AUTHORITY;
endef

define NATIVE_ACCEPTANCE_RUN
$(NATIVE_ACCEPTANCE_ENV) \
$(if $(filter peer-destroy,$(1)),export PRAHO_NATIVE_CLEANUP_ONLY=1;,unset PRAHO_NATIVE_CLEANUP_ONLY;) \
set --; if [ -n "$$NATIVE_PEER_MANIFEST" ]; then set -- --peer-manifest "$$NATIVE_PEER_MANIFEST"; fi; \
$(PYTHON_PLATFORM_MANAGE) hosting_native_acceptance $(1) --manifest "$$NATIVE_VM_MANIFEST" "$$@" \
    --boundary-minutes "$$NATIVE_BOUNDARY_MINUTES" --settings=config.settings.native
endef

.PHONY: native-peer-manifest native-smtp-manifest native-ui-authority native-commercial-staff-setup native-commercial-setup native-peer-intent native-peer-create native-peer-export native-commercial-verify native-peer-destroy test-virtualmin-peer-quotas native-smtp-serve native-smtp-verify native-server-key-check native-overage-acceptance native-overage-run native-portal-serve native-virtualmin-schedules native-billing-schedules native-worker
native-peer-manifest:
	@test -n "$$NATIVE_PEER_MANIFEST" || { echo 'Set NATIVE_PEER_MANIFEST to the private approved child manifest path.' >&2; exit 2; }

native-smtp-manifest:
	@test -n "$$PRAHO_NATIVE_SMTP_MANIFEST" || { echo 'Set PRAHO_NATIVE_SMTP_MANIFEST to the private owned SMTP capture path.' >&2; exit 2; }

native-ui-authority:
	@test -n "$$NATIVE_UI_AUTHORITY" || { echo 'Set NATIVE_UI_AUTHORITY to the private two-service authority path.' >&2; exit 2; }

native-commercial-setup: native-vm-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,setup)

native-commercial-staff-setup: native-vm-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,staff-setup)

native-peer-intent: native-vm-manifest native-peer-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,peer-intent)

native-peer-create: native-vm-manifest native-peer-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,create-peer)

native-peer-export: native-vm-manifest native-peer-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,export-peer)

native-commercial-verify: native-vm-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,verify)

native-peer-destroy: native-vm-manifest native-peer-manifest
	@$(call NATIVE_ACCEPTANCE_RUN,peer-destroy)

test-virtualmin-peer-quotas: native-vm-manifest native-peer-manifest
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py verify --manifest "$$NATIVE_PEER_MANIFEST"

native-smtp-serve: native-vm-manifest native-smtp-manifest
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_SHARED) tests/virtualmin_lab/native/smtp_capture.py serve --manifest "$$NATIVE_VM_MANIFEST" \
	    --smtp-manifest "$$PRAHO_NATIVE_SMTP_MANIFEST" --lifetime-seconds "$$NATIVE_ACCEPTANCE_LIFETIME_SECONDS"

native-smtp-verify: native-vm-manifest native-smtp-manifest
	@test -n "$$NATIVE_SMTP_EMAIL_LOG_ID" || { echo 'Set NATIVE_SMTP_EMAIL_LOG_ID to one recorded native EmailLog UUID.' >&2; exit 2; }
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_SHARED) tests/virtualmin_lab/native/smtp_capture.py verify --manifest "$$NATIVE_VM_MANIFEST" \
	    --smtp-manifest "$$PRAHO_NATIVE_SMTP_MANIFEST" --email-log-id "$$NATIVE_SMTP_EMAIL_LOG_ID"

native-portal-serve: native-vm-manifest native-ui-authority
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_SHARED) tests/virtualmin_lab/native/portal_runner.py serve --manifest "$$NATIVE_VM_MANIFEST" \
	    --ui-authority "$$NATIVE_UI_AUTHORITY" --lifetime-seconds "$$NATIVE_ACCEPTANCE_LIFETIME_SECONDS"

# After a committed move onto a v4 node (#787): the File access fingerprint, the move's notice and its email, and
# the key the account's host presents on 2222 must all be one key. Read-only.
native-server-key-check: native-vm-manifest
	@test -n "$$NATIVE_SERVER_KEY_DOMAIN" || { echo 'Set NATIVE_SERVER_KEY_DOMAIN to the moved account domain.' >&2; exit 2; }
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_SHARED) tests/virtualmin_lab/native/server_key_notice_check.py check --manifest "$$NATIVE_VM_MANIFEST" \
	    --domain "$$NATIVE_SERVER_KEY_DOMAIN"

# Database-overage end-to-end acceptance (#776). Resumable: exit 75 means real time must pass, run it again.
native-overage-acceptance: native-vm-manifest native-smtp-manifest
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_SHARED) tests/virtualmin_lab/native/overage_acceptance.py advance --manifest "$$NATIVE_VM_MANIFEST" \
	    --smtp-manifest "$$PRAHO_NATIVE_SMTP_MANIFEST" --mode "$$NATIVE_OVERAGE_MODE"

# The same, repeated inside one recipe until it stops waiting: Make reports any non-zero exit as 2, so a loop
# around make can't tell waiting (75) from failure. Ends with the harness's own 0 or 1.
native-overage-run: native-vm-manifest native-smtp-manifest
	@case "$$NATIVE_OVERAGE_RETRY_SECONDS" in ''|*[!0-9]*) echo 'NATIVE_OVERAGE_RETRY_SECONDS must be whole seconds.' >&2; exit 2 ;; esac; \
	$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	while :; do \
	    $(PYTHON_SHARED) tests/virtualmin_lab/native/overage_acceptance.py advance --manifest "$$NATIVE_VM_MANIFEST" \
	        --smtp-manifest "$$PRAHO_NATIVE_SMTP_MANIFEST" --mode "$$NATIVE_OVERAGE_MODE"; \
	    status=$$?; \
	    [ "$$status" -eq 75 ] || exit "$$status"; \
	    sleep "$$NATIVE_OVERAGE_RETRY_SECONDS"; \
	done

native-virtualmin-schedules: native-vm-manifest
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_PLATFORM_MANAGE) setup_scheduled_tasks --virtualmin-only --settings=config.settings.native

native-billing-schedules: native-vm-manifest
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_PLATFORM_MANAGE) setup_scheduled_tasks --billing-only --settings=config.settings.native

native-worker: native-vm-manifest
	@$(NATIVE_ACCEPTANCE_ENV) unset PRAHO_NATIVE_CLEANUP_ONLY; \
	$(PYTHON_PLATFORM_MANAGE) qcluster --settings=config.settings.native

.PHONY: native-vm-manifest native-dns-zone native-vm-create native-vm-migrate native-vm-prepare native-vm-register native-vm-destroy native-vm-fresh-intent native-vm-fresh-deploy native-vm-fresh-destroy test-virtualmin-quotas test-virtualmin-native-workflow test-virtualmin-native-fresh-deployment
native-vm-manifest:
	@test -n "$$NATIVE_VM_MANIFEST" || { echo 'Set NATIVE_VM_MANIFEST to the private disposable VM manifest path.' >&2; exit 2; }

native-dns-zone:
	@test -n "$$NATIVE_DNS_ZONE" || { echo 'Set NATIVE_DNS_ZONE to the approved disposable DNS zone.' >&2; exit 2; }

native-vm-create: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py create --manifest "$$NATIVE_VM_MANIFEST"

native-vm-fresh-intent: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py fresh-intent --manifest "$$NATIVE_VM_MANIFEST"

native-vm-fresh-deploy: native-vm-manifest native-dns-zone
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) hosting_native_workflow fresh-deploy --manifest "$$NATIVE_VM_MANIFEST" --dns-zone "$$NATIVE_DNS_ZONE" --settings=config.settings.native

native-vm-fresh-destroy: native-vm-manifest
	@export PRAHO_NATIVE_CLEANUP_ONLY=1; $(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) hosting_native_workflow fresh-destroy --manifest "$$NATIVE_VM_MANIFEST" --settings=config.settings.native

native-vm-migrate: native-vm-manifest
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) migrate --settings=config.settings.native --noinput

native-vm-prepare: native-vm-manifest native-dns-zone
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) hosting_native_workflow prepare --manifest "$$NATIVE_VM_MANIFEST" --dns-zone "$$NATIVE_DNS_ZONE" --settings=config.settings.native

native-vm-register: native-vm-manifest
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) hosting_native_workflow register --manifest "$$NATIVE_VM_MANIFEST" --settings=config.settings.native

test-virtualmin-native-workflow: native-vm-manifest
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) hosting_native_workflow workflow --manifest "$$NATIVE_VM_MANIFEST" --settings=config.settings.native

test-virtualmin-native-fresh-deployment: native-vm-manifest
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_PLATFORM_MANAGE) hosting_native_workflow fresh-proof --manifest "$$NATIVE_VM_MANIFEST" --settings=config.settings.native

test-virtualmin-quotas: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py verify --manifest "$$NATIVE_VM_MANIFEST"

# #771 kernel tier (ADR-0078) on the owned, already hardened Ubuntu VM: sysctls, hidepid with logind and polkit,
# reboot persistence, the SUID inventory and the apt-timer collision. Never creates a VM.
.PHONY: test-virtualmin-kernel-tier
test-virtualmin-kernel-tier: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py kernel-tier --manifest "$$NATIVE_VM_MANIFEST"

# #787 customer SFTP tier (ADR-0073) on the owned VM, already hardened with a v4 profile: the UsePAM-no login matrix,
# no per-user systemd manager, drains, IPv6, reboot ordering and, with SFTP_TIER_PHASE=crowdsec on a
# v4+crowdsec-v1 node, the no-ban proof. Never creates a VM. It destroys the VM on any failure, and after success
# unless SFTP_TIER_KEEP=1; a poweroff timer and a local watchdog also fire at the manifest's expires_at.
.PHONY: test-virtualmin-sftp-tier
test-virtualmin-sftp-tier: native-vm-manifest
	@$(NATIVE_WORKFLOW_ENV) $(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py sftp-tier --manifest "$$NATIVE_VM_MANIFEST"

# #777 acceptance 3 (ADR-0077) on the owned, already hardened Ubuntu VM: a hand edit, a direct virtualmin_harden.yml run
# with the node's own values (PRAHO_NATIVE_ETC_HISTORY_VARS), its before and after commits and the drift explainer.
# Opt-in with PRAHO_NATIVE_ETC_HISTORY=1, because it edits /etc. Never creates a VM.
.PHONY: test-virtualmin-etc-history native-vm-etc-history-read
test-virtualmin-etc-history: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py etc-history --manifest "$$NATIVE_VM_MANIFEST"

# Read-only: every "praho: before ..." commit on the owned VM by subject and file names, never a diff.
native-vm-etc-history-read: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py etc-history-read --manifest "$$NATIVE_VM_MANIFEST"

native-vm-destroy: native-vm-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/provider_vm.py destroy --manifest "$$NATIVE_VM_MANIFEST"

NATIVE_S3_MANIFEST ?=
.PHONY: native-s3-manifest native-s3-create native-s3-verify native-s3-destroy
native-s3-manifest:
	@test -n "$$NATIVE_S3_MANIFEST" || { echo 'Set NATIVE_S3_MANIFEST to the private disposable storage manifest path.' >&2; exit 2; }

native-s3-create: native-vm-manifest native-s3-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/storage_fixture.py create --manifest "$$NATIVE_S3_MANIFEST" --vm-manifest "$$NATIVE_VM_MANIFEST"

native-s3-verify: native-s3-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/storage_fixture.py verify --manifest "$$NATIVE_S3_MANIFEST"

native-s3-destroy: native-s3-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/storage_fixture.py destroy --manifest "$$NATIVE_S3_MANIFEST"

NATIVE_MAIL_MANIFEST ?=
.PHONY: native-mail-manifest native-mail-create test-virtualmin-notifications native-mail-destroy
native-mail-manifest:
	@test -n "$$NATIVE_MAIL_MANIFEST" || { echo 'Set NATIVE_MAIL_MANIFEST to the private disposable mail fixture manifest path.' >&2; exit 2; }

native-mail-create: native-mail-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/mail_fixture.py create --manifest "$$NATIVE_MAIL_MANIFEST"

test-virtualmin-notifications: native-mail-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/mail_fixture.py verify --manifest "$$NATIVE_MAIL_MANIFEST"

native-mail-destroy: native-mail-manifest
	@$(PYTHON_SHARED) tests/virtualmin_lab/native/mail_fixture.py destroy --manifest "$$NATIVE_MAIL_MANIFEST"

test-virtualmin-workflows:
	@echo "🧪 [Virtualmin lab] Workflow suite: PRAHO's services, jobs and tasks against the real nodes (needs make virtualmin-lab-up)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@VENV_DIR=$(VENV_DIR) tests/virtualmin_lab/run_workflows.sh $(WORKFLOW_ARGS)

test-virtualmin-node-deploy: native-vm-manifest native-dns-zone
	@echo "🧪 [Virtualmin lab] Managed Ubuntu VM deployment and lifecycle acceptance (requires owned native manifest and approved DNS)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@VENV_DIR=$(VENV_DIR) tests/virtualmin_lab/run_node_deploy.sh

test-virtualmin-faults:
	@echo "🧪 [Virtualmin lab] Fault injection: Webmin stopped, network cut and calls timed out mid-operation (needs make virtualmin-lab-up)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@VENV_DIR=$(VENV_DIR) tests/virtualmin_lab/run_faults.sh $(FAULT_ARGS)

.PHONY: test-virtualmin-lab-containers
# Routine container evidence only. Native deployment/quota proof remains in the separate full gate below.
test-virtualmin-lab-containers:
	@echo "🧪 [Virtualmin lab] Container-only suites, faults, browser and maintenance Portal; no native qualification"
	@failed=""; \
	for leg in test-virtualmin-lab test-virtualmin-faults test-virtualmin-e2e test-virtualmin-maintenance-portal; do \
		$(MAKE) --no-print-directory $$leg || failed="$$failed $$leg"; \
	done; \
	if [ -n "$$failed" ]; then echo "🔥 [Virtualmin container lab] Failed legs:$$failed"; exit 1; fi; \
	echo "✅ [Virtualmin container lab] Every container leg passed; native acceptance remains separate"

# The nightly run: every leg runs even when an earlier one fails, and the failed legs are named at the end.
test-virtualmin-lab-full:
	@echo "🧪 [Virtualmin lab] Full run: lab suites, node deploy, fault injection, browser tests (needs make virtualmin-lab-up; takes a long while)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@failed=""; \
	for leg in test-virtualmin-lab test-virtualmin-node-deploy test-virtualmin-faults test-virtualmin-e2e; do \
		$(MAKE) --no-print-directory $$leg || failed="$$failed $$leg"; \
	done; \
	if [ -n "$$failed" ]; then echo "🔥 [Virtualmin lab] Failed legs:$$failed"; exit 1; fi; \
	echo "✅ [Virtualmin lab] Every leg passed"

# Replaces a running lab: the latest Virtualmin uses the same container names, ports and state as the pinned one.
# The image is always built fresh (--no-cache): a rerun must test what Virtualmin ships today, not the packages of the
# last build. The drift tag lives in this recipe's environment only; lab.sh never writes it to .state/lab.env, so a
# later ordinary `make virtualmin-lab-up` starts the pinned lab. The lab is left running for diagnostics; bring the
# pinned one back with `make virtualmin-lab-down virtualmin-lab-up`.
test-virtualmin-drift:
	@echo "🧪 [Virtualmin lab] Drift: the contract suite against the LATEST Virtualmin (builds the image unpinned and fresh; replaces a running lab)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@set -e; \
	export VIRTUALMIN_LAB_TAG=latest VIRTUALMIN_LAB_UNPINNED=1; \
	$(VIRTUALMIN_LAB_SH) down; \
	VIRTUALMIN_LAB_NO_CACHE=1 $(VIRTUALMIN_LAB_SH) build; \
	$(MAKE) --no-print-directory virtualmin-lab-up; \
	RECORD=none $(MAKE) --no-print-directory test-virtualmin-contract

.PHONY: test-virtualmin-maintenance-portal
test-virtualmin-maintenance-portal:
	@echo "🧪 [Maintenance lab] Real Platform/Portal HTTP, scoped worker and captured mail on owned fixture databases"
	@VENV_DIR=$(VENV_DIR) bash tests/virtualmin_lab/run_maintenance_portal.sh $(E2E_ARGS)

test-virtualmin-e2e:
	@echo "🧪 [Virtualmin lab] Browser smoke tests: staff pages against the lab, then the nodes (needs make virtualmin-lab-up; separate from make test-e2e)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@VENV_DIR=$(VENV_DIR) tests/virtualmin_lab/run_e2e.sh $(E2E_ARGS)

virtualmin-probe:
	@echo "🔬 [Virtualmin lab] Incremental-backup contract probe (needs make virtualmin-lab-up)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@cd services/platform && PYTHONPATH=$(PWD)/services/platform DJANGO_SETTINGS_MODULE=config.settings.lab \
		$(PWD)/$(VENV_DIR)/bin/python $(PWD)/scripts/virtualmin_incremental_probe.py \
		--output $(PWD)/docs/domain/virtualmin-incremental-contract.md

clean-cache:
	@echo "🧹 Cleaning build artifacts across services..."
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf htmlcov/
	rm -rf services/platform/htmlcov/
	rm -rf services/portal/htmlcov/
	rm -rf .coverage
	rm -rf .pytest_cache/
	rm -rf .mypy_cache/
	rm -rf .ruff_cache/
	rm -rf .cache/
	rm -rf .playwright-mcp/
	rm -rf .pre-commit-cache/
	rm -rf services/platform/.coverage
	rm -rf services/portal/.coverage
	rm -rf services/platform/.pytest_cache/
	rm -rf services/platform/.mypy_cache/
	rm -rf services/platform/.ruff_cache/
	rm -rf services/portal/.pytest_cache/
	rm -rf services/portal/.mypy_cache/
	rm -rf services/portal/.ruff_cache/
	rm -rf services/platform/staticfiles/
	rm -rf services/portal/staticfiles/
	rm -f services/platform/django_q.log

clean-dist:
	@echo "🧨 Removing local dependency environments..."
	find . -type d \( -name ".venv" -o -name ".venv-*" -o -name "node_modules" \) -prune -exec rm -rf {} +

clean-db-and-logs:
	@echo "🗃️ Removing local databases and logs..."
	find . -type f \( -name "*.sqlite3" -o -name "*.sqlite3-*" -o -name "*.db" \) -delete
	find . -type f \( -name "*.log" -o -name "*.log.*" -o -name "*.out" -o -name "*.err" \) -delete

clean-nuke:
	@echo "⚠️  clean-nuke removes caches, local databases, logs, virtualenvs, and node_modules."
	@echo "⚠️  It does NOT modify tracked files, .git, or .env files."
	@printf "Proceed with clean-nuke? [y/N] "; \
	read answer; \
	case "$$answer" in \
		y|Y) ;; \
		*) echo "Aborted."; exit 1 ;; \
	esac
	@$(MAKE) clean-cache
	@$(MAKE) clean-db-and-logs
	@$(MAKE) clean-dist

# ===============================================================================
# PRODUCTION DEPLOYMENT 🚀
# ===============================================================================

.PHONY: deploy-single-server deploy-platform deploy-portal deploy-stop deploy-status deploy-logs backup restore rollback rollback-db rollback-full health-check

# The standalone Compose deployments read .env.prod or .env.staging (never the development .env).
DEPLOY_ENV ?= prod
DEPLOY_TYPE ?= single-server

deploy-single-server:
	@echo "🚀 [Deploy] Single server deployment (all services)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/deploy.sh single-server --env $(DEPLOY_ENV) --build --migrate

deploy-platform:
	@echo "🚀 [Deploy] Platform service only..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/deploy.sh platform-only --env $(DEPLOY_ENV) --build

deploy-portal:
	@echo "🚀 [Deploy] Portal service only..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/deploy.sh portal-only --env $(DEPLOY_ENV) --build

deploy-container-service:
	@echo "🚀 [Deploy] Building for container service..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/deploy.sh container-service --env $(DEPLOY_ENV) --build

deploy-stop:
	@echo "🛑 [Deploy] Stopping the $(DEPLOY_TYPE) deployment ($(DEPLOY_ENV))..."
	@./deploy/scripts/deploy.sh $(DEPLOY_TYPE) --env $(DEPLOY_ENV) --stop

deploy-status:
	@echo "📊 [Deploy] Service status..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@docker ps --filter "name=praho" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

deploy-logs:
	@echo "📋 [Deploy] Service logs ($(DEPLOY_TYPE), $(DEPLOY_ENV))..."
	@./deploy/scripts/deploy.sh $(DEPLOY_TYPE) --env $(DEPLOY_ENV) --logs

# ===============================================================================
# DATABASE BACKUP & RESTORE 💾
# ===============================================================================

backup:
	@echo "💾 [Backup] Creating database backup..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/backup.sh

backup-list:
	@echo "📋 [Backup] Listing available backups..."
	@./deploy/scripts/backup.sh --list

restore:
	@echo "🔄 [Restore] Interactive Platform database and media restore..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/restore-platform.sh --env $(DEPLOY_ENV)

restore-latest:
	@echo "🔄 [Restore] Restoring latest backup..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/restore-platform.sh --latest --env $(DEPLOY_ENV)

# ===============================================================================
# ROLLBACK PROCEDURES ⏪
# ===============================================================================

rollback:
ifndef VERSION
	@echo "❌ VERSION is required. Usage: make rollback VERSION=v1.2.3"
	@exit 1
endif
	@echo "⏪ [Rollback] Rolling back to version $(VERSION)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/rollback.sh version $(VERSION) --env $(DEPLOY_ENV)

rollback-full:
ifndef VERSION
	@echo "VERSION and BACKUP are required: make rollback-full VERSION=v1.2.3 BACKUP=/path/backup.sql.gz"
	@exit 1
endif
ifndef BACKUP
	@echo "BACKUP is required; full rollback never guesses compatibility from the latest file"
	@exit 1
endif
	@./deploy/scripts/rollback.sh full "$(VERSION)" --backup "$(BACKUP)" --topology "$(DEPLOY_TYPE)" --env "$(DEPLOY_ENV)"

rollback-db:
	@echo "⏪ [Rollback] Restoring database from latest backup..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/rollback.sh database --env $(DEPLOY_ENV)

# ===============================================================================
# HEALTH & MONITORING 🏥
# ===============================================================================

health-check:
	@echo "🏥 [Health] Checking service health..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@./deploy/scripts/health-check.sh "$(DEPLOY_TYPE)" $(HEALTH_FLAGS)

# ===============================================================================
# INFRASTRUCTURE PROVISIONING (Terraform → Hetzner) ☁️
# ===============================================================================

.PHONY: infra-init infra-plan infra-dev infra-staging infra-prod infra-destroy-dev

.PHONY: infra-validate
infra-validate:
	@set -eu; \
	terraform fmt -check -recursive deploy/terraform; \
	terraform_validation_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/praho-terraform-validate.XXXXXX"); \
	trap 'rm -rf "$$terraform_validation_dir"' EXIT; \
	TF_DATA_DIR="$$terraform_validation_dir" terraform -chdir=deploy/terraform init -backend=false -lockfile=readonly -input=false; \
	TF_DATA_DIR="$$terraform_validation_dir" terraform -chdir=deploy/terraform validate

infra-init:
	@echo "☁️ [Infra] Initializing Terraform..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@terraform -chdir=deploy/terraform init

infra-plan:
	@echo "☁️ [Infra] Planning infrastructure for $(ENV)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ifndef ENV
	@echo "❌ ENV is required. Usage: make infra-plan ENV=dev"
	@exit 1
endif
	@terraform -chdir=deploy/terraform workspace select $(ENV) 2>/dev/null || terraform -chdir=deploy/terraform workspace new $(ENV)
	@terraform -chdir=deploy/terraform plan -var="environment=$(ENV)"

infra-dev:
	@echo "☁️ [Infra] Provisioning dev server on Hetzner..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@terraform -chdir=deploy/terraform workspace select dev 2>/dev/null || terraform -chdir=deploy/terraform workspace new dev
	@terraform -chdir=deploy/terraform apply -var="environment=dev"

infra-staging:
	@echo "☁️ [Infra] Provisioning staging servers on Hetzner..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@terraform -chdir=deploy/terraform workspace select staging 2>/dev/null || terraform -chdir=deploy/terraform workspace new staging
	@terraform -chdir=deploy/terraform apply -var="environment=staging"

infra-prod:
	@echo "☁️ [Infra] Provisioning production servers on Hetzner..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@terraform -chdir=deploy/terraform workspace select prod 2>/dev/null || terraform -chdir=deploy/terraform workspace new prod
	@terraform -chdir=deploy/terraform apply -var="environment=prod"

infra-destroy-dev:
	@echo "☁️ [Infra] Destroying dev infrastructure..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@terraform -chdir=deploy/terraform workspace select dev
	@terraform -chdir=deploy/terraform destroy -var="environment=dev"

# ===============================================================================
# ENVIRONMENT DEPLOYMENT (Ansible) 🚀
# ===============================================================================

.PHONY: deploy-dev-native deploy-staging deploy-prod promote-staging

# Promote a release candidate to staging: refuses a commit that is not on master or lacks the green
# `release-candidate` status, deploys it, then fast-forwards the staging branch to it.
# Usage: make promote-staging SHA=<sha> [DRY_RUN=1]
promote-staging:
	@test -n "$(SHA)" || (echo "❌ Usage: make promote-staging SHA=<master commit> [DRY_RUN=1]"; exit 2)
	@bash scripts/promote_staging.sh $(if $(DRY_RUN),--dry-run,) "$(SHA)"

deploy-dev-native:
	@echo "🚀 [Deploy] Deploying PRAHO to dev (native)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env dev

deploy-staging:
	@test -f .env.staging || (echo "❌ Missing .env.staging — run: cp .env.example.staging .env.staging"; exit 1)
	@echo "🚀 [Deploy] Deploying PRAHO to staging (native)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env staging --env-file $(PWD)/.env.staging $(if $(VERSION),--version $(VERSION),)

deploy-prod:
	@test -f .env.prod || (echo "❌ Missing .env.prod — run: cp .env.example.prod .env.prod"; exit 1)
	@echo "🚀 [Deploy] Deploying PRAHO to production (native)..."
	@echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env prod --env-file $(PWD)/.env.prod $(if $(VERSION),--version $(VERSION),)

# ===============================================================================
# ANSIBLE DEPLOYMENT 📜
# ===============================================================================

# The deploy targets own the recipe: they load .env.<env>, which the inventory needs for the host.
ansible-single-server:
	@case "$(ENV)" in staging|prod) ;; *) echo "❌ Usage: make ansible-single-server ENV=staging|prod (runs make deploy-staging / deploy-prod)"; exit 1 ;; esac
	@$(MAKE) --no-print-directory deploy-$(ENV)

ansible-backup:
	@case "$(ENV)" in staging|prod) ;; *) echo "❌ Usage: make ansible-backup ENV=staging|prod [FETCH=true]"; exit 1 ;; esac
	@test -f .env.$(ENV) || (echo "❌ Missing .env.$(ENV) — run: cp .env.example.$(ENV) .env.$(ENV)"; exit 1)
	@echo "📜 [Ansible] Remote backup ($(ENV))..."
	@$(PYTHON_SHARED) deploy/scripts/native_env.py run --env $(ENV) --env-file $(PWD)/.env.$(ENV) --backup $(if $(FETCH),--fetch $(FETCH),)
