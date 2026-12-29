# ===============================================================================
# PRAHO PLATFORM SERVICE - PRODUCTION DOCKERFILE
# ===============================================================================
# Multi-stage build: builder stage compiles dependencies, final stage is minimal.
# Full Django platform with database access, all business logic.

# ---------------------------------------------------------------------------
# Stage 1: Builder — install build tools + compile Python dependencies
# ---------------------------------------------------------------------------
FROM python:3.13-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.8.13 /uv /usr/local/bin/uv

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        libpq-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy workspace lockfile and pyproject files for dependency resolution
COPY pyproject.toml uv.lock ./
COPY services/platform/pyproject.toml ./services/platform/pyproject.toml

# Build the venv at the path it runs from. Console scripts such as gunicorn carry an absolute
# shebang to their venv's python, so a venv built elsewhere and copied cannot start them.
ENV UV_PROJECT_ENVIRONMENT=/app/.venv
RUN uv sync --group platform --group prod --frozen --no-dev

# Node provisioning runs inside Platform and qcluster, not on the deployment laptop. Galaxy first, else GitHub at the
# pinned release commits (git is installed above), and the installed versions checked either way. The installer finds
# both requirements files where they sit in the repository, and installs into Ansible's first collection path.
COPY scripts/install-ansible-collections.sh /build/scripts/
COPY services/platform/infrastructure/ansible/requirements.yml services/platform/infrastructure/ansible/requirements-github.yml /build/services/platform/infrastructure/ansible/
RUN ANSIBLE_COLLECTIONS_PATH=/opt/praho-ansible/collections /build/scripts/install-ansible-collections.sh /app/.venv/bin

# ---------------------------------------------------------------------------
# Development target for `make docker-dev` (--target dev). A build without a target ends at the
# runtime stage below, so production images contain none of this.
# ---------------------------------------------------------------------------
FROM builder AS dev-builder

# Outside /app: the dev stack mounts the source under /app, which would hide a venv there. The dev
# group adds the debug toolbar and colorlog that config.settings.dev imports; the service code
# comes from that mount, so the workspace package itself is not installed.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv
RUN uv sync --group platform --group prod --frozen --no-install-workspace

FROM python:3.13-slim AS dev

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/services/platform \
    PATH="/opt/venv/bin:$PATH" \
    DJANGO_SETTINGS_MODULE=config.settings.dev \
    SERVICE_NAME=platform \
    ANSIBLE_COLLECTIONS_PATH=/opt/praho-ansible/collections \
    ANSIBLE_HOME=/tmp/praho-ansible \
    ANSIBLE_LOCAL_TEMP=/tmp \
    PRAHO_SKIP_DOTENV=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        postgresql-client \
        libpq5 \
        curl \
        gettext \
        openssh-client \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY --from=dev-builder /opt/venv /opt/venv
COPY --from=builder /opt/praho-ansible/collections /opt/praho-ansible/collections
# The repository layout, as in the runtime image: REPO_ROOT is /app, so shared/ sits at /app/shared.
WORKDIR /app/services/platform
EXPOSE 8700
# No entrypoint: the dev stack runs migrations, then the autoreloading development server.
CMD ["python", "manage.py", "runserver", "0.0.0.0:8700"]

# ---------------------------------------------------------------------------
# Stage 2: Runtime — minimal image with only runtime dependencies
# ---------------------------------------------------------------------------
FROM python:3.13-slim

LABEL maintainer="PRAHO Platform Team"
LABEL service="platform"
LABEL description="PRAHO Platform Service - Admin and business logic"

# PLATFORM_LOG_DIR is empty: logs go to the console only (docker logs); see config/settings/log_files.py.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=config.settings.prod \
    PYTHONPATH=/app/services/platform \
    SERVICE_NAME=platform \
    PLATFORM_LOG_DIR="" \
    ANSIBLE_COLLECTIONS_PATH=/opt/praho-ansible/collections \
    ANSIBLE_HOME=/tmp/praho-ansible \
    ANSIBLE_LOCAL_TEMP=/tmp

# Runtime-only system packages (no build-essential, no git, no uv)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        postgresql-client \
        libpq5 \
        curl \
        netcat-traditional \
        gettext \
        openssh-client \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/services/platform

# Copy pre-built venv from builder stage
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /opt/praho-ansible/collections /opt/praho-ansible/collections

# Activate venv — bare `python` resolves to .venv/bin/python
ENV PATH="/app/.venv/bin:$PATH"

# Copy platform service code (includes assets/ and static/)
COPY services/platform/ /app/services/platform/
COPY shared/ /app/shared/
# Every role the node playbooks use (roles_path is the shared deploy/ansible/roles); the runtime test lists them.
COPY deploy/ansible/roles/apt-pause/ /app/deploy/ansible/roles/apt-pause/
COPY deploy/ansible/roles/etckeeper/ /app/deploy/ansible/roles/etckeeper/
COPY deploy/ansible/roles/ssh-hardening/ /app/deploy/ansible/roles/ssh-hardening/
COPY deploy/ansible/roles/virtualmin-web-only/ /app/deploy/ansible/roles/virtualmin-web-only/

# Copy entrypoint script
COPY deploy/platform/entrypoint.sh /app/deploy/platform/entrypoint.sh

# Preserve legacy volume destinations while settings keep their service-relative paths
RUN mkdir -p /app/services/platform/staticfiles \
    && mkdir -p /app/services/platform/media \
    && mkdir -p /app/services/platform/logs \
    && mkdir -p /var/log/praho \
    && mv /app/services/platform/staticfiles /app/staticfiles \
    && ln -s /app/staticfiles /app/services/platform/staticfiles \
    && mv /app/services/platform/media /app/media \
    && ln -s /app/media /app/services/platform/media \
    && mv /app/services/platform/logs /app/logs \
    && ln -s /app/logs /app/services/platform/logs

# Create non-root user
RUN addgroup --system django \
    && adduser --system --group django

# Set proper permissions
RUN chmod +x /app/deploy/platform/entrypoint.sh \
    && chown -R django:django /app \
    && chown -R django:django /var/log/praho
USER django

# start-period covers a first boot, which runs every migration before Gunicorn listens.
HEALTHCHECK --interval=30s --timeout=30s --start-period=600s --retries=3 \
    CMD curl -f http://localhost:8700/api/users/health/ || exit 1

EXPOSE 8700

# Entrypoint runs migrations, collectstatic, and setup_initial_data before Gunicorn
ENTRYPOINT ["/app/deploy/platform/entrypoint.sh"]
