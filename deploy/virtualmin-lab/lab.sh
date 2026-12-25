#!/usr/bin/env bash
# Virtualmin lab driver: two Virtualmin nodes + MinIO (SSE-S3) under Docker.
#
#   lab.sh build              build praho-virtualmin-lab:<version> and praho-debian-node:12
#   lab.sh up                 start the lab and wait until every node is healthy
#   lab.sh ensure-image       validate/build the current base image without changing running containers
#   lab.sh down               stop the lab and remove its containers, data and its Platform database
#   lab.sh apply-credentials  re-apply .state/<node>/inject on running nodes
#   lab.sh status             show container health
#   lab.sh healthy            exit 0 only when both nodes and MinIO are up and healthy (no output on success path beyond one line)
#   lab.sh node-up            start the bare Debian node and wait for sshd
#   lab.sh node-down          remove the bare Debian node and its data (a rebuild starts from the image)
#   lab.sh build-node         build praho-debian-node:12 only
#
# VIRTUALMIN_LAB_UNPINNED=1 builds the Virtualmin image from the repository's latest packages instead of the
# pinned versions (the nightly drift check, make test-virtualmin-drift). Use it with VIRTUALMIN_LAB_TAG=latest so
# the pinned image keeps its own tag. The Dockerfile resolves webmin-virtual-server itself to the highest GPL
# build, because the repository also carries a higher, licensed -pro one.
# VIRTUALMIN_LAB_NO_CACHE=1 builds the Virtualmin image with --no-cache, so a rerun cannot reuse the packages of the
# previous build (the drift check sets it).
# VIRTUALMIN_LAB_TAG is read from the environment of one run and is never written to .state/lab.env: that file
# always records the pinned tag, which is what every later ordinary run starts.
#
# Works with macOS bash 3.2. Image pulls that hang on a credential helper can
# use an anonymous config: LAB_DOCKER_CONFIG=/path/with/empty/config.json.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${LAB_DIR}/.state"
ENV_FILE="${STATE_DIR}/lab.env"
PINNED_TAG="8.3.0"
VIRTUALMIN_TAG="${VIRTUALMIN_LAB_TAG:-${PINNED_TAG}}"
WAIT_SECONDS="${LAB_WAIT_SECONDS:-900}"
NODES="vmlab-a vmlab-b"
# Production nodes get this file from virtualmin_harden.yml; the lab nodes get the same one, so a web root (and an
# account name's sub-server link) is served exactly as on a production node.
WEB_ROOT_GUARD="${LAB_DIR}/../../services/platform/infrastructure/ansible/playbooks/files/praho-home-symlinks.conf"
# The lab's own Platform database (config.settings.lab) and the e2e copy of it. They describe these containers only:
# a server registered against a removed container would outlive it and fail the next lab's health checks.
PLATFORM_DIR="${LAB_DIR}/../../services/platform"
LAB_DATABASES="db-virtualmin-lab.sqlite3 db-virtualmin-lab-e2e.sqlite3"

if [ -n "${LAB_DOCKER_CONFIG:-}" ]; then
  export DOCKER_CONFIG="${LAB_DOCKER_CONFIG}"
fi

die() { echo "🔥 [Lab] $*" >&2; exit 1; }
info() { echo "✅ [Lab] $*"; }

compose() {
  docker compose --project-directory "${LAB_DIR}" -f "${LAB_DIR}/compose.yml" \
    --env-file "${ENV_FILE}" "$@"
}

ensure_state() {
  mkdir -p "${STATE_DIR}/vm-a/inject" "${STATE_DIR}/vm-b/inject" "${STATE_DIR}/node-c/inject"
  chmod 700 "${STATE_DIR}"
  if [ ! -s "${ENV_FILE}" ]; then
    local tmp
    tmp="$(mktemp "${STATE_DIR}/lab.env.XXXXXX")"
    {
      echo "VIRTUALMIN_LAB_TAG=${PINNED_TAG}"
      echo "MINIO_ROOT_USER=lab$(openssl rand -hex 6)"
      echo "MINIO_ROOT_PASSWORD=$(openssl rand -hex 24)"
      echo "MINIO_KMS_SECRET_KEY=lab-key:$(openssl rand -base64 32)"
      echo "LAB_BUCKET=praho-backups"
    } > "${tmp}"
    chmod 600 "${tmp}"
    mv -f "${tmp}" "${ENV_FILE}"
    info "generated ${ENV_FILE}"
  fi
  # Keys for config.settings.lab (the platform side of the lab).
  if [ ! -s "${STATE_DIR}/django.env" ]; then
    local tmp
    tmp="$(mktemp "${STATE_DIR}/django.env.XXXXXX")"
    {
      echo "DJANGO_SECRET_KEY=lab-$(openssl rand -hex 32)"
      echo "DJANGO_ENCRYPTION_KEY=$(openssl rand -base64 32 | tr '+/' '-_')"
      echo "CREDENTIAL_VAULT_MASTER_KEY=$(openssl rand -base64 32 | tr '+/' '-_')"
    } > "${tmp}"
    chmod 600 "${tmp}"
    mv -f "${tmp}" "${STATE_DIR}/django.env"
    info "generated ${STATE_DIR}/django.env"
  fi
}

wait_healthy() {
  local deadline name state
  deadline=$(( $(date +%s) + WAIT_SECONDS ))
  for name in "$@"; do
    while :; do
      state="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${name}" 2>/dev/null || echo missing)"
      case "${state}" in
        healthy) info "${name} healthy"; break ;;
        missing|exited|dead|unhealthy) die "${name} is ${state}; see: docker logs ${name}" ;;
      esac
      [ "$(date +%s)" -lt "${deadline}" ] || die "${name} not healthy after ${WAIT_SECONDS}s (state: ${state})"
      sleep 5
    done
  done
}

cmd_build() {
  local revision
  local -a unpinned=() fresh=()
  revision="$(git -C "${LAB_DIR}" rev-parse HEAD 2>/dev/null || echo unknown)"
  if [ "${VIRTUALMIN_LAB_UNPINNED:-0}" = "1" ]; then
    [ "${VIRTUALMIN_TAG}" != "${PINNED_TAG}" ] || die "an unpinned build needs its own tag: set VIRTUALMIN_LAB_TAG=latest"
    # The repository carries a GPL and a Pro build of webmin-virtual-server under one name, and the Pro one is the
    # highest version but answers 401 without a licence: with an empty version the Dockerfile resolves the highest
    # -gpl version itself, before apt runs.
    unpinned=(--build-arg WEBMIN_VERSION= --build-arg VIRTUAL_SERVER_VERSION= --build-arg VIRTUALMIN_CORE_VERSION=
      --build-arg VIRTUALMIN_CONFIG_VERSION= --build-arg VIRTUALMIN_STACK_VERSION=)
  fi
  if [ "${VIRTUALMIN_LAB_NO_CACHE:-0}" = "1" ]; then
    fresh=(--no-cache)
  fi
  # bash 3.2 treats an empty array as unset under set -u, hence the ${arr[@]+...} form.
  docker build ${fresh[@]+"${fresh[@]}"} --build-arg "VCS_REF=${revision}" ${unpinned[@]+"${unpinned[@]}"} \
    -f "${LAB_DIR}/virtualmin/Dockerfile" -t "praho-virtualmin-lab:${VIRTUALMIN_TAG}" "${LAB_DIR}"
  docker build --build-arg "VCS_REF=${revision}" -f "${LAB_DIR}/debian-node/Dockerfile" \
    -t praho-debian-node:12 "${LAB_DIR}"
  info "built praho-virtualmin-lab:${VIRTUALMIN_TAG} and praho-debian-node:12"
}

cached_image_matches_inputs() {
  local revision untracked
  local -a inputs=(virtualmin/Dockerfile virtualmin/Dockerfile.dockerignore virtualmin/rootfs common/rootfs .dockerignore)
  revision="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' \
    "praho-virtualmin-lab:${VIRTUALMIN_TAG}" 2>/dev/null)" || return 1
  # A label must identify a locally available immutable commit. Unknown labels,
  # shallow history and unreadable inputs rebuild rather than accepting an old
  # credential writer, SSH listener or first-boot service under the same tag.
  [[ "${revision}" =~ ^[0-9a-fA-F]{7,64}$ ]] || return 1
  git -C "${LAB_DIR}" rev-parse --verify "${revision}^{commit}" >/dev/null 2>&1 || return 1
  git -C "${LAB_DIR}" diff --quiet "${revision}" -- "${inputs[@]}" || return 1
  # Docker COPY also includes Git-ignored, untracked files unless Docker's own
  # ignore rules exclude them. Treat any such new input conservatively.
  untracked="$(git -C "${LAB_DIR}" ls-files --others -- "${inputs[@]}")" || return 1
  [ -z "${untracked}" ]
}

cmd_ensure_image() {
  if cached_image_matches_inputs; then
    info "cached lab image matches the current image source inputs"
  else
    info "lab image input identity is changed or unknown; rebuilding"
    cmd_build
  fi
}

install_web_root_guard() {
  local name conf=/etc/apache2/conf-available/praho-home-symlinks.conf
  [ -s "${WEB_ROOT_GUARD}" ] || die "missing ${WEB_ROOT_GUARD}"
  for name in "$@"; do
    docker cp "${WEB_ROOT_GUARD}" "${name}:${conf}"
    docker exec "${name}" sh -c "chown root:root ${conf} && chmod 0644 ${conf} && a2enconf -q praho-home-symlinks \
      && apache2ctl -t && systemctl reload apache2"
  done
  info "web root link guard installed on ${*}"
}

cmd_up() {
  ensure_state
  cmd_ensure_image
  compose up -d vm-a vm-b minio
  local attempt=0
  until compose --profile setup run --rm --no-deps minio-bucket >/dev/null 2>&1; do
    attempt=$(( attempt + 1 ))
    [ "${attempt}" -lt 30 ] || die "bucket creation failed; see: docker logs vmlab-minio"
    sleep 2
  done
  info "bucket ready"
  # Word splitting is intended: NODES is a space-separated list.
  # shellcheck disable=SC2086
  wait_healthy ${NODES}
  # shellcheck disable=SC2086
  install_web_root_guard ${NODES}
  info "lab up: vm-a https://127.0.0.1:${LAB_A_WEBMIN_PORT:-10101} ssh :${LAB_A_SSH_PORT:-2522}," \
    "vm-b https://127.0.0.1:${LAB_B_WEBMIN_PORT:-10102} ssh :${LAB_B_SSH_PORT:-2622}," \
    "MinIO http://127.0.0.1:${LAB_MINIO_PORT:-19000}"
}

reset_lab_database() {
  local name suffix
  for name in ${LAB_DATABASES}; do
    for suffix in "" -journal -wal -shm; do
      rm -f -- "${PLATFORM_DIR}/${name}${suffix}"
    done
  done
}

cmd_down() {
  if [ -s "${ENV_FILE}" ]; then
    compose --profile debian-node --profile component-source down --volumes --remove-orphans
  else
    info "no lab state; nothing to stop"
  fi
  # Removed even when no container was left: the next lab registers its nodes into a fresh database.
  reset_lab_database
  info "lab down; lab database removed"
}

cmd_apply_credentials() {
  local name
  for name in ${NODES}; do
    docker exec "${name}" /usr/local/sbin/lab-node-credentials
  done
}

cmd_healthy() {
  local name state
  for name in ${NODES} vmlab-minio; do
    state="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${name}" 2>/dev/null || echo missing)"
    case "${state}" in
      healthy|running) ;;
      *) echo "${name} is ${state}"; return 1 ;;
    esac
  done
  info "lab is up"
}

cmd_status() {
  ensure_state
  compose --profile debian-node ps
}

cmd_node_up() {
  ensure_state
  compose --profile debian-node up -d debian-node
  wait_healthy vmlab-debian-node
}

cmd_build_node() {
  local revision
  revision="$(git -C "${LAB_DIR}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  docker build --build-arg "VCS_REF=${revision}" -f "${LAB_DIR}/debian-node/Dockerfile" \
    -t praho-debian-node:12 "${LAB_DIR}"
  info "built praho-debian-node:12"
}

cmd_node_down() {
  ensure_state
  compose --profile debian-node rm -sfv debian-node
  info "node-c removed"
}

case "${1:-}" in
  ensure-image) cmd_ensure_image ;;
  build-node) cmd_build_node ;;
  node-down) cmd_node_down ;;
  build) cmd_build ;;
  up) cmd_up ;;
  down) cmd_down ;;
  apply-credentials) cmd_apply_credentials ;;
  status) cmd_status ;;
  healthy) cmd_healthy ;;
  node-up) cmd_node_up ;;
  *) sed -n '2,13p' "${BASH_SOURCE[0]}" >&2; exit 2 ;;
esac
