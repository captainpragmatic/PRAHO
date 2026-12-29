"""
Ansible Service

Wrapper for executing Ansible playbooks for node configuration.
Handles inventory generation, playbook execution, and log capture.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from django.conf import settings

from apps.common.ssh import PUBLIC_KEY_FIELDS, parse_ssh_host_keys
from apps.common.types import Err, Ok, Result, Retriability
from apps.infrastructure.imported_backup_transport import ImportedIdentity, transport_allows
from apps.infrastructure.imported_backup_transport import (
    imported_identity as imported_identity,  # noqa: PLC0414 -- explicit export for the lab's production transport seam
)
from apps.infrastructure.ssh_key_manager import get_ssh_key_manager
from apps.infrastructure.ssh_transport import (
    TARGET_SSH_PORT,
    persist_verified_ssh_port,
    recover_connection_port,
    trusted_node_known_hosts,
    verify_idle_ssh,
)
from apps.settings.services import SettingsService

if TYPE_CHECKING:
    from apps.infrastructure.models import NodeDeployment
    from apps.provisioning.virtualmin_models import VirtualminServer

logger = logging.getLogger(__name__)

# One id per top-level playbook run, shared by the firewall and SSH runs it starts first. It labels the node's
# etckeeper commits and journal and the Platform log line, so a node commit can be matched to its run (#777,
# ADR-0077). The transport sets it last: no caller or vars builder chooses it.
_PLAYBOOK_RUN_ID: ContextVar[str | None] = ContextVar("praho_playbook_run_id", default=None)
# Facts the node playbooks set themselves (their etckeeper id chooser). Passed as extra-vars they would outrank that
# set_fact, so the transport drops them, as it sets praho_run_id, after every merge.
_PLAYBOOK_OWNED_VARS = ("praho_etckeeper_run_id", "praho_etckeeper_run_generated")


def _own_run_vars(vars_dict: dict[str, Any], run_id: str) -> None:
    for name in _PLAYBOOK_OWNED_VARS:
        vars_dict.pop(name, None)
    vars_dict["praho_run_id"] = run_id


# Path to ansible files
ANSIBLE_BASE_PATH = Path(__file__).parent.parent.parent / "infrastructure" / "ansible"
PLAYBOOKS_PATH = ANSIBLE_BASE_PATH / "playbooks"
_SYSTEM_ANSIBLE_PATHS = ("/usr/local/bin/ansible-playbook", "/usr/bin/ansible-playbook")


_TERMINAL_FAILURE = re.compile(r"fatal: \[.*\]: (FAILED|UNREACHABLE)! =>|failed: \[.*\] \(item=.*\) =>")


def _terminal_index(lines: list[str]) -> int | None:
    """Index of the first real failure in unstripped output lines.

    A failure Ansible followed with ...ignoring (an ignore_errors task or loop item) did not stop the
    play, so it is skipped, whether it came before the real failure or in a cleanup after it."""

    def ignored(index: int) -> bool:
        # ignore_errors covers the whole task: ...ignoring follows its last result, loop items included.
        for line in lines[index + 1 :]:
            if line.startswith((" ", "\t")):
                continue  # inside a result: its text is payload, never a callback marker
            text = line.strip()
            if text.startswith(("TASK [", "PLAY [", "PLAY RECAP", "RUNNING HANDLER [")):
                return False
            if text == "...ignoring":
                return True
        return False

    return next(
        (index for index in range(len(lines)) if _TERMINAL_FAILURE.match(lines[index].strip()) and not ignored(index)),
        None,
    )


def _error_index(lines: list[str]) -> int | None:
    """Index of the [ERROR] that explains the failure, in unstripped output lines.

    ansible-core 2.20 also prints [ERROR] for a task whose last attempt exited non-zero while
    failed_when or until kept its result ok, so with a failed task in the output only an [ERROR]
    inside that task's own section counts. Without one, the first [ERROR] (a controller error)."""
    stripped = [line.strip() for line in lines]
    fatal = _terminal_index(lines)
    if fatal is None:
        return next((index for index, line in enumerate(stripped) if line.startswith("[ERROR]:")), None)
    task = next((index for index in range(fatal, -1, -1) if stripped[index].startswith("TASK [")), -1)
    return next((index for index in range(task + 1, fatal) if stripped[index].startswith("[ERROR]:")), None)


def _first_failure_line(stdout: str, stderr: str) -> str:
    """Keep the first actionable controller error or task failure, bounded for display."""
    stdout_lines = stdout.splitlines()
    for lines in (stdout_lines, stderr.splitlines()):
        error = _error_index(lines)
        if error is not None:
            return lines[error].strip()[:300]

    index = _terminal_index(stdout_lines)
    if index is not None:
        fatal_line = stdout_lines[index].strip()
        fatal = _TERMINAL_FAILURE.match(fatal_line)
        if fatal is not None and fatal_line[fatal.end() :].strip():
            return fatal_line[:300]
        for following in stdout_lines[index + 1 :]:
            if following and not following.startswith((" ", "\t")):
                break
            msg_line = following.strip()
            if msg_line.startswith("msg:"):
                return f"{fatal_line} {msg_line}"[:300]
        return fatal_line[:300]

    return next((line.strip()[:300] for line in stderr.splitlines() if line.strip()), "")


def _error_origin(text: str) -> str:
    """The Origin line of the explaining [ERROR] in one stream; a warning's Origin above it is not the error's."""
    lines = text.splitlines()
    error = _error_index(lines)
    if error is None:
        return ""
    return next((line.strip() for line in lines[error + 1 :] if line.strip().startswith("Origin:")), "")


def _bounded_field(text: str, budget: int = 240) -> str:
    """Keep a field's start and, where it is long, its end: the final error usually follows warnings or a traceback."""
    if len(text) <= budget:
        return text
    head = budget // 4
    return f"{text[:head]} … {text[-(budget - head - 3) :]}"


def failure_detail(stdout: str, stderr: str) -> str:
    """Why a playbook failed: its first error or fatal task, else the start of stderr.

    Ansible prints the failing task to stdout; stderr often carries only deprecation warnings. Since
    ansible-core 2.19 the first error is generic ("Module failed: non-zero return code"), so the task's
    Origin line and its fatal result (which holds the command's stderr) are kept with it. A controller error,
    such as a missing role or a syntax error, prints its [ERROR] and Origin on stderr instead."""
    first = _first_failure_line(stdout, stderr) or stderr.strip()[:500]
    origin = _error_origin(stdout) or _error_origin(stderr)
    raw = stdout.splitlines()
    at = _terminal_index(raw)
    fatal = ""
    if at is not None:
        # The YAML callback writes the result on the following indented lines. Keep the fields that say why
        # (msg, rc, stderr, stdout), each within its own budget, so a long one cannot crowd out the others;
        # drop the echoed cmd.
        fields: dict[str, list[str]] = {}
        key_indent: int | None = None
        current = ""
        for line in raw[at + 1 :]:
            if line and not line.startswith((" ", "\t")):
                break
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            key_indent = indent if key_indent is None else key_indent
            if indent == key_indent:
                key = line.strip().split(":", 1)[0]
                current = key if key in {"msg", "rc", "stderr", "stdout"} else ""
            if current:
                fields.setdefault(current, []).append(line.strip())
        # An inline (JSON) result is all on the fatal line; a YAML one puts its fields on the lines below.
        header = raw[at].strip()[:60] if fields else _bounded_field(raw[at].strip(), 1000)
        fatal = " ".join([header] + [_bounded_field(" ".join(lines)) for lines in fields.values()])
    # Budgets that fit the 1500 total together, so no later cut removes a field's preserved end:
    # first 300 + origin 150 + fatal (60 + four fields of 240) + separators. A later part is dropped only when the
    # emitted first part already holds all of it.
    first = first[:300]
    parts = [first] + [part for part in (origin[:150], fatal) if part and part not in first]
    return " | ".join(part for part in parts if part)[:1500]


# A YAML key line: quoted (spaces allowed) or not, as a list item or not, with any value after the colon.
_YAML_KEY_LINE = re.compile(
    r"""^(\s*)((?:-\s+)?)(?:"([^"\n]{1,128})"|'([^'\n]{1,128})'|([A-Za-z_][\w.\-]*))\s*:(?:\s|$)"""
)


def _redact_yaml_blocks(text: str) -> str:
    """Replace the whole value of a sensitive YAML key, however it continues on the lines below.

    Conservative on purpose: the key's line keeps only the key, and every following line indented past the key's
    column goes (a block scalar, a list, a mapping or a wrapped plain value), as does an indentless "- " list.
    """
    from apps.common.logging import REDACTION_TEXT, _is_sensitive_key  # noqa: PLC0415 -- shared key policy

    kept: list[str] = []
    column: int | None = None
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip())
        if column is not None:
            if not line.strip() or indent > column or (indent == column and line.lstrip().startswith("- ")):
                continue
            column = None
        match = _YAML_KEY_LINE.match(line)
        key = match and (match[3] or match[4] or match[5])
        if match and key and _is_sensitive_key(key):
            kept.append(f"{match[1]}{match[2]}{key}: {REDACTION_TEXT}")
            column = len(match[1]) + len(match[2])
            continue
        kept.append(line)
    return "\n".join(kept)


def redacted_failure_detail(stdout: str, stderr: str) -> str:
    """failure_detail() of output already redacted whole, on one line.

    Redacting after shortening could cut a key off while its value's end survives. A key right after an escaped
    "\\n" reads as "n<key>" to the redactor, so a space keeps each such key a word of its own.
    """
    from apps.common.logging import redact_sensitive_text  # noqa: PLC0415 -- shared log redaction

    def redacted(text: str) -> str:
        return redact_sensitive_text(_redact_yaml_blocks(text.replace("\\n", "\\n ").replace("\\t", "\\t ")))

    return " ".join(failure_detail(redacted(stdout), redacted(stderr)).split())


def component_failure_receipt(stdout: str) -> str:
    """The allowlisted receipt a failed component action returns past no_log, as one line, or ""."""
    encoded = re.findall(r"PRAHO_COMPONENT_FAILURE=([A-Za-z0-9+/=]{1,4096})", stdout)
    try:
        failure = json.loads(base64.b64decode(encoded[0], validate=True))["failure"] if len(encoded) == 1 else None
    except (ValueError, KeyError, TypeError):
        return ""
    if not isinstance(failure, dict) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", str(failure.get("type"))):
        return ""
    text = str(failure["type"])
    if isinstance(failure.get("reason"), str) and re.fullmatch(r"[A-Za-z0-9 _.,;()'/-]{1,200}", failure["reason"]):
        text += ": " + failure["reason"]
    if isinstance(failure.get("step"), str) and failure["step"].isidentifier():
        text += f" (step {failure['step']})"
    changed = failure.get("changed")
    if isinstance(changed, list) and all(isinstance(name, str) and name.isidentifier() for name in changed[:32]):
        text += " (changed " + ", ".join(changed[:32]) + ")"
    return text


def node_admin_allowed_cidrs() -> list[str]:
    """The node admin allowlist as explicit networks, for Webmin and UFW (ADR-0060).

    Every entry gets a prefix: Webmin reads a bare "203.0.113.0" as the whole
    203.0.113.x range, and compares IPv6 only in lower case. An entry that does
    not parse, or a catch-all /0, is dropped and logged, never widened; an empty
    list reaches the playbooks as empty and they refuse to run.
    """
    raw = SettingsService.get_setting("infrastructure.node_admin_allowed_cidrs", []) or []
    networks: list[str] = []
    for item in raw if isinstance(raw, list) else []:
        try:
            network = ipaddress.ip_network(str(item).strip(), strict=True)
        except ValueError:
            logger.error("🔥 [Ansible] Ignoring invalid node admin allowlist entry %r", item)
            continue
        if network.prefixlen == 0:
            logger.error("🔥 [Ansible] Ignoring catch-all node admin allowlist entry %r", item)
            continue
        if network.with_prefixlen not in networks:
            networks.append(network.with_prefixlen)
    return networks


def platform_source_addresses() -> list[str]:
    """Discover global source addresses selected by each family's routing table."""
    addresses: list[str] = []
    for family, destination in (
        (socket.AF_INET, "1.1.1.1"),
        (socket.AF_INET6, "2606:4700:4700::1111"),
    ):
        try:
            with contextlib.closing(socket.socket(family, socket.SOCK_DGRAM)) as connection:
                connection.connect((destination, 53))
                address = ipaddress.ip_address(connection.getsockname()[0])
                if address.is_global:
                    addresses.append(str(address))
        except OSError:
            continue
    return addresses


def uncovered_platform_egress() -> list[str]:
    """Platform's own source addresses that the node admin allowlist does not cover.

    A warning heuristic, never a gate: behind NAT or in a container the kernel reports a
    private address, which is skipped, so an empty result does not prove coverage.
    """
    if getattr(settings, "NODE_ADMIN_EGRESS_CHECK", True) is False:
        return []
    networks = [ipaddress.ip_network(entry) for entry in node_admin_allowed_cidrs()]
    return [
        address
        for address in platform_source_addresses()
        if not any(ipaddress.ip_address(address) in network for network in networks)
    ]


def find_ansible_playbook() -> str | None:
    """The ansible-playbook to run, or None.

    The one installed next to this interpreter comes first: it is the pinned ansible-core from the
    project's lock, and a systemd unit that starts the venv's python by absolute path leaves the venv
    off PATH. PATH and the usual system locations are the fallbacks.
    """
    pinned = Path(sys.executable).parent / "ansible-playbook"
    if pinned.is_file() and os.access(pinned, os.X_OK):
        return str(pinned)
    found = shutil.which("ansible-playbook")
    if found:
        return found
    return next((path for path in _SYSTEM_ANSIBLE_PATHS if os.path.exists(path)), None)


@dataclass
class AnsibleResult:
    """Result of an Ansible operation"""

    success: bool
    playbook: str
    stdout: str
    stderr: str
    return_code: int
    stats: dict[str, Any] = field(default_factory=dict)


class AnsibleService:
    """
    📜 Ansible Service

    Manages Ansible operations for node configuration:
    - Generates dynamic inventory for deployments
    - Runs playbooks (common_base, virtualmin, harden, backup)
    - Captures output and stats
    - Handles SSH key management
    """

    # Panel-aware playbook execution order
    PANEL_PLAYBOOKS: ClassVar[dict[str, list[str]]] = {
        "virtualmin": [
            "common_base.yml",
            "virtualmin.yml",
            "virtualmin_harden.yml",
            "virtualmin_backup.yml",
        ],
        "blesta": [
            "common_base.yml",
            "blesta.yml",
            "blesta_harden.yml",
            "blesta_backup.yml",
        ],
    }

    # Default playbook order (backwards compatibility)
    PLAYBOOK_ORDER = PANEL_PLAYBOOKS["virtualmin"]
    ALLOWED_PLAYBOOKS: ClassVar[frozenset[str]] = frozenset(
        {
            "ssh-hardening.yml",
            "common_base.yml",
            "virtualmin.yml",
            "virtualmin_harden.yml",
            "virtualmin_backup.yml",
            "virtualmin_usage.yml",
            "virtualmin_usage_read.yml",
            "virtualmin_security_read.yml",
            "virtualmin_hosting_read.yml",
            "virtualmin_hosting_policy.yml",
            "virtualmin_hosting_prepare.yml",
            "virtualmin_quota.yml",
            "virtualmin_tenant_verify.yml",
            "virtualmin_tenant_check.yml",
            "virtualmin_database_hold.yml",
            "virtualmin_component.yml",
            "virtualmin_component_bridge.yml",
            "virtualmin_security_enroll.yml",
            "virtualmin_firewall.yml",
            "blesta.yml",
            "virtualmin_migrate_fetch.yml",
            "virtualmin_migrate_push.yml",
            "virtualmin_backup_fetch.yml",
            "virtualmin_backup_push.yml",
            "virtualmin_chain_backup.yml",
            "virtualmin_pair_restore.yml",
            "virtualmin_recovery.yml",
            "virtualmin_write_barrier.yml",
            "virtualmin_bridge.yml",
            "virtualmin_remote_cleanup.yml",
            "virtualmin_account_name_link.yml",
            "virtualmin_account_name_neutral.yml",
            "virtualmin_install_account_cert.yml",
            "blesta_harden.yml",
            "blesta_backup.yml",
        }
    )
    SSH_POLICY_ENTRYPOINTS: ClassVar[frozenset[str]] = frozenset(
        {
            "common_base.yml",
            "virtualmin.yml",
            "virtualmin_harden.yml",
            "blesta.yml",
            "blesta_harden.yml",
        }
    )

    def __init__(self, timeout: int = 1800) -> None:
        """Initialize Ansible service"""
        self.timeout = timeout
        self._ansible_path = self._find_ansible()
        self._ssh_manager = get_ssh_key_manager()

    def _find_ansible(self) -> str:
        """Find ansible-playbook binary"""
        ansible_path = find_ansible_playbook()
        if not ansible_path:
            raise RuntimeError("ansible-playbook not found. Please install Ansible.")
        return ansible_path

    def get_playbook_order(self, panel_type: str = "virtualmin") -> list[str]:
        """Get ordered playbooks for a panel type."""
        return self.PANEL_PLAYBOOKS.get(panel_type, self.PANEL_PLAYBOOKS["virtualmin"])

    def run_all_playbooks(
        self,
        deployment: NodeDeployment,
        extra_vars: dict[str, Any] | None = None,
        panel_type: str = "virtualmin",
    ) -> Result[list[AnsibleResult], str]:
        """
        Run all playbooks in order for a deployment.

        Args:
            deployment: NodeDeployment instance
            extra_vars: Additional variables to pass to playbooks
            panel_type: Panel type to determine playbook order

        Returns:
            Result with list of AnsibleResult or error
        """
        results: list[AnsibleResult] = []
        playbook_order = self.get_playbook_order(panel_type)

        for playbook in playbook_order:
            logger.info(f"📜 [Ansible] Running playbook: {playbook} for {deployment.hostname}")

            result = self.run_playbook(deployment, playbook, extra_vars)

            if result.is_err():
                return Err(f"Playbook {playbook} failed: {result.unwrap_err()}")

            playbook_result = result.unwrap()
            results.append(playbook_result)

            if not playbook_result.success:
                logger.error(f"📜 [Ansible] Playbook {playbook} failed, stopping execution")
                return Err(
                    f"Playbook {playbook} failed: {failure_detail(playbook_result.stdout, playbook_result.stderr)}"
                )

        logger.info(f"📜 [Ansible] All {len(results)} playbooks completed successfully")
        return Ok(results)

    @staticmethod
    def operator_public_keys() -> tuple[str, ...]:
        """Read a nonempty approved bundle without accepting authorized_keys options."""
        path = Path(settings.PRAHO_SSH_OPERATOR_PUBLIC_KEYS_FILE)
        keys = tuple(line.strip() for line in path.read_text().splitlines() if line.strip())
        if not keys:
            raise ValueError("Approved operator public keys are empty")
        for line in keys:
            parts = line.split()
            if len(parts) < PUBLIC_KEY_FIELDS:
                raise ValueError("Malformed operator public keys")
            # Different operator keys can share an algorithm. Validate each separately.
            parse_ssh_host_keys(" ".join(parts[:PUBLIC_KEY_FIELDS]))
        return tuple(" ".join(line.split()) for line in keys)

    def run_playbook(  # noqa: PLR0913 -- keyword-only run options (keys, verified port, check mode)
        self,
        deployment: NodeDeployment,
        playbook: str,
        extra_vars: dict[str, Any] | None = None,
        timeout_seconds: int | None = None,
        *,
        operator_public_keys: tuple[str, ...] | None = None,
        _verified_connection_port: int | None = None,
        check_mode: bool = False,
    ) -> Result[AnsibleResult, str]:
        """Run a single Ansible playbook under this run's id (a new one unless a parent run is in progress).

        check_mode runs it with --check: a drift report that changes nothing (ADR-0029, ADR-0078). No --diff, so file
        contents never reach the logs.
        """
        token = _PLAYBOOK_RUN_ID.set(_PLAYBOOK_RUN_ID.get() or uuid.uuid4().hex)
        try:
            return self._run_playbook(
                deployment,
                playbook,
                extra_vars,
                timeout_seconds,
                operator_public_keys=operator_public_keys,
                _verified_connection_port=_verified_connection_port,
                check_mode=check_mode,
            )
        finally:
            _PLAYBOOK_RUN_ID.reset(token)

    def _run_playbook(  # noqa: PLR0911, PLR0912, PLR0913, PLR0915, C901  # Fail-closed boundary checks, SSH-readiness + host-key pinning, guarded temp-file cleanup
        self,
        deployment: NodeDeployment,
        playbook: str,
        extra_vars: dict[str, Any] | None = None,
        timeout_seconds: int | None = None,
        *,
        operator_public_keys: tuple[str, ...] | None = None,
        _verified_connection_port: int | None = None,
        check_mode: bool = False,
    ) -> Result[AnsibleResult, str]:
        """
        Run a single Ansible playbook.

        Args:
            deployment: NodeDeployment instance
            playbook: Playbook filename (e.g., "virtualmin.yml")
            extra_vars: Additional variables

        Returns:
            Result with AnsibleResult or error
        """
        effective_timeout = self.timeout if timeout_seconds is None else timeout_seconds
        if effective_timeout <= 0:
            return Err("Playbook timeout must be positive")

        if not deployment.ipv4_address:
            return Err("Deployment has no IP address")

        if playbook not in self.ALLOWED_PLAYBOOKS:
            return Err(f"Playbook not allowed: {playbook}")
        if playbook == "virtualmin_quota.yml":
            from apps.provisioning.hosting_limit_execution import quota_transport_refusal  # noqa: PLC0415

            quota_server = getattr(deployment, "virtualmin_server", None)
            if quota_server is None:
                return Err("Quota transport requires its admitted server")
            if quota_refusal := quota_transport_refusal(quota_server, extra_vars):
                return Err(quota_refusal)
        if playbook == "virtualmin_database_hold.yml":
            from apps.provisioning.database_overage_admission import (  # noqa: PLC0415 -- app boundary
                database_hold_transport_refusal,
            )

            hold_server = getattr(deployment, "virtualmin_server", None)
            if hold_server is None:
                return Err("Database hold transport requires its admitted server")
            if hold_refusal := database_hold_transport_refusal(hold_server, extra_vars):
                return Err(hold_refusal)
        if playbook not in {"virtualmin_usage_read.yml", "virtualmin_security_read.yml", "virtualmin_hosting_read.yml"}:
            from apps.infrastructure.models import NodeDeployment as NodeRow  # noqa: PLC0415 -- runtime model boundary
            from apps.provisioning.hosting_node_execution import hosting_transport_allowed  # noqa: PLC0415
            from apps.provisioning.virtualmin_security_execution import (  # noqa: PLC0415 -- app boundary avoids import cycle
                transport_mutation_allowed,
            )

            if (
                isinstance(deployment, NodeRow)
                and (registered_server := deployment.virtualmin_server) is not None
                and (
                    not transport_mutation_allowed(registered_server)
                    or not hosting_transport_allowed(
                        registered_server,
                        extra_vars
                        if playbook in {"virtualmin_hosting_policy.yml", "virtualmin_hosting_prepare.yml"}
                        else None,
                    )
                )
            ):
                return Err("Node hardening is unresolved; remote mutation is fenced")
        if any(key.startswith(("ansible_", "ssh_")) for key in (extra_vars or {})):
            return Err("Connection and SSH policy variables are owned by the verified node transport")

        playbook_path = (PLAYBOOKS_PATH / playbook).resolve()
        if playbook_path.parent != PLAYBOOKS_PATH.resolve():
            return Err(f"Playbook not allowed: {playbook}")
        if not playbook_path.exists():
            return Err(f"Playbook not found: {playbook_path}")
        enrolled_transport = transport_allows(playbook, extra_vars) or playbook in {
            "virtualmin_usage_read.yml",
            "virtualmin_security_read.yml",
            "virtualmin_security_enroll.yml",
        }
        firewall_bootstrap = playbook == "virtualmin_firewall.yml"
        if enrolled_transport and not deployment.ssh_host_keys:
            return Err("Archive and inspection transport requires enrolled SSH host trust; refusing SSH bootstrap")
        # A drift report changes nothing: no SSH policy transaction, no firewall bootstrap, only established trust.
        if check_mode and not deployment.ssh_host_keys:
            return Err("A drift report requires enrolled SSH host trust")

        # Get SSH key
        key_result = self._ssh_manager.get_private_key_file(
            deployment,
            reason=f"Ansible playbook: {playbook}",
        )

        if key_result.is_err():
            return Err("Could not retrieve the node's enrolled authentication key; refusing key replacement")
        key_file = key_result.unwrap()

        try:
            # A freshly-created node reports "running" before its OS has booted sshd, so wait
            # until SSH is actually reachable — otherwise ansible fails UNREACHABLE (#node-deploy).
            if deployment.ssh_host_keys is None:
                ssh_wait = self._wait_for_ssh(deployment.ipv4_address, port=deployment.ssh_port)
                if ssh_wait.is_err():
                    return Err(ssh_wait.unwrap_err())
            known_hosts_file = trusted_node_known_hosts(deployment, self._scan_host_key)
            connection_port = (
                (_verified_connection_port or deployment.ssh_port)
                if enrolled_transport or firewall_bootstrap
                else recover_connection_port(deployment, key_file, known_hosts_file)
            )
            if (
                not check_mode
                and playbook == "common_base.yml"
                and not getattr(deployment, "virtualmin_server_id", None)
                and getattr(getattr(deployment, "panel_type", None), "panel_type", None) == "virtualmin"
            ):
                firewall = self.run_playbook(
                    deployment,
                    "virtualmin_firewall.yml",
                    operator_public_keys=operator_public_keys,
                    _verified_connection_port=connection_port,
                )
                if firewall.is_err() or not firewall.unwrap().success:
                    return Err("Early node firewall did not converge and prove administrative access")
            if (
                not check_mode
                and playbook != "ssh-hardening.yml"
                and (playbook in self.SSH_POLICY_ENTRYPOINTS or connection_port != deployment.ssh_port)
            ):
                transition = self._ensure_ssh_policy(deployment, operator_public_keys=operator_public_keys)
                if transition.is_err():
                    return Err(transition.unwrap_err())
                connection_port = deployment.ssh_port
            ssh_wait = (
                self._wait_for_ssh(deployment.ipv4_address, port=connection_port, timeout=min(effective_timeout, 10))
                if enrolled_transport
                else self._wait_for_ssh(deployment.ipv4_address, port=connection_port)
            )
            if ssh_wait.is_err():
                return Err(ssh_wait.unwrap_err())

            # Generate inventory
            inventory_file = self._generate_inventory(deployment, connection_port=connection_port)

            # Build extra vars
            from apps.provisioning.virtualmin_security_execution import (  # noqa: PLC0415 -- owned recursive scope avoids import cycle
                frozen_transport_policy,
            )

            reviewed_policy = frozen_transport_policy()
            vars_dict = self._build_vars(deployment, extra_vars)
            if playbook in {"ssh-hardening.yml", "virtualmin_firewall.yml", "virtualmin_harden.yml"}:
                vars_dict.update(
                    {
                        "ssh_probe_known_hosts_file": str(known_hosts_file),
                        "ssh_probe_identity_file": str(key_file),
                    }
                )
            if playbook == "ssh-hardening.yml":
                vars_dict.update(
                    {
                        "ssh_target_port": TARGET_SSH_PORT,
                        "ssh_operator_public_keys": reviewed_policy["ssh_operator_public_keys"]
                        if reviewed_policy is not None
                        else list(
                            self.operator_public_keys() if operator_public_keys is None else operator_public_keys
                        ),
                        "ssh_allowed_cidrs": node_admin_allowed_cidrs(),
                        "ssh_probe_known_hosts_file": str(known_hosts_file),
                        "ssh_probe_identity_file": str(key_file),
                    }
                )
            if reviewed_policy is not None:
                vars_dict.update(reviewed_policy)
            run_id = str(_PLAYBOOK_RUN_ID.get())
            _own_run_vars(vars_dict, run_id)
            # Pass vars via a 0600 temp file (`-e @file`), never `-e <json>` on the
            # command line: extra_vars can carry secrets (the Virtualmin API
            # password, #347) that would otherwise leak into the process list.
            # Cleaned up in the finally block.
            vars_file = self._write_vars_file(vars_dict)

            # Build command
            cmd = [
                self._ansible_path,
                "-i",
                str(inventory_file),
                "--private-key",
                str(key_file),
            ]
            # Load group_vars/all.yml explicitly. Ansible does NOT auto-load it for this deploy:
            # group_vars/ is discovered next to the INVENTORY or the PLAYBOOK, but the inventory is
            # a temp file in /tmp and the playbook lives in playbooks/ (group_vars is one level up),
            # so every group var (system_timezone, php_*, webserver_modules, ssh_*, ...) would be
            # UNDEFINED. Listed BEFORE the per-deployment vars file so deployment values still win
            # (ansible extra-vars: later -e overrides earlier).
            group_vars_all = ANSIBLE_BASE_PATH / "group_vars" / "all.yml"
            if group_vars_all.is_file():
                cmd += ["-e", f"@{group_vars_all}"]
            cmd += [
                "-e",
                f"@{vars_file}",
                str(playbook_path),
            ]
            if check_mode:
                cmd.append("--check")

            logger.info(f"📜 [Ansible] Running: {playbook} on {deployment.ipv4_address} (run {run_id})")

            ansible_env = self._build_ansible_env(known_hosts_file=known_hosts_file)
            if check_mode:
                # An inherited ANSIBLE_DIFF_ALWAYS would print file contents into the logs.
                ansible_env["ANSIBLE_DIFF_ALWAYS"] = "False"
            ansible_env["ANSIBLE_SSH_COMMON_ARGS"] += f" -o HostKeyAlias={deployment.ipv4_address}"

            # Execute
            result = self._execute_process(cmd, ansible_env, effective_timeout)

            success = result.returncode == 0
            if success and playbook == "ssh-hardening.yml" and not check_mode:
                verify_idle_ssh(deployment, key_file, known_hosts_file, TARGET_SSH_PORT)
                persist_verified_ssh_port(deployment)
            log_level = logging.INFO if success else logging.ERROR
            logger.log(log_level, f"📜 [Ansible] Playbook {playbook}: {'success' if success else 'failed'}")

            if not success:
                logger.error(
                    f"📜 [Ansible] rc={result.returncode} out_len={len(result.stdout)} err_len={len(result.stderr)}"
                )
                if result.stderr.strip():
                    logger.error(f"📜 [Ansible] stderr: {result.stderr[:1000]}")
                # A task failure (rc=2) puts the actionable detail — which task failed and the
                # fatal msg — in STDOUT with the default callback, even when stderr only carries
                # an unrelated warning. Always surface the stdout tail on failure so an operator
                # sees the reason instead of an empty "playbook failed:".
                logger.error(f"📜 [Ansible] stdout(tail): {result.stdout[-2500:]}")

            # Parse stats if possible
            stats = self._parse_stats(result.stdout)

            return Ok(self._process_result(playbook, result, stats))

        except subprocess.TimeoutExpired:
            logger.error(f"🚨 [Ansible] Playbook {playbook} timed out after {effective_timeout}s")
            return Ok(
                AnsibleResult(
                    success=False,
                    playbook=playbook,
                    stdout="",
                    stderr=f"Playbook timed out after {effective_timeout} seconds",
                    return_code=-1,
                )
            )
        except Exception as e:
            logger.error(f"🚨 [Ansible] Playbook {playbook} failed: {e}")
            return Err(f"Playbook execution failed: {e}")
        finally:
            # Cleanup temp files (key, inventory, vars). Remove the SECRET-bearing vars file FIRST,
            # and guard each unlink independently so one failure can't strand the others (a lingering
            # 0600 credential file matters more than a leftover inventory).
            local_vars = locals()
            for _tmp_name in ("vars_file", "key_file", "inventory_file", "known_hosts_file"):
                _tmp_path = local_vars.get(_tmp_name)
                if isinstance(_tmp_path, Path):
                    try:
                        _tmp_path.unlink(missing_ok=True)
                    except OSError as _cleanup_err:
                        logger.warning(f"⚠️ [Ansible] Could not remove temp file {_tmp_path}: {_cleanup_err}")

    @staticmethod
    def _execute_process(
        command: list[str], environment: dict[str, str], timeout: int
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 -- Internal argv builder; no shell interpolation.
            command,
            cwd=ANSIBLE_BASE_PATH,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=environment,
        )

    @staticmethod
    def _process_result(
        playbook: str, result: subprocess.CompletedProcess[str], stats: dict[str, Any]
    ) -> AnsibleResult:
        return AnsibleResult(
            success=result.returncode == 0,
            playbook=playbook,
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.returncode,
            stats=stats,
        )

    @staticmethod
    def _hosting_playbook_refusal(
        server: VirtualminServer, playbook: str, extra_vars: dict[str, Any] | None
    ) -> str | None:
        from apps.provisioning.database_overage_admission import (  # noqa: PLC0415 -- app boundary
            database_hold_transport_refusal,
        )
        from apps.provisioning.hosting_limit_execution import quota_transport_refusal  # noqa: PLC0415
        from apps.provisioning.hosting_node_execution import hosting_transport_allowed  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminServer as ServerRow  # noqa: PLC0415

        if playbook == "virtualmin_quota.yml" and (refusal := quota_transport_refusal(server, extra_vars)):
            return refusal
        if playbook == "virtualmin_database_hold.yml" and (
            refusal := database_hold_transport_refusal(server, extra_vars)
        ):
            return refusal
        if (
            playbook not in {"virtualmin_usage_read.yml", "virtualmin_security_read.yml", "virtualmin_hosting_read.yml"}
            and isinstance(server, ServerRow)
            and not server._state.adding
            and not hosting_transport_allowed(
                server,
                extra_vars if playbook in {"virtualmin_hosting_policy.yml", "virtualmin_hosting_prepare.yml"} else None,
            )
        ):
            return "Node hosting policy is unresolved; remote mutation is fenced"
        return None

    @staticmethod
    def _server_playbook_authority(  # noqa: PLR0911 -- independent enrolled hardening, component and archive authorities
        server: VirtualminServer, playbook: str, extra_vars: dict[str, Any] | None, token: str | None
    ) -> Result[bool, str]:
        """Return whether this is an owned hardening mutation, or refuse before transport setup."""
        from apps.provisioning.virtualmin_models import VirtualminServer as ServerRow  # noqa: PLC0415 -- app cycle
        from apps.provisioning.virtualmin_security_execution import owns_hardening  # noqa: PLC0415 -- app boundary

        if playbook in {
            "virtualmin_security_enroll.yml",
            "ssh-hardening.yml",
            "virtualmin_firewall.yml",
            "virtualmin_harden.yml",
        }:
            if not token or not owns_hardening(server, token):
                return Err(
                    "A running operator-approved hardening execution is required",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            return Ok(True)
        if not transport_allows(playbook, extra_vars):
            return Err("Playbook not allowed for archive transport", retriability=Retriability.NOT_RETRIABLE)
        if hosting_refusal := AnsibleService._hosting_playbook_refusal(server, playbook, extra_vars):
            return Err(hosting_refusal, retriability=Retriability.NOT_RETRIABLE)
        if playbook == "virtualmin_component_bridge.yml" and isinstance(server, ServerRow):
            from apps.provisioning.component_bridge_transport import (  # noqa: PLC0415 -- app boundary
                bridge_operation_refusal,
            )

            if refusal := bridge_operation_refusal(server, extra_vars):
                return Err(refusal, retriability=Retriability.NOT_RETRIABLE)
        if (
            playbook == "virtualmin_component.yml"
            and (extra_vars or {}).get("component_action") != "inspect"
            and isinstance(server, ServerRow)
        ):
            from apps.provisioning.component_migration_transport import (  # noqa: PLC0415 -- app boundary
                source_operation_refusal,
            )
            from apps.provisioning.component_target_transport import (  # noqa: PLC0415 -- app boundary
                target_operation_refusal,
            )

            component_action = (extra_vars or {}).get("component_action", "")
            component_guard: Callable[[ServerRow, dict[str, Any] | None], str | None]
            if component_action == "source_retire" or (
                component_action == "target_retire_artifacts"
                and ((extra_vars or {}).get("component_operation") or {}).get("cleanup_bridge_id")
            ):
                from apps.provisioning.component_bridge_cleanup import (  # noqa: PLC0415 -- retained source lifecycle
                    source_retirement_refusal,
                    target_artifact_retirement_refusal,
                )

                component_guard = (
                    source_retirement_refusal
                    if component_action == "source_retire"
                    else target_artifact_retirement_refusal
                )
            else:
                component_guard = (
                    target_operation_refusal if component_action.startswith("target_") else source_operation_refusal
                )
            if refusal := component_guard(server, extra_vars):
                return Err(refusal, retriability=Retriability.NOT_RETRIABLE)
        if (
            playbook not in {"virtualmin_usage_read.yml", "virtualmin_security_read.yml", "virtualmin_hosting_read.yml"}
            and isinstance(server, ServerRow)
            and not server._state.adding
            and ServerRow.objects.filter(pk=server.pk, security_operation__isnull=False).exists()
        ):
            return Err(
                "Node hardening is unresolved; remote mutation is fenced", retriability=Retriability.NOT_RETRIABLE
            )
        return Ok(False)

    @staticmethod
    def _persist_imported_ssh_port(server: VirtualminServer, token: str | None) -> bool:
        from django.db import transaction  # noqa: PLC0415 -- state-write boundary

        with transaction.atomic():
            locked = type(server).objects.select_for_update().get(pk=server.pk)
            if str(locked.security_operation) != token:
                return False
            locked.ssh_port = TARGET_SSH_PORT
            locked.save(update_fields=["ssh_port", "updated_at"])
            server.ssh_port = TARGET_SSH_PORT
            return True

    def _imported_security_variables(self, trust: Path, key: Path, policy: dict[str, object]) -> dict[str, Any]:
        return {
            "security_hardening_approved": True,
            "ssh_target_port": TARGET_SSH_PORT,
            "ssh_webmin_tunnel_enabled": True,
            "ssh_probe_known_hosts_file": str(trust),
            "ssh_probe_identity_file": str(key),
            **policy,
        }

    def _write_imported_inputs(  # noqa: PLR0913 -- the run id is written last, after every caller and policy merge
        self,
        identity: ImportedIdentity,
        trust: Path,
        variables: Path,
        extra_vars: dict[str, Any] | None,
        policy: dict[str, object] | None,
        run_id: str,
    ) -> None:
        trusted_lines = list(identity.trusted_keys)
        vars_dict = dict(extra_vars or {})
        if policy is not None:
            trusted_lines += [identity.host + " " + line.split(" ", 1)[1] for line in identity.trusted_keys]
            vars_dict.update(self._imported_security_variables(trust, identity.key, policy or {}))
        _own_run_vars(vars_dict, run_id)
        trust.write_text("\n".join(trusted_lines) + "\n")
        variables.write_text(json.dumps(vars_dict))

    def _run_managed_server_playbook(
        self,
        deployment: NodeDeployment,
        playbook: str,
        extra_vars: dict[str, Any] | None,
        timeout_seconds: int | None,
        authority: tuple[str, dict[str, object]] | None,
    ) -> Result[AnsibleResult, str]:
        if authority is not None:
            from apps.provisioning.virtualmin_security_execution import (  # noqa: PLC0415 -- recursive managed preflight avoids app cycle
                hardening_transport_scope,
            )

            with hardening_transport_scope(*authority):
                return self.run_playbook(deployment, playbook, extra_vars, timeout_seconds=timeout_seconds)
        return self.run_playbook(deployment, playbook, extra_vars, timeout_seconds=timeout_seconds)

    def run_server_playbook(  # noqa: PLR0911  # Separate definite refusals from uncertain remote outcomes.
        self,
        server: VirtualminServer,
        playbook: str,
        extra_vars: dict[str, Any] | None = None,
        timeout_seconds: int | None = None,
        *,
        security_execution: str | None = None,
    ) -> Result[AnsibleResult, str]:
        """Use managed enrollment or a narrowly scoped imported root identity, never a fallback."""
        authority = self._server_playbook_authority(server, playbook, extra_vars, security_execution)
        if authority.is_err():
            return Err(authority.unwrap_err(), retriability=Retriability.NOT_RETRIABLE)
        security_mutation = authority.unwrap()
        from apps.provisioning.virtualmin_security_execution import (  # noqa: PLC0415 -- app boundary avoids import cycle
            reviewed_transport_policy,
        )

        policy = reviewed_transport_policy(server, str(security_execution)) if security_mutation else None
        deployment = getattr(server, "node_deployment", None)
        if deployment is not None:
            return self._run_managed_server_playbook(
                deployment,
                playbook,
                extra_vars,
                timeout_seconds,
                (str(security_execution), policy) if policy is not None else None,
            )
        if any(key.startswith(("ansible_", "ssh_")) for key in (extra_vars or {})):
            return Err("Connection variables belong to the verified transport", retriability=Retriability.NOT_RETRIABLE)
        timeout = self.timeout if timeout_seconds is None else timeout_seconds
        if timeout <= 0:
            return Err("Playbook timeout must be positive", retriability=Retriability.NOT_RETRIABLE)
        try:
            identity = imported_identity(server)
        except (OSError, ValueError) as error:
            return Err(str(error), retriability=Retriability.NOT_RETRIABLE)
        # TemporaryDirectory owns only generated files, never the operator's private key or trust file.
        with tempfile.TemporaryDirectory(prefix="praho_imported_backup_") as directory:
            temporary = Path(directory)
            inventory = temporary / "inventory.json"
            trust = temporary / "known_hosts"
            variables = temporary / "variables.json"
            inventory.write_text(
                json.dumps(
                    {
                        "all": {
                            "hosts": {
                                "backup_target": {
                                    "ansible_host": identity.host,
                                    "ansible_port": identity.port,
                                    "ansible_user": "root",
                                    "ansible_python_interpreter": "/usr/bin/python3",
                                    "ansible_connection": "ssh",
                                }
                            }
                        }
                    }
                )
            )
            run_id = uuid.uuid4().hex
            self._write_imported_inputs(identity, trust, variables, extra_vars, policy, run_id)
            for artifact in (inventory, trust, variables):
                artifact.chmod(0o600)
            environment = self._build_ansible_env(known_hosts_file=trust)
            environment.pop("SSH_AUTH_SOCK", None)
            environment["ANSIBLE_SSH_ARGS"] = (
                "-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none"
                " -o ControlMaster=no -o ControlPath=none -o ControlPersist=no"
                " -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no"
                " -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null"
                f" -o UserKnownHostsFile={shlex.quote(str(trust))}"
            )
            environment["ANSIBLE_SSH_EXTRA_ARGS"] = ""
            environment["ANSIBLE_SCP_EXTRA_ARGS"] = ""
            environment["ANSIBLE_SFTP_EXTRA_ARGS"] = ""
            if security_mutation:
                environment["ANSIBLE_SSH_COMMON_ARGS"] += f" -o HostKeyAlias={identity.host}"
            command = [
                self._ansible_path,
                "-i",
                str(inventory),
                "--private-key",
                str(identity.key),
            ]
            group_vars_all = ANSIBLE_BASE_PATH / "group_vars" / "all.yml"
            if security_mutation and group_vars_all.is_file():
                command += ["-e", f"@{group_vars_all}"]
            command += [
                "-e",
                f"@{variables}",
                str(PLAYBOOKS_PATH / playbook),
            ]
            # Log like a managed run: a component source node has no deployment, and its runs were invisible (#880).
            logger.info(f"📜 [Ansible] Running: {playbook} on {identity.host} (run {run_id})")
            try:
                result = self._execute_process(command, environment, timeout)
                self._log_imported_outcome(playbook, result)
                if (
                    security_mutation
                    and playbook == "ssh-hardening.yml"
                    and result.returncode == 0
                    and not self._persist_imported_ssh_port(server, security_execution)
                ):
                    return Err("Hardening operation ownership changed after SSH verification")
                return Ok(self._process_result(playbook, result, self._parse_stats(result.stdout)))
            except subprocess.TimeoutExpired:
                logger.error(f"🚨 [Ansible] Playbook {playbook} timed out after {timeout}s")
                return Ok(
                    AnsibleResult(
                        success=False,
                        playbook=playbook,
                        stdout="",
                        stderr="Archive transport timed out",
                        return_code=-1,
                    )
                )
            except OSError:
                return Err("Archive transport could not start")

    @staticmethod
    def _log_imported_outcome(playbook: str, result: subprocess.CompletedProcess[str]) -> None:
        if result.returncode == 0:
            logger.info(f"📜 [Ansible] Playbook {playbook}: success")
            return
        logger.error(f"📜 [Ansible] Playbook {playbook}: failed (rc={result.returncode})")
        detail = component_failure_receipt(result.stdout) or redacted_failure_detail(result.stdout, result.stderr)
        logger.error(f"📜 [Ansible] {detail}")

    def _ensure_ssh_policy(
        self, deployment: NodeDeployment, *, operator_public_keys: tuple[str, ...] | None = None
    ) -> Result[bool, str]:
        """Shared initial/maintenance boundary; lab adapters override only this hook."""
        result = self.run_playbook(deployment, "ssh-hardening.yml", operator_public_keys=operator_public_keys)
        if result.is_err():
            return Err(result.unwrap_err())
        failure = result.unwrap()
        if not failure.success:
            message = "Node SSH transition failed; inspect the retained snapshot and verified port"
            detail = _first_failure_line(failure.stdout, failure.stderr)
            return Err(f"{message}: {detail}" if detail else message)
        return Ok(True)

    @staticmethod
    def _write_vars_file(vars_dict: dict[str, Any]) -> Path:
        """Write playbook vars to a 0600 temp file so secrets in extra_vars (the
        Virtualmin API password, #347) never reach the ansible command line or
        the host's process list. The caller removes it in its finally block."""
        vars_fd, vars_path_str = tempfile.mkstemp(prefix="praho_ansible_vars_", suffix=".json")
        vars_file = Path(vars_path_str)
        try:
            with os.fdopen(vars_fd, "w") as vars_fh:
                json.dump(vars_dict, vars_fh)
            os.chmod(vars_file, 0o600)
        except Exception:
            # A raise mid-write (non-serializable vars, disk full, chmod failure) would otherwise
            # orphan a partial-secret 0600 file: the caller keys its finally cleanup on the RETURNED
            # path, which never binds when this raises. Clean up our own temp before propagating.
            vars_file.unlink(missing_ok=True)
            raise
        return vars_file

    @staticmethod
    def _build_ansible_env(known_hosts_file: Path | None = None) -> dict[str, str]:
        """Build an environment that always enforces managed SSH host-key trust.

        known_hosts_file: a freshly-scanned+pinned known_hosts for a newly provisioned node
        (managed TOFU). When provided it takes precedence over the configured path.
        """
        ansible_env = {
            **os.environ,
            "ANSIBLE_HOST_KEY_CHECKING": "True",
            "ANSIBLE_SSH_COMMON_ARGS": "-o StrictHostKeyChecking=yes",
            # The community.general.yaml stdout callback was REMOVED in community.general
            # 12.0.0. Its replacement is ansible-core's built-in default callback with
            # result_format=yaml. This env var overrides ansible.cfg, so it must be fixed
            # HERE (not just in ansible.cfg) or deploys fail: "callback plugin has been removed".
            "ANSIBLE_STDOUT_CALLBACK": "default",
            "ANSIBLE_CALLBACK_RESULT_FORMAT": "yaml",
            "ANSIBLE_FORCE_COLOR": "0",
        }
        # ProtectHome blocks Ansible's literal default ~/.ansible/cp, even with ANSIBLE_HOME set.
        if not ansible_env.get("ANSIBLE_SSH_CONTROL_PATH_DIR") and ansible_env.get("ANSIBLE_HOME"):
            ansible_env["ANSIBLE_SSH_CONTROL_PATH_DIR"] = str(Path(ansible_env["ANSIBLE_HOME"]) / "cp")
        # Prefer the freshly-scanned host key for a new node; otherwise a configured verified
        # file — but only if it actually exists, so a misconfigured/placeholder path (e.g. an
        # inline .env comment mis-parsed as the value) can't inject garbage into the SSH args.
        known_hosts_path = ""
        if known_hosts_file is not None:
            known_hosts_path = str(known_hosts_file)
        else:
            configured = str(getattr(settings, "PRAHO_SSH_KNOWN_HOSTS_PATH", "")).strip()
            if configured and Path(configured).is_file():
                known_hosts_path = configured
        if known_hosts_path:
            known_hosts_arg = f"-o UserKnownHostsFile={shlex.quote(known_hosts_path)}"
            ansible_env["ANSIBLE_SSH_COMMON_ARGS"] = f"{ansible_env['ANSIBLE_SSH_COMMON_ARGS']} {known_hosts_arg}"
            ansible_env["ANSIBLE_SSH_COMMON_ARGS"] += (
                " -o GlobalKnownHostsFile=/dev/null -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no"
            )
        return ansible_env

    @staticmethod
    def _configured_known_hosts_covers(ip: str) -> bool:
        """True when the operator-configured known_hosts has a key for this node.

        Uses ``ssh-keygen -F`` (handles hashed hostnames) rather than substring
        matching. When the lookup tooling itself fails, returns True — keeping
        the stricter configured anchor is the fail-closed choice; a missing key
        then fails the SSH host-key check loudly instead of silently re-pinning.
        """
        configured = str(getattr(settings, "PRAHO_SSH_KNOWN_HOSTS_PATH", "")).strip()
        if not configured or not Path(configured).is_file():
            return False
        keygen_bin = shutil.which("ssh-keygen") or "ssh-keygen"
        try:
            lookup = subprocess.run(  # noqa: S603  # ssh-keygen -F on a PRAHO-managed file
                [keygen_bin, "-F", ip, "-f", configured],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return True
        return lookup.returncode == 0 and bool(lookup.stdout.strip())

    @staticmethod
    def _wait_for_ssh(ip: str, port: int = 22, timeout: int = 180, interval: float = 3.0) -> Result[bool, str]:
        """Block until the node accepts TCP connections on the SSH port.

        A freshly-created cloud server reports 'running' the moment its VM powers on, but the
        OS needs ~30-60s more to bring up networking and start sshd. Running ansible before then
        fails with an opaque UNREACHABLE. Bounded so a genuinely-unreachable node fails LOUDLY
        with an actionable message rather than hanging or emitting an empty error.
        """
        deadline = time.monotonic() + timeout
        last = "no attempt"
        while time.monotonic() < deadline:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            try:
                sock.connect((ip, port))
                logger.info(f"🔌 [Ansible] SSH reachable on {ip}:{port}")
                return Ok(True)
            except OSError as exc:
                last = type(exc).__name__
            finally:
                sock.close()
            time.sleep(interval)
        return Err(f"Node {ip} not SSH-reachable on port {port} after {timeout}s (last error: {last})")

    @staticmethod
    def _scan_host_key(ip: str) -> Path | None:
        """ssh-keyscan the node's host key into a 0600 temp known_hosts file and pin it for
        this run (managed TOFU for freshly provisioned nodes — the platform has no way to know
        a brand-new node's key in advance). Returns None on failure; the caller then falls back
        to the configured known_hosts. Caller removes the file in its finally block."""
        fd, path_str = tempfile.mkstemp(prefix="praho_known_hosts_", suffix="")
        path = Path(path_str)
        keyscan_bin = shutil.which("ssh-keyscan") or "ssh-keyscan"
        try:
            scan = subprocess.run(  # noqa: S603  # ssh-keyscan on a PRAHO-controlled node IP
                [keyscan_bin, "-T", "10", ip],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if scan.returncode != 0 or not scan.stdout.strip():
                logger.warning(f"⚠️ [Ansible] ssh-keyscan for {ip} produced no host keys")
                os.close(fd)
                path.unlink(missing_ok=True)
                return None
            with os.fdopen(fd, "w") as key_fh:  # takes ownership of fd
                key_fh.write(scan.stdout)
            os.chmod(path, 0o600)
            logger.info(f"🔑 [Ansible] Pinned host key for {ip}")
            return path
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning(f"⚠️ [Ansible] ssh-keyscan failed for {ip}: {exc}")
            with contextlib.suppress(OSError):  # fd may already be closed if os.fdopen ran
                os.close(fd)
            path.unlink(missing_ok=True)
            return None

    def _generate_inventory(self, deployment: NodeDeployment, connection_port: int | None = None) -> Path:
        """Generate dynamic inventory file for deployment"""
        inventory_content = f"""# Auto-generated inventory for {deployment.hostname}
[all]
{deployment.hostname} ansible_host={deployment.ipv4_address} ansible_user=root ansible_port={connection_port or deployment.ssh_port}

[all:vars]
ansible_python_interpreter=/usr/bin/python3
"""
        # Write to temp file. Clean up our own temp on a mid-write failure so a raise here can't
        # orphan it — the caller keys its finally cleanup on the RETURNED path, which never binds
        # when this raises (mirrors _write_vars_file, #348 #5).
        fd, path = tempfile.mkstemp(prefix="ansible_inv_", suffix=".ini")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(inventory_content)
        except Exception:
            Path(path).unlink(missing_ok=True)
            raise

        return Path(path)

    def _build_vars(
        self,
        deployment: NodeDeployment,
        extra_vars: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build variables dict for playbook"""
        # Get settings
        backup_enabled = SettingsService.get_setting("node_deployment.backup_enabled", True)
        backup_storage = SettingsService.get_setting("node_deployment.backup_storage", "platform")
        central_backups = backup_storage == "platform" and deployment.panel_type.panel_type == "virtualmin"
        if backup_storage == "platform" and not central_backups:
            # Other panels retain their existing local backup and retention playbooks.
            backup_storage = "local"
        backup_retention = SettingsService.get_setting("node_deployment.backup_retention_days", 7)
        backup_schedule = SettingsService.get_setting("node_deployment.backup_schedule", "0 2 * * *")

        vars_dict: dict[str, Any] = {
            "ssh_port": deployment.ssh_port,
            "praho_generated_node": not bool(deployment.virtualmin_server_id),
            "ssh_webmin_tunnel_enabled": deployment.panel_type.panel_type == "virtualmin",
            # Deployment info
            "deployment_id": str(deployment.id),
            "inventory_hostname": deployment.hostname,
            "inventory_hostname_short": deployment.hostname,
            # inventory_hostname is Ansible's magic variable (the short inventory name) and outranks
            # extra vars, so the FQDN the panel installer and Let's Encrypt need travels under its own name.
            "node_fqdn": deployment.fqdn,
            # Backup settings
            # Platform-managed backups use the central durable job service, not a second node cron.
            "backup_enabled": backup_enabled and not central_backups,
            "backup_storage": backup_storage,
            "backup_retention_days": backup_retention,
            "backup_schedule": backup_schedule,
            # Force hostname setting
            "virtualmin_force_hostname": True,
            # Who may reach SSH and Webmin (API user lock + firewall, ADR-0060)
            "node_admin_allowed_cidrs": node_admin_allowed_cidrs(),
        }

        # Add S3 backup settings when S3 storage is configured
        if backup_storage == "s3":
            vars_dict.update(
                {
                    "backup_s3_bucket": SettingsService.get_setting("node_deployment.backup_s3_bucket", ""),
                    "backup_s3_region": SettingsService.get_setting("node_deployment.backup_s3_region", "eu-central-1"),
                    "backup_s3_prefix": SettingsService.get_setting("node_deployment.backup_s3_prefix", "backups/"),
                }
            )

        # Add FQDN if DNS zone is configured
        if deployment.dns_zone:
            vars_dict["inventory_hostname"] = deployment.fqdn

        # Merge extra vars
        if extra_vars:
            vars_dict.update(extra_vars)

        registered = getattr(deployment, "virtualmin_server", None)
        if registered is not None:
            from apps.provisioning.crowdsec_policy import gateway_public_key  # noqa: PLC0415 -- profile boundary
            from apps.provisioning.node_security_profiles import has_crowdsec  # noqa: PLC0415 -- profile boundary
            from apps.provisioning.virtualmin_security import selected_profile  # noqa: PLC0415 -- profile boundary

            profile = selected_profile(registered)
            vars_dict["ssh_crowdsec_gateway_enabled"] = has_crowdsec(profile)
            vars_dict["security_policy_version"] = profile
            if has_crowdsec(profile):
                vars_dict["crowdsec_gateway_public_key"] = gateway_public_key()
                vars_dict["security_configuration_digest"] = registered.security_configuration_digest
            from apps.provisioning.node_security_profiles import has_customer_sftp  # noqa: PLC0415 -- profile boundary

            # Only the flag: the helper key and egress are installed by the reviewed hardening alone (ADR-0073).
            vars_dict["praho_sftp_enabled"] = has_customer_sftp(profile)

        return vars_dict

    def _parse_stats(self, stdout: str) -> dict[str, Any]:
        """Parse Ansible play recap stats from output"""
        stats = {}

        # Look for PLAY RECAP section
        if "PLAY RECAP" in stdout:
            recap_start = stdout.find("PLAY RECAP")
            recap_section = stdout[recap_start:]

            # Try to extract host stats
            # Format: hostname : ok=X changed=Y unreachable=Z failed=W

            match = re.search(
                r"ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)",
                recap_section,
            )
            if match:
                stats = {
                    "ok": int(match.group(1)),
                    "changed": int(match.group(2)),
                    "unreachable": int(match.group(3)),
                    "failed": int(match.group(4)),
                }

        return stats

    def check_playbook_exists(self, playbook: str) -> bool:
        """Check if a playbook file exists"""
        return (PLAYBOOKS_PATH / playbook).exists()

    def list_available_playbooks(self) -> list[str]:
        """List all available playbooks"""
        return [f.name for f in PLAYBOOKS_PATH.glob("*.yml")]


# Module-level singleton
_ansible_service: AnsibleService | None = None


def get_ansible_service() -> AnsibleService:
    """Get global Ansible service instance"""
    global _ansible_service  # noqa: PLW0603  # Module-level singleton pattern
    if _ansible_service is None:
        _ansible_service = AnsibleService()
    return _ansible_service
