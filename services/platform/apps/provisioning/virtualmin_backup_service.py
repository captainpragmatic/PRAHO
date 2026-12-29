"""
Virtualmin Backup Service - PRAHO Platform
Comprehensive backup and restore service for stateful data preservation.

Implements the critical missing functionality for "Cattle Not Pets" architecture:
- Email stores backup/restore
- Database backup/restore
- File uploads backup/restore
- SSL certificates backup/restore
- S3 integration with encryption
- Backup verification and integrity checks
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import tarfile
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, cast

from botocore.client import BaseClient
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import DatabaseError, InterfaceError, models, transaction
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.translation import gettext as _

from apps.common.security_decorators import (
    audit_service_call,
    monitor_performance,
)
from apps.common.types import Err, Ok, Result, Retriability, retriability_of
from apps.settings.services import SettingsService

from .virtualmin_chain import (
    ROLE_BASE,
    ROLE_DIFFERENTIAL,
    ROLE_STANDALONE,
    chain_step_input_error,
    invalidate_chain_if_epoch,
    is_chain_domain,
    pins_hold,
)
from .virtualmin_gateway import (
    VirtualminConfig,
    VirtualminGateway,
    VirtualminUnreachableError,
    explicit_rejection,
    has_explicit_success,
    listing_attribute,
)
from .virtualmin_models import VirtualminAccount, VirtualminProvisioningJob, VirtualminServer
from .virtualmin_restore_policy import prepare_restore_params, restore_destination_refusal

try:
    import boto3
except ImportError:
    boto3 = None


@dataclass(frozen=True, repr=False)
class BackupStorageConfiguration:
    access_key: str | None
    secret_key: str | None
    bucket: str
    region: str
    endpoint: str

    @property
    def identity(self) -> str:
        return salted_hmac(
            "praho.backup-destination.v1", json.dumps(asdict(self), sort_keys=True), algorithm="sha256"
        ).hexdigest()


def backup_storage_configuration() -> BackupStorageConfiguration:
    access = SettingsService.get_setting("backup.aws_access_key_id")
    secret = SettingsService.get_setting("backup.aws_secret_access_key")
    return BackupStorageConfiguration(
        str(access) if access else None,
        str(secret) if secret else None,
        str(SettingsService.get_setting("backup.s3_bucket_name", "") or ""),
        str(SettingsService.get_setting("backup.aws_region", "eu-west-1")),
        str(SettingsService.get_setting("backup.s3_endpoint_url", "") or "").strip(),
    )


def backup_storage_client(configuration: BackupStorageConfiguration | None = None) -> BaseClient:
    """Shared Platform-side storage configuration; credentials never travel to a node."""
    if boto3 is None:
        raise RuntimeError("S3 support is unavailable")
    configuration = configuration or backup_storage_configuration()
    endpoint_url = configuration.endpoint
    endpoint_kwargs: dict[str, object] = {}
    if endpoint_url:
        from botocore.config import Config as BotoConfig  # noqa: PLC0415

        endpoint_kwargs = {"endpoint_url": endpoint_url, "config": BotoConfig(s3={"addressing_style": "path"})}
    return cast(
        BaseClient,
        boto3.client(
            "s3",
            aws_access_key_id=configuration.access_key,
            aws_secret_access_key=configuration.secret_key,
            region_name=configuration.region,
            **endpoint_kwargs,
        ),
    )


# Differential-chain role of a backup (docs/domain/virtualmin-incremental-contract.md).
# Virtualmin keeps one differential base per domain, and every full backup sent
# WITHOUT `no-differential` replaces it. A "standalone" backup never touches the
# base; only a "base" may (re)set it, and a "differential" is relative to it.
# Base and differential backups never go through remote.cgi: each is one locked
# node-side step (virtualmin_chain_backup.yml) that binds the archive to the
# snapshot fingerprint it was made against.
CHAIN_ROLE_STANDALONE = ROLE_STANDALONE
CHAIN_ROLE_BASE = ROLE_BASE
CHAIN_ROLE_DIFFERENTIAL = ROLE_DIFFERENTIAL
CHAIN_ROLES = frozenset({CHAIN_ROLE_STANDALONE, CHAIN_ROLE_BASE, CHAIN_ROLE_DIFFERENTIAL})
CHAIN_PLAYBOOK = "virtualmin_chain_backup.yml"
# Manifests written from here on carry this version. A manifest without the field is
# a legacy standalone backup; a version or role this code does not know is refused,
# never read as legacy.
MANIFEST_VERSION = 1
KNOWN_MANIFEST_VERSIONS = frozenset({MANIFEST_VERSION})


@dataclass(frozen=True)
class ChainContext:
    """What a base or differential backup was admitted against.

    Minted by admission under the account lock: the run ``token`` names this job's
    node-side step (and its cancel marker), ``epoch`` is the account's chain epoch
    at admission, and a differential also pins the base it extends and the snapshot
    fingerprint that base left behind.
    """

    token: str
    epoch: int = 0
    base_backup_id: str = ""
    base_job_id: str = ""
    expected_fp: str = ""


@dataclass
class BackupConfig:
    """Configuration object for backup operations."""

    backup_type: str = "full"
    include_email: bool = True
    include_databases: bool = True
    include_files: bool = True
    include_ssl: bool = True
    chain_role: str = CHAIN_ROLE_STANDALONE
    chain: ChainContext | None = None

    def chain_role_error(self) -> str | None:
        """Why this config cannot run with its chain role, or None when it can."""
        if self.chain_role not in CHAIN_ROLES:
            return f"Unknown backup chain role: {self.chain_role!r}"
        if self.chain_role != CHAIN_ROLE_STANDALONE and not (
            self.backup_type == "full"
            and self.include_email
            and self.include_databases
            and self.include_files
            and self.include_ssl
        ):
            return "A differential base or differential must be a full backup of every component"
        return None


def differential_flags(chain_role: str) -> dict[str, str]:
    """remote.cgi flags that keep a standalone backup-domain call off the base.

    `no-differential` is a bare flag (an empty value becomes `--no-differential`);
    the lab proved it leaves the per-domain base untouched. A base or differential
    is never sent through remote.cgi, so asking for its flags is a bug.
    """
    if chain_role != CHAIN_ROLE_STANDALONE:
        raise ValueError(f"A {chain_role!r} backup runs as a node-side chain step, not through remote.cgi")
    return {"no-differential": ""}


# Backup components a caller can leave out of a full backup, as Virtualmin names the feature.
BACKUP_COMPONENT_FEATURES: tuple[tuple[str, str], ...] = (
    ("include_email", "mail"),
    ("include_databases", "mysql"),
    ("include_files", "dir"),
    ("include_ssl", "ssl"),
)


def full_backup_params(*, domain: str, dest: str, chain_role: str, excluded_features: list[str]) -> dict[str, Any]:
    """backup-domain parameters for the ordinary (standalone) full backup.

    remote.cgi turns each parameter into argv: "" -> bare "--flag", anything else -> "--flag value".
    A boolean True would reach backup-domain.pl as "--all-features True" ("Unknown parameter").
    --newformat is omitted: it requires dest to be a directory, and the transport fetches exactly one
    archive file. --except-feature filters the list --all-features built: one repeated parameter per
    excluded component, in a stable order.
    """
    params: dict[str, Any] = {
        "domain": domain,
        "dest": dest,
        "all-features": "",
        "mkdir": "",  # creates REMOTE_ARCHIVE_DIR 0700 when absent
        **differential_flags(chain_role),
    }
    if excluded_features:
        params["except-feature"] = list(excluded_features)
    return params


def config_backup_params(*, domain: str, dest: str, chain_role: str) -> dict[str, Any]:
    """backup-domain parameters for the configuration-only backup.

    Config and basic structure only: one --feature per feature (backup-domain has no --only-features
    option). A config-only backup is never a base (chain_role_error refuses it).
    """
    return {
        "domain": domain,
        "dest": dest,
        "feature": ["virtualmin", "dir"],
        "mkdir": "",  # creates REMOTE_ARCHIVE_DIR 0700 when absent
        **differential_flags(chain_role),
    }


def restore_domain_params(*, domain: str, source: str) -> dict[str, Any]:
    """Select exact web components AND limit recreated domains to those components."""
    from .virtualmin_validators import WEB_ONLY_VIRTUALMIN_FEATURES  # noqa: PLC0415 -- shared native feature vocabulary

    return {"domain": domain, "source": source, "feature": list(WEB_ONLY_VIRTUALMIN_FEATURES), "only-features": ""}


def manifest_restore_refusal(metadata: dict[str, Any]) -> str | None:
    """Why a manifest cannot be restored on its own, or None.

    A manifest without ``manifest_version`` is a legacy backup (standalone, or a base written
    before versioning). A version or role this code does not know is refused, never read as
    legacy. A differential holds only what changed since its base, so restored alone it would
    recreate a domain with most of its files missing (contract Q7); until a pair is restored
    from its lineage, it is refused.
    """
    version = metadata.get("manifest_version")
    if version is not None and version not in KNOWN_MANIFEST_VERSIONS:
        return f"Backup manifest version {version!r} is not understood by this release; restore refused"
    role = metadata.get("chain_role", CHAIN_ROLE_STANDALONE)
    if role not in CHAIN_ROLES or (version is None and role == CHAIN_ROLE_DIFFERENTIAL):
        return f"Backup has an unknown chain role {role!r}; restore refused"
    if role == CHAIN_ROLE_DIFFERENTIAL:
        return "A differential backup holds only the changes since its base and cannot be restored on its own"
    return None


def manifest_lineage_role(metadata: object) -> Result[str, str]:
    """The chain role of a manifest, or Err when it cannot be understood.

    Lineage decisions (what a deletion or a retention sweep may remove) are made on this, so a
    manifest that is not an object, or carries a version or role this release does not know, is
    an Err and never read as "standalone".
    """
    if not isinstance(metadata, dict):
        return Err("manifest is not an object")
    version = metadata.get("manifest_version")
    if version is not None and version not in KNOWN_MANIFEST_VERSIONS:
        return Err(f"manifest version {version!r} is not understood by this release")
    role = metadata.get("chain_role", CHAIN_ROLE_STANDALONE)
    if role not in CHAIN_ROLES or (version is None and role != CHAIN_ROLE_STANDALONE):
        return Err(f"manifest has an unknown chain role {role!r}")
    return Ok(str(role))


_CHAIN_FP_RE = re.compile(r"^(|ABSENT|[0-9a-f]{64}:[0-9]+)$")
_CHAIN_SHA_RE = re.compile(r"^([0-9a-f]{64})?$")
_CHAIN_RESULT_RE = re.compile(r"CHAIN_RESULT=([A-Za-z0-9+/=]+)")
_CHAIN_OUTCOMES = frozenset({"ok", "refused", "failed", "cancelled"})


@dataclass(frozen=True)
class ChainStepResult:
    """The one result line of a node-side chain step (see files/praho-chain-backup.sh)."""

    outcome: str
    reason: str
    ran: bool
    mode: str
    fp_before: str
    fp_after: str
    backup_rc: int
    sha256: str
    size: int
    detail: str
    archive: str

    @property
    def snapshot_moved(self) -> bool:
        """True when the step changed the snapshot (or could not show that it did not)."""
        return self.ran and self.fp_after != self.fp_before


def parse_chain_step_result(  # noqa: PLR0911  # One exit per way a result line can be unusable
    stdout: str, *, token: str, mode: str, domain_id: str
) -> Result[ChainStepResult, str]:
    """Parse and cross-check the single result line; anything else is uncertain.

    The step echoes its token, mode and domain id; a line that names a different
    run is not evidence about this one.
    """

    def uncertain(message: str) -> Err[str]:
        return Err(f"Chain step result unusable: {message}", retriability=Retriability.UNKNOWN)

    encoded = set(_CHAIN_RESULT_RE.findall(stdout))
    if len(encoded) != 1:
        return uncertain(f"expected exactly one result line, found {len(encoded)}")
    try:
        payload = json.loads(base64.b64decode(encoded.pop(), validate=True))
    except ValueError:
        return uncertain("not decodable")
    if not isinstance(payload, dict):
        return uncertain("not an object")
    try:
        step = ChainStepResult(
            outcome=str(payload["outcome"]),
            reason=str(payload["reason"]),
            ran=payload["ran"] is True,
            mode=str(payload["mode"]),
            fp_before=str(payload["fp_before"]),
            fp_after=str(payload["fp_after"]),
            backup_rc=int(payload["backup_rc"]),
            sha256=str(payload["sha256"]),
            size=int(payload["size"]),
            detail=str(payload["detail"]),
            archive=str(payload["archive"]),
        )
    except (KeyError, TypeError, ValueError):
        return uncertain("missing or malformed field")
    if (payload.get("token"), payload.get("domain_id")) != (token, domain_id) or step.mode != mode:
        return uncertain("it names a different run")
    if step.outcome not in _CHAIN_OUTCOMES:
        return uncertain(f"unknown outcome {step.outcome!r}")
    if not (_CHAIN_FP_RE.match(step.fp_before) and _CHAIN_FP_RE.match(step.fp_after)):
        return uncertain("malformed fingerprint")
    if not _CHAIN_SHA_RE.match(step.sha256) or step.size < 0:
        return uncertain("malformed archive evidence")
    if step.outcome == "ok" and not (step.ran and step.sha256 and step.size > 0):
        return uncertain("success without archive evidence")
    return Ok(step)


@dataclass
class RestoreConfig:
    """Configuration object for restore operations."""

    backup_id: str
    restore_email: bool = True
    restore_databases: bool = True
    restore_files: bool = True
    restore_ssl: bool = True
    force_restore: bool = False
    # A pair restore (base = backup_id, then this differential) runs as one workflow behind a
    # write barrier; pair_token names its node-side run, pair_step_hold_seconds is for tests.
    differential_backup_id: str = ""
    pair_token: str = ""
    pair_step_hold_seconds: int = 0
    managed_single: bool = False


logger = logging.getLogger(__name__)

# Backup configuration constants
_DEFAULT_BACKUP_RETENTION_DAYS = 90  # Keep backups for 90 days (configurable via SettingsService)

# Per-invocation allowance for the pre-subprocess ssh-wait/hostkey phase
# (readiness 180s + lookup 10s + scan 30s + slack) and the S3 completion tail.
_SSH_SETUP_MARGIN_SECONDS = 240
_S3_COMPLETION_MARGIN_SECONDS = 300


# A chain job makes a second Ansible invocation before the fetch: the node-side step. It may wait
# for the per-domain lock, and the controller allows it a margin beyond the backup command itself.
CHAIN_LOCK_WAIT_SECONDS = 60
CHAIN_STEP_MARGIN_SECONDS = 120


def chain_step_timeout(backup_command_timeout: int) -> int:
    """Subprocess limit for one node-side chain step (lock wait + the backup + a margin)."""
    return backup_command_timeout + CHAIN_LOCK_WAIT_SECONDS + CHAIN_STEP_MARGIN_SECONDS


def backup_task_timeout(estimated_bytes: int, *, chain: bool = False) -> int:
    """Size-derived task budget: backup-domain + fetch + S3 upload + margins.

    Uses the JOB'S OWN size estimate (never the 50GB global ceiling, which
    would exceed the broker visibility window and reject every admission).
    A chain job also covers its node-side step: one more SSH setup, the lock wait
    and the step's margin.
    """
    from apps.settings.services import SettingsService  # noqa: PLC0415

    backup_timeout = SettingsService.get_integer_setting("provisioning.migration_backup_timeout_seconds", 1800)
    transfer_timeout = SettingsService.get_integer_setting("provisioning.migration_transfer_timeout_seconds", 3600)
    mib_s = max(1, SettingsService.get_integer_setting("provisioning.backup_min_transfer_mib_s", 10))
    s3_stage = estimated_bytes // (mib_s * 1024 * 1024) + _S3_COMPLETION_MARGIN_SECONDS
    budget = backup_timeout + transfer_timeout + _SSH_SETUP_MARGIN_SECONDS + s3_stage + 300
    if chain:
        budget += _SSH_SETUP_MARGIN_SECONDS + CHAIN_LOCK_WAIT_SECONDS + CHAIN_STEP_MARGIN_SECONDS
    return budget


BACKUP_VERIFICATION_TIMEOUT = 300  # 5 minutes for verification (structural)
BACKUP_COMPRESSION_LEVEL = 6  # Balance between speed and compression (structural)
_DEFAULT_MAX_BACKUP_SIZE_GB = 50  # Maximum backup size in GB (configurable via SettingsService)
BACKUP_CHUNK_SIZE = 8 * 1024 * 1024  # 8MB chunks for S3 upload (structural)
S3_MULTIPART_THRESHOLD = 100 * 1024 * 1024  # 100MB threshold for multipart (structural)

# Archive staging directory ON THE REMOTE VIRTUALMIN NODE (sent as an API
# parameter), never a controller-local tempfile. Virtualmin writes archives
# and their .dom/.info sidecars (which carry the domain's database passwords)
# with the default umask, 0644, whatever the destination; only a private
# parent directory keeps them unreadable. It is root-owned, 0700, outside the
# world-writable /tmp (where any local user could pre-create it), created by
# `mkdir` on the backup call or by the push playbooks, and checked by the fetch
# playbooks before anything leaves the node.
REMOTE_ARCHIVE_DIR = "/var/lib/praho-transfer"

# A backup archive name is our own UUID-only construction. The RESTORE path
# reads it back from the (untrusted) S3 manifest, so it must be validated
# before it is ever joined into a spool path or a remote /tmp path — a
# tampered "../../etc/x" would otherwise traverse.
_ARCHIVE_NAME_RE = re.compile(r"^virtualmin_backup_[0-9a-f]{32}\.tar\.gz$")
# Printed by virtualmin_remote_cleanup.yml when its writer probe refuses the removal.
ARCHIVE_BUSY_MARKER = "PRAHO_ARCHIVE_BUSY"
# Staged archive lifecycle (#428): the margin past the backup and transfer budgets before an armed
# record is due, how soon an uncertain dispatch is looked at, and how soon a failed removal retries.
STAGED_ARCHIVE_MARGIN = timedelta(minutes=15)
STAGED_ARCHIVE_UNCERTAIN_DELAY = timedelta(minutes=5)
STAGED_ARCHIVE_RETRY_DELAY = timedelta(minutes=15)
# A push the local playbook timeout ended: the node-side copy may still finish later (#428 v2.2 W4).
PUSH_TIMED_OUT = "the push timed out; a late copy may still land on the target"

# Cache keys for backup status
BACKUP_STATUS_CACHE_PREFIX = "virtualmin_backup_status_"
BACKUP_PROGRESS_CACHE_PREFIX = "virtualmin_backup_progress_"
CACHE_TIMEOUT = 3600  # 1 hour


class VirtualminBackupService:
    """
    🛡️ Critical: Virtualmin backup service for stateful data preservation.

    This service implements the missing functionality that makes "Cattle Not Pets"
    architecture actually work - preserving customer data across server replacements.
    """

    def __init__(self, server: VirtualminServer):
        self.server = server
        self._s3_client = None
        self._backup_bucket = None
        self._chain_step_state: str | None = None
        # The standalone archive this backup has a StagedArchiveCleanup record for (#428).
        self._armed_archive: str | None = None
        self._transfer_budget: int | None = None

    def _call_checked(
        self,
        gateway: VirtualminGateway,
        program: str,
        params: dict[str, Any],
        timeout_seconds: int,
        *,
        deadline: float | None = None,
    ) -> Result[dict[str, Any], str]:
        """Gateway call with the explicit-success discipline (no dead ok-branches)."""
        return self._call_settled(gateway, program, params, timeout_seconds, deadline=deadline)[0]

    def _call_settled(
        self,
        gateway: VirtualminGateway,
        program: str,
        params: dict[str, Any],
        timeout_seconds: int,
        *,
        deadline: float | None = None,
    ) -> tuple[Result[dict[str, Any], str], bool]:
        """``_call_checked`` plus whether a failure proves the program is not running on the node.

        Only two failures prove that: the program's own parsed rejection, and a request that never
        reached the panel (the gateway's own refusals before sending carry ``dispatched=False``).
        NOT_RETRIABLE alone does not: a TLS error can arrive during the long wait for the response
        while the program keeps running (#428 v2.1 C1).
        """
        if deadline is None:
            result = gateway.call(program, params, timeout_seconds=timeout_seconds)
        else:
            result = gateway.call(program, params, timeout_seconds=timeout_seconds, deadline=deadline)
        if result.is_err():
            error = result.unwrap_err()
            never_sent = (
                getattr(error, "dispatched", True) is False
                or isinstance(error, VirtualminUnreachableError)
                or retriability_of(result) is Retriability.RETRIABLE
            )
            retriability = retriability_of(result)
            if never_sent and retriability is Retriability.UNKNOWN:
                # Settled: nothing reached the panel, so it is provably not applied. A refusal that
                # already says NOT_RETRIABLE (the hardening fence, a missing credential) keeps it.
                retriability = Retriability.RETRIABLE
            return Err(f"{program} failed: {error}", retriability=retriability), never_sent
        response = result.unwrap()
        if not response.success:
            rejection = explicit_rejection(response.raw_response)
            if rejection is None:
                # Uncertainty about a possibly-executed command — never definite.
                return Err(
                    f"{program} ambiguous: response could not be interpreted", retriability=Retriability.UNKNOWN
                ), False
            return Err(f"{program} rejected: {rejection}", retriability=Retriability.NOT_RETRIABLE), True
        if not has_explicit_success(response):
            return Err(
                f"{program} lacked an explicit synchronous success response", retriability=Retriability.UNKNOWN
            ), False
        return Ok(response.data), False

    def _backup_command_timeout(self) -> int:
        return SettingsService.get_integer_setting("provisioning.migration_backup_timeout_seconds", 1800)

    def _transfer_timeout(self) -> int:
        """The transfer budget, read once per backup: the record's due time, the spool reservation and
        the fetch playbook all use the same value, so a setting changed mid-backup cannot split them."""
        budget = getattr(self, "_transfer_budget", None)
        if budget is None:
            budget = SettingsService.get_integer_setting("provisioning.migration_transfer_timeout_seconds", 3600)
            self._transfer_budget = budget
        return budget

    # ---- staged archive lifecycle (#428; docs/domain/virtualmin-incremental-contract.md) ----------
    # A standalone archive is armed (recorded) before backup-domain is sent and disarmed before it
    # is verified or published. A certain failure removes it at once; an uncertain one leaves the
    # record for staged_archive_cleanup, which removes it once the node proves no writer holds it.

    def _dispatch_standalone_backup(
        self, gateway: VirtualminGateway, params: dict[str, Any], archive_name: str
    ) -> Result[dict[str, Any], str]:
        """Arm the archive's record, then send backup-domain under the deadline the record allows for."""
        from .virtualmin_migration_models import StagedArchiveCleanup  # noqa: PLC0415  # Circular

        timeout = self._backup_command_timeout()
        # The gateway refuses to send once this deadline has passed, so a dispatcher stalled past
        # it never starts a writer the sweep could race; the record is due only after it.
        deadline = time.perf_counter() + timeout
        due_at = timezone.now() + timedelta(seconds=timeout + self._transfer_timeout()) + STAGED_ARCHIVE_MARGIN
        try:
            StagedArchiveCleanup.objects.update_or_create(
                server=self.server, archive_name=archive_name, defaults={"due_at": due_at, "last_error": ""}
            )
        except (DatabaseError, InterfaceError) as error:
            logger.exception("🔥 [Backup] Staged archive record not written for %s; nothing sent", archive_name)
            return Err(
                f"The staged archive could not be recorded; backup not dispatched ({error})",
                retriability=Retriability.NOT_RETRIABLE,
            )
        self._armed_archive = archive_name
        result, settled = self._call_settled(gateway, "backup-domain", params, timeout, deadline=deadline)
        if result.is_err():
            if settled:
                self._discard_staged(archive_name)
            else:
                self._defer_staged(archive_name, STAGED_ARCHIVE_UNCERTAIN_DELAY, str(result.unwrap_err()))
        return result

    def _defer_staged(self, archive_name: str, delay: timedelta, reason: str) -> None:
        """Leave the archive to the sweep, due after ``delay``; a claimed record is the sweep's already."""
        from .virtualmin_migration_models import StagedArchiveCleanup  # noqa: PLC0415  # Circular

        fields = {"due_at": timezone.now() + delay, "last_error": reason[:2000]}
        try:
            with transaction.atomic():
                rows = StagedArchiveCleanup.objects.filter(
                    server=self.server, archive_name=archive_name, claim_token__isnull=True
                ).update(**fields, updated_at=timezone.now())
                if rows == 0:
                    StagedArchiveCleanup.objects.get_or_create(
                        server=self.server, archive_name=archive_name, defaults=fields
                    )
        except (DatabaseError, InterfaceError):
            logger.exception("🔥 [Backup] Staged archive %s could not be left to the sweep", archive_name)
            return
        logger.warning("⚠️ [Backup] Staged archive %s left for cleanup: %s", archive_name, reason)

    def _discard_staged(self, archive_name: str) -> str:
        """Remove a staged archive whose writer has finished; returns a warning when it may remain.

        An armed (standalone) archive keeps its record when the removal fails, and every removal
        of an armed name asks the node to refuse while a writer runs, so a misread outcome only
        defers. A chain archive has no record: its failure is reported to the operator instead.
        """
        from .virtualmin_migration_models import StagedArchiveCleanup  # noqa: PLC0415  # Circular

        armed = getattr(self, "_armed_archive", None) == archive_name
        try:
            removed = self.remove_staged_archive(archive_name, refuse_while_writing=armed)
        except Exception as error:
            removed = Err(f"cleanup raised: {error}", retriability=Retriability.UNKNOWN)
        if removed.is_ok():
            if armed:
                try:
                    StagedArchiveCleanup.objects.filter(server=self.server, archive_name=archive_name).delete()
                except (DatabaseError, InterfaceError):
                    # The archive is gone; a record left behind only costs the sweep one idle removal.
                    logger.exception("🔥 [Backup] Record of removed archive %s not dropped", archive_name)
            return ""
        if armed:
            self._defer_staged(archive_name, STAGED_ARCHIVE_RETRY_DELAY, str(removed.unwrap_err()))
            return ""
        warning = f"staged archive cleanup failed for {archive_name}: {removed.unwrap_err()}"
        logger.warning("⚠️ [Backup] %s on %s", warning, self.server.hostname)
        return warning

    def _disarm_staged(self, archive_name: str) -> bool:
        """Drop the record before publication; False means the name must not be published.

        Exactly one never-claimed row must go. No row means a cleanup finished; a claim (even a
        released one) means a cleanup may have removed the archive: either way the node copy is
        not what was fetched any more, so the backup fails rather than publish (#428 v2.2 C1).
        """
        from .virtualmin_migration_models import StagedArchiveCleanup  # noqa: PLC0415  # Circular

        try:
            with transaction.atomic():
                row = (
                    StagedArchiveCleanup.objects.select_for_update()
                    .filter(server=self.server, archive_name=archive_name)
                    .first()
                )
                if row is None or row.claim_token is not None or row.claimed_at is not None:
                    return False
                deleted, _ = StagedArchiveCleanup.objects.filter(
                    pk=row.pk, claim_token__isnull=True, claimed_at__isnull=True
                ).delete()
                return deleted == 1
        except (DatabaseError, InterfaceError):
            logger.exception("🔥 [Backup] Staged archive record for %s could not be dropped", archive_name)
            return False
        finally:
            self._armed_archive = None

    def _extend_staged_due(self, archive_name: str, transfer_timeout: int) -> bool:
        """Push the due time past the fetch's own budget; False when a cleanup has claimed the name."""
        from .virtualmin_migration_models import StagedArchiveCleanup  # noqa: PLC0415  # Circular

        due_at = timezone.now() + timedelta(seconds=transfer_timeout + 300) + STAGED_ARCHIVE_MARGIN
        try:
            return (
                StagedArchiveCleanup.objects.filter(
                    server=self.server, archive_name=archive_name, claim_token__isnull=True, claimed_at__isnull=True
                ).update(due_at=due_at, updated_at=timezone.now())
                == 1
            )
        except (DatabaseError, InterfaceError):
            logger.exception("🔥 [Backup] Staged archive record for %s could not be extended", archive_name)
            return False

    def _execute_backup_by_type(
        self, config: BackupConfig, account: VirtualminAccount, backup_id: str, backup_metadata: dict[str, Any]
    ) -> Result[Any, str]:
        """Execute backup based on configuration type"""
        role_error = config.chain_role_error()
        if role_error is not None:
            return Err(role_error, retriability=Retriability.NOT_RETRIABLE)
        if config.chain_role != CHAIN_ROLE_STANDALONE:
            return self._execute_chain_backup(account, backup_id, backup_metadata, config)
        backup_type = config.backup_type
        if backup_type == "full":
            return self._execute_full_backup(account, backup_id, backup_metadata, config)
        elif backup_type == "config_only":
            return self._execute_config_backup(account, backup_id, backup_metadata, config)
        else:
            # Incremental backups were removed in #431 v1: the previous code
            # never passed the chosen base into the command and silently fell
            # back to full, stranding archives. Honest refusal until a real
            # incremental contract exists.
            return Err(f"Unsupported backup type: {backup_type}")

    def _backup_workflow_chain(  # noqa: C901, PLR0911, PLR0912  # Complexity: cohesive workflow
        self,
        account: VirtualminAccount,
        backup_id: str,
        backup_metadata: dict[str, Any],
        config: BackupConfig,
        note_sink: Callable[[dict[str, Any]], int] | None = None,
    ) -> Result[dict[str, Any], str]:
        """Execute the backup workflow as a chain of operations"""
        # Validate backup preconditions
        validation_result = self._validate_backup_preconditions(account)
        if validation_result.is_err():
            self._update_backup_progress(backup_id, "failed", 100)
            return Err(validation_result.unwrap_err())

        # Recorded before dispatch: verification expects members only for the
        # requested components the domain actually has (None keeps it strict).
        domain_features = self._domain_features(account)
        if domain_features is not None:
            backup_metadata["domain_features"] = domain_features

        # Stage boundary: a superseded runner must not dispatch remote work.
        if not self._owns_execution():
            return Err("Backup execution superseded; no remote work performed")

        if config.chain_role != CHAIN_ROLE_STANDALONE:
            prepared = self._prepare_chain_dispatch(account, config, backup_metadata, note_sink)
            if prepared.is_err():
                self._update_backup_progress(backup_id, "failed", 100)
                return Err(prepared.unwrap_err(), retriability=retriability_of(prepared))

        # Execute backup based on type
        backup_result = self._execute_backup_by_type(config, account, backup_id, backup_metadata)
        if backup_result.is_err():
            self._update_backup_progress(backup_id, "failed", 100)
            return Err(backup_result.unwrap_err(), retriability=retriability_of(backup_result))

        # The archive is written by the remote Virtualmin backup-domain API; it
        # lives on the node until the fetch playbook pulls it into the spool
        # (and deletes the remote temp copy after a validated transfer).
        backup_metadata["backup_path"] = backup_result.unwrap()
        backup_metadata["backup_location"] = "remote"
        backup_metadata["backup_host"] = self.server.hostname

        # Transport: remote node -> controller spool (checksum-evidenced).
        self._update_backup_progress(backup_id, "fetching", 70)
        fetch_result = self._fetch_archive_to_spool(backup_metadata)
        if fetch_result.is_err():
            self._update_backup_progress(backup_id, "failed", 100)
            return Err(fetch_result.unwrap_err(), retriability=retriability_of(fetch_result))

        # A chain archive is only evidence for the snapshot fingerprint the node step read
        # while making it; what the fetch delivered must be exactly that archive.
        vouched = backup_metadata.get("chain_remote_sha256")
        if vouched is not None and vouched != backup_metadata.get("checksum_sha256_remote"):
            self._release_spool_artifacts(backup_metadata)
            self._update_backup_progress(backup_id, "failed", 100)
            return Err(
                "The fetched archive is not the one the chain step vouched for; refusing to publish",
                retriability=Retriability.NOT_RETRIABLE,
            )

        try:
            # The record goes before verification or publication: a published name never has one,
            # and a name a cleanup has claimed is never published (#428).
            armed = getattr(self, "_armed_archive", None)
            if armed is not None and armed == str(backup_metadata["archive_name"]) and not self._disarm_staged(armed):
                self._update_backup_progress(backup_id, "failed", 100)
                return Err(
                    "The staged archive's cleanup claimed it during the fetch; archive not published",
                    retriability=Retriability.NOT_RETRIABLE,
                )

            # Verify backup integrity (local spool file vs the remote checksum).
            self._update_backup_progress(backup_id, "verifying", 85)
            verification_result = self._verify_backup_integrity(backup_id, backup_metadata)
            if verification_result.is_err():
                self._update_backup_progress(backup_id, "failed", 100)
                return Err(verification_result.unwrap_err())

            # Stage boundary: no publication after a takeover rotated our token.
            if not self._owns_execution():
                self._update_backup_progress(backup_id, "failed", 100)
                return Err("Backup execution superseded; archive not published")

            # Finalize the manifest BEFORE publishing: a metadata object in S3
            # must never claim in_progress or omit its checksum.
            backup_metadata["status"] = "completed"
            backup_metadata["completed_at"] = timezone.now().isoformat()

            # Upload to S3 with encryption (archive first, metadata LAST).
            self._update_backup_progress(backup_id, "uploading", 90)
            upload_result = self._upload_backup_to_s3(backup_id, backup_metadata)
            if upload_result.is_err():
                self._update_backup_progress(backup_id, "failed", 100)
                return upload_result
        finally:
            self._release_spool_artifacts(backup_metadata)

        # Finalize backup
        self._update_backup_progress(backup_id, "completed", 100)
        final_metadata = self._finalize_backup_metadata(backup_metadata, upload_result.unwrap())
        logger.info(f"Backup completed successfully: {backup_id}")
        return Ok(final_metadata)

    @audit_service_call("backup_domain")
    def backup_domain(
        self,
        account: VirtualminAccount,
        config: BackupConfig | None = None,
        progress_key: str | None = None,
        ownership: Callable[[], bool] | None = None,
        note_sink: Callable[[dict[str, Any]], int] | None = None,
    ) -> Result[dict[str, Any], str]:
        """
        Create comprehensive backup of Virtualmin domain.

        Args:
            account: Virtualmin account to backup
            backup_type: "full", "incremental", or "config_only"
            include_email: Include email stores and settings
            include_databases: Include MySQL/PostgreSQL databases
            include_files: Include web files and uploads
            include_ssl: Include SSL certificates and keys

        Returns:
            Result with backup metadata or error message
        """
        if config is None:
            config = BackupConfig()

        logger.info(f"Starting {config.backup_type} backup for account {account.domain}")

        try:
            # Initialize backup session; progress is keyed by the caller's key
            # (the job id) when provided so the status page can follow it.
            backup_id = self._generate_backup_id(account)
            self._progress_key: str | None = progress_key or backup_id
            self._ownership = ownership
            self._transfer_budget = None
            backup_metadata = self._initialize_backup_metadata(account, config.backup_type, backup_id, config)
            self._update_backup_progress(backup_id, "initializing", 0)

            # Execute backup workflow
            workflow = self._backup_workflow_chain(account, backup_id, backup_metadata, config, note_sink)
            if config.chain_role != CHAIN_ROLE_STANDALONE and workflow.is_err():
                return self._settle_chain_error(workflow)
            return workflow

        except Exception as e:
            logger.error(f"Backup failed for account {account.domain}: {e}")
            if "backup_id" in locals():
                self._update_backup_progress(backup_id, "failed", 100)
            return Err(f"Backup operation failed: {e!s}")
        finally:
            self._progress_key = None
            self._ownership = None
            self._chain_step_state = None
            self._armed_archive = None
            self._transfer_budget = None

    def _settle_chain_error(self, failure: Result[dict[str, Any], str]) -> Result[dict[str, Any], str]:
        """Keep UNKNOWN only for an error that leaves the node step itself uncertain.

        The job layer parks a chain job in attention (keeping the account exclusion) on
        UNKNOWN. That must mean "a dispatched node step may still be running or may have
        changed the snapshot", not "something after or before it failed vaguely": a
        precondition failure dispatched nothing, and a transport or publication failure
        after a conclusive step leaves chain state fully known.
        """
        if (
            retriability_of(failure) is Retriability.UNKNOWN
            and getattr(self, "_chain_step_state", None) != "dispatched"
        ):
            return Err(failure.unwrap_err(), retriability=Retriability.NOT_RETRIABLE)
        return failure

    def _owns_execution(self) -> bool:
        """Stage-boundary ownership check; True when no fencing was requested."""
        checker = getattr(self, "_ownership", None)
        return True if checker is None else bool(checker())

    @monitor_performance(max_duration_seconds=600, alert_threshold=120)
    @audit_service_call("restore_domain")
    def restore_domain(  # noqa: PLR0913  # Execution-context seams (job id, fencing, evidence sink)
        self,
        account: VirtualminAccount,
        config: RestoreConfig,
        target_server: VirtualminServer | None = None,
        progress_key: str | None = None,
        ownership: Callable[[], bool] | None = None,
        note_sink: Callable[[dict[str, Any]], int] | None = None,
        quota_parent_job: VirtualminProvisioningJob | None = None,
    ) -> Result[dict[str, Any], str]:
        """Restore a domain from a published backup (transport-based, fail-closed).

        Ambiguous remote outcomes return Err with UNKNOWN retriability — the
        job layer parks those for operator attention instead of failing them.
        """
        target_server = target_server or self.server
        logger.info(f"Starting restore for account {account.domain} from backup {config.backup_id}")
        restore_id = self._generate_restore_id(account, config.backup_id)
        self._progress_key = progress_key or restore_id
        self._ownership = ownership
        self._quota_parent_job = quota_parent_job
        try:
            if refusal := restore_destination_refusal(account, target_server, force=config.force_restore):
                return Err(refusal, retriability=Retriability.NOT_RETRIABLE)
            from .hosting_notification_completion import verify_lifecycle_notification_policy  # noqa: PLC0415

            mail = verify_lifecycle_notification_policy(
                account, native_server=target_server, parent_job=quota_parent_job
            )
            if mail.is_err():
                # No archive was issued: this is a definite precondition refusal.
                return Err(mail.unwrap_err(), retriability=Retriability.NOT_RETRIABLE)
            self._update_restore_progress(restore_id, "initializing", 0)
            if config.differential_backup_id or config.managed_single:
                from .virtualmin_pair_restore import restore_pair  # noqa: PLC0415  # Circular

                return restore_pair(self, account, config, target_server, restore_id, note_sink)
            return self._restore_workflow(account, config, target_server, restore_id, note_sink)
        except Exception as e:
            logger.error(f"Restore failed for account {account.domain}: {e}")
            self._update_restore_progress(restore_id, "failed", 100)
            return Err(f"Restore operation failed: {e!s}")
        finally:
            self._progress_key = None
            self._ownership = None
            self._quota_parent_job = None

    def _restore_workflow(  # noqa: C901, PLR0911, PLR0912, PLR0915  # Distinct fail-closed gates
        self,
        account: VirtualminAccount,
        config: RestoreConfig,
        target_server: VirtualminServer,
        restore_id: str,
        note_sink: Callable[[dict[str, Any]], int] | None,
    ) -> Result[dict[str, Any], str]:
        from .spool import release_spool_reservation  # noqa: PLC0415

        if not (config.restore_email and config.restore_databases and config.restore_files and config.restore_ssl):
            return Err(
                "Component-selective restore is not supported yet; all components must be enabled",
                retriability=Retriability.NOT_RETRIABLE,
            )

        # Download the archive + manifest into the spool (checksum-mandatory).
        self._update_restore_progress(restore_id, "downloading", 10)
        download = self._download_backup_to_spool(config.backup_id)
        if download.is_err():
            return Err(download.unwrap_err(), retriability=retriability_of(download))
        spool_path, metadata = download.unwrap()
        archive_name = str(metadata["archive_name"])
        remote_pushed = False
        push_timed_out = False
        # C3 fail-safe: an EXCEPTION after the push must NOT delete the pushed
        # archive — it is the operator's reconciliation artifact.
        determinate = False
        try:
            # Authorization: the backup must belong to THIS account and domain.
            if str(metadata.get("praho_service_id")) != str(account.service_id):
                return Err(
                    "Backup does not belong to this account's service; restore refused",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            if str(metadata.get("domain")) != account.domain:
                return Err(
                    "Backup domain does not match the target account; restore refused",
                    retriability=Retriability.NOT_RETRIABLE,
                )

            lineage_refusal = manifest_restore_refusal(metadata)
            if lineage_refusal is not None:
                return Err(lineage_refusal, retriability=Retriability.NOT_RETRIABLE)

            try:
                prepare_restore_params(
                    account,
                    target_server,
                    Path(spool_path),
                    metadata,
                    source=f"{REMOTE_ARCHIVE_DIR}/{archive_name}",
                    force=config.force_restore,
                    restore_configuration=True,
                )
            except (ValidationError, ValueError, OSError, tarfile.TarError) as error:
                return Err(str(error), retriability=Retriability.NOT_RETRIABLE)

            # Target ownership/state gate (force can NEVER override ownership).
            self._update_restore_progress(restore_id, "verifying_target", 25)
            gate = self._target_domain_gate(target_server, account, force=config.force_restore)
            if gate.is_err():
                return Err(gate.unwrap_err(), retriability=retriability_of(gate))
            domain_exists = gate.unwrap()

            # Safety backup of the live target BEFORE any destructive dispatch.
            if domain_exists:
                self._update_restore_progress(restore_id, "safety_backup", 35)
                # Standalone: the safety copy must not become the differential
                # base. (The restore that follows deletes the base anyway; see
                # the contract doc, Q8.)
                safety = VirtualminBackupService(target_server).backup_domain(
                    account=account,
                    config=BackupConfig(chain_role=CHAIN_ROLE_STANDALONE),
                    ownership=self._ownership,
                )
                if safety.is_err():
                    return Err(
                        f"Pre-restore safety backup failed: {safety.unwrap_err()}",
                        retriability=Retriability.NOT_RETRIABLE,
                    )
                safety_id = str(safety.unwrap().get("backup_id", ""))
                # The safety backup id is the operator's way back: a note that reached no row
                # (the runner was superseded) means no destructive step may follow.
                if note_sink is not None and note_sink({"safety_backup_id": safety_id}) == 0:
                    return Err(
                        "Restore execution superseded; the safety backup was not recorded",
                        retriability=Retriability.NOT_RETRIABLE,
                    )
            else:
                safety_id = ""

            if not self._owns_execution():
                return Err(
                    "Restore execution superseded; no destructive work performed",
                    retriability=Retriability.NOT_RETRIABLE,
                )

            # Push the archive to the target node. An attempted push, failed or raised, may still
            # have left a copy there (#428): it is removed with the other determinate outcomes.
            self._update_restore_progress(restore_id, "pushing", 55)
            if not self._forget_staged_record(target_server, archive_name):
                return Err(
                    "A cleanup record for the archive name could not be dropped; nothing pushed",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            remote_pushed = True
            push = self._attempt_push(target_server, archive_name, str(metadata["checksum_sha256"]))
            if push.is_err():
                determinate = True  # nothing destructive was issued
                push_timed_out = PUSH_TIMED_OUT in str(push.unwrap_err())
                return Err(push.unwrap_err(), retriability=retriability_of(push))

            # Staleness re-check immediately before the destructive call.
            regate = self._target_domain_gate(target_server, account, force=config.force_restore)
            if regate.is_err():
                determinate = True  # nothing destructive was issued
                return Err(
                    f"Pre-restore re-check failed: {regate.unwrap_err()}", retriability=Retriability.NOT_RETRIABLE
                )
            # W1: a domain that APPEARED during the transfer never got its safety
            # backup — refuse rather than overwrite it.
            if regate.unwrap() and not domain_exists:
                determinate = True
                return Err(
                    "Target domain appeared during the transfer and has no safety backup; restore refused",
                    retriability=Retriability.NOT_RETRIABLE,
                )

            if not self._owns_execution():
                return Err(
                    "Restore execution superseded; no destructive work performed",
                    retriability=Retriability.NOT_RETRIABLE,
                )

            # The one destructive call, explicit-success required.
            try:
                params = prepare_restore_params(
                    account,
                    target_server,
                    Path(spool_path),
                    metadata,
                    source=f"{REMOTE_ARCHIVE_DIR}/{archive_name}",
                    force=config.force_restore,
                    restore_configuration=True,
                )
            except (ValidationError, ValueError, OSError, tarfile.TarError) as error:
                determinate = True
                return Err(str(error), retriability=Retriability.NOT_RETRIABLE)
            # Customer SFTP off this account on the node, confirmed, before anything destructive (#787, plan 3.6a).
            from .sftp_push import fence_account_sftp  # noqa: PLC0415 -- app cycle

            fenced = fence_account_sftp(account, target_server)
            if fenced.is_err():
                determinate = True  # nothing destructive ran; an uncertain fence parks the job for attention
                return Err(f"SFTP fence before restore: {fenced.unwrap_err()}", retriability=retriability_of(fenced))
            if not self._owns_execution():  # the fence's RPCs outlasted this runner's claim
                return Err(
                    "Restore execution superseded; no destructive work performed",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            self._update_restore_progress(restore_id, "restoring", 70)
            if not self._mark_restore_limits_issued():
                determinate = True
                return Err(
                    "Restore resource dispatch authority changed before native execution",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            gateway = VirtualminGateway(VirtualminConfig(server=target_server))
            restore_result, settled = self._call_settled(
                gateway,
                "restore-domain",
                params,
                self._backup_command_timeout(),
            )
            if restore_result.is_err():
                # Only a parsed rejection or a request never sent proves restore-domain did not run;
                # anything else (a TLS error during the wait included) is uncertain (#428 v2.2 W3).
                determinate = settled
                return Err(
                    f"Restore failed: {restore_result.unwrap_err()}",
                    retriability=retriability_of(restore_result) if settled else Retriability.UNKNOWN,
                )

            # Post-restore verification (uncertainty here is NOT a definite failure).
            self._update_restore_progress(restore_id, "verifying", 90)
            from .virtualmin_restore_policy import is_source_rollback  # noqa: PLC0415 -- app cycle

            verify = self._verify_restored_domain(target_server, account, source_rollback=is_source_rollback(params))
            if verify.is_err():
                return Err(
                    f"Restore issued but could not be verified: {verify.unwrap_err()}",
                    retriability=Retriability.UNKNOWN,
                )

            determinate = True
            # Verification may have recorded the account suspended (a domain it disabled): read that, not the copy.
            account.refresh_from_db(fields=["status"])
            if not domain_exists:
                # Recreated from nothing: the archive carries the customer domain only, so its
                # account name goes back with the account's own state (ADR-0061 P1.7).
                from .account_hostname_lifecycle import ensure_on_recreated_node  # noqa: PLC0415  # Circular

                named = ensure_on_recreated_node(account, target_server, enabled=account.status == "active")
                if named.is_err():
                    logger.warning(
                        "⚠️ [Restore] Account name not ensured on %s: %s", target_server.hostname, named.unwrap_err()
                    )
            self._update_restore_progress(restore_id, "completed", 100)
            return Ok(
                {
                    "restore_id": restore_id,
                    "backup_id": config.backup_id,
                    "safety_backup_id": safety_id,
                    "domain": account.domain,
                    "completed_at": timezone.now().isoformat(),
                }
            )
        finally:
            # Spool copy is re-downloadable from S3 — always remove + release.
            try:
                Path(spool_path).unlink(missing_ok=True)
            except OSError:
                logger.warning("⚠️ [Restore] Spool cleanup failed for %s", spool_path)
            release_spool_reservation(archive_name)
            # The pushed remote archive is removed only on DETERMINATE outcomes;
            # an uncertain restore keeps it for operator reconciliation.
            if remote_pushed and determinate:
                # A runner that lost the job never removes a pushed name: the new owner pushes the
                # same published name and may already have done so (#428).
                if not self._owns_execution():
                    self._note_staged_left(note_sink, [archive_name])
                else:
                    removed = self._cleanup_remote_archive(target_server, archive_name)
                    if not removed or push_timed_out:
                        self._note_staged_left(note_sink, [archive_name])
            elif remote_pushed and self._owns_execution():
                # Kept on purpose for reconciliation: the job says exactly what is on the target.
                self._note_staged_left(note_sink, [archive_name])

    def _target_domain_gate(
        self, target_server: VirtualminServer, account: VirtualminAccount, *, force: bool
    ) -> Result[bool, str]:
        """Fail-closed target inspection. Ok(True)=live domain, Ok(False)=absent."""
        from .virtualmin_migration_service import list_migration_domains  # noqa: PLC0415

        gateway = VirtualminGateway(VirtualminConfig(server=target_server))
        listing = list_migration_domains(gateway)
        if listing.is_err():
            return Err(f"Target listing failed: {listing.unwrap_err()}", retriability=Retriability.NOT_RETRIABLE)
        rows = [row for row in listing.unwrap() if row["domain"] == account.domain]
        if not rows:
            return Ok(False)
        row = rows[0]
        if not row["username"] or row["username"] != account.virtualmin_username:
            return Err(
                "Target domain exists with unknown or foreign ownership; restore refused regardless of force",
                retriability=Retriability.NOT_RETRIABLE,
            )
        if row["enabled"] is None:
            return Err(
                "Target domain state is unverifiable; restore refused regardless of force",
                retriability=Retriability.NOT_RETRIABLE,
            )
        if not force:
            return Err(
                "Target domain is live; restoring would overwrite current data — enable force restore to override",
                retriability=Retriability.NOT_RETRIABLE,
            )
        return Ok(True)

    def _push_archive_to_target(
        self, target_server: VirtualminServer, archive_name: str, expected_sha256: str
    ) -> Result[None, str]:
        from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415  # Circular

        transfer_timeout = SettingsService.get_integer_setting("provisioning.migration_transfer_timeout_seconds", 3600)
        variables: dict[str, Any] = {
            "archive_name": archive_name,
            "spool_dir": str(self._spool_dir()),
            "expected_sha256": expected_sha256,
        }
        result = AnsibleService().run_server_playbook(
            target_server, "virtualmin_backup_push.yml", variables, timeout_seconds=transfer_timeout
        )
        if result.is_err() or not result.unwrap().success:
            if result.is_ok() and getattr(result.unwrap(), "return_code", None) == -1:
                detail = PUSH_TIMED_OUT
            else:
                detail = result.unwrap_err() if result.is_err() else "playbook reported failure or timed out"
            return Err(f"Backup archive push failed: {detail}", retriability=Retriability.NOT_RETRIABLE)
        return Ok(None)

    def _attempt_push(
        self, target_server: VirtualminServer, archive_name: str, expected_sha256: str
    ) -> Result[None, str]:
        """The push, with a raised exception read as a failed push: the caller still cleans up."""
        try:
            return self._push_archive_to_target(target_server, archive_name, expected_sha256)
        except Exception as error:
            logger.exception("🔥 [Restore] Push of %s to %s raised", archive_name, target_server.hostname)
            return Err(f"Backup archive push failed: {error}", retriability=Retriability.NOT_RETRIABLE)

    def _forget_staged_record(self, target_server: VirtualminServer, archive_name: str) -> bool:
        """Drop any cleanup record of a name before it is pushed, so no sweep touches a pushed copy."""
        from .virtualmin_migration_models import StagedArchiveCleanup  # noqa: PLC0415  # Circular

        try:
            StagedArchiveCleanup.objects.filter(server=target_server, archive_name=archive_name).delete()
        except (DatabaseError, InterfaceError):
            logger.exception("🔥 [Restore] Cleanup record of %s not dropped; not pushing it", archive_name)
            return False
        return True

    @staticmethod
    def _note_staged_left(note_sink: Callable[[dict[str, Any]], int] | None, names: list[str]) -> None:
        """Record on the job what may remain on the target; published names are never deferred."""
        logger.error("🔥 [Restore] Pushed archive(s) may remain on the target: %s", ", ".join(names))
        if note_sink is None:
            return
        try:
            note_sink({"staged_archive_left": names})
        except Exception:
            logger.exception("🔥 [Restore] Could not record the archive(s) left on the target")

    def _mark_restore_limits_issued(self) -> bool:
        from .hosting_parent_limits import mark_parent_limits_issued  # noqa: PLC0415 -- Shared create/restore witness.

        parent = getattr(self, "_quota_parent_job", None)
        return True if parent is None else mark_parent_limits_issued(parent)

    def _verify_restored_domain(  # noqa: PLR0911 -- listing, ownership, limits, rollback and tenant outcomes
        self, target_server: VirtualminServer, account: VirtualminAccount, *, source_rollback: bool = False
    ) -> Result[None, str]:
        from .virtualmin_migration_service import list_migration_domains  # noqa: PLC0415

        gateway = VirtualminGateway(VirtualminConfig(server=target_server))
        listing = list_migration_domains(gateway)
        if listing.is_err():
            return Err(listing.unwrap_err())
        rows = [row for row in listing.unwrap() if row["domain"] == account.domain]
        if len(rows) != 1 or rows[0]["username"] != account.virtualmin_username:
            return Err("restored domain missing or owner mismatch on the target listing")
        from .hosting_limit_execution import ensure_managed_limits  # noqa: PLC0415 -- Archive completion barrier.

        repaired = ensure_managed_limits(
            account,
            parent_job=getattr(self, "_quota_parent_job", None),
            native_server=target_server,
        )
        if repaired.is_err():
            if source_rollback:
                return Err(repaired.unwrap_err(), retriability=Retriability.UNKNOWN)
            # The restored content is kept for review, but does not serve without its limits while it waits.
            contained = self._hold_restored(target_server, account, repaired.unwrap_err())
            suffix = "" if contained else " (the domain could not be disabled: contain it by hand)"
            return Err(repaired.unwrap_err() + suffix, retriability=Retriability.UNKNOWN)
        if source_rollback:
            # An acknowledged source's in-place rollback (ADR-0060) restores the account the node already served, on
            # a node that is no destination and carries no tenant program; its own contract was checked at admission.
            logger.info("⏭️ [Restore] %s: in-place source rollback, no tenant verification", account.domain)
            return Ok(None)
        from .tenant_verification import restore_operation, verify_account_tenancy  # noqa: PLC0415 -- app cycle

        # A restored account (active or suspended) is held to the tenant baseline before the restore completes.
        tenancy = verify_account_tenancy(target_server, account.domain, restore_operation(account, target_server))
        if tenancy.is_err():
            transient = getattr(tenancy, "retriability", None) is Retriability.RETRIABLE
            # The restored content is kept for review, but does not serve while it waits.
            contained = self._hold_restored(target_server, account, tenancy.unwrap_err(), hold=not transient)
            own_node = VirtualminAccount.objects.filter(pk=account.pk, server_id=target_server.pk).exists()
            if transient and contained and own_node:
                # The node could not judge it yet: the restore stands, the account waits disabled, and the reconcile
                # brings it back only through the gated enable, which verifies it (and holds it on a refusal).
                from .virtualmin_tasks import schedule_reconcile_recheck  # noqa: PLC0415 -- app cycle

                if account.service_id:
                    schedule_reconcile_recheck(str(account.service_id))
                return Ok(None)
            suffix = "" if contained else " (the domain could not be disabled: contain it by hand)"
            return Err(tenancy.unwrap_err() + suffix, retriability=Retriability.UNKNOWN)
        return Ok(None)

    @staticmethod
    def _hold_restored(
        target_server: VirtualminServer, account: VirtualminAccount, refusal: str, *, hold: bool = True
    ) -> bool:
        """Disable a restored domain that is not cleared to serve, hold it, and record what the node now shows.

        The hold (ADR-0078) makes its next enable verify first while disabled; a confirmed disable is recorded as the
        suspended state it is, so reconcile and unsuspend do not take it for a live, converged account.
        """
        from .tenant_verification import set_tenant_hold, tenant_hold_message  # noqa: PLC0415 -- app cycle
        from .virtualmin_service import contain_unverified_domain  # noqa: PLC0415 -- app cycle

        contained = contain_unverified_domain(target_server, account.domain)
        # A restore onto another node says nothing about the account where it lives: that node's domain is disabled,
        # and the account's own hold and status stay as they are.
        if not VirtualminAccount.objects.filter(pk=account.pk, server_id=target_server.pk).exists():
            return contained
        if hold:
            set_tenant_hold(account.pk, refusal)
        if contained:
            VirtualminAccount.objects.filter(pk=account.pk, server_id=target_server.pk).update(  # fsm-bypass: observed
                status="suspended", status_message=tenant_hold_message(refusal), updated_at=timezone.now()
            )
            from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

            sftp_account_changed(account)
        return contained

    def _cleanup_remote_archive(self, target_server: VirtualminServer, archive_name: str) -> bool:
        """Checked removal of a pushed archive from the target; True only when it is confirmed gone.

        Never raises, so a cleanup failure can never replace the restore's own outcome.
        """
        try:
            removed = VirtualminBackupService(target_server).remove_staged_archive(archive_name)
        except Exception:
            logger.exception("🔥 [Restore] Remote archive cleanup raised for %s", archive_name)
            return False
        if removed.is_err():
            logger.error(
                "🔥 [Restore] Remote archive cleanup failed for %s on %s: %s",
                archive_name,
                target_server.hostname,
                removed.unwrap_err(),
            )
            return False
        return True

    def remove_staged_archive(self, archive_name: str, *, refuse_while_writing: bool = False) -> Result[None, str]:
        """Remove one staged archive and its sidecars from this server's private staging directory.

        ``refuse_while_writing`` makes the node keep the files while any backup writer may still
        hold them (#428); that refusal is RETRIABLE, since nothing was removed.
        """
        from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415  # Circular

        if not _ARCHIVE_NAME_RE.match(archive_name):
            return Err("Not a PRAHO archive name; nothing removed", retriability=Retriability.NOT_RETRIABLE)
        variables: dict[str, Any] = {"archive_name": archive_name}
        if refuse_while_writing:
            variables["refuse_while_writing"] = True
        result = AnsibleService().run_server_playbook(
            self.server, "virtualmin_remote_cleanup.yml", variables, timeout_seconds=300
        )
        if result.is_err():
            return Err(str(result.unwrap_err()), retriability=retriability_of(result))
        run = result.unwrap()
        if not run.success:
            if refuse_while_writing and ARCHIVE_BUSY_MARKER in str(getattr(run, "stdout", "")):
                return Err(
                    "The staged archive is still in use by a backup writer; nothing removed",
                    retriability=Retriability.RETRIABLE,
                )
            return Err("The cleanup playbook failed on the node", retriability=Retriability.UNKNOWN)
        return Ok(None)

    def list_backups(
        self, account: VirtualminAccount | None = None, backup_type: str | None = None, max_age_days: int | None = None
    ) -> Result[list[dict[str, Any]], str]:
        """List available backups with filtering options."""
        if max_age_days is None:
            max_age_days = SettingsService.get_integer_setting(
                "provisioning.backup_retention_days", _DEFAULT_BACKUP_RETENTION_DAYS
            )
        try:
            s3_client = self._get_s3_client()
            bucket_name = self._get_backup_bucket()

            # #431: the account filter is applied to metadata below, NOT to the S3 prefix.
            # Archives and metadata are stored under virtualmin-backups/{backup_id}/, so a
            # domain-scoped prefix ("virtualmin-backups/{domain}/") matched no key at all and
            # an account-scoped list always returned zero backups — indistinguishable from
            # "this account has no backups". Keeping the existing key layout means archives
            # already in S3 stay listable; the cost is O(all retained metadata) GETs per
            # account-scoped list (acceptable while buckets are small; a by-service metadata
            # index under virtualmin-backups/by-service/{service_id}/ is the structural fix
            # if that ever hurts).
            prefix = "virtualmin-backups/"

            # List objects from S3
            paginator = s3_client.get_paginator("list_objects_v2")
            pages = paginator.paginate(Bucket=bucket_name, Prefix=prefix)

            backups = []
            cutoff_date = timezone.now() - timedelta(days=max_age_days)

            for page in pages:
                for obj in page.get("Contents", []):
                    if obj["Key"].endswith(".json"):  # Metadata files
                        try:
                            # Get metadata
                            metadata_obj = s3_client.get_object(Bucket=bucket_name, Key=obj["Key"])
                            metadata = json.loads(metadata_obj["Body"].read())

                            # Apply filters. Account identity is the STABLE service id, never
                            # the domain: a primary-domain rename would hide the account's own
                            # earlier backups, and a domain released by customer A and later
                            # registered by customer B must not surface A's archives in B's
                            # list (the restore view trusts this list — a domain match would
                            # let A's archive be restored into B's account). Metadata without
                            # a service id is unattributable and fails closed. str() both
                            # sides: JSON round-trips UUIDs as strings.
                            if account:
                                metadata_sid = metadata.get("praho_service_id")
                                if metadata_sid is None or str(metadata_sid) != str(account.service_id):
                                    continue

                            if backup_type and metadata.get("backup_type") != backup_type:
                                continue

                            backup_date = datetime.fromisoformat(metadata["created_at"])
                            if backup_date < cutoff_date:
                                continue

                            backups.append(metadata)

                        except Exception as e:
                            logger.warning(f"Failed to parse backup metadata {obj['Key']}: {e}")

            # Retention extends the base: a base outlives its age while a retained differential
            # names it, because the differential cannot be restored without it.
            self._extend_retention_to_bases(s3_client, bucket_name, backups, account, backup_type)

            # Sort by creation date (newest first)
            backups.sort(key=lambda x: x["created_at"], reverse=True)

            return Ok(backups)

        except Exception as e:
            logger.error(f"Failed to list backups: {e}")
            return Err(f"Failed to list backups: {e!s}")

    def _read_manifest(self, s3_client: Any, bucket_name: str, key: str) -> Result[dict[str, Any], str]:
        """One manifest from storage; anything unreadable is an Err (deletion decisions fail closed)."""
        try:
            parsed = json.loads(s3_client.get_object(Bucket=bucket_name, Key=key)["Body"].read())
        except Exception as error:
            return Err(f"manifest {key} could not be read: {error}")
        if not isinstance(parsed, dict):
            return Err(f"manifest {key} is not an object")
        return Ok(parsed)

    def read_manifest(self, backup_id: str) -> Result[dict[str, Any], str]:
        """A published backup's manifest by id (no list filters); Err when unreadable."""
        try:
            return self._read_manifest(
                self._get_s3_client(), self._get_backup_bucket(), f"virtualmin-backups/{backup_id}/metadata.json"
            )
        except Exception as error:
            return Err(f"manifest for {backup_id} could not be read: {error}")

    def _differentials_naming(self, s3_client: Any, bucket_name: str, base_id: str) -> Result[list[str], str]:
        """Every stored differential that names ``base_id``, found WITHOUT any list filter.

        Account, age and type filters belong to listings; a lineage question must see every
        manifest, so one that cannot be read or understood is an Err, not "no lineage".
        """
        naming: list[str] = []
        paginator = s3_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name, Prefix="virtualmin-backups/"):
            for obj in page.get("Contents", []):
                if not obj["Key"].endswith(".json"):
                    continue
                manifest = self._read_manifest(s3_client, bucket_name, obj["Key"])
                if manifest.is_err():
                    return Err(manifest.unwrap_err())
                role = manifest_lineage_role(manifest.unwrap())
                if role.is_err():
                    return Err(f"{obj['Key']}: {role.unwrap_err()}")
                if role.unwrap() == CHAIN_ROLE_DIFFERENTIAL and manifest.unwrap().get("base_backup_id") == base_id:
                    naming.append(str(manifest.unwrap().get("backup_id", obj["Key"])))
        return Ok(naming)

    @staticmethod
    def _deletion_pin(backup_id: str, account: VirtualminAccount | None) -> str | None:
        """Why a backup may not be deleted right now (an active restore or the live chain base), or None."""
        from .virtualmin_migration_models import ACTIVE_JOB_STATUSES  # noqa: PLC0415
        from .virtualmin_models import VirtualminProvisioningJob  # noqa: PLC0415

        pinned = VirtualminProvisioningJob.objects.filter(
            operation="restore_domain", status__in=ACTIVE_JOB_STATUSES
        ).filter(
            models.Q(parameters__backup_id=backup_id)
            | models.Q(parameters__base_backup_id=backup_id)
            | models.Q(parameters__differential_backup_id=backup_id)
            # The safety backup taken before a restore is the only way back from a half-restored domain.
            | models.Q(parameters__safety_backup_id=backup_id)
        )
        if pinned.exists():
            return f"Backup {backup_id} is named by a restore that has not finished"
        from .virtualmin_migration_models import VirtualminMigration  # noqa: PLC0415

        recoveries = VirtualminMigration.objects.filter(contract="recovery").exclude(
            status__in=("completed", "failed", "rolled_back")
        )
        if any(backup_id in row.barrier_state.get("recovery_backups", []) for row in recoveries.iterator()):
            return f"Backup {backup_id} is pinned by an unfinished node recovery"
        if account is not None and account.restore_hold_safety_backup_id == backup_id:
            return f"Backup {backup_id} is the safety backup of a half-restored domain; resolve the hold first"
        if (
            account is not None
            and account.chain_base is not None
            and str((account.chain_base.result or {}).get("backup_id", "")) == backup_id
        ):
            return f"Backup {backup_id} is the live base of the account's differential chain"
        return None

    def _extend_retention_to_bases(
        self,
        s3_client: Any,
        bucket_name: str,
        backups: list[dict[str, Any]],
        account: VirtualminAccount | None,
        backup_type: str | None,
    ) -> None:
        """Append, in place, the base of every listed differential that expired on its own age."""
        listed = {str(item.get("backup_id")) for item in backups}
        for item in list(backups):
            base_id = str(item.get("base_backup_id") or "")
            if item.get("chain_role") != CHAIN_ROLE_DIFFERENTIAL or not base_id or base_id in listed:
                continue
            manifest = self._read_manifest(s3_client, bucket_name, f"virtualmin-backups/{base_id}/metadata.json")
            if manifest.is_err():
                logger.warning("⚠️ [Backup] Base %s of retained %s is unreadable", base_id, item.get("backup_id"))
                continue
            base = manifest.unwrap()
            if manifest_lineage_role(base).is_err():
                continue
            same_service = account is None or str(base.get("praho_service_id")) == str(account.service_id)
            if same_service and (not backup_type or base.get("backup_type") == backup_type):
                backups.append(base)
                listed.add(base_id)

    def delete_backup(self, backup_id: str) -> Result[dict[str, Any], str]:  # noqa: PLR0911  # One exit per refusal
        """Delete backup from S3 storage.

        Fails closed: an unreadable manifest, a base that a retained differential names, a backup
        an unfinished restore names and the live chain base are all refused. The pin check and the
        deletion share one transaction holding the owning account's row lock, which is the same
        lock restore admission takes, so a restore cannot be admitted between the check and the
        delete.
        """
        try:
            s3_client = self._get_s3_client()
            bucket_name = self._get_backup_bucket()

            # Match the backup directory, never a neighbouring backup ID.
            prefix = f"virtualmin-backups/{backup_id}/"
            objects_to_delete = []

            paginator = s3_client.get_paginator("list_objects_v2")
            pages = paginator.paginate(Bucket=bucket_name, Prefix=prefix)

            for page in pages:
                objects_to_delete.extend([{"Key": obj["Key"]} for obj in page.get("Contents", [])])

            if not objects_to_delete:
                return Err(f"Backup {backup_id} not found")

            manifest = self._read_manifest(s3_client, bucket_name, prefix + "metadata.json")
            if manifest.is_err():
                return Err(f"Backup {backup_id} not deleted: {manifest.unwrap_err()}")
            role = manifest_lineage_role(manifest.unwrap())
            if role.is_err():
                return Err(f"Backup {backup_id} not deleted: {role.unwrap_err()}")

            try:
                service_id: int | None = int(str(manifest.unwrap().get("praho_service_id")))
            except ValueError:
                service_id = None
            with transaction.atomic():
                # No select_related here: chain_base is a nullable foreign key, and PostgreSQL refuses
                # FOR UPDATE on the nullable side of the outer join it would need. The chain base is read
                # after the lock, by the pin check.
                account = (
                    VirtualminAccount.objects.select_for_update(of=("self",)).filter(service_id=service_id).first()
                    if service_id is not None
                    else None
                )
                pin = self._deletion_pin(backup_id, account)
                if pin is not None:
                    return Err(pin)
                if role.unwrap() == CHAIN_ROLE_BASE:
                    naming = self._differentials_naming(s3_client, bucket_name, backup_id)
                    if naming.is_err():
                        return Err(f"Backup {backup_id} not deleted: {naming.unwrap_err()}")
                    if naming.unwrap():
                        return Err(
                            f"Backup {backup_id} is the base of retained differential backup(s) "
                            f"{', '.join(naming.unwrap())}; delete those first"
                        )

                # HTTP success can still contain individual object failures.
                response = s3_client.delete_objects(Bucket=bucket_name, Delete={"Objects": objects_to_delete})
            errors = response.get("Errors", [])
            if errors:
                details = "; ".join(
                    f"{error.get('Key', '?')}: {error.get('Code', 'Unknown')} - {error.get('Message', '')}"
                    for error in errors
                )
                logger.error("🔥 [Backup] S3 deletion incomplete for %s: %s", backup_id, details)
                return Err(
                    _("Backup %(backup_id)s deletion incomplete: %(errors)s")
                    % {"backup_id": backup_id, "errors": details}
                )

            logger.info("✅ [Backup] Deleted backup %s (%s objects)", backup_id, len(objects_to_delete))
            return Ok(
                {
                    "backup_id": backup_id,
                    "deleted_objects": len(objects_to_delete),
                    "deleted_at": timezone.now().isoformat(),
                }
            )

        except Exception as e:
            logger.error(f"Failed to delete backup {backup_id}: {e}")
            return Err(f"Failed to delete backup: {e!s}")

    def get_backup_status(self, backup_id: str) -> dict[str, Any]:
        """Get current backup operation status."""
        progress_key = f"{BACKUP_PROGRESS_CACHE_PREFIX}{backup_id}"
        return cast(
            dict[str, Any],
            cache.get(progress_key, {"status": "unknown", "progress": 0, "message": "No status available"}),
        )

    def get_restore_status(self, restore_id: str) -> dict[str, Any]:
        """Get current restore operation status."""
        progress_key = f"virtualmin_restore_progress_{restore_id}"
        return cast(
            dict[str, Any],
            cache.get(progress_key, {"status": "unknown", "progress": 0, "message": "No status available"}),
        )

    # Private implementation methods

    def _get_s3_client(self, configuration: BackupStorageConfiguration | None = None) -> boto3.client:
        """Get configured S3 client."""
        if configuration is not None:
            return backup_storage_client(configuration)
        if self._s3_client is None:
            self._s3_client = backup_storage_client()
        return self._s3_client

    def _get_backup_bucket(self) -> str:
        """Get S3 backup bucket name."""
        if self._backup_bucket is None:
            bucket_value = SettingsService.get_setting("backup.s3_bucket_name")
            self._backup_bucket = str(bucket_value) if bucket_value is not None else None  # type: ignore[assignment]

            if self._backup_bucket is None:
                raise ValueError("S3 backup bucket name is not configured")

        return self._backup_bucket  # type: ignore[unreachable]

    def _generate_backup_id(self, account: VirtualminAccount) -> str:
        """Stable-ish identity for S3 keys; uuid suffix kills same-second collisions."""
        timestamp = timezone.now().strftime("%Y%m%d_%H%M%S")
        domain_hash = hashlib.sha256(account.domain.encode()).hexdigest()[:8]
        return f"{account.domain}_{timestamp}_{domain_hash}_{uuid.uuid4().hex[:12]}"

    @staticmethod
    def _generate_archive_name() -> str:
        """UUID-only remote/spool filename: no tenant strings in remote paths."""
        return f"virtualmin_backup_{uuid.uuid4().hex}.tar.gz"

    def _generate_restore_id(self, account: VirtualminAccount, backup_id: str) -> str:
        """Generate unique restore identifier."""
        timestamp = timezone.now().strftime("%Y%m%d_%H%M%S")
        return f"{account.domain}_restore_{timestamp}_{backup_id[:8]}"

    def _initialize_backup_metadata(
        self, account: VirtualminAccount, backup_type: str, backup_id: str, config: BackupConfig
    ) -> dict[str, Any]:
        """Initialize backup metadata structure."""
        return {
            "backup_id": backup_id,
            "domain": account.domain,
            "server_hostname": self.server.hostname,
            "backup_type": backup_type,
            "created_at": timezone.now().isoformat(),
            # str() for JSON type-stability: the account filter in list_backups compares
            # str()-normalized ids, so the stored form survives pk-type changes and JSON
            # round-trips. (Service.pk is a BigAutoField today; do NOT source this from
            # account.praho_service_id — that UUIDField holds an int-coerced UUID.)
            "praho_service_id": str(account.service_id),
            "include_email": config.include_email,
            "include_databases": config.include_databases,
            "include_files": config.include_files,
            "include_ssl": config.include_ssl,
            "chain_role": config.chain_role,
            "manifest_version": MANIFEST_VERSION,
            "base_backup_id": config.chain.base_backup_id if config.chain else "",
            "chain_epoch": config.chain.epoch if config.chain else 0,
            "node_id": str(self.server.pk),
            "virtualmin_domain_id": "",
            "fp_before": "",
            "fp_after": "",
            "version": "1.0",
            "status": "in_progress",
            "archive_name": self._generate_archive_name(),
            "disk_usage_mb": account.current_disk_usage_mb or 0,
        }

    def _update_backup_progress(self, backup_id: str, status: str, progress: int) -> None:
        """Update backup progress in cache (keyed by the caller's key when set)."""
        cache_id = getattr(self, "_progress_key", None) or backup_id
        progress_key = f"{BACKUP_PROGRESS_CACHE_PREFIX}{cache_id}"
        cache.set(
            progress_key,
            {"backup_id": backup_id, "status": status, "progress": progress, "updated_at": timezone.now().isoformat()},
            CACHE_TIMEOUT,
        )

    def _update_restore_progress(self, restore_id: str, status: str, progress: int) -> None:
        """Update restore progress in cache using the caller's correlation key."""
        cache_id = getattr(self, "_progress_key", None) or restore_id
        progress_key = f"virtualmin_restore_progress_{cache_id}"
        cache.set(
            progress_key,
            {
                "restore_id": restore_id,
                "status": status,
                "progress": progress,
                "updated_at": timezone.now().isoformat(),
            },
            CACHE_TIMEOUT,
        )

    def _spool_dir(self) -> Path:
        return Path(
            str(SettingsService.get_setting("provisioning.migration_spool_dir", "/var/lib/praho/migration-spool"))
        )

    def _fetch_archive_to_spool(self, metadata: dict[str, Any]) -> Result[None, str]:
        """Pull the remote archive into the controller spool and delete the remote copy.

        The writer has finished by now, so any failure of the whole fetch stage (spool setup, the
        reservation, the transfer, its checksum evidence, an exception) removes the node copy at
        once, keeping the original error and its retriability (#428 W8).
        """
        archive_name = str(metadata.get("archive_name") or "")
        transfer_timeout = self._transfer_timeout()
        if getattr(self, "_armed_archive", None) == archive_name and not self._extend_staged_due(
            archive_name, transfer_timeout
        ):
            # A cleanup owns the name now; it may already be removing the archive.
            return Err(
                "The staged archive was claimed by its cleanup; it is not fetched or published",
                retriability=Retriability.NOT_RETRIABLE,
            )
        try:
            fetched = self._fetch_staged_archive(metadata, transfer_timeout)
        except Exception as error:
            fetched = Err(f"Backup archive fetch failed: {error}")
        if fetched.is_ok() or not archive_name:
            return fetched
        warning = self._discard_staged(archive_name)
        if warning:
            return Err(f"{fetched.unwrap_err()} ({warning})", retriability=retriability_of(fetched))
        return fetched

    def _fetch_staged_archive(  # noqa: PLR0911  # Distinct transport refusals preserve definite/unknown outcomes.
        self, metadata: dict[str, Any], transfer_timeout: int
    ) -> Result[None, str]:
        """The fetch itself; the caller removes the node copy whenever this does not succeed."""
        from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415  # Circular
        from apps.infrastructure.imported_backup_transport import server_transport_ready  # noqa: PLC0415

        from .spool import (  # noqa: PLC0415
            acquire_spool_reservation,
            estimated_transfer_bytes,
            release_spool_reservation,
        )

        readiness = server_transport_ready(self.server)
        if readiness.is_err():
            return readiness
        archive_name = str(metadata["archive_name"])
        spool = self._spool_dir()
        spool.mkdir(mode=0o700, parents=True, exist_ok=True)
        if spool.is_symlink() or spool.stat().st_mode & 0o077:
            return Err("Transfer spool must be a private directory", retriability=Retriability.NOT_RETRIABLE)
        expected = estimated_transfer_bytes(int(metadata.get("disk_usage_mb") or 0))
        owner = f"job:{self._progress_key}" if getattr(self, "_progress_key", None) else f"backup:{archive_name}"
        reservation = acquire_spool_reservation(spool, archive_name, expected, owner, transfer_timeout + 300)
        if reservation.is_err():
            return Err(reservation.unwrap_err(), retriability=retriability_of(reservation))
        try:
            variables: dict[str, Any] = {
                "archive_name": archive_name,
                "spool_dir": str(spool),
                "spool_free_bytes": shutil.disk_usage(spool).free,
            }
            result = AnsibleService().run_server_playbook(
                self.server, "virtualmin_backup_fetch.yml", variables, timeout_seconds=transfer_timeout
            )
            if result.is_err() or not result.unwrap().success:
                detail = result.unwrap_err() if result.is_err() else "playbook reported failure or timed out"
                # The fetch may have died before its own remote-delete task ran: the caller removes it.
                return Err(f"Backup archive fetch failed: {detail}")
            checksums = set(re.findall(r"BACKUP_SHA256=([0-9a-f]{64})(?![0-9a-f])", result.unwrap().stdout))
            if len(checksums) != 1:
                return Err("Backup fetch did not return exactly one SHA-256")
            metadata["checksum_sha256_remote"] = checksums.pop()
            metadata["backup_path"] = str(spool / archive_name)
            metadata["backup_location"] = "spool"
            return Ok(None)
        except Exception as error:
            return Err(f"Backup archive fetch failed: {error}")
        finally:
            release_spool_reservation(archive_name)

    def _release_spool_artifacts(self, metadata: dict[str, Any]) -> None:
        """Remove the spool file on determinate exits; never mask the outcome."""
        if metadata.get("backup_location") != "spool":
            return
        try:
            path = Path(str(metadata.get("backup_path", "")))
            if path.exists():
                path.unlink()
        except OSError as error:
            logger.warning("⚠️ [Backup] Spool cleanup failed: %s", error)

    def _validate_backup_preconditions(  # noqa: PLR0911  # Distinct transport, existence and size refusals.
        self, account: VirtualminAccount
    ) -> Result[None, str]:
        """Validate that backup can proceed safely."""
        from apps.infrastructure.imported_backup_transport import server_transport_ready  # noqa: PLC0415

        readiness = server_transport_ready(self.server)
        if readiness.is_err():
            return readiness
        # Check server connectivity
        config = VirtualminConfig(server=self.server)
        gateway = VirtualminGateway(config)
        ping_result = gateway.ping_server()
        if not ping_result:
            return Err(f"Server {self.server.hostname} is unreachable")

        # Existence is independent of usage: absent domains also parse as zero MB.
        state_result = gateway.get_domain_state(account.domain)
        if state_result.is_err():
            return Err(
                _("Failed to get domain info: %(error)s") % {"error": state_result.unwrap_err()},
                retriability=retriability_of(state_result),
            )
        if not state_result.unwrap()["exists"]:
            return Err(_("Domain %(domain)s not found on server") % {"domain": account.domain})

        account_info_result = gateway.get_domain_info(account.domain)
        if account_info_result.is_err():
            return Err(f"Failed to get domain info: {account_info_result.unwrap_err()}")

        account_info = account_info_result.unwrap()

        # Check available disk space (rough estimate)
        disk_info = account_info.get("disk_usage_mb", 0)
        account_info.get("disk_quota_mb", 0)

        # Estimate backup size (typically 1.5x of current usage for full backup with compression)
        estimated_backup_size_mb = int(disk_info * 1.5)

        # Check if backup would exceed size limits
        max_backup_size_gb = SettingsService.get_integer_setting(
            "provisioning.max_backup_size_gb", _DEFAULT_MAX_BACKUP_SIZE_GB
        )
        if estimated_backup_size_mb > (max_backup_size_gb * 1024):
            return Err(f"Estimated backup size ({estimated_backup_size_mb}MB) exceeds limit ({max_backup_size_gb}GB)")

        logger.debug(
            f"Backup preconditions validated for {account.domain}: "
            f"disk_usage={disk_info}MB, estimated_backup={estimated_backup_size_mb}MB"
        )

        return Ok(None)

    @staticmethod
    def _expected_feature_members(metadata: dict[str, Any]) -> list[str]:
        """Feature members the archive must contain.

        Config-only dispatch requests virtualmin and dir. A full backup expects
        each requested component, except one the domain does not have:
        Virtualmin writes a member only for features enabled on the domain.
        Without the dispatch-time feature record every requested component
        stays required.
        """
        if metadata.get("backup_type") == "config_only":
            return ["virtualmin", "dir"]
        domain_features = metadata.get("domain_features")
        known = set(domain_features) if isinstance(domain_features, list) else None
        expected: list[str] = []
        not_on_domain: list[str] = []
        for flag, feature in BACKUP_COMPONENT_FEATURES:
            if not metadata.get(flag):
                continue
            if known is not None and feature not in known:
                not_on_domain.append(feature)
            else:
                expected.append(feature)
        if not_on_domain:
            metadata["components_not_on_domain"] = not_on_domain
        return expected

    def _domain_features(self, account: VirtualminAccount) -> list[str] | None:
        """Features enabled on the domain, from its listing; None when unknown."""
        gateway = VirtualminGateway(VirtualminConfig(server=self.server))
        result = gateway.call("list-domains", {"domain": account.domain, "multiline": ""})
        if result.is_err() or not result.unwrap().success:
            logger.warning("⚠️ [Backup] Could not read features of %s; verifying strictly", account.domain)
            return None
        rows = result.unwrap().data.get("data")
        if not isinstance(rows, list):
            return None
        for row in rows:
            if isinstance(row, dict) and row.get("name") == account.domain:
                values = row.get("values")
                features = listing_attribute(values, "Features").split() if isinstance(values, dict) else []
                return sorted(features) or None
        return None

    def _execute_full_backup(
        self, account: VirtualminAccount, backup_id: str, metadata: dict[str, Any], config: BackupConfig
    ) -> Result[str, str]:
        """Execute full domain backup using Virtualmin API."""
        try:
            captured = self._capture_owner_shadow(account, metadata)
            if captured.is_err():
                return Err(captured.unwrap_err(), retriability=retriability_of(captured))
            vm_config = VirtualminConfig(server=self.server)
            gateway = VirtualminGateway(vm_config)

            dest = f"{REMOTE_ARCHIVE_DIR}/{metadata['archive_name']}"
            excluded = [feature for flag, feature in BACKUP_COMPONENT_FEATURES if not getattr(config, flag)]
            backup_params = full_backup_params(
                domain=account.domain, dest=dest, chain_role=config.chain_role, excluded_features=excluded
            )

            # Execute backup
            self._update_backup_progress(backup_id, "backing_up", 30)
            backup_result = self._dispatch_standalone_backup(gateway, backup_params, str(metadata["archive_name"]))
            if backup_result.is_err():
                return Err(backup_result.unwrap_err(), retriability=retriability_of(backup_result))

            return Ok(dest)

        except Exception as e:
            logger.error(f"Full backup execution failed: {e}")
            return Err(f"Full backup failed: {e!s}")

    def _capture_owner_shadow(  # noqa: PLR0911  # Each refusal fences a distinct source identity, ownership, or dispatch boundary.
        self,
        account: VirtualminAccount,
        metadata: dict[str, Any],
    ) -> Result[None, str]:
        from .migration_target_hold import capture_backup_owner_shadow  # noqa: PLC0415

        if not self._owns_execution():
            return Err("Backup execution superseded before owner aging capture")
        from apps.infrastructure.imported_backup_transport import server_transport_ready  # noqa: PLC0415

        readiness = server_transport_ready(self.server)
        if readiness.is_err():
            return Err(
                "Owner login aging capture needs a verified SSH transport; enroll the API-only server as a managed node "
                f"or configure its imported root key and trust ({readiness.unwrap_err()})",
                retriability=Retriability.NOT_RETRIABLE,
            )
        identity = self._read_domain_id(account)
        if identity.is_err():
            return Err(identity.unwrap_err(), retriability=retriability_of(identity))
        if not self._owns_execution():
            return Err("Backup execution superseded after source identity read; owner aging was not dispatched")
        name = str(metadata["archive_name"])
        operation = uuid.UUID(hex=name.removeprefix("virtualmin_backup_").removesuffix(".tar.gz"))
        try:
            capture_backup_owner_shadow(
                self.server,
                domain=account.domain,
                owner=account.virtualmin_username,
                domain_id=identity.unwrap(),
                archive_name=name,
                operation_id=operation,
            )
        except (RuntimeError, ValueError) as error:
            return Err(str(error), retriability=Retriability.NOT_RETRIABLE)
        if not self._owns_execution():
            return Err("Backup execution superseded after owner aging capture; backup was not dispatched")
        metadata["owner_shadow_version"] = 1
        metadata["owner_shadow_owner"] = account.virtualmin_username
        metadata["virtualmin_domain_id"] = identity.unwrap()
        return Ok(None)

    def _read_domain_id(self, account: VirtualminAccount) -> Result[str, str]:
        """Virtualmin's numeric id of the domain, from list-domains; digits only."""
        gateway = VirtualminGateway(VirtualminConfig(server=self.server))
        result = gateway.call("list-domains", {"domain": account.domain, "multiline": ""})
        if result.is_err() or not result.unwrap().success:
            return Err("Could not read the domain id for a chain backup", retriability=Retriability.RETRIABLE)
        rows = result.unwrap().data.get("data")
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("name") == account.domain and isinstance(row.get("values"), dict):
                domain_id = listing_attribute(row["values"], "ID")
                if re.fullmatch(r"[0-9]{1,30}", domain_id):
                    return Ok(domain_id)
        return Err(
            f"Domain {account.domain} has no usable id in the node listing", retriability=Retriability.NOT_RETRIABLE
        )

    def _prepare_chain_dispatch(
        self,
        account: VirtualminAccount,
        config: BackupConfig,
        metadata: dict[str, Any],
        note_sink: Callable[[dict[str, Any]], int] | None,
    ) -> Result[None, str]:
        """Everything a chain step needs from the node, durable BEFORE the step is dispatched.

        The chain is re-read first: if it moved since admission (a restore, a migration, a
        delete, another base), nothing is dispatched. The domain id is then recorded on the
        job: if the step is later cancelled, the cancel marker needs the id, and a step
        that never recorded one never ran.
        """
        chain = config.chain
        state = (
            VirtualminAccount.objects.filter(pk=account.pk)
            .values("chain_epoch", "chain_base_id", "chain_base_fingerprint")
            .first()
        )
        pinned: dict[str, Any] = (
            {"chain_epoch": chain.epoch, "base_job_id": chain.base_job_id, "expected_fp": chain.expected_fp}
            if chain is not None
            else {}
        )
        if chain is None or state is None or not pins_hold(state, config.chain_role, pinned):
            return Err(
                "The differential chain changed since this backup was admitted; no remote work performed",
                retriability=Retriability.NOT_RETRIABLE,
            )
        if not is_chain_domain(account.domain):
            return Err(
                f"Domain {account.domain!r} is not a name the node step accepts; no remote work performed",
                retriability=Retriability.NOT_RETRIABLE,
            )
        domain_id = self._read_domain_id(account)
        if domain_id.is_err():
            return Err(domain_id.unwrap_err(), retriability=retriability_of(domain_id))
        metadata["virtualmin_domain_id"] = domain_id.unwrap()
        if note_sink is not None:
            # A cancel needs this id, and a stopped step may leave its archive (and the .dom
            # sidecar with database passwords) staged on the node, so the archive name is recorded
            # in the same note. A step is dispatched only when the note reached the job row (zero
            # rows: the runner was superseded between the read and the write), and only while the
            # job is still ours.
            recorded = note_sink(
                {"virtualmin_domain_id": domain_id.unwrap(), "archive_name": str(metadata["archive_name"])}
            )
            if recorded == 0 or not self._owns_execution():
                return Err(
                    "Backup execution superseded before the chain step was recorded; no remote work performed",
                    retriability=Retriability.NOT_RETRIABLE,
                )
        return Ok(None)

    def run_chain_step(
        self, variables: dict[str, Any], *, token: str, mode: str, domain_id: str
    ) -> Result[ChainStepResult, str]:
        """Run virtualmin_chain_backup.yml once; every non-conclusive outcome is UNKNOWN."""
        from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415  # Circular

        # An input the playbook or the node script would refuse is refused here, definitively:
        # reaching the node with it would only end as an exit status nobody can interpret.
        input_error = chain_step_input_error(variables)
        if input_error is not None:
            return Err(input_error, retriability=Retriability.NOT_RETRIABLE)
        from apps.infrastructure.imported_backup_transport import server_transport_ready  # noqa: PLC0415

        readiness = server_transport_ready(self.server)
        if readiness.is_err():
            return Err(readiness.unwrap_err(), retriability=Retriability.NOT_RETRIABLE)
        lock_wait = int(variables.get("chain_lock_wait_seconds", CHAIN_LOCK_WAIT_SECONDS))
        timeout = chain_step_timeout(self._backup_command_timeout()) - CHAIN_LOCK_WAIT_SECONDS + lock_wait
        result = AnsibleService().run_server_playbook(self.server, CHAIN_PLAYBOOK, variables, timeout_seconds=timeout)
        if result.is_err():
            return Err(f"Chain step could not run: {result.unwrap_err()}", retriability=retriability_of(result))
        run = result.unwrap()
        if not run.success:
            # The step may have started before ansible lost it (a timeout kills only the
            # local ansible process): never read a failed playbook as "nothing ran".
            return Err(
                f"Chain step playbook failed or timed out (rc={run.return_code}); node state is uncertain",
                retriability=Retriability.UNKNOWN,
            )
        return parse_chain_step_result(run.stdout, token=token, mode=mode, domain_id=domain_id)

    def _execute_chain_backup(  # noqa: PLR0911  # One exit per refusal before the node is touched
        self, account: VirtualminAccount, backup_id: str, metadata: dict[str, Any], config: BackupConfig
    ) -> Result[str, str]:
        """Base or differential: one locked node-side step, never remote.cgi."""
        chain = config.chain
        domain_id = str(metadata.get("virtualmin_domain_id", ""))
        if chain is None or not chain.token or not domain_id:
            return Err("A chain backup needs its admission context", retriability=Retriability.NOT_RETRIABLE)
        if config.chain_role == CHAIN_ROLE_DIFFERENTIAL and not chain.expected_fp:
            return Err("A differential needs the base's snapshot fingerprint", retriability=Retriability.NOT_RETRIABLE)
        variables: dict[str, Any] = {
            "chain_action": "run",
            "chain_mode": config.chain_role,
            "chain_domain": account.domain,
            "chain_domain_id": domain_id,
            "chain_token": chain.token,
            "chain_archive": str(metadata["archive_name"]),
        }
        if config.chain_role == CHAIN_ROLE_DIFFERENTIAL:
            variables["chain_expected_fp"] = chain.expected_fp
        input_error = chain_step_input_error(variables)
        if input_error is not None:
            return Err(input_error, retriability=Retriability.NOT_RETRIABLE)
        # The last gate before the node is touched: a superseded runner must not start a step.
        if not self._owns_execution():
            return Err("Backup execution superseded; no remote work performed", retriability=Retriability.NOT_RETRIABLE)
        from apps.infrastructure.imported_backup_transport import server_transport_ready  # noqa: PLC0415

        readiness = server_transport_ready(self.server)
        if readiness.is_err():
            return Err(readiness.unwrap_err(), retriability=Retriability.NOT_RETRIABLE)
        self._update_backup_progress(backup_id, "backing_up", 30)
        self._chain_step_state = "dispatched"
        outcome = self.run_chain_step(variables, token=chain.token, mode=config.chain_role, domain_id=domain_id)
        if outcome.is_err():
            if retriability_of(outcome) is Retriability.NOT_RETRIABLE:
                self._chain_step_state = "settled"
            return Err(outcome.unwrap_err(), retriability=retriability_of(outcome))
        self._chain_step_state = "settled"
        step = outcome.unwrap()
        metadata.update({"fp_before": step.fp_before, "fp_after": step.fp_after})
        if config.chain_role == CHAIN_ROLE_DIFFERENTIAL and (
            (not step.ran and step.reason == "fingerprint_mismatch") or (step.ran and step.snapshot_moved)
        ):
            # The snapshot is gone, different, or moved by this very step: no differential can
            # be trusted against it any more. Fenced, so only THIS job's chain is cleared.
            invalidate_chain_if_epoch(account.pk, chain.epoch)
        if step.outcome != "ok":
            retriability = Retriability.RETRIABLE if step.reason == "lock_busy" else Retriability.NOT_RETRIABLE
            where = "refused" if not step.ran else "failed on the node"
            return Err(
                f"Chain {config.chain_role} {where}: {step.reason} {step.detail}".strip(), retriability=retriability
            )
        metadata["chain_remote_sha256"] = step.sha256
        metadata["owner_shadow_version"] = 1
        metadata["owner_shadow_owner"] = account.virtualmin_username
        return Ok(f"{REMOTE_ARCHIVE_DIR}/{metadata['archive_name']}")

    def _execute_config_backup(
        self, account: VirtualminAccount, backup_id: str, metadata: dict[str, Any], config: BackupConfig
    ) -> Result[str, str]:
        """Execute configuration-only backup."""
        try:
            captured = self._capture_owner_shadow(account, metadata)
            if captured.is_err():
                return Err(captured.unwrap_err(), retriability=retriability_of(captured))
            vm_config = VirtualminConfig(server=self.server)
            gateway = VirtualminGateway(vm_config)

            dest = f"{REMOTE_ARCHIVE_DIR}/{metadata['archive_name']}"
            backup_params = config_backup_params(domain=account.domain, dest=dest, chain_role=config.chain_role)

            self._update_backup_progress(backup_id, "backing_up_config", 50)
            backup_result = self._dispatch_standalone_backup(gateway, backup_params, str(metadata["archive_name"]))
            if backup_result.is_err():
                return Err(backup_result.unwrap_err(), retriability=retriability_of(backup_result))

            return Ok(dest)

        except Exception as e:
            logger.error(f"Config backup execution failed: {e}")
            return Err(f"Config backup failed: {e!s}")

    def _verify_backup_integrity(  # noqa: PLR0911, PLR0912, C901  # Complexity: multi-step business logic
        self, backup_id: str, metadata: dict[str, Any]
    ) -> Result[None, str]:  # Complexity: Virtualmin workflow  # Complexity: multi-step business logic
        """Verify backup file integrity and completeness."""

        try:
            # Defense-in-depth: a still-remote archive means the fetch step was
            # skipped — never pretend a controller-local file exists.
            if metadata.get("backup_location") != "spool":
                host = metadata.get("backup_host", self.server.hostname)
                return Err(
                    f"Backup archive has not been fetched into the spool (location="
                    f"{metadata.get('backup_location', 'unknown')}, host={host}); refusing to verify"
                )

            backup_path = str(metadata["backup_path"])

            # 1. File existence check
            if not os.path.exists(backup_path):
                return Err(f"Backup file not found: {backup_path}")

            # 2. File size verification
            file_size = os.path.getsize(backup_path)
            if file_size == 0:
                return Err("Backup file is empty")

            max_backup_size_gb = SettingsService.get_integer_setting(
                "provisioning.max_backup_size_gb", _DEFAULT_MAX_BACKUP_SIZE_GB
            )
            max_size_bytes = max_backup_size_gb * 1024 * 1024 * 1024
            if file_size > max_size_bytes:
                return Err(f"Backup file exceeds size limit: {file_size} bytes > {max_size_bytes} bytes")

            # 3. Transfer-evidence check FIRST: the spool bytes must match the
            # checksum observed on the node before any structural parsing.
            file_hash = hashlib.sha256()
            with open(backup_path, "rb") as f:
                for chunk in iter(lambda: f.read(BACKUP_CHUNK_SIZE), b""):
                    file_hash.update(chunk)

            checksum = file_hash.hexdigest()
            expected_remote = metadata.get("checksum_sha256_remote")
            if not expected_remote:
                return Err("Backup transfer evidence missing (no remote checksum); refusing to publish")
            if checksum != expected_remote:
                return Err(
                    f"Backup archive checksum mismatch: spool={checksum} remote={expected_remote}; "
                    "transfer corruption suspected"
                )
            metadata["checksum_sha256"] = checksum

            # 4. Archive structure verification
            try:
                with tarfile.open(backup_path, "r:gz") as tar:
                    members = tar.getmembers()
                    if not members:
                        return Err("Backup archive is empty")

                    # Update metadata with archive info
                    metadata["file_count"] = len(members)
                    metadata["file_size_bytes"] = file_size
            except tarfile.TarError as e:
                return Err(f"Invalid backup archive: {e}")

            # 5. Feature completeness: Virtualmin emits domain_feature members.
            expected_features = self._expected_feature_members(metadata)

            domain = str(metadata.get("domain", ""))
            feature_members: set[str] = set()
            for member in members:
                if not member.isfile() or ".." in member.name.split("/"):
                    continue
                name = member.name.removeprefix("./")
                # Native newformat members live in .backup/; legacy members are at the root.
                name = name.removeprefix(".backup/")
                feature_members.add(name.split("/", 1)[0])
            suffixes = ("", ".tar.gz", ".tar.bz2", ".tar.zst", ".tar", ".gz", ".bz2", ".zst", ".zip")
            missing_features = [
                feature
                for feature in expected_features
                if not domain or not any(f"{domain}_{feature}{suffix}" in feature_members for suffix in suffixes)
            ]
            if missing_features:
                logger.error("🔥 [Backup] Backup %s lacks requested features: %s", backup_id, missing_features)
                return Err(
                    _("Backup is missing requested feature members: %(features)s")
                    % {"features": ", ".join(missing_features)}
                )

            if metadata.get("owner_shadow_version") == 1:
                from .backup_owner_shadow import read_archive_owner_shadow  # noqa: PLC0415

                read_archive_owner_shadow(
                    Path(backup_path),
                    domain=domain,
                    owner=str(metadata["owner_shadow_owner"]),
                    archive_name=str(metadata["archive_name"]),
                )

            metadata["verified_at"] = timezone.now().isoformat()
            metadata["verification_status"] = "passed"

            logger.info(f"Backup {backup_id} verified: {file_size} bytes, {metadata.get('file_count', 0)} files")
            return Ok(None)

        except Exception as e:
            logger.error(f"Backup verification failed for {backup_id}: {e}")
            return Err(f"Backup verification failed: {e}")

    def _upload_backup_to_s3(self, backup_id: str, metadata: dict[str, Any]) -> Result[dict[str, Any], str]:
        """Upload backup files to S3 with encryption."""

        try:
            configuration = backup_storage_configuration()
            s3_client = self._get_s3_client(configuration)
            bucket_name = configuration.bucket

            # Defense-in-depth: only a fetched spool archive may be published.
            if metadata.get("backup_location") != "spool":
                return Err(
                    f"Cannot upload backup {backup_id}: archive is not in the controller spool "
                    f"(location={metadata.get('backup_location', 'unknown')})"
                )

            backup_path = str(metadata["backup_path"])

            if not os.path.exists(backup_path):
                return Err(f"Backup file not found for upload: {backup_path}")

            backup_key = f"virtualmin-backups/{backup_id}/backup.tar.gz"
            file_size = os.path.getsize(backup_path)

            # Use multipart upload for large files
            if file_size > S3_MULTIPART_THRESHOLD:
                logger.info(f"Using multipart upload for {backup_id} ({file_size} bytes)")
                transfer_config = boto3.s3.transfer.TransferConfig(
                    multipart_threshold=S3_MULTIPART_THRESHOLD,
                    multipart_chunksize=BACKUP_CHUNK_SIZE,
                    use_threads=True,
                )

                s3_client.upload_file(
                    backup_path,
                    bucket_name,
                    backup_key,
                    ExtraArgs={
                        "ServerSideEncryption": "AES256",
                        "ContentType": "application/gzip",
                        "Metadata": {
                            "backup_id": backup_id,
                            "domain": metadata.get("domain", "unknown"),
                            "backup_type": metadata.get("backup_type", "full"),
                        },
                    },
                    Config=transfer_config,
                )
            else:
                # Direct upload for smaller files
                with open(backup_path, "rb") as f:
                    s3_client.put_object(
                        Bucket=bucket_name,
                        Key=backup_key,
                        Body=f,
                        ServerSideEncryption="AES256",
                        ContentType="application/gzip",
                        Metadata={
                            "backup_id": backup_id,
                            "domain": metadata.get("domain", "unknown"),
                            "backup_type": metadata.get("backup_type", "full"),
                        },
                    )

            # #326: upload metadata AFTER the archive succeeds. Previously metadata was written
            # first, so an interrupted backup left a metadata.json in S3 with no archive — listed
            # as restorable and skipping checksum verification. Writing it last means a metadata
            # object only ever exists alongside its archive.
            metadata_key = f"virtualmin-backups/{backup_id}/metadata.json"
            if backup_storage_configuration().identity != configuration.identity:
                return Err("Backup destination changed during upload; local archive retained")
            s3_client.put_object(
                Bucket=bucket_name,
                Key=metadata_key,
                Body=json.dumps(metadata, indent=2),
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )

            if backup_storage_configuration().identity != configuration.identity:
                return Err("Backup destination changed during publication; local archive retained")
            # Clean up local backup file after successful upload
            try:
                os.remove(backup_path)
                logger.debug(f"Cleaned up local backup file: {backup_path}")
            except OSError as e:
                logger.warning(f"Failed to clean up local backup file: {e}")

            upload_info = {
                "metadata_key": metadata_key,
                "backup_key": backup_key,
                "s3_bucket": bucket_name,
                "file_size_bytes": file_size,
                "uploaded_at": timezone.now().isoformat(),
                "storage_identity": configuration.identity,
            }

            logger.info(f"Successfully uploaded backup {backup_id} to S3 ({file_size} bytes)")
            return Ok(upload_info)

        except Exception as e:
            logger.error(f"S3 upload failed: {e}")
            return Err(f"S3 upload failed: {e!s}")

    def _finalize_backup_metadata(self, metadata: dict[str, Any], upload_info: dict[str, Any]) -> dict[str, Any]:
        """Finalize backup metadata with completion info."""
        metadata.update({"status": "completed", "completed_at": timezone.now().isoformat(), "s3_info": upload_info})
        return metadata

    def _download_backup_to_spool(  # noqa: C901, PLR0911, PLR0912  # Distinct fail-closed gates
        self, backup_id: str
    ) -> Result[tuple[str, dict[str, Any]], str]:
        """Download the archive + manifest into the reserved spool (checksum-mandatory)."""
        from .spool import acquire_spool_reservation, release_spool_reservation  # noqa: PLC0415

        try:
            s3_client = self._get_s3_client()
            bucket_name = self._get_backup_bucket()

            metadata_key = f"virtualmin-backups/{backup_id}/metadata.json"
            try:
                metadata_response = s3_client.get_object(Bucket=bucket_name, Key=metadata_key)
                metadata = json.loads(metadata_response["Body"].read())
            except s3_client.exceptions.NoSuchKey:
                return Err(f"Backup metadata not found: {backup_id}", retriability=Retriability.NOT_RETRIABLE)

            if not metadata.get("checksum_sha256"):
                return Err(
                    "Backup manifest lacks a checksum; refusing to restore unverifiable data",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            if not metadata.get("archive_name"):
                return Err(
                    "Backup manifest lacks an archive name; legacy backups are not restorable",
                    retriability=Retriability.NOT_RETRIABLE,
                )
            # Validate the untrusted manifest name BEFORE any filesystem path
            # is built from it (path-traversal guard on tampered manifests).
            if not _ARCHIVE_NAME_RE.match(str(metadata["archive_name"])):
                return Err(
                    "Backup manifest archive name is malformed; refusing to build a spool path",
                    retriability=Retriability.NOT_RETRIABLE,
                )

            backup_key = f"virtualmin-backups/{backup_id}/backup.tar.gz"
            try:
                file_size = int(s3_client.head_object(Bucket=bucket_name, Key=backup_key)["ContentLength"])
            except Exception:
                return Err(f"Backup file not found in S3: {backup_id}", retriability=Retriability.NOT_RETRIABLE)

            spool = self._spool_dir()
            spool.mkdir(mode=0o700, parents=True, exist_ok=True)
            if spool.is_symlink() or spool.stat().st_mode & 0o077:
                return Err("Transfer spool must be a private directory", retriability=Retriability.NOT_RETRIABLE)
            archive_name = str(metadata["archive_name"])
            local_path = str(spool / archive_name)
            transfer_timeout = SettingsService.get_integer_setting(
                "provisioning.migration_transfer_timeout_seconds", 3600
            )
            owner = f"job:{self._progress_key}" if getattr(self, "_progress_key", None) else f"restore:{archive_name}"
            reservation = acquire_spool_reservation(spool, archive_name, file_size, owner, transfer_timeout + 300)
            if reservation.is_err():
                return Err(reservation.unwrap_err(), retriability=retriability_of(reservation))

            logger.info(f"Downloading backup {backup_id} from S3 ({file_size} bytes)")
            download_ok = False
            try:
                s3_client.download_file(bucket_name, backup_key, local_path)

                downloaded_size = os.path.getsize(local_path)
                if downloaded_size != file_size:
                    os.remove(local_path)
                    return Err(
                        f"Downloaded file size mismatch: expected {file_size}, got {downloaded_size}",
                        retriability=Retriability.NOT_RETRIABLE,
                    )

                file_hash = hashlib.sha256()
                with open(local_path, "rb") as f:
                    for chunk in iter(lambda: f.read(BACKUP_CHUNK_SIZE), b""):
                        file_hash.update(chunk)
                if file_hash.hexdigest() != metadata["checksum_sha256"]:
                    os.remove(local_path)
                    return Err("Backup checksum verification failed", retriability=Retriability.NOT_RETRIABLE)
                download_ok = True
            finally:
                # W2: a refused download must not hold phantom spool capacity for
                # the reservation TTL. Success keeps it; the restore workflow's
                # finally releases it once consumed.
                if not download_ok:
                    release_spool_reservation(archive_name)

            logger.info(f"Successfully downloaded backup {backup_id} ({file_size} bytes)")
            return Ok((local_path, metadata))

        except Exception as e:
            logger.error(f"S3 download failed for backup {backup_id}: {e}")
            # Pre-destructive: no restore was issued, so this is a determinate
            # failure, not an ambiguous remote outcome to park for review.
            return Err(f"S3 download failed: {e!s}", retriability=Retriability.NOT_RETRIABLE)
