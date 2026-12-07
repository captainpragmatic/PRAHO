"""Remove unpublished staged backup archives whose removal was deferred (#428).

A standalone backup arms a ``StagedArchiveCleanup`` row before ``backup-domain`` is sent. When its
outcome is uncertain the row is left here: the node may still be writing the archive, so the
removal always asks the node to refuse while a backup writer runs, and a refusal only retries.

Ownership is the migration artifact cleanup's (``migration_artifact_cleanup``): a token claim
committed before the task is queued, one delivery per claim, a lease longer than the task budget,
and only conditional writes keyed on the token, so a stale delivery does nothing and a row deleted
meanwhile is never re-created. ``claimed_at`` is never cleared: a claimed name is never published.
Published names (restores, kept on purpose for the operator) never have a row.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

from django.db import DatabaseError, InterfaceError, transaction
from django.db.models import F, Q
from django.utils import timezone
from django_q.tasks import async_task

from apps.common.types import Err, Result, Retriability

from .virtualmin_migration_models import StagedArchiveCleanup

logger = logging.getLogger(__name__)
TASK = "apps.provisioning.staged_archive_cleanup.cleanup_staged_archive"
TASK_TIMEOUT = 900
# Longer than the task budget: a lease never expires under a delivery that is still running.
LEASE_TTL = timedelta(minutes=30)
BATCH = 5
RETRY_DELAY = timedelta(minutes=15)
# A node busy for a whole day keeps its row, retried daily and logged as an error each time.
BACKOFF_AFTER = 96
BACKOFF_DELAY = timedelta(hours=24)


def _claim(record_id: UUID, previous: UUID | None) -> UUID | None:
    """Take the row with a fresh token: due and unclaimed, or its earlier claim's lease expired."""
    now = timezone.now()
    token = uuid4()
    if previous is None:
        admitted = Q(claim_token__isnull=True, due_at__lte=now)
    else:
        admitted = Q(claim_token=previous, claimed_at__lte=now - LEASE_TTL)
    claimed = StagedArchiveCleanup.objects.filter(admitted, pk=record_id).update(
        claim_token=token, claimed_at=now, started_at=None, updated_at=now
    )
    return token if claimed == 1 else None


def reclaim_staged_archives() -> int:
    """Claim and queue at most five due rows, oldest first; returns how many were queued."""
    from apps.infrastructure.node_maintenance_gate import maintenance_refusal  # noqa: PLC0415  # Shared node admission

    now = timezone.now()
    due = StagedArchiveCleanup.objects.filter(
        Q(claim_token__isnull=True, due_at__lte=now) | Q(claim_token__isnull=False, claimed_at__lte=now - LEASE_TTL)
    )
    # Nodes under maintenance are left out BEFORE the batch limit: otherwise their oldest rows would
    # fill every batch and archives on healthy nodes would never be reached.
    blocked = {
        server_id
        for server_id in due.order_by().values_list("server_id", flat=True).distinct()
        if maintenance_refusal(server_id)
    }
    candidates = list(due.exclude(server_id__in=blocked).order_by("due_at").values_list("pk", "claim_token")[:BATCH])
    queued = 0
    for record_id, previous in candidates:
        token = _claim(record_id, previous)
        if token is None:
            continue
        try:
            async_task(TASK, str(record_id), str(token), timeout=TASK_TIMEOUT)
        except (ValueError, RuntimeError, OSError):
            # The claim stays: the row is reclaimed once its lease expires.
            logger.exception("🔥 [StagedArchive] Dispatch failed; the lease expiry retries %s", record_id)
            continue
        queued += 1
    return queued


def _delete_claimed(record_id: str, token: str) -> bool:
    with transaction.atomic():
        row = StagedArchiveCleanup.objects.select_for_update().filter(pk=record_id, claim_token=token).first()
        if row is None:
            return False
        deleted, _ = StagedArchiveCleanup.objects.filter(pk=row.pk, claim_token=token).delete()
        return deleted == 1


def _release(record_id: str, token: str, error: str, attempts: int) -> None:
    delay = BACKOFF_DELAY if attempts >= BACKOFF_AFTER else RETRY_DELAY
    if attempts >= BACKOFF_AFTER:
        logger.error(
            "🔥 [StagedArchive] %s still not removed after %s attempts; retrying daily: %s", record_id, attempts, error
        )
    now = timezone.now()
    StagedArchiveCleanup.objects.filter(pk=record_id, claim_token=token).update(
        claim_token=None, started_at=None, due_at=now + delay, last_error=error[:2000], updated_at=now
    )


def cleanup_staged_archive(record_id: str, token: str) -> dict[str, Any]:  # noqa: PLR0911  # One exit per claim outcome
    """Remove one deferred archive under its claim; only the delivery that starts the claim proceeds."""
    from .virtualmin_backup_service import VirtualminBackupService  # noqa: PLC0415  # Circular
    from .virtualmin_chain import deployment_destroyed  # noqa: PLC0415  # Circular

    now = timezone.now()
    # One delivery per claim, and only within its lease; starting renews the lease, so a reclaim
    # cannot rotate the token while this delivery runs (the task budget is shorter than the lease).
    started = StagedArchiveCleanup.objects.filter(
        pk=record_id, claim_token=token, started_at__isnull=True, claimed_at__gt=now - LEASE_TTL
    ).update(started_at=now, claimed_at=now, attempts=F("attempts") + 1, updated_at=now)
    if started != 1:
        return {"action": "stale"}
    row = StagedArchiveCleanup.objects.select_related("server").filter(pk=record_id, claim_token=token).first()
    if row is None:
        return {"action": "stale"}
    server = row.server
    if deployment_destroyed(server):
        # The node is gone: nothing is left to remove. A missing deployment (an imported node)
        # is not gone; it keeps retrying over its own transport.
        dropped = _delete_claimed(record_id, token)
        logger.info("✅ [StagedArchive] Dropped %s: node %s destroyed", row.archive_name, server.hostname)
        return {"action": "dropped" if dropped else "stale"}
    removed: Result[None, str]
    try:
        removed = VirtualminBackupService(server).remove_staged_archive(row.archive_name, refuse_while_writing=True)
    except Exception as error:
        removed = Err(f"cleanup raised: {error}", retriability=Retriability.UNKNOWN)
    try:
        if removed.is_ok():
            if not _delete_claimed(record_id, token):
                return {"action": "stale"}
            logger.info("✅ [StagedArchive] Removed %s from %s", row.archive_name, server.hostname)
            return {"action": "cleaned"}
        _release(record_id, token, str(removed.unwrap_err()), row.attempts)
    except (DatabaseError, InterfaceError):
        # The claim stays; the lease expiry hands the row to a later pass.
        logger.exception("🔥 [StagedArchive] Outcome of %s not recorded", record_id)
        return {"action": "retrying"}
    logger.warning(
        "⚠️ [StagedArchive] %s on %s not removed: %s", row.archive_name, server.hostname, removed.unwrap_err()
    )
    return {"action": "retrying"}
