"""
Restamp audit events with the current keyed integrity MAC (ADR-0043).

Upgrades rows stamped with an older keyed version (v2 -> v3), and with --all re-stamps every
row under the current key after a key rotation. A row is re-stamped only if its existing keyed
stamp verifies first: re-stamping without verifying would sign whatever an attacker changed.
Rows that do not verify are left as they are, named, and fail the run.

Legacy rows (v1, which is unkeyed and computable by anyone, or no marker at all) cannot be
authenticated, so they are stamped only with --adopt-legacy: an explicit operator decision to
trust them, for the original v1 cutover.

Upgrade order: deploy with AUDIT_INTEGRITY_REQUIRE_V2 off (v2 stamps verify only in that
window) -> run this command -> turn the flag back on -> restart web and task workers together.

Deliberately a command, not a data migration: the restamp is pk-batched, resumable,
and idempotent - a deploy-time migration would hold one transaction over the whole
table and could not be re-run after a partial failure.
"""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Q

from apps.audit.models import AuditEvent, audit_mutation_allowed
from apps.audit.services import AuditIntegrityService

_REFUSED_SHOWN = 20


def _not_current_filter() -> Q:
    """Rows lacking a current-version marker.

    The isnull arm is load-bearing: SQL three-valued logic makes ~Q(key=2) silently
    drop rows where the key is missing, which are exactly the rows most in need of
    a restamp.
    """
    return Q(metadata__integrity_hash_version__isnull=True) | ~Q(
        metadata__integrity_hash_version=AuditIntegrityService.HASH_VERSION
    )


class Command(BaseCommand):
    help = "Restamp audit events with the current keyed integrity MAC, verifying each first (resumable, idempotent)"

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument("--batch-size", type=int, default=1000, help="Rows per transaction batch")
        parser.add_argument("--dry-run", action="store_true", help="Report preflight counts only")
        parser.add_argument(
            "--all",
            action="store_true",
            dest="restamp_all",
            help="Restamp current rows too (after key rotation, to retire the previous key)",
        )
        parser.add_argument(
            "--adopt-legacy",
            action="store_true",
            help="Also stamp v1 and unmarked rows, which cannot be verified: trusts them as they stand",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        batch_size = options["batch_size"]
        if batch_size < 1:
            raise CommandError("--batch-size must be >= 1")
        adopt_legacy = options["adopt_legacy"]

        total = AuditEvent.objects.count()
        pending_qs = (
            AuditEvent.objects.all() if options["restamp_all"] else AuditEvent.objects.filter(_not_current_filter())
        )
        pending = pending_qs.count()
        self.stdout.write(f"Preflight: {total} audit events, {pending} to restamp")

        if options["dry_run"]:
            self.stdout.write(self.style.NOTICE("Dry run - no rows modified"))
            return
        if pending == 0:
            self.stdout.write(self.style.SUCCESS("Nothing to restamp - all rows carry a current marker"))
            return

        done = 0
        refused: list[str] = []
        last_pk = None
        while True:
            batch_qs = pending_qs.order_by("pk")
            if last_pk is not None:
                batch_qs = batch_qs.filter(pk__gt=last_pk)
            batch = list(batch_qs[:batch_size])
            if not batch:
                break

            with transaction.atomic(), audit_mutation_allowed("integrity_restamp"):
                for stale in batch:
                    # Stamped from the row as it stands under the chain head and event locks, never from the
                    # batch read: an anonymization committed since keeps its scrub.
                    event = AuditIntegrityService.lock_for_evidence_write(stale.pk)
                    if event is None:
                        continue
                    if not (AuditIntegrityService._is_authentic(event) or (adopt_legacy and _is_legacy(event))):
                        refused.append(str(event.pk))
                        continue
                    metadata = dict(event.metadata) if isinstance(event.metadata, dict) else {}
                    metadata.update(AuditIntegrityService.integrity_stamp_marker(event))
                    AuditEvent.objects.filter(pk=event.pk).update(metadata=metadata)
                    done += 1

            last_pk = batch[-1].pk
            self.stdout.write(f"  restamped {done}/{pending}")

        if refused:
            raise CommandError(
                f"Refused {len(refused)} rows whose stamp does not verify (left unchanged, investigate before "
                f"anything re-signs them): {', '.join(refused[:_REFUSED_SHOWN])}"
                + (" ..." if len(refused) > _REFUSED_SHOWN else "")
            )
        remaining = AuditEvent.objects.filter(_not_current_filter()).count()
        if remaining:
            raise CommandError(f"Restamp incomplete: {remaining} rows still lack a current marker - re-run to resume")
        self.stdout.write(self.style.SUCCESS(f"Restamped {done} events; all rows now carry current markers"))


def _is_legacy(event: AuditEvent) -> bool:
    """A v1 or unmarked row: one no key ever vouched for, so it can only be adopted, never verified."""
    metadata = event.metadata if isinstance(event.metadata, dict) else {}
    return metadata.get("integrity_hash_version") in (None, 1)
