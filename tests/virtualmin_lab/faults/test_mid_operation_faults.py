"""Faults in the middle of a backup and of a restore: Webmin stopped, the network cut.

The call that was in flight has no answer: the node may have done the work, part of it, or none. PRAHO must
say exactly that and nothing more:

- a backup that gets no answer fails, once, and publishes nothing (a standalone backup changes nothing it could
  leave half done, so it is not parked);
- a restore that gets no answer is parked for an operator (`attention`): it may have overwritten the domain. It
  keeps the account's exclusion, so nothing else can write the domain, the reconciler yields, and it never reads
  as completed;
- neither is sent twice.

Every test provisions its own account, so a fault cannot spoil the next one.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from datetime import timedelta
from time import perf_counter
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.utils import timezone

from apps.provisioning import staged_archive_cleanup
from apps.provisioning.models import Service
from apps.provisioning.virtualmin_backup_service import REMOTE_ARCHIVE_DIR, BackupConfig, RestoreConfig
from apps.provisioning.virtualmin_migration_models import StagedArchiveCleanup
from apps.provisioning.virtualmin_migration_service import VirtualminMigrationService
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob
from apps.provisioning.virtualmin_service import VirtualminBackupManagementService
from apps.provisioning.virtualmin_tasks import reconcile_virtualmin_service_state
from tests.virtualmin_lab.faults.harness import (
    Chaos,
    backup_objects,
    count_attempts,
    docker,
    exclusion_holds,
    resolve_as_operator,
)
from tests.virtualmin_lab.workflows.harness import Bench, DomainData

# Long enough for a lost answer to show as a timeout, short enough for a test.
CALL_TIMEOUT_SECONDS = 30
BLOB_MB = 150
# Once restore-domain is running on the node, this puts the fault inside it. A fixed delay after the archive
# landed did not: a fast runner finished the restore first, so the fault hit what came after it (#728).
RESTORE_FAULT_DELAY = 0.5


@pytest.fixture(autouse=True)
def short_command_timeout(bench: Bench) -> None:
    bench.set_setting("provisioning.migration_backup_timeout_seconds", CALL_TIMEOUT_SECONDS)


def _assert_backup_failed_once_and_published_nothing(
    bench: Bench, account: VirtualminAccount, job: VirtualminProvisioningJob, attempts: Any, before: set[str]
) -> None:
    assert job.status == "failed", (job.status, job.status_message)
    assert job.status_message
    assert job.result["retriability"] == "unknown", "an unanswered command is never reported as a definite failure"
    assert attempts["backup-domain"] == 1, "a command that may have run is never sent twice"
    actions = bench.audit_actions(job)
    assert "virtualmin_provisioning_job_failed" in actions and "virtualmin_provisioning_job_completed" not in actions
    assert backup_objects(account.server) == before, "no archive and no manifest was published for it"
    assert not exclusion_holds(account), "a standalone backup that never answered releases the account"


def _assert_restore_parked(
    bench: Bench, account: VirtualminAccount, job: VirtualminProvisioningJob, attempts: Any
) -> None:
    assert job.status == "attention", (job.status, job.status_message)
    assert job.result["retriability"] == "unknown"
    assert attempts["restore-domain"] == 1, "the destructive call was sent once and never replayed"
    actions = bench.audit_actions(job)
    assert "virtualmin_provisioning_job_attention" in actions
    assert "virtualmin_provisioning_job_completed" not in actions, "nothing is reported done"

    # The exclusion holds: no other operation may write the domain while its fate is unknown.
    assert exclusion_holds(account)
    management = VirtualminBackupManagementService(account.server)
    for refusal in (
        management.create_backup_job(account, BackupConfig()),
        management.create_restore_job(account, RestoreConfig(backup_id="any", force_restore=True)),
        VirtualminMigrationService().start_migration(account, bench.server("vm-b"), initiated_by=None, reason="manual"),
    ):
        assert refusal.is_err() and "active" in refusal.unwrap_err(), refusal
    # The reconciler yields to it (ADR-0051): a Service change cannot enable or disable the domain meanwhile.
    Service.objects.filter(pk=account.service_id).update(  # fsm-bypass: a lost-enqueue state, no signal
        status="suspended", suspension_reason="payment_overdue"
    )
    assert reconcile_virtualmin_service_state(str(account.service_id))["action"] == "operation_active"
    Service.objects.filter(pk=account.service_id).update(status="active", suspension_reason="")
    # The pushed archive stays on the node as the operator's reconciliation artifact.
    assert bench.staged(account), "an uncertain restore keeps its archive"

    # The operator resolves it, and the account is free again.
    resolve_as_operator(job, "workflow")
    assert not exclusion_holds(account)
    assert management.create_backup_job(account, BackupConfig(backup_type="config_only")).is_ok()


def _sweep(record: StagedArchiveCleanup) -> dict[str, Any]:
    """One pass of the deferred cleanup for this record, made due now, run inline instead of queued."""
    StagedArchiveCleanup.objects.filter(pk=record.pk).update(due_at=timezone.now() - timedelta(seconds=1))
    with patch.object(staged_archive_cleanup, "async_task") as queue:
        staged_archive_cleanup.reclaim_staged_archives()
    [delivery] = [args for args in (c.args for c in queue.call_args_list) if args[1] == str(record.pk)]
    return staged_archive_cleanup.cleanup_staged_archive(delivery[1], delivery[2])


def _assert_the_sweep_removes_what_the_fault_left(
    bench: Bench, chaos: Chaos, account: VirtualminAccount, since: Any
) -> None:
    """#428: the unanswered backup's archive is recorded, kept while a writer runs, and removed once none does."""
    records = list(StagedArchiveCleanup.objects.filter(server=account.server, created_at__gte=since))
    assert len(records) == 1, "an unanswered backup leaves exactly one durable record of its archive"
    [record] = records
    if chaos.running("vm-a", "backup-domain")():
        left = bench.staged_strict(account)
        assert _sweep(record) == {"action": "retrying"}, "a running backup writer keeps the archive"
        assert set(left) <= set(bench.staged_strict(account)), "nothing is removed while a writer may hold it"
    chaos.settle("vm-a")
    assert _sweep(record) == {"action": "cleaned"}
    assert not StagedArchiveCleanup.objects.filter(pk=record.pk).exists()
    assert bench.staged_strict(account) == [], "no archive or sidecar is left on the node"


def _backup_under_fault(bench: Bench, chaos: Chaos, domain: str, fault: Callable[[], None]) -> None:
    with chaos.hosted(domain) as account:
        lab = bench.lab_of(account)
        data = DomainData(lab, account)
        data.seed(secrets.token_hex(6))
        data.add_blob(BLOB_MB)
        before_data, before_objects = data.snapshot(), backup_objects(account.server)
        since = timezone.now()
        with count_attempts() as attempts, chaos.during(chaos.staging_has_archive("vm-a"), fault, delay=1.0):
            job = bench.backup(account)
        chaos.mend()
        _assert_backup_failed_once_and_published_nothing(bench, account, job, attempts, before_objects)
        assert data.snapshot() == before_data, "a backup never changes the domain"
        _assert_the_sweep_removes_what_the_fault_left(bench, chaos, account, since)


def _restore_under_fault(bench: Bench, chaos: Chaos, domain: str, fault: Callable[[], None]) -> None:
    with chaos.hosted(domain) as account:
        lab = bench.lab_of(account)
        DomainData(lab, account).seed(secrets.token_hex(6))
        backup = bench.backup(account)
        assert backup.status == "completed", (backup.status, backup.status_message)
        lab.remove_domain(domain)  # the node lost it; the restore is the recovery
        bench.clear_queue()
        admitted = VirtualminBackupManagementService(account.server).create_restore_job(
            account, RestoreConfig(backup_id=backup.result["backup_id"]), initiated_by="workflow"
        )
        assert admitted.is_ok(), admitted
        job = admitted.unwrap()
        with (
            count_attempts() as attempts,
            chaos.during(chaos.running("vm-a", "restore-domain"), fault, delay=RESTORE_FAULT_DELAY),
        ):
            bench.run_one("run_virtualmin_restore")
        job.refresh_from_db()
        chaos.mend()
        # The fault is meant for the destructive call itself. One that lands after it (a fast node finishes the
        # restore first) tests something else and once left the restored domain impossible to delete (#728).
        assert job.status_message.startswith("Restore failed:"), (
            f"the fault missed restore-domain: {job.status} {job.status_message!r}"
        )
        _assert_restore_parked(bench, account, job, attempts)
        chaos.remove_staged("vm-a")


def test_webmin_stopped_during_a_backup(bench: Bench, chaos: Chaos) -> None:
    _backup_under_fault(bench, chaos, "wffaulta.example.com", lambda: chaos.stop_webmin("vm-a"))


def test_network_cut_during_a_backup(bench: Bench, chaos: Chaos) -> None:
    _backup_under_fault(bench, chaos, "wffaultb.example.com", lambda: chaos.disconnect("vm-a"))


def test_webmin_stopped_during_a_restore(bench: Bench, chaos: Chaos) -> None:
    _restore_under_fault(bench, chaos, "wffaultc.example.com", lambda: chaos.stop_webmin("vm-a"))


def test_network_cut_during_a_restore(bench: Bench, chaos: Chaos) -> None:
    _restore_under_fault(bench, chaos, "wffaultd.example.com", lambda: chaos.disconnect("vm-a"))


def test_network_cut_preserves_the_node_endpoint_and_recovers_the_api(bench: Bench, chaos: Chaos) -> None:
    container = bench.node("vm-a").container
    gateway = bench.lab("vm-a").gateway
    before = docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container)
    assert gateway.call("info", timeout_seconds=5).is_ok()
    try:
        chaos.disconnect("vm-a")
        # The fault must not replace the endpoint/IP/MAC behind published ports.
        assert docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container) == before
        unavailable = gateway.call("info", timeout_seconds=1, deadline=perf_counter() + 3)
        assert unavailable.is_err(), "The network fault left the authenticated API reachable"
    finally:
        chaos.connect("vm-a")
        chaos.wait_api("vm-a")
    assert docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container) == before


def test_the_cleanup_waits_for_a_writer_holding_the_archive(bench: Bench, chaos: Chaos) -> None:
    """#428 W9: a process holding the staged archive open keeps it, and its sidecars, until it lets go."""
    chaos.settle("vm-a")
    container = bench.node("vm-a").container
    name = f"virtualmin_backup_{uuid4().hex}.tar.gz"
    archive = f"{REMOTE_ARCHIVE_DIR}/{name}"
    release = f"{REMOTE_ARCHIVE_DIR}/.release-{uuid4().hex}"
    files = [archive, f"{archive}.dom", f"{archive}.info"]

    def present() -> list[str]:
        listing = docker("exec", container, "sh", "-c", 'ls -1A -- "$1"', "sh", REMOTE_ARCHIVE_DIR)
        return sorted(f"{REMOTE_ARCHIVE_DIR}/{entry}" for entry in listing.split() if entry.startswith(name))

    def holding() -> bool:
        probe = 'for fd in /proc/[0-9]*/fd/*; do if [ "$(readlink "$fd" 2>/dev/null)" = "$1" ]; then echo held; fi; done'
        return "held" in docker("exec", container, "sh", "-c", probe, "sh", archive, check=False).split()

    docker("exec", container, "sh", "-c", 'umask 077; for f in "$@"; do printf x >"$f"; done', "sh", *files)
    docker(
        "exec", "-d", container, "sh", "-c",
        'exec 3<"$1"; while [ ! -e "$2" ]; do sleep 0.2; done', "sh", archive, release,
    )
    try:
        deadline = time.monotonic() + 30
        while not holding():
            assert time.monotonic() < deadline, "the controlled writer never opened the archive"
            time.sleep(0.5)
        record = StagedArchiveCleanup.objects.create(
            server=bench.server("vm-a"), archive_name=name, due_at=timezone.now()
        )
        assert _sweep(record) == {"action": "retrying"}
        record.refresh_from_db()
        assert "still in use" in record.last_error, record.last_error
        assert present() == sorted(files), "the archive and its sidecars stay while a writer holds them"
    finally:
        docker("exec", container, "sh", "-c", 'touch -- "$1"', "sh", release)
    deadline = time.monotonic() + 30
    while holding():
        assert time.monotonic() < deadline, "the controlled writer never let go"
        time.sleep(0.5)
    docker("exec", container, "rm", "-f", "--", release)
    assert _sweep(record) == {"action": "cleaned"}
    assert present() == []
    assert not StagedArchiveCleanup.objects.filter(pk=record.pk).exists()
