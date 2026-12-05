# Staged backup archive lifecycle

A Virtualmin backup is written to the node's private staging directory, `/var/lib/praho-transfer`, as
`virtualmin_backup_<uuid>.tar.gz`. Virtualmin writes `.dom` and `.info` sidecars beside it, and the `.dom`
sidecar holds the domain's database passwords. The fetch pulls the archive into the Platform spool and removes the
node copy. This note describes how an archive that never got that far is removed (#428).

## Which names get a record

- **A standalone backup** records its archive name in `StagedArchiveCleanup` before `backup-domain` is sent.
  If that write fails, nothing is sent. Standalone backups are the default, the pre-restore safety backup and the
  pair restore's safety backup.
- **A chain step** (base or differential) is never recorded. The node script's lock and cancel marker,
  `remove_stranded_archive`, and the checked removal on a failed fetch cover it.
- **A published name** never has a record. The record is dropped before the archive is verified or published, and
  every restore push drops any record for its name before pushing.
- **Migrations, component migrations and recovery** keep their own cleanup and never get a record.

## The two clocks

- **The dispatch deadline.** The backup call carries an absolute deadline (`perf_counter`, which keeps counting
  while a process is stopped). The gateway checks it before every send attempt, so a dispatcher stalled past it
  never sends.
- **The record's due time.** It is set to that deadline plus the transfer timeout plus 15 minutes. Once it has
  passed, no new writer can start for that name. The fetch pushes it forward again when it starts, so a raised
  transfer timeout cannot outlast it.

## When the archive is removed

| Outcome | What happens |
|---|---|
| Parsed rejection from `backup-domain`, a request that never reached the panel, or a gateway refusal before sending (hardening fence, validation, health, missing credential, rate limit, an expired deadline) | Removed at once. If the removal fails, the record stays, due in 15 minutes. |
| Any other failure of the call (no answer, an ambiguous answer, a TLS error) | The record stays, due in 5 minutes. The program may still be running. |
| Any failure of the fetch stage (spool, reservation, transfer, checksum evidence, an exception) | Removed at once; the original error and its retriability are kept. |
| Success | The record is dropped before verification; the fetch already removed the node copy. |

Every removal of a recorded name runs the writer check first, the immediate ones included, so a misread outcome
only delays the removal.

## The writer check

`virtualmin_remote_cleanup.yml` with `refuse_while_writing` runs `praho-archive-busy.sh` on the node first. The
probe reports busy, and the files stay, if any of these is true:

- a `remote.cgi` or `backup-domain.pl` process is running (the write barrier's matching: neither can be attributed
  to one archive);
- any process holds the archive or a sidecar open;
- the probe cannot read the process table.

## The sweep

`reclaim_staged_archives()` runs from the stalled-operation reclaim every ten minutes, after the job takeover and
guarded so that a sweep failure never blocks it. It claims up to five due records, oldest first.

- A claim is a conditional UPDATE with a fresh token, committed before the task is queued.
- The task proceeds only if its first UPDATE sets `started_at` while the token is still the row's and its lease
  has not expired, so each claim gets one delivery. That UPDATE also renews the lease.
- The task budget is 15 minutes and the lease is 30 minutes, so a lease never expires under a running delivery.
- Every later write is conditional on the token, so the sweep never re-creates a row.

A busy or failed removal retries every 15 minutes. After 96 attempts it logs at error level and retries daily; it
never drops the row by itself. A row is dropped only when its server row is gone or its deployment is destroyed.
An imported node, which has no deployment, keeps retrying over its own transport.

## Publication fence

The backup publishes only if its conditional DELETE removes exactly one row that was never claimed. Zero rows means
a cleanup finished; a claim, even a released one, means a cleanup may have removed the archive. Either way the
backup fails as not retriable instead of publishing, so a name a cleanup has claimed is never published, and a
published name is never claimed. `claimed_at` is never cleared once set.

## Restore side

A restore's pushed archive is a published name and is never deferred.

- A push that failed, raised or timed out leads to the checked removal of every name it pushed.
- `restore-domain` is a definite failure only after a parsed rejection, a request that never reached the panel, or
  a gateway refusal before sending; any other failure keeps the archive and parks the job for attention.
- A failed removal is logged and recorded on the job as `staged_archive_left`.
- An uncertain restore keeps its archive on purpose, for the operator, and records it on the job as
  `staged_archive_left` while the runner still owns the job.

## Upgrade boundary and accepted residuals

- **Upgrade boundary.** The sweep covers backups dispatched after this change. Leftovers from earlier failures are
  not backfilled by filename, because published restore names share that namespace; remove them by hand.
- **The writer check is coarse.** Any running `backup-domain.pl` or `remote.cgi` on the node delays every deferred
  removal there. That is a delay, not stranding.
- **A timed-out push.** The push timeout bounds only the local Ansible process. A delayed copy can rename the archive
  into place after the removal found nothing, so every timed-out push is recorded as `staged_archive_left`. To
  reconcile, list the node's staging directory and remove that exact name and its sidecars once no restore runs.
- **A takeover during one cleanup call.** Ownership is checked immediately before each removal of a pushed name,
  but a takeover that lands while one removal call is running can still race a replacement restore that pushes the
  same name. Reaching it needs an operator to start a new restore of the same backup within that one cleanup call.
  Closing it would need staging names specific to each execution.
- **A worker killed mid-push.** Pushed names are recorded on the job only after the push returns, so a worker killed
  during a push leaves a published archive with no record.
