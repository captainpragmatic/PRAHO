#!/usr/bin/env python3
"""Database-overage end-to-end acceptance on the owned native VM (#776): resumable `advance`.

It observes, it does not drive: the canary Platform's own schedules and worker take the readings, open the
episode, send the notices and apply the hold. The harness only turns the feature on in that canary, writes real
data as the tenant, and checks what happened. Each `advance` does what it can now, records evidence in the run
directory and exits 75 while real time has to pass; run it again until it exits 0.
"""

# ruff: noqa: S608 -- Every SQL text names only this harness's fixed scratch tables; no input reaches it.

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "services/platform"))
sys.path.insert(0, str(HERE))

import overage_logic as logic  # noqa: E402 -- Explicit repository CLI bootstrap.

from apps.infrastructure.native_lab import (  # noqa: E402 -- Explicit repository CLI bootstrap.
    NativeAuthority,
    native_authority,
    native_driver,
    native_run_lock,
)

FILL, ROWS, DROPPED = "praho_overage_fill", "praho_overage_rows", "praho_overage_drop"
FILL_BATCH = 64  # 1 MiB rows per tenant call: 64 MiB of incompressible data, then measure again.
PLAN_GIB = 1  # The run's own plan: a 1 GiB allowance, so a modest real fill goes over it.
# The schedules this run depends on: the readings and the overage sweep (notices, deadline, hold, release).
REQUIRED_SCHEDULES = ("virtualmin-usage-sync", "database-overages")
FILL_ROW = (
    "SET STATEMENT group_concat_max_len=2097152 FOR "
    f"INSERT INTO {FILL} (data) SELECT GROUP_CONCAT(RANDOM_BYTES(1024) SEPARATOR '') FROM seq_1_to_1024"
)
# Runs on the node as root. The tenant's login comes from Virtualmin and its password stays on the node, passed
# to the client only through MYSQL_PWD; each statement's result is returned, so a refusal is data, not an error.
NODE_TENANT = r"""
import json,os,re,subprocess,sys
request=json.load(sys.stdin)
domain=request["domain"]
assert re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?",domain)
listing=subprocess.run(["/usr/sbin/virtualmin","list-domains","--domain",domain,"--multiline"],
 capture_output=True,text=True,check=True,timeout=120).stdout
fields=dict(re.findall(r"^\s*(Username for mysql|Password for mysql|Databases): (.*)$",listing,re.M))
user=fields.get("Username for mysql","")
assert re.fullmatch(r"[A-Za-z0-9._@-]{1,80}",user)
databases=re.findall(r"([A-Za-z0-9_]{1,64}) \(mysql\)",fields.get("Databases",""))
assert databases
database=databases[0]
results=[]
for sql in request["statements"]:
 done=subprocess.run(["/usr/bin/mariadb","--protocol=socket","-u",user,"--batch","--skip-column-names",database,
  "-e",sql],env={"PATH":"/usr/bin:/bin","MYSQL_PWD":fields.get("Password for mysql","")},
  capture_output=True,text=True,timeout=900)
 results.append({"rc":done.returncode,"stdout":done.stdout[-4000:],"stderr":done.stderr[-2000:]})
size=0
if request.get("measure"):
 datadir=subprocess.run(["/usr/bin/mariadb","--protocol=socket","-N","-B","-e","SELECT @@datadir"],
  capture_output=True,text=True,check=True,timeout=60).stdout.strip()
 size=int(subprocess.run(["du","-sb",os.path.join(datadir,database)],capture_output=True,text=True,check=True,
  timeout=300).stdout.split()[0])
print(json.dumps({"database":database,"results":results,"bytes":size}))
"""


class Waiting(Exception):  # noqa: N818 -- A step's precondition isn't true yet; not a failure.
    pass


class Run:
    """One run's authority, canary Platform and evidence."""

    def __init__(self, authority: NativeAuthority, smtp_manifest: Path, run_dir: Path, mode: str) -> None:
        self.authority, self.smtp_manifest, self.mode = authority, smtp_manifest, mode
        self.evidence = logic.EvidenceLog(run_dir)
        self.driver = native_driver()

    # -- the node ------------------------------------------------------------------------------------------------
    def tenant(self, statements: list[str], *, measure: bool = False) -> dict[str, Any]:
        account = self.evidence.result("account")
        if account is None:
            raise ValueError("The run has no account yet")
        payload = json.dumps({"domain": account["domain"], "statements": statements, "measure": measure})
        output = self.driver.remote(
            self.authority.path, "python3 -c " + shlex.quote(NODE_TENANT), payload=payload, timeout=1800
        )
        return json.loads(output)

    # -- what is true now ------------------------------------------------------------------------------------------
    def observe(self) -> logic.Observation:
        from apps.provisioning.database_overage_models import (  # noqa: PLC0415 -- Django is set up by main().
            DatabaseOverageEpisode,
            DatabaseOverageNotice,
            EpisodeState,
            NoticeKind,
        )
        from apps.settings.services import SettingsService  # noqa: PLC0415

        settings_ready = (
            SettingsService.get_setting("provisioning.database_overage_enabled", False) is True
            and SettingsService.get_setting("provisioning.database_overage_grace_days", 14) == 1
            and self.evidence.result("setup") is not None
            and self._schedules_ready()
        )
        account = self.evidence.result("account")
        started, grown = self.evidence.result("grow-start"), self.evidence.result("grow")
        fields: dict[str, Any] = {
            "settings_ready": settings_ready,
            "account_ready": account is not None and self._account_active(account),
            "grown": grown is not None and grown.get("completed_at") is not None,
            "shrunk": self.evidence.result("shrink") is not None,
            "insert_after_close": self.evidence.result("insert-check") is not None,
        }
        self.episode, self.notices = None, {}
        if account is None or not fields["grown"] or started is None:
            return logic.Observation(**fields)
        episode = (
            DatabaseOverageEpisode.objects.filter(account_id=account["account_id"])
            .select_related("opened_reading")
            .order_by("-opened_at")
            .first()
        )
        if episode is None:
            return logic.Observation(**fields)
        # A reading taken during the fill can open the episode: the fill is what put the account over.
        fill_started = datetime.fromisoformat(started["started_at"])
        opened_after = episode.opened_reading is not None and episode.opened_reading.taken_at >= fill_started
        fields.update(
            episode_state=str(episode.state),
            opened_after_fill=opened_after,
            close_reason=episode.close_reason,
            grace_hours=(episode.deadline_at - episode.opened_at - episode.paused_total).total_seconds() / 3600,
            deadline_at=episode.deadline_at.isoformat(),
            below_since=episode.below_since.isoformat() if episode.below_since else None,
        )
        if opened_after and self.evidence.result("episode") is None:
            self.evidence.record(
                "episode",
                {
                    "episode_id": str(episode.pk),
                    "opened_at": episode.opened_at.isoformat(),
                    "deadline_at": episode.deadline_at.isoformat(),
                    "opened_reading_taken_at": episode.opened_reading.taken_at.isoformat(),
                    "grace_hours": fields["grace_hours"],
                },
            )

        def bound(phase: str, *, generation: bool = False) -> dict[str, Any] | None:
            """Evidence only counts for this episode, and for its current hold where the hold matters."""
            result = self.evidence.result(phase)
            if not isinstance(result, dict) or result.get("episode_id") != str(episode.pk):
                return None
            if generation and result.get("hold_generation") != episode.hold_generation:
                return None
            return result

        notices = {notice.kind: notice for notice in DatabaseOverageNotice.objects.filter(episode=episode)}
        day0, day14 = notices.get(NoticeKind.DAY0), notices.get(NoticeKind.DAY14)
        fields["day0_accepted"] = day0 is not None and day0.accepted_at is not None and day0.email_log_id is not None
        fields["day0_ticket"] = day0 is not None and day0.ticket_id is not None
        fields["day0_sink"] = bound("verify-day0") is not None
        # Production sends one day-14 notice per episode, for the hold it reports; a later re-hold (a drift
        # reconciliation) sends none. So the notice and its sink evidence are checked against the generation the
        # notice was sent for, while the hold itself and the tenant checks follow the current generation.
        fields["day14_accepted"] = (
            day14 is not None
            and day14.accepted_at is not None
            and day14.email_log_id is not None
            and 1 <= day14.hold_generation <= episode.hold_generation
        )
        day14_sink = bound("verify-day14")
        fields["day14_sink"] = (
            day14 is not None
            and day14_sink is not None
            and day14_sink.get("notice_id") == str(day14.pk)
            and day14_sink.get("hold_generation") == day14.hold_generation
        )
        live_held = (
            episode.state == EpisodeState.HELD and episode.verified_at is not None and not episode.sessions_remaining
        )
        if live_held and bound("hold", generation=True) is None:
            self.evidence.record(
                "hold",
                {
                    # verified_at moves with every hourly check; the first hold request is the audit trail's.
                    "first_hold_requested_at": self._first_hold_request(episode.pk),
                    "episode_id": str(episode.pk),
                    "state": str(episode.state),
                    "verified_at": episode.verified_at.isoformat(),
                    "deadline_at": episode.deadline_at.isoformat(),
                    "hold_generation": episode.hold_generation,
                    "held_digest": episode.held_digest,
                },
            )
        hold = bound("hold", generation=True)
        fields["held_verified"] = hold is not None
        if hold is not None:
            first = hold.get("first_hold_requested_at")
            fields["hold_after_deadline"] = first is not None and datetime.fromisoformat(
                first
            ) >= datetime.fromisoformat(hold["deadline_at"])
        checks = bound("tenant-checks", generation=True) or {}
        fields["tenant_checked"] = checks.get("complete") is True
        # A working INSERT is a failure of the run, whatever hold generation came after it.
        fields["insert_failed"] = self.evidence.result("insert-failure") is not None
        shrink = self.evidence.result("shrink")
        if episode.closed_at is not None and shrink is not None:
            dropped = datetime.fromisoformat(shrink["dropped_at"])
            fields["close_span_hours"] = (episode.closed_at - dropped).total_seconds() / 3600
        self.episode, self.notices = episode, notices
        return logic.Observation(**fields)

    @staticmethod
    def _first_hold_request(episode_id: UUID) -> str | None:
        from apps.audit.models import AuditEvent  # noqa: PLC0415

        first = (
            AuditEvent.objects.filter(action="database_overage_hold_requested", object_id=str(episode_id))
            .order_by("timestamp")
            .values_list("timestamp", flat=True)
            .first()
        )
        return first.isoformat() if first is not None else None

    @staticmethod
    def _schedules_ready() -> bool:
        from django.conf import settings  # noqa: PLC0415
        from django.db.models import Q  # noqa: PLC0415
        from django_q.models import Schedule  # noqa: PLC0415

        # The native worker runs its own cluster's schedules and, as the default cluster, the unnamed ones.
        worker = Q(cluster=settings.Q_CLUSTER["name"]) | Q(cluster__isnull=True)
        return Schedule.objects.filter(worker, name__in=REQUIRED_SCHEDULES).count() == len(REQUIRED_SCHEDULES)

    @staticmethod
    def _account_active(account: dict[str, Any]) -> bool:
        from apps.provisioning.database_overage_service import allowance_bytes  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminAccount  # noqa: PLC0415

        row = VirtualminAccount.objects.select_related("service").filter(pk=account["account_id"]).first()
        if row is None or row.status != "active" or row.domain != account["domain"]:
            return False
        allowance = allowance_bytes(row.service, row, at=datetime.now(UTC))
        return allowance is not None and allowance > 0

    # -- what it does ----------------------------------------------------------------------------------------------
    def act(self, name: str) -> None:
        getattr(self, "do_" + name.replace("-", "_"))()

    def do_setup(self) -> None:
        from apps.settings.services import SettingsService  # noqa: PLC0415

        expires = datetime.fromisoformat(self.authority.manifest["expires_at"])
        if self.evidence.result("setup") is None and not logic.lifetime_enough(expires, datetime.now(UTC), self.mode):
            raise ValueError(
                f"The VM authority expires at {expires.isoformat()}: too soon for the {self.mode} mode "
                f"({logic.REQUIRED_HOURS[self.mode]} h). Create the run with a longer NATIVE_LAB_LIFETIME_HOURS."
            )
        if not self._schedules_ready():
            raise ValueError("Run make native-virtualmin-schedules first: the readings and overage sweep aren't set up")
        previous = {
            key: SettingsService.get_setting(key)
            for key in ("provisioning.database_overage_enabled", "provisioning.database_overage_grace_days")
        }
        for key, value in (
            ("provisioning.database_overage_grace_days", 1),
            ("provisioning.database_overage_enabled", True),
        ):
            result = SettingsService.update_setting(key, value, reason="Native overage acceptance canary only")
            if result.is_err():
                raise ValueError(f"The canary refused {key}: {result.unwrap_err()}")
        self.evidence.record(
            "setup",
            {
                "mode": self.mode,
                "previous": previous,
                "database_overage_enabled": True,
                "database_overage_grace_days": 1,
                "lifetime_hours": self.authority.manifest.get("lifetime_hours", self.driver.DEFAULT_LIFETIME_HOURS),
                "expires_at": expires.isoformat(),
            },
        )

    def do_account(self) -> None:
        from decimal import Decimal  # noqa: PLC0415

        from apps.billing.models import Currency  # noqa: PLC0415
        from apps.customers.models import Customer  # noqa: PLC0415
        from apps.infrastructure.models import NodeDeployment  # noqa: PLC0415
        from apps.provisioning.database_overage_service import allowance_bytes  # noqa: PLC0415
        from apps.provisioning.hosting_node_policy import managed_quota_refusal  # noqa: PLC0415
        from apps.provisioning.service_models import Service, ServicePlan  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminServer  # noqa: PLC0415
        from apps.provisioning.virtualmin_service import (  # noqa: PLC0415
            VirtualminAccountCreationData,
            VirtualminProvisioningService,
        )

        manifest = self.authority.manifest
        binding = manifest.get("platform_fixture") or {}
        deployment = NodeDeployment.objects.filter(
            pk=binding.get("deployment_id"), correlation_id=manifest["run"]
        ).first()
        if deployment is None or deployment.virtualmin_server_id is None:
            raise ValueError("Run make test-virtualmin-native-workflow first: the run has no registered node")
        server = VirtualminServer.objects.get(pk=deployment.virtualmin_server_id)
        if refusal := managed_quota_refusal(server):
            raise ValueError("Run make test-virtualmin-native-workflow first: the node is not adopted: " + refusal)
        run = UUID(manifest["run"])
        customer, _ = Customer.objects.get_or_create(
            name="Native overage acceptance " + str(run),
            defaults={
                "company_name": "Native overage acceptance",
                "customer_type": "company",
                "status": "active",
                "primary_email": f"native-overage-{run.hex[:12]}@example.invalid",
            },
        )
        currency, _ = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})
        plan, _ = ServicePlan.objects.get_or_create(
            name="Native overage " + str(run),
            defaults={
                "plan_type": "shared_hosting",
                "price_monthly": Decimal("7.31"),
                "disk_space_gb": PLAN_GIB,
                "bandwidth_gb": 20,
            },
        )
        domain, username = "ovr-" + run.hex[:12] + ".example.com", "ovr" + run.hex[:10]
        service, _ = Service.objects.get_or_create(
            customer=customer,
            username=username,
            defaults={
                "service_plan": plan,
                "currency": currency,
                "service_name": domain,
                "domain": domain,
                "status": "active",
                "price": Decimal("7.31"),
            },
        )
        account = VirtualminAccount.objects.filter(service=service).first()
        if account is None:
            created = VirtualminProvisioningService(server).create_virtualmin_account(
                VirtualminAccountCreationData(service=service, domain=domain, username=username, server=server)
            )
            if created.is_err():
                raise ValueError("Public native account creation refused: " + str(created.unwrap_err()))
            account = created.unwrap()
        if account.server_id != server.pk or account.domain != domain:
            raise ValueError("The overage account's ownership changed")
        # The run needs an active account; recording any other one would loop on "account" without waiting.
        if account.status == "provisioning":
            raise Waiting("waiting for the account to finish provisioning")
        if account.status != "active":
            raise ValueError(f"The overage account is {account.status}, not active; this run can't continue")
        allowance = allowance_bytes(service, account, at=datetime.now(UTC))
        if not allowance:
            raise Waiting("waiting for the account's purchased allowance to be verified on the node")
        self.evidence.record(
            "account",
            {
                "account_id": str(account.pk),
                "service_id": service.pk,
                "domain": domain,
                "username": username,
                "allowance_bytes": allowance,
            },
        )

    def do_grow(self) -> None:
        from apps.provisioning.virtualmin_models import VirtualminAccount  # noqa: PLC0415
        from apps.provisioning.virtualmin_usage_models import AccountUsageState  # noqa: PLC0415

        account = self.evidence.result("account")
        row = VirtualminAccount.objects.get(pk=account["account_id"])
        state = AccountUsageState.objects.filter(account=row).select_related("disk_reading").first()
        reading = getattr(state, "disk_reading", None)
        if self.evidence.result("grow-start") is None:
            self.evidence.record("grow-start", {"started_at": datetime.now(UTC).isoformat()})
        target = logic.fill_target_bytes(
            account["allowance_bytes"],
            getattr(reading, "disk_total_bytes", None),
            getattr(reading, "disk_db_bytes", None),
        )
        prepared = self.tenant(
            [
                f"CREATE TABLE IF NOT EXISTS {FILL} (id BIGINT AUTO_INCREMENT PRIMARY KEY, data LONGBLOB) "
                "ENGINE=InnoDB",
                f"CREATE TABLE IF NOT EXISTS {ROWS} (id INT PRIMARY KEY, note VARCHAR(40)) ENGINE=InnoDB",
                f"INSERT IGNORE INTO {ROWS} VALUES (1, 'delete me while held'), (2, 'kept')",
                f"CREATE TABLE IF NOT EXISTS {DROPPED} (id INT) ENGINE=InnoDB",
            ],
            measure=True,
        )
        if any(result["rc"] for result in prepared["results"]):
            raise ValueError("The tenant could not prepare its tables: " + json.dumps(prepared["results"]))
        size = prepared["bytes"]
        while size < target:
            batch = self.tenant([";".join([FILL_ROW] * FILL_BATCH)], measure=True)
            if batch["results"][0]["rc"]:
                raise ValueError("A tenant fill write failed: " + batch["results"][0]["stderr"])
            size = batch["bytes"]
        self.evidence.record(
            "grow",
            {
                "database": prepared["database"],
                "database_bytes": size,
                "target_bytes": target,
                "completed_at": datetime.now(UTC).isoformat(),
            },
        )

    def _verify_sink(self, kind: str) -> None:
        from apps.infrastructure.native_smtp import verify_email_logs  # noqa: PLC0415

        self.observe()
        notice = self.notices[kind]
        accepted = verify_email_logs(self.authority, self.smtp_manifest, [str(notice.email_log_id)])
        self.evidence.record(
            "verify-" + kind,
            {
                "episode_id": str(self.episode.pk),
                "notice_id": str(notice.pk),
                "email_log_id": str(notice.email_log_id),
                "ticket_id": notice.ticket_id,
                "accepted_at": notice.accepted_at.isoformat(),
                "hold_generation": notice.hold_generation,
                "sink": accepted,
            },
        )

    def do_verify_day0(self) -> None:
        self._verify_sink("day0")

    def do_verify_day14(self) -> None:
        self._verify_sink("day14")

    def do_tenant_checks(self) -> None:
        from apps.provisioning.database_overage_models import EpisodeState  # noqa: PLC0415

        self.observe()
        if self.episode.state != EpisodeState.HELD or self.episode.verified_at is None:
            raise Waiting("the hold is not verified in place right now; the tenant checks run only while held")
        recorded = self.evidence.result("tenant-checks") or {}
        bound = (
            recorded.get("episode_id") == str(self.episode.pk)
            and recorded.get("hold_generation") == self.episode.hold_generation
        )
        done = dict(recorded) if bound else {}
        if self.evidence.result("insert-failure") is not None:
            raise ValueError("An INSERT worked while the account was held; the hold is not in place")
        done.update(episode_id=str(self.episode.pk), hold_generation=self.episode.hold_generation)
        checks = (
            ("select", f"SELECT COUNT(*) FROM {FILL}"),
            ("delete", f"DELETE FROM {ROWS} WHERE id = 1"),
            ("drop", f"DROP TABLE IF EXISTS {DROPPED}"),
        )
        for name, sql in checks:
            if name in done:
                continue
            result = self.tenant([sql])["results"][0]
            if result["rc"]:
                raise ValueError(f"The held tenant could not {name}: {result['stderr']}")
            done[name] = {"rc": 0, "stdout": result["stdout"].strip()}
            self.evidence.record("tenant-checks", done)
        if "insert" not in done:
            result = self.tenant([f"INSERT INTO {ROWS} VALUES (3, 'written while held')"])["results"][0]
            if result["rc"] == 0:
                self.evidence.record(
                    "insert-failure", {"episode_id": str(self.episode.pk), "hold_generation": self.episode.hold_generation}
                )
                raise ValueError("The held tenant could still INSERT: the hold is not in place")
            if not logic.insert_refused(result["rc"], result["stderr"]):
                raise Waiting("the INSERT failed for another reason; try again: " + result["stderr"][-200:])
            done["insert"] = {"rc": result["rc"], "refused": True, "stderr": result["stderr"].strip()[-300:]}
        done["complete"] = True
        self.evidence.record("tenant-checks", done)

    def do_shrink(self) -> None:
        result = self.tenant([f"DROP TABLE IF EXISTS {FILL}"], measure=True)
        if result["results"][0]["rc"]:
            raise ValueError("The tenant could not drop its fill: " + result["results"][0]["stderr"])
        self.evidence.record("shrink", {"database_bytes": result["bytes"], "dropped_at": datetime.now(UTC).isoformat()})

    def do_insert_check(self) -> None:
        result = self.tenant([f"REPLACE INTO {ROWS} VALUES (4, 'written after the release')"])["results"][0]
        if result["rc"]:
            raise ValueError("The released tenant still can't INSERT: " + result["stderr"])
        self.evidence.record("insert-check", {"rc": 0})


def proof(run: Run, step: logic.Step) -> Path:
    try:
        commit = subprocess.run(  # noqa: S603 -- Fixed git argv in the repository.
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True  # noqa: S607
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = ""
    evidence = run.evidence.load()
    return run.evidence.proof(
        "overage-acceptance-proof.json",
        {
            "mode": run.mode,
            "outcome": step.name,
            "tested_commit": commit,
            "run": run.authority.manifest["run"],
            "completed_at": datetime.now(UTC).isoformat(),
            "phases": sorted(evidence["phases"], key=lambda phase: evidence["phases"][phase]["number"]),
        },
    )


def advance(run: Run, *, wait_minutes: int, poll_seconds: int) -> int:
    deadline = time.monotonic() + wait_minutes * 60
    while True:
        step = logic.next_step(run.observe(), run.mode)
        if step.kind == "act":
            try:
                run.act(step.name)
            except Waiting as waiting:
                step = logic.Step("wait", step.name, str(waiting))
            else:
                print(f"Done: {step.name}", flush=True)
                continue
        if step.kind == "done":
            print("Database overage acceptance complete: " + str(proof(run, step)), flush=True)
            return 0
        if step.kind == "fail":
            run.evidence.record("failure", {"step": step.name, "reason": step.reason})
            print("Database overage acceptance FAILED: " + step.reason, file=sys.stderr, flush=True)
            return 1
        if time.monotonic() + poll_seconds > deadline:
            print(f"Waiting ({step.name}): {step.reason}. Run advance again later.", flush=True)
            return logic.WAITING_EXIT
        time.sleep(poll_seconds)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("advance",))
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--smtp-manifest", type=Path, required=True)
    parser.add_argument("--mode", choices=logic.MODES, default="hold")
    parser.add_argument("--run-dir", type=Path, help="Evidence directory (default: the manifest's directory)")
    parser.add_argument("--wait-minutes", type=int, default=45)
    parser.add_argument("--poll-seconds", type=int, default=300)
    args = parser.parse_args()
    try:
        authority = native_authority(args.manifest.absolute())
        if os.environ.get("NATIVE_VM_MANIFEST", str(authority.path)) != str(authority.path):
            raise ValueError("The harness must use this exact native VM authority")
        # One controller per VM: a second advance (or a workflow on the same manifest) is refused, so evidence
        # writes and canary changes never interleave.
        with native_run_lock(authority):
            sys.exit(_advance_locked(authority, args))
    except (OSError, ValueError, TypeError, AssertionError) as error:
        parser.exit(1, "Native overage acceptance refused: " + str(error) + "\n")


def _advance_locked(authority: NativeAuthority, args: argparse.Namespace) -> int:
    """Under the run lock: pin the canary Platform, then build the run and advance it."""
    os.environ["NATIVE_VM_MANIFEST"] = str(authority.path)
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings.native"
    # The harness reads the sink; it never sends through it.
    os.environ.pop("PRAHO_NATIVE_SMTP_MANIFEST", None)
    import django  # noqa: PLC0415 -- After the authority and settings are pinned.

    django.setup()
    from django.conf import settings  # noqa: PLC0415
    from django.db import connection  # noqa: PLC0415

    logic.require_native_canary(
        settings_module=settings.SETTINGS_MODULE,
        vendor=connection.vendor,
        database=str(connection.settings_dict["NAME"]),
        configured_manifest=getattr(settings, "NATIVE_VM_MANIFEST", None),
        manifest=authority.path,
    )
    run = Run(authority, args.smtp_manifest.absolute(), (args.run_dir or authority.path.parent).absolute(), args.mode)
    return advance(run, wait_minutes=args.wait_minutes, poll_seconds=args.poll_seconds)


if __name__ == "__main__":
    main()
