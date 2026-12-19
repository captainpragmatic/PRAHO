"""Lab checks for provisioning and backup contracts, through PRAHO's real code paths.

Run by `make test-virtualmin-lab` after the round trip, on node vm-b, so it
never touches the round-trip domain on vm-a. Each check fails the command:

1. create-domain on 8.x (provisioning): an absent domain probes as absent;
   `create_virtualmin_account` creates the server with the "Default Settings"
   template, the default feature set and the recovery seed as its description;
   a failed request retries through its claimed queue delivery; an accepted
   create with a lost reply converges through authorized observation without
   creating again, and stale deliveries perform no native I/O.
2. Differential base kept: with a base established by a plain full backup, the
   ordinary full backup, the config-only backup and the migration backup
   parameters leave the base snapshot byte-identical. (The pre-restore safety
   backup runs the same standalone dispatch as the full backup; the restore
   after it deletes the base anyway, contract Q8.)
3. Private staging: archives and their .dom/.info sidecars land in a
   root-owned 0700 directory that an unprivileged user cannot read; a
   verified fetch leaves nothing behind; a staging directory others can read
   makes the fetch refuse and the archive is cleaned up.
4. Local node backup (virtualmin_backup.yml, applied twice): exactly one enabled,
   non-differential schedule and no legacy one; Webmin cron runs it; running
   it as cron does writes a non-empty archive and keeps the differential base.
4c. Chain state through the service entry points (take_base_backup, take_differential_backup,
   confirm stopped): a base links chain_base to a fresh snapshot, a second base replaces
   it, a differential extends it without moving the snapshot, and a restore ends it; a
   parked differential is confirmed stopped by writing its cancel marker, after which
   its token refuses to run.
4b. Chain step (virtualmin_chain_backup.yml, through AnsibleService): a base resets
   the snapshot to a fresh fingerprint, and a base with nothing changed still
   changes it (so a fingerprint can tell two bases apart); a differential passes
   the fingerprint check, leaves the snapshot byte-identical and archives only
   the changed files; a stale fingerprint, a cancelled token and a held lock
   each refuse before any backup runs, and a refused differential archives nothing.
5. Installed-panel API enrollment (virtualmin_security_enroll.yml, sharing the
   fresh installer tasks): the API user authenticates, can disable and
   enable a domain, lists the templates, and runs PRAHO's own backup (with
   mkdir, which only a master administrator may) and restore parameters. (A
   from-scratch Ubuntu install and host hardening remain the separate owned
   native deployment gate.)
6. Access lock (ADR-0060). Platform reaches the lab nodes from the compose
   network gateway, which is the lab's whole node admin allowlist; vm-a sits
   on the same network outside it, so it stands in for "any other host":
   - the API user's credentials work from Platform and are refused from vm-a,
     on remote.cgi and on every page behind a login-form session. With vm-a
     added to the user's allow list the same calls from vm-a succeed, so the
     refusal is the lock, not the network or the password;
   - before virtualmin_firewall.yml, vm-a reaches vm-b's port 10000; after it,
     it does not, while port 80 stays open and Platform still reaches both
     the API and SSH (the play runs twice).
"""

from __future__ import annotations

import io
import json
import logging
import re
import select
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from decimal import Decimal
from http import HTTPStatus
from typing import Any
from unittest.mock import patch

import requests
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.test import Client, override_settings
from django.urls import reverse

from apps.provisioning.management.commands._virtualmin_lab import (
    LabNode,
    container_address,
    lab_transport,
    load_state,
    refuse_unless_lab_settings,
)
from apps.provisioning.management.commands.virtualmin_lab_roundtrip import node_exec
from apps.provisioning.virtualmin_validators import NEUTRAL_ACCOUNT_DESCRIPTION

logger = logging.getLogger(__name__)

CHECK_DOMAIN = "labcheck.praho.test"
CHECK_USER = "labcheck"
HTTPS_PORT = 443
MIN_PROBES = 20  # at 50 ms spacing plus curl latency, two restores last far longer
NEUTRAL_PROBE_HOSTS = frozenset({"unknown.invalid", "IP-LITERAL"})
_ARCHIVE_RE = re.compile(r"^virtualmin_backup_[0-9a-f]{32}\.tar\.gz(\.dom|\.info)?$")


class Command(BaseCommand):
    help = "Provisioning and backup contract checks on lab node vm-b (lab only)"

    def handle(self, *args: Any, **options: Any) -> None:
        refuse_unless_lab_settings()
        from apps.provisioning.virtualmin_models import VirtualminServer  # noqa: PLC0415

        state = load_state()
        node = state.node("vm-b")
        server = VirtualminServer.objects.get(hostname=node.server_hostname)
        with lab_transport(state):
            self._reset(server)
            account = self._check_create_domain(server, node)
            try:
                base = self._check_differential_base_and_staging(account, node)
                self._check_node_backup_playbook(server, node, base)
                self._check_chain_node_step(server, node)
                self._check_chain_state(account, node)
                self._check_chain_schedule(account, node)
                self._check_pair_restore(account, node)
                user, password, api_gateway = self._check_node_deploy_playbook(server)
                self._check_api_user_lock(node, user, password, api_gateway)
                self._check_firewall(server, node, api_gateway)
            finally:
                self._reset(server)
        self.stdout.write(self.style.SUCCESS("Lab checks OK"))

    # ------------------------------------------------------------- helpers

    @contextmanager
    def _hold_node_lock(self, node: LabNode, path: str) -> Iterator[subprocess.Popen[str]]:
        """Confirm acquisition; release on parent EOF, with a bounded crash watchdog."""
        program = (
            "import fcntl, select, sys\n"
            "with open(sys.argv[1], 'a') as stream:\n"
            "    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "    print('LOCKED', flush=True)\n"
            "    if not select.select([sys.stdin], [], [], 300)[0]:\n"
            "        raise SystemExit(2)\n"
            "    sys.stdin.read(1)\n"
        )
        with subprocess.Popen(
            ["docker", "exec", "-i", node.container, "python3", "-u", "-c", program, path],  # noqa: S607  # Fixed lab argv.
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as held:
            try:
                if (
                    held.stdout is None
                    or not select.select([held.stdout], [], [], 30)[0]
                    or held.stdout.readline().strip() != "LOCKED"
                ):
                    raise CommandError("The native lock fixture did not acquire its lock")
                yield held
            finally:
                if held.stdin:
                    held.stdin.close()
                try:
                    held.wait(timeout=30)
                except subprocess.TimeoutExpired as error:
                    held.kill()
                    held.wait(timeout=5)
                    raise CommandError("The native lock fixture did not release its lock") from error

    def _gateway(self, server: Any) -> Any:
        from apps.provisioning.virtualmin_gateway import VirtualminConfig, VirtualminGateway  # noqa: PLC0415

        return VirtualminGateway(VirtualminConfig(server=server))

    def _ok(self, label: str, condition: bool, detail: object = "") -> None:
        if not condition:
            raise CommandError(f"{label}: FAILED {detail}")
        self.stdout.write(f"  ok  {label}")

    def _reset(self, server: Any) -> None:
        """Remove the check domain from vm-b and from the lab database."""
        from apps.provisioning.models import Service  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob  # noqa: PLC0415

        gateway = self._gateway(server)
        listing = gateway.list_domains_with_owners()
        if listing.is_err():
            raise CommandError(f"Cannot list vm-b domains: {listing.unwrap_err()}")
        if any(row["domain"] == CHECK_DOMAIN for row in listing.unwrap()):
            deleted = gateway.call("delete-domain", {"domain": CHECK_DOMAIN}, timeout_seconds=600)
            if deleted.is_err() or not deleted.unwrap().success:
                raise CommandError(f"Could not delete {CHECK_DOMAIN}: {deleted}")
        VirtualminProvisioningJob.objects.filter(account__domain=CHECK_DOMAIN).delete()
        VirtualminAccount.objects.filter(domain=CHECK_DOMAIN).delete()
        Service.objects.filter(domain=CHECK_DOMAIN).delete()

    def _service(self) -> Any:
        from apps.billing.models import Currency  # noqa: PLC0415
        from apps.customers.models import Customer  # noqa: PLC0415
        from apps.provisioning.models import Service, ServicePlan  # noqa: PLC0415

        customer = Customer.objects.get(primary_email="lab@praho.test")
        plan = ServicePlan.objects.get(name="Virtualmin lab hosting")
        currency = Currency.objects.get(code="RON")
        return Service.objects.create(
            customer=customer,
            service_plan=plan,
            currency=currency,
            service_name=CHECK_DOMAIN,
            domain=CHECK_DOMAIN,
            username=CHECK_USER,
            billing_cycle="monthly",
            price=Decimal("0.00"),
            status="active",
        )

    @staticmethod
    def _file_state(node: LabNode, path: str) -> str:
        return node_exec(
            node.container,
            "sh",
            "-c",
            'if [ -e "$1" ]; then printf "%s %s" "$(sha256sum < "$1" | cut -c1-16)" "$(stat -c %y "$1")"; '
            "else printf absent; fi",
            "sh",
            path,
        ).strip()

    @staticmethod
    def _staged(node: LabNode) -> list[str]:
        from apps.provisioning.virtualmin_backup_service import REMOTE_ARCHIVE_DIR  # noqa: PLC0415

        listing = node_exec(node.container, "sh", "-c", 'ls -1A "$1" 2>/dev/null || true', "sh", REMOTE_ARCHIVE_DIR)
        return [name for name in listing.split() if _ARCHIVE_RE.match(name) or name.startswith("labcheck_")]

    # ------------------------------------------------------------- check 1

    def _claimed_create_retry(self, client: Client, job: Any) -> tuple[dict[str, Any], tuple[str, str]]:
        """Admit through staff Retry, then consume only this check's exact broker publications."""
        from django_q.models import OrmQ  # noqa: PLC0415  # Lab-only broker driver.

        from apps.provisioning.virtualmin_tasks import (  # noqa: PLC0415
            process_failed_virtualmin_jobs,
            retry_virtualmin_job,
        )

        status_url = reverse("provisioning:virtualmin_job_status", args=[job.pk])
        retry_url = reverse("provisioning:virtualmin_job_retry", args=[job.pk])
        page = client.get(status_url, HTTP_HOST="localhost")
        self._ok("staff can inspect the failed create", page.status_code == HTTPStatus.OK, page.status_code)
        token = client.cookies.get(settings.CSRF_COOKIE_NAME)
        if token is None:
            raise CommandError("The retry page must supply a CSRF token")
        denied = client.post(retry_url, HTTP_HOST="localhost")
        self._ok("a tokenless retry is refused", denied.status_code == HTTPStatus.FORBIDDEN, denied.status_code)
        before = set(OrmQ.objects.values_list("pk", flat=True))
        posted = client.post(retry_url, {"csrfmiddlewaretoken": token.value}, HTTP_HOST="localhost")
        self._ok("staff admits the failed create retry", posted.status_code == HTTPStatus.FOUND, posted.status_code)
        sweeps = [
            row
            for row in OrmQ.objects.exclude(pk__in=before)
            if row.task.get("func") == "apps.provisioning.virtualmin_tasks.process_failed_virtualmin_jobs"
        ]
        self._ok("staff Retry publishes one normal sweep", len(sweeps) == 1, len(sweeps))
        # Route only this exact staff-authorized lab job. The general sweep
        # publication belongs to this POST; unrelated queued work stays intact.
        self._ok("the owned sweep publication is consumed once", OrmQ.objects.filter(pk=sweeps[0].pk).delete()[0] == 1)
        sweep = process_failed_virtualmin_jobs(observed_job_id=str(job.pk))
        self._ok(
            "the exact job is leased by the public sweep", sweep.get("results", {}).get("retried_jobs") == 1, sweep
        )
        job.refresh_from_db()
        tasks = [
            row
            for row in OrmQ.objects.all()
            if row.task.get("func") == "apps.provisioning.virtualmin_tasks.retry_virtualmin_job"
            and tuple(row.task.get("args", ())) == (str(job.pk), job.claimed_at.isoformat())
            and not row.task.get("kwargs")
        ]
        self._ok("the owned retry has its actual persisted nonce", len(tasks) == 1, len(tasks))
        args = (str(tasks[0].task["args"][0]), str(tasks[0].task["args"][1]))
        self._ok("the owned retry publication is consumed once", OrmQ.objects.filter(pk=tasks[0].pk).delete()[0] == 1)
        return retry_virtualmin_job(*args), args

    def _check_create_domain(self, server: Any, node: LabNode) -> Any:  # noqa: PLR0915 -- One fault/claim/convergence proof.
        from apps.common.types import Retriability, retriability_of  # noqa: PLC0415
        from apps.provisioning.management.commands._virtualmin_lab import LAB_STAFF_EMAIL  # noqa: PLC0415
        from apps.provisioning.virtualmin_gateway import (  # noqa: PLC0415
            VirtualminGateway,
            VirtualminResponseParser,
            listing_attribute,
        )
        from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob  # noqa: PLC0415
        from apps.provisioning.virtualmin_service import (  # noqa: PLC0415
            VirtualminAccountCreationData,
            VirtualminProvisioningService,
        )
        from apps.provisioning.virtualmin_tasks import retry_virtualmin_job  # noqa: PLC0415
        from apps.users.models import User  # noqa: PLC0415

        self.stdout.write("Check 1: create-domain on Virtualmin 8.x through the provisioning service")
        gateway = self._gateway(server)
        owner = gateway.get_domain_owner(CHECK_DOMAIN)
        self._ok("an absent domain probes as absent (owner)", owner.is_ok() and owner.unwrap() is None, owner)
        state = gateway.get_domain_state(CHECK_DOMAIN)
        self._ok("an absent domain probes as absent (state)", state.is_ok() and not state.unwrap()["exists"], state)

        provisioning = VirtualminProvisioningService(server)
        server.refresh_from_db(fields=["current_domains"])
        initial_domains = server.current_domains
        native_http = VirtualminGateway._execute_http_request
        phase, accepted = "unaccepted", 0
        wire_calls: list[str] = []

        def transport(gateway: Any, params: dict[str, Any], **kwargs: Any) -> Any:
            nonlocal accepted
            program = str(params.get("program"))
            wire_calls.append(program)
            if (
                program == "create-domain"
                and str(params.get("domain")) == CHECK_DOMAIN
                and gateway.server.pk == server.pk
            ):
                if phase == "unaccepted":
                    # Every automatic attempt is known not to have reached Native.
                    raise requests.exceptions.ConnectTimeout("Lab create: not dispatched")
                response = native_http(gateway, params, **kwargs)
                accepted += 1
                self._ok(
                    "the real CREATE response confirms completion",
                    VirtualminResponseParser.parse_response(response.text, program)["success"],
                )
                if phase == "lost":
                    raise requests.exceptions.ReadTimeout("Lab create: completed response lost")
                return response
            return native_http(gateway, params, **kwargs)

        middleware = list(settings.MIDDLEWARE)
        csrf = "django.middleware.csrf.CsrfViewMiddleware"
        if csrf not in middleware:
            middleware.append(csrf)
        with (
            override_settings(SETTINGS_MODULE=settings.SETTINGS_MODULE, MIDDLEWARE=middleware),
            patch.object(VirtualminGateway, "_execute_http_request", transport),
        ):
            service = self._service()
            failed = provisioning.create_virtualmin_account(
                VirtualminAccountCreationData(service=service, domain=CHECK_DOMAIN, username=CHECK_USER, server=server)
            )
            self._ok(
                "the undispatched create is a real retriable failure",
                failed.is_err() and retriability_of(failed) is Retriability.RETRIABLE,
                failed,
            )
            account = VirtualminAccount.objects.get(service=service)
            encrypted_password = account.encrypted_password
            job = VirtualminProvisioningJob.objects.get(account=account, operation="create_domain")
            self._ok(
                "the first failure creates no native domain",
                gateway.get_domain_owner(CHECK_DOMAIN).unwrap() is None and accepted == 0,
            )
            client = Client(enforce_csrf_checks=True)
            client.force_login(User.objects.get(email=LAB_STAFF_EMAIL, is_active=True, is_superuser=True))
            phase = "lost"
            retried, first_args = self._claimed_create_retry(client, job)
            job.refresh_from_db()
            self._ok(
                "an accepted lost reply stays UNKNOWN without replay",
                not retried["success"] and job.status == "failed" and job.next_retry_at is None and accepted == 1,
                retried,
            )
            phase = "observe"
            recovered, _ = self._claimed_create_retry(client, job)
            job.refresh_from_db()
            account.refresh_from_db()
            self._ok(
                "the claimed retry converges the owned present domain",
                recovered["success"] and job.result.get("recovered") == "remote domain already present",
                recovered,
            )
            self._ok(
                "recovery preserves credentials and creates only once",
                account.encrypted_password == encrypted_password and accepted == 1,
            )
            server.refresh_from_db(fields=["current_domains"])
            self._ok("the recovered account increments placement once", server.current_domains == initial_domains + 1)
            before = len(wire_calls)
            stale = retry_virtualmin_job(*first_args)
            self._ok(
                "stale retry delivery performs no native I/O",
                stale.get("action") == "stale_claim_discarded" and len(wire_calls) == before,
                stale,
            )
        row = gateway.call("list-domains", {"domain": CHECK_DOMAIN, "multiline": ""}).unwrap().data["data"][0]
        values = row["values"]
        self._ok("template is Default Settings", listing_attribute(values, "Template") == "Default Settings", values)
        features = set(listing_attribute(values, "Features").split())
        self._ok("default features enabled", {"unix", "dir", "web", "mysql"} <= features, features)
        description = listing_attribute(values, "Description")
        self._ok(
            "the description is neutral and the seed stays out of the listing",
            description == NEUTRAL_ACCOUNT_DESCRIPTION and "PRAHO=" not in json.dumps(values),
            description,
        )

        account.refresh_from_db()
        return account

    # ------------------------------------------------------------- checks 2 and 3

    def _check_differential_base_and_staging(self, account: Any, node: LabNode) -> str:
        from apps.provisioning.virtualmin_backup_service import REMOTE_ARCHIVE_DIR  # noqa: PLC0415
        from apps.provisioning.virtualmin_migration_service import migration_backup_params  # noqa: PLC0415

        self.stdout.write("Check 2/3: differential base kept and private staging")
        gateway = self._gateway(account.server)
        domain_id = node_exec(node.container, "virtualmin", "list-domains", "--domain", CHECK_DOMAIN, "--id-only")
        base = f"/var/webmin/modules/virtual-server/incremental/{domain_id.strip()}"

        # A base, made the way only a "base" role may: a full backup without no-differential.
        base_archive = f"{REMOTE_ARCHIVE_DIR}/labcheck_base.tar.gz"
        made = gateway.call(
            "backup-domain",
            {"domain": CHECK_DOMAIN, "dest": base_archive, "all-features": "", "mkdir": ""},
            timeout_seconds=900,
        )
        self._ok("base full backup ran", made.is_ok() and made.unwrap().success, made)
        before = self._file_state(node, base)
        self._ok("a differential base exists (non-vacuous)", before != "absent", before)

        # Check 3a: the staging directory is private, whatever mode Virtualmin gives the files.
        modes = node_exec(
            node.container, "stat", "-c", "%a %U %n", REMOTE_ARCHIVE_DIR, base_archive, f"{base_archive}.dom"
        ).split("\n")
        self._ok("staging directory is root 0700", modes[0].startswith("700 root "), modes)
        unreadable = node_exec(
            node.container,
            "sh",
            "-c",
            'su -s /bin/sh nobody -c "cat \\"$1\\"" >/dev/null 2>&1 && echo readable || echo denied',
            "sh",
            f"{base_archive}.dom",
        ).strip()
        self._ok(f"an unprivileged user cannot read the .dom sidecar ({modes[2].split()[0]})", unreadable == "denied")
        node_exec(node.container, "rm", "-f", base_archive, f"{base_archive}.dom", f"{base_archive}.info")

        # Check 2: each non-base backup leaves the base byte-identical.
        for label, argv in (
            ("ordinary full backup (CLI, job layer)", ["backup", CHECK_DOMAIN]),
            ("config-only backup (CLI, job layer)", ["backup", CHECK_DOMAIN, "--type", "config_only"]),
        ):
            out = io.StringIO()
            call_command("virtualmin_backup", *argv, stdout=out)
            self._ok(f"{label} completed", "Backup ID:" in out.getvalue(), out.getvalue()[-400:])
            after = self._file_state(node, base)
            self._ok(f"{label} kept the base", after == before, f"{before} -> {after}")
            self._ok(f"{label} left nothing staged (archive and sidecars fetched or removed)", not self._staged(node))

        archive = f"migration_{uuid.uuid4()}.tar.gz"
        migrated = gateway.call(
            "backup-domain", {"domain": CHECK_DOMAIN, **migration_backup_params(archive)}, timeout_seconds=900
        )
        self._ok("migration backup parameters accepted", migrated.is_ok() and migrated.unwrap().success, migrated)
        after = self._file_state(node, base)
        self._ok("migration backup kept the base", after == before, f"{before} -> {after}")
        path = f"{REMOTE_ARCHIVE_DIR}/{archive}"
        node_exec(node.container, "rm", "-f", path, f"{path}.dom", f"{path}.info")

        # Check 3b: a staging directory others can read makes the fetch refuse.
        node_exec(node.container, "chmod", "0755", REMOTE_ARCHIVE_DIR)
        try:
            refused = ""
            try:
                call_command("virtualmin_backup", "backup", CHECK_DOMAIN, stdout=io.StringIO())
            except CommandError as error:
                refused = str(error)
            self._ok("fetch refuses a world-readable staging directory", "fetch failed" in refused, refused[-300:])
            self._ok("the refused archive and its sidecars were removed", not self._staged(node))
        finally:
            node_exec(node.container, "chmod", "0700", REMOTE_ARCHIVE_DIR)
        logger.info("✅ [VirtualminLab] Differential base and staging checks passed")
        return base

    # ------------------------------------------------------------- check 4

    def _run_playbook(self, server: Any, playbook: str, extra: dict[str, Any] | None = None) -> None:
        from apps.infrastructure.ansible_service import AnsibleService  # noqa: PLC0415

        result = AnsibleService().run_playbook(server.node_deployment, playbook, extra, timeout_seconds=1800)
        ok = result.is_ok() and result.unwrap().success
        detail = result.unwrap_err() if result.is_err() else result.unwrap().stdout[-1500:]
        self._ok(f"{playbook} applied through AnsibleService", ok, detail)

    def _check_node_backup_playbook(self, server: Any, node: LabNode, base: str) -> None:
        """Explicit local mode keeps its nightly Webmin backup and differential base."""
        import json  # noqa: PLC0415

        self.stdout.write("Check 4: the node's nightly backup (virtualmin_backup.yml)")
        dest = "/var/backups/virtualmin/%Y-%m-%d"
        before = self._file_state(node, base)
        for run in (1, 2):
            self._run_playbook(server, "virtualmin_backup.yml", {"backup_enabled": True, "backup_storage": "local"})
            listing = json.loads(node_exec(node.container, "virtualmin", "list-scheduled-backups", "--json"))
            mine = [row for row in listing["data"] if row["values"].get("destination") == [dest]]
            self._ok(f"run {run}: exactly one schedule for {dest}", len(mine) == 1, listing["data"])
            values = mine[0]["values"]
            self._ok(
                f"run {run}: enabled, not differential",
                (values["enabled"], values["differential"]) == (["Yes"], ["No"]),
                values,
            )
            self._ok(f"run {run}: no legacy schedule left", len(listing["data"]) == 1, listing["data"])
        schedule_id = mine[0]["name"]
        cron = node_exec(
            node.container,
            "sh",
            "-c",
            'grep -l "^arg1=--id $1$" /etc/webmin/webmincron/crons/*.cron || true',
            "sh",
            schedule_id,
        ).strip()
        self._ok("Webmin cron runs the schedule", bool(cron), schedule_id)
        node_exec(node.container, "sh", "-c", "rm -rf /var/backups/virtualmin/????-??-??")
        node_exec(
            node.container,
            "sh",
            "-c",
            "cd /usr/share/webmin/virtual-server && WEBMIN_CONFIG=/etc/webmin WEBMIN_VAR=/var/webmin "
            # Webmin refuses a relative script path; this is what its cron runs.
            '/usr/share/webmin/virtual-server/backup.pl --id "$1" >/dev/null 2>&1',
            "sh",
            schedule_id,
        )
        members = node_exec(
            node.container,
            "sh",
            "-c",
            'for f in /var/backups/virtualmin/*/"$1".tar.gz; do tar -tzf "$f" | wc -l; done',
            "sh",
            CHECK_DOMAIN,
        ).split()
        self._ok("the scheduled run wrote a non-empty archive", bool(members) and int(members[0]) > 0, members)
        after = self._file_state(node, base)
        self._ok("the scheduled run kept the differential base", after == before, f"{before} -> {after}")
        node_exec(node.container, "sh", "-c", "rm -rf /var/backups/virtualmin/????-??-??")

    # ------------------------------------------------------------- check 4b

    def _chain_step(  # noqa: PLR0913  # Mirrors the playbook's inputs
        self,
        server: Any,
        node: LabNode,
        mode: str,
        token: str,
        *,
        expected_fp: str = "",
        action: str = "run",
        lock_wait: int = 60,
        archive: str = "",
    ) -> Any:
        """Run virtualmin_chain_backup.yml through AnsibleService; return the parsed result line."""
        from apps.provisioning.virtualmin_backup_service import (  # noqa: PLC0415
            VirtualminBackupService,
        )

        domain_id = node_exec(
            node.container, "virtualmin", "list-domains", "--domain", CHECK_DOMAIN, "--id-only"
        ).strip()
        variables: dict[str, Any] = {
            "chain_action": action,
            "chain_mode": mode if action == "run" else "",
            "chain_domain": CHECK_DOMAIN,
            "chain_domain_id": domain_id,
            "chain_token": token,
            "chain_lock_wait_seconds": lock_wait,
            "chain_archive": (archive or f"virtualmin_backup_{uuid.uuid4().hex}.tar.gz") if action == "run" else "",
        }
        if expected_fp:
            variables["chain_expected_fp"] = expected_fp
        outcome = VirtualminBackupService(server).run_chain_step(
            variables, token=token, mode=mode if action == "run" else "cancel", domain_id=domain_id
        )
        if outcome.is_err():
            raise CommandError(f"chain step {mode}/{action} unusable: {outcome.unwrap_err()}")
        return outcome.unwrap()

    def _check_chain_node_step(self, server: Any, node: LabNode) -> None:  # noqa: PLR0915  # One linear lab scenario
        """The locked node-side step: fresh snapshot, differential contents, and every refusal."""
        from apps.provisioning.virtualmin_backup_service import REMOTE_ARCHIVE_DIR  # noqa: PLC0415

        self.stdout.write("Check 4b: the chain step (virtualmin_chain_backup.yml)")
        domain_id = node_exec(
            node.container, "virtualmin", "list-domains", "--domain", CHECK_DOMAIN, "--id-only"
        ).strip()
        home = f"/home/{CHECK_USER}/public_html"

        def token() -> str:
            return str(uuid.uuid4())  # One fresh run token per step

        def write_file(name: str, content: str) -> None:
            node_exec(
                node.container,
                "sh",
                "-c",
                'printf "%s\n" "$2" > "$1" && chown "$3" "$1"',
                "sh",
                f"{home}/{name}",
                content,
                CHECK_USER,
            )

        def staged() -> list[str]:
            return self._staged(node)

        def regular_files(archive: str) -> set[str]:
            """Regular files in the archive's directory member (dirs and special entries excluded)."""
            listing = node_exec(
                node.container,
                "sh",
                "-c",
                'set -e; d=$(mktemp -d); trap \'rm -rf "$d"\' EXIT; tar -xzf "$1" -C "$d"; '
                'tar -tvf "$d"/*_dir.tar > "$d/list"; awk \'/^-/ {print $NF}\' "$d/list"',
                "sh",
                f"{REMOTE_ARCHIVE_DIR}/{archive}",
            )
            return {line.strip() for line in listing.splitlines() if line.strip()}

        def discard(*steps: Any) -> None:
            for step in steps:
                path = f"{REMOTE_ARCHIVE_DIR}/{step.archive}"
                node_exec(node.container, "rm", "-f", path, f"{path}.dom", f"{path}.info")

        write_file("chain-keep.txt", "unchanged after the base")
        write_file("chain-edit.txt", "first")
        try:
            base = self._chain_step(server, node, "base", token())
            self._ok("a base step succeeds", base.outcome == "ok" and base.ran, base)
            self._ok(
                "a base leaves a fresh snapshot (present, not the one before)",
                base.fp_after not in ("", "ABSENT", base.fp_before),
                base,
            )
            self._ok(
                "the step's fp_after is the snapshot on the node",
                base.fp_after == self._fingerprint(node, domain_id),
                base,
            )
            self._ok(
                "a base archive is complete (holds the unchanged file)",
                "./public_html/chain-keep.txt" in regular_files(base.archive),
            )

            again = self._chain_step(server, node, "base", token())
            self._ok(
                "Q9: a base with NO change still changes the snapshot hash",
                again.outcome == "ok" and again.fp_before == base.fp_after and again.fp_after != again.fp_before,
                (again.fp_before, again.fp_after),
            )
            discard(base)

            write_file("chain-edit.txt", "second")
            write_file("chain-new.txt", "new file")
            diff = self._chain_step(server, node, "differential", token(), expected_fp=again.fp_after)
            self._ok("a differential passes the fingerprint check", diff.outcome == "ok" and diff.ran, diff)
            self._ok(
                "a differential leaves the snapshot byte-identical",
                diff.fp_after == diff.fp_before == again.fp_after == self._fingerprint(node, domain_id),
                diff,
            )
            files = regular_files(diff.archive)
            self._ok(
                "a differential archive holds only the changed files",
                {"./public_html/chain-edit.txt", "./public_html/chain-new.txt"} <= files
                and "./public_html/chain-keep.txt" not in files,
                sorted(files),
            )
            self._ok(
                "a differential archive is smaller than the base archive",
                diff.size < again.size,
                (diff.size, again.size),
            )
            discard(diff, again)

            stale = self._chain_step(server, node, "differential", token(), expected_fp="0" * 64 + ":1")
            self._ok(
                "a differential with a stale fingerprint is refused before any backup runs",
                (stale.outcome, stale.reason, stale.ran) == ("refused", "fingerprint_mismatch", False),
                stale,
            )
            self._ok("the refused differential archived nothing", not staged(), staged())

            cancelled = token()
            marker = self._chain_step(server, node, "base", cancelled, action="cancel")
            self._ok("a cancel writes its marker under the lock", marker.outcome == "cancelled", marker)
            refused = self._chain_step(server, node, "base", cancelled)
            self._ok(
                "a cancelled token refuses to run",
                (refused.outcome, refused.reason, refused.ran) == ("refused", "cancelled", False) and not staged(),
                refused,
            )
            fresh = self._chain_step(server, node, "base", token())
            self._ok("another token still runs", fresh.outcome == "ok", fresh)
            discard(fresh)

            with self._hold_node_lock(node, f"/run/praho/chain-{domain_id}.lock") as held:
                busy = self._chain_step(server, node, "base", token(), lock_wait=5)
                self._ok("the lock fixture remained alive throughout the attempt", held.poll() is None, held.returncode)
                self._ok(
                    "a step cannot start while the lock is held",
                    (busy.outcome, busy.reason, busy.ran) == ("refused", "lock_busy", False),
                    busy,
                )
        finally:
            node_exec(
                node.container,
                "sh",
                "-c",
                'rm -f /run/praho/chain-"$1".* "$2"/virtualmin_backup_*',
                "sh",
                domain_id,
                REMOTE_ARCHIVE_DIR,
            )
            node_exec(
                node.container, "rm", "-f", f"{home}/chain-keep.txt", f"{home}/chain-edit.txt", f"{home}/chain-new.txt"
            )
        logger.info("✅ [VirtualminLab] Chain step checks passed")

    # ------------------------------------------------------------- check 4e

    def _check_chain_schedule(self, account: Any, node: LabNode) -> None:
        """The hourly schedule on the lab account: a base, then a differential, then a base after the node loses the snapshot."""
        from datetime import timedelta  # noqa: PLC0415
        from unittest.mock import patch  # noqa: PLC0415

        from django.utils import timezone  # noqa: PLC0415

        from apps.provisioning import virtualmin_tasks  # noqa: PLC0415
        from apps.provisioning.virtualmin_chain_schedule import run_chain_backup_sweep  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob  # noqa: PLC0415
        from apps.settings.services import SettingsService  # noqa: PLC0415

        self.stdout.write("Check 4e: the hourly schedule takes a base, then a differential, then a base again")
        domain_id = node_exec(
            node.container, "virtualmin", "list-domains", "--domain", CHECK_DOMAIN, "--id-only"
        ).strip()
        home = f"/home/{CHECK_USER}/public_html"
        flag = "provisioning.incremental_backups_enabled"
        only_this_account = VirtualminAccount.objects.filter(pk=account.pk)
        start = timezone.now()

        def reload() -> Any:
            return VirtualminAccount.objects.get(pk=account.pk)

        def sweep_and_run(ahead: timedelta) -> tuple[list[dict[str, Any]], list[Any]]:
            """One schedule pass, then run what it admitted in-process (the lab has no worker)."""
            with patch("django_q.tasks.async_task"):
                outcome = run_chain_backup_sweep(now=start + ahead, accounts=only_this_account)
            jobs = []
            for admitted in outcome["admitted"]:
                virtualmin_tasks.run_virtualmin_backup(admitted["job_id"])
                jobs.append(VirtualminProvisioningJob.objects.get(pk=admitted["job_id"]))
            return outcome["admitted"], jobs

        SettingsService.update_setting(flag, False)
        admitted, _ = sweep_and_run(timedelta(0))
        self._ok("with the flag off the schedule admits nothing", admitted == [], admitted)

        SettingsService.update_setting(flag, True)
        try:
            admitted, jobs = sweep_and_run(timedelta(0))
            self._ok(
                "an account with no chain gets a base",
                [row["role"] for row in admitted] == ["base"] and jobs[0].status == "completed",
                (admitted, [job.status_message for job in jobs]),
            )
            state = reload()
            self._ok("the base is the live chain", state.chain_base_id == jobs[0].pk, state.chain_base_id)
            pinned = state.chain_base_fingerprint

            admitted, _ = sweep_and_run(timedelta(minutes=5))
            self._ok("a fresh chain is left alone", admitted == [], admitted)

            node_exec(
                node.container,
                "sh",
                "-c",
                'printf scheduled > "$1" && chown "$2" "$1"',
                "sh",
                f"{home}/chain-schedule.txt",
                CHECK_USER,
            )
            admitted, jobs = sweep_and_run(timedelta(hours=25))
            self._ok(
                "a day later it takes a differential, which leaves the snapshot where it was",
                [row["role"] for row in admitted] == ["differential"]
                and jobs[0].status == "completed"
                and self._fingerprint(node, domain_id) == pinned,
                (admitted, [job.status_message for job in jobs]),
            )

            # The node loses the snapshot (somebody restored the domain in Virtualmin directly).
            node_exec(
                node.container,
                "sh",
                "-c",
                'rm -f /var/webmin/modules/virtual-server/incremental/"$1"',
                "sh",
                domain_id,
            )
            admitted, jobs = sweep_and_run(timedelta(hours=50))
            self._ok(
                "it admitted a differential for the missing snapshot",
                [row["role"] for row in admitted] == ["differential"],
                admitted,
            )
            self._ok(
                "the node refuses it and the chain ends",
                jobs[0].status == "failed"
                and "fingerprint_mismatch" in jobs[0].status_message
                and reload().chain_base_id is None,
                (jobs[0].status, jobs[0].status_message),
            )
            admitted, jobs = sweep_and_run(timedelta(hours=50, minutes=1))
            self._ok(
                "the next pass takes a base at once, with no backoff",
                [row["role"] for row in admitted] == ["base"]
                and jobs[0].status == "completed"
                and bool(reload().chain_base_id),
                (admitted, [job.status_message for job in jobs]),
            )
            self._ok("nothing is left staged by the schedule", not self._staged(node), self._staged(node))
        finally:
            SettingsService.update_setting(flag, False)
            node_exec(
                node.container,
                "sh",
                "-c",
                'rm -f "$1"/chain-schedule.txt /run/praho/chain-"$2".*',
                "sh",
                home,
                domain_id,
            )
        logger.info("✅ [VirtualminLab] Chain schedule checks passed")

    # ------------------------------------------------------------- check 4c

    def _check_chain_state(self, account: Any, node: LabNode) -> None:  # noqa: PLR0915  # One linear lab scenario
        """take_base_backup / take_differential_backup through the job layer, and confirm-stopped."""
        from apps.provisioning.virtualmin_backup_service import (  # noqa: PLC0415
            REMOTE_ARCHIVE_DIR,
            RestoreConfig,
        )
        from apps.provisioning.virtualmin_chain import resolve_chain_job  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob  # noqa: PLC0415
        from apps.provisioning.virtualmin_service import VirtualminBackupManagementService  # noqa: PLC0415
        from apps.settings.services import SettingsService  # noqa: PLC0415

        self.stdout.write("Check 4c: chain state through take_base_backup / take_differential_backup")
        domain_id = node_exec(
            node.container, "virtualmin", "list-domains", "--domain", CHECK_DOMAIN, "--id-only"
        ).strip()
        home = f"/home/{CHECK_USER}/public_html"
        management = VirtualminBackupManagementService(account.server)
        flag = "provisioning.incremental_backups_enabled"

        def reload() -> Any:
            return VirtualminAccount.objects.get(pk=account.pk)

        # The flag is the lab database's to set (the lab server switches it on for a developer): state it.
        SettingsService.update_setting(flag, False)
        refused = management.take_base_backup(account)
        self._ok(
            "with the flag off a base is refused", refused.is_err() and "disabled" in refused.unwrap_err(), refused
        )
        SettingsService.update_setting(flag, True)
        try:
            before = self._fingerprint(node, domain_id)
            first = management.take_base_backup(account, execute_inline=True)
            self._ok("take_base_backup completes through the job layer", first.is_ok(), first)
            base_one = first.unwrap()
            state = reload()
            self._ok("the base installs chain_base", state.chain_base_id == base_one.pk, state.chain_base_id)
            fresh = self._fingerprint(node, domain_id)
            self._ok("a fresh snapshot is on the node", fresh not in ("ABSENT", before), (before, fresh))
            self._ok(
                "the account pins exactly that fingerprint",
                state.chain_base_fingerprint == fresh,
                state.chain_base_fingerprint,
            )
            self._ok("nothing left staged after the base", not self._staged(node), self._staged(node))

            second = management.take_base_backup(account, execute_inline=True).unwrap()
            state = reload()
            self._ok(
                "a second base replaces the first (new snapshot, new epoch)",
                state.chain_base_id == second.pk and state.chain_base_fingerprint != fresh and state.chain_epoch > 1,
                (state.chain_base_id, state.chain_epoch),
            )
            epoch = state.chain_epoch
            pinned = state.chain_base_fingerprint

            node_exec(
                node.container,
                "sh",
                "-c",
                'printf changed > "$1" && chown "$2" "$1"',
                "sh",
                f"{home}/chain-state.txt",
                CHECK_USER,
            )
            diff = management.take_differential_backup(account, execute_inline=True)
            self._ok("take_differential_backup completes through the job layer", diff.is_ok(), diff)
            state = reload()
            self._ok(
                "a differential extends the chain without moving the snapshot",
                (state.chain_base_id, state.chain_epoch, state.chain_base_fingerprint) == (second.pk, epoch, pinned)
                and self._fingerprint(node, domain_id) == pinned,
                (state.chain_base_id, state.chain_epoch),
            )
            self._ok(
                "the differential recorded its lineage",
                diff.unwrap().result.get("fp_after") == pinned,
                diff.unwrap().result,
            )

            # Confirm stopped: a parked differential's token can never run once resolved.
            token = str(uuid.uuid4())
            parked = VirtualminProvisioningJob.objects.create(
                operation="backup_domain",
                account=state,
                server=account.server,
                status="attention",
                parameters={
                    "chain_role": "differential",
                    "chain_token": token,
                    "chain_epoch": epoch,
                    "virtualmin_domain_id": domain_id,
                },
                result={"retriability": "unknown"},
            )
            resolved = resolve_chain_job(parked, resolved_by="lab", note="lab check")
            self._ok("confirm stopped succeeds on a reachable node", resolved.is_ok(), resolved)
            parked.refresh_from_db()
            state = reload()
            self._ok(
                "it cleared the chain and released the job",
                parked.status == "failed" and state.chain_base_id is None and state.chain_epoch == epoch + 1,
                (parked.status, state.chain_base_id, state.chain_epoch),
            )
            late = self._chain_step(account.server, node, "differential", token, expected_fp=pinned)
            self._ok(
                "the resolved token refuses to run, even for a delayed invocation",
                (late.outcome, late.reason, late.ran) == ("refused", "cancelled", False),
                late,
            )

            # Stranded archive: a step ran and its result was lost, so its archive and the .dom
            # sidecar (database passwords) sit in staging. Confirm stopped removes them.
            stranded_token = str(uuid.uuid4())
            stranded_archive = f"virtualmin_backup_{uuid.uuid4().hex}.tar.gz"
            ran = self._chain_step(account.server, node, "base", stranded_token, archive=stranded_archive)
            staged = self._staged(node)
            self._ok(
                "a step whose result was lost leaves its archive and sidecar staged",
                ran.outcome == "ok" and stranded_archive in staged and f"{stranded_archive}.dom" in staged,
                staged,
            )
            parked = VirtualminProvisioningJob.objects.create(
                operation="backup_domain",
                account=reload(),
                server=account.server,
                status="attention",
                parameters={
                    "chain_role": "base",
                    "chain_token": stranded_token,
                    "chain_epoch": reload().chain_epoch,
                    "virtualmin_domain_id": domain_id,
                    "archive_name": stranded_archive,
                },
                result={"retriability": "unknown"},
            )
            resolved = resolve_chain_job(parked, resolved_by="lab", note="stranded archive check")
            self._ok("confirm stopped releases the stranded job", resolved.is_ok(), resolved)
            self._ok(
                "nothing is left in staging (archive, .dom and .info are gone)",
                not self._staged(node),
                self._staged(node),
            )

            # A restore ends the chain too.
            third = management.take_base_backup(account, execute_inline=True).unwrap()
            self._ok("a new base starts a new chain", reload().chain_base_id == third.pk)
            restore = management.create_restore_job(
                account, RestoreConfig(backup_id="lab-check", force_restore=True), execute_inline=False
            )
            self._ok("restore admission clears the chain", restore.is_ok() and reload().chain_base_id is None, restore)
            if restore.is_ok():
                VirtualminProvisioningJob.objects.filter(
                    pk=restore.unwrap().pk
                ).update(  # fsm-bypass: lab cleanup of a job that never ran
                    status="failed"
                )
        finally:
            SettingsService.update_setting(flag, False)
            node_exec(
                node.container,
                "sh",
                "-c",
                'rm -f "$1"/chain-state.txt /run/praho/chain-"$2".* "$3"/virtualmin_backup_*',
                "sh",
                home,
                domain_id,
                REMOTE_ARCHIVE_DIR,
            )
        logger.info("✅ [VirtualminLab] Chain state checks passed")

    def _check_pair_restore_probes(self, inside: list[tuple[float, str, str, str]], expected_hosts: set[str]) -> None:
        violations = [
            row for row in inside if row[2:] != (("404", "404") if row[1] in NEUTRAL_PROBE_HOSTS else ("503", "503"))
        ]
        self._ok(
            "named hosts stayed at 503 and unclaimed hosts at neutral 404 on both ports throughout both restores",
            len(inside) >= MIN_PROBES and not violations,
            (len(inside), violations[:5]),
        )
        probed_hosts = {row[1] for row in inside}
        self._ok(
            "every odd Host spelling, every alias, an unnamed Host and the bare IP were probed",
            expected_hosts <= probed_hosts,
            sorted(probed_hosts),
        )

    def _check_pair_restore(self, account: Any, node: LabNode) -> None:  # noqa: C901, PLR0915  # One linear lab scenario
        """Pair restore against the real node: barrier, ordering, data, and a failure between the restores.

        Check 4d. A base and its differential are restored as one workflow while a probe on the node
        requests the domain on ports 80 and 443 every 50 ms. Named hosts must answer 503 from the moment
        the barrier is verified until the second restore has finished; unknown hosts and bare IPs retain
        the root-owned neutral 404. Every checkpoint must show the
        domain disabled; the data must be base plus differential (files deleted after the base
        reappear, as documented); reconcile alone re-enables the domain. A second run is stopped
        between the two restores by a cancel marker: the domain must stay disabled behind the
        maintenance page and the job must sit in attention until it is resolved.
        """
        from apps.provisioning import virtualmin_tasks  # noqa: PLC0415
        from apps.provisioning.virtualmin_migration_models import account_has_active_operation  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob  # noqa: PLC0415
        from apps.provisioning.virtualmin_pair_restore import (  # noqa: PLC0415
            PAIR_PLAYBOOK,
            release_restore_hold,
            resolve_pair_job,
        )
        from apps.provisioning.virtualmin_service import VirtualminBackupManagementService  # noqa: PLC0415
        from apps.settings.services import SettingsService  # noqa: PLC0415

        self.stdout.write("Check 4d: pair restore behind the write barrier")
        # The scenario below runs the pair through production code; this ties it to the playbook by name.
        self._ok("the pair restore runs virtualmin_pair_restore.yml", PAIR_PLAYBOOK == "virtualmin_pair_restore.yml")
        domain_id = node_exec(
            node.container, "virtualmin", "list-domains", "--domain", CHECK_DOMAIN, "--id-only"
        ).strip()
        home = f"/home/{CHECK_USER}/public_html"
        management = VirtualminBackupManagementService(account.server)
        flag = "provisioning.incremental_backups_enabled"
        probe_log, probe_stop = "/tmp/pair-probe.log", "/tmp/pair-probe.stop"  # noqa: S108  # nosec B108 - path inside the throwaway lab container, not the host /tmp

        def write(name: str, content: str) -> None:
            node_exec(
                node.container,
                "sh",
                "-c",
                'printf %s "$2" > "$1" && chown "$3" "$1"',
                "sh",
                f"{home}/{name}",
                content,
                CHECK_USER,
            )

        def read(name: str) -> str:
            return node_exec(
                node.container, "sh", "-c", 'cat "$1" 2>/dev/null || printf ABSENT', "sh", f"{home}/{name}"
            ).strip()

        def remove(name: str) -> None:
            node_exec(node.container, "rm", "-f", f"{home}/{name}")

        def disabled_on_node() -> bool:
            listing = node_exec(node.container, "virtualmin", "list-domains", "--disabled", "--name-only")
            return CHECK_DOMAIN in listing.split()

        def maintenance_up() -> bool:
            listing = node_exec(
                node.container, "sh", "-c", "ls /etc/apache2/conf-enabled | grep -c praho-maint || true"
            )
            return listing.strip() not in ("", "0")

        def http_code(port: int) -> str:
            ip = node_exec(
                node.container,
                "sh",
                "-c",
                'virtualmin list-domains --domain "$1" --multiline | sed -n "s/^ *IP address: *\\([0-9.]*\\).*/\\1/p" | head -n 1',
                "sh",
                CHECK_DOMAIN,
            ).strip()
            scheme = "https" if port == HTTPS_PORT else "http"
            return node_exec(
                node.container,
                "curl",
                "-sk",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "5",
                "--resolve",
                f"{CHECK_DOMAIN}:{port}:{ip}",
                f"{scheme}://{CHECK_DOMAIN}/",
            ).strip()

        # Every name the virtual host answers to, in the spellings a client may use,
        # plus an unclaimed Host and bare IP handled by the neutral default site.
        odd_hosts = (
            CHECK_DOMAIN.upper(),
            f"{CHECK_DOMAIN}.",
            f"www.{CHECK_DOMAIN}",
            f"mail.{CHECK_DOMAIN}",
            f"webmail.{CHECK_DOMAIN}",
            f"admin.{CHECK_DOMAIN}",
            "unknown.invalid",
        )

        def start_probe() -> subprocess.Popen[bytes]:
            names = " ".join((CHECK_DOMAIN, *odd_hosts))
            loop = (
                f"rm -f {probe_stop} {probe_log}; "
                f'ip=$(virtualmin list-domains --domain {CHECK_DOMAIN} --multiline | sed -n "s/^ *IP address: *\\([0-9.]*\\).*/\\1/p" | head -n 1); '
                f"while [ ! -e {probe_stop} ]; do t=$(date +%s.%N); "
                f"for h in {names}; do "
                f'a=$(curl -s -o /dev/null -w "%{{http_code}}" --max-time 3 --resolve $h:80:$ip http://$h/); '
                f'b=$(curl -sk -o /dev/null -w "%{{http_code}}" --max-time 3 --resolve $h:443:$ip https://$h/); '
                f'echo "$t $h $a $b" >> {probe_log}; done; '
                f'a=$(curl -s -o /dev/null -w "%{{http_code}}" --max-time 3 http://$ip/); '
                f'b=$(curl -sk -o /dev/null -w "%{{http_code}}" --max-time 3 https://$ip/); '
                f'echo "$t IP-LITERAL $a $b" >> {probe_log}; sleep 0.05; done'
            )
            return subprocess.Popen(["docker", "exec", node.container, "sh", "-c", loop])  # noqa: S607  # Fixed argv, lab container

        def stop_probe(process: subprocess.Popen[bytes]) -> list[tuple[float, str, str, str]]:
            node_exec(node.container, "touch", probe_stop)
            process.wait(timeout=30)
            rows = []
            for line in node_exec(node.container, "cat", probe_log).splitlines():
                at, host, port80, port443 = line.split()
                rows.append((float(at), host, port80, port443))
            return rows

        SettingsService.update_setting(flag, True)
        probe: subprocess.Popen[bytes] | None = None
        try:
            # S0 -> base -> S1 -> differential -> damage.
            write("keep.txt", "keep")
            write("change.txt", "v0")
            write("delete-me.txt", "gone-soon")
            base = management.take_base_backup(account, execute_inline=True).unwrap()
            write("change.txt", "v1")
            write("added.txt", "added")
            remove("delete-me.txt")
            diff = management.take_differential_backup(account, execute_inline=True).unwrap()
            base_id, diff_id = base.result["backup_id"], diff.result["backup_id"]
            write("change.txt", "damaged")
            remove("added.txt")
            self._ok("the domain is serving before the restore", http_code(80) not in ("503", "000"), http_code(80))
            self.stdout.write(
                "  odd Host spellings probed during the restore: " + ", ".join((*odd_hosts, "IP-LITERAL"))
            )

            probe = start_probe()
            time.sleep(1)
            admitted = management.create_pair_restore_job(
                account, base_id, diff_id, force_restore=True, execute_inline=True
            )
            rows = stop_probe(probe)
            probe = None
            if admitted.is_err():
                latest = (
                    VirtualminProvisioningJob.objects.filter(operation="restore_domain").order_by("-created_at").first()
                )
                self.stdout.write(
                    f"  pair checkpoints reached: {latest.parameters.get('pair_checkpoints') if latest else None}"
                )
                self.stdout.write(
                    node_exec(
                        node.container, "sh", "-c", f"cat /run/praho/pair-{domain_id}.diag 2>&1 | head -60 || true"
                    )
                )
            self._ok("the pair restore completes through the job layer", admitted.is_ok(), admitted)
            job = admitted.unwrap()
            checkpoints = job.result["pair_checkpoints"]
            self._ok(
                "the node reached every checkpoint in order",
                [c["step"] for c in checkpoints] == ["barrier_up", "after_base", "after_differential", "barrier_down"],
                [c["step"] for c in checkpoints],
            )
            self._ok(
                "the domain was disabled at every checkpoint", all(c["disabled"] for c in checkpoints), checkpoints
            )
            start, end = float(checkpoints[0]["at"]), float(checkpoints[2]["at"])
            inside = [row for row in rows if start <= row[0] <= end]
            self._check_pair_restore_probes(inside, {CHECK_DOMAIN, *odd_hosts, "IP-LITERAL"})
            self._ok(
                "the domain was serving before the barrier",
                any(row[2] not in ("503", "000") for row in rows if row[0] < start and row[1] == CHECK_DOMAIN),
                rows[:3],
            )
            self._ok("the data is base plus differential: changed file", read("change.txt") == "v1", read("change.txt"))
            self._ok(
                "the data is base plus differential: file added after the base",
                read("added.txt") == "added",
                read("added.txt"),
            )
            self._ok("the base's file is there", read("keep.txt") == "keep", read("keep.txt"))
            self._ok(
                "a file deleted after the base reappears (documented)",
                read("delete-me.txt") == "gone-soon",
                read("delete-me.txt"),
            )
            self._ok("the domain is left disabled by the workflow", disabled_on_node() and not maintenance_up())
            self._ok("nothing is left in staging", not self._staged(node), self._staged(node))
            state = VirtualminAccount.objects.get(pk=account.pk)
            self._ok("PRAHO holds the account suspended until reconcile", state.status == "suspended", state.status)
            reconciled = virtualmin_tasks.reconcile_virtualmin_service_state(str(state.service_id))
            self._ok(
                "reconcile alone re-enables the domain",
                reconciled.get("action") == "unsuspended" and not disabled_on_node(),
                reconciled,
            )

            # A stop between the two restores: a cancel marker lands while the node holds the pair.
            write("change.txt", "damaged-again")
            remove("added.txt")
            second = management.create_pair_restore_job(
                account, base_id, diff_id, force_restore=True, execute_inline=False, step_hold_seconds=6
            ).unwrap()
            token = second.parameters["pair_token"]
            marker = f"/run/praho/chain-{domain_id}.cancelled.{token}"
            progress = f"/run/praho/pair-{domain_id}.progress"
            stopper_error: list[str] = []

            def cancel_between_the_restores() -> None:
                deadline = time.monotonic() + 600
                while time.monotonic() < deadline:
                    cancel = f"grep -q after_base {progress} 2>/dev/null && : > {marker} && echo hit"
                    seen = self._docker("exec", node.container, "sh", "-c", cancel)
                    if "hit" in seen.stdout:
                        return
                    time.sleep(0.2)
                stopper_error.append("never saw the base restore finish")

            stopper = threading.Thread(target=cancel_between_the_restores)
            stopper.start()
            virtualmin_tasks.run_virtualmin_restore(str(second.pk))
            stopper.join(timeout=30)
            second.refresh_from_db()
            self._ok("the injected stop was delivered between the restores", not stopper_error, stopper_error)
            self._ok("the job is in attention", second.status == "attention", (second.status, second.status_message))
            steps = [c["step"] for c in second.parameters.get("pair_checkpoints", [])]
            self._ok(
                "it stopped after the base and before the differential", steps == ["barrier_up", "after_base"], steps
            )
            self._ok("the domain stays disabled", disabled_on_node())
            self._ok(
                "the maintenance page stays up", maintenance_up() and http_code(80) == "503" and http_code(443) == "503"
            )
            self._ok("the account stays excluded", account_has_active_operation(account))
            self._ok(
                "the node holds the base but not the differential's changes",
                read("change.txt") == "v0" and read("added.txt") == "ABSENT",
                (read("change.txt"), read("added.txt")),
            )

            resolved = resolve_pair_job(second, resolved_by="lab", note="stopped between the restores")
            self._ok("the operator's resolution releases the node first", resolved.is_ok(), resolved)
            self._ok(
                "the maintenance page is down and the domain still disabled",
                not maintenance_up() and disabled_on_node(),
            )
            self._ok("the stranded archives are removed", not self._staged(node), self._staged(node))
            held = VirtualminAccount.objects.get(pk=account.pk)
            self._ok(
                "the half-restored account is held with its safety backup named",
                held.restore_hold == "half_restored" and bool(held.restore_hold_safety_backup_id),
                (held.restore_hold, held.restore_hold_safety_backup_id),
            )
            reconciled = virtualmin_tasks.reconcile_virtualmin_service_state(str(account.service_id))
            self._ok(
                "reconcile leaves the held domain disabled",
                reconciled.get("action") == "operation_active" and disabled_on_node(),
                reconciled,
            )
            backstop = virtualmin_tasks.reconcile_divergent_services_task()
            self._ok(
                "the divergence backstop leaves it alone too",
                not backstop.get("queued") and disabled_on_node(),
                backstop,
            )
            self._ok(
                "the job is failed and the account released from the job",
                VirtualminProvisioningJob.objects.get(pk=second.pk).status == "failed",
            )
            # Only an explicit staff decision brings it live: "Re-enable as is".
            self._ok("staff re-enable it as it is", release_restore_hold(account.pk, how="lab", actor="lab"))
            reconciled = virtualmin_tasks.reconcile_virtualmin_service_state(str(account.service_id))
            self._ok(
                "reconcile enables it only after that decision",
                reconciled.get("action") == "unsuspended" and not disabled_on_node(),
                reconciled,
            )
        finally:
            if probe is not None:
                node_exec(node.container, "touch", probe_stop)
            SettingsService.update_setting(flag, False)
            node_exec(
                node.container,
                "sh",
                "-c",
                'rm -f "$1"/keep.txt "$1"/change.txt "$1"/added.txt "$1"/delete-me.txt /etc/apache2/conf-enabled/zz-praho-maint-* '
                '/run/praho/chain-"$2".* /run/praho/pair-"$2".* /run/praho/maint-"$2".pem "$3"/virtualmin_backup_* '
                '&& virtualmin enable-domain --domain "$4" >/dev/null 2>&1; true',
                "sh",
                home,
                domain_id,
                "/var/lib/praho-transfer",
                CHECK_DOMAIN,
            )
        logger.info("✅ [VirtualminLab] Pair restore checks passed")

    def _fingerprint(self, node: LabNode, domain_id: str) -> str:
        """The node's snapshot fingerprint, computed independently of the step's script."""
        return node_exec(
            node.container,
            "sh",
            "-c",
            'f=/var/webmin/modules/virtual-server/incremental/"$1"; if [ -f "$f" ]; '
            'then printf "%s:%s" "$(sha256sum < "$f" | cut -d" " -f1)" "$(stat -c %s "$f")"; else printf ABSENT; fi',
            "sh",
            domain_id,
        ).strip()

    # ------------------------------------------------------------- check 5

    def _check_node_deploy_playbook(self, server: Any) -> tuple[str, str, Any]:
        """Shared API enrollment succeeds on an installed panel and its user can provision."""

        from apps.provisioning.virtualmin_gateway import VirtualminConfig, VirtualminGateway  # noqa: PLC0415
        from apps.provisioning.virtualmin_models import VirtualminServer  # noqa: PLC0415

        self.stdout.write("Check 5: installed-panel API enrollment (virtualmin_security_enroll.yml)")
        user, password = server.api_username, server.get_api_password()
        self._run_playbook(
            server,
            "virtualmin_security_enroll.yml",
            {"security_hardening_approved": True, "praho_api_user": user, "praho_api_password": password},
        )
        as_api_user = VirtualminServer.objects.get(pk=server.pk)  # unsaved credential swap
        as_api_user.api_username = user
        as_api_user.set_api_password(password)
        gateway = VirtualminGateway(VirtualminConfig(server=as_api_user, use_credential_vault=False))
        listed = gateway.call("list-domains", {"multiline": ""})
        self._ok("the API user authenticates", listed.is_ok() and listed.unwrap().success, listed)
        for program in ("disable-domain", "enable-domain"):
            changed = gateway.call(program, {"domain": CHECK_DOMAIN}, timeout_seconds=600)
            self._ok(f"the API user can {program}", changed.is_ok() and changed.unwrap().success, changed)
        templates = gateway.list_templates()
        self._ok(
            "the API user lists the Default Settings template",
            templates.is_ok() and "Default Settings" in templates.unwrap(),
            templates,
        )
        self._check_api_user_backup_and_restore(gateway)
        return user, password, gateway

    def _check_api_user_backup_and_restore(self, gateway: Any) -> None:
        """PRAHO's own backup and restore parameters, sent as the deployed API user.

        `backup-domain --mkdir` is refused to non-master callers, so this also
        proves the helper's user really is a Virtualmin master administrator.
        """
        from apps.provisioning.virtualmin_backup_service import (  # noqa: PLC0415
            CHAIN_ROLE_STANDALONE,
            REMOTE_ARCHIVE_DIR,
            differential_flags,
            restore_domain_params,
        )

        node = load_state().node("vm-b")
        node_exec(node.container, "rm", "-rf", REMOTE_ARCHIVE_DIR)
        archive = f"{REMOTE_ARCHIVE_DIR}/virtualmin_backup_{uuid.uuid4().hex}.tar.gz"
        backed_up = gateway.call(
            "backup-domain",
            {
                "domain": CHECK_DOMAIN,
                "dest": archive,
                "all-features": "",
                "mkdir": "",
                **differential_flags(CHAIN_ROLE_STANDALONE),
            },
            timeout_seconds=900,
        )
        self._ok(
            "the API user runs PRAHO's full backup (mkdir, no-differential)",
            backed_up.is_ok() and backed_up.unwrap().success,
            backed_up,
        )
        mode = node_exec(node.container, "stat", "-c", "%a %U", REMOTE_ARCHIVE_DIR).strip()
        self._ok("mkdir created the staging directory root 0700", mode == "700 root", mode)
        restored = gateway.call(
            "restore-domain", restore_domain_params(domain=CHECK_DOMAIN, source=archive), timeout_seconds=900
        )
        self._ok(
            "the API user restores it over the live domain",
            restored.is_ok() and restored.unwrap().success,
            restored,
        )
        node_exec(node.container, "rm", "-f", archive, f"{archive}.dom", f"{archive}.info")

    # ------------------------------------------------------------- check 6

    @staticmethod
    def _docker(*argv: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # Fixed argv against local lab containers
            ["docker", *argv],  # noqa: S607  # docker from PATH, dev-only command
            input=stdin,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def _probe_from_vm_a(self, node: LabNode, user: str, password: str) -> str:
        """remote.cgi, then a login-form session, as `user` from vm-a to vm-b.

        Returns "api=<status> session=<yes|no> page=<status>". Webmin answers a
        login from a refused address with a session, then refuses every page
        behind it, so the page status is what proves the lock.
        """
        target = f"https://{container_address(node.container)}:10000"
        result = self._docker("exec", "vmlab-a", "bash", "-c", _LOCK_PROBE, "lock-probe", user, password, target)
        if result.returncode != 0:
            raise CommandError(f"lock probe from vm-a failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def _set_user_allow(self, node: LabNode, user: str, password: str, networks: list[str]) -> None:
        """Re-run the deployed helper on the node with another allow list."""
        result = self._docker(
            "exec",
            "-i",
            node.container,
            "/usr/local/sbin/praho-webmin-api-user",
            user,
            *networks,
            stdin=password + "\n",
        )
        if result.returncode != 0:
            raise CommandError(f"praho-webmin-api-user failed: {result.stderr.strip()}")

    def _check_api_user_lock(self, node: LabNode, user: str, password: str, gateway: Any) -> None:
        self.stdout.write("Check 6a: the API user logs in only from the node admin allowlist")
        # No firewall during this check (a previous run's harden play leaves one),
        # so what refuses vm-a here can only be the per-user lock. Check 6b
        # applies the firewall again.
        node_exec(node.container, "sh", "-c", "if command -v ufw >/dev/null; then ufw --force disable; fi")
        platform = container_address("vmlab-a", "Gateway")
        other = container_address("vmlab-a")
        listed = gateway.call("list-domains", {"multiline": ""})
        self._ok(f"from Platform ({platform}) remote.cgi works", listed.is_ok() and listed.unwrap().success, listed)
        refused = self._probe_from_vm_a(node, user, password)
        self._ok(
            f"from vm-a ({other}) remote.cgi and every page are refused",
            refused.startswith("api=403") and refused.endswith("page=403"),
            refused,
        )
        self._set_user_allow(node, user, password, [f"{platform}/32", f"{other}/32"])
        try:
            allowed = self._probe_from_vm_a(node, user, password)
            self._ok(
                "with vm-a on the user's allow list the same calls succeed",
                allowed == "api=200 session=yes page=200",
                allowed,
            )
        finally:
            self._set_user_allow(node, user, password, [f"{platform}/32"])
        again = self._probe_from_vm_a(node, user, password)
        self._ok("taken off again, vm-a is refused again", again.startswith("api=403"), again)

    def _check_firewall(self, server: Any, node: LabNode, gateway: Any) -> None:
        self.stdout.write("Check 6b: SSH and Webmin open only to the allowlist (virtualmin_firewall.yml)")
        address = container_address(node.container)

        def reach(port: int, scheme: str) -> str:
            result = self._docker(
                "exec",
                "vmlab-a",
                "curl",
                "-sk",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "5",
                f"{scheme}://{address}:{port}/",
            )
            return result.stdout.strip() or "000"

        # Baseline without a firewall, so the refusal below is the play's doing.
        node_exec(node.container, "sh", "-c", "if command -v ufw >/dev/null; then ufw --force disable; fi")
        before = reach(10000, "https")
        self._ok("before the play, vm-a reaches vm-b:10000", before != "000", before)
        for run in (1, 2):
            # A second run proves the enrolled SSH connection remains usable.
            self._run_playbook(server, "virtualmin_firewall.yml")
            self.stdout.write(f"    firewall run {run} done")
        after = reach(10000, "https")
        self._ok("after the play, vm-a cannot reach vm-b:10000", after == "000", after)
        web = reach(80, "http")
        # Any HTTP answer proves the port is open. A request by address is claimed by no domain, so the
        # node's default site answers it with its empty 404 (ADR-0061 P1.16); "000" means no connection.
        self._ok("port 80 stays open to vm-a", web in {"200", "404"}, web)
        listed = gateway.call("list-domains", {"multiline": ""})
        self._ok("Platform still reaches the API", listed.is_ok() and listed.unwrap().success, listed)


_LOCK_PROBE = r"""
set -uo pipefail
user="$1"; pass="$2"; target="$3"
jar="$(mktemp)"
trap 'rm -f "${jar}"' EXIT
api="$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' -u "${user}:${pass}" \
  "${target}/virtual-server/remote.cgi?program=list-domains&json=1")"
curl -sk --max-time 10 -o /dev/null -c "${jar}" -b 'testing=1' \
  --data-urlencode "user=${user}" --data-urlencode "pass=${pass}" "${target}/session_login.cgi"
if grep -q $'\tsid\t' "${jar}"; then session=yes; else session=no; fi
page="$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' -b "${jar}" "${target}/sysinfo.cgi")"
echo "api=${api} session=${session} page=${page}"
"""
