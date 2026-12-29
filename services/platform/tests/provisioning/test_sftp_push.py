"""Who reaches a node's SFTP listener, and pushing that full list (#787, ADR-0073, plan D3/D7)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.db import connection, transaction
from django.test import TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from django_q.models import Schedule

from apps.audit.models import AuditEvent
from apps.common.types import Err, Ok
from apps.provisioning import sftp_allowlist, sftp_push
from apps.provisioning.sftp_allowlist_models import SftpAllowedNetwork, SftpNodeState
from apps.provisioning.tenant_verification import verify_account_tenancy
from apps.provisioning.virtualmin_migration_models import VirtualminMigration
from apps.provisioning.virtualmin_models import VirtualminAccount, VirtualminProvisioningJob
from apps.provisioning.virtualmin_security import node_identity
from apps.provisioning.virtualmin_tasks import setup_virtualmin_scheduled_tasks
from tests.factories.node_security_factories import tenant_node
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_virtualmin_tasks import VirtualminTaskTestBase

CONNECTION = "connection-identity-1"


def bind(account: VirtualminAccount, **overrides: object) -> VirtualminAccount:
    identity = {
        "server_id": str(account.server_id),
        "node_identity": node_identity(account.server),
        "domain_id": "1700000001",
        "user": account.virtualmin_username,
        "uid": 1001,
        "home": f"/home/{account.virtualmin_username}",
        **overrides,
    }
    VirtualminAccount.objects.filter(pk=account.pk).update(sftp_native_identity=identity)
    account.refresh_from_db()
    return account


class SftpCase(TestCase):
    def setUp(self) -> None:
        patcher = patch("apps.provisioning.virtualmin_security.connection_identity", return_value=CONNECTION)
        patcher.start()
        self.addCleanup(patcher.stop)
        enqueue = patch.object(sftp_push, "_enqueue")
        self.enqueued = enqueue.start()
        self.addCleanup(enqueue.stop)
        self.server = make_server()
        self.account = bind(make_account(self.server))
        with self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()

    def users(self) -> list[str]:
        return [entry["user"] for entry in sftp_push.sftp_access_for(self.server)]


class AccessRuleTests(SftpCase):
    def test_a_bound_active_account_with_a_live_entry_is_pushed_with_its_native_owner(self) -> None:
        (entry,) = sftp_push.sftp_access_for(self.server)
        self.assertEqual(
            {key: entry[key] for key in ("domain_id", "user", "uid", "home")},
            {
                "domain_id": "1700000001",
                "user": self.account.virtualmin_username,
                "uid": 1001,
                "home": f"/home/{self.account.virtualmin_username}",
            },
        )
        (network,) = entry["networks"]
        self.assertEqual(network["cidr"], "8.8.8.8/32")
        self.assertIsInstance(network["expires_at"], int)

    def test_a_node_without_customer_sftp_gets_no_list(self) -> None:
        v3 = make_server("virtualmin-web-only-v3")
        account = bind(make_account(v3))
        sftp_allowlist.add_network(account.pk, "8.8.8.9").unwrap()
        self.assertEqual(sftp_push.sftp_access_for(v3), [])

    def test_identity_must_name_this_node_its_current_connection_and_this_owner(self) -> None:
        for overrides in (
            {"server_id": str(make_server().pk)},
            {"node_identity": "another"},
            {"user": "someoneelse"},
            {"uid": "1001"},
        ):
            with self.subTest(overrides=overrides):
                bind(self.account, **overrides)
                self.assertEqual(self.users(), [])
        VirtualminAccount.objects.filter(pk=self.account.pk).update(sftp_native_identity={})
        self.assertEqual(self.users(), [])

    def test_platform_side_connection_inputs_never_unbind_the_recorded_owner(self) -> None:
        # Editing the egress or administrative networks, rotating a credential or upgrading a helper changes the
        # connection identity but no account on the machine: every recorded owner would otherwise need a new check.
        user = self.account.virtualmin_username
        self.assertEqual(self.users(), [user])
        with patch("apps.provisioning.virtualmin_security.connection_identity", return_value="egress-edited"):
            self.assertEqual(self.users(), [user])
            self.assertEqual(sftp_push.accounts_needing_identity(self.server), [])

    def test_another_machine_behind_the_row_unbinds_the_recorded_owner(self) -> None:
        user = self.account.virtualmin_username
        for field, value in (("hostname", "rebuilt.example.test"), ("imported_ssh_host_keys", "ssh-ed25519 AAAAnew")):
            with self.subTest(field=field):
                bind(self.account)
                self.assertEqual(self.users(), [user])
                setattr(self.server, field, value)
                self.server.save()  # the hostname is a natural key: only save() re-binds its secrets
                self.assertEqual(self.users(), [])
                self.assertEqual(sftp_push.accounts_needing_identity(self.server), [self.account.pk])

    def test_the_node_identity_reads_the_machine_and_nothing_platform_side(self) -> None:
        from types import SimpleNamespace  # noqa: PLC0415

        deployed = SimpleNamespace(pk=7, external_node_id="hcloud-1", ssh_host_keys={"ed25519": "AAAA1"})
        server = SimpleNamespace(pk=1, hostname="n1.example.test", node_deployment=deployed, imported_ssh_host_keys="")
        before = node_identity(server)
        with (
            patch("apps.provisioning.sftp_keys.platform_egress_cidrs", return_value=["198.51.100.0/24"]),
            patch("apps.infrastructure.ansible_service.node_admin_allowed_cidrs", return_value=["192.0.2.0/24"]),
            patch("apps.provisioning.virtualmin_security._vault_identity", return_value={"rotation_count": 9}),
        ):
            self.assertEqual(node_identity(server), before)
        for change in (
            {"external_node_id": "hcloud-2"},
            {"ssh_host_keys": {"ed25519": "AAAA2"}},
            {"pk": 8},
        ):
            with self.subTest(change=change):
                rebuilt = SimpleNamespace(**{**vars(deployed), **change})
                self.assertNotEqual(node_identity(SimpleNamespace(**{**vars(server), "node_deployment": rebuilt})), before)

    def test_status_holds_and_policy_exclude_the_account(self) -> None:
        cases: list[dict[str, Any]] = [
            {"status": "suspended"},
            {"tenant_hold_reason": "drift"},
            {"restore_hold": "restore"},
        ]
        for fields in cases:
            with self.subTest(fields=fields):
                VirtualminAccount.objects.filter(pk=self.account.pk).update(**fields)
                self.assertEqual(self.users(), [])
                VirtualminAccount.objects.filter(pk=self.account.pk).update(
                    status="active", tenant_hold_reason="", restore_hold=""
                )
        type(self.account.service).objects.filter(pk=self.account.service_id).update(status="suspended")
        self.assertEqual(self.users(), [])

    def test_a_running_restore_job_excludes_the_account(self) -> None:
        job = VirtualminProvisioningJob.objects.create(
            operation="restore_domain", server=self.server, account=self.account, status="running"
        )
        self.assertEqual(self.users(), [])
        for status in ("attention", "pending"):
            job.status = status
            job.save(update_fields=["status"])
            self.assertEqual(self.users(), [], status)
        job.status = "completed"
        job.save(update_fields=["status"])
        self.assertEqual(self.users(), [self.account.virtualmin_username])

    def migration(self, **fields: Any) -> VirtualminMigration:
        values: dict[str, Any] = {
            "account": self.account,
            "source_server": self.server,
            "target_server": make_server(),
            "archive_name": "archive",
            **fields,
        }
        return VirtualminMigration.objects.create(**values)

    def test_a_move_away_excludes_from_quiescing_until_it_commits_or_ends(self) -> None:
        move = self.migration(status="pending")
        self.assertEqual(self.users(), [self.account.virtualmin_username])
        for status in ("lowering_ttl",):
            move.status = status
            move.save(update_fields=["status"])
            self.assertEqual(self.users(), [self.account.virtualmin_username], status)
        for status in ("quiescing", "backing_up", "restoring", "compensating", "needs_review"):
            move.status = status
            move.save(update_fields=["status"])
            self.assertEqual(self.users(), [], status)
        for status in ("failed", "rolled_back"):
            move.status = status
            move.save(update_fields=["status"])
            self.assertEqual(self.users(), [self.account.virtualmin_username], status)

    def test_a_committed_target_needs_its_recorded_activation_here(self) -> None:
        source = make_server()
        move = VirtualminMigration.objects.create(
            account=self.account,
            source_server=source,
            target_server=self.server,
            archive_name="archive",
            status="activating",
            cutover_committed_at=timezone.now(),
            contract=VirtualminMigration.Contract.IMPORTED_WEB,
        )
        self.assertEqual(self.users(), [])
        move.barrier_state = {"target_activation": {"complete": True, "server_id": str(source.pk)}}
        move.save(update_fields=["barrier_state"])
        self.assertEqual(self.users(), [])
        move.barrier_state = {"target_activation": {"complete": True, "server_id": str(self.server.pk)}}
        move.save(update_fields=["barrier_state"])
        self.assertEqual(self.users(), [self.account.virtualmin_username])

    def test_other_committed_contracts_rely_on_the_target_tenancy_check_they_already_ran(self) -> None:
        for contract in ("cutover", "recovery"):
            with self.subTest(contract=contract):
                move = VirtualminMigration.objects.create(
                    account=self.account,
                    source_server=make_server(),
                    target_server=self.server,
                    archive_name=f"archive-{contract}",
                    status="activating",
                    cutover_committed_at=timezone.now(),
                    contract=contract,
                )
                self.assertEqual(self.users(), [self.account.virtualmin_username])
                move.delete()

    def test_an_owner_outside_the_helpers_wire_bounds_is_left_off_alone(self) -> None:
        other = bind(make_account(self.server))
        sftp_allowlist.add_network(other.pk, "8.8.4.4").unwrap()
        both = sorted([self.account.virtualmin_username, other.virtualmin_username])
        valid_name = self.account.virtualmin_username
        for field, value in (
            ("user", "customer.one"),
            ("domain_id", "17x"),
            ("uid", 999),
            ("uid", 2**31 + 1),
            ("home", "/var/www/x"),
        ):
            with self.subTest(field=field, value=value):
                VirtualminAccount.objects.filter(pk=self.account.pk).update(virtualmin_username=valid_name)
                self.account.refresh_from_db()
                bind(self.account)
                self.assertEqual(self.users(), both)  # the baseline is listed before only one field changes
                if field == "user":
                    VirtualminAccount.objects.filter(pk=self.account.pk).update(virtualmin_username=value)
                    self.account.refresh_from_db()
                bind(self.account, **{field: value})
                self.assertEqual(self.users(), [other.virtualmin_username])
        VirtualminAccount.objects.filter(pk=self.account.pk).update(virtualmin_username=valid_name)
        self.account.refresh_from_db()
        bind(self.account, uid=2**31)
        self.assertEqual(self.users(), both)  # the helper's largest uid is accepted

    def test_expired_entries_are_never_pushed(self) -> None:
        SftpAllowedNetwork.objects.filter(account=self.account).update(expires_at=timezone.now())
        self.assertEqual(self.users(), [])


class ListQueryTests(SftpCase):
    """A node's list costs the same queries for 7 accounts as for 31: it is built on every reconcile pass and under
    the node's state lock (#928 review)."""

    KINDS = ("listed", "service_suspended", "own_domain_held", "addon_domain_held", "move_proved", "move_unproved", "unbound")

    def domain(self, account: VirtualminAccount, name: str, status: str) -> None:
        from apps.domains.models import TLD, Domain, Registrar  # noqa: PLC0415
        from apps.provisioning.relationship_models import ServiceDomain  # noqa: PLC0415

        tld, _created = TLD.objects.get_or_create(
            extension="test",
            defaults={
                "description": ".test",
                "registration_price_cents": 5000,
                "renewal_price_cents": 5000,
                "transfer_price_cents": 5000,
                "min_registration_period": 1,
                "max_registration_period": 10,
                "is_active": True,
            },
        )
        registrar, _created = Registrar.objects.get_or_create(
            name="sftp-registrar", defaults={"display_name": "SFTP", "website_url": "https://x.test", "status": "active"}
        )
        domain = Domain.objects.create(
            name=name, tld=tld, registrar=registrar, customer=account.service.customer, status=status
        )
        ServiceDomain.objects.create(service=account.service, domain=domain)

    def populate(self, first: int, count: int) -> dict[str, list[str]]:
        made: dict[str, list[str]] = {kind: [] for kind in self.KINDS}
        for n in range(first, first + count):
            kind = self.KINDS[n % len(self.KINDS)]
            account = make_account(self.server)
            if kind != "unbound":
                account = bind(account)
            sftp_allowlist.add_network(account.pk, f"9.9.{n // 200}.{n % 200 + 1}").unwrap()
            if kind == "service_suspended":
                type(account.service).objects.filter(pk=account.service_id).update(status="suspended")
            elif kind == "own_domain_held":
                self.domain(account, account.domain, "suspended")
            elif kind == "addon_domain_held":
                self.domain(account, f"addon-{account.domain}", "suspended")  # another name holds nothing
            elif kind.startswith("move_"):
                proof = {"complete": True, "server_id": str(self.server.pk)} if kind == "move_proved" else {}
                VirtualminMigration.objects.create(
                    account=account,
                    source_server=make_server(),
                    target_server=self.server,
                    archive_name=f"archive-{n}",
                    status="activating",
                    cutover_committed_at=timezone.now(),
                    contract=VirtualminMigration.Contract.IMPORTED_WEB,
                    barrier_state={"target_activation": proof},
                )
            made[kind].append(account.virtualmin_username)
        return made

    def one_by_one(self) -> list[str]:
        """The access rule read account by account, as the list was built before it was batched."""
        from apps.provisioning.migration_enabled_state import current_policy  # noqa: PLC0415

        node = node_identity(self.server)
        return sorted(
            account.virtualmin_username
            for account in VirtualminAccount.objects.filter(server=self.server, sftp_networks__isnull=False).distinct()
            if sftp_push._identity_for(account, self.server, node) is not None
            and current_policy(account).enabled
            and sftp_push._activated_here(account, self.server)
        )

    def counted(self, build: Any) -> tuple[int, Any]:
        server = type(self.server).objects.select_related("node_deployment").get(pk=self.server.pk)
        with CaptureQueriesContext(connection) as queries:
            built = build(server)
        return len(queries), built

    def test_the_list_and_the_owner_checks_cost_the_same_queries_for_7_accounts_as_for_31(self) -> None:
        made = self.populate(0, len(self.KINDS))
        small, listed = self.counted(sftp_push.sftp_access_for)
        small_unbound, unbound = self.counted(sftp_push.accounts_needing_identity)
        self.assertEqual(len(unbound), 1)
        for kind, users in self.populate(len(self.KINDS), 4 * len(self.KINDS)).items():
            made[kind] += users
        large, listed = self.counted(sftp_push.sftp_access_for)
        large_unbound, unbound = self.counted(sftp_push.accounts_needing_identity)
        self.assertEqual((large, large_unbound), (small, small_unbound))
        expected = sorted([self.account.virtualmin_username, *made["listed"], *made["addon_domain_held"], *made["move_proved"]])
        self.assertEqual([entry["user"] for entry in listed], expected)
        self.assertEqual([entry["user"] for entry in listed], self.one_by_one())
        self.assertEqual(len(unbound), 5)

    def test_the_list_built_under_the_node_lock_costs_the_same_too(self) -> None:
        self.populate(0, len(self.KINDS))
        small, _plan = self.counted(sftp_push.build_push)
        self.populate(len(self.KINDS), 4 * len(self.KINDS))
        large, plan = self.counted(sftp_push.build_push)
        self.assertEqual(large, small)
        self.assertEqual(len(plan.accounts), 1 + 3 * 5)


def receipt(plan_accounts: list[dict[str, Any]], generation: int, **fields: Any) -> dict[str, Any]:
    return {
        "status": "ok",
        "generation": generation,
        "applied_generation": generation,
        "digest": sftp_push._helper_digest(generation, plan_accounts),
        "listener": "active",
        "omitted": [],
        **fields,
    }


class PushTests(SftpCase):
    def answering(self, *answers: Any) -> list[dict[str, Any]]:
        sent: list[dict[str, Any]] = []
        replies = iter(answers)

        def send(_server: object, plan: sftp_push.PushPlan) -> Any:
            sent.append({"generation": plan.generation, "accounts": plan.accounts})
            answer = next(replies)
            return answer(plan) if callable(answer) else answer

        patcher = patch.object(sftp_push, "_send", side_effect=send)
        patcher.start()
        self.addCleanup(patcher.stop)
        return sent

    def state(self) -> SftpNodeState:
        return SftpNodeState.objects.get(server=self.server)

    def test_a_push_settles_the_generation_it_sent_and_generations_only_grow(self) -> None:
        sent = self.answering(
            lambda plan: Ok(receipt(plan.accounts, plan.generation)),
            lambda plan: Ok(receipt(plan.accounts, plan.generation)),
        )
        self.assertTrue(sftp_push.push_node(self.server).is_ok())
        self.assertTrue(sftp_push.push_node(self.server).is_ok())
        self.assertEqual([push["generation"] for push in sent], [1, 2])
        state = self.state()
        self.assertEqual((state.applied_generation, state.in_flight_generation), (2, None))
        self.assertEqual(state.applied_digest, sftp_push.list_digest(sent[-1]["accounts"]))

    def test_a_node_ahead_of_platform_is_overtaken_once(self) -> None:
        sent = self.answering(
            Ok({"status": "stale_generation", "applied_generation": 41}),
            lambda plan: Ok(receipt(plan.accounts, plan.generation)),
        )
        self.assertTrue(sftp_push.push_node(self.server).is_ok())
        self.assertEqual([push["generation"] for push in sent], [1, 42])
        self.assertEqual(self.state().applied_generation, 42)

    def test_a_node_that_applied_this_generation_with_another_list_is_overtaken_once(self) -> None:
        # After a Platform database restore the counter can hand out a generation the node already applied.
        sent = self.answering(
            Ok({"status": "generation_conflict", "applied_generation": 1}),
            lambda plan: Ok(receipt(plan.accounts, plan.generation)),
        )
        self.assertTrue(sftp_push.push_node(self.server).is_ok())
        self.assertEqual([push["generation"] for push in sent], [1, 2])
        self.assertEqual(self.state().applied_generation, 2)

    def test_a_second_ahead_answer_is_a_failure(self) -> None:
        for second in ("stale_generation", "generation_conflict"):
            with self.subTest(second=second):
                before = self.state().generation
                self.answering(
                    Ok({"status": "stale_generation", "applied_generation": before + 41}),
                    Ok({"status": second, "applied_generation": before + 90}),
                )
                self.assertTrue(sftp_push.push_node(self.server).is_err())
                state = self.state()
                self.assertEqual(state.applied_generation, 0)
                self.assertGreaterEqual(state.generation, before + 42)
                self.assertTrue(state.last_error)

    def test_failures_record_an_error_a_retry_time_and_an_audit(self) -> None:
        cases = [
            Err("Node helper outcome unknown (deadline)"),
            lambda plan: Ok(receipt(plan.accounts, plan.generation, digest="0" * 64)),
            lambda plan: Ok(receipt(plan.accounts, plan.generation + 1)),
            Ok({"status": "refused", "reason": "accounts_invalid"}),
        ]
        self.answering(*cases)
        for _case in cases:
            before = timezone.now()
            self.assertTrue(sftp_push.push_node(self.server).is_err())
            state = self.state()
            self.assertEqual(state.applied_generation, 0)
            self.assertGreaterEqual(state.next_retry_at, before + timedelta(minutes=5) - timedelta(seconds=1))
        self.assertEqual(AuditEvent.objects.filter(action="sftp_push_failed").count(), len(cases))

    def test_an_applied_push_with_the_listener_down_settles_and_reports_the_listener(self) -> None:
        # The node applied this list: its generation, digest and acknowledged wish are recorded, so the staff page shows
        # no overdue revocation. The listener that does not serve is the node's error, with its retry time.
        for listener in ("drift", "stopped", "disabled"):
            with self.subTest(listener=listener):
                with self.captureOnCommitCallbacks(execute=True):
                    sftp_push.sftp_access_changed(self.server.pk)  # a revocation waiting for this push
                sent = self.answering(
                    lambda plan, listener=listener: Ok(receipt(plan.accounts, plan.generation, listener=listener))
                )
                before = timezone.now()
                audits = AuditEvent.objects.filter(action="sftp_push_failed").count()
                result = sftp_push.push_node(self.server)
                self.assertTrue(result.is_err())
                self.assertIn(listener, result.unwrap_err())
                state = self.state()
                self.assertEqual(state.applied_generation, sent[-1]["generation"])
                self.assertEqual(state.applied_digest, sftp_push.list_digest(sent[-1]["accounts"]))
                self.assertEqual(state.acked_revision, state.desired_revision)
                self.assertIsNone(state.revoke_requested_at)
                self.assertIsNone(state.in_flight_generation)
                self.assertIn(listener, state.last_error)
                self.assertGreaterEqual(state.next_retry_at, before + timedelta(minutes=5) - timedelta(seconds=1))
                self.assertEqual(AuditEvent.objects.filter(action="sftp_push_failed").count(), audits + 1)

    def test_an_older_receipt_never_settles_over_a_newer_push(self) -> None:
        def overtaken(plan: sftp_push.PushPlan) -> Any:
            sftp_push.build_push(self.server)  # a newer push went out meanwhile
            return Ok(receipt(plan.accounts, plan.generation))

        self.answering(overtaken)
        sftp_push.push_node(self.server)
        state = self.state()
        self.assertEqual((state.applied_generation, state.in_flight_generation), (0, 2))

    def test_a_success_clears_pending_work_only_when_it_carried_the_latest_wish(self) -> None:
        def newer_wish(plan: sftp_push.PushPlan) -> Any:
            with self.captureOnCommitCallbacks(execute=True):  # a revoke committed while this push was in flight
                sftp_push.sftp_access_changed(self.server.pk)
            return Ok(receipt(plan.accounts, plan.generation))

        with self.captureOnCommitCallbacks(execute=True):
            sftp_push.sftp_access_changed(self.server.pk)
        self.answering(newer_wish)
        sftp_push.push_node(self.server)
        state = self.state()
        self.assertLess(state.acked_revision, state.desired_revision)
        self.assertIsNotNone(state.push_requested_at)
        self.assertIsNotNone(state.revoke_requested_at)

    def test_a_failure_arriving_after_a_newer_success_leaves_the_node_confirmed(self) -> None:
        first = sftp_push.build_push(self.server)
        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation)))
        self.assertTrue(sftp_push.push_node(self.server).is_ok())
        sftp_push._record_failure(self.server, "late timeout", first.generation)
        state = self.state()
        self.assertEqual((state.last_error, state.next_retry_at), ("", None))
        self.assertEqual(AuditEvent.objects.filter(action="sftp_push_failed").count(), 1)

    def test_a_push_binds_to_the_node_as_it_is_after_the_lock(self) -> None:
        stale = self.server
        type(stale).objects.filter(pk=stale.pk).update(security_policy_version="virtualmin-web-only-v3")
        self.assertEqual(sftp_push.build_push(stale).accounts, [])

    def test_an_unbuildable_push_is_recorded_and_the_next_node_still_runs(self) -> None:
        second = make_server()
        bind(make_account(second))

        def identity(server: Any) -> str:
            if server.pk == self.server.pk:
                raise ValidationError("node row unreadable")
            return node_identity(server)

        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation)))
        with patch("apps.provisioning.virtualmin_security.node_identity", side_effect=identity):
            outcome = sftp_push.reconcile([self.server, second])
        self.assertEqual((outcome["failed"], outcome["pushed"]), (1, 1))
        self.assertIn("node row unreadable", self.state().last_error)

    def test_an_unexpected_fault_on_one_node_never_stops_the_others(self) -> None:
        second = make_server()
        bind(make_account(second))
        pushed: list[Any] = []

        def push(server: Any) -> Any:
            if server.pk == self.server.pk:
                raise RuntimeError("an unexpected fault")
            pushed.append(server.pk)
            return Ok({"status": "ok"})

        with patch.object(sftp_push, "push_node", side_effect=push), self.assertLogs(sftp_push.logger, "ERROR"):
            outcome = sftp_push.reconcile([self.server, second])
        self.assertEqual((outcome["failed"], outcome["pushed"]), (1, 1))
        self.assertEqual(pushed, [second.pk])

    def test_an_unexpected_fault_sweeping_one_account_never_stops_the_pass(self) -> None:
        second = make_server()
        other = bind(make_account(second))
        sftp_allowlist.add_network(other.pk, "8.8.4.4").unwrap()
        SftpAllowedNetwork.objects.update(expires_at=timezone.now())
        swept: list[Any] = []

        def sweep(account_id: Any, *, now: Any = None) -> int:
            if str(account_id) == str(self.account.pk):
                raise RuntimeError("an unexpected fault")
            swept.append(account_id)
            return 1

        self.answering(*[lambda plan: Ok(receipt(plan.accounts, plan.generation))] * 2)
        with patch.object(sftp_allowlist, "sweep_expired", side_effect=sweep), self.assertLogs(sftp_push.logger, "ERROR"):
            outcome = sftp_push.reconcile([self.server, second])
        self.assertEqual((outcome["swept"], outcome["pushed"]), (1, 2))
        self.assertEqual(swept, [other.pk])

    def test_a_node_without_customer_sftp_is_never_contacted(self) -> None:
        with patch.object(sftp_push, "_send") as send:
            self.assertEqual(sftp_push.push_node(make_server("virtualmin-web-only-v3")).unwrap(), {"status": "skipped"})
        send.assert_not_called()


class ChangeTests(SftpCase):
    def test_the_request_is_recorded_and_queued_once_the_caller_commits(self) -> None:
        with self.captureOnCommitCallbacks(execute=True):
            sftp_push.sftp_access_changed(self.server.pk)
            state = SftpNodeState.objects.get(server=self.server)
            self.assertEqual(state.desired_revision, 1)  # nothing is locked or written inside the caller's work
        state.refresh_from_db()
        self.assertEqual(state.desired_revision, 2)
        self.assertIsNotNone(state.revoke_requested_at)
        self.enqueued.assert_called_with(str(self.server.pk))

    def test_a_caller_that_rolls_back_requests_nothing(self) -> None:
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            sftp_push.sftp_access_changed(self.server.pk)
        self.assertEqual(len(callbacks), 1)  # discarded with the caller's rollback; never run here
        self.assertEqual(SftpNodeState.objects.get(server=self.server).desired_revision, 1)

    def test_allowlist_writes_request_a_push(self) -> None:
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual(state.desired_revision, 1)
        self.assertIsNone(state.revoke_requested_at)  # an add grants; it revokes nothing
        entry = SftpAllowedNetwork.objects.get(account=self.account)
        with self.captureOnCommitCallbacks(execute=True):
            sftp_allowlist.remove_network(self.account.pk, entry.pk).unwrap()
        state.refresh_from_db()
        self.assertEqual(state.desired_revision, 2)
        self.assertIsNotNone(state.revoke_requested_at)


class EnqueueAfterCommitTests(TransactionTestCase):
    def test_an_enqueue_that_fails_after_commit_never_undoes_the_callers_change(self) -> None:
        with patch("apps.provisioning.virtualmin_security.connection_identity", return_value=CONNECTION):
            server = make_server()
            account = make_account(server)
            with patch.object(sftp_push, "_enqueue", side_effect=RuntimeError("queue down")), transaction.atomic():
                VirtualminAccount.objects.filter(pk=account.pk).update(status="suspended")
                sftp_push.sftp_access_changed(server.pk)
        account.refresh_from_db()
        self.assertEqual(account.status, "suspended")
        state = SftpNodeState.objects.get(server=server)
        self.assertEqual((state.desired_revision, state.acked_revision), (1, 0))  # the wish stands for the reconcile
        self.assertIsNone(state.push_requested_at)  # nothing is queued, so the next wish queues a push again


class ReconcileTests(SftpCase):
    def push_answers_ok(self) -> Any:
        def send(_server: object, plan: sftp_push.PushPlan) -> Any:
            return Ok(receipt(plan.accounts, plan.generation))

        return patch.object(sftp_push, "_send", side_effect=send)

    def test_an_unchanged_recently_confirmed_node_gets_no_call(self) -> None:
        with self.push_answers_ok() as send:
            self.assertEqual(sftp_push.reconcile([self.server])["pushed"], 1)
            self.assertEqual(sftp_push.reconcile([self.server])["pushed"], 0)
        self.assertEqual(send.call_count, 1)

    def test_an_expired_entry_is_swept_audited_and_gone_from_the_next_push(self) -> None:
        with self.push_answers_ok() as send:
            sftp_push.reconcile([self.server])
            SftpAllowedNetwork.objects.filter(account=self.account).update(expires_at=timezone.now())
            outcome = sftp_push.reconcile([self.server])
        self.assertEqual((outcome["swept"], outcome["pushed"]), (1, 1))
        self.assertEqual(send.call_args.args[1].accounts, [])
        self.assertTrue(AuditEvent.objects.filter(action="sftp_network_expired").exists())

    def test_a_due_retry_unacknowledged_wish_or_hour_old_confirmation_pushes_again(self) -> None:
        with self.push_answers_ok() as send:
            sftp_push.reconcile([self.server])
            for change in (
                {"next_retry_at": timezone.now() - timedelta(seconds=1)},
                {"desired_revision": 99},
                {"applied_at": timezone.now() - timedelta(hours=1, seconds=1)},
            ):
                SftpNodeState.objects.filter(server=self.server).update(**change)
                with self.subTest(change=change):
                    calls = send.call_count
                    sftp_push.reconcile([self.server])
                    self.assertEqual(send.call_count, calls + 1)

    def test_a_node_whose_listener_is_down_waits_for_its_retry_time_unless_the_list_changes(self) -> None:
        def send(_server: object, plan: sftp_push.PushPlan) -> Any:
            return Ok(receipt(plan.accounts, plan.generation, listener="drift"))

        with patch.object(sftp_push, "_send", side_effect=send) as pushed:
            sftp_push.reconcile([self.server])
            sftp_push.reconcile([self.server])  # unchanged list, before the retry time
            self.assertEqual(pushed.call_count, 1)
            SftpNodeState.objects.filter(server=self.server).update(next_retry_at=timezone.now() - timedelta(seconds=1))
            sftp_push.reconcile([self.server])
            self.assertEqual(pushed.call_count, 2)
            SftpAllowedNetwork.objects.filter(account=self.account).update(expires_at=timezone.now())
            sftp_push.reconcile([self.server])  # a changed list goes at once
            self.assertEqual(pushed.call_count, 3)

    def test_a_disabled_node_is_still_reconciled(self) -> None:
        type(self.server).objects.filter(pk=self.server.pk).update(status="disabled")
        with self.push_answers_ok() as send:
            self.assertEqual(sftp_push.reconcile()["pushed"], 1)
        self.assertEqual(send.call_count, 1)

    def test_the_schedule_is_registered_once(self) -> None:
        setup_virtualmin_scheduled_tasks()
        setup_virtualmin_scheduled_tasks()
        schedule = Schedule.objects.get(name="sftp-allowlist-reconcile")
        self.assertEqual((schedule.func, schedule.minutes), ("apps.provisioning.sftp_push.reconcile_task", 5))


class NativeIdentityTests(VirtualminTaskTestBase):
    """The allowlist binds only to the owner a passing tenant check on this node reported."""

    def setUp(self) -> None:
        super().setUp()
        self.tenant_node.stop()

    def test_a_passing_check_records_the_native_owner_it_reported(self) -> None:
        with tenant_node(domain_id="1700000009", sites=["1700000009"], owner="tenant", uid=1042, home="/home/tenant"):
            self.assertTrue(verify_account_tenancy(self.server, self.account.domain, "op-1").is_ok())
        self.account.refresh_from_db()
        self.assertEqual(
            self.account.sftp_native_identity,
            {
                "server_id": str(self.server.pk),
                "node_identity": node_identity(self.server),
                "domain_id": "1700000009",
                "user": "tenant",
                "uid": 1042,
                "home": "/home/tenant",
            },
        )

    def test_a_refused_or_unfinished_check_records_nothing(self) -> None:
        for answer in (
            {"verified": False, "drift": ["1001:php"], "error": ""},
            {"verified": False, "error": "Busy: x"},
        ):
            with self.subTest(answer=answer), tenant_node(**answer):
                self.assertTrue(verify_account_tenancy(self.server, self.account.domain, "op-1").is_err())
            self.account.refresh_from_db()
            self.assertEqual(self.account.sftp_native_identity, {})
