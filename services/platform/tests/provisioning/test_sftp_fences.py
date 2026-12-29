"""SFTP fences before destructive steps, and moves that may not drop SFTP (#787, plan 3.6, 3.6a, 3.7)."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from apps.common.types import Err, Ok, Retriability, retriability_of
from apps.provisioning import sftp_allowlist, sftp_push
from apps.provisioning.sftp_allowlist_models import SftpNodeState
from apps.provisioning.virtualmin_migration_models import VirtualminMigration
from apps.provisioning.virtualmin_migration_service import VirtualminMigrationService
from apps.provisioning.virtualmin_node_capability import sftp_destination_refusal
from apps.provisioning.virtualmin_restore_policy import restore_destination_refusal
from tests.provisioning.sftp_fixtures import make_account, make_server
from tests.provisioning.test_sftp_push import SftpCase, bind, receipt
from tests.provisioning.test_virtualmin_migration_barrier_wiring import RECORD, BarrierCase, _ok


class FenceTests(SftpCase):
    def answering(self, *answers: Any) -> list[Any]:
        plans: list[Any] = []
        replies = iter(answers)

        def send(_server: object, plan: sftp_push.PushPlan) -> Any:
            plans.append(plan)
            answer = next(replies)
            return answer(plan) if callable(answer) else answer

        patcher = patch.object(sftp_push, "_send", side_effect=send)
        patcher.start()
        self.addCleanup(patcher.stop)
        return plans

    def drop(self, answer: Any) -> Any:
        patcher = patch("apps.provisioning.node_helper_transport.helper_rpc", return_value=answer)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def test_the_fence_pushes_the_list_without_the_account_and_drops_its_sessions(self) -> None:
        other = bind(make_account(self.server))
        sftp_allowlist.add_network(other.pk, "8.8.4.4").unwrap()
        plans = self.answering(
            lambda plan: Ok(receipt(plan.accounts, plan.generation, users={other.virtualmin_username: []}))
        )
        dropped = self.drop(Ok({"status": "ok", "dropped": True}))
        self.assertTrue(sftp_push.fence_account_sftp(self.account, self.server).is_ok())
        self.assertEqual([entry["user"] for entry in plans[0].accounts], [other.virtualmin_username])
        payload = dropped.call_args.kwargs["payload"]
        self.assertEqual(
            (payload["mode"], payload["user"], payload["uid"]), ("drop-user", self.account.virtualmin_username, 1001)
        )
        self.assertEqual(SftpNodeState.objects.get(server=self.server).applied_generation, plans[0].generation)

    def test_a_node_ahead_is_overtaken_once_and_a_later_list_without_the_account_is_accepted(self) -> None:
        plans = self.answering(
            Ok({"status": "stale_generation", "applied_generation": 30}),
            lambda plan: Ok(receipt(plan.accounts, plan.generation, users={})),
        )
        self.drop(Ok({"status": "ok", "dropped": True}))
        self.assertTrue(sftp_push.fence_account_sftp(self.account, self.server).is_ok())
        self.assertEqual(plans[-1].generation, 31)

    def test_a_node_that_applied_this_generation_with_another_list_is_overtaken_once(self) -> None:
        plans = self.answering(
            Ok({"status": "generation_conflict", "applied_generation": 1}),
            lambda plan: Ok(receipt(plan.accounts, plan.generation, users={})),
        )
        self.drop(Ok({"status": "ok", "dropped": True}))
        self.assertTrue(sftp_push.fence_account_sftp(self.account, self.server).is_ok())
        self.assertEqual([plan.generation for plan in plans], [1, 2])

    def test_a_second_ahead_answer_is_uncertain_not_a_refusal(self) -> None:
        for second in ("stale_generation", "generation_conflict"):
            with self.subTest(second=second):
                self.answering(
                    Ok({"status": "generation_conflict", "applied_generation": 1}),
                    Ok({"status": second, "applied_generation": 90}),
                )
                result = sftp_push.fence_account_sftp(self.account, self.server)
                self.assertTrue(result.is_err())
                self.assertIs(retriability_of(result), Retriability.UNKNOWN)

    def test_outcomes_that_prove_nothing_are_uncertain_and_refusals_are_definite(self) -> None:
        cases = [
            (Err("Node helper outcome unknown (deadline)"), Retriability.UNKNOWN),
            (
                lambda plan: Ok(receipt(plan.accounts, plan.generation, users={self.account.virtualmin_username: []})),
                Retriability.UNKNOWN,
            ),
            (Ok({"status": "refused", "applied_generation": 0}), Retriability.NOT_RETRIABLE),
        ]
        for answer, expected in cases:
            with self.subTest(expected=expected):
                self.answering(answer)
                result = sftp_push.fence_account_sftp(self.account, self.server)
                self.assertIs(retriability_of(result), expected)

    def test_a_restore_elsewhere_never_sends_the_source_owner_to_the_target(self) -> None:
        target = make_server()
        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation, users={})))
        dropped = self.drop(Ok({"status": "ok", "dropped": True}))
        self.assertTrue(sftp_push.fence_account_sftp(self.account, target).is_ok())
        dropped.assert_not_called()  # the owner recorded is the source node's; the target's cleanup already ran

    def test_the_fence_holds_with_the_listener_held_in_drift_once_the_account_is_off_the_list(self) -> None:
        # One tenant's `chmod o+r ~` puts the listener into home-mode drift: that must not block every restore and
        # migration away from the node. The fence needs the applied list without the account and a listener that
        # reloaded it or that the helper confirmed it stopped (drift), not a serving listener.
        plans = self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation, users={}, listener="drift")))
        dropped = self.drop(Ok({"status": "ok", "dropped": True}))
        self.assertTrue(sftp_push.fence_account_sftp(self.account, self.server).is_ok())
        dropped.assert_called_once()
        self.assertEqual(SftpNodeState.objects.get(server=self.server).applied_generation, plans[0].generation)

    def test_an_account_still_listed_is_not_fenced_whatever_the_listener(self) -> None:
        user = self.account.virtualmin_username
        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation, users={user: []}, listener="drift")))
        dropped = self.drop(Ok({"status": "ok", "dropped": True}))
        result = sftp_push.fence_account_sftp(self.account, self.server)
        self.assertTrue(result.is_err())
        self.assertIs(retriability_of(result), Retriability.UNKNOWN)
        dropped.assert_not_called()
        self.assertEqual(SftpNodeState.objects.get(server=self.server).applied_generation, 0)

    def test_a_disabled_or_unconfirmed_stopped_listener_is_uncertain(self) -> None:
        # "disabled": the helper writes the include without stopping or reloading sshd, so a running daemon keeps its
        # previous AllowUsers until the minute check stops it. "stopped": only a replay of the node's current generation
        # reports it, from `systemctl is-active`, where a failed query also reads as stopped. A fresh push reloads the
        # list (active) or confirms the stop (drift), so the next fence, at a higher generation, decides.
        for state in ("disabled", "stopped"):
            with self.subTest(listener=state):
                self.answering(
                    lambda plan, state=state: Ok(receipt(plan.accounts, plan.generation, users={}, listener=state))
                )
                dropped = self.drop(Ok({"status": "ok", "dropped": True}))
                result = sftp_push.fence_account_sftp(self.account, self.server)
                self.assertTrue(result.is_err())
                self.assertIs(retriability_of(result), Retriability.UNKNOWN)
                dropped.assert_not_called()
                self.assertEqual(SftpNodeState.objects.get(server=self.server).applied_generation, 0)

    def test_the_listener_error_is_recorded_with_the_fence_and_never_over_a_newer_push(self) -> None:
        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation, users={}, listener="drift")))
        self.drop(Ok({"status": "ok", "dropped": True}))
        self.assertTrue(sftp_push.fence_account_sftp(self.account, self.server).is_ok())
        state = SftpNodeState.objects.get(server=self.server)
        self.assertIn("drift", state.last_error)
        self.assertIsNotNone(state.next_retry_at)

        without = frozenset({self.account.pk})

        def overtaken(plan: sftp_push.PushPlan) -> Any:
            # A newer push settles, listener active, before this fence's late "drift" receipt is read.
            sftp_push._settle(self.server, sftp_push.build_push(self.server, without=without))
            return Ok(receipt(plan.accounts, plan.generation, users={}, listener="drift"))

        self.answering(overtaken)
        sftp_push.fence_account_sftp(self.account, self.server)
        state = SftpNodeState.objects.get(server=self.server)
        self.assertEqual((state.last_error, state.next_retry_at), ("", None))

    def test_unconfirmed_session_drop_is_uncertain(self) -> None:
        self.answering(lambda plan: Ok(receipt(plan.accounts, plan.generation, users={})))
        self.drop(Err("Node helper outcome unknown (closed)"))
        self.assertIs(retriability_of(sftp_push.fence_account_sftp(self.account, self.server)), Retriability.UNKNOWN)

    def test_a_node_without_customer_sftp_has_nothing_to_fence(self) -> None:
        with patch.object(sftp_push, "_send") as send:
            self.assertTrue(sftp_push.fence_account_sftp(self.account, make_server("virtualmin-web-only-v3")).is_ok())
        send.assert_not_called()


class MoveRefusalTests(SftpCase):
    def test_a_move_may_not_drop_customer_sftp(self) -> None:
        v4, other_v4, v3, other_v3 = (
            self.server,
            make_server(),
            make_server("virtualmin-web-only-v3"),
            make_server("virtualmin-web-only-v3"),
        )
        self.assertIsNotNone(sftp_destination_refusal(v4, v3))
        for source, target in ((v3, v4), (v4, other_v4), (v3, other_v3), (v4, v4)):
            with self.subTest(source=source.security_policy_version, target=target.security_policy_version):
                self.assertIsNone(sftp_destination_refusal(source, target))

    def test_a_restore_elsewhere_is_refused_onto_a_node_without_sftp(self) -> None:
        refusal = restore_destination_refusal(self.account, make_server("virtualmin-web-only-v3"), force=False)
        self.assertIn("SFTP", str(refusal))


class MigrationFenceTests(BarrierCase):
    """Both migration contracts take customer SFTP off the account before the barrier or the disable (plan 4.1)."""

    def quiesce(self, migration: Any, token: Any, fence: Any, run: Any = None) -> list[str]:
        order: list[str] = []

        def fenced(account: Any, server: Any) -> Any:
            order.append("fence")
            self.assertEqual((account.pk, server.pk), (migration.account_id, migration.source_server_id))
            return fence

        def barrier(_server: Any, variables: dict[str, Any]) -> Any:
            action = variables["barrier_action"]
            order.append(action)
            return Ok(_ok(action, "ok", RECORD if action == "record" else None))

        with (
            patch.object(sftp_push, "fence_account_sftp", side_effect=fenced),
            patch("apps.provisioning.virtualmin_migration_service.run_barrier", side_effect=run or barrier),
        ):
            VirtualminMigrationService()._quiesce(migration, token)
        return order

    def test_a_cutover_fences_sftp_before_recording_the_barrier(self) -> None:
        migration, token = self._cutover()
        self.assertEqual(self.quiesce(migration, token, Ok(None)), ["fence", "record", "apply", "verify"])
        migration.refresh_from_db()
        self.assertEqual(migration.status, "backing_up")

    def test_a_legacy_move_fences_sftp_before_the_disable(self) -> None:
        migration, token = self._held("quiescing", contract="legacy")

        def fenced(_account: Any, _server: Any) -> Any:
            self.assertNotIn("disable-domain", self._programs("source"))
            return Ok(None)

        with patch.object(sftp_push, "fence_account_sftp", side_effect=fenced) as fence:
            VirtualminMigrationService()._quiesce(migration, token)
        fence.assert_called_once()
        self.assertIn("disable-domain", self._programs("source"))
        migration.refresh_from_db()
        self.assertEqual(migration.status, "backing_up")

    def test_a_resumed_legacy_quiesce_whose_disable_already_ran_is_re_enabled_on_abort(self) -> None:
        migration, token = self._held("quiescing", contract="legacy")
        source = self.source_gateway.domain_state_of(self.account.domain)
        assert source is not None
        source.enabled = False
        self.assertIsNone(migration.source_disabled_at)
        self.quiesce(migration, token, Err("unknown", retriability=Retriability.UNKNOWN))
        migration.refresh_from_db()
        self.assertEqual(migration.status, "rolled_back")
        self.assertIn("enable-domain", self._programs("source"))
        self.assertTrue(source.enabled)

    def test_a_failed_fence_aborts_before_anything_is_disabled(self) -> None:
        for answer in (
            Err("refused", retriability=Retriability.NOT_RETRIABLE),
            Err("unknown", retriability=Retriability.UNKNOWN),
        ):
            with self.subTest(answer=answer.unwrap_err()):
                VirtualminMigration.objects.all().delete()
                migration, token = self._cutover()
                self.assertEqual(self.quiesce(migration, token, answer), ["fence"])
                migration.refresh_from_db()
                self.assertEqual(migration.status, "rolled_back")
                self.assertIn("SFTP fence", migration.error_detail)
                self.assertIsNone(migration.source_disabled_at)
                self.assertNotIn("disable-domain", self._programs("source"))

    def test_a_failed_fence_on_an_unreachable_legacy_source_still_rolls_back(self) -> None:
        # The fence failed because the source cannot be reached; reading the source's enabled state fails the same
        # way. That read only decides whether a resumed disable must be undone: it must never stop the abort.
        migration, token = self._held("quiescing", contract="legacy")
        self.effects[("source", "list-domains")] = Err("Node unreachable", retriability=Retriability.UNKNOWN)
        with (
            patch.object(sftp_push, "fence_account_sftp", return_value=Err("unknown", retriability=Retriability.UNKNOWN)),
            patch.object(sftp_push, "sftp_access_changed") as changed,
            self.captureOnCommitCallbacks(execute=True),
        ):
            VirtualminMigrationService().execute(migration, token)
        migration.refresh_from_db()
        self.assertEqual(migration.status, "rolled_back")
        self.assertIn("SFTP fence", migration.error_detail)
        self.assertIsNone(migration.source_disabled_at)
        self.assertNotIn("disable-domain", self._programs("source"))
        self.assertNotIn(migration.account_id, sftp_push._excluded_accounts(migration.source_server))
        self.assertIn(str(migration.source_server_id), {str(arg) for call in changed.call_args_list for arg in call.args})
