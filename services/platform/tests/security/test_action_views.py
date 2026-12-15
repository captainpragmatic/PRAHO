"""Staff actions persist audited intent; all host work remains in background tasks."""

from __future__ import annotations

from dataclasses import asdict
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.test import Client, TestCase, override_settings

from apps.security import action_repos, action_services, replication
from apps.security.action_forms import CoverageForm
from apps.security.addresses import address_bounds
from apps.security.models import SecurityActionRequest, SecurityActionTarget, SecurityAllowlist, SecurityDecision
from apps.users.models import User
from tests.security.action_fixtures import ActionFixture, approve_replication, prepare_replication


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True)
class SecurityActionViewTests(ActionFixture, TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.client.force_login(self.admin)

    def ban(self) -> dict[str, object]:
        return {
            "idempotency_key": str(uuid4()),
            "sources": [str(self.source.pk)],
            "address": "198.51.100.8",
            "duration_seconds": "14400",
            "reason": "Confirmed administrative attack",
        }

    def test_ban_post_records_once_and_never_calls_a_host(self) -> None:
        payload = self.ban()
        with patch(
            "apps.security.action_transport.send_request", side_effect=AssertionError("Host I/O during request")
        ):
            first = self.client.post("/security/actions/ban/", payload)
            self.assertEqual(first.status_code, 302)
            self.assertEqual(self.client.post("/security/actions/ban/", payload).status_code, 302)
            detail = self.client.get(first.url)
            self.assertEqual(detail.status_code, 200)
            self.assertContains(detail, "198.51.100.8")
        self.assertEqual(SecurityActionRequest.objects.count(), 1)
        target = SecurityActionTarget.objects.get()
        self.assertIsNone(target.dispatched_at)
        self.assertEqual(target.expires_at, target.action.created_at + timedelta(minutes=5))

    def test_support_and_managers_can_revoke_but_cannot_ban(self) -> None:
        decision = SecurityDecision.objects.create(
            source=self.source,
            remote_id=1,
            source_created_at=self.now,
            expires_at=self.now + timedelta(minutes=5),
            scenario="crowdsecurity/ssh-bf",
            type="ban",
            scope="ip",
            value="198.51.100.8",
            origin="crowdsec",
            **asdict(address_bounds("ip", "198.51.100.8")),
        )
        for role in ("support", "manager"):
            with self.subTest(role=role):
                user = User.objects.create_user(email=f"action-ui-{role}@example.test", staff_role=role, is_staff=True)
                self.client.force_login(user)
                self.assertEqual(self.client.get("/security/actions/ban/").status_code, 403)
                self.assertEqual(self.client.post("/security/actions/ban/", self.ban()).status_code, 403)
                response = self.client.post(
                    f"/security/decisions/{decision.pk}/revoke/",
                    {"reason": "Verified customer address", "idempotency_key": str(uuid4())},
                )
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.client.get(response.url).status_code, 200)
        self.assertEqual(SecurityActionRequest.objects.filter(kind="revoke").count(), 2)

    def test_billing_cannot_read_results_or_issue_any_action(self) -> None:
        action = self.issue()
        user = User.objects.create_user(email="action-ui-billing@example.test", staff_role="billing", is_staff=True)
        self.client.force_login(user)
        for url in (
            f"/security/actions/{action.pk}/",
            "/security/actions/ban/",
            f"/security/sources/{self.source.pk}/allowlist/",
            f"/security/sources/{self.source.pk}/coverage/",
        ):
            self.assertEqual(self.client.get(url).status_code, 403)

    def test_csrf_and_required_reason_prevent_mutation(self) -> None:
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        self.assertEqual(client.post("/security/actions/ban/", self.ban()).status_code, 403)
        payload = self.ban()
        payload["reason"] = ""
        self.assertEqual(self.client.post("/security/actions/ban/", payload).status_code, 400)
        self.assertFalse(SecurityActionRequest.objects.exists())

    def test_complete_allowlist_is_persisted_with_pending_target_result(self) -> None:
        response = self.client.post(
            f"/security/sources/{self.source.pk}/allowlist/",
            {
                "cidrs": "198.51.100.0/24\n2001:db8::/64",
                "reason": "Protect approved customer networks",
                "idempotency_key": str(uuid4()),
                "expected_revision": "0",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(SecurityAllowlist.objects.get(source=self.source).cidrs, ["198.51.100.0/24", "2001:db8::/64"])
        self.assertContains(self.client.get(response.url), "Pending")

    def test_unknown_results_are_explicit_and_detail_rendering_is_read_only(self) -> None:
        action = self.issue()
        SecurityActionTarget.objects.filter(action=action).update(
            state="unknown", evidence={"evidence": "mutation_uncertain"}
        )
        action.status = "unknown"
        action.save(update_fields=["status"])
        with patch(
            "apps.security.action_transport.send_request", side_effect=AssertionError("RPC during result rendering")
        ):
            response = self.client.get(f"/security/actions/{action.pk}/")
        self.assertContains(response, "Unknown")
        self.assertContains(response, "may have applied")

    def test_unqualified_coverage_proof_is_rejected(self) -> None:
        response = self.client.post(
            f"/security/sources/{self.source.pk}/coverage/",
            {
                "scenarios": ["crowdsecurity/http-cve-2021-41773"],
                "evidence_digest": "e" * 64,
                "native_evidence": '{"schema":1}',
                "reason": "Review incomplete evidence",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_target_rejection_explains_protected_network_overlap(self) -> None:
        action = self.issue()
        SecurityActionTarget.objects.filter(action=action).update(
            state="rejected", evidence={"evidence": "protected_overlap"}
        )
        response = self.client.get(f"/security/actions/{action.pk}/")
        self.assertContains(response, "Overlaps an inventory protected network")

    def test_stale_allowlist_form_cannot_remove_a_newer_approved_network(self) -> None:
        url = f"/security/sources/{self.source.pk}/allowlist/"
        first = {
            "cidrs": "198.51.100.0/24",
            "reason": "First reviewed list",
            "idempotency_key": str(uuid4()),
            "expected_revision": "0",
        }
        self.assertEqual(self.client.post(url, first).status_code, 302)
        stale = {**first, "cidrs": "2001:db8::/64", "reason": "Older review tab", "idempotency_key": str(uuid4())}
        self.assertEqual(self.client.post(url, stale).status_code, 400)
        self.assertEqual(SecurityAllowlist.objects.get(source=self.source).cidrs, ["198.51.100.0/24"])
        self.assertEqual(self.client.post(url, first).status_code, 302)

    def test_action_history_filters_unknown_results_and_never_calls_a_host(self) -> None:
        unknown, pending = self.issue(), self.issue()
        SecurityActionRequest.objects.filter(pk=unknown.pk).update(status="unknown")
        with patch(
            "apps.security.action_transport.send_request", side_effect=AssertionError("RPC during history rendering")
        ):
            response = self.client.get("/security/actions/", {"state": "unknown"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, f"/security/actions/{unknown.pk}/")
        self.assertNotContains(response, f"/security/actions/{pending.pk}/")
        self.assertEqual(self.client.get("/security/actions/", {"state": "unrecognized"}).status_code, 400)

    def test_coverage_form_refuses_duplicate_json_proof_facts(self) -> None:
        form = CoverageForm(
            {
                "reason": "Review contradictory proof",
                "scenarios": ["crowdsecurity/http-cve-2021-41773"],
                "evidence_digest": "e" * 64,
                "native_evidence": '{"schema":1,"schema":1}',
            }
        )
        self.assertFalse(form.is_valid())
        self.assertIn("native_evidence", form.errors)


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True, PRAHO_CROWDSEC_REPLICATION_ENABLED=True)
class CompoundActionViewTests(ActionFixture, TestCase):
    """A combined revocation reads as complete only when the revoke and every linked allowlist are."""

    def setUp(self) -> None:
        super().setUp()
        prepare_replication(self)
        approve_replication(self)
        replication.replicate_decision(self.decision.pk)
        self.client.force_login(self.admin)
        self.parent = action_services.revoke_and_allowlist(
            actor=self.admin,
            reason="Confirmed false positive",
            idempotency_key=uuid4(),
            decision_id=self.decision.pk,
        )
        self.children = list(self.parent.children.order_by("pk"))

    def settle(self, action: SecurityActionRequest) -> None:
        SecurityActionTarget.objects.filter(action=action).update(state="succeeded")
        action_repos.refresh_request(action.pk)

    def test_a_complete_revoke_with_a_pending_allowlist_is_not_complete_and_lists_its_children(self) -> None:
        self.settle(self.parent)
        self.settle(self.children[0])
        self.parent.refresh_from_db()
        self.assertEqual(self.parent.status, "complete")
        response = self.client.get(f"/security/actions/{self.parent.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(str(response.context["status_label"]), "Pending")
        for child in self.children:
            self.assertContains(response, f"/security/actions/{child.pk}/")
        self.assertEqual(
            {row["action"].pk: str(row["label"]) for row in response.context["children"]},
            {self.children[0].pk: "Complete", self.children[1].pk: "Pending"},
        )
        for row in response.context["children"]:
            self.assertEqual(len(row["targets"]), 1)

    def test_the_combined_result_is_complete_once_every_linked_request_is(self) -> None:
        for action in (self.parent, *self.children):
            self.settle(action)
        response = self.client.get(f"/security/actions/{self.parent.pk}/")
        self.assertEqual(str(response.context["status_label"]), "Complete")

    def test_a_child_links_back_to_its_combined_revocation(self) -> None:
        response = self.client.get(f"/security/actions/{self.children[0].pk}/")
        self.assertContains(response, f'href="/security/actions/{self.parent.pk}/"')
        self.assertContains(response, "Part of a combined revocation")

    def test_history_shows_the_parent_child_relation(self) -> None:
        response = self.client.get("/security/actions/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Part of a combined revocation", count=2)
        self.assertContains(response, "With 2 linked allowlist requests")


@override_settings(PRAHO_CROWDSEC_ACTIONS_ENABLED=True, PRAHO_CROWDSEC_REPLICATION_ENABLED=True)
class RevokePageCombinedActionTests(ActionFixture, TestCase):
    """The revoke page offers revoke-and-allowlist to admins, behind the CSP-safe confirmation gate."""

    def setUp(self) -> None:
        super().setUp()
        prepare_replication(self)
        approve_replication(self)
        replication.replicate_decision(self.decision.pk)
        self.url = f"/security/decisions/{self.decision.pk}/revoke/"

    def post(self, *, key: str | None = None, combined: bool = True) -> object:
        data = {"reason": "Confirmed false positive", "idempotency_key": key or str(uuid4())}
        if combined:
            data["also_allowlist"] = "1"
        return self.client.post(self.url, data)

    def test_admin_sees_the_gated_button_and_a_post_records_the_parent_and_its_children(self) -> None:
        self.client.force_login(self.admin)
        page = self.client.get(self.url)
        self.assertContains(page, 'name="also_allowlist"')
        self.assertContains(page, 'data-action="confirm-submit"')
        self.assertContains(page, "data-confirm=")
        self.assertNotContains(page, "hx-confirm")
        response = self.post()
        self.assertEqual(response.status_code, 302)
        parent = SecurityActionRequest.objects.get(kind="revoke")
        self.assertEqual(response.url, f"/security/actions/{parent.pk}/")
        self.assertEqual(parent.children.count(), 2)

    def test_support_and_managers_do_not_see_it_and_a_forged_post_is_refused(self) -> None:
        for role in ("support", "manager"):
            with self.subTest(role=role):
                user = User.objects.create_user(
                    email=f"combined-ui-{role}@example.test", staff_role=role, is_staff=True
                )
                self.client.force_login(user)
                page = self.client.get(self.url)
                self.assertEqual(page.status_code, 200)
                self.assertNotContains(page, 'name="also_allowlist"')
                self.assertEqual(self.post().status_code, 403)
        self.assertFalse(SecurityActionRequest.objects.filter(kind__in=("revoke", "allowlist")).exists())
        self.assertFalse(SecurityAllowlist.objects.exists())

    def test_range_and_expired_decisions_offer_no_combined_button(self) -> None:
        self.client.force_login(self.admin)
        for value, scope, expires in (
            ("203.0.113.0/24", "range", self.now + timedelta(hours=1)),
            ("203.0.113.9", "ip", self.now - timedelta(seconds=1)),
        ):
            with self.subTest(scope=scope):
                decision = SecurityDecision.objects.create(
                    source=self.source,
                    remote_id=800 + SecurityDecision.objects.count(),
                    source_created_at=self.now,
                    expires_at=expires,
                    scenario="crowdsecurity/ssh-bf",
                    type="ban",
                    scope=scope,
                    value=value,
                    origin="crowdsec",
                    **asdict(address_bounds(scope, value)),
                )
                page = self.client.get(f"/security/decisions/{decision.pk}/revoke/")
                self.assertEqual(page.status_code, 200)
                self.assertNotContains(page, 'name="also_allowlist"')

    def test_one_form_key_never_records_both_a_plain_and_a_combined_revoke(self) -> None:
        self.client.force_login(self.admin)
        key = str(uuid4())
        self.assertEqual(self.post(key=key, combined=False).status_code, 302)
        self.assertEqual(self.post(key=key).status_code, 400)
        other = str(uuid4())
        self.assertEqual(self.post(key=other).status_code, 302)
        self.assertEqual(self.post(key=other).status_code, 302)
        self.assertEqual(self.post(key=other, combined=False).status_code, 400)
        self.assertEqual(SecurityActionRequest.objects.filter(kind="revoke").count(), 2)
