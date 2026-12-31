"""The customer's File access endpoints: the read, the password and the network writes (#787, plan "Commit 6")."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any
from unittest.mock import patch

from django.core.cache import cache
from django.db import DatabaseError
from django.db.models import F
from django.test import override_settings
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.common import counters
from apps.provisioning import sftp_allowlist, sftp_push
from apps.provisioning.sftp_allowlist_models import SftpAllowedNetwork
from apps.provisioning.virtualmin_models import VirtualminAccount
from apps.users import portal_sessions
from apps.users.models import CustomerMembership, PortalSession, User, UserCredentialVersion
from tests.helpers.portal_session import BoundSessionMixin, bound_fields, fresh_session
from tests.helpers.service_domains import ServiceDomainsFixture
from tests.provisioning.sftp_fixtures import make_server
from tests.provisioning.test_sftp_push import CONNECTION, bind

PASSWORD = "Sftp-Secret-787!"  # a test fixture


@override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
class FilesCase(BoundSessionMixin, ServiceDomainsFixture):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        for target in ("apps.provisioning.virtualmin_security.connection_identity",):
            patcher = patch(target, return_value=CONNECTION)
            patcher.start()
            self.addCleanup(patcher.stop)
        enqueue = patch.object(sftp_push, "_enqueue")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        self.server = make_server()
        account = VirtualminAccount.objects.create(
            domain="files787.example.test",
            server=self.server,
            virtualmin_username="files787",
            service=self.service,
            status="active",
        )
        account.set_password(PASSWORD)
        account.save(update_fields=["encrypted_password"])
        self.account = bind(account)
        self.base = f"/api/services/{self.service.pk}/files/"

    def confirmed(self, user: User | None = None) -> dict[str, Any]:
        """A body whose session window was opened on the confirm page."""
        who = user or self.user
        row = fresh_session(who)
        portal_sessions.mark_reauth(row)
        return {"customer_id": self.customer.pk, "user_id": who.pk, **bound_fields(row)}

    def login_window(self) -> dict[str, Any]:
        """A body whose window login opened, as fresh as it gets."""
        row = fresh_session(self.user)
        return {"customer_id": self.customer.pk, "user_id": self.user.pk, **bound_fields(row)}

    def member(self, role: str) -> User:
        user = User.objects.create_user(email=f"files-{role}@example.com")
        CustomerMembership.objects.create(user=user, customer=self.customer, role=role, is_active=True)
        return user


class FilesReadTests(FilesCase):
    def test_owners_read_where_to_connect_without_any_identity_check(self) -> None:
        sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()
        row = fresh_session(self.user)
        PortalSession.objects.filter(pk=row.pk).update(reauth_at=timezone.now() - timedelta(hours=1))
        response = self.portal_post(
            self.base, {"customer_id": self.customer.pk, "user_id": self.user.pk, **bound_fields(row)}
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIn("no-store", response["Cache-Control"])
        files = response.json()["data"]["files"]
        self.assertEqual(
            (files["access"], files["host"], files["port"], files["username"]),
            ("available", self.server.hostname, 2222, "files787"),
        )
        self.assertEqual([row["network"] for row in files["networks"]], ["8.8.8.8/32"])
        self.assertNotIn(PASSWORD, response.content.decode())

    def test_it_says_which_of_the_browsers_addresses_are_covered(self) -> None:
        sftp_allowlist.add_network(self.account.pk, "8.8.8.0/24").unwrap()
        body = {"customer_id": self.customer.pk, "user_id": self.user.pk}
        response = self.portal_post(self.base, {**body, "client_addresses": ["8.8.8.9", "2001:db8::1"]})
        self.assertEqual(response.json()["data"]["files"]["covered"], {"8.8.8.9": True, "2001:db8::1": False})
        for bad in (["1.1.1.1", "2.2.2.2", "3.3.3.3"], ["not-an-address"], "8.8.8.8", [7]):
            with self.subTest(bad=bad):
                self.assertEqual(self.portal_post(self.base, {**body, "client_addresses": bad}).status_code, 400)

    def test_an_ineligible_account_gets_its_reason_and_networks_but_no_login_facts(self) -> None:
        sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        files = self.portal_post(self.base, {"customer_id": self.customer.pk, "user_id": self.user.pk}).json()["data"][
            "files"
        ]
        self.assertEqual(files["access"], "inactive")
        self.assertEqual(len(files["networks"]), 1)
        for fact in ("host", "username", "fingerprint", "port"):
            self.assertNotIn(fact, files)

    def test_a_transfer_committed_during_the_read_hands_over_nothing(self) -> None:
        from django.db.models import QuerySet  # noqa: PLC0415

        from apps.api.services import files_views  # noqa: PLC0415
        from apps.provisioning import sftp_customer  # noqa: PLC0415
        from apps.provisioning.service_models import Service  # noqa: PLC0415

        real = sftp_customer.file_access_details

        def transferred_meanwhile(account: VirtualminAccount, **kwargs: Any) -> dict[str, Any]:
            # The plain queryset stands in for a transfer that passed its own fence and committed meanwhile.
            QuerySet(model=Service).filter(pk=self.service.pk).update(customer_id=self.other_service.customer_id)
            return real(account, **kwargs)

        with patch.object(files_views.sftp_customer, "file_access_details", side_effect=transferred_meanwhile):
            response = self.portal_post(self.base, {"customer_id": self.customer.pk, "user_id": self.user.pk})
        self.assertEqual(response.status_code, 404, response.content)

    def test_an_account_reassigned_during_the_read_hands_over_nothing(self) -> None:
        from django.db.models import QuerySet  # noqa: PLC0415

        from apps.api.services import files_views  # noqa: PLC0415
        from apps.provisioning import sftp_customer  # noqa: PLC0415

        real = sftp_customer.file_access_details

        def reassigned_meanwhile(account: VirtualminAccount, **kwargs: Any) -> dict[str, Any]:
            details = real(account, **kwargs)
            # The account this read started from leaves the service and another account takes it. The plain queryset
            # stands in for a move that passed its own fence (no networks, access revoked) and committed meanwhile.
            QuerySet(model=VirtualminAccount).filter(pk=self.account.pk).update(service=self.other_service)
            VirtualminAccount.objects.create(
                domain="taken787.example.test",
                server=self.server,
                virtualmin_username="taken787",
                service=self.service,
                status="active",
            )
            return details

        with patch.object(files_views.sftp_customer, "file_access_details", side_effect=reassigned_meanwhile):
            response = self.portal_post(self.base, {"customer_id": self.customer.pk, "user_id": self.user.pk})
        self.assertEqual(response.status_code, 404, response.content)
        self.assertNotIn("files787", response.content.decode())  # nothing of the account the read started from

    def test_billing_and_viewer_members_and_other_customers_are_refused(self) -> None:
        for role in ("billing", "viewer"):
            with self.subTest(role=role):
                user = self.member(role)
                response = self.portal_post(self.base, {"customer_id": self.customer.pk, "user_id": user.pk})
                self.assertEqual(response.status_code, 403)
        tech = self.member("tech")
        self.assertEqual(
            self.portal_post(self.base, {"customer_id": self.customer.pk, "user_id": tech.pk}).status_code, 200
        )
        foreign = f"/api/services/{self.other_service.pk}/files/"
        self.assertEqual(
            self.portal_post(foreign, {"customer_id": self.customer.pk, "user_id": self.user.pk}).status_code, 404
        )


@override_settings(RATE_LIMITING_ENABLED=True)
class PasswordTests(FilesCase):
    def path(self) -> str:
        return self.base + "password/"

    def test_the_password_needs_a_check_made_on_the_confirm_page(self) -> None:
        login = self.portal_post(self.path(), self.login_window())
        self.assertEqual(login.status_code, 403, login.content)
        self.assertEqual(login.json(), {"success": False, "code": "reauth_required"})
        self.assertFalse(AuditEvent.objects.filter(action="sftp_password_shown").exists())
        with self.assertLogs("apps", level="DEBUG") as logs:
            shown = self.portal_post(self.path(), self.confirmed())
        self.assertEqual(shown.status_code, 200, shown.content)
        self.assertEqual(shown.json()["data"]["password"], PASSWORD)
        self.assertIn("no-store", shown["Cache-Control"])
        self.assertEqual(AuditEvent.objects.filter(action="sftp_password_shown").count(), 1)
        self.assertNotIn(PASSWORD, "\n".join(logs.output))

    def test_an_unbound_account_with_an_allowed_address_is_not_ready_and_an_ineligible_one_unavailable(self) -> None:
        sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()
        VirtualminAccount.objects.filter(pk=self.account.pk).update(sftp_native_identity={})
        self.assertEqual(self.portal_post(self.path(), self.confirmed()).json()["error"], "not_ready")
        bind(VirtualminAccount.objects.get(pk=self.account.pk))
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        self.assertEqual(self.portal_post(self.path(), self.confirmed()).json()["error"], "unavailable")
        self.assertFalse(AuditEvent.objects.filter(action="sftp_password_shown").exists())

    def test_an_unbound_account_with_no_allowed_address_asks_for_one_first(self) -> None:
        # Setting up starts with the first allowed address, so "try again in a few minutes" would never come true.
        VirtualminAccount.objects.filter(pk=self.account.pk).update(sftp_native_identity={})
        response = self.portal_post(self.path(), self.confirmed())
        self.assertEqual((response.status_code, response.json()["error"]), (409, "allow_address_first"))
        entry = sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()
        SftpAllowedNetwork.objects.filter(pk=entry.pk).update(expires_at=timezone.now() - timedelta(minutes=1))
        self.assertEqual(self.portal_post(self.path(), self.confirmed()).json()["error"], "allow_address_first")
        self.assertFalse(AuditEvent.objects.filter(action="sftp_password_shown").exists())

    def test_an_empty_stored_password_is_unavailable_and_not_audited(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(encrypted_password=b"")
        response = self.portal_post(self.path(), self.confirmed())
        self.assertEqual((response.status_code, response.json()["error"]), (409, "unavailable"))
        self.assertFalse(AuditEvent.objects.filter(action="sftp_password_shown").exists())

    def test_billing_members_and_other_customers_never_see_it(self) -> None:
        billing = self.member("billing")
        self.assertEqual(self.portal_post(self.path(), self.confirmed(billing)).status_code, 403)
        foreign = f"/api/services/{self.other_service.pk}/files/password/"
        self.assertEqual(self.portal_post(foreign, self.confirmed()).status_code, 404)

    def test_a_member_demoted_while_the_request_waited_sees_nothing(self) -> None:
        from apps.api.services import files_views  # noqa: PLC0415

        tech = self.member("tech")
        body = self.confirmed(tech)
        real = files_views._lock_account

        def demoted_meanwhile(service_id: int) -> Any:
            CustomerMembership.objects.filter(user=tech, customer=self.customer).update(role="viewer")
            return real(service_id)

        with patch.object(files_views, "_lock_account", side_effect=demoted_meanwhile):
            response = self.portal_post(self.path(), body)
        self.assertEqual(response.status_code, 403, response.content)
        self.assertNotIn(PASSWORD, response.content.decode())
        self.assertFalse(AuditEvent.objects.filter(action="sftp_password_shown").exists())

    def test_each_service_has_its_own_budget_and_an_outage_is_503(self) -> None:
        for _ in range(9):
            self.assertEqual(self.portal_post(self.path(), self.confirmed()).status_code, 200)
        # Another spelling of the same customer, which authentication accepts, spends the same budget.
        padded = {**self.confirmed(), "customer_id": f"00{self.customer.pk}"}
        self.assertEqual(self.portal_post(self.path(), padded).status_code, 200)
        self.assertEqual(self.portal_post(self.path(), self.confirmed()).status_code, 429)
        other = f"/api/services/{self.other_service.pk}/files/password/"
        self.assertEqual(self.portal_post(other, self.confirmed()).status_code, 404)  # not this budget's 429
        real_increment = counters.increment

        def increment(key: str, *args: Any, **kwargs: Any) -> int:
            if key.startswith("customer_secret_reveal:"):
                raise DatabaseError("counter store unreachable")
            return real_increment(key, *args, **kwargs)

        cache.clear()
        with patch.object(counters, "increment", side_effect=increment):
            self.assertEqual(self.portal_post(self.path(), self.confirmed()).status_code, 503)


class NetworkWriteTests(FilesCase):
    def entry(self) -> SftpAllowedNetwork:
        return sftp_allowlist.add_network(self.account.pk, "8.8.8.8").unwrap()

    def test_every_write_needs_a_check_made_on_the_confirm_page(self) -> None:
        entry = self.entry()
        for suffix, body in (
            ("networks/add/", {"network": "9.9.9.9"}),
            (f"networks/{entry.pk}/extend/", {}),
            (f"networks/{entry.pk}/remove/", {}),
        ):
            with self.subTest(suffix=suffix):
                response = self.portal_post(self.base + suffix, {**self.login_window(), **body})
                self.assertEqual(response.status_code, 403, response.content)
                self.assertEqual(response.json()["code"], "reauth_required")
        self.assertEqual(list(SftpAllowedNetwork.objects.values_list("network", flat=True)), ["8.8.8.8/32"])
        added = self.portal_post(self.base + "networks/add/", {**self.confirmed(), "network": "9.9.9.9"})
        self.assertEqual(added.status_code, 200, added.content)

    def test_an_add_or_extension_tells_every_owner_and_a_removal_does_not(self) -> None:
        second = self.member("owner")
        with patch("apps.notifications.services.EmailService.send_template_email") as sent:
            sent.return_value.success = True
            with self.captureOnCommitCallbacks(execute=True):
                added = self.portal_post(
                    self.base + "networks/add/", {**self.confirmed(), "network": "9.9.9.9", "label": "office"}
                )
            entry_id = added.json()["data"]["network"]["id"]
            self.assertEqual(
                sorted(call.kwargs["recipient"] for call in sent.call_args_list),
                sorted([self.user.email, second.email]),
            )
            self.assertEqual({call.kwargs["template_key"] for call in sent.call_args_list}, {"sftp_address_allowed"})
            self.assertEqual(sent.call_args.kwargs["context"]["network"], "9.9.9.9/32")
            # Account protection: a marketing opt-out must not silence it.
            self.assertEqual({call.kwargs["essential"] for call in sent.call_args_list}, {True})
            sent.reset_mock()
            with self.captureOnCommitCallbacks(execute=True):
                self.portal_post(self.base + f"networks/{entry_id}/extend/", self.confirmed())
            self.assertEqual(sent.call_count, 2)
            sent.reset_mock()
            with self.captureOnCommitCallbacks(execute=True):
                removed = self.portal_post(self.base + f"networks/{entry_id}/remove/", self.confirmed())
            self.assertEqual(removed.status_code, 200, removed.content)
            sent.assert_not_called()

    def test_a_member_removed_while_the_write_waited_changes_nothing(self) -> None:
        from apps.api.services import files_views  # noqa: PLC0415

        tech = self.member("tech")
        body = {**self.confirmed(tech), "network": "9.9.9.9"}
        real = files_views._lock_account

        def removed_meanwhile(service_id: int) -> Any:
            CustomerMembership.objects.filter(user=tech, customer=self.customer).update(is_active=False)
            return real(service_id)

        with patch.object(files_views, "_lock_account", side_effect=removed_meanwhile):
            response = self.portal_post(self.base + "networks/add/", body)
        self.assertEqual(response.status_code, 403, response.content)
        self.assertFalse(SftpAllowedNetwork.objects.filter(network="9.9.9.9/32").exists())

    def test_a_write_lands_on_the_account_the_lock_holds_not_the_one_read_before(self) -> None:
        from django.db.models import QuerySet  # noqa: PLC0415

        from apps.api.services import files_views  # noqa: PLC0415
        from apps.provisioning.service_models import Service  # noqa: PLC0415

        # The customer's other site: the account read before the lock moves there while the write waits.
        second_site = Service.objects.create(
            customer=self.customer,
            service_plan=self.service.service_plan,
            currency=self.service.currency,
            service_name="Second hosting",
            username="files787-second",
            price=self.service.price,
            status="active",
        )
        real = files_views._lock_account
        taken: list[VirtualminAccount] = []

        def moved_meanwhile(service_id: int) -> Any:
            # A plain queryset stands in for a move that passed its own fence and committed meanwhile.
            QuerySet(model=VirtualminAccount).filter(pk=self.account.pk).update(service=second_site)
            taken.append(
                bind(
                    VirtualminAccount.objects.create(
                        domain="taken787.example.test",
                        server=self.server,
                        virtualmin_username="taken787",
                        service=self.service,
                        status="active",
                    )
                )
            )
            return real(service_id)

        with (
            patch.object(files_views, "_lock_account", side_effect=moved_meanwhile),
            patch("apps.notifications.services.EmailService.send_template_email") as sent,
            self.captureOnCommitCallbacks(execute=True),
        ):
            sent.return_value.success = True
            response = self.portal_post(self.base + "networks/add/", {**self.confirmed(), "network": "9.9.9.9"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertFalse(SftpAllowedNetwork.objects.filter(account_id=self.account.pk).exists())  # not the other site
        self.assertTrue(SftpAllowedNetwork.objects.filter(account=taken[0], network="9.9.9.9/32").exists())
        self.assertEqual({call.kwargs["context"]["domain"] for call in sent.call_args_list}, {"taken787.example.test"})

    def test_a_refused_add_tells_nobody(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        with patch("apps.notifications.services.EmailService.send_template_email") as sent:
            with self.captureOnCommitCallbacks(execute=True):
                refused = self.portal_post(self.base + "networks/add/", {**self.confirmed(), "network": "9.9.9.9"})
            self.assertEqual(refused.status_code, 409)
            sent.assert_not_called()

    def test_a_removal_is_allowed_while_the_account_is_ineligible(self) -> None:
        entry = self.entry()
        VirtualminAccount.objects.filter(pk=self.account.pk).update(status="suspended")
        response = self.portal_post(self.base + f"networks/{entry.pk}/remove/", self.confirmed())
        self.assertEqual(response.status_code, 200, response.content)
        self.assertFalse(SftpAllowedNetwork.objects.filter(pk=entry.pk).exists())

    def test_an_eligible_unbound_account_adds_its_first_address_and_its_owner_check_is_queued(self) -> None:
        VirtualminAccount.objects.filter(pk=self.account.pk).update(sftp_native_identity={})
        with patch.object(sftp_push, "_enqueue_bind") as queued, self.captureOnCommitCallbacks(execute=True):
            added = self.portal_post(self.base + "networks/add/", {**self.confirmed(), "network": "9.9.9.9"})
        self.assertEqual(added.status_code, 200, added.content)
        queued.assert_called_once_with(str(self.account.pk))

    def test_another_customers_entry_cannot_be_touched(self) -> None:
        entry = self.entry()
        foreign = f"/api/services/{self.other_service.pk}/files/networks/{entry.pk}/remove/"
        self.assertEqual(self.portal_post(foreign, self.confirmed()).status_code, 404)
        self.assertTrue(SftpAllowedNetwork.objects.filter(pk=entry.pk).exists())


class SessionChangedDuringTheWaitTests(FilesCase):
    """The session and the person's credentials are read again once the account lock is held (ADR-0017 section 7).

    The window check re-reads the session's liveness, but not its credentials: a password or a second factor changed
    from another session while this request waited on a transfer left the window open.
    """

    ENDED = {"active": False, "error": "Session validation failed"}  # noqa: RUF012 -- read-only expected body

    def meanwhile(self, change: Callable[[], None]) -> Any:
        from apps.api.services import files_views  # noqa: PLC0415

        real = files_views._lock_account

        def changed_during_the_wait(service_id: int) -> Any:
            change()
            return real(service_id)

        return patch.object(files_views, "_lock_account", side_effect=changed_during_the_wait)

    def changes(self, session_id: str) -> dict[str, Callable[[], None]]:
        def ended() -> None:
            PortalSession.objects.filter(pk=session_id).update(
                revoked_at=timezone.now(), revoke_reason=portal_sessions.REASON_LOGOUT
            )

        def password_changed() -> None:
            user = User.objects.get(pk=self.user.pk)
            user.set_password("Changed-elsewhere-787!")  # a test fixture
            user.save(update_fields=["password"])

        def second_factor_changed() -> None:
            version, _ = UserCredentialVersion.objects.get_or_create(user_id=self.user.pk)
            UserCredentialVersion.objects.filter(pk=version.pk).update(version=F("version") + 1)

        return {"ended": ended, "password": password_changed, "second factor": second_factor_changed}

    def test_the_fixture_shows_and_adds_when_nothing_changes_meanwhile(self) -> None:
        with self.meanwhile(lambda: None):
            shown = self.portal_post(self.base + "password/", self.confirmed())
            added = self.portal_post(self.base + "networks/add/", {**self.confirmed(), "network": "9.9.9.9"})
        self.assertEqual((shown.status_code, shown.json()["data"]["password"]), (200, PASSWORD))
        self.assertEqual(added.status_code, 200, added.content)

    def live_body(self) -> dict[str, Any]:
        """A confirmed body for the user as stored now, checked live before the request (an earlier case changed it)."""
        self.user = User.objects.get(pk=self.user.pk)
        body = self.confirmed()
        self.assertTrue(portal_sessions.still_live(PortalSession.objects.get(pk=body["session_id"]), self.user))
        return body

    def test_the_password_is_not_shown_to_a_session_ended_or_re_credentialed_meanwhile(self) -> None:
        for name in ("ended", "password", "second factor"):
            with self.subTest(change=name):
                body = self.live_body()
                shown_before = AuditEvent.objects.filter(action="sftp_password_shown").count()
                with self.meanwhile(self.changes(body["session_id"])[name]):
                    response = self.portal_post(self.base + "password/", body)
                self.assertEqual((response.status_code, response.json()), (401, self.ENDED), response.content)
                self.assertNotIn(PASSWORD, response.content.decode())
                self.assertEqual(AuditEvent.objects.filter(action="sftp_password_shown").count(), shown_before)

    def test_no_network_is_written_for_a_session_ended_or_re_credentialed_meanwhile(self) -> None:
        for name in ("ended", "password", "second factor"):
            with self.subTest(change=name):
                body = {**self.live_body(), "network": "9.9.9.9"}
                with self.meanwhile(self.changes(body["session_id"])[name]):
                    response = self.portal_post(self.base + "networks/add/", body)
                written = SftpAllowedNetwork.objects.filter(network="9.9.9.9/32")
                was_written = written.exists()
                written.delete()  # so each case starts without it, whatever this one did
                self.assertFalse(was_written)
                self.assertEqual((response.status_code, response.json()), (401, self.ENDED), response.content)

    def test_a_member_demoted_while_the_session_lock_waited_gets_nothing(self) -> None:
        """The session's lock is a second wait: a confirmation in the same session holds it while it checks."""
        from apps.api.services import files_views  # noqa: PLC0415

        real = files_views._session_ended
        tech = self.member("tech")

        def demoted_during_the_session_wait(*args: Any) -> bool:
            CustomerMembership.objects.filter(user=tech, customer=self.customer).update(role="viewer")
            return real(*args)

        for path, extra in (("password/", {}), ("networks/add/", {"network": "9.9.9.9"})):
            with self.subTest(path=path):
                CustomerMembership.objects.filter(user=tech, customer=self.customer).update(role="tech")
                body = {**self.confirmed(tech), **extra}
                with patch.object(files_views, "_session_ended", side_effect=demoted_during_the_session_wait):
                    response = self.portal_post(self.base + path, body)
                self.assertEqual(response.status_code, 403, response.content)
                self.assertNotIn(PASSWORD, response.content.decode())
        self.assertFalse(AuditEvent.objects.filter(action="sftp_password_shown").exists())
        self.assertFalse(SftpAllowedNetwork.objects.filter(network="9.9.9.9/32").exists())
