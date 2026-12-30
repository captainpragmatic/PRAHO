"""A secret or an allowlist write needs a window opened on the confirm page, not by login (#787, ADR-0017)."""

from __future__ import annotations

from types import SimpleNamespace

from django.test import TestCase
from django.utils import timezone

from apps.api.step_up import step_up_refusal
from apps.users import portal_sessions
from apps.users.models import PortalSession, User


class ConfirmedWindowTests(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_user(email="confirmed-window@example.com")
        self.row = portal_sessions.open_session(self.user)

    def _request(self, row: PortalSession) -> SimpleNamespace:
        current = PortalSession.objects.get(pk=row.pk)
        return SimpleNamespace(portal_session=current, portal_step_up_at=portal_sessions.step_up_stamp(current))

    def test_a_login_window_opens_ordinary_actions_but_not_confirmed_ones(self) -> None:
        stamp = portal_sessions.step_up_stamp(PortalSession.objects.get(pk=self.row.pk))
        self.assertIsNone(PortalSession.objects.get(pk=self.row.pk).confirmed_at)
        self.assertTrue(portal_sessions.window_open(self.row, stamp, timezone.now()))
        self.assertFalse(portal_sessions.window_open(self.row, stamp, timezone.now(), confirmed=True))
        refusal = step_up_refusal(self._request(self.row), confirmed=True)
        self.assertIsNotNone(refusal)
        assert refusal is not None
        self.assertEqual((refusal.status_code, refusal.data), (403, {"success": False, "code": "reauth_required"}))
        self.assertIsNone(step_up_refusal(self._request(self.row)))

    def test_a_confirm_opens_a_confirmed_window(self) -> None:
        self.assertIsNotNone(portal_sessions.mark_reauth(self.row))
        current = PortalSession.objects.get(pk=self.row.pk)
        self.assertEqual(current.confirmed_at, current.reauth_at)
        self.assertIsNone(step_up_refusal(self._request(self.row), confirmed=True))

    def test_a_later_login_style_window_does_not_inherit_an_older_confirm(self) -> None:
        portal_sessions.mark_reauth(self.row)
        # A window reopened without the confirm page (as login opens one) is not a confirmed one.
        PortalSession.objects.filter(pk=self.row.pk).update(reauth_at=timezone.now())
        self.assertIsNotNone(step_up_refusal(self._request(self.row), confirmed=True))
