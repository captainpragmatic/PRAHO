"""Subscription periods run on the operator's calendar (#778, ADR-0071).

A billing anchor is the operator's day of month on which the first paid period started; it is
written once and never inferred again. Periods advance by operator calendar months and days and
keep the operator wall time; every instant they produce is UTC, so a value compared or stored
after a reload is the same value.
"""

from __future__ import annotations

import importlib
import uuid
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace
from zoneinfo import ZoneInfo

from django.db import connection
from django.test import SimpleTestCase, TestCase
from freezegun import freeze_time

from apps.billing.metering_models import BillingCycle
from apps.billing.models import Currency, InvoiceSequence
from apps.billing.proforma_models import ProformaInvoice
from apps.billing.recurring_billing import (
    RecurringBillingOrchestrator,
    _resolve_due_unprepared_cycle,
    fixed_renewal_schedule,
    next_billing_period_end,
    operator_shift_days,
)
from apps.billing.subscription_models import Subscription
from apps.billing.subscription_service import SubscriptionService
from apps.common.utils import operator_local_date
from tests.billing.test_subscription_invoice_payments import _SubscriptionInvoicePaymentFixture
from tests.billing.test_subscription_service import make_customer, make_product

BUCHAREST = ZoneInfo("Europe/Bucharest")


def local(year: int, month: int, day: int, hour: int = 0, minute: int = 30) -> datetime:
    """An operator wall-clock time as the UTC instant the ORM hands back."""
    return datetime(year, month, day, hour, minute, tzinfo=BUCHAREST).astimezone(UTC)


def _operator_view(instant: datetime) -> tuple[date, str]:
    wall = instant.astimezone(BUCHAREST)
    return wall.date(), wall.strftime("%H:%M")


class OperatorCalendarPrimitiveTests(SimpleTestCase):
    def test_results_are_utc(self) -> None:
        self.assertIs(next_billing_period_end(local(2027, 1, 15), "monthly", anchor_day=15).tzinfo, UTC)
        self.assertIs(operator_shift_days(local(2027, 1, 15), 3).tzinfo, UTC)

    def test_a_wall_time_in_the_spring_gap_moves_forward(self) -> None:
        # 03:30 on 29 March 2026 does not exist in Bucharest: it is 04:30 EEST, 01:30 UTC.
        self.assertEqual(operator_shift_days(local(2026, 3, 28, 3, 30), 1), datetime(2026, 3, 29, 1, 30, tzinfo=UTC))

    def test_a_wall_time_in_the_autumn_fold_takes_its_first_occurrence(self) -> None:
        shifted = operator_shift_days(local(2026, 10, 24, 3, 30), 1)
        self.assertEqual(shifted, datetime(2026, 10, 25, 0, 30, tzinfo=UTC))
        self.assertEqual(shifted.timestamp(), datetime(2026, 10, 25, 0, 30, tzinfo=UTC).timestamp())

    def test_a_period_keeps_the_operator_date_across_dst(self) -> None:
        # 23:30 EET on 15 March. The UTC wall clock gave 21:30 UTC on 15 April: 16 April in Bucharest.
        end = next_billing_period_end(datetime(2026, 3, 15, 21, 30, tzinfo=UTC), "monthly", anchor_day=15)
        self.assertEqual(_operator_view(end), (date(2026, 4, 15), "23:30"))

    def test_a_custom_cycle_counts_operator_calendar_days(self) -> None:
        end = next_billing_period_end(local(2026, 3, 28, 12, 0), "custom", custom_cycle_days=1)
        self.assertEqual(_operator_view(end), (date(2026, 3, 29), "12:00"))
        self.assertEqual(end - local(2026, 3, 28, 12, 0), timedelta(hours=23))


class MultiRenewalAnchorTests(SimpleTestCase):
    """A month-end anchor clamps in short months and comes back in the next long one."""

    def test_anchors_28_to_31_through_non_leap_and_leap_years(self) -> None:
        for year in (2027, 2028):
            february = 29 if year == 2028 else 28
            for anchor in (28, 29, 30, 31):
                with self.subTest(year=year, anchor=anchor):
                    end = local(year, 1, anchor)
                    days = []
                    for _ in range(5):
                        end = next_billing_period_end(end, "monthly", anchor_day=anchor)
                        day, wall = _operator_view(end)
                        self.assertEqual(wall, "00:30")
                        days.append((day.month, day.day))
                    self.assertEqual(
                        days,
                        [(2, min(anchor, february)), (3, anchor), (4, min(anchor, 30)), (5, anchor), (6, min(anchor, 30))],
                    )

    def test_quarterly_and_yearly_cycles(self) -> None:
        february = next_billing_period_end(local(2026, 11, 30), "quarterly", anchor_day=30)
        may = next_billing_period_end(february, "quarterly", anchor_day=30)
        self.assertEqual([_operator_view(february)[0], _operator_view(may)[0]], [date(2027, 2, 28), date(2027, 5, 30)])

        end, ends = local(2028, 2, 29), []
        for _ in range(4):
            end = next_billing_period_end(end, "yearly", anchor_day=29)
            ends.append(_operator_view(end)[0])
        self.assertEqual(ends, [date(2029, 2, 28), date(2030, 2, 28), date(2031, 2, 28), date(2032, 2, 29)])


class _SubscriptionFixture(TestCase):
    def setUp(self) -> None:
        InvoiceSequence.objects.get_or_create(scope="subscription", defaults={"prefix": "SUB"})
        self.currency = Currency.objects.get_or_create(code="RON", defaults={"symbol": "lei", "decimals": 2})[0]
        self.customer = make_customer()
        self.product = make_product()

    def _create(self, **data: object) -> Subscription:
        result = SubscriptionService.create_subscription(
            self.customer, self.product, {"billing_cycle": "monthly", "currency_code": "RON", **data}
        )
        self.assertTrue(result.is_ok(), result)
        subscription = result.unwrap()
        subscription.refresh_from_db()
        return subscription

    def _row(self, **fields: object) -> Subscription:
        values: dict[str, object] = {
            "customer": self.customer,
            "product": self.product,
            "currency": self.currency,
            "subscription_number": f"SUB-{uuid.uuid4().hex[:8].upper()}",
            "status": "active",
            "billing_cycle": "monthly",
            "unit_price_cents": 2999,
            "quantity": 1,
        }
        values.update(fields)
        return Subscription.objects.create(**values)


class CanonicalAnchorTests(_SubscriptionFixture):
    def test_creation_anchors_to_the_operator_day(self) -> None:
        with freeze_time(datetime(2027, 1, 31, 22, 30, tzinfo=UTC)):  # 1 February, 00:30 in Bucharest
            subscription = self._create()

        self.assertEqual(subscription.billing_anchor_day, 1)
        self.assertEqual(_operator_view(subscription.current_period_end), (date(2027, 3, 1), "00:30"))

    def test_a_trial_counts_calendar_days_across_dst_and_anchors_the_paid_period_on_its_end(self) -> None:
        with freeze_time(local(2026, 3, 20)):
            subscription = self._create(trial_days=14)

        self.assertEqual(_operator_view(subscription.trial_end), (date(2026, 4, 3), "00:30"))
        self.assertEqual(subscription.billing_anchor_day, 3)
        first_paid_end = next_billing_period_end(
            subscription.trial_end, "monthly", anchor_day=subscription.billing_anchor_day
        )
        self.assertEqual(_operator_view(first_paid_end), (date(2026, 5, 3), "00:30"))

    def test_a_trial_ending_on_the_last_of_february_is_not_mistaken_for_a_clamp(self) -> None:
        with freeze_time(datetime(2027, 1, 31, 22, 30, tzinfo=UTC)):  # 1 February local
            subscription = self._create(trial_days=27)

        self.assertEqual(_operator_view(subscription.trial_end)[0], date(2027, 2, 28))
        self.assertEqual(subscription.billing_anchor_day, 28)
        first_paid_end = next_billing_period_end(subscription.trial_end, "monthly", anchor_day=28)
        self.assertEqual(_operator_view(first_paid_end)[0], date(2027, 3, 28))

    def test_a_delayed_activation_anchors_to_the_activation_day(self) -> None:
        with freeze_time(local(2027, 1, 10, 12, 0)):
            subscription = self._row(
                status="pending", current_period_start=local(2027, 1, 10, 12, 0),
                current_period_end=local(2027, 2, 10, 12, 0), next_billing_date=local(2027, 2, 10, 12, 0),
                billing_anchor_day=10,
            )
        with freeze_time(local(2027, 1, 15, 12, 0)):
            subscription.activate()

        subscription.refresh_from_db()
        self.assertEqual(subscription.billing_anchor_day, 15)
        self.assertEqual(_operator_view(subscription.current_period_end)[0], date(2027, 2, 15))

    def test_pause_and_resume_keep_the_anchor(self) -> None:
        with freeze_time(local(2027, 1, 31, 10, 0)):
            subscription = self._create()
        with freeze_time(local(2027, 2, 5, 10, 0)):
            subscription.pause()
        with freeze_time(local(2027, 2, 8, 10, 0)):
            subscription.resume()

        subscription.refresh_from_db()
        self.assertEqual(subscription.billing_anchor_day, 31)


class ResumeMovesTheUnpreparedCycleTests(_SubscriptionFixture):
    def _paused_with_cycle(self, *, prepared: bool) -> tuple[Subscription, BillingCycle]:
        with freeze_time(local(2027, 1, 10, 10, 0)):
            subscription = self._create()
        cycle = BillingCycle.objects.create(
            subscription=subscription,
            period_start=subscription.current_period_end,
            period_end=next_billing_period_end(subscription.current_period_end, "monthly", anchor_day=10),
            status="upcoming",
            collection_status="unbilled",
            base_charge_cents=subscription.total_price_cents,
            charge_scheduled_at=subscription.next_charge_at,
        )
        if prepared:
            proforma = ProformaInvoice.objects.create(
                customer=self.customer, currency=self.currency, number=f"PRO-{uuid.uuid4().hex[:6]}",
                subtotal_cents=2999, total_cents=2999, valid_until=local(2027, 3, 1),
            )
            BillingCycle.objects.filter(pk=cycle.pk).update(proforma=proforma, collection_status="scheduled")
        with freeze_time(local(2027, 2, 1, 10, 0)):
            subscription.pause()
        return subscription, cycle

    def test_resume_moves_an_unprepared_cycle_with_the_period_boundary(self) -> None:
        subscription, cycle = self._paused_with_cycle(prepared=False)
        with freeze_time(local(2027, 2, 4, 10, 0)):  # paused for three days
            subscription.resume()

        subscription.refresh_from_db()
        cycle.refresh_from_db()
        self.assertEqual(cycle.period_start, subscription.current_period_end)
        self.assertEqual(
            cycle.period_end,
            next_billing_period_end(subscription.current_period_end, "monthly", anchor_day=10),
        )
        self.assertEqual(cycle.charge_scheduled_at, subscription.next_charge_at)

    def test_resume_uses_the_committed_subscription_not_a_stale_instance(self) -> None:
        subscription, cycle = self._paused_with_cycle(prepared=False)
        committed_end = subscription.current_period_end + timedelta(days=2)
        # Another transaction changed the paused subscription after this instance was loaded.
        Subscription.objects.filter(pk=subscription.pk).update(billing_anchor_day=12, current_period_end=committed_end)
        BillingCycle.objects.filter(pk=cycle.pk).update(
            period_start=committed_end, period_end=next_billing_period_end(committed_end, "monthly", anchor_day=12)
        )
        with freeze_time(local(2027, 2, 4, 10, 0)):  # paused for three days
            subscription.resume()

        fresh = Subscription.objects.get(pk=subscription.pk)
        cycle.refresh_from_db()
        self.assertEqual(fresh.billing_anchor_day, 12)
        self.assertEqual(fresh.current_period_end, committed_end + timedelta(days=3))
        self.assertEqual(cycle.period_start, fresh.current_period_end)
        self.assertEqual(cycle.period_end, next_billing_period_end(fresh.current_period_end, "monthly", anchor_day=12))
        self.assertEqual((subscription.status, subscription.current_period_end), ("active", fresh.current_period_end))

    def test_resume_leaves_a_cycle_with_frozen_terms_where_it_is(self) -> None:
        subscription, cycle = self._paused_with_cycle(prepared=False)
        BillingCycle.objects.filter(pk=cycle.pk).update(terms_frozen_at=local(2027, 1, 20))
        before = (cycle.period_start, cycle.period_end)
        with freeze_time(local(2027, 2, 4, 10, 0)):
            subscription.resume()  # a frozen cycle refuses period changes; resume must not try

        cycle.refresh_from_db()
        self.assertEqual((cycle.period_start, cycle.period_end), before)

    def test_resume_leaves_a_prepared_cycle_for_the_overlap_guard(self) -> None:
        subscription, cycle = self._paused_with_cycle(prepared=True)
        before = (cycle.period_start, cycle.period_end)
        with freeze_time(local(2027, 2, 4, 10, 0)):
            subscription.resume()

        cycle.refresh_from_db()
        subscription.refresh_from_db()
        self.assertEqual((cycle.period_start, cycle.period_end), before)
        # The convergence overlap guard (payment_convergence.py) rejects exactly this shape.
        self.assertTrue(cycle.period_start < subscription.current_period_end < cycle.period_end)


class ReconciliationGuardTests(_SubscriptionFixture):
    """The cycle guard knows the new formula only; a legacy-only or any other end is refused."""

    def _due(self, start: datetime, anchor: int, cycle_end: datetime | None) -> tuple[object, list[str]]:
        subscription = self._row(
            current_period_start=start - timedelta(days=30), current_period_end=start,
            next_billing_date=start, billing_anchor_day=anchor,
        )
        if cycle_end is not None:
            BillingCycle.objects.create(
                subscription=subscription, period_start=start, period_end=cycle_end,
                status="upcoming", collection_status="unbilled", base_charge_cents=2999,
            )
        subscription.refresh_from_db()
        errors: list[str] = []
        resolved = _resolve_due_unprepared_cycle(subscription, run_at=start, invoice_lead_days=14, errors=errors)
        return resolved, errors

    def test_new_formula_cycles_are_accepted_and_others_refused(self) -> None:
        start = datetime(2026, 3, 15, 21, 30, tzinfo=UTC)
        cases = {
            "new formula": (datetime(2026, 4, 15, 20, 30, tzinfo=UTC), True),
            "legacy UTC formula only": (datetime(2026, 4, 15, 21, 30, tzinfo=UTC), False),
            "neither": (datetime(2026, 4, 16, 9, 0, tzinfo=UTC), False),
        }
        for label, (cycle_end, accepted) in cases.items():
            with self.subTest(label):
                resolved, errors = self._due(start, 15, cycle_end)
                self.assertEqual(resolved is not None, accepted, errors)
                self.assertEqual(bool(errors), not accepted)

    def test_an_unprepared_cycle_takes_the_reconciled_charge_time(self) -> None:
        start = local(2026, 4, 15)
        subscription = self._row(
            current_period_start=local(2026, 3, 15), current_period_end=start,
            next_billing_date=start, billing_anchor_day=15,
        )
        cycle = BillingCycle.objects.create(
            subscription=subscription, period_start=start,
            period_end=next_billing_period_end(start, "monthly", anchor_day=15), status="upcoming",
            collection_status="unbilled", base_charge_cents=2999,
            charge_scheduled_at=start - timedelta(days=7, hours=1),  # stale: an elapsed-time shift
        )
        subscription.refresh_from_db()
        errors: list[str] = []

        _resolve_due_unprepared_cycle(subscription, run_at=start, invoice_lead_days=14, errors=errors)

        cycle.refresh_from_db()
        self.assertEqual(errors, [])
        self.assertEqual(cycle.charge_scheduled_at, local(2026, 4, 8))

    def test_cycles_ending_on_dst_nights_reconcile_twice_after_a_reload(self) -> None:
        for start, anchor in ((local(2026, 2, 28, 3, 30), 29), (local(2026, 9, 25, 3, 30), 25)):
            with self.subTest(start=start):
                subscription = self._row(
                    current_period_start=start - timedelta(days=28), current_period_end=start,
                    next_billing_date=start, billing_anchor_day=anchor,
                )
                for _ in range(2):
                    subscription.refresh_from_db()
                    errors: list[str] = []
                    resolved = _resolve_due_unprepared_cycle(
                        subscription, run_at=start, invoice_lead_days=14, errors=errors
                    )
                    self.assertEqual(errors, [])
                    self.assertIsNotNone(resolved)
                cycle = BillingCycle.objects.get(subscription=subscription)
                self.assertEqual(cycle.period_end, next_billing_period_end(start, "monthly", anchor_day=anchor))


class LeadDayScheduleTests(_SubscriptionFixture):
    def test_notice_and_charge_are_operator_calendar_days_in_memory_and_after_reload(self) -> None:
        end = local(2026, 4, 5)
        notice, charge = fixed_renewal_schedule(end)
        self.assertEqual(notice, local(2026, 3, 22))  # 14 days: 2026-03-21T22:30Z, before the DST change
        self.assertEqual(charge, local(2026, 3, 29))  # 7 days: still EET at 00:30 on 29 March

        with freeze_time(local(2026, 3, 5)):
            subscription = self._create()
        in_memory = fixed_renewal_schedule(subscription.current_period_end)
        subscription.refresh_from_db()
        self.assertEqual(fixed_renewal_schedule(subscription.current_period_end), in_memory)
        self.assertEqual((subscription.next_proforma_at, subscription.next_charge_at), in_memory)

    def test_an_autumn_dst_deadline_is_discovered_and_its_charge_rescheduled(self) -> None:
        end = local(2026, 11, 1)  # 2026-10-31T22:30Z
        subscription = self._row(
            current_period_start=local(2026, 10, 1), current_period_end=end, next_billing_date=end,
            billing_anchor_day=1,
            # The schedule the elapsed-day code stored: 14 and 7 days of 24 hours.
            next_proforma_at=end - timedelta(days=14), next_charge_at=end - timedelta(days=7),
        )
        run_at = datetime(2026, 10, 17, 21, 30, tzinfo=UTC)  # 18 October, 00:30 EEST
        errors: list[str] = []

        resolved = _resolve_due_unprepared_cycle(subscription, run_at=run_at, invoice_lead_days=14, errors=errors)

        self.assertEqual(errors, [])
        self.assertIsNotNone(resolved)
        subscription.refresh_from_db()
        self.assertEqual(subscription.next_proforma_at, run_at)
        self.assertEqual(subscription.next_charge_at, datetime(2026, 10, 24, 21, 30, tzinfo=UTC))
        cycle, _ = resolved
        self.assertEqual(cycle.charge_scheduled_at, subscription.next_charge_at)


class OperatorAnchorMigrationTests(_SubscriptionFixture):
    """Migration 0024 rewrites old-shape rows to canonical anchors and schedules, idempotently."""

    def _forward(self) -> None:
        migration = importlib.import_module("apps.billing.migrations.0024_operator_billing_anchor")
        from django.apps import apps  # noqa: PLC0415

        migration.set_operator_billing_anchors(apps, SimpleNamespace(connection=connection))

    def _contiguous(self, *, second_prepared: bool) -> tuple[Subscription, BillingCycle, BillingCycle]:
        start = datetime(2026, 10, 15, 10, 0, tzinfo=UTC)  # 13:00 EEST
        middle = datetime(2026, 11, 15, 10, 0, tzinfo=UTC)  # the UTC wall clock kept 10:00Z (12:00 EET)
        end = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
        subscription = self._row(
            started_at=datetime(2026, 9, 15, 10, 0, tzinfo=UTC), current_period_start=datetime(2026, 9, 15, 10, 0, tzinfo=UTC),
            current_period_end=start, next_billing_date=start, billing_anchor_day=15,
        )
        first = BillingCycle.objects.create(
            subscription=subscription, period_start=start, period_end=middle, status="upcoming",
            collection_status="unbilled", base_charge_cents=2999,
        )
        extra: dict[str, object] = {}
        if second_prepared:
            extra = {
                "collection_status": "scheduled",
                "proforma": ProformaInvoice.objects.create(
                    customer=self.customer, currency=self.currency, number=f"PRO-{uuid.uuid4().hex[:6]}",
                    subtotal_cents=2999, total_cents=2999, valid_until=end,
                ),
            }
        second = BillingCycle.objects.create(
            subscription=subscription, period_start=middle, period_end=end, status="upcoming",
            **{"collection_status": "unbilled", "base_charge_cents": 2999, **extra},
        )
        return subscription, first, second

    def test_contiguous_movable_cycles_stay_contiguous_across_dst(self) -> None:
        _subscription, first, second = self._contiguous(second_prepared=False)

        self._forward()

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual(first.period_end, datetime(2026, 11, 15, 11, 0, tzinfo=UTC))  # 13:00 EET
        self.assertEqual(second.period_start, first.period_end)
        self.assertEqual(second.period_end, datetime(2026, 12, 15, 11, 0, tzinfo=UTC))

    def test_a_subscription_whose_moved_cycles_would_overlap_each_other_is_left_unchanged(self) -> None:
        subscription, first, second = self._contiguous(second_prepared=False)
        # A third movable cycle 30 minutes after the second: the second grows into it once moved.
        third = BillingCycle.objects.create(
            subscription=subscription, period_start=datetime(2026, 12, 15, 10, 30, tzinfo=UTC),
            period_end=datetime(2027, 1, 15, 10, 30, tzinfo=UTC), status="upcoming",
            collection_status="unbilled", base_charge_cents=2999,
        )
        rows = (
            Subscription.objects.filter(pk=subscription.pk),
            BillingCycle.objects.filter(pk=first.pk),
            BillingCycle.objects.filter(pk=second.pk),
            BillingCycle.objects.filter(pk=third.pk),
        )
        before = [queryset.values().get() for queryset in rows]

        with self.assertLogs("apps.billing.migrations", level="WARNING"):
            self._forward()

        self.assertEqual([queryset.values().get() for queryset in rows], before)

    def test_a_subscription_whose_move_would_overlap_a_prepared_cycle_is_left_unchanged(self) -> None:
        subscription, first, second = self._contiguous(second_prepared=True)
        before = (
            Subscription.objects.filter(pk=subscription.pk).values().get(),
            BillingCycle.objects.filter(pk=first.pk).values().get(),
            BillingCycle.objects.filter(pk=second.pk).values().get(),
        )

        with self.assertLogs("apps.billing.migrations", level="WARNING"):
            self._forward()

        after = (
            Subscription.objects.filter(pk=subscription.pk).values().get(),
            BillingCycle.objects.filter(pk=first.pk).values().get(),
            BillingCycle.objects.filter(pk=second.pk).values().get(),
        )
        self.assertEqual(after, before)

    def test_old_shape_rows_become_canonical_and_a_second_run_changes_nothing(self) -> None:
        utc_evening = datetime(2027, 1, 31, 22, 30, tzinfo=UTC)  # 1 February local
        old_end = datetime(2027, 2, 28, 22, 30, tzinfo=UTC)  # what the UTC arithmetic gave
        active = self._row(
            started_at=utc_evening, current_period_start=utc_evening, current_period_end=old_end,
            next_billing_date=old_end, billing_anchor_day=31,
            next_proforma_at=old_end - timedelta(days=14), next_charge_at=old_end - timedelta(days=7),
        )
        null_anchor = self._row(
            started_at=utc_evening, current_period_start=utc_evening, current_period_end=old_end,
            next_billing_date=old_end, billing_anchor_day=None,
        )
        trial = self._row(
            status="trialing", trial_start=utc_evening, trial_end=utc_evening + timedelta(days=27),
            current_period_start=utc_evening, current_period_end=utc_evening + timedelta(days=27),
            next_billing_date=utc_evening + timedelta(days=27), billing_anchor_day=31,
        )
        pending = self._row(
            status="pending", current_period_start=utc_evening, current_period_end=old_end,
            next_billing_date=old_end, billing_anchor_day=31,
        )
        # Activated at 00:30 on 1 December: UTC anchor 30 put the paid-for boundary on 31 December.
        december = self._row(
            started_at=datetime(2026, 11, 30, 22, 30, tzinfo=UTC), current_period_start=datetime(2026, 11, 30, 22, 30, tzinfo=UTC),
            current_period_end=datetime(2026, 12, 30, 22, 30, tzinfo=UTC), next_billing_date=datetime(2026, 12, 30, 22, 30, tzinfo=UTC),
            billing_anchor_day=30,
        )
        cancelled = self._row(
            status="cancelled", started_at=utc_evening, current_period_start=utc_evening,
            current_period_end=old_end, next_billing_date=old_end, billing_anchor_day=31,
        )
        no_start = self._row(  # no recorded start: its stored anchor 31 is a real clamp at the February boundary
            current_period_start=local(2027, 1, 28), current_period_end=local(2027, 2, 28),
            next_billing_date=local(2027, 2, 28), billing_anchor_day=31,
        )
        # Anchor 31 on the UTC clock from 2027-02-28T22:30Z; the operator calendar ends at 21:30Z.
        legacy_unprepared_end = datetime(2027, 3, 31, 22, 30, tzinfo=UTC)
        self.assertNotEqual(legacy_unprepared_end, next_billing_period_end(old_end, "monthly", anchor_day=1))
        unprepared = BillingCycle.objects.create(
            subscription=active, period_start=old_end, period_end=legacy_unprepared_end, status="upcoming",
            collection_status="unbilled", base_charge_cents=2999, charge_scheduled_at=old_end - timedelta(days=7),
        )
        proforma = ProformaInvoice.objects.create(
            customer=self.customer, currency=self.currency, number="PRO-MIG-1",
            subtotal_cents=2999, total_cents=2999, valid_until=old_end,
        )
        prepared = BillingCycle.objects.create(
            subscription=null_anchor, period_start=old_end, period_end=legacy_unprepared_end, status="upcoming",
            collection_status="scheduled", base_charge_cents=2999, proforma=proforma,
            charge_scheduled_at=old_end - timedelta(days=7),
        )
        accumulating = BillingCycle.objects.create(
            subscription=cancelled, period_start=old_end, period_end=legacy_unprepared_end, status="active",
            collection_status="unbilled", base_charge_cents=2999, charge_scheduled_at=old_end - timedelta(days=7),
        )
        accumulating_before = BillingCycle.objects.filter(pk=accumulating.pk).values().get()
        prepared_before = BillingCycle.objects.filter(pk=prepared.pk).values().get()
        ends_before = dict(Subscription.objects.values_list("pk", "current_period_end"))

        self._forward()
        first = {
            row["pk"]: row
            for row in Subscription.objects.values(
                "pk", "billing_anchor_day", "next_proforma_at", "next_charge_at", "next_billing_date"
            )
        }
        unprepared_after = BillingCycle.objects.filter(pk=unprepared.pk).values().get()
        self._forward()

        self.assertEqual(
            {pk: row["billing_anchor_day"] for pk, row in first.items()},
            {
                active.pk: 1, null_anchor.pk: 1, trial.pk: 28, pending.pk: None, december.pk: 31, cancelled.pk: 1,
                no_start.pk: 31,
            },
        )
        expected_notice, expected_charge = fixed_renewal_schedule(old_end)
        self.assertEqual(
            (first[active.pk]["next_proforma_at"], first[active.pk]["next_charge_at"]),
            (expected_notice, expected_charge),
        )
        self.assertEqual(first[active.pk]["next_billing_date"], expected_notice)
        self.assertEqual(unprepared_after["period_end"], next_billing_period_end(old_end, "monthly", anchor_day=1))
        self.assertEqual(operator_local_date(unprepared_after["period_end"]), date(2027, 4, 1))
        self.assertEqual(unprepared_after["charge_scheduled_at"], expected_charge)
        self.assertEqual(BillingCycle.objects.filter(pk=prepared.pk).values().get(), prepared_before)
        self.assertEqual(BillingCycle.objects.filter(pk=accumulating.pk).values().get(), accumulating_before)
        # The December subscription renews a whole month from the boundary it paid for, not one day.
        december_next = next_billing_period_end(december.current_period_end, "monthly", anchor_day=31)
        self.assertEqual(operator_local_date(december_next), date(2027, 1, 31))
        self.assertEqual(dict(Subscription.objects.values_list("pk", "current_period_end")), ends_before)
        # Idempotent: the second run changed nothing.
        self.assertEqual(
            {row["pk"]: row for row in Subscription.objects.values(
                "pk", "billing_anchor_day", "next_proforma_at", "next_charge_at", "next_billing_date"
            )},
            first,
        )
        self.assertEqual(BillingCycle.objects.filter(pk=unprepared.pk).values().get(), unprepared_after)


class AutumnDiscoveryTests(_SubscriptionInvoicePaymentFixture, TestCase):
    """Discovery looks a day past the lead time, so a calendar deadline 23 hours closer is not missed."""

    def test_a_renewal_due_at_operator_midnight_after_the_autumn_change_is_discovered(self) -> None:
        end = local(2026, 11, 1)  # 2026-10-31T22:30Z, after the change back to EET
        Subscription.objects.filter(pk=self.subscription.pk).update(
            current_period_start=local(2026, 10, 1),
            current_period_end=end,
            next_billing_date=end - timedelta(days=14),
            billing_anchor_day=1,
            # The schedule the elapsed-day code stored: 14 and 7 days of 24 hours.
            next_proforma_at=end - timedelta(days=14),
            next_charge_at=end - timedelta(days=7),
        )
        run_at = datetime(2026, 10, 17, 21, 30, tzinfo=UTC)  # 18 October, 00:30 EEST: the calendar deadline

        result = RecurringBillingOrchestrator.prepare_due_proformas(as_of=run_at)

        self.assertEqual(result["subscriptions_checked"], 1, result)
        self.subscription.refresh_from_db()
        self.assertEqual(self.subscription.next_proforma_at, run_at)
        self.assertEqual(self.subscription.next_charge_at, datetime(2026, 10, 24, 21, 30, tzinfo=UTC))
