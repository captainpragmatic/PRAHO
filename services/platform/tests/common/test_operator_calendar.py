"""The operator's calendar day is TIME_ZONE's, whatever zone a request has activated (#778).

Fiscal code must never follow Django's *current* timezone: a staff member in New York issuing an
invoice at 00:30 Bucharest on 1 January would otherwise date it 31 December.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from django.test import SimpleTestCase
from django.utils import timezone
from freezegun import freeze_time

from apps.common.utils import operator_start_of_day, operator_today

# 1 January 2027, 00:30 in Bucharest (EET, UTC+2); still 31 December in UTC and New York.
NEW_YEAR_0030 = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)


class OperatorTodayTests(SimpleTestCase):
    @freeze_time(NEW_YEAR_0030)
    def test_today_is_the_operator_day_under_an_activated_foreign_zone(self) -> None:
        with timezone.override("America/New_York"):
            self.assertEqual(operator_today(), date(2027, 1, 1))

    def test_start_of_day_is_operator_midnight_as_an_instant(self) -> None:
        with timezone.override("America/New_York"):
            start = operator_start_of_day(date(2027, 1, 1))

        self.assertEqual(start, datetime(2026, 12, 31, 22, 0, tzinfo=UTC))

    def test_start_of_day_follows_summer_time(self) -> None:
        # Bucharest is UTC+3 in July.
        self.assertEqual(operator_start_of_day(date(2026, 7, 1)), datetime(2026, 6, 30, 21, 0, tzinfo=UTC))
