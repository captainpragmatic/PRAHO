"""Tests for the wrong-calendar clock lint (#778, ADR-0071)."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

from django.test import SimpleTestCase

_REPO_ROOT = Path(__file__).resolve().parents[4]
_SCRIPTS_DIR = str(_REPO_ROOT / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import lint_fiscal_dates as lint  # noqa: E402

BILLING = Path("services/platform/apps/billing/example.py")
TAX_SERVICE = Path("services/platform/apps/common/tax_service.py")
ELSEWHERE = Path("services/platform/apps/tickets/example.py")
PORTAL = Path("services/portal/apps/ui/example.py")


def _rules(source: str, path: Path = ELSEWHERE) -> list[tuple[int, str]]:
    return [(v.line, v.rule) for v in lint.scan_source(textwrap.dedent(source), path)]


class BannedFormsTests(SimpleTestCase):
    """Every banned form is caught at module level and inside functions, methods and closures."""

    def test_utc_day_and_calendar_attributes_of_timezone_now(self) -> None:
        source = """
            from django.utils import timezone
            a = timezone.now().date()
            b = timezone.now().year
            c = timezone.now().month
            d = timezone.now().day
        """
        self.assertEqual(
            _rules(source),
            [(3, "now-date"), (4, "now-calendar-attr"), (5, "now-calendar-attr"), (6, "now-calendar-attr")],
        )

    def test_forms_are_found_in_functions_methods_and_nested_functions(self) -> None:
        source = """
            from django.utils import timezone

            def plain():
                return timezone.now().date()

            class Service:
                def method(self):
                    return timezone.now().year

                def outer(self):
                    def inner():
                        return timezone.now().day
                    return inner

            handler = lambda: timezone.now().date()
        """
        violations = lint.scan_source(textwrap.dedent(source), ELSEWHERE)
        self.assertEqual(
            [(v.line, v.rule, v.function) for v in violations],
            [
                (5, "now-date", "plain"),
                (9, "now-calendar-attr", "Service.method"),
                (13, "now-calendar-attr", "Service.outer.inner"),
                (16, "now-date", "<lambda>"),
            ],
        )

    def test_aliases_and_from_imports_are_resolved(self) -> None:
        source = """
            import datetime as dt
            from django.utils import timezone as tz
            from django.utils.timezone import now as clock
            import django.utils.timezone

            a = dt.datetime.now()
            b = tz.now().date()
            c = clock().year
            d = django.utils.timezone.now().month

            def later():
                from datetime import datetime as moment
                return moment.utcnow()
        """
        self.assertEqual(
            _rules(source),
            [(7, "naive-datetime-now"), (8, "now-date"), (9, "now-calendar-attr"), (10, "now-calendar-attr"), (14, "banned-clock")],
        )

    def test_naive_now_including_an_explicit_none_zone(self) -> None:
        source = """
            from datetime import datetime
            a = datetime.now()
            b = datetime.now(None)
            c = datetime.now(tz=None)
        """
        self.assertEqual(_rules(source), [(3, "naive-datetime-now"), (4, "naive-datetime-now"), (5, "naive-datetime-now")])

    def test_deprecated_and_naive_clocks(self) -> None:
        source = """
            from datetime import date, datetime
            a = date.today()
            b = datetime.today()
            c = datetime.utcnow()
            d = datetime.utcfromtimestamp(0)
        """
        self.assertEqual(_rules(source, PORTAL), [(3, "banned-clock"), (4, "banned-clock"), (5, "banned-clock"), (6, "banned-clock")])

    def test_fiscal_scope_requires_an_explicit_zone(self) -> None:
        source = """
            from django.utils import timezone
            from django.utils.timezone import localdate, make_aware
            a = timezone.localdate()
            b = timezone.localdate(value)
            c = localdate(value, None)
            d = localdate(value, timezone=None)
            e = timezone.localtime(value)
            f = make_aware(naive)
            g = make_aware(naive, None)
        """
        expected = [
            (4, "fiscal-localdate"),
            (5, "fiscal-localdate"),
            (6, "fiscal-localdate"),
            (7, "fiscal-localdate"),
            (8, "fiscal-localtime"),
            (9, "fiscal-make-aware"),
            (10, "fiscal-make-aware"),
        ]
        self.assertEqual(_rules(source, BILLING), expected)
        self.assertEqual(_rules(source, TAX_SERVICE), expected)


class ClassScopeTests(SimpleTestCase):
    def test_a_class_attribute_does_not_hide_the_module_import_from_a_method(self) -> None:
        source = """
            from django.utils import timezone

            class Report:
                timezone = "Europe/Bucharest"

                def day(self):
                    return timezone.now().date()
        """
        self.assertEqual(_rules(source), [(8, "now-date")])

    def test_a_comprehension_variable_does_not_hide_the_import_outside_it(self) -> None:
        source = """
            from django.utils import timezone

            def report(zones):
                names = [timezone for timezone in zones]
                unique = {timezone for timezone in zones}
                mapped = {timezone: 1 for timezone in zones}
                lazy = list(timezone for timezone in zones)
                return timezone.now().date(), names, unique, mapped, lazy
        """
        self.assertEqual(_rules(source), [(9, "now-date")])

    def test_the_first_iterable_of_a_comprehension_is_read_in_the_enclosing_scope(self) -> None:
        source = """
            from django.utils import timezone

            a = [timezone for timezone in [timezone.now().date()]]
            b = {timezone for timezone in [timezone.now().date()]}
            c = {timezone: 1 for timezone in [timezone.now().date()]}
            d = list(timezone for timezone in [timezone.now().date()])
        """
        self.assertEqual(_rules(source), [(4, "now-date"), (5, "now-date"), (6, "now-date"), (7, "now-date")])

    def test_a_comprehension_variable_is_local_inside_it(self) -> None:
        source = """
            from django.utils import timezone

            stamps = [timezone.now().date() for timezone in clocks]
        """
        self.assertEqual(_rules(source), [])

    def test_a_name_read_inside_an_assignment_target_is_not_rebound(self) -> None:
        source = """
            from django.utils import timezone

            def tally(result, rows):
                result[timezone.now().date()] = 1
                rows[0][timezone.now().year] = 2
        """
        self.assertEqual(_rules(source), [(5, "now-date"), (6, "now-calendar-attr")])

    def test_an_assignment_value_is_read_before_its_own_target_binds(self) -> None:
        """`date = date.today()` reads the imported date: Python evaluates the value first."""
        source = """
            from datetime import date

            class Report:
                date = date.today()

            def build():
                date = date.today()
                return date

            def annotated():
                date: object = date.today()
                return date

            def augmented():
                date += date.today()
                return date

            date = date.today()
        """
        self.assertEqual(
            _rules(source),
            [(5, "banned-clock"), (8, "banned-clock"), (12, "banned-clock"), (16, "banned-clock"), (19, "banned-clock")],
        )

    def test_an_earlier_local_binding_stays_visible_to_an_assignment_value(self) -> None:
        """A parameter, an earlier assignment, a loop or `with` target is what the value reads."""
        source = """
            from datetime import date

            def parameter(date):
                date = date.today()
                return date

            def earlier_local(clock):
                date = clock
                date = date.today()
                return date

            def augmented_local(clock):
                date = clock
                date += date.today()
                return date

            def loop_target(days):
                for date in days:
                    date = date.today()

            def with_target(context):
                with context() as date:
                    date = date.today()
        """
        self.assertEqual(_rules(source), [])

    def test_a_class_body_sees_its_own_names(self) -> None:
        source = """
            from django.utils import timezone

            class Report:
                timezone = make_clock()
                stamp = timezone.now().date()
        """
        self.assertEqual(_rules(source), [])


class AllowedFormsTests(SimpleTestCase):
    def test_zoned_calls_are_not_flagged(self) -> None:
        source = """
            from datetime import UTC, datetime
            from django.utils import timezone
            from apps.common.utils import operator_today
            zone = timezone.get_default_timezone()
            a = datetime.now(UTC)
            b = datetime.now(tz=UTC)
            c = timezone.localdate(value, zone)
            d = timezone.localdate(timezone=zone)
            e = timezone.make_aware(naive, zone)
            f = timezone.localtime(value, timezone=zone)
            g = operator_today().year
            h = timezone.now()
        """
        self.assertEqual(_rules(source, BILLING), [])

    def test_unqualified_localdate_is_allowed_outside_the_fiscal_scope(self) -> None:
        source = """
            from django.utils import timezone
            a = timezone.localdate()
            b = timezone.localtime(value)
        """
        self.assertEqual(_rules(source, ELSEWHERE), [])

    def test_shadowed_and_unrelated_names_are_not_flagged(self) -> None:
        source = """
            from django.utils import timezone
            from datetime import date

            def now():
                return thing

            a = now().year

            def takes_param(timezone):
                return timezone.now().date()

            def rebinds():
                timezone = make_clock()
                return timezone.now().year

            class Holder:
                pass

            b = record.date.today()
            c = date.fromisoformat("2027-01-01")
        """
        self.assertEqual(_rules(source, BILLING), [])


class AllowlistTests(SimpleTestCase):
    SOURCE = """
        import datetime as dt

        class LibraryAcmeClient:
            def complete(self):
                return dt.datetime.now()
    """
    ENTRY = (
        "services/platform/apps/provisioning/acme_client.py::LibraryAcmeClient.complete::naive-datetime-now::1"
        "  # acme compares naive local deadlines\n"
    )
    PATH = Path("services/platform/apps/provisioning/acme_client.py")

    def _errors(self, source: str, allowlist: str) -> list[str]:
        violations = lint.scan_source(textwrap.dedent(source), self.PATH)
        return lint.apply_allowlist(violations, lint.parse_allowlist(allowlist))

    def test_the_exact_excused_call_passes(self) -> None:
        self.assertEqual(self._errors(self.SOURCE, self.ENTRY), [])

    def test_a_second_unsafe_call_in_the_excused_function_fails(self) -> None:
        source = """
            import datetime as dt

            class LibraryAcmeClient:
                def complete(self):
                    started = dt.datetime.now()
                    return dt.datetime.now() - started
        """
        errors = self._errors(source, self.ENTRY)
        self.assertEqual(len(errors), 1)
        self.assertIn("excuses 1 call(s) but 2 were found", errors[0])

    def test_an_entry_that_matches_nothing_fails_as_stale(self) -> None:
        errors = self._errors("import datetime\n", self.ENTRY)
        self.assertEqual(len(errors), 1)
        self.assertIn("stale allowlist entry", errors[0])

    def test_an_entry_needs_a_count_and_a_reason(self) -> None:
        with self.assertRaises(ValueError):
            lint.parse_allowlist("a.py::f::naive-datetime-now  # reason\n")
        with self.assertRaises(ValueError):
            lint.parse_allowlist("a.py::f::naive-datetime-now::1\n")


class RepositoryTreeTests(SimpleTestCase):
    def test_the_repository_has_no_unexcused_wrong_calendar_clock_reads(self) -> None:
        entries = lint.parse_allowlist(lint.DEFAULT_ALLOWLIST.read_text(encoding="utf-8"))
        errors = lint.apply_allowlist(lint.scan_tree(_REPO_ROOT), entries)
        self.assertEqual(errors, [], "\n".join(errors))
