"""Fiscal code keeps the operator's calendar while a foreign zone is activated (#778, ADR-0071).

Nothing in PRAHO activates a viewer's timezone today, so unqualified `localdate()`/`localtime()`/
`make_aware()` happen to give the Bucharest day. These tests activate New York the way a future
viewer-zone feature would and pin the fiscal results to Bucharest: an invoice issued at 00:30 on
1 January in Bucharest is 17:30 on 31 December in New York.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from freezegun import freeze_time

from apps.billing.currency_policy import currency_switch_blockers
from apps.billing.efactura.settings import ro_local_date
from apps.billing.invoice_models import Invoice
from apps.billing.models import Currency, FXRate
from apps.billing.tax_models import TaxRule
from apps.billing.views import _process_valid_until_date
from apps.common.tax_service import TaxService
from tests.billing._revenue_report_helpers import RevenueRecognitionTestCase
from tests.factories.billing_factories import CustomerFactory

NEW_YORK = "America/New_York"
# 1 January 2027, 00:30 in Bucharest (EET, UTC+2). 31 December in UTC and in New York.
NEW_YEAR_0030 = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)
NEW_YEAR = date(2027, 1, 1)


class _NewYearRatesMixin:
    """VAT moves from 21% to 25% on 1 January 2027 (a fictitious change; only the boundary matters)."""

    def _seed_rates(self) -> None:
        TaxRule.objects.filter(country_code="RO", tax_type="vat").delete()
        TaxRule.objects.create(
            country_code="RO", tax_type="vat", rate=Decimal("0.2100"),
            valid_from=date(2017, 1, 1), valid_to=date(2026, 12, 31), is_eu_member=True,
        )
        TaxRule.objects.create(
            country_code="RO", tax_type="vat", rate=Decimal("0.2500"), valid_from=NEW_YEAR, is_eu_member=True,
        )
        TaxService.invalidate_cache("RO")


@override_settings(CACHES=settings.LOCMEM_TEST_CACHE)
class FiscalDateRoutingTests(_NewYearRatesMixin, TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        self._seed_rates()
        self.ron = Currency.objects.get_or_create(code="RON", defaults={"symbol": "L", "decimals": 2})[0]
        self.customer = CustomerFactory()

    def _draft_invoice(self, number: str = "ZONE-1") -> Invoice:
        return Invoice.objects.create(
            customer=self.customer,
            currency=self.ron,
            number=number,
            status="draft",
            subtotal_cents=10000,
            tax_cents=2500,
            total_cents=12500,
            bill_to_name="Test Company SRL",
            bill_to_country="RO",
        )

    @freeze_time(NEW_YEAR_0030)
    def test_tax_rules_are_chosen_for_the_operator_day(self) -> None:
        with timezone.override(NEW_YORK):
            self.assertEqual(TaxRule.get_active_rate("RO", "vat"), Decimal("0.2500"))
            self.assertTrue(TaxRule.objects.get(valid_from=NEW_YEAR).is_active())
            self.assertEqual(TaxService.get_vat_rate("RO"), Decimal("25"))

    @freeze_time(NEW_YEAR_0030)
    def test_issuing_dates_the_tax_point_on_the_operator_day(self) -> None:
        invoice = self._draft_invoice()
        with timezone.override(NEW_YORK):
            invoice.issue()
            invoice.save()

        invoice.refresh_from_db()
        self.assertEqual(invoice.tax_point_date, NEW_YEAR)

    @freeze_time(NEW_YEAR_0030)
    def test_a_default_fx_freeze_dates_the_tax_point_on_the_operator_day(self) -> None:
        invoice = self._draft_invoice()
        with timezone.override(NEW_YORK):
            invoice.freeze_fx_snapshot()

        self.assertEqual(invoice.tax_point_date, NEW_YEAR)

    @freeze_time(NEW_YEAR_0030)
    def test_a_naive_due_date_is_the_operator_wall_clock(self) -> None:
        """Fixtures may hold a naive due date; it means midnight in Bucharest, already past at 00:30."""
        draft = self._draft_invoice()
        Invoice.objects.filter(pk=draft.pk).update(status="issued")
        invoice = Invoice.objects.get(pk=draft.pk)
        invoice.due_at = datetime(2027, 1, 1, 0, 0)  # naive
        with timezone.override(NEW_YORK):
            self.assertTrue(invoice.is_overdue())

    @freeze_time(NEW_YEAR_0030)
    def test_stored_fiscal_values_survive_a_later_rate_change_and_resave(self) -> None:
        invoice = self._draft_invoice()
        with timezone.override(NEW_YORK):
            invoice.issue()
            invoice.save()
            TaxRule.objects.filter(valid_from=NEW_YEAR).update(rate=Decimal("0.1900"))
            TaxService.invalidate_cache("RO")
            invoice.refresh_from_db()
            invoice.save()

        invoice.refresh_from_db()
        self.assertEqual(invoice.tax_point_date, NEW_YEAR)
        self.assertEqual(invoice.tax_cents, 2500)
        self.assertEqual(ro_local_date(invoice.issued_at), NEW_YEAR)

    @freeze_time(datetime(2027, 1, 1, 21, 30, tzinfo=UTC))  # 23:30 in Bucharest
    def test_a_cached_rate_expires_at_operator_midnight(self) -> None:
        with timezone.override(NEW_YORK):
            self.assertEqual(TaxService._cache_timeout(date(2027, 1, 1)), 30 * 60)

    @freeze_time(datetime(2026, 10, 24, 21, 30, tzinfo=UTC))  # 00:30 on 25 October, the 25-hour day
    def test_the_cache_deadline_spans_the_whole_operator_dst_day(self) -> None:
        with patch.object(TaxService, "CACHE_TIMEOUT", 10**6), timezone.override(NEW_YORK):
            # 23.5 wall-clock hours to 26 October 00:00 EET, plus the repeated hour.
            self.assertEqual(TaxService._cache_timeout(date(2026, 10, 25)), 88_200)

    def test_a_requested_proforma_validity_date_ends_at_operator_midnight(self) -> None:
        with timezone.override(NEW_YORK):
            valid_until, errors = _process_valid_until_date({"valid_until": "2027-01-15"})

        self.assertEqual(errors, [])
        self.assertEqual(valid_until, datetime(2027, 1, 14, 22, 0, tzinfo=UTC))

    @freeze_time(NEW_YEAR_0030)
    def test_a_foreign_currency_is_admitted_on_the_operator_day(self) -> None:
        eur = Currency.objects.get_or_create(code="EUR", defaults={"symbol": "€", "decimals": 2})[0]
        FXRate.objects.create(
            base_code=eur,
            quote_code=self.ron,
            rate=Decimal("5.01000000"),
            as_of=NEW_YEAR,
            source=FXRate.Source.BNR,
            source_reference="https://www.bnr.ro/nbrfxrates.xml",
            fetched_at=NEW_YEAR_0030,
        )
        with timezone.override(NEW_YORK):
            self.assertEqual(currency_switch_blockers("EUR"), [])


class VatReportDefaultPeriodTests(RevenueRecognitionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.staff = get_user_model().objects.get(is_superuser=True)

    def _get(self, params: dict[str, str] | None = None) -> HttpResponse:
        # Log in at the frozen instant, so the session is not already past its expiry.
        self.client.force_login(self.staff)
        with timezone.override(NEW_YORK):
            return self.client.get(reverse("billing:vat_report"), params or {})

    @freeze_time(NEW_YEAR_0030)
    def test_the_default_period_is_the_operator_month_to_date(self) -> None:
        response = self._get()

        self.assertEqual(response.status_code, 200)
        self.assertEqual((response.context["start_date"], response.context["end_date"]), (NEW_YEAR, NEW_YEAR))

    @freeze_time(NEW_YEAR_0030)
    def test_explicit_december_bounds_keep_the_last_evening_and_drop_new_year(self) -> None:
        december_evening = self._issued("DEC-2359", datetime(2026, 12, 31, 21, 59, tzinfo=UTC))  # 23:59 local
        new_year = self._issued("JAN-0030", NEW_YEAR_0030)
        response = self._get({"start_date": "2026-12-01", "end_date": "2026-12-31"})
        self.assertEqual(response.status_code, 200)

        numbers = {document.number for document in response.context["documents"]}
        self.assertIn(december_evening.number, numbers)
        self.assertNotIn(new_year.number, numbers)

    def _issued(self, number: str, issued_at: datetime) -> Invoice:
        invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number=number,
            status="draft",
            subtotal_cents=10000,
            tax_cents=2100,
            total_cents=12100,
            bill_to_name="Test Company SRL",
            bill_to_country="RO",
        )
        Invoice.objects.filter(pk=invoice.pk).update(status="issued", issued_at=issued_at, created_at=issued_at)
        return Invoice.objects.get(pk=invoice.pk)
