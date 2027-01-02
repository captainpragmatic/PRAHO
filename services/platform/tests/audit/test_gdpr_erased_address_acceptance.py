"""#934 acceptance, on real paths only: an erased person's address stops receiving mail.

A company's contact is an employee's address, and the company's invoices carry it as the buyer email. The
employee is erased through the deletion service. An older invoice then goes overdue: nothing is stored for the
address and one `notice_held` names the invoice. Staff find the company under "no contact email", set a new
contact through the edit form, and the next notice reaches it. The invoice keeps its buyer email as issued.
"""

from __future__ import annotations

from datetime import timedelta
from io import StringIO
from typing import Any
from unittest.mock import patch

from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.audit.services import GDPRDeletionService
from apps.billing.invoice_models import Invoice
from apps.customers.forms import CustomerEditForm
from apps.customers.models import Customer
from apps.notifications.models import EmailLog, EmailSuppression
from apps.users.models import CustomerMembership, User
from tests.factories.billing_factories import create_currency, create_invoice

EMPLOYEE = "ana.employee@walk-client.example"
NEW_CONTACT = "accounts@walk-client.example"


class ErasedAddressAcceptanceTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.addCleanup(cache.clear)
        call_command("setup_email_templates", stdout=StringIO())
        enqueue = patch("django_q.tasks.async_task", return_value="task-1")
        enqueue.start()
        self.addCleanup(enqueue.stop)
        self.staff = User.objects.create_user(
            email="staff@praho.example", password="staff-pass-123", is_staff=True, staff_role="admin"
        )
        self.employee = User.objects.create_user(email=EMPLOYEE, password="x-pass-123")
        self.company = Customer.objects.create(
            name="Walk Client SRL", customer_type="company", company_name="Walk Client SRL", primary_email=EMPLOYEE
        )
        CustomerMembership.objects.create(customer=self.company, user=self.staff, role="owner")
        CustomerMembership.objects.create(customer=self.company, user=self.employee, role="billing")
        currency = create_currency()
        self.older = create_invoice(self.company, currency, number="INV-WALK-1")
        self.later = create_invoice(self.company, currency, number="INV-WALK-2")
        Invoice.objects.filter(pk__in=[self.older.pk, self.later.pk]).update(
            bill_to_email=EMPLOYEE, due_at=timezone.now() - timedelta(days=3)
        )

    def go_overdue(self, invoice: Invoice) -> None:
        document = Invoice.objects.get(pk=invoice.pk)
        document.mark_overdue()
        document.save()

    def held(self, invoice: Invoice) -> int:
        return AuditEvent.objects.filter(
            action="notice_held", object_id=str(invoice.pk), metadata__template_key="invoice_overdue"
        ).count()

    def edit_data(self, **changes: Any) -> dict[str, Any]:
        initial = CustomerEditForm(Customer.objects.get(pk=self.company.pk)).initial
        data = {key: value for key, value in initial.items() if value is not None and value is not False}
        data.update(
            {
                "payment_terms": 30,
                "credit_limit": 0,
                "preferred_currency": "RON",
                "address_line1": "Str. Plimbarii 1",
                "city": "Cluj-Napoca",
                "county": "Cluj",
                "postal_code": "400001",
                "country": "Romania",
            },
            **changes,
        )
        return data

    def test_the_walk(self) -> None:
        # Before: the company's notices went to the employee's address.
        self.assertTrue(EmailLog.objects.filter(to_addr=EMPLOYEE).exists())

        request = GDPRDeletionService.create_deletion_request(user=self.employee, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(request).is_ok())

        company = Customer.objects.get(pk=self.company.pk)
        self.assertTrue(EmailSuppression.erased_among([EMPLOYEE]))
        self.assertEqual(company.primary_email, "")
        self.assertIsNone(company.anonymized_at, "the company is not the person: it stays, without the contact")
        self.assertFalse(EmailLog.objects.filter(to_addr=EMPLOYEE).exists(), "queued notices were scrubbed")

        # An older invoice goes overdue: nothing is stored for the address, one hold names the invoice.
        self.go_overdue(self.older)
        self.assertFalse(EmailLog.objects.filter(to_addr=EMPLOYEE).exists())
        self.assertFalse(EmailLog.objects.filter(template_key="invoice_overdue").exists())
        self.assertEqual(self.held(self.older), 1)
        self.assertEqual(Invoice.objects.get(pk=self.older.pk).bill_to_email, EMPLOYEE, "issued documents stay")

        # Staff find the company and set a new contact.
        self.client.force_login(self.staff)
        listed = self.client.get(reverse("customers:list"), {"contact": "missing"})
        self.assertIn(self.company.pk, {customer.pk for customer in listed.context["customers"]})
        saved = self.client.post(
            reverse("customers:edit", kwargs={"customer_id": self.company.pk}),
            self.edit_data(primary_email=NEW_CONTACT),
        )
        self.assertEqual(saved.status_code, 302)
        self.assertEqual(Customer.objects.get(pk=self.company.pk).primary_email, NEW_CONTACT)

        # The next notice reaches the new contact, and never the erased address.
        self.go_overdue(self.later)
        (notice,) = EmailLog.objects.filter(template_key="invoice_overdue")
        self.assertEqual(notice.to_addr, NEW_CONTACT)
        self.assertEqual(self.held(self.later), 0)
        self.assertFalse(EmailLog.objects.filter(to_addr=EMPLOYEE).exists())
