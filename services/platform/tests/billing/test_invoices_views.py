# ===============================================================================
# INVOICE VIEWS TESTS - Feature-based organization
# ===============================================================================

from decimal import Decimal
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.messages.middleware import MessageMiddleware
from django.contrib.sessions.middleware import SessionMiddleware
from django.core import mail
from django.http import Http404, HttpResponse
from django.test import RequestFactory, TestCase
from django.urls import reverse
from django.utils import timezone

from apps.billing.models import (
    Currency,
    Invoice,
    InvoiceLine,
    Payment,
)
from apps.billing.views import (
    _validate_financial_document_access_with_redirect as _validate_financial_document_access,
)
from apps.billing.views import (
    invoice_detail,
    proforma_to_invoice,
)
from apps.customers.models import Customer
from apps.users.models import CustomerMembership, User

UserModel = get_user_model()


class InvoiceDetailViewTestCase(TestCase):
    """Test invoice_detail view"""

    def setUp(self):
        """Setup test data"""
        self.factory = RequestFactory()
        self.currency, _ = Currency.objects.get_or_create(code='RON', defaults={'symbol': 'lei', 'decimals': 2})

        self.customer = Customer.objects.create(
            customer_type='company',
            company_name='Detail Test Company SRL',
            status='active'
        )

        self.user = User.objects.create_user(
            email='detail@test.ro',
            password='testpass'
        )
        CustomerMembership.objects.create(
            user=self.user,
            customer=self.customer,
            role='admin'
        )

        self.invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-DETAIL-001',
            total_cents=12000,
            status='issued'
        )

        # Add invoice line
        InvoiceLine.objects.create(
            invoice=self.invoice,
            kind='service',
            description='Test Service',
            quantity=1,
            unit_price_cents=10000,
            tax_rate=Decimal('0.19')
        )

        # Add payment
        Payment.objects.create(
            customer=self.customer,
            invoice=self.invoice,
            amount_cents=5000,
            currency=self.currency,
            status='succeeded'
        )

    def add_middleware_to_request(self, request):
        """Add required middleware to request"""
        from django.contrib.messages.middleware import MessageMiddleware
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.http import HttpResponse

        middleware = SessionMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        request.session.save()

        middleware = MessageMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        return request

    def test_invoice_detail_success(self):
        """Test successful invoice detail view"""
        request = self.factory.get(f'/app/billing/invoices/{self.invoice.pk}/')
        request.user = self.user
        request = self.add_middleware_to_request(request)

        response = invoice_detail(request, self.invoice.pk)

        self.assertEqual(response.status_code, 200)
        # Should contain invoice information
        self.assertContains(response, 'INV-DETAIL-001')
        self.assertContains(response, 'Test Service')

    def test_invoice_detail_renders_persisted_line_total_on_desktop_and_mobile(self):
        request = self.factory.get(f'/app/billing/invoices/{self.invoice.pk}/')
        request.user = self.user
        request = self.add_middleware_to_request(request)

        response = invoice_detail(request, self.invoice.pk)

        self.assertContains(response, '119,00 RON', count=2)

    def test_invoice_detail_refund_button_gated_on_financial_capability(self):
        """Refund UI in invoice_detail.html gates on user.can_manage_financial_data.

        Two regressions are pinned here at once.

        The original one: the template gated on an undefined `is_staff` context variable,
        so the staff "Refund Invoice" button rendered for NOBODY (fail-closed) while the
        customer "Request Refund" branch rendered for everyone. The billing-agent case below
        still proves the staff button renders at all.

        The second (#104 [M11]): the gate was then `is_staff_user`, which admits a support
        agent — who the refund endpoint now refuses. Offering a control that always 403s is
        its own defect, so support must see neither the operator control nor the customer one.
        """
        paid_invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-PAID-REFUND-001',
            total_cents=12000,
            status='paid',
        )

        def _render_for(user):
            request = self.factory.get(f'/app/billing/invoices/{paid_invoice.pk}/')
            request.user = user
            request = self.add_middleware_to_request(request)
            return invoice_detail(request, paid_invoice.pk)

        # Billing agent: has financial capability, sees the operator control.
        billing_user = User.objects.create_user(email='billing-refund@test.ro', password='testpass')
        billing_user.is_staff = False
        billing_user.staff_role = 'billing'
        billing_user.save()
        billing_response = _render_for(billing_user)
        self.assertEqual(billing_response.status_code, 200)
        self.assertContains(billing_response, 'Refund Invoice')
        self.assertNotContains(billing_response, 'Request Refund')

        # Support agent: staff, but without financial capability — neither control.
        support_user = User.objects.create_user(email='support-refund@test.ro', password='testpass')
        support_user.is_staff = False
        support_user.staff_role = 'support'
        support_user.save()
        support_response = _render_for(support_user)
        self.assertEqual(support_response.status_code, 200)
        self.assertNotContains(support_response, 'Refund Invoice')
        self.assertNotContains(support_response, 'Request Refund')

        # Customer (membership only) sees the request-refund variant, never the staff button
        customer_response = _render_for(self.user)
        self.assertEqual(customer_response.status_code, 200)
        self.assertContains(customer_response, 'Request Refund')
        self.assertNotContains(customer_response, 'Refund Invoice')

    def test_invoice_detail_unauthorized_user(self):
        """Test invoice detail with unauthorized user"""
        unauthorized_user = User.objects.create_user(
            email='unauth@test.ro',
            password='testpass'
        )

        request = self.factory.get(f'/app/billing/invoices/{self.invoice.pk}/')
        request.user = unauthorized_user
        request = self.add_middleware_to_request(request)

        response = invoice_detail(request, self.invoice.pk)

        self.assertEqual(response.status_code, 302)

    def test_invoice_detail_not_found(self):
        """Test invoice detail with non-existent invoice"""
        request = self.factory.get('/app/billing/invoices/99999/')
        request.user = self.user
        request = self.add_middleware_to_request(request)

        with self.assertRaises(Http404):
            invoice_detail(request, 99999)


class ProformaToInvoiceViewTestCase(TestCase):
    """Test proforma_to_invoice view"""

    def setUp(self):
        """Setup test data"""
        from apps.billing.models import ProformaInvoice, ProformaLine

        self.factory = RequestFactory()
        self.currency, _ = Currency.objects.get_or_create(code='RON', defaults={'symbol': 'lei', 'decimals': 2})

        self.customer = Customer.objects.create(
            customer_type='company',
            company_name='Proforma Convert Test SRL',
            status='active'
        )

        self.user = User.objects.create_user(
            email='proforma_convert@test.ro',
            password='testpass'
        )
        # Give user billing staff privileges
        self.user.staff_role = 'billing'
        self.user.save()
        CustomerMembership.objects.create(
            user=self.user,
            customer=self.customer,
            role='admin'
        )

        self.proforma = ProformaInvoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='PRO-CONVERT-001',
            total_cents=15000,
            status='sent',
            valid_until=timezone.now() + timezone.timedelta(days=30)  # Future date
        )

        # Add proforma line
        ProformaLine.objects.create(
            proforma=self.proforma,
            kind='service',
            description='Convertible Service',
            quantity=1,
            unit_price_cents=12605,  # 105.88 lei including 19% VAT
            tax_rate=Decimal('0.19'),
            line_total_cents=12605  # Same as unit price for quantity 1
        )

    def add_middleware_to_request(self, request):
        """Add required middleware to request"""
        middleware = SessionMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        request.session.save()

        middleware = MessageMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        return request

    def test_proforma_to_invoice_conversion_success(self):
        """Manual conversion is removed in Phase B — view always redirects with error message."""
        request = self.factory.post(f'/app/billing/proformas/{self.proforma.pk}/convert-to-invoice/')
        request.user = self.user
        request = self.add_middleware_to_request(request)

        response = proforma_to_invoice(request, self.proforma.pk)

        # Always redirects to proforma_detail — no invoice is created
        self.assertEqual(response.status_code, 302)

        # No invoice should be created; conversion only happens via ProformaPaymentService
        self.assertEqual(Invoice.objects.filter(customer=self.customer).count(), 0)

    def test_proforma_to_invoice_unauthorized_user(self):
        """Test proforma to invoice conversion with unauthorized user (no billing staff role)."""
        unauthorized_user = User.objects.create_user(
            email='unauth_convert@test.ro',
            password='testpass'
        )

        request = self.factory.post(f'/app/billing/proformas/{self.proforma.pk}/convert-to-invoice/')
        request.user = unauthorized_user
        request = self.add_middleware_to_request(request)

        response = proforma_to_invoice(request, self.proforma.pk)

        # Should redirect (unauthorized — billing_staff_required redirects non-staff)
        self.assertEqual(response.status_code, 302)

        # Should not create invoice
        self.assertEqual(Invoice.objects.count(), 0)

    def test_proforma_to_invoice_not_found(self):
        """Non-existent proforma returns 404 via get_object_or_404."""
        request = self.factory.post('/app/billing/proformas/99999/convert-to-invoice/')
        request.user = self.user
        request = self.add_middleware_to_request(request)

        with self.assertRaises(Http404):
            proforma_to_invoice(request, 99999)


class InvoiceEditViewsTestCase(TestCase):
    """Test invoice edit functionality"""

    def setUp(self):
        """Setup test data"""
        self.factory = RequestFactory()
        self.currency, _ = Currency.objects.get_or_create(code='RON', defaults={'symbol': 'lei', 'decimals': 2})

        self.customer = Customer.objects.create(
            customer_type='company',
            company_name='Invoice Edit Test SRL',
            status='active'
        )

        self.user = User.objects.create_user(
            email='invoice_edit@test.ro',
            password='testpass'
        )
        CustomerMembership.objects.create(
            user=self.user,
            customer=self.customer,
            role='admin'
        )

    def add_middleware_to_request(self, request):
        """Add required middleware to request"""
        middleware = SessionMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        request.session.save()

        middleware = MessageMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        return request

    def test_invoice_edit_access_authorized(self):
        """Test that authorized users can access invoice edit"""
        invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-EDIT-001',
            total_cents=10000,
            status='draft'
        )

        # Test access validation function
        request = self.factory.get('/billing/invoices/')
        request.user = self.user
        self.add_middleware_to_request(request)

        result = _validate_financial_document_access(request, invoice)
        self.assertIsNone(result)  # None means access is allowed

    def test_invoice_edit_access_unauthorized(self):
        """Test that unauthorized users cannot access invoice edit"""
        other_customer = Customer.objects.create(
            customer_type='company',
            company_name='Other Company SRL',
            status='active'
        )

        invoice = Invoice.objects.create(
            customer=other_customer,
            currency=self.currency,
            number='INV-OTHER-001',
            total_cents=10000,
            status='draft'
        )

        # Test access validation function
        request = self.factory.get('/billing/invoices/')
        request.user = self.user
        self.add_middleware_to_request(request)

        result = _validate_financial_document_access(request, invoice)
        self.assertIsNotNone(result)  # Should return an HttpResponse indicating access denied


class InvoiceSendViewsTestCase(TestCase):
    """Test invoice sending functionality"""

    def setUp(self):
        """Setup test data"""
        self.factory = RequestFactory()
        self.currency, _ = Currency.objects.get_or_create(code='RON', defaults={'symbol': 'lei', 'decimals': 2})

        self.customer = Customer.objects.create(
            customer_type='company',
            company_name='Invoice Send Test SRL',
            primary_email='send@test.ro',
            status='active'
        )

        self.user = User.objects.create_user(
            email='invoice_send@test.ro',
            password='testpass'
        )
        CustomerMembership.objects.create(
            user=self.user,
            customer=self.customer,
            role='admin'
        )

        self.invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-SEND-001',
            total_cents=10000,
            status='issued'
        )

    def add_middleware_to_request(self, request):
        """Add required middleware to request"""
        middleware = SessionMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        request.session.save()

        middleware = MessageMiddleware(lambda req: HttpResponse())
        middleware.process_request(request)
        return request

    def test_invoice_send_validation(self):
        """Test invoice send validation"""
        # Test that invoice must be in correct status
        draft_invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-DRAFT-001',
            total_cents=10000,
            status='draft'
        )

        # Draft invoices should not be sendable
        self.assertEqual(draft_invoice.status, 'draft')
        # Add actual validation tests when implementing the send functionality


class InvoiceSendHeldTestCase(TestCase):
    """With no customer contact, staff "send invoice" sends nothing, stamps nothing and says it was held (#934)."""

    def setUp(self):
        self.currency, _ = Currency.objects.get_or_create(code='RON', defaults={'symbol': 'lei', 'decimals': 2})
        self.customer = Customer.objects.create(
            customer_type='company', company_name='Send Held SRL', status='active', primary_email=''
        )
        self.user = User.objects.create_user(email='send_held@test.ro', password='testpass')
        self.user.staff_role = 'billing'
        self.user.save()
        CustomerMembership.objects.create(user=self.user, customer=self.customer, role='admin')
        self.invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-SEND-HELD-001',
            subtotal_cents=10000,
            total_cents=10000,
            status='issued',
            bill_to_email='frozen@test.ro',
        )
        self.client.force_login(self.user)

    def test_a_contact_that_goes_after_the_check_is_held_and_nothing_is_stamped(self):
        from apps.customers import recipients  # noqa: PLC0415

        Customer.objects.filter(pk=self.customer.pk).update(primary_email='send-held@test.ro')
        asked = recipients.notice_recipient
        calls = []

        def contact_goes_after_the_first_answer(*args, **kwargs):
            if calls:
                Customer.objects.filter(pk=self.customer.pk).update(primary_email='')
            calls.append(args)
            return asked(*args, **kwargs)

        with patch.object(recipients, 'notice_recipient', side_effect=contact_goes_after_the_first_answer):
            response = self.client.post(reverse('billing:invoice_send', kwargs={'pk': self.invoice.pk}))

        self.assertEqual(response.status_code, 409)
        self.invoice.refresh_from_db()
        self.assertIsNone(self.invoice.sent_at)
        self.assertEqual(mail.outbox, [])

    def test_a_failed_direct_send_beside_a_queued_notice_is_not_reported_as_held(self):
        from apps.notifications.services import EmailResult, EmailService  # noqa: PLC0415

        Customer.objects.filter(pk=self.customer.pk).update(primary_email='send-held@test.ro')

        def queued_then_the_contact_goes(invoice):
            Customer.objects.filter(pk=self.customer.pk).update(primary_email='')
            return EmailResult(success=True)

        with (
            patch('apps.billing.invoice_service.generate_invoice_pdf', side_effect=RuntimeError('provider down')),
            patch.object(EmailService, 'send_invoice_created', side_effect=queued_then_the_contact_goes),
        ):
            response = self.client.post(reverse('billing:invoice_send', kwargs={'pk': self.invoice.pk}))

        # The notice was queued: the outcome is what the sends did, not what the contact is afterwards.
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json().get('warning'), 'Email delivery uncertain')
        self.invoice.refresh_from_db()
        self.assertIsNotNone(self.invoice.sent_at)

    def test_both_sends_held_is_held_even_if_the_contact_is_back_by_then(self):
        from apps.notifications.services import EmailService  # noqa: PLC0415

        Customer.objects.filter(pk=self.customer.pk).update(primary_email='send-held@test.ro')
        notify = EmailService.send_invoice_created

        def direct_send_finds_no_contact(invoice):
            Customer.objects.filter(pk=self.customer.pk).update(primary_email='')
            return False

        def held_then_the_contact_is_back(invoice):
            result = notify(invoice)
            Customer.objects.filter(pk=self.customer.pk).update(primary_email='send-held@test.ro')
            return result

        with (
            patch('apps.billing.invoice_service.send_invoice_email', side_effect=direct_send_finds_no_contact),
            patch.object(EmailService, 'send_invoice_created', side_effect=held_then_the_contact_is_back),
        ):
            response = self.client.post(reverse('billing:invoice_send', kwargs={'pk': self.invoice.pk}))

        self.assertEqual(response.status_code, 409)
        self.invoice.refresh_from_db()
        self.assertIsNone(self.invoice.sent_at)
        self.assertEqual(mail.outbox, [])

    def test_no_contact_is_held_and_nothing_is_stamped(self):
        from apps.audit.models import AuditEvent  # noqa: PLC0415
        from apps.notifications.models import EmailLog  # noqa: PLC0415

        response = self.client.post(reverse('billing:invoice_send', kwargs={'pk': self.invoice.pk}))

        self.assertEqual(response.status_code, 409)
        self.invoice.refresh_from_db()
        self.assertIsNone(self.invoice.sent_at)
        self.assertFalse(EmailLog.objects.exists())
        self.assertEqual(mail.outbox, [])
        self.assertEqual(
            AuditEvent.objects.filter(
                action='notice_held', object_id=str(self.invoice.pk), metadata__template_key='invoice_issued'
            ).count(),
            1,
        )


class InvoiceSendGuardTestCase(TestCase):
    """A guarded (unsupported-adjustment) invoice must never be marked sent.

    The renderer fails closed, but the send view stamped sent_at and fired the
    notification email unconditionally — recording a send that never happened
    (review of #195).
    """

    def setUp(self):
        self.currency, _ = Currency.objects.get_or_create(code='RON', defaults={'symbol': 'lei', 'decimals': 2})
        self.customer = Customer.objects.create(
            customer_type='company',
            company_name='Send Guard Test SRL',
            status='active',
            primary_email='sendguard@test.ro',
        )
        self.user = User.objects.create_user(email='send_guard@test.ro', password='testpass')
        self.user.staff_role = 'billing'
        self.user.save()
        CustomerMembership.objects.create(user=self.user, customer=self.customer, role='admin')

        self.invoice = Invoice.objects.create(
            customer=self.customer,
            currency=self.currency,
            number='INV-SEND-GUARD-001',
            subtotal_cents=10000,
            tax_cents=2100,
            total_cents=12100,
            meta={"allowances": [{"amount_cents": 1000, "reason": "Manual"}]},
        )
        self.client.force_login(self.user)

    @patch("apps.notifications.services.EmailService.send_invoice_created")
    def test_guarded_invoice_is_not_marked_sent(self, mock_notification):
        response = self.client.post(reverse('billing:invoice_send', kwargs={'pk': self.invoice.pk}))

        self.assertEqual(response.status_code, 422)
        self.invoice.refresh_from_db()
        self.assertIsNone(self.invoice.sent_at, "a guarded invoice must not be stamped sent")
        mock_notification.assert_not_called()
