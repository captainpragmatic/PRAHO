"""An erased person's address cannot become a customer contact until its block is lifted (#934).

Any Customer save that writes a non-empty contact email whose block is `erased` raises `ErasedAddressError`; an
erased customer still raises `CustomerErasedError` first. A save that does not write the contact passes. The staff
forms answer with a form error, the portal routes with a generic 400: never a 500.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.urls import reverse

from apps.audit.services import GDPRDeletionService
from apps.customers.customer_models import Customer
from apps.customers.erasure_guard import CustomerErasedError, ErasedAddressError
from apps.customers.forms import CustomerCreationForm, CustomerEditForm
from apps.users.models import CustomerMembership, User
from apps.users.services import SecureUserRegistrationService
from tests.factories.core_factories import create_individual_customer
from tests.helpers.hmac import HMAC_TEST_MIDDLEWARE, HMAC_TEST_SECRET, HMACTestMixin
from tests.helpers.portal_session import BoundSessionMixin

ERASED = "erased.person@example.test"


def erase_person(address: str = ERASED) -> None:
    """The person with this address is erased through the real path, which blocks the address."""
    person = User.objects.create_user(email=address, password="x-pass-123")
    request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
    result = GDPRDeletionService.process_deletion_request(request)
    assert result.is_ok(), result


def company(email: str = "contact@example.test") -> Customer:
    return Customer.objects.create(
        name="Guard SRL", customer_type="company", company_name="Guard SRL", status="active", primary_email=email
    )


class ModelGuardTests(TestCase):
    def setUp(self) -> None:
        erase_person()

    def test_a_new_customer_cannot_take_the_address(self) -> None:
        for shape in (ERASED, f"Person <{ERASED.upper()}>", f"  {ERASED} "):
            with self.subTest(shape=shape), self.assertRaises(ErasedAddressError):
                company(shape)
        self.assertFalse(Customer.objects.filter(name="Guard SRL").exists())

    def test_an_existing_customer_cannot_take_or_keep_it_in_a_write_of_the_contact(self) -> None:
        customer = company()
        customer.primary_email = ERASED
        with self.assertRaises(ErasedAddressError):
            customer.save()
        Customer.objects.filter(pk=customer.pk).update(primary_email=ERASED)  # a contact held from before (L4)
        held = Customer.objects.get(pk=customer.pk)
        with self.assertRaises(ErasedAddressError):
            held.save()  # a full save writes the contact
        held.primary_phone = "+40722000111"
        held.save(update_fields=["primary_phone"])  # a save that does not write it passes
        self.assertEqual(Customer.objects.get(pk=customer.pk).primary_phone, "+40722000111")

    def test_other_addresses_are_accepted(self) -> None:
        customer = company("erased.person+billing@example.test")
        customer.primary_email = "another.erased.person@example.test"
        customer.save()

    def test_an_erased_customer_still_refuses_first_as_erased(self) -> None:
        person = User.objects.create_user(email="ioana@example.test", password="x-pass-123")
        individual = create_individual_customer(first_name="Ioana", last_name="Rowe", email="ioana@example.test")
        stale = Customer.objects.get(pk=individual.pk)
        CustomerMembership.objects.create(user=person, customer=individual, role="owner")
        request = GDPRDeletionService.create_deletion_request(user=person, deletion_type="anonymize").unwrap()
        self.assertTrue(GDPRDeletionService.process_deletion_request(request).is_ok())
        stale.primary_email = ERASED
        with self.assertRaises(CustomerErasedError):
            stale.save()

    def test_the_registration_core_without_a_mailbox_proof_refuses_and_writes_nothing(self) -> None:
        result = SecureUserRegistrationService.create_customer_owner_unchecked(
            {"email": ERASED, "password": "x-pass-12345", "first_name": "Back", "last_name": "Again"},
            {"company_name": "Back Again SRL"},
        )
        self.assertTrue(result.is_err())
        self.assertFalse(Customer.objects.filter(company_name="Back Again SRL").exists())
        self.assertFalse(User.objects.filter(email=ERASED).exists())


class StaffFormTests(TestCase):
    def setUp(self) -> None:
        erase_person()
        self.staff = User.objects.create_user(
            email="staff@example.test", password="staff-pass-123", is_staff=True, staff_role="admin"
        )
        self.customer = company()
        CustomerMembership.objects.create(customer=self.customer, user=self.staff, role="owner")
        self.client.force_login(self.staff)

    def edit_data(self, **changes: Any) -> dict[str, Any]:
        initial = CustomerEditForm(self.customer).initial
        data = {key: value for key, value in initial.items() if value is not None and value is not False}
        data.update(
            {
                "payment_terms": 30,
                "credit_limit": 0,
                "preferred_currency": "RON",
                "address_line1": "Str. 1",
                "city": "Cluj-Napoca",
                "county": "Cluj",
                "postal_code": "400001",
                "country": "Romania",
            },
            **changes,
        )
        return data

    def test_the_create_form_refuses_the_address_in_field_validation(self) -> None:
        form = CustomerCreationForm(
            data={
                "user_action": "skip",
                "first_name": "Back",
                "last_name": "Again",
                "email": ERASED,
                "phone": "+40721123456",
                "customer_type": "company",
                "company_name": "Back Again SRL",
                "address_line1": "Str. 1",
                "city": "Cluj-Napoca",
                "county": "Cluj",
                "postal_code": "400001",
                "country": "Romania",
                "payment_terms": 30,
                "credit_limit": 0,
                "preferred_currency": "RON",
                "data_processing_consent": True,
            }
        )
        self.assertFalse(form.is_valid())
        self.assertTrue(form.has_error("email", code="erased_address"), form.errors)

    def test_the_edit_form_refuses_the_address_in_field_validation(self) -> None:
        form = CustomerEditForm(self.customer, self.edit_data(primary_email=ERASED))
        self.assertFalse(form.is_valid())
        self.assertTrue(form.has_error("primary_email", code="erased_address"), form.errors)

    def test_the_edit_view_answers_a_form_error_and_offers_the_lift(self) -> None:
        url = reverse("customers:edit", kwargs={"customer_id": self.customer.pk})
        response = self.client.post(url, self.edit_data(primary_email=ERASED))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["erased_address"], ERASED)
        self.assertContains(response, reverse("customers:lift_erased_address"))
        self.assertEqual(Customer.objects.get(pk=self.customer.pk).primary_email, "contact@example.test")

    def test_a_refusal_at_the_write_is_a_form_error_not_a_server_error(self) -> None:
        url = reverse("customers:edit", kwargs={"customer_id": self.customer.pk})
        data = self.edit_data(primary_email=ERASED)
        with patch("apps.customers.forms.refuse_erased_address", side_effect=lambda value: value):  # checked too late
            form = CustomerEditForm(self.customer, data)
            self.assertTrue(form.is_valid(), form.errors)
            response = self.client.post(url, data)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["form"].has_error("primary_email", code="erased_address"))
        self.assertEqual(Customer.objects.get(pk=self.customer.pk).primary_email, "contact@example.test")


@override_settings(PLATFORM_API_SECRET=HMAC_TEST_SECRET, MIDDLEWARE=HMAC_TEST_MIDDLEWARE)
class PortalRouteTests(BoundSessionMixin, HMACTestMixin, TestCase):
    def setUp(self) -> None:
        erase_person()
        self.owner = User.objects.create_user(email="owner@example.test", password="owner-pass-123")
        self.customer = company()
        CustomerMembership.objects.create(customer=self.customer, user=self.owner, role="owner", is_primary=True)

    def assert_generic_refusal(self, response: Any) -> None:
        self.assertEqual(response.status_code, 400, response.content)
        self.assertNotIn(ERASED, response.content.decode())
        self.assertEqual(Customer.objects.get(pk=self.customer.pk).primary_email, "contact@example.test")

    def test_the_billing_address_route(self) -> None:
        response = self.portal_post(
            "/api/customers/billing-address/",
            {"user_id": self.owner.pk, "customer_id": self.customer.pk, "email": ERASED},
        )
        self.assert_generic_refusal(response)

    def test_the_customer_update_route(self) -> None:
        response = self.portal_post(
            "/api/customers/update/",
            {"user_id": self.owner.pk, "customer_id": self.customer.pk, "primary_email": ERASED},
        )
        self.assert_generic_refusal(response)

    def test_the_company_create_route(self) -> None:
        response = self.portal_post(
            "/api/customers/create/",
            {
                "user_id": self.owner.pk,
                "action": "create_company",
                "company_data": {
                    "name": "Second SRL",
                    "company_name": "Second SRL",
                    "contact": {"primary_email": ERASED},
                },
            },
        )
        self.assert_generic_refusal(response)
        self.assertFalse(Customer.objects.filter(company_name="Second SRL").exists())
