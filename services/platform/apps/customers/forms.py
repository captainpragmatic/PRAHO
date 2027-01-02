# ===============================================================================
# CUSTOMER FORMS - NORMALIZED MODEL STRUCTURE
# ===============================================================================

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
from typing import TYPE_CHECKING, Any, ClassVar, cast

from django import forms
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import transaction
from django.utils.translation import gettext_lazy as _

from apps.billing.currency_service import default_selling_currency
from apps.common.cui_validator import normalize_cui_digits
from apps.common.identity_fields import clean_with_country, normalize_phone, normalize_vat_number
from apps.common.localisation import country_name, normalize_country_code
from apps.common.localisation_forms import CountryDefaultsMixin
from apps.common.localisation_services import get_localisation_defaults
from apps.common.types import CurrencyCode
from apps.common.validators import SecureInputValidator
from apps.users.models import CustomerMembership

from .erasure_guard import ERASED_ADDRESS_MESSAGE
from .models import (
    Customer,
    CustomerAddress,
    CustomerBillingProfile,
    CustomerNote,
    CustomerTaxProfile,
)

if TYPE_CHECKING:
    from apps.users.models import User
else:
    User = get_user_model()

# Constants
MAX_RO_PREFIXED_ID_LENGTH = 12  # 'RO' + up to 10 digits


def clean_cui_value(cui: str | None) -> str:
    """A staff-entered CUI as its digits, with or without an RO prefix, check digit verified."""
    if not cui:
        return ""
    # Security: bound the input before any parsing (ReDoS).
    if len(cui) > MAX_RO_PREFIXED_ID_LENGTH:
        raise ValidationError(_("CUI too long"))
    try:
        return normalize_cui_digits(cui)
    except ValueError as exc:
        raise ValidationError(_("Enter a valid CUI.")) from exc


class ExistingAccountByEmailField(forms.EmailField):
    """An active account named by its exact email address; cleans to the User, or None when left empty.

    Linking an account to a customer used to offer a dropdown of every active account, staff
    and customers alike, to every staff role. The user list is for administrators (#689), so
    here the account is named, not picked from a list.
    """

    default_error_messages: ClassVar[dict[str, Any]] = {
        "unknown": _("No active account uses this email address."),
    }

    def clean(self, value: Any) -> Any:
        email = super().clean(value)
        if not email:
            return None
        account = User.objects.filter(email__iexact=email, is_active=True).first()
        if account is None:
            raise ValidationError(self.error_messages["unknown"], code="unknown")
        return account


# ===============================================================================
# VALIDATOR WRAPPERS
# ===============================================================================


def validate_safe_url_wrapper(value: Any) -> None:
    """Django form validator wrapper for SecureInputValidator.validate_safe_url"""
    if value:  # Only validate if value is provided (for optional fields)
        SecureInputValidator.validate_safe_url(str(value))


# ===============================================================================
# CORE CUSTOMER FORM (SIMPLIFIED)
# ===============================================================================


class CustomerForm(forms.ModelForm):
    """
    Core customer information form.
    Only essential identifying information.
    """

    website = forms.URLField(
        required=False,
        label=_("Website"),
        assume_scheme="https",
        validators=[validate_safe_url_wrapper],
        widget=forms.URLInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("https://example.com"),
            }
        ),
    )

    class Meta:
        model = Customer
        fields: ClassVar[tuple[str, ...]] = (
            "name",
            "customer_type",
            "company_name",
            "primary_email",
            "primary_phone",
            "industry",
            "website",
            "data_processing_consent",
            "marketing_consent",
        )

        widgets: ClassVar[dict[str, forms.Widget]] = {
            "name": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("Customer name/designation"),
                }
            ),
            "company_name": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("SC EXAMPLE SRL"),
                }
            ),
            "primary_email": forms.EmailInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("contact@example.com"),
                }
            ),
            "primary_phone": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("+40 721 123 456"),
                }
            ),
            "industry": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("IT & Software"),
                }
            ),
        }

    def clean_company_name(self) -> str:
        """Require company name for companies"""
        customer_type: str | None = self.cleaned_data.get("customer_type")
        company_name: str | None = self.cleaned_data.get("company_name")

        if customer_type == Customer.CustomerType.COMPANY and not company_name:
            raise ValidationError(_("Company name is required for companies"))

        return company_name or ""

    def clean_primary_phone(self) -> str:
        """The number in international form: this form does not know the customer's country."""
        return normalize_phone(self.cleaned_data.get("primary_phone"))

    def clean_website(self) -> str:
        """Validate website URL for SSRF prevention"""
        website: str | None = self.cleaned_data.get("website")
        if website:
            return cast(str, SecureInputValidator.validate_safe_url(website))
        return website or ""


# ===============================================================================
# TAX PROFILE FORM (ROMANIAN COMPLIANCE)
# ===============================================================================


def _clean_staff_vat_number(vat_number: object, is_vat_payer: object, country: object) -> str:
    """🔒 Shared by the staff forms: an EU VAT number with its prefix, checked; a bare one is the billing country's."""
    if is_vat_payer and not vat_number:
        raise ValidationError(_("VAT number is required for VAT payers"))
    from apps.common.operator import operator_country  # noqa: PLC0415

    return normalize_vat_number(vat_number, normalize_country_code(country) or operator_country())


def _requires_exemption_reason(data: Mapping[str, object], country: str) -> bool:
    from apps.common.localisation import normalize_country_code  # noqa: PLC0415
    from apps.common.tax_service import TaxService  # noqa: PLC0415

    country = normalize_country_code(country) or TaxService.get_supplier_country()
    return (
        data.get("vat_rate") == Decimal(0)
        and data.get("is_vat_payer") is True
        and TaxService.is_eu_country(country)
        and country != TaxService.get_supplier_country()
        and not data.get("vat_rate_reason")
    )


class CustomerTaxProfileForm(forms.ModelForm):
    """
    Romanian tax compliance form - CUI, VAT, registration.
    """

    vat_rate = forms.DecimalField(
        max_digits=5,
        decimal_places=2,
        required=False,
        label=_("VAT Rate Override (%)"),
        validators=[MinValueValidator(0), MaxValueValidator(100)],
        widget=forms.NumberInput(attrs={"step": "0.01", "min": "0", "max": "100"}),
    )

    def _billing_country(self) -> str:
        address = self.instance.customer.get_billing_address() if self.instance.customer_id else None
        return address.country if address else ""

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        if _requires_exemption_reason(cleaned_data, self._billing_country()):
            self.add_error("vat_rate_reason", _("Select a reason for a zero VAT override for an EU business."))
        return cleaned_data

    # Override fields to avoid default max_length errors masking our security messages
    cui = forms.CharField(required=False)
    vat_number = forms.CharField(required=False)

    class Meta:
        model = CustomerTaxProfile
        fields: ClassVar[tuple[str, ...]] = (
            "cui",
            "registration_number",
            "is_vat_payer",
            "vat_number",
            "vat_rate",
            "vat_rate_reason",
        )

        widgets: ClassVar[dict[str, forms.Widget]] = {
            "cui": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": "12345678",
                }
            ),
            "vat_number": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("RO12345678"),
                }
            ),
            "registration_number": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("J40/1234/2023"),
                }
            ),
            "vat_rate": forms.NumberInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "step": "0.01",
                    "min": "0",
                    "max": "100",
                }
            ),
        }

    def clean_cui(self) -> str:
        """🔒 The CUI as its digits, check digit verified (an RO prefix is accepted and dropped)."""
        return clean_cui_value(self.cleaned_data.get("cui"))

    def clean_vat_number(self) -> str:
        """🔒 An EU VAT number checked against the billing country's rules; another tax ID as entered."""
        return _clean_staff_vat_number(
            self.cleaned_data.get("vat_number"), self.cleaned_data.get("is_vat_payer"), self._billing_country()
        )


# ===============================================================================
# BILLING PROFILE FORM
# ===============================================================================


class CustomerBillingProfileForm(forms.ModelForm):
    """
    Customer billing and financial information form.
    """

    class Meta:
        model = CustomerBillingProfile
        fields: ClassVar[tuple[str, ...]] = (
            "payment_terms",
            "credit_limit",
            "preferred_currency",
        )

        widgets: ClassVar[dict[str, forms.Widget]] = {
            "payment_terms": forms.NumberInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "min": "1",
                    "max": "365",
                }
            ),
            "credit_limit": forms.NumberInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "step": "0.01",
                    "min": "0",
                }
            ),
        }

    def clean_credit_limit(self) -> Decimal:
        """Ensure credit limit is not negative"""
        credit_limit: Decimal | None = self.cleaned_data.get("credit_limit")
        if credit_limit is not None and credit_limit < 0:
            raise ValidationError(_("Credit limit cannot be negative"))
        return Decimal(str(credit_limit)) if credit_limit else Decimal("0")


# ===============================================================================
# ADDRESS FORM
# ===============================================================================


class CustomerAddressForm(CountryDefaultsMixin, forms.ModelForm):
    """
    Customer address form with Romanian fields.
    """

    class Meta:
        model = CustomerAddress
        fields: ClassVar[tuple[str, ...]] = (
            "is_primary",
            "is_billing",
            "label",
            "address_line1",
            "address_line2",
            "city",
            "county",
            "postal_code",
            "country",
        )

        widgets: ClassVar[dict[str, forms.Widget]] = {
            "address_line1": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("Example Street, no. 123"),
                }
            ),
            "address_line2": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("Block A, Apt. 45 (optional)"),
                }
            ),
            "city": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("Bucharest"),
                }
            ),
            "county": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("Sector 1 / Cluj"),
                }
            ),
            "postal_code": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("010101"),
                }
            ),
            "country": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "value": _("Romania"),
                }
            ),
        }


# ===============================================================================
# CUSTOMER NOTE FORM
# ===============================================================================


class CustomerNoteForm(forms.ModelForm):
    """
    Customer interaction notes form.
    """

    class Meta:
        model = CustomerNote
        fields: ClassVar[tuple[str, ...]] = ("note_type", "title", "content", "is_important", "is_private")

        widgets: ClassVar[dict[str, forms.Widget]] = {
            "title": forms.TextInput(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "placeholder": _("Note Title"),
                }
            ),
            "content": forms.Textarea(
                attrs={
                    "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                    "rows": 4,
                    "placeholder": _("Details..."),
                }
            ),
        }


# ===============================================================================
# COMPOSITE CUSTOMER CREATION FORM
# ===============================================================================


ERASED_ADDRESS_CODE = "erased_address"


def refuse_erased_address(value: str) -> str:
    """A contact email that is an erased person's address is a field error (#934); the write refuses it too."""
    from apps.notifications.models import EmailSuppression  # noqa: PLC0415  # Cross-app (ADR-0007)

    if value and EmailSuppression.erased_among([value]):
        raise ValidationError(ERASED_ADDRESS_MESSAGE, code=ERASED_ADDRESS_CODE)
    return value


class CustomerCreationForm(CountryDefaultsMixin, forms.Form):
    """
    Composite form for creating a customer with all profiles.
    Aligned with registration form structure for consistency.
    """

    # User Account Assignment
    user_action = forms.ChoiceField(
        choices=[
            ("create", _("Create new user account")),
            ("link", _("Link existing user")),
            ("skip", _("Skip user assignment")),
        ],
        initial="create",
        label=_("User Account Assignment"),
        help_text=_("Choose how to handle user assignment for this customer"),
        widget=forms.RadioSelect(attrs={"class": "user-action-radio"}),
    )

    existing_user = ExistingAccountByEmailField(
        required=False,
        label=_("Existing User"),
        help_text=_("The email address of the account to assign as owner"),
        widget=forms.EmailInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500",
                "x-show": "userAction === 'link'",
                "x-cloak": "true",
                "autocomplete": "off",
            }
        ),
    )

    send_welcome_email = forms.BooleanField(
        initial=True,
        required=False,
        label=_("Send welcome email"),
        help_text=_("Send welcome email with login instructions"),
        widget=forms.CheckboxInput(
            attrs={
                "class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500",
                "x-show": "userAction === 'create'",
                "x-cloak": "true",
            }
        ),
    )

    # Personal/Contact Information (matching registration)
    first_name = forms.CharField(
        max_length=150,
        label=_("First Name"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("First Name"),
            }
        ),
    )
    last_name = forms.CharField(
        max_length=150,
        label=_("Last Name"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Last Name"),
            }
        ),
    )
    email = forms.EmailField(
        label=_("Primary Email"),
        widget=forms.EmailInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("contact@example.com"),
            }
        ),
    )
    phone = forms.CharField(
        max_length=20,
        label=_("Primary Phone"),
        help_text=_("With its country code, e.g. +40 721 123 456. A Romanian number may start with 0."),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("+40 721 123 456"),
            }
        ),
    )

    # Business Information (matching registration)
    customer_type = forms.ChoiceField(
        choices=Customer.CustomerType.choices,
        label=_("Customer Type"),
        help_text=_("Individual, company, PFA, or NGO"),
        widget=forms.Select(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500"
            }
        ),
    )
    company_name = forms.CharField(
        max_length=255,
        required=False,
        label=_("Company Name"),
        help_text=_("Required for companies, PFA, and NGOs"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("SC EXAMPLE SRL"),
            }
        ),
    )
    industry = forms.CharField(
        max_length=100,
        required=False,
        label=_("Industry"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("IT & Software"),
            }
        ),
    )
    website = forms.URLField(
        required=False,
        label=_("Website"),
        assume_scheme="https",
        validators=[validate_safe_url_wrapper],
        widget=forms.URLInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("https://example.com"),
            }
        ),
    )

    # Romanian Tax Information
    cui = forms.CharField(
        max_length=20,
        required=False,
        label=_("CUI/CIF"),
        help_text=_("Digits only; an RO prefix is accepted and removed."),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": "12345678",
            }
        ),
    )
    vat_number = forms.CharField(
        max_length=20,
        required=False,
        label=_("VAT Number"),
        help_text=_("VAT registration number, with or without the country prefix"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("RO12345678"),
            }
        ),
    )
    is_vat_payer = forms.BooleanField(
        required=False,
        label=_("VAT Payer"),
        help_text=_("Customer is registered for VAT"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )

    # Address Information (matching registration)
    address_line1 = forms.CharField(
        max_length=200,
        label=_("Address Line 1"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Example Street, no. 123"),
            }
        ),
    )
    address_line2 = forms.CharField(
        max_length=200,
        required=False,
        label=_("Address Line 2"),
        help_text=_("Apartment, suite, unit, building, floor, etc."),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Block A, Apt. 45 (optional)"),
            }
        ),
    )
    city = forms.CharField(
        max_length=100,
        label=_("City"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Bucharest"),
            }
        ),
    )
    county = forms.CharField(
        max_length=100,
        required=False,
        label=_("County"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Sector 1 / Cluj"),
            }
        ),
    )
    postal_code = forms.CharField(
        max_length=10,
        label=_("Postal Code"),
        help_text=_("Romanian postal codes are 6 digits"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("010101"),
            }
        ),
    )

    country = forms.CharField(max_length=100, required=False, label=_("Country"))

    def clean_country(self) -> str:
        return self.cleaned_data.get("country") or country_name(get_localisation_defaults().default_country)

    # Billing Configuration
    payment_terms = forms.IntegerField(
        initial=30,
        label=_("Payment Terms (days)"),
        help_text=_("Number of days for payment"),
        widget=forms.NumberInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "min": "1",
                "max": "365",
            }
        ),
    )
    credit_limit = forms.DecimalField(
        max_digits=10,
        decimal_places=2,
        initial=0,
        label=_("Credit Limit"),
        help_text=_("Maximum credit allowed"),
        widget=forms.NumberInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "step": "0.01",
                "min": "0",
            }
        ),
    )
    preferred_currency = forms.ChoiceField(
        choices=CurrencyCode.choices(),
        initial=default_selling_currency,
        label=_("Preferred Currency"),
        widget=forms.Select(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500"
            }
        ),
    )

    # GDPR Compliance (matching registration)
    data_processing_consent = forms.BooleanField(
        required=True,
        label=_("Privacy notice given"),
        help_text=_("The customer has received the privacy policy, which describes how their data is processed"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )
    marketing_consent = forms.BooleanField(
        required=False,
        label=_("Marketing Communications Consent"),
        help_text=_("Customer consents to receive marketing communications"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )

    def clean_cui(self) -> str:
        """🔒 The CUI as its digits, check digit verified (an RO prefix is accepted and dropped)."""
        return clean_cui_value(self.cleaned_data.get("cui"))

    def clean_email(self) -> str:
        return refuse_erased_address(self.cleaned_data.get("email") or "")

    def clean(self) -> dict[str, Any]:
        """Cross-field validation"""
        cleaned_data = super().clean()

        customer_type: str | None = cleaned_data.get("customer_type")
        company_name: str | None = cleaned_data.get("company_name")
        is_vat_payer: bool | None = cleaned_data.get("is_vat_payer")
        user_action: str | None = cleaned_data.get("user_action")
        existing_user: User | None = cleaned_data.get("existing_user")
        email: str | None = cleaned_data.get("email")

        # Require company name for companies, PFA, and NGOs
        if (
            customer_type in [Customer.CustomerType.COMPANY, Customer.CustomerType.PFA, Customer.CustomerType.NGO]
            and not company_name
        ):
            raise ValidationError(_("Company name is required for companies, PFA, and NGOs"))

        # The phone and VAT number follow the address country's rules (cleaned after those fields)
        clean_with_country(self, "phone", normalize_phone, cleaned_data.get("country"))
        clean_with_country(
            self,
            "vat_number",
            lambda value, country: _clean_staff_vat_number(value, is_vat_payer, country),
            cleaned_data.get("country"),
        )

        # User action validation
        if user_action == "link" and not existing_user and "existing_user" not in self.errors:
            raise ValidationError(_("Enter the email address of the account to link."))

        if user_action == "create" and email and User.objects.filter(email=email).exists():
            raise ValidationError(
                _('A user with email {email} already exists. Please choose "Link existing user" instead.').format(
                    email=email
                )
            )

        return cleaned_data

    def save(self, user: User | None = None) -> dict[str, Any]:
        """Create customer with all related profiles and handle user assignment."""
        data = self.cleaned_data

        # Build customer name from first_name + last_name
        full_name = f"{data['first_name']} {data['last_name']}".strip()

        with transaction.atomic():
            # Create core customer
            customer = Customer.objects.create(
                name=full_name,
                customer_type=data["customer_type"],
                company_name=data.get("company_name", ""),
                primary_email=data["email"],
                primary_phone=data["phone"],
                industry=data.get("industry", ""),
                website=data.get("website", ""),
                data_processing_consent=data["data_processing_consent"],
                marketing_consent=data.get("marketing_consent", False),
                created_by=user,
            )

            # Create tax profile
            CustomerTaxProfile.objects.create(
                customer=customer,
                cui=data.get("cui", ""),
                is_vat_payer=data.get("is_vat_payer", False),
                vat_number=data.get("vat_number", ""),
                vat_rate=None,
            )

            # Create billing profile
            CustomerBillingProfile.objects.create(
                customer=customer,
                payment_terms=data["payment_terms"],
                credit_limit=data["credit_limit"],
                preferred_currency=data["preferred_currency"],
            )

            # Create primary address
            CustomerAddress.objects.create(
                customer=customer,
                is_primary=True,
                is_billing=True,
                address_line1=data["address_line1"],
                address_line2=data.get("address_line2", ""),
                city=data["city"],
                county=data["county"],
                postal_code=data["postal_code"],
                country=data["country"],
                is_current=True,
            )

        # Return customer and user action data for view to handle
        return {
            "customer": customer,
            "user_action": data.get("user_action"),
            "existing_user": data.get("existing_user"),
            "send_welcome_email": data.get("send_welcome_email", True),
        }


# ===============================================================================
# COMPREHENSIVE CUSTOMER EDIT FORM
# ===============================================================================


class CustomerEditForm(CountryDefaultsMixin, forms.Form):
    """
    Comprehensive customer edit form for updating all customer information.
    Combines core customer, tax profile, billing profile, and address information.
    """

    # Core Customer Information
    name = forms.CharField(
        max_length=255,
        label=_("Customer Name"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Customer name/designation"),
            }
        ),
    )
    customer_type = forms.ChoiceField(
        choices=Customer.CustomerType.choices,
        label=_("Customer Type"),
        widget=forms.Select(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500"
            }
        ),
    )
    company_name = forms.CharField(
        max_length=255,
        required=False,
        label=_("Company Name"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("SC EXAMPLE SRL"),
            }
        ),
    )
    primary_email = forms.EmailField(
        label=_("Primary Email"),
        widget=forms.EmailInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("contact@example.com"),
            }
        ),
    )
    primary_phone = forms.CharField(
        max_length=20,
        required=False,
        label=_("Primary Phone"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("+40 721 123 456"),
            }
        ),
    )
    industry = forms.CharField(
        max_length=100,
        required=False,
        label=_("Industry"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("IT & Software"),
            }
        ),
    )
    website = forms.URLField(
        required=False,
        label=_("Website"),
        assume_scheme="https",
        validators=[validate_safe_url_wrapper],
        widget=forms.URLInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("https://example.com"),
            }
        ),
    )

    # Tax Profile Information
    cui = forms.CharField(
        max_length=20,
        required=False,
        label=_("CUI/CIF"),
        help_text=_("Digits only; an RO prefix is accepted and removed."),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": "12345678",
            }
        ),
    )
    registration_number = forms.CharField(
        max_length=50,
        required=False,
        label=_("Registration Number"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("J40/1234/2023"),
            }
        ),
    )
    is_vat_payer = forms.BooleanField(
        required=False,
        label=_("VAT Payer"),
        help_text=_("Customer is registered for VAT"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )
    vat_number = forms.CharField(
        max_length=20,
        required=False,
        label=_("VAT Number"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("RO12345678"),
            }
        ),
    )
    vat_rate = forms.DecimalField(
        max_digits=5,
        decimal_places=2,
        required=False,
        label=_("VAT Rate Override (%)"),
        validators=[MinValueValidator(0), MaxValueValidator(100)],
        help_text=_("Leave blank to calculate VAT from the billing country and verified tax status"),
        widget=forms.NumberInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "step": "0.01",
                "min": "0",
                "max": "100",
            }
        ),
    )

    vat_rate_reason = forms.ChoiceField(
        choices=[("", _("No exemption reason")), *CustomerTaxProfile.VATRateReason.choices],
        required=False,
        label=_("VAT exemption reason"),
    )

    # Billing Profile Information
    payment_terms = forms.IntegerField(
        initial=30,
        label=_("Payment Terms (days)"),
        widget=forms.NumberInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "min": "1",
                "max": "365",
            }
        ),
    )
    credit_limit = forms.DecimalField(
        max_digits=10,
        decimal_places=2,
        initial=0,
        label=_("Credit Limit"),
        widget=forms.NumberInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "step": "0.01",
                "min": "0",
            }
        ),
    )
    preferred_currency = forms.ChoiceField(
        choices=CurrencyCode.choices(),
        initial=default_selling_currency,
        label=_("Preferred Currency"),
        widget=forms.Select(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500"
            }
        ),
    )
    # Primary Address Information
    address_line1 = forms.CharField(
        max_length=200,
        label=_("Address Line 1"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Example Street, no. 123"),
            }
        ),
    )
    address_line2 = forms.CharField(
        max_length=200,
        required=False,
        label=_("Address Line 2"),
        help_text=_("Apartment, suite, unit, building, floor, etc."),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Block A, Apt. 45 (optional)"),
            }
        ),
    )
    city = forms.CharField(
        max_length=100,
        label=_("City"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Bucharest"),
            }
        ),
    )
    county = forms.CharField(
        max_length=100,
        required=False,
        label=_("County"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Sector 1 / Cluj"),
            }
        ),
    )
    postal_code = forms.CharField(
        max_length=10,
        label=_("Postal Code"),
        help_text=_("Romanian postal codes are 6 digits"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("010101"),
            }
        ),
    )
    country = forms.CharField(
        max_length=100,
        label=_("Country"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "value": _("Romania"),
            }
        ),
    )

    # Billing Address Control
    billing_same_as_primary = forms.BooleanField(
        required=False,
        initial=True,
        label=_("Billing address same as primary address"),
        help_text=_("Uncheck to specify a different billing address"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )

    # Billing Address Information (separate)
    billing_address_line1 = forms.CharField(
        max_length=200,
        required=False,
        label=_("Billing Address Line 1"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Example Street, no. 123"),
            }
        ),
    )
    billing_address_line2 = forms.CharField(
        max_length=200,
        required=False,
        label=_("Billing Address Line 2"),
        help_text=_("Apartment, suite, unit, building, floor, etc."),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Block A, Apt. 45 (optional)"),
            }
        ),
    )
    billing_city = forms.CharField(
        max_length=100,
        required=False,
        label=_("Billing City"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Bucharest"),
            }
        ),
    )
    billing_county = forms.CharField(
        max_length=100,
        required=False,
        label=_("Billing County"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Sector 1 / Cluj"),
            }
        ),
    )
    billing_postal_code = forms.CharField(
        max_length=10,
        required=False,
        label=_("Billing Postal Code"),
        help_text=_("Romanian postal codes are 6 digits"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("010101"),
            }
        ),
    )
    billing_country = forms.CharField(
        max_length=100,
        required=False,
        label=_("Billing Country"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "value": _("Romania"),
            }
        ),
    )

    # GDPR Compliance
    data_processing_consent = forms.BooleanField(
        required=False,  # Don't enforce here, as it's already set
        label=_("Privacy notice given"),
        help_text=_("The customer has received the privacy policy, which describes how their data is processed"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )
    marketing_consent = forms.BooleanField(
        required=False,
        label=_("Marketing Communications Consent"),
        help_text=_("Customer consents to receive marketing communications"),
        widget=forms.CheckboxInput(
            attrs={"class": "rounded border-slate-600 bg-slate-700 text-blue-600 focus:ring-blue-500"}
        ),
    )

    def __init__(self, customer: Customer, *args: Any, **kwargs: Any) -> None:
        explicit_initial = kwargs.pop("initial", None)
        super().__init__(*args, **kwargs)
        self.customer = customer

        # Pre-populate form with existing customer data
        if not self.is_bound:  # Preserve bound input, including empty submissions
            tax_profile = customer.get_tax_profile()
            billing_profile = customer.get_billing_profile()
            primary_address = customer.get_primary_address()
            customer.get_billing_address()

            # Core customer fields
            self.initial.update(
                {
                    "name": customer.name,
                    "customer_type": customer.customer_type,
                    "company_name": customer.company_name,
                    "primary_email": customer.primary_email,
                    "primary_phone": customer.primary_phone,
                    "industry": customer.industry,
                    "website": customer.website,
                    "data_processing_consent": customer.data_processing_consent,
                    "marketing_consent": customer.marketing_consent,
                }
            )

            # Tax profile fields
            if tax_profile:
                self.initial.update(
                    {
                        "cui": tax_profile.cui,
                        "registration_number": tax_profile.registration_number,
                        "is_vat_payer": tax_profile.is_vat_payer,
                        "vat_number": tax_profile.vat_number,
                        "vat_rate": tax_profile.vat_rate,
                        "vat_rate_reason": tax_profile.vat_rate_reason,
                    }
                )

            # Billing profile fields
            if billing_profile:
                self.initial.update(
                    {
                        "payment_terms": billing_profile.payment_terms,
                        "credit_limit": billing_profile.credit_limit,
                        "preferred_currency": billing_profile.preferred_currency,
                    }
                )

            # Primary address fields
            if primary_address:
                self.initial.update(
                    {
                        "address_line1": primary_address.address_line1,
                        "address_line2": primary_address.address_line2,
                        "city": primary_address.city,
                        "county": primary_address.county,
                        "postal_code": primary_address.postal_code,
                        "country": primary_address.country,
                    }
                )

            # Billing address logic
            # Check if customer has a separate billing address
            from .contact_models import CustomerAddress  # noqa: PLC0415  # Deferred: avoids circular import

            separate_billing_address = CustomerAddress.objects.filter(
                customer=customer, is_billing=True, is_primary=False, is_current=True
            ).first()

            if separate_billing_address:
                # Customer has a separate billing address
                self.initial.update(
                    {
                        "billing_same_as_primary": False,
                        "billing_address_line1": separate_billing_address.address_line1,
                        "billing_address_line2": separate_billing_address.address_line2,
                        "billing_city": separate_billing_address.city,
                        "billing_county": separate_billing_address.county,
                        "billing_postal_code": separate_billing_address.postal_code,
                        "billing_country": separate_billing_address.country,
                    }
                )
            else:
                # Billing address is same as primary (default)
                self.initial.update(
                    {
                        "billing_same_as_primary": True,
                        "billing_address_line1": "",
                        "billing_address_line2": "",
                        "billing_city": "",
                        "billing_county": "",
                        "billing_postal_code": "",
                        "billing_country": country_name(get_localisation_defaults().default_country),
                    }
                )

        self.initial.update(explicit_initial or {})

    def clean_company_name(self) -> str:
        """Require company name for companies"""
        customer_type: str | None = self.cleaned_data.get("customer_type")
        company_name: str | None = self.cleaned_data.get("company_name")

        if (
            customer_type in [Customer.CustomerType.COMPANY, Customer.CustomerType.PFA, Customer.CustomerType.NGO]
            and not company_name
        ):
            raise ValidationError(_("Company name is required for companies, PFA, and NGOs"))

        return company_name or ""

    def clean_cui(self) -> str:
        """🔒 The CUI as its digits, check digit verified (an RO prefix is accepted and dropped)."""
        return clean_cui_value(self.cleaned_data.get("cui"))

    def clean_website(self) -> str:
        """Validate website URL for SSRF prevention"""
        website: str | None = self.cleaned_data.get("website")
        if website:
            return cast(str, SecureInputValidator.validate_safe_url(website))
        return website or ""

    def clean_primary_email(self) -> str:
        return refuse_erased_address(self.cleaned_data.get("primary_email") or "")

    def clean(self) -> dict[str, Any]:
        """Cross-field validation including billing address"""
        cleaned_data = super().clean()

        billing_same_as_primary: bool = cleaned_data.get("billing_same_as_primary", True)
        country_field = "country" if billing_same_as_primary else "billing_country"
        if _requires_exemption_reason(cleaned_data, str(cleaned_data.get(country_field) or "")):
            self.add_error("vat_rate_reason", _("Select a reason for a zero VAT override for an EU business."))
        # Country fields are cleaned after the phone and VAT number, so their country rules apply here.
        clean_with_country(self, "primary_phone", normalize_phone, cleaned_data.get("country"))
        is_vat_payer = cleaned_data.get("is_vat_payer")
        clean_with_country(
            self,
            "vat_number",
            lambda value, country: _clean_staff_vat_number(value, is_vat_payer, country),
            cleaned_data.get(country_field),
        )

        # If billing address is different from primary, validate billing fields
        if not billing_same_as_primary:
            required_billing_fields = [
                "billing_address_line1",
                "billing_city",
                "billing_postal_code",
            ]

            for field_name in required_billing_fields:
                if not cleaned_data.get(field_name):
                    field_label = self.fields[field_name].label or field_name.replace("_", " ").title()
                    raise ValidationError(
                        _("'{field_label}' is required when billing address is different from primary address.").format(
                            field_label=field_label
                        )
                    )

        return cleaned_data

    def save(  # noqa: PLR0915  # Complexity: multi-step business logic
        self, user: User | None = None
    ) -> Customer:  # Complexity: customer processing  # Complexity: multi-step business logic
        """Update customer and all related profiles"""
        data = self.cleaned_data

        with transaction.atomic():
            # Update core customer
            self.customer.name = data["name"]
            self.customer.customer_type = data["customer_type"]
            self.customer.company_name = data["company_name"]
            self.customer.primary_email = data["primary_email"]
            self.customer.primary_phone = data["primary_phone"]
            self.customer.industry = data["industry"]
            self.customer.website = data["website"]
            self.customer.data_processing_consent = data["data_processing_consent"]
            self.customer.marketing_consent = data["marketing_consent"]
            if user:
                self.customer.updated_by = user
            self.customer.save()

            # Update or create tax profile
            tax_profile = self.customer.get_tax_profile()
            if not tax_profile:
                tax_profile = CustomerTaxProfile.objects.create(customer=self.customer)

            assert tax_profile is not None
            tax_profile.cui = data["cui"]
            tax_profile.registration_number = data["registration_number"]
            tax_profile.is_vat_payer = data["is_vat_payer"]
            tax_profile.vat_number = data["vat_number"]
            tax_profile.vat_rate = data["vat_rate"]
            tax_profile.vat_rate_reason = data["vat_rate_reason"]
            tax_profile.save()

            # Update or create billing profile
            billing_profile = self.customer.get_billing_profile()
            if not billing_profile:
                billing_profile = CustomerBillingProfile.objects.create(customer=self.customer)

            assert billing_profile is not None
            billing_profile.payment_terms = data["payment_terms"]
            billing_profile.credit_limit = data["credit_limit"]
            billing_profile.preferred_currency = data["preferred_currency"]
            billing_profile.save()

            # Update or create primary address
            primary_address = self.customer.get_primary_address()
            if not primary_address:
                from .contact_models import CustomerAddress  # noqa: PLC0415  # Deferred: avoids circular import

                primary_address = CustomerAddress.objects.create(
                    customer=self.customer, is_primary=True, is_billing=True, is_current=True
                )

            assert primary_address is not None
            primary_address.address_line1 = data["address_line1"]
            primary_address.address_line2 = data["address_line2"]
            primary_address.city = data["city"]
            primary_address.county = data["county"]
            primary_address.postal_code = data["postal_code"]
            primary_address.country = data["country"]
            primary_address.save()

            # Handle billing address
            from .contact_models import CustomerAddress  # noqa: PLC0415  # Deferred: avoids circular import

            billing_same_as_primary = data.get("billing_same_as_primary", True)
            existing_billing_address = CustomerAddress.objects.filter(
                customer=self.customer, is_billing=True, is_primary=False, is_current=True
            ).first()

            if billing_same_as_primary:
                # Remove separate billing address if it exists
                if existing_billing_address:
                    existing_billing_address.delete()
            else:
                # Create or update separate billing address
                if not existing_billing_address:
                    existing_billing_address = CustomerAddress.objects.create(
                        customer=self.customer, is_billing=True, is_current=True
                    )

                existing_billing_address.address_line1 = data["billing_address_line1"]
                existing_billing_address.address_line2 = data["billing_address_line2"]
                existing_billing_address.city = data["billing_city"]
                existing_billing_address.county = data["billing_county"]
                existing_billing_address.postal_code = data["billing_postal_code"]
                existing_billing_address.country = data["billing_country"]
                existing_billing_address.save()

            return self.customer


# ===============================================================================
# USER ASSIGNMENT FORM (for existing customers)
# ===============================================================================


class CustomerUserAssignmentForm(forms.Form):
    """
    🔗 Form for assigning users to existing customers
    Provides the same three options as customer creation
    """

    USER_ACTION_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("create", _("Create new user account")),
        ("link", _("Link existing user")),
        ("skip", _("Skip user assignment")),
    )

    user_action = forms.ChoiceField(
        choices=USER_ACTION_CHOICES,
        widget=forms.RadioSelect,
        label=_("User Assignment Action"),
        initial="create",
        help_text=_("Choose how to assign a user to this customer"),
    )

    # Fields for creating new user
    first_name = forms.CharField(
        max_length=30,
        required=False,
        label=_("First Name"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("John"),
            }
        ),
    )

    last_name = forms.CharField(
        max_length=30,
        required=False,
        label=_("Last Name"),
        widget=forms.TextInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white placeholder-slate-400 focus:ring-2 focus:ring-blue-500",
                "placeholder": _("Doe"),
            }
        ),
    )

    # Link existing user
    existing_user = ExistingAccountByEmailField(
        required=False,
        label=_("Existing User Email"),
        help_text=_("The email address of the account to link to this customer"),
        widget=forms.EmailInput(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500",
                "autocomplete": "off",
            }
        ),
    )

    # User role in customer organization
    role = forms.ChoiceField(
        choices=CustomerMembership.CUSTOMER_ROLE_CHOICES,
        initial="owner",
        label=_("User Role"),
        help_text=_("Role this user will have within the customer organization"),
        widget=forms.Select(
            attrs={
                "class": "w-full px-3 py-2 bg-slate-700 border border-slate-600 rounded-md text-white focus:ring-2 focus:ring-blue-500"
            }
        ),
    )

    # Email options
    send_welcome_email = forms.BooleanField(
        required=False,
        initial=True,
        label=_("Send welcome email"),
        help_text=_("Send welcome email with password reset link to new user"),
        widget=forms.CheckboxInput(
            attrs={"class": "text-blue-600 focus:ring-blue-500 border-slate-500 bg-slate-700 rounded"}
        ),
    )

    def __init__(self, customer: Customer | None = None, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.customer = customer

    def clean_existing_user(self) -> User | None:
        account: User | None = self.cleaned_data.get("existing_user")
        if (
            account is not None
            and self.customer is not None
            and CustomerMembership.objects.filter(customer=self.customer, user=account).exists()
        ):
            raise ValidationError(_("This account is already linked to this customer."))
        return account

    def clean(self) -> dict[str, Any]:
        try:
            cleaned_data = super().clean()
        except AttributeError:
            # Handle case where cleaned_data doesn't exist yet
            return {}

        # Guard clause: if cleaned_data is None (validation failed), return early
        if cleaned_data is None:
            return {}

        user_action: str | None = cleaned_data.get("user_action")

        if user_action == "create":
            # Validate required fields for user creation
            if not cleaned_data.get("first_name"):
                self.add_error("first_name", _("First name is required when creating a new user"))
            if not cleaned_data.get("last_name"):
                self.add_error("last_name", _("Last name is required when creating a new user"))

        elif user_action == "link":
            # Validate existing user selection
            if not cleaned_data.get("existing_user") and "existing_user" not in self.errors:
                self.add_error("existing_user", _("Enter the email address of the account to link"))

        return cleaned_data

    def save(self, customer: Customer, created_by: User | None) -> dict[str, Any]:
        """
        Process the user assignment
        Returns: Dict with assignment results
        """
        data = self.cleaned_data
        user_action = data["user_action"]

        if user_action == "create":
            # Create new user using customer's email
            return {
                "action": "create",
                "first_name": data["first_name"],
                "last_name": data["last_name"],
                "role": data["role"],
                "send_welcome_email": data["send_welcome_email"],
            }
        elif user_action == "link":
            # Link existing user
            return {"action": "link", "existing_user": data["existing_user"], "role": data["role"]}
        else:  # skip
            return {"action": "skip"}
