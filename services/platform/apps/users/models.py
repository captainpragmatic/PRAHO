"""
User models for PRAHO Platform
Romanian hosting provider authentication with multi-customer support.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any, ClassVar, cast

from django.conf import settings
from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.db import models, transaction
from django.db.models import QuerySet
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.translation import gettext_lazy as _

from apps.common.identity_fields import validate_international_phone
from apps.common.localisation import DATE_FORMAT_CHOICES, validate_timezone
from apps.common.model_secrets import decrypt_model_secret, encrypt_model_secret
from apps.common.transactions import best_effort_atomic

if TYPE_CHECKING:
    pass

# Cross-app imports for core functionality
from apps.common.encryption import (  # Core encryption needed for user model
    generate_backup_codes,
    hash_backup_code,
)
from apps.common.transactional_save import TransactionalSaveModel
from apps.customers.models import Customer  # Cross-app relationship

logger = logging.getLogger(__name__)


class UserManager(BaseUserManager["User"]):
    """Custom user manager for email-based authentication"""

    def create_user(self, email: str, password: str | None = None, **extra_fields: Any) -> User:
        """Create and return a regular user with email and password"""
        if not email:
            raise ValueError("The Email field must be set")
        email = self.normalize_email(email)
        # Ensure safe defaults for nullable-but-not-null-constrained fields
        if "staff_role" not in extra_fields or extra_fields.get("staff_role") is None:
            extra_fields["staff_role"] = ""
        # Reject invalid staff_role values (e.g. "customer")
        staff_role = extra_fields.get("staff_role", "")
        if staff_role and staff_role not in User.VALID_STAFF_ROLES:
            raise ValueError(
                f"Invalid staff_role '{staff_role}'. Must be one of: {', '.join(sorted(User.VALID_STAFF_ROLES))} or empty."
            )
        user = self.model(email=email, **extra_fields)
        # SECURITY: validation done at form/serializer level per Django convention
        user.set_password(  # nosemgrep: unvalidated-password
            password
        )
        user.save(using=self._db)
        return user

    def create_superuser(self, email: str, password: str | None = None, **extra_fields: Any) -> User:
        """Create and return a superuser with email and password"""
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("staff_role", "admin")

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        return self.create_user(email, password, **extra_fields)


class User(AbstractUser):
    """
    Extended user model for Romanian hosting provider.
    Supports both system users (staff) and customer users with hybrid approach.
    """

    encryption_context_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)

    # Staff roles for internal staff (nullable for customer users)
    STAFF_ROLE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("admin", _("System Administrator")),
        ("support", _("Support Agent")),
        ("billing", _("Billing Staff")),
        ("manager", _("Manager")),
    )

    # Basic information
    username = None  # Remove username field, using email instead
    email = models.EmailField(_("email address"), unique=True)
    phone = models.CharField(
        max_length=20,
        blank=True,
        validators=[validate_international_phone],
        help_text=_("With its country code, e.g. +40 721 123 456"),
    )

    # Staff role for internal staff users (empty for customer users)
    staff_role = models.CharField(
        max_length=20,
        choices=STAFF_ROLE_CHOICES,
        blank=True,
        default="",
        help_text=_("Staff role for internal staff. Leave empty for customer users."),
    )

    # Two-factor authentication
    two_factor_enabled = models.BooleanField(default=False)
    _two_factor_secret = models.CharField(max_length=256, blank=True)  # Encrypted storage
    backup_tokens = models.JSONField(default=list, blank=True)  # Stores hashed backup codes

    # Customer relationships (replaces primary_customer + additional_customers)
    customers: models.ManyToManyField[Customer, CustomerMembership] = models.ManyToManyField(
        "customers.Customer",
        through="CustomerMembership",
        through_fields=("user", "customer"),
        related_name="members",
        blank=True,
    )

    # Romanian compliance
    accepts_marketing = models.BooleanField(default=False)
    gdpr_consent_date = models.DateTimeField(null=True, blank=True)
    last_privacy_policy_accepted = models.DateTimeField(null=True, blank=True)
    # The Terms of Service accepted when the account was confirmed: when, and the exact release
    # (apps.common.legal). Empty for accounts that accepted none.
    terms_accepted_at = models.DateTimeField(null=True, blank=True)
    terms_document = models.ForeignKey(
        "common.LegalDocument", null=True, blank=True, on_delete=models.PROTECT, related_name="+"
    )

    # Login tracking
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)
    failed_login_attempts = models.PositiveIntegerField(default=0)
    account_locked_until = models.DateTimeField(null=True, blank=True)

    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="created_users"
    )

    # Custom manager with explicit typing to avoid MyPy override warnings
    objects: UserManager = UserManager()  # UserManager - Custom email-based manager

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS: ClassVar[list[str]] = []

    class Meta:
        db_table = "users"
        verbose_name = _("User")
        verbose_name_plural = _("Users")
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["email"]),
            models.Index(fields=["staff_role"]),
            models.Index(fields=["is_staff"]),
            # 2FA performance indexes with consistent naming
            models.Index(fields=["two_factor_enabled"], name="idx_users_2fa_enabled"),
            models.Index(fields=["two_factor_enabled", "is_staff"], name="idx_users_2fa_enabled_staff"),
        )
        constraints: ClassVar[list[models.BaseConstraint]] = [
            # Defense-in-depth: enforce a valid staff_role at the storage layer so raw
            # .update()/bulk_create/fixtures/migrations cannot persist a truthy-but-invalid
            # role (e.g. "customer") that is_staff_user would read as staff. Mirrors
            # STAFF_ROLE_CHOICES plus the empty customer default; UserManager.create_user
            # remains the application-layer guard (#174).
            models.CheckConstraint(
                condition=models.Q(staff_role__in=("", "admin", "support", "billing", "manager")),
                name="user_staff_role_valid",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.get_full_name()} ({self.email})"

    def _get_session_auth_hash(self, secret: str | None = None) -> str:
        """Bind sessions to a monotonically increasing MFA credential version."""
        try:
            # Django caches this indexed reverse one-to-one lookup per instance.
            version = self.credential_version.version
        except UserCredentialVersion.DoesNotExist:
            version = 0
        value = self.password if version == 0 else f"{self.password}|v{version}"
        key_salt = "django.contrib.auth.models.AbstractBaseUser.get_session_auth_hash"
        return salted_hmac(key_salt, value, secret=secret, algorithm="sha256").hexdigest()

    def get_full_name(self) -> str:
        """Get user's full name or email if name not available"""
        full_name = super().get_full_name()
        return full_name if full_name.strip() else self.email

    VALID_STAFF_ROLES: ClassVar[frozenset[str]] = frozenset(role for role, _ in STAFF_ROLE_CHOICES)
    # Roles permitted to perform financial operations (ADR-0024). "support" is excluded.
    FINANCIAL_STAFF_ROLES: ClassVar[frozenset[str]] = frozenset({"admin", "billing", "manager"})

    @property
    def is_staff_user(self) -> bool:
        """Check if user is internal staff (by role, Django flag, or superuser status)"""
        return bool(self.staff_role) or self.is_staff or self.is_superuser

    @property
    def can_manage_financial_data(self) -> bool:
        """Whether this user may perform financial operations (refunds, payments, pricing).

        The single definition of the financial-operations role set. ADR-0024 assigns
        financial operations to the billing role; ``support`` is deliberately excluded.
        ``apps.common.decorators.can_manage_financial_data`` and the
        ``billing_staff_api_required`` gate both resolve through here, and templates read it
        directly so a control is never offered to a user the endpoint will refuse (#104 [M11]).
        """
        if self.is_superuser:
            return True
        if not self.is_staff_user:
            return False
        return self.staff_role in self.FINANCIAL_STAFF_ROLES

    @property
    def is_customer_user(self) -> bool:
        """Check if user belongs to customer organizations

        🚀 Performance: Uses prefetched customer_memberships if available,
        falls back to database query if not prefetched.
        """
        # Try to use prefetched data first (O(1) if prefetched)
        prefetched_cache = getattr(self, "_prefetched_objects_cache", {}) or {}
        if "customer_memberships" in prefetched_cache:
            return len(prefetched_cache["customer_memberships"]) > 0

        # Fallback to database query (O(1) due to exists())
        return CustomerMembership.objects.filter(user=self).exists()

    @property
    def primary_customer(self) -> Customer | None:
        """Get user's primary customer organization

        🚀 Performance: Uses prefetched customer_memberships if available,
        falls back to optimized database query if not prefetched.
        """
        # Try to use prefetched data first (O(N) where N = user's memberships, typically small)
        prefetched_cache = getattr(self, "_prefetched_objects_cache", {}) or {}
        if "customer_memberships" in prefetched_cache:
            for membership in prefetched_cache["customer_memberships"]:
                if membership.is_primary:
                    return cast("Customer", membership.customer)
            return None

        # Fallback to optimized database query (O(1) due to index + select_related)
        membership = CustomerMembership.objects.filter(user=self, is_primary=True).select_related("customer").first()
        return membership.customer if membership else None

    def get_accessible_customers(self) -> QuerySet[Customer] | list[Customer]:
        """Get all customers this user can access

        🚀 Performance: Uses prefetched customer_memberships if available,
        falls back to optimized database query if not prefetched.
        """
        # Staff can see all customers
        if self.is_staff_user:
            return Customer.objects.all()

        # Try to use prefetched data first (O(N) where N = user's memberships)
        prefetched_cache = getattr(self, "_prefetched_objects_cache", {}) or {}
        if "customer_memberships" in prefetched_cache:
            return [membership.customer for membership in prefetched_cache["customer_memberships"]]

        # Fallback to optimized database query (O(M) where M = user's customers)
        return Customer.objects.filter(memberships__user=self).distinct()

    def can_access_customer(self, customer: Customer) -> bool:
        """Check if user can access specific customer"""
        if self.is_staff_user:
            return True

        return CustomerMembership.objects.filter(user=self, customer=customer).exists()

    def get_role_for_customer(self, customer: Customer) -> str | None:
        """Get user's role within specific customer organization"""
        membership = CustomerMembership.objects.filter(user=self, customer=customer).first()
        return membership.role if membership else None

    def is_account_locked(self) -> bool:
        """Check if account is currently locked"""
        # Allow disabling lockout for development/testing
        if getattr(settings, "DISABLE_ACCOUNT_LOCKOUT", False):
            return False

        if not self.account_locked_until:
            return False

        return timezone.now() < self.account_locked_until

    def increment_failed_login_attempts(self, *, source: str = "login") -> None:
        """Increment failed login attempts and apply progressive lockout.

        Account lockout begins at ACCOUNT_LOCKOUT_THRESHOLD consecutive failures
        (default 5) for both Portal and staff web logins. The staff web path
        calls this method from _handle_failed_login and is protected by
        rate_limit(key="ip", rate="15/m") and rate_limit(key="post:email", rate="8/m").
        Portal login has separate Portal IP/account limits, a Platform forwarded-IP
        failure budget and a per-portal authentication request budget.
        The progressive delays (5->15->30->60->120->240 min) start at the threshold
        and remain capped at four hours.

        The deprecated MAX_LOGIN_ATTEMPTS constant in constants.py is NOT used.
        Configure ACCOUNT_LOCKOUT_THRESHOLD and lockout_delays to adjust lockout. source names
        the check that failed (``login``, or a signed-in check such as ``mfa_disable``) and is
        recorded on the lockout's audit event.


        The increment and the lockout decision happen on the locked row in one
        transaction, so concurrent failures are serialized and none is lost. The
        caller's instance gets both values back, because callers check
        is_account_locked() on it straight afterwards.
        """
        # Allow disabling lockout for development/testing
        if getattr(settings, "DISABLE_ACCOUNT_LOCKOUT", False):
            return  # Skip lockout logic completely when disabled

        with transaction.atomic():
            locked = type(self).objects.select_for_update().get(pk=self.pk)
            if locked.is_account_locked():
                # Callers check the lock before this, but concurrent failures all pass that check
                # before any holds the row. Decided here, on the locked row, a lock set by the first
                # of them is neither counted against again nor extended by the rest.
                self.failed_login_attempts = locked.failed_login_attempts
                self.account_locked_until = locked.account_locked_until
                return
            locked.failed_login_attempts += 1
            update_fields = ["failed_login_attempts"]

            # Configurable threshold: how many failed attempts before lockout kicks in
            threshold = getattr(settings, "ACCOUNT_LOCKOUT_THRESHOLD", 1)
            if locked.failed_login_attempts >= threshold:
                # Progressive lockout delays: 5min → 15min → 30min → 1hr → 2hr → 4hr
                lockout_delays = [5, 15, 30, 60, 120, 240]  # minutes
                step = min(locked.failed_login_attempts - threshold, len(lockout_delays) - 1)
                locked.account_locked_until = timezone.now() + timedelta(minutes=lockout_delays[step])
                update_fields.append("account_locked_until")

            locked.save(update_fields=update_fields)
            if "account_locked_until" in update_fields:
                locked._audit_account_locked(source)

        self.failed_login_attempts = locked.failed_login_attempts
        self.account_locked_until = locked.account_locked_until

    def _audit_account_locked(self, source: str = "login") -> None:
        """Record that failed sign-ins locked this account (best effort, in its own savepoint)."""
        from apps.audit.services import (  # noqa: PLC0415  # Function-level cross-app import (ADR-0007)
            AccountEventData,
            AuthenticationAuditService,
        )

        with best_effort_atomic(logger=logger, scope="Auth", message="Could not audit an account lockout"):
            AuthenticationAuditService.log_account_locked(
                AccountEventData(
                    user=self,
                    trigger_reason="failed_login_threshold",
                    failed_attempts=self.failed_login_attempts,
                    metadata={
                        "locked_until": self.account_locked_until.isoformat() if self.account_locked_until else "",
                        "source": source,
                    },
                )
            )

    def reset_failed_login_attempts(self) -> None:
        """Reset failed login attempts and unlock account"""
        self.failed_login_attempts = 0
        self.account_locked_until = None
        self.save(update_fields=["failed_login_attempts", "account_locked_until"])

    def get_lockout_remaining_time(self) -> int:
        """Get remaining lockout time in minutes, 0 if not locked"""
        if not self.is_account_locked() or not self.account_locked_until:
            return 0

        remaining = self.account_locked_until - timezone.now()
        return max(0, int(remaining.total_seconds() / 60))

    def clean(self) -> None:
        """Validate user data"""
        super().clean()

    def get_staff_role_display_name(self) -> str:
        """Get display name for staff role (custom implementation)"""
        if not self.staff_role:
            return str(_("Customer User"))

        role_map = {
            "admin": _("System Administrator"),
            "support": _("Support Agent"),
            "billing": _("Billing Staff"),
            "manager": _("Manager"),
        }

        return str(role_map.get(self.staff_role, self.staff_role))

    # Two-factor authentication properties
    @property
    def two_factor_secret(self) -> str:
        """Get decrypted 2FA secret"""
        if not self._two_factor_secret:
            return ""

        return decrypt_model_secret(self, "_two_factor_secret", self._two_factor_secret)

    @two_factor_secret.setter
    def two_factor_secret(self, value: str) -> None:
        """Set encrypted 2FA secret"""
        if value:
            self._two_factor_secret = encrypt_model_secret(self, "_two_factor_secret", value)
        else:
            self._two_factor_secret = ""  # nosec B105

    def generate_backup_codes(self) -> list[str]:
        """Generate new backup codes and store hashed versions"""
        # Generate plain text codes
        codes = generate_backup_codes(count=8)

        # Store hashed versions
        hashed_codes = [hash_backup_code(code) for code in codes]
        self.backup_tokens = hashed_codes
        self.save(update_fields=["backup_tokens"])

        # Return plain text codes for user to save (only time they see them)
        return codes

    def has_backup_codes(self) -> bool:
        """Check if user has unused backup codes"""
        return len(self.backup_tokens) > 0

    # MFA alias properties for API compatibility
    @property
    def mfa_enabled(self) -> bool:
        """Alias for two_factor_enabled - for MFA API compatibility"""
        return self.two_factor_enabled


class UserCredentialVersion(models.Model):
    """Keep session revocation state outside ordinary user saves."""

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="credential_version")
    version = models.PositiveIntegerField(default=0)


class CustomerMembership(TransactionalSaveModel):
    """
    Junction table for user-customer relationships with roles.
    Aligns with PostgreSQL customer_membership table.
    """

    # PostgreSQL-aligned role choices
    CUSTOMER_ROLE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("owner", _("Owner")),  # Full control of customer organization
        ("billing", _("Billing")),  # Invoices, payments, billing info
        ("tech", _("Technical")),  # Service management, support tickets
        ("viewer", _("Viewer")),  # Read-only access
    )

    customer = models.ForeignKey("customers.Customer", on_delete=models.CASCADE, related_name="memberships")
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="customer_memberships",  # Use consistent related name
    )

    # Role within this customer organization
    role = models.CharField(
        max_length=20, choices=CUSTOMER_ROLE_CHOICES, help_text=_("User role within this customer organization")
    )

    # Primary customer flag (replaces User.primary_customer)
    is_primary = models.BooleanField(
        default=False, help_text=_("Primary customer for this user (used for default context)")
    )

    # Active membership flag (allows deactivating without deleting)
    is_active = models.BooleanField(default=True, help_text=_("Whether this membership is currently active"))

    # ===============================================================================
    # NOTIFICATION PREFERENCES (Enhanced CustomerMembership)
    # ===============================================================================

    # Email Notifications
    email_billing = models.BooleanField(default=True, verbose_name=_("Email billing notifications"))
    email_technical = models.BooleanField(default=True, verbose_name=_("Email technical notifications"))
    email_marketing = models.BooleanField(default=False, verbose_name=_("Email marketing notifications"))

    # Notification Language
    notification_language = models.CharField(
        max_length=5,
        choices=[("ro", "Română"), ("en", "English")],
        default="ro",
        verbose_name=_("Notification language"),
    )

    # Contact preferences
    preferred_contact_method = models.CharField(
        max_length=20,
        choices=[
            ("email", _("Email")),
            ("phone", _("Phone")),
            ("both", _("Email and phone")),
        ],
        default="email",
        verbose_name=_("Preferred contact method"),
    )

    # Audit
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="granted_memberships")

    class Meta:
        db_table = "user_customer_memberships"
        unique_together: ClassVar[tuple[tuple[str, ...], ...]] = (("customer", "user"),)
        verbose_name = _("Customer Membership")
        verbose_name_plural = _("Customer Memberships")
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["user", "is_primary"]),  # Fast primary lookup
            models.Index(fields=["customer", "role"]),  # Role-based queries
            models.Index(fields=["user", "created_at"]),  # User history
        )

    def __str__(self) -> str:
        primary_flag = " (Primary)" if self.is_primary else ""
        return f"{self.user.email} → {self.customer.name} ({self.get_role_display_name()}){primary_flag}"

    def get_role_display_name(self) -> str:
        """Get role display (custom implementation)"""
        role_map = {
            "owner": _("Owner"),
            "billing": _("Billing"),
            "tech": _("Technical"),
            "viewer": _("Viewer"),
        }
        return str(role_map.get(self.role, self.role))


# Remove the old UserCustomerAccess model - will be handled by migration
# This will be replaced by CustomerMembership above


class UserProfile(models.Model):
    """Extended user profile information"""

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")

    # Language specific
    preferred_language = models.CharField(
        max_length=5, choices=[("en", _("English")), ("ro", _("Romanian"))], default="", blank=True
    )

    # Preferences
    timezone = models.CharField(max_length=50, default="", blank=True, validators=[validate_timezone])
    date_format = models.CharField(
        max_length=20,
        choices=DATE_FORMAT_CHOICES,
        default="",
        blank=True,
    )

    # Notifications
    email_notifications = models.BooleanField(default=True)
    sms_notifications = models.BooleanField(default=False)
    marketing_emails = models.BooleanField(default=False)

    # Emergency contact
    emergency_contact_name = models.CharField(max_length=100, blank=True)
    emergency_contact_phone = models.CharField(max_length=20, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "user_profiles"
        verbose_name = _("User Profile")
        verbose_name_plural = _("User Profiles")

    def __str__(self) -> str:
        return f"Profile for {self.user.email}"


class UserLoginLog(models.Model):
    """Track user login attempts for security"""

    LOGIN_STATUS_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("success", _("Success")),
        ("failed_password", _("Failed Password")),
        ("failed_2fa", _("Failed 2FA")),
        ("failed_user_not_found", _("Failed User Not Found")),
        ("account_locked", _("Account Locked")),
        ("account_disabled", _("Account Disabled")),
        ("password_reset_completed", _("Password Reset Completed")),
        ("account_lockout_reset", _("Account Lockout Reset")),
        ("password_reset_failed", _("Password Reset Failed")),
    )

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="login_logs",
        null=True,  # Allow null for failed logins of non-existent users
    )

    # Login details
    timestamp = models.DateTimeField(auto_now_add=True)
    ip_address = models.GenericIPAddressField()
    user_agent = models.TextField()
    status = models.CharField(max_length=30, choices=LOGIN_STATUS_CHOICES)

    # Geographic info (optional)
    country = models.CharField(max_length=100, blank=True)
    city = models.CharField(max_length=100, blank=True)

    class Meta:
        db_table = "user_login_logs"
        verbose_name = _("User Login Log")
        verbose_name_plural = _("User Login Logs")
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["user", "timestamp"]),
            models.Index(fields=["ip_address", "timestamp"]),
            models.Index(fields=["status", "timestamp"]),
        )

    def __str__(self) -> str:
        user_display = self.user.email if self.user else "Unknown User"
        return f"{user_display} - {self.status} at {self.timestamp}"


# ===============================================================================
# API TOKEN MODEL (ADR-0031 Gaps 2-6)
# ===============================================================================


class APIToken(models.Model):
    """
    Hashed API token with multi-token support, expiry, and usage tracking.

    Replaces DRF's built-in ``rest_framework.authtoken.Token`` which stores
    tokens in plaintext and enforces one token per user (OneToOneField).

    Security properties:
    - Tokens are SHA-256 hashed at rest — a DB dump does not expose raw keys
    - Raw key is returned ONCE at creation and never stored
    - Multiple tokens per user for per-script/per-device isolation
    - Optional expiry with ``expires_at``
    - Usage tracking via ``last_used_at`` (throttled to avoid write-per-request)

    See ADR-0031 and issue #77 for full context.
    """

    TOKEN_BYTE_LENGTH = 20  # 20 bytes = 40 hex chars, same entropy as DRF authtoken
    LAST_USED_UPDATE_INTERVAL = timedelta(minutes=5)

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="api_tokens",
    )
    key_hash = models.CharField(
        max_length=64,
        unique=True,
        db_index=True,
        help_text=_("SHA-256 hex digest of the raw token key."),
    )
    key_prefix = models.CharField(
        max_length=8,
        help_text=_("First 8 characters of the raw key, for identification without exposing the full token."),
    )
    name = models.CharField(
        max_length=100,
        default="default",
        help_text=_("Human-readable label for this token (e.g. 'ci-pipeline', 'monitoring-script')."),
    )
    description = models.TextField(
        blank=True,
        help_text=_("Optional longer description of this token's purpose."),
    )
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("When this token expires. Null means no expiry."),
    )
    last_used_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text=_("Last time this token was used for authentication. Updated at most every 5 minutes."),
    )
    # default=timezone.now (not auto_now_add) so the DRF-token data migration can
    # preserve the original creation timestamps — auto_now_add overrides any
    # explicitly assigned value in bulk_create. editable=False keeps it off forms/admin.
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        db_table = "users_api_tokens"
        verbose_name = _("API Token")
        verbose_name_plural = _("API Tokens")
        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=["user", "created_at"]),
            # #246: the daily purge (users/tasks.py — filter(expires_at__lte=now))
            # scanned the whole table; this index turns it into a range scan and is the
            # unbounded query that actually needed serving.
            #
            # Deliberately NO (user, expires_at) composite for the other #246 candidate
            # (the per-user cap check, users/services.py — filter(user=...) + a
            # null-OR-future disjunction). Two independent EXPLAIN experiments:
            # - PG16 @ 20k rows: identical plan and cost with or without it (the OR arm
            #   stays out of the Index Cond; the user-prefix seek is all it provides).
            # - PG16 @ 200k rows: the COUNT can go Index-Only on the composite vs a
            #   plain user-index seek + heap filter without it.
            # The benefit is real at scale but marginal and contingent (index-only
            # needs a fresh visibility map; the heap filter touches per-user rows =
            # live cap + expired-but-unpurged accumulation, small under a functioning
            # purge — the (expires_at) index above is what keeps the purge working).
            # Kept simple now; if production EXPLAIN ever shows the cap check or the
            # staff token listing hurting, re-add it CONCURRENTLY with that evidence.
            # The plan tests pin this decision at the real query statements.
            models.Index(fields=["expires_at"], name="apitoken_expires_at_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.key_prefix}\u2026) \u2014 {self.user}"

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return timezone.now() >= self.expires_at

    @staticmethod
    def generate_key() -> str:
        """Generate a cryptographically random 40-character hex token."""
        return secrets.token_hex(APIToken.TOKEN_BYTE_LENGTH)

    @staticmethod
    def hash_key(raw_key: str) -> str:
        """Return the SHA-256 hex digest of a raw token key."""
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class UserSession(models.Model):
    """Map persisted authenticated sessions to their owner for revocation.

    The session store writes a row when a session's key or user changes, not on every
    save; `reconcile_session_index` repairs rows a worker missed (#553). A session
    outlives a hard-deleted user (Django only anonymises the request), so the reference
    carries no database constraint: with one, that browser's next request would fail at
    commit instead of being redirected to login. The ORM still cascades on user deletion.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="session_index", db_constraint=False
    )
    session_key = models.CharField(max_length=40, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)


class PortalSession(models.Model):
    """A customer's portal session, owned and enforced by Platform (ADR-0017 section 5).

    The portal sends the row's id in every signed request; Platform refuses a row that is
    revoked, past either deadline, or whose credential snapshot no longer matches the user's
    session hash. A password or second-factor change therefore ends every other session at its
    next request, without a hook at each place a credential changes.
    """

    # Each tier's lifetimes live in apps.users.session_policy, and nowhere else.
    TIER_STANDARD = "standard"
    TIER_REMEMBER = "remember"
    TIER_CUSTOMER_VIEW = "customer_view"
    TIER_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        (TIER_STANDARD, _("Standard")),
        (TIER_REMEMBER, _("Remembered")),
        (TIER_CUSTOMER_VIEW, _("Customer view")),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="portal_sessions")
    tier = models.CharField(max_length=16, choices=TIER_CHOICES, default=TIER_STANDARD)
    credential_snapshot = models.CharField(max_length=64)
    last_seen_at = models.DateTimeField()
    idle_deadline = models.DateTimeField()
    expires_at = models.DateTimeField()
    # The time of the last password (and second factor) check; the 300 s re-check reads it later.
    reauth_at = models.DateTimeField(null=True, blank=True)
    # The time of the last check made on the confirm page, never by login: a secret or an allowlist write
    # needs its window to come from one (#787, ADR-0017 amendment).
    confirmed_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(max_length=32, blank=True, default="")
    ip_digest = models.CharField(max_length=16, blank=True, default="")
    ua_digest = models.CharField(max_length=16, blank=True, default="")
    ua_label = models.CharField(max_length=80, blank=True, default="")
    # Customer view (ADR-0065): a staff member's scoped, read-only session as one customer member.
    viewed_as_customer_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="customer_view_sessions"
    )
    customer_view_customer = models.ForeignKey(
        "customers.Customer", on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    customer_view_grant = models.OneToOneField(
        "users.CustomerViewGrant", on_delete=models.SET_NULL, null=True, blank=True, related_name="portal_session"
    )
    staff_credential_snapshot = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "user_portal_sessions"
        db_table_comment = (
            "Customer portal sessions; Platform checks the row, its deadlines and its credential "
            "snapshot on every signed portal request."
        )
        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=["user", "revoked_at"], name="idx_portal_session_user_live"),
            models.Index(fields=["expires_at"], name="idx_portal_session_expires"),
            # The hourly sweep's three conditions, each on its own index.
            models.Index(fields=["idle_deadline"], name="idx_portal_session_idle"),
            models.Index(fields=["revoked_at"], name="idx_portal_session_revoked"),
        ]

    def __str__(self) -> str:
        return f"PortalSession {self.pk} ({self.tier})"


class CustomerViewGrant(models.Model):
    """A one-time, 60-second permission to open one customer view (ADR-0065).

    Only the SHA-256 digest of the code is stored. Consuming it is a conditional update, so two
    redemptions of one code cannot both succeed.
    """

    REASON_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("support_request", _("Support request")),
        ("incident_investigation", _("Incident investigation")),
        ("account_assistance", _("Account assistance")),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code_digest = models.CharField(max_length=64, unique=True)
    staff = models.ForeignKey(User, on_delete=models.CASCADE, related_name="customer_view_grants_issued")
    target = models.ForeignKey(User, on_delete=models.CASCADE, related_name="customer_view_grants_received")
    customer = models.ForeignKey("customers.Customer", on_delete=models.CASCADE, related_name="+")
    # The staff console session that issued it; the customer view lives only while it does.
    staff_session_key = models.CharField(max_length=40)
    staff_credential_snapshot = models.CharField(max_length=64)
    target_credential_snapshot = models.CharField(max_length=64)
    reason_category = models.CharField(max_length=32, choices=REASON_CHOICES)
    reason = models.TextField()
    ticket_reference = models.CharField(max_length=100, blank=True, default="")
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)
    voided_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "user_customer_view_grants"
        db_table_comment = (
            "One-time grants a staff member redeems to open a read-only customer view in the portal; "
            "only the code's SHA-256 digest is kept."
        )
        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=["staff", "created_at"], name="idx_cv_grant_staff_created"),
        ]

    def __str__(self) -> str:
        return f"CustomerViewGrant {self.pk}"


# Import MFA models to ensure they're recognized by Django
