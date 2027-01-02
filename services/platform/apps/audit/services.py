from __future__ import annotations

import contextlib
import functools
import hashlib
import hmac
import itertools
import json
import logging
import os
import re
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from decimal import Decimal
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, TypedDict

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.db import models, transaction
from django.db.models import Exists, F, OuterRef, Q
from django.utils import timezone

from apps.billing.currency_service import default_selling_currency
from apps.common import audit_failures
from apps.common.cui_validator import is_romanian_cui
from apps.common.localisation import normalize_country_code
from apps.common.request_ip import get_safe_client_ip
from apps.common.types import EmailAddress, Err, Ok, Result
from apps.notifications import delivery as email_delivery
from apps.settings.services import SettingsService
from apps.tickets.models import Ticket  # Import for GDPR data export

from .actor_context import current_actor
from .classification import classify
from .export_files import delete_export_file, write_export_file
from .models import (
    AuditAlert,
    AuditEvent,
    AuditIntegrityCheck,
    AuditRetentionPolicy,
    AuditSearchQuery,
    ComplianceLog,
    CookieConsent,
    DataExport,
    audit_mutation_allowed,
)
from .person_events import (
    ANONYMIZED_EMAIL_DOMAIN,
    ANONYMIZED_EMAIL_PREFIX,
    ErasureSubject,
    ErasureWrites,
    capture_subject,
    compliance_logs_concerning,
    erasure_in_progress,
    events_about,
    events_concerning,
    is_anonymized_placeholder,
    proofs_concerning,
    remove_compliance_identity,
    remove_identity,
)
from .session_digest import digest_session_identifiers, session_key_digest

# Constants for audit operations
ONE_HOUR_SECONDS = 3600  # 1 hour in seconds for gap detection
_DEFAULT_HIGH_COMPLEXITY_FILTER_THRESHOLD = 5  # Number of filters that indicate high complexity
HIGH_COMPLEXITY_FILTER_THRESHOLD = _DEFAULT_HIGH_COMPLEXITY_FILTER_THRESHOLD
MIN_SEARCH_QUERY_LENGTH = 2  # Minimum length for search queries

# Business logic constants
HIGH_VALUE_PLAN_THRESHOLD_RON = 500  # 500 in the default selling currency, which legacy plan prices use
SERVER_OVERLOAD_THRESHOLD_PERCENT = 85  # 85% resource usage threshold
LONG_RUNNING_TASK_THRESHOLD_SECONDS = 1800  # 30 minutes (1800 seconds)

# Webhook health and reliability constants
_DEFAULT_WEBHOOK_HEALTHY_RESPONSE_THRESHOLD = 300  # HTTP status < 300 indicates healthy endpoint
WEBHOOK_HEALTHY_RESPONSE_THRESHOLD = _DEFAULT_WEBHOOK_HEALTHY_RESPONSE_THRESHOLD
WEBHOOK_FAST_RESPONSE_THRESHOLD_MS = 1000  # < 1000ms is considered fast response
WEBHOOK_MEDIUM_RESPONSE_THRESHOLD_MS = 3000  # < 3000ms is considered medium response
_DEFAULT_WEBHOOK_MAX_RETRY_THRESHOLD = 5  # Maximum retry attempts before failure
WEBHOOK_MAX_RETRY_THRESHOLD = _DEFAULT_WEBHOOK_MAX_RETRY_THRESHOLD
_DEFAULT_WEBHOOK_SUSPICIOUS_RETRY_THRESHOLD = 3  # Retry count indicating suspicious behavior
WEBHOOK_SUSPICIOUS_RETRY_THRESHOLD = _DEFAULT_WEBHOOK_SUSPICIOUS_RETRY_THRESHOLD


def get_high_complexity_filter_threshold() -> int:
    """Get high complexity filter threshold from SettingsService (runtime)."""
    return SettingsService.get_integer_setting(
        "audit.high_complexity_filter_threshold", _DEFAULT_HIGH_COMPLEXITY_FILTER_THRESHOLD
    )


def get_webhook_healthy_response_threshold() -> int:
    """Get webhook healthy response threshold from SettingsService (runtime)."""
    return SettingsService.get_integer_setting(
        "audit.webhook_healthy_response_threshold", _DEFAULT_WEBHOOK_HEALTHY_RESPONSE_THRESHOLD
    )


def get_webhook_max_retry_threshold() -> int:
    """Get webhook max retry threshold from SettingsService (runtime)."""
    return SettingsService.get_integer_setting(
        "audit.webhook_max_retry_threshold", _DEFAULT_WEBHOOK_MAX_RETRY_THRESHOLD
    )


def get_webhook_suspicious_retry_threshold() -> int:
    """Get webhook suspicious retry threshold from SettingsService (runtime)."""
    return SettingsService.get_integer_setting(
        "audit.webhook_suspicious_retry_threshold", _DEFAULT_WEBHOOK_SUSPICIOUS_RETRY_THRESHOLD
    )


# Type definitions for security audit service
class RateLimitEventData(TypedDict):
    """Rate limit event data structure for security auditing."""

    endpoint: str
    ip_address: str
    user_agent: str
    rate_limit_key: str
    rate_limit_rate: str


"""
Audit services for PRAHO Platform
Centralized audit logging for Romanian compliance and security.
"""


class AuditJSONEncoder(json.JSONEncoder):
    """
    Custom JSON encoder for audit system metadata serialization.

    Handles common Django and Python types that are not serializable by default:
    - UUID objects (convert to string)
    - datetime objects (convert to ISO format)
    - Decimal objects (convert to string to preserve precision)
    - Model instances (convert to string representation)
    """

    def default(self, obj: Any) -> Any:
        """Convert non-serializable objects to JSON-serializable formats"""
        if isinstance(obj, uuid.UUID | Decimal):
            return str(obj)  # A Decimal keeps its precision as a string
        elif isinstance(obj, datetime):
            return obj.isoformat()
        elif isinstance(obj, set | frozenset):
            return sorted(obj, key=lambda item: (type(item).__name__, str(item)))
        elif hasattr(obj, "pk"):  # Django model instance
            return f"{obj.__class__.__name__}(pk={obj.pk})"
        elif hasattr(obj, "__dict__"):  # Generic object with attributes
            return str(obj)

        # Let the base class handle other types or raise TypeError
        return super().default(obj)


def _unserializable_tag(value: Any) -> str:
    """What stands in the evidence for a value that cannot be stored: its type and a short repr."""
    try:
        shown = repr(value)
    except Exception:
        shown = "<repr failed>"
    return f"<unserializable {type(value).__name__}: {shown[:120]}>"


def _serialize_value(value: Any, depth: int = 0) -> Any:
    """JSON-safe copy of ``value``; only the part that cannot be encoded is replaced by a tag."""
    try:
        return json.loads(json.dumps(value, cls=AuditJSONEncoder, ensure_ascii=False))
    except (TypeError, ValueError, RecursionError):
        pass
    if depth < _MAX_SALVAGE_DEPTH:
        if isinstance(value, dict):
            return {str(key): _serialize_value(item, depth + 1) for key, item in value.items()}
        if isinstance(value, list | tuple):
            return [_serialize_value(item, depth + 1) for item in value]
    return _unserializable_tag(value)


_MAX_SALVAGE_DEPTH = 6


def serialize_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """
    Safely serialize metadata dictionary for JSONField storage.

    Pre-processes the metadata to convert non-serializable objects using our custom encoder
    before storing in the database. When the whole dictionary cannot be encoded, each value is
    tried on its own and only the offending one is replaced by a tag naming its type, so one
    bad value no longer costs the rest of the evidence.

    Args:
        metadata: Raw metadata dictionary that may contain non-serializable objects

    Returns:
        Serializable metadata dictionary safe for JSONField
    """
    if not metadata:
        return {}

    try:
        # Use our custom encoder to serialize and then deserialize
        # This ensures all objects are converted to serializable forms
        serialized_json = json.dumps(metadata, cls=AuditJSONEncoder, ensure_ascii=False)
        result: dict[str, Any] = json.loads(serialized_json)
        return result
    except (TypeError, ValueError, RecursionError) as e:
        logger.error(f"🔥 [Audit] Failed to serialize metadata as a whole, salvaging value by value: {e}")
        salvaged = {str(key): _serialize_value(value) for key, value in metadata.items()}
        bad_keys = sorted(key for key, value in salvaged.items() if "<unserializable " in json.dumps(value))
        salvaged["serialization_error"] = str(e)
        salvaged["unserializable_keys"] = bad_keys
        return salvaged


if TYPE_CHECKING:
    from apps.domains.models import Registrar
    from apps.products.models import ProductPrice
    from apps.users.models import User
else:
    User = get_user_model()


class ExportScope(TypedDict):
    """Type definition for GDPR export scope configuration"""

    include_profile: bool
    include_customers: bool
    include_billing: bool
    include_tickets: bool
    include_audit_logs: bool
    include_sessions: bool
    format: str


class AuditEventType(TypedDict):
    """Type definition for audit event types"""

    event_type: str
    category: str
    severity: str
    description: str


class ComplianceReport(TypedDict):
    """Type definition for compliance reports"""

    report_type: str
    period_start: str
    period_end: str
    user_email: EmailAddress
    status: str
    violations: list[dict[str, Any]]


class ConsentHistoryEntry(TypedDict):
    """Type definition for consent history entries"""

    timestamp: str
    action: str
    description: str
    status: str
    evidence: dict[str, Any]


@dataclass
class AuditContext:
    """Parameter object for audit event context information"""

    user: User | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    request_id: str | None = None
    session_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    actor_type: str = "user"


def actor_context(**fields: Any) -> AuditContext:
    """A context for the user acting now, or for the system when nobody is.

    For receivers, which see the row that changed and not who changed it: the user and the
    actor type are filled together, so an event never names a user and calls it "system".
    """
    actor = current_actor()
    return AuditContext(user=actor, actor_type="user" if actor else "system", **fields)


def _with_user(context: AuditContext | None, user: User | None) -> AuditContext:
    """The context a helper writes with: the caller's, with ``user`` filled in when it names nobody.

    A helper given both used to ignore ``user`` whenever a context came along, so a note's author
    was lost (row 41). A context that already names a user keeps it: it was built from the
    request or the current actor, which is who acted, and ``user`` may well be the subject. The
    caller's context is copied, never changed: callers reuse their context objects.
    """
    if context is None:
        return AuditContext(user=user)
    if user is None or context.user is not None:
        return context
    return replace(context, user=user)


@dataclass
class AuditEventData:
    """
    Parameter object for audit event data

    Supports models with both integer and UUID primary keys.
    The content_object.pk will be converted to string representation
    to handle mixed primary key types in the audit system.
    """

    event_type: str
    content_object: Any | None = None  # Any Django model instance
    old_values: dict[str, Any] | None = None
    new_values: dict[str, Any] | None = None
    description: str = ""
    # Event-specific facts the action alone cannot say (see classification.classify): a coupon
    # update that cancels, a setting that is sensitive. None means "as the action classifies".
    severity: str | None = None
    is_sensitive: bool | None = None


@dataclass
class TwoFactorAuditRequest:
    """Parameter object for 2FA audit events.

    `user` is the account the event is about. `actor` is who acted, when that is someone else (an
    administrator resetting the account); a context with actor_type "system" records no actor.
    """

    event_type: str
    user: User
    context: AuditContext = field(default_factory=AuditContext)
    description: str = ""
    actor: User | None = None


@dataclass
class ComplianceEventRequest:
    """Parameter object for compliance events"""

    compliance_type: str
    reference_id: str
    description: str
    user: User | None = None
    status: str = "success"
    evidence: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuthenticationEventData:
    """Parameter object for authentication event data"""

    user: User
    request: Any = None
    ip_address: str | None = None
    user_agent: str | None = None
    session_key: str | None = None
    authentication_method: str = "password"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LoginFailureEventData:
    """Parameter object for login failure event data"""

    email: str | None = None
    user: User | None = None
    request: Any = None
    ip_address: str | None = None
    user_agent: str | None = None
    failure_reason: str = "invalid_credentials"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LogoutEventData:
    """Parameter object for logout event data"""

    user: User
    logout_reason: str = "manual"
    request: Any = None
    ip_address: str | None = None
    user_agent: str | None = None
    session_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AccountEventData:
    """Parameter object for account-related event data (lockout, session rotation)"""

    user: User
    trigger_reason: str
    request: Any = None
    ip_address: str | None = None
    failed_attempts: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SessionRotationEventData:
    """Parameter object for session rotation event data"""

    user: User
    reason: str
    request: Any = None
    old_session_key: str | None = None
    new_session_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class BusinessEventData:
    """Parameter object for business transaction event data"""

    event_type: str
    business_object: Any  # Invoice, Payment, Order, etc.
    user: User | None = None
    context: AuditContext | None = None
    old_values: dict[str, Any] | None = None
    new_values: dict[str, Any] | None = None
    description: str | None = None


logger = logging.getLogger(__name__)

# A completed GDPR export can be downloaded for this many days, then its file is deleted.
EXPORT_DOWNLOAD_DAYS = 7


class AuthenticationAuditService:
    """
    🔐 Specialized authentication audit service

    Features:
    - Rich metadata capture for security analysis
    - Session-level security event monitoring
    - Support for different authentication methods
    - Geographic and temporal analysis data
    - Failed login attempt tracking
    - Account lockout event logging
    """

    @staticmethod
    def log_login_success(event_data: AuthenticationEventData) -> AuditEvent:
        """
        Log successful login event with comprehensive metadata

        Args:
            event_data: Authentication event data containing user and context info
        """
        # Extract context from request if provided
        if event_data.request:
            event_data.ip_address = event_data.ip_address or get_safe_client_ip(event_data.request)
            event_data.user_agent = event_data.user_agent or event_data.request.META.get("HTTP_USER_AGENT", "")
            event_data.session_key = event_data.session_key or event_data.request.session.session_key

        # Build comprehensive metadata
        auth_metadata = {
            "authentication_method": event_data.authentication_method,
            "login_timestamp": timezone.now().isoformat(),
            "user_id": str(event_data.user.id),
            "user_email": event_data.user.email,
            "user_staff_status": event_data.user.is_staff,
            "user_2fa_enabled": getattr(event_data.user, "two_factor_enabled", False),
            "previous_login": event_data.user.last_login.isoformat() if event_data.user.last_login else None,
            "failed_attempts_before": getattr(event_data.user, "failed_login_attempts", 0),
            "account_was_locked": getattr(event_data.user, "is_account_locked", lambda: False)(),
            "session_info": {"session_key": event_data.session_key, "session_created": timezone.now().isoformat()},
            **event_data.metadata,
        }

        # Add user agent analysis if available
        if event_data.user_agent:
            auth_metadata["user_agent_info"] = {
                "raw": event_data.user_agent,
                "truncated": event_data.user_agent[:200],  # Prevent excessively long strings
            }

        context = AuditContext(
            user=event_data.user,
            ip_address=event_data.ip_address,
            user_agent=event_data.user_agent,
            session_key=event_data.session_key,
            metadata=auth_metadata,
            actor_type="user",
        )

        audit_event_data = AuditEventData(
            event_type="login_success",
            content_object=event_data.user,
            description=f"Successful login via {event_data.authentication_method} for {event_data.user.email}",
        )

        return AuditService.log_event(audit_event_data, context)

    @staticmethod
    def log_login_failed(failure_data: LoginFailureEventData) -> AuditEvent:
        """
        Log failed login attempt with security-focused metadata

        Args:
            failure_data: Login failure event data containing email, user, and context info
        """
        # Extract context from request if provided
        if failure_data.request:
            failure_data.ip_address = failure_data.ip_address or get_safe_client_ip(failure_data.request)
            failure_data.user_agent = failure_data.user_agent or failure_data.request.META.get("HTTP_USER_AGENT", "")

        # Determine the appropriate action based on failure reason
        action_map = {
            "invalid_password": "login_failed_password",
            "user_not_found": "login_failed_user_not_found",
            "account_locked": "login_failed_account_locked",
            "2fa_verification": "login_failed_2fa",
            "unknown": "login_failed",
        }
        action = action_map.get(failure_data.failure_reason, "login_failed")

        # Build security-focused metadata
        auth_metadata = {
            "failure_reason": failure_data.failure_reason,
            "attempted_email": failure_data.email,
            "attempt_timestamp": timezone.now().isoformat(),
            "security_analysis": {
                "ip_based_attempt": True,
                "user_agent_provided": bool(failure_data.user_agent),
            },
            **failure_data.metadata,
        }

        # Add user context if user exists
        if failure_data.user:
            auth_metadata.update(
                {
                    "user_id": str(failure_data.user.id),
                    "user_exists": True,
                    "user_active": failure_data.user.is_active,
                    "user_staff": failure_data.user.is_staff,
                    "previous_failed_attempts": getattr(failure_data.user, "failed_login_attempts", 0),
                    "account_locked": getattr(failure_data.user, "is_account_locked", lambda: False)(),
                    "user_2fa_enabled": getattr(failure_data.user, "two_factor_enabled", False),
                }
            )
        else:
            auth_metadata.update(
                {
                    "user_exists": False,
                    "attempted_email_format_valid": bool(failure_data.email and "@" in failure_data.email),
                }
            )

        context = AuditContext(
            user=failure_data.user,
            ip_address=failure_data.ip_address,
            user_agent=failure_data.user_agent,
            metadata=auth_metadata,
            actor_type="anonymous" if not failure_data.user else "user",
        )

        audit_event_data = AuditEventData(
            event_type=action,
            content_object=failure_data.user,  # May be None for non-existent users
            description=f"Failed login attempt: {failure_data.failure_reason} for {failure_data.email or 'unknown'}",
        )

        return AuditService.log_event(audit_event_data, context)

    @staticmethod
    def log_logout(logout_data: LogoutEventData) -> AuditEvent:
        """
        Log logout event with session and security context

        Args:
            logout_data: Logout event data containing user and context info
        """
        # Extract context from request if provided
        if logout_data.request:
            logout_data.ip_address = logout_data.ip_address or get_safe_client_ip(logout_data.request)
            logout_data.user_agent = logout_data.user_agent or logout_data.request.META.get("HTTP_USER_AGENT", "")
            logout_data.session_key = logout_data.session_key or getattr(
                logout_data.request.session, "session_key", None
            )

        # Map logout reasons to actions
        action_map = {
            "manual": "logout_manual",
            "session_expired": "logout_session_expired",
            "security_event": "logout_security_event",
            "concurrent_session": "logout_concurrent_session",
        }
        action = action_map.get(logout_data.logout_reason, "logout_manual")

        # Build session and security metadata
        auth_metadata = {
            "logout_reason": logout_data.logout_reason,
            "logout_timestamp": timezone.now().isoformat(),
            "user_id": str(logout_data.user.id),
            "user_email": logout_data.user.email,
            "session_info": {
                "session_key": logout_data.session_key,
                "session_ended": timezone.now().isoformat(),
            },
            "security_context": {
                "user_2fa_enabled": getattr(logout_data.user, "two_factor_enabled", False),
                "logout_triggered_by": logout_data.logout_reason,
            },
            **logout_data.metadata,
        }

        # Add login session duration if available
        if logout_data.user.last_login:
            session_duration = timezone.now() - logout_data.user.last_login
            auth_metadata["session_info"]["duration_seconds"] = int(session_duration.total_seconds())
            auth_metadata["session_info"]["duration_human"] = str(session_duration)

        context = AuditContext(
            user=logout_data.user,
            ip_address=logout_data.ip_address,
            user_agent=logout_data.user_agent,
            session_key=logout_data.session_key,
            metadata=auth_metadata,
            actor_type="user",
        )

        audit_event_data = AuditEventData(
            event_type=action,
            content_object=logout_data.user,
            description=f"User logout: {logout_data.logout_reason} for {logout_data.user.email}",
        )

        return AuditService.log_event(audit_event_data, context)

    @staticmethod
    def log_account_locked(account_data: AccountEventData) -> AuditEvent:
        """
        Log account lockout event with security details

        Args:
            account_data: Account event data containing user and context info
        """
        if account_data.request:
            account_data.ip_address = account_data.ip_address or get_safe_client_ip(account_data.request)

        auth_metadata = {
            "lockout_reason": account_data.trigger_reason,
            "lockout_timestamp": timezone.now().isoformat(),
            "failed_attempts_count": account_data.failed_attempts
            or getattr(account_data.user, "failed_login_attempts", 0),
            "user_id": str(account_data.user.id),
            "security_event": True,
            **account_data.metadata,
        }

        context = AuditContext(
            user=account_data.user, ip_address=account_data.ip_address, metadata=auth_metadata, actor_type="system"
        )

        audit_event_data = AuditEventData(
            event_type="account_locked",
            content_object=account_data.user,
            description=f"Account {account_data.user.pk} locked: {account_data.trigger_reason}",
        )

        return AuditService.log_event(audit_event_data, context)

    @staticmethod
    def log_session_rotation(session_data: SessionRotationEventData) -> AuditEvent:
        """
        Log session rotation events for security tracking

        Args:
            session_data: Session rotation event data containing user and context info
        """
        auth_metadata = {
            "rotation_reason": session_data.reason,
            "rotation_timestamp": timezone.now().isoformat(),
            "user_id": str(session_data.user.id),
            "session_info": {
                "old_session_key": session_data.old_session_key,
                "new_session_key": session_data.new_session_key,
            },
            "security_enhancement": True,
            **session_data.metadata,
        }

        context = AuditContext(
            user=session_data.user,
            ip_address=get_safe_client_ip(session_data.request) if session_data.request else None,
            session_key=session_data.new_session_key,
            metadata=auth_metadata,
            actor_type="system",
        )

        audit_event_data = AuditEventData(
            event_type="session_rotation",
            content_object=session_data.user,
            description=f"Session rotated for {session_data.user.email}: {session_data.reason}",
        )

        return AuditService.log_event(audit_event_data, context)


class UnregisteredAuditActionError(ValueError):
    """An audit event was written with an action AuditEvent.ACTION_CHOICES does not list."""


def _check_registered_action(action: str) -> None:
    """Refuse (under test) or shout about (in production) an action nobody registered.

    No database constraint: the list grows too often for a migration per action. The AST guard
    in tests/audit/test_audit_action_vocabulary.py catches a new writer before it ships; this
    catches the one the guard cannot see (a name built at runtime). In production the event is
    still written, because a mislabelled event is better evidence than none.
    """
    if action in _registered_actions():
        return
    if getattr(settings, "TESTING", False):
        raise UnregisteredAuditActionError(f"Audit action {action!r} is not in AuditEvent.ACTION_CHOICES")
    logger.error("🔥 [Audit] Unregistered audit action %r was written; add it to AuditEvent.ACTION_CHOICES", action)


@functools.cache
def _registered_actions() -> frozenset[str]:
    return frozenset(value for value, _label in AuditEvent.ACTION_CHOICES)


class AuditService:
    """Centralized audit logging service"""

    @staticmethod
    def log_event(event_data: AuditEventData, context: AuditContext | None = None) -> AuditEvent:
        """
        🔐 Log an audit event with full context and automatic categorization

        Args:
            event_data: AuditEventData containing event information
            context: AuditContext containing user and request context (optional)
        """
        # No context names whoever is acting now, or nobody (a receiver that passes none).
        if context is None:
            context = AuditContext(user=current_actor())

        _check_registered_action(event_data.event_type)

        try:
            # An event about no particular object has none. Filing it under the actor (or user 1
            # with no actor) made every object-less event look like an event about that person.
            content_type: ContentType | None = None
            object_id = ""
            if event_data.content_object:
                content_type = ContentType.objects.get_for_model(event_data.content_object)
                # Convert primary key to string to handle both integers and UUIDs
                object_id = str(event_data.content_object.pk)

            # Safely serialize metadata before storing
            serialized_metadata = serialize_metadata(context.metadata)

            # One classifier, fed by the action alone. Metadata is evidence, never an instruction:
            # a key named "category" or "severity" in it used to override the classification.
            classification = classify(
                event_data.event_type, severity=event_data.severity, is_sensitive=event_data.is_sensitive
            )
            category = classification.category
            severity = classification.severity
            is_sensitive = classification.is_sensitive
            requires_review = classification.requires_review

            # A usable session key never reaches the row, its exports or the SIEM (ADR-0043): the
            # column and every identifier in the description, metadata and values become digests.
            # Before the INSERT, so the integrity MAC stamped in pre_save covers the digests.
            session_key, description, serialized_metadata, old_values, new_values = digest_session_identifiers(
                session_key=context.session_key,
                description=event_data.description,
                metadata=serialized_metadata,
                # #385: raw Decimal/datetime/lazy-proxy values must be coerced before the
                # JSONField INSERT - an unserializable evidence dict would kill the event.
                old_values=serialize_metadata(event_data.old_values or {}),
                new_values=serialize_metadata(event_data.new_values or {}),
            )

            # Create audit event with categorization
            audit_event = AuditEvent.objects.create(
                user=context.user,
                actor_type=context.actor_type,
                action=event_data.event_type,
                category=category,
                severity=severity,
                is_sensitive=is_sensitive,
                requires_review=requires_review,
                content_type=content_type,
                object_id=object_id,
                old_values=old_values,
                new_values=new_values,
                description=description,
                ip_address=context.ip_address,
                user_agent=context.user_agent or "",
                # Never invented: a request id that no request carried would look like one that did.
                request_id=context.request_id or "",
                session_key=session_key,
                metadata=serialized_metadata,
            )

            logger.info(
                f"✅ [Audit] {event_data.event_type} event logged for "
                f"{f'user {context.user.pk}' if context.user else 'System'} ({category}/{severity})"
            )

            return audit_event

        except Exception as e:
            logger.error(f"🔥 [Audit] Failed to log event {event_data.event_type}: {e}")
            audit_failures.mark(e)
            raise

    @staticmethod
    def log_simple_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        *,
        user: Any | None = None,
        content_object: Any | None = None,
        description: str = "",
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        ip_address: str | None = None,
        actor_type: str = "user",
        severity: str | None = None,
        is_sensitive: bool | None = None,
    ) -> AuditEvent:
        """
        🔐 Simplified audit logging method (DRY helper)

        This method provides a simpler interface for audit logging while maintaining
        the proper data structure requirements internally.

        Args:
            event_type: Type of event being logged
            user: User who performed the action (None for system actions)
            content_object: Django model instance being audited
            description: Human-readable description
            old_values: Previous values (for updates)
            new_values: New values (for updates)
            metadata: Additional metadata
            ip_address: IP address of the actor
            actor_type: Type of actor ("user", "system", "admin", etc.)
            severity: This event's severity when the action alone does not say (see classify)
            is_sensitive: Whether this event is sensitive when the action alone does not say

        Returns:
            AuditEvent: The created audit event
        """
        event_data = AuditEventData(
            event_type=event_type,
            content_object=content_object,
            description=description,
            old_values=old_values,
            new_values=new_values,
            severity=severity,
            is_sensitive=is_sensitive,
        )

        # A user event with no user names whoever is acting now; an explicit system event stays one.
        if user is None and actor_type == "user":
            user = current_actor()
        context = AuditContext(
            user=user,
            actor_type=actor_type,
            ip_address=ip_address,
            metadata=metadata or {},
        )

        return AuditService.log_event(event_data, context)

    @staticmethod
    def _get_action_category(action: str) -> str:
        """Category of an action (see ``classification.classify``)."""
        return classify(action).category

    @staticmethod
    def _get_action_severity(action: str) -> str:
        """Severity of an action (see ``classification.classify``)."""
        return classify(action).severity

    @staticmethod
    def _is_action_sensitive(action: str) -> bool:
        """Whether an action involves sensitive data (see ``classification.classify``)."""
        return classify(action).is_sensitive

    @staticmethod
    def _requires_review(action: str) -> bool:
        """Whether an action needs manual review (see ``classification.classify``)."""
        return classify(action).requires_review

    @staticmethod
    def log_2fa_event(request: TwoFactorAuditRequest) -> AuditEvent:
        """
        🔐 Log 2FA-specific audit event with enhanced categorization

        Supported event types:
        - 2fa_enabled, 2fa_disabled, 2fa_admin_reset
        - 2fa_backup_codes_generated, 2fa_backup_codes_viewed, 2fa_backup_code_used
        - 2fa_secret_regenerated, 2fa_verification_success, 2fa_verification_failed
        """
        # Enhance metadata with 2FA context and automatic categorization
        # Category, severity, sensitivity and review come from the action (classification.classify).
        enhanced_metadata = {
            "event_category": "authentication",  # 2FA is always authentication
            "timestamp": timezone.now().isoformat(),
            **request.context.metadata,
        }

        # Add user 2FA status to metadata
        if request.user:
            enhanced_metadata.update(
                {
                    "user_2fa_enabled": request.user.two_factor_enabled,
                    "backup_codes_count": len(request.user.backup_tokens) if request.user.backup_tokens else 0,
                }
            )

        # The event's user is whoever acted: the account itself, an administrator, or nobody for
        # a server-side operator action. The account stays the event's subject below.
        if request.context.actor_type == "system":
            actor = None
        else:
            actor = request.actor if request.actor is not None else request.user

        # Create enhanced context with metadata (metadata will be serialized in log_event)
        enhanced_context = AuditContext(
            user=actor,
            ip_address=request.context.ip_address,
            user_agent=request.context.user_agent,
            request_id=request.context.request_id,
            session_key=request.context.session_key,
            metadata=enhanced_metadata,
            actor_type=request.context.actor_type,
        )

        # Create event data
        event_data = AuditEventData(
            event_type=request.event_type,
            content_object=request.user,  # 2FA events act on the user object
            description=request.description or f"2FA {request.event_type.replace('_', ' ').title()}",
        )

        return AuditService.log_event(event_data, enhanced_context)

    @staticmethod
    def log_compliance_event(request: ComplianceEventRequest) -> ComplianceLog:
        """
        📋 Log Romanian compliance event

        Args:
            request: ComplianceEventRequest containing all compliance event data
        """
        try:
            # Safely serialize evidence and metadata before storing
            serialized_evidence = serialize_metadata(request.evidence)
            serialized_metadata = serialize_metadata(request.metadata)

            compliance_log = ComplianceLog.objects.create(
                compliance_type=request.compliance_type,
                reference_id=request.reference_id,
                description=request.description,
                user=request.user,
                status=request.status,
                evidence=serialized_evidence,
                metadata=serialized_metadata,
            )

            logger.info(f"📋 [Compliance] {request.compliance_type} logged: {request.reference_id}")

            return compliance_log

        except Exception as e:
            logger.error(f"🔥 [Compliance] Failed to log {request.compliance_type}: {e}")
            raise


# ===============================================================================
# GDPR COMPLIANCE SERVICES
# ===============================================================================


class GDPRExportService:
    """
    🔒 Comprehensive GDPR data export service (Article 15 - Right of access, Article 20 - Right to data portability)

    Features:
    - Complete user data collection across all related models
    - Secure JSON export with encryption
    - Automatic cleanup and expiration
    - Comprehensive audit logging
    - Romanian business compliance
    """

    @classmethod
    @transaction.atomic
    def create_data_export_request(
        cls, user: User, request_ip: str | None = None, export_scope: dict[str, Any] | None = None
    ) -> Result[DataExport, str]:
        """Create a new GDPR data export request"""

        try:
            # Default export scope - comprehensive user data
            if not export_scope:
                export_scope = {
                    "include_profile": True,
                    "include_customers": True,
                    "include_billing": True,
                    "include_tickets": True,
                    "include_audit_logs": True,
                    "include_sessions": False,  # Security sensitive
                    "format": "json",
                }

            with transaction.atomic():
                # Locked and re-read, as erasure locks it: an erased (anonymised) person has no
                # export to request, even through a User instance loaded before the erasure, and the
                # request is logged with the person as they are now.
                current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
                if current is None:
                    return Err("Account is not active")
                # One export at a time: a queued, running or still-downloadable export is returned
                # instead of a new one, so repeated requests cannot pile up work and files.
                existing = (
                    DataExport.objects.filter(requested_by=current)
                    .filter(
                        Q(status__in=("pending", "processing"))
                        | (Q(status="completed", expires_at__gt=timezone.now()) & ~Q(file_path=""))
                    )
                    .order_by("-requested_at")
                    .first()
                )
                if existing is not None:
                    return Ok(existing)
                export_request = DataExport.objects.create(
                    requested_by=current,
                    export_type="gdpr",
                    scope=export_scope,
                    status="pending",
                    expires_at=timezone.now() + timedelta(days=EXPORT_DOWNLOAD_DAYS),  # Restarted at completion
                )
                # Told to the person in the transaction that creates the export: once per export,
                # however many requests race for it, and never for one that rolled back.
                from apps.users.security_notices import notify_data_export_requested  # noqa: PLC0415  # ADR-0007

                notify_data_export_requested(current)

                # Log GDPR export request
                compliance_request = ComplianceEventRequest(
                    compliance_type="gdpr_consent",
                    reference_id=f"export_{export_request.id}",
                    description=f"GDPR data export requested by {current.email}",
                    user=current,
                    status="initiated",
                    evidence={"export_id": str(export_request.id), "scope": export_scope},
                    metadata={"ip_address": request_ip},
                )
                AuditService.log_compliance_event(compliance_request)

            logger.info(f"🔒 [GDPR Export] Request created for {user.email}: {export_request.id}")
            return Ok(export_request)

        except Exception as e:
            logger.error(f"🔥 [GDPR Export] Failed to create request for {user.email}: {e}")
            return Err(f"Failed to create export request: {e!s}")

    @classmethod
    @transaction.atomic
    def process_data_export(cls, export_request: DataExport) -> Result[str, str]:
        """Generate the export file, encrypted for this export (apps.audit.export_files).

        The row is locked and only a pending or failed export is processed, so one export never
        gets a second file. The download window starts at completion. A failure after the file is
        written deletes it, so no file outlives a failed export.
        """
        # Locks in erasure's order - the person, then the export - so the two take turns without
        # deadlocking: an export processed first is revoked by the erasure, and one processed after
        # it finds the person erased.
        requester_id = DataExport.objects.filter(pk=export_request.pk).values_list("requested_by_id", flat=True).first()
        user = User.objects.select_for_update().filter(pk=requester_id).first() if requester_id else None
        list(DataExport.objects.select_for_update().filter(pk=export_request.pk).values_list("pk", flat=True))
        export_request.refresh_from_db()
        if export_request.status not in ("pending", "failed"):
            return Err("Export has already been processed")

        if user is None:
            # Orphaned request: the requester was deleted before processing (W7)
            export_request.status = "failed"
            export_request.error_message = "Requesting user was deleted before the export was processed"
            export_request.save(update_fields=["status", "error_message"])
            return Err("Requesting user no longer exists")
        if not user.is_active:
            export_request.status = "failed"
            export_request.error_message = "Requesting user was erased before the export was processed"
            export_request.save(update_fields=["status", "error_message"])
            return Err("Requesting user is no longer active")

        saved_path = ""
        try:
            with transaction.atomic():
                if export_request.file_path:
                    delete_export_file(export_request.file_path)
                    export_request.file_path = ""
                export_request.status = "processing"
                export_request.started_at = timezone.now()
                export_request.save(update_fields=["status", "started_at", "file_path"])

                user_data = cls._collect_user_data(user, export_request.scope)
                export_content = json.dumps(user_data, indent=2, default=str, ensure_ascii=False)
                saved_path = write_export_file(export_request, export_content)

                export_request.status = "completed"
                export_request.completed_at = timezone.now()
                export_request.expires_at = export_request.completed_at + timedelta(days=EXPORT_DOWNLOAD_DAYS)
                export_request.file_path = saved_path
                export_request.file_size = len(export_content.encode("utf-8"))
                export_request.record_count = cls._count_records(user_data)
                export_request.save(
                    update_fields=["status", "completed_at", "expires_at", "file_path", "file_size", "record_count"]
                )

                compliance_request = ComplianceEventRequest(
                    compliance_type="gdpr_consent",
                    reference_id=f"export_{export_request.id}",
                    description=f"GDPR data export completed for {user.email}",
                    user=user,
                    status="completed",
                    evidence={
                        "file_size_bytes": export_request.file_size,
                        "record_count": export_request.record_count,
                        "completion_time": export_request.completed_at.isoformat(),
                    },
                )
                AuditService.log_compliance_event(compliance_request)

            logger.info(
                f"✅ [GDPR Export] Completed for {user.email}: {export_request.file_size} bytes, {export_request.record_count} records"
            )
            return Ok(saved_path)

        except Exception as e:
            if saved_path:
                delete_export_file(saved_path)
            export_request.status = "failed"
            export_request.error_message = str(e)
            export_request.file_path = ""
            export_request.save(update_fields=["status", "error_message", "file_path"])

            logger.error(f"🔥 [GDPR Export] Processing failed for export {export_request.id}: {e}")
            return Err(f"Export processing failed: {e!s}")

    @classmethod
    def get_user_exports(cls, user: User) -> list[dict[str, Any]]:
        """Get recent data export requests for a user (last 10)."""
        exports = DataExport.objects.filter(
            requested_by=user,
        ).order_by("-requested_at")[:10]
        return [
            {
                "id": str(e.id),
                "status": e.status,
                "downloadable": e.is_downloadable,
                "requested_at": e.requested_at.isoformat(),
                "completed_at": e.completed_at.isoformat() if e.completed_at else None,
                "expires_at": e.expires_at.isoformat(),
                "file_size": e.file_size,
                "record_count": e.record_count,
            }
            for e in exports
        ]

    @classmethod
    def _collect_user_data(cls, user: User, scope: dict[str, Any]) -> dict[str, Any]:
        """Collect comprehensive user data based on export scope"""
        data: dict[str, Any] = {
            "metadata": {
                "generated_at": timezone.now().isoformat(),
                "user_id": user.id,
                "export_type": "gdpr_data_portability",
                "praho_platform_version": "1.0.0",
                "gdpr_article": "Articles 15 and 20 - Right of access and right to data portability",
                "legal_basis": "GDPR Articles 15 and 20",
            },
            "user_profile": {},
            "customers": [],
            "billing_data": [],
            "support_tickets": [],
            "emails": [],
            "audit_summary": {},
        }

        # Core user profile data
        if scope.get("include_profile", True):
            data["user_profile"] = {
                "email": user.email,
                "first_name": user.first_name,
                "last_name": user.last_name,
                "phone": user.phone,
                "date_joined": user.date_joined.isoformat(),
                "last_login": user.last_login.isoformat() if user.last_login else None,
                "staff_role": user.staff_role,
                "gdpr_consent_date": user.gdpr_consent_date.isoformat() if user.gdpr_consent_date else None,
                "accepts_marketing": user.accepts_marketing,
                "last_privacy_policy_accepted": user.last_privacy_policy_accepted.isoformat()
                if user.last_privacy_policy_accepted
                else None,
                "terms_accepted_at": user.terms_accepted_at.isoformat() if user.terms_accepted_at else None,
                "terms_document": user.terms_document.reference() if user.terms_document else None,
                "account_status": "active" if user.is_active else "inactive",
            }

        # Customer relationships and data
        if scope.get("include_customers", True):
            try:
                memberships = user.customer_memberships.select_related("customer")
                for membership in memberships:
                    customer = membership.customer
                    customer_data = {
                        "customer_id": customer.id,
                        "company_name": customer.company_name,
                        "customer_type": customer.customer_type,
                        "role": membership.role,
                        "is_primary": membership.is_primary,
                        "joined_date": membership.created_at.isoformat(),
                        "status": customer.status,
                    }
                    data["customers"].append(customer_data)
            except AttributeError:
                data["customers"] = {"note": "Customer relationships not available"}

        # Billing data the person is the subject of, independent of include_customers
        if scope.get("include_billing", True):
            data["billing_data"] = cls._collect_billing_data(user)

        # Support tickets
        if scope.get("include_emails", True):
            data["emails"] = cls._collect_email_data(user)

        if scope.get("include_tickets", True):
            try:
                # A ticket Platform raised for the person has no author; it is theirs by its contact email,
                # matched the way erasure matches it.
                addresses, _left_for_staff = GDPRDeletionService._persons_addresses(capture_subject(user))
                mentions = Q(created_by=user)
                for address in addresses:
                    mentions |= Q(contact_email__iexact=address)
                tickets = Ticket.objects.filter(mentions).distinct()
                for ticket in tickets:
                    data["support_tickets"].append(
                        {
                            "ticket_id": ticket.id,
                            "subject": ticket.title,
                            "status": ticket.status,
                            "priority": ticket.priority,
                            "created_at": ticket.created_at.isoformat(),
                            "updated_at": ticket.updated_at.isoformat(),
                        }
                    )
            except ImportError:
                data["support_tickets"] = {"note": "Support tickets not available"}

        # Audit trail summary (privacy-focused): every event concerning the person, not only those
        # they performed, counted in full and listed up to the latest 100.
        if scope.get("include_audit_logs", True):
            # Privacy exports share the existing subject lock.
            from apps.security.models import CustomerIPObservation  # noqa: PLC0415

            data["recent_customer_ip_observations"] = [
                {
                    "customer_id": observation.customer_id,
                    "ip_address": observation.ip_address,
                    "first_seen_at": observation.created_at.isoformat(),
                    "last_seen_at": observation.last_seen_at.isoformat(),
                }
                for observation in CustomerIPObservation.objects.filter(
                    user_id=user.pk, customer__anonymized_at__isnull=True
                ).order_by("customer_id", "last_seen_at", "pk")
            ]
            subject = capture_subject(user)
            # The proof rows concern the person too; the sweep keeps them, so the export must list them.
            audit_events = (events_concerning(subject) | proofs_concerning(subject)).order_by("-timestamp")
            data["audit_summary"] = {
                "total_events": audit_events.count(),
                "recent_activities": [
                    {
                        "action": event.action,
                        "timestamp": event.timestamp.isoformat(),
                        "description": event.description[:100],  # Truncated for privacy
                    }
                    for event in audit_events[:100]
                ],
            }

        return data

    @staticmethod
    def _collect_email_data(user: User) -> list[dict[str, Any]]:
        """The messages PRAHO sent the person: when, what about, and what became of them.

        The person's addresses are the ones erasure removes: the account's, earlier ones, and those of
        the individual customers they own alone. Only those are named; another recipient's cc or bcc is
        theirs, not the person's.
        """
        from apps.notifications.models import EmailLog, recipient_digest_term  # noqa: PLC0415  # Deferred

        addresses, _left_for_staff = GDPRDeletionService._persons_addresses(capture_subject(user))
        terms = {address: recipient_digest_term(address) for address in sorted(addresses)}
        if not terms:
            return []
        names = Q()
        for address, term in terms.items():
            names |= Q(recipient_hashes__contains=term) | Q(to_addr__iexact=address)
        messages = []
        for row in EmailLog.objects.filter(names).order_by("sent_at"):
            hashes = row.recipient_hashes or ""
            messages.append(
                {
                    "recipients": [
                        address for address, term in terms.items() if term in hashes or row.to_addr.lower() == address
                    ],
                    "subject": row.subject,
                    "template": row.template_key,
                    "status": row.status,
                    "sent_at": row.sent_at.isoformat() if row.sent_at else None,
                    "delivered_at": row.delivered_at.isoformat() if row.delivered_at else None,
                }
            )
        return messages

    @staticmethod
    def _collect_billing_data(user: User) -> list[dict[str, Any]]:
        """The tax profile, invoices and proformas of the individual customers the user owns.

        An individual customer's billing records are the person's own data (GDPR Art. 15),
        including the CNP kept on issued invoices for the retention period. A company's documents
        are the company's records, not its members' personal data, and are not exported here.
        Each document is reduced to an explicit allowlist of fields. A CNP that cannot be decrypted
        fails the export (ADR-0040): the person would otherwise get an incomplete copy.
        """
        from apps.billing.invoice_models import Invoice  # noqa: PLC0415  # Deferred: import cycle
        from apps.billing.proforma_models import ProformaInvoice  # noqa: PLC0415  # Deferred: import cycle
        from apps.customers.profile_models import CustomerTaxProfile  # noqa: PLC0415  # Deferred: import cycle
        from apps.users.models import CustomerMembership  # noqa: PLC0415  # Deferred: import cycle

        snapshot_fields = sorted(Invoice._BILLING_SNAPSHOT_FIELDS)

        def snapshot(document: Invoice | ProformaInvoice) -> dict[str, Any]:
            return {field: getattr(document, field) for field in snapshot_fields}

        billing_data: list[dict[str, Any]] = []
        customer_ids = CustomerMembership.objects.filter(
            user=user, role="owner", is_active=True, customer__customer_type="individual"
        ).values_list("customer_id", flat=True)
        for customer_id in customer_ids:
            # all_objects: a soft-deleted profile still holds the person's data, as erasure knows.
            profile = CustomerTaxProfile.all_objects.filter(customer_id=customer_id).first()
            invoices = Invoice.objects.filter(customer_id=customer_id).select_related("currency").order_by("pk")
            proformas = (
                ProformaInvoice.objects.filter(customer_id=customer_id).select_related("currency").order_by("pk")
            )
            billing_data.append(
                {
                    "customer_id": customer_id,
                    "tax_profile": (
                        {"cnp": profile.cnp, "cui": profile.cui, "vat_number": profile.vat_number} if profile else None
                    ),
                    "invoices": [
                        {
                            "number": invoice.number,
                            "document_kind": invoice.document_kind,
                            "status": invoice.status,
                            "issued_at": invoice.issued_at,
                            "due_at": invoice.due_at,
                            "currency": invoice.currency.code,
                            "subtotal_cents": invoice.subtotal_cents,
                            "tax_cents": invoice.tax_cents,
                            "total_cents": invoice.total_cents,
                            **snapshot(invoice),
                        }
                        for invoice in invoices
                    ],
                    "proformas": [
                        {
                            "number": proforma.number,
                            "status": proforma.status,
                            "valid_until": proforma.valid_until,
                            "currency": proforma.currency.code,
                            "subtotal_cents": proforma.subtotal_cents,
                            "tax_cents": proforma.tax_cents,
                            "total_cents": proforma.total_cents,
                            **snapshot(proforma),
                        }
                        for proforma in proformas
                    ],
                }
            )
        return billing_data

    @classmethod
    def _count_records(cls, user_data: dict[str, Any]) -> int:
        """Count total records in the export"""
        count = 1  # User profile
        count += len(user_data.get("customers", []))
        # Each billing entry counts its tax profile and every document, not just the customer.
        for entry in user_data.get("billing_data", []):
            count += (1 if entry.get("tax_profile") else 0) + len(entry["invoices"]) + len(entry["proformas"])
        count += len(user_data.get("support_tickets", []))
        count += len(user_data.get("emails", []))
        count += len(user_data.get("audit_summary", {}).get("recent_activities", []))
        count += len(user_data.get("recent_customer_ip_observations", []))
        return count


def _contact_candidates(address: str) -> Q:
    """Customers whose contact email may be `address`: a superset, compared again, normalised, by the caller.

    The local part and the domain are matched separately, case ignored, so a display name, padding, quotes
    or a non-ASCII domain written in its Unicode form do not hide a contact; `+tag` and longer addresses
    are among the candidates and are told apart by the normalised comparison.
    """
    local, _at, domain = address.rpartition("@")
    domains = {domain}
    with contextlib.suppress(UnicodeError):
        domains.add(domain.encode("ascii").decode("idna"))
    in_domain = Q()
    for name in domains:
        in_domain |= Q(primary_email__icontains=f"@{name}")
    return Q(primary_email__icontains=local.strip('"')) & in_domain


class GDPRDeletionService:
    """
    🔒 GDPR data deletion and anonymization service (Article 17 - Right to erasure)

    Features:
    - Safe data anonymization (preserves business records)
    - Complete data deletion where legally permitted
    - Cascade handling for related data
    - Audit trail preservation
    - Romanian business law compliance
    """

    ANONYMIZATION_MAP: ClassVar[dict[str, Any]] = {
        "email": lambda: f"{ANONYMIZED_EMAIL_PREFIX}{uuid.uuid4().hex[:8]}@{ANONYMIZED_EMAIL_DOMAIN}",
        "first_name": lambda: "Anonymized",
        "last_name": lambda: "User",
        "phone": lambda: "+40700000000",
        "ip_address": lambda: "0.0.0.0",  # nosec B104 - anonymized placeholder written to ip columns, not a bind address
    }
    ANONYMIZED_ADDRESS = "Anonymized"

    @classmethod
    @transaction.atomic
    def create_deletion_request(
        cls,
        user: User,
        deletion_type: str = "anonymize",  # 'anonymize' or 'delete'
        request_ip: str | None = None,
        reason: str | None = None,
    ) -> Result[ComplianceLog, str]:
        """Create a GDPR data deletion request"""

        try:
            # Validate deletion type
            if deletion_type not in ["anonymize", "delete"]:
                return Err("Invalid deletion type. Must be 'anonymize' or 'delete'")

            # Check if user can be deleted (business rules)
            can_delete, restriction_reason = cls._can_user_be_deleted(user)
            if not can_delete and deletion_type == "delete":
                logger.warning(f"⚠️ [GDPR Deletion] Full deletion blocked for {user.email}: {restriction_reason}")
                deletion_type = "anonymize"  # Force anonymization instead

            # Create compliance log entry
            compliance_request = ComplianceEventRequest(
                compliance_type="gdpr_deletion",
                reference_id=f"deletion_{user.id}_{uuid.uuid4().hex[:8]}",
                description=f"GDPR {deletion_type} requested by {user.email}. Reason: {reason or 'User request'}"
                + (". This action is irreversible." if deletion_type == "delete" else ""),
                user=user,
                status="requested",
                evidence={
                    "deletion_type": deletion_type,
                    "user_email": user.email,
                    "reason": reason,
                    "can_full_delete": can_delete,
                    "restriction_reason": restriction_reason,
                },
                metadata={"ip_address": request_ip},
            )
            deletion_request = AuditService.log_compliance_event(compliance_request)

            logger.info(f"🔒 [GDPR Deletion] {deletion_type.capitalize()} request created for {user.email}")
            return Ok(deletion_request)

        except Exception as e:
            logger.error(f"🔥 [GDPR Deletion] Failed to create request for {user.email}: {e}")
            return Err(f"Failed to create deletion request: {e!s}")

    @classmethod
    @transaction.atomic
    def process_deletion_request(cls, deletion_request: ComplianceLog) -> Result[str, str]:
        """Process the actual data deletion/anonymization"""

        try:
            user_email = deletion_request.evidence.get("user_email", "unknown")
            deletion_type = deletion_request.evidence.get("deletion_type", "anonymize")

            # Get user (might be already deleted)
            try:
                user = deletion_request.user
                if not user:
                    logger.warning(f"⚠️ [GDPR Deletion] User {user_email} already deleted")
                    deletion_request.status = "completed"
                    deletion_request.save(update_fields=["status"])
                    return Ok("User already deleted")
            except User.DoesNotExist:
                deletion_request.status = "completed"
                deletion_request.save(update_fields=["status"])
                return Ok("User already deleted")

            # Update request status
            deletion_request.status = "processing"
            deletion_request.save(update_fields=["status"])

            # The person's row, then their customers in pk order (the User -> Customer order), before anything about
            # them is read or scrubbed. A writer that locks a customer to change it or to store something naming the
            # person (a contact edit, a queued email) either commits first, and is read and scrubbed below, or waits
            # and then sees the erasure. The anonymisation's own customer lock is then already held. The customers
            # include every one whose contact email is the person's address (#934), members or not.
            locked_user = User.objects.select_for_update().get(pk=user.pk)
            address, locked_customers, contacts = cls._lock_erasure_subject(user, locked_user)
            # Under the locks: a membership added since the request was made refuses deletion before any write.
            if (refusal := cls._deletion_refusal(locked_user, deletion_type)) is not None:
                return cls._fail_deletion_request(deletion_request, Err(refusal))
            # Who the person is and which compliance records are theirs, before the erasure
            # overwrites or deletes them. The locks keep them still until the transaction ends.
            subject = capture_subject(locked_user)
            earlier_logs = list(compliance_logs_concerning(subject).values_list("pk", flat=True))

            # One savepoint: a sweep that fails rolls the erasure back with it, instead of the
            # handler below committing an erasure that left the person in the audit log.
            with transaction.atomic(), erasure_in_progress() as writes:
                # The block first, before the sweep (the delivery callback's order: suppression row, then
                # message): nothing stored or sent for the address from here on (#934).
                cls._block_erased_address(address)
                # Tickets first, while every reply still names its author: deletion sets authors to NULL.
                cls._erase_tickets(subject)
                # Emails while the account still carries its address.
                cls._erase_emails(subject)
                if deletion_type == "anonymize":
                    result = cls._anonymize_user_data(user, locked_customers=locked_customers)
                    action_taken = "anonymized"
                else:
                    result = cls._delete_user_data(user)
                    action_taken = "deleted"
                    if result.is_ok():
                        # The database set this request's user to NULL (SET_NULL); the instance still
                        # holds the deleted user, whose save Django refuses as an unsaved relation.
                        deletion_request.user = None

                if result.is_err():
                    # An Err raises nothing, so leaving the block would commit the tickets and emails erased above.
                    transaction.set_rollback(True)
                else:
                    # After the anonymisation, which replaced the contact of the customers the person is: what is
                    # left naming the address is another record's contact, cleared here (#934).
                    cls._clear_erased_contacts(contacts, address)
                    # Mark as completed
                    deletion_request.status = "completed"
                    deletion_request.evidence["completed_at"] = timezone.now().isoformat()
                    deletion_request.evidence["action_taken"] = action_taken
                    deletion_request.save(update_fields=["status", "evidence"])
                    # Last, after the save above wrote the request's evidence back, email included.
                    cls._sweep_erasure(subject, writes, deletion_request, earlier_logs)

            if result.is_err():
                return cls._fail_deletion_request(deletion_request, result)

            logger.info(f"✅ [GDPR Deletion] User data {action_taken} for {user_email}")
            return Ok(f"User data successfully {action_taken}")

        except Exception as e:
            deletion_request.status = "failed"
            # The savepoint rolled the completion back; the instance still carries it.
            deletion_request.evidence.pop("completed_at", None)
            deletion_request.evidence.pop("action_taken", None)
            deletion_request.evidence["error"] = str(e)
            deletion_request.save(update_fields=["status", "evidence"])
            logger.error(f"🔥 [GDPR Deletion] Processing failed: {e}")
            return Err(f"Deletion processing failed: {e!s}")

    @classmethod
    def _can_user_be_deleted(cls, user: User) -> tuple[bool, str | None]:
        """Check if user can be completely deleted based on business rules"""

        restrictions = []

        # Romanian business law — must keep tax records per gdpr.data_retention_years (default 7)
        try:
            if hasattr(user, "customer_memberships") and user.customer_memberships.exists():
                restrictions.append("Customer relationship exists - Romanian business law compliance")
        except AttributeError:
            pass

        if restrictions:
            return False, "; ".join(restrictions)
        return True, None

    @classmethod
    def _anonymize_user_data(cls, user: User, *, locked_customers: set[int] | None = None) -> Result[str, str]:
        """Anonymize user data while preserving business relationships.

        `locked_customers`: the caller already locked the customers, so they are not locked again.
        """

        original_email = user.email
        try:
            # One savepoint for the whole erasure: an exception rolls every step back before it
            # becomes an Err, so the caller cannot commit a half-anonymised user.
            with transaction.atomic():
                cls._anonymize_user_records(user, locked_customers=locked_customers)
                cls._revoke_user_exports(user)
            logger.info(f"✅ [GDPR Anonymization] User {original_email} anonymized successfully")
            return Ok("User data anonymized successfully")

        except Exception as e:
            logger.error(f"🔥 [GDPR Anonymization] Failed to anonymize user {original_email}: {e}")
            return Err(f"Anonymization failed: {e!s}")

    # Every column _anonymize_user_records changes, and nothing else.
    _ANONYMIZED_USER_FIELDS: ClassVar[list[str]] = [
        "email",
        "first_name",
        "last_name",
        "phone",
        "is_active",
        "accepts_marketing",
        "gdpr_consent_date",
        "last_privacy_policy_accepted",
        "terms_accepted_at",
        "terms_document",
        "password",
        "two_factor_enabled",
        "_two_factor_secret",
        "backup_tokens",
    ]

    @classmethod
    def _anonymize_user_records(cls, user: User, *, locked_customers: set[int] | None = None) -> None:
        """The anonymisation writes; `_anonymize_user_data` runs them in one savepoint."""
        from apps.billing.invoice_models import Invoice  # noqa: PLC0415  # Deferred: import cycle
        from apps.billing.proforma_models import ProformaInvoice  # noqa: PLC0415  # Deferred: import cycle
        from apps.customers.profile_models import CustomerTaxProfile  # noqa: PLC0415  # Deferred: import cycle
        from apps.users.pending_totp import discard as discard_pending_totp  # noqa: PLC0415  # Deferred: import cycle

        # Lock the row, then write only the fields anonymisation changes: a full save of a stale
        # instance would write back anything changed meanwhile, such as a role or a 2FA reset (#689).
        User.objects.select_for_update().filter(pk=user.pk).first()
        # Consent suppression and individual erasure touch overlapping customer subsets.
        # Lock their union before either write, in the recorder's User -> Customer pk order; a caller
        # that locked them already is not followed by a second lock statement out of that order.
        if locked_customers is None:
            cls._lock_erasure_customers(user)
        # Who the person is, captured before their email and name are overwritten below.
        subject = capture_subject(user)

        # Anonymize core user fields
        user.email = cls.ANONYMIZATION_MAP["email"]()
        user.first_name = cls.ANONYMIZATION_MAP["first_name"]()
        user.last_name = cls.ANONYMIZATION_MAP["last_name"]()
        user.phone = cls.ANONYMIZATION_MAP["phone"]()
        user.is_active = False
        user.accepts_marketing = False
        user.gdpr_consent_date = None
        user.last_privacy_policy_accepted = None
        user.terms_accepted_at = None
        user.terms_document = None

        # Clear sensitive fields
        # The unusable password revokes sessions independently of the MFA credential version.
        user.set_unusable_password()
        if hasattr(user, "two_factor_enabled"):
            user.two_factor_enabled = False
            user.two_factor_secret = ""
            user.backup_tokens = []

        user.save(update_fields=cls._ANONYMIZED_USER_FIELDS)
        discard_pending_totp(user.pk)
        # Erasure shares the recorder's user-root lock.
        from apps.security.models import CustomerIPObservation  # noqa: PLC0415

        CustomerIPObservation.objects.filter(user_id=user.pk).delete()

        # Sibling of #226: the send audience reads Customer.marketing_consent, so an
        # anonymized user's suppression must reach their customers too — an erased user
        # whose address is the customer contact must not keep receiving marketing.
        GDPRConsentService._propagate_marketing_consent(user, consent=False)

        # An individual customer's CNP is the person's national identification number. It is
        # cleared wherever it is not a fiscal record: the tax profile, every proforma (a proforma
        # is not a fiscal document) and every invoice not yet issued. Issued invoices keep their
        # snapshot for the legal retention period. Queryset updates need no decryption, so an
        # unreadable CNP cannot block the erasure; all_objects includes soft-deleted profiles.
        # Only customers the person owns alone: one with another owner may be that person's.
        owned_individuals = cls._solely_owned_individuals(user)
        cls._clear_cnp(
            CustomerTaxProfile.all_objects.filter(customer_id__in=owned_individuals),
            "cnp",
            id_key="tax_profile_id",
            where="the customer tax profile",
        )
        cls._clear_cnp(
            ProformaInvoice.objects.filter(customer_id__in=owned_individuals),
            "bill_to_cnp",
            id_key="proforma_id",
            where="a proforma",
        )
        cls._clear_cnp(
            Invoice.objects.filter(customer_id__in=owned_individuals, locked_at__isnull=True),
            "bill_to_cnp",
            id_key="invoice_id",
            where="an invoice not yet issued",
        )
        cls._anonymize_individual_customers(owned_individuals)
        cls._erase_audit_identity(subject)

    @staticmethod
    def _fail_deletion_request(deletion_request: ComplianceLog, result: Result[str, str]) -> Result[str, str]:
        """Record a refused or failed erasure on its request, and hand the Err back."""
        deletion_request.status = "failed"
        deletion_request.evidence["error"] = result.unwrap_err()
        deletion_request.save(update_fields=["status", "evidence"])
        return result

    @classmethod
    def _deletion_refusal(cls, locked_user: User, deletion_type: str) -> str | None:
        """Why deletion (not anonymisation) is refused now, read under the erasure's locks; None when it may go on."""
        if deletion_type == "anonymize":
            return None
        can_delete, restriction = cls._can_user_be_deleted(locked_user)
        return None if can_delete else f"Cannot delete user data: {restriction}"

    @staticmethod
    def _block_erased_address(address: str) -> None:
        """The erased person's address is blocked for good (#934); the model method logs no part of it."""
        from apps.notifications.models import EmailSuppression  # noqa: PLC0415  # Deferred: import cycle

        if address:
            EmailSuppression.suppress(address, EmailSuppression.ERASED)

    @staticmethod
    def _clear_erased_contacts(customer_ids: set[int], address: str) -> None:
        """Clear the erased address from each customer contact that still is it, in pk order (#934)."""
        from apps.customers.recipients import clear_erased_contact  # noqa: PLC0415  # Deferred: import cycle

        for customer_id in sorted(customer_ids):
            clear_erased_contact(customer_id, address)

    @classmethod
    def _lock_erasure_subject(cls, user: User, locked_user: User) -> tuple[str, set[int], set[int]]:
        """The person's address, then the customers locked for it: (address, member customers, contacts)."""
        address = cls._erasure_address(locked_user)
        locked_customers, contacts = cls._lock_erasure_customers(user, address)
        return address, locked_customers, contacts

    @staticmethod
    def _erasure_address(user: User) -> str:
        """The person's address as the block and the contact checks compare it; "" when it is no mailbox."""
        from apps.notifications.models import normalize_recipient  # noqa: PLC0415  # Deferred: import cycle

        address = normalize_recipient(user.email or "")
        return "" if is_anonymized_placeholder(address) else address

    @staticmethod
    def _lock_erasure_customers(user: User, address: str = "") -> tuple[set[int], set[int]]:
        """Lock every customer the erasure may write, in one statement in pk order, before any of its writes.

        That is every active member customer, and every customer whose contact email may be `address`: a
        superset (the local part and the domain, case ignored, so a display name, padding or quotes do not
        hide one), compared again, normalised, on the rows as locked. Returns (the member customers locked,
        the customers whose contact is `address`).
        """
        from apps.customers.customer_models import Customer  # noqa: PLC0415  # Deferred: import cycle
        from apps.notifications.models import normalize_recipient  # noqa: PLC0415  # Deferred: import cycle
        from apps.users.models import CustomerMembership  # noqa: PLC0415  # Deferred: import cycle

        members = CustomerMembership.objects.filter(user=user, is_active=True).values("customer_id")
        wanted = Q(pk__in=members)
        if address:
            wanted |= _contact_candidates(address)
        locked = list(
            Customer.all_objects.select_for_update(of=("self",))
            .filter(wanted)
            .order_by("pk")
            .values_list("pk", "primary_email")
        )
        member_ids = set(
            CustomerMembership.objects.filter(user=user, is_active=True).values_list("customer_id", flat=True)
        )
        contacts = {pk for pk, email in locked if address and normalize_recipient(email or "") == address}
        return {pk for pk, _email in locked if pk in member_ids}, contacts

    @staticmethod
    def _solely_owned_individuals(user: User) -> list[int]:
        """The individual customers the person owns with no other active owner, in pk order.

        Each one is the person, so its identity and CNP go. One with another owner may be that
        other person's record, so the erasure leaves it to staff and logs it. Read after the lock
        in _lock_erasure_customers, so guarded writers share the customer-root lock.
        """
        from apps.users.models import CustomerMembership  # noqa: PLC0415  # Deferred: import cycle

        owned = list(
            CustomerMembership.objects.filter(
                user=user, role="owner", is_active=True, customer__customer_type="individual"
            )
            .order_by("customer_id")
            .values_list("customer_id", flat=True)
        )
        shared = set(
            CustomerMembership.objects.filter(customer_id__in=owned, role="owner", is_active=True)
            .exclude(user=user)
            .values_list("customer_id", flat=True)
        )
        for customer_id in sorted(shared):
            logger.warning(f"⚠️ [GDPR Anonymization] Customer {customer_id} has another owner; left for staff")
        return [customer_id for customer_id in owned if customer_id not in shared]

    @classmethod
    def _anonymize_individual_customers(cls, customer_ids: list[int]) -> None:
        """Anonymise the live record of each individual customer the person is (owner decision O5).

        An individual customer the person alone owns is the person: its name, contact and
        addresses go, and so does the buyer snapshot on its orders, proformas and invoices not yet
        issued, which are not fiscal records. Issued invoices keep the buyer as issued. One with another
        owner may be someone else's record, so it is left for staff and logged. An inactive owner
        link is a removal, which needs another owner to remain, so that record is theirs, not the
        person's. Queryset updates write no audit row holding the old values.
        """
        from apps.billing.invoice_models import Invoice  # noqa: PLC0415  # Deferred: import cycle
        from apps.billing.proforma_models import ProformaInvoice  # noqa: PLC0415  # Deferred: import cycle
        from apps.customers.contact_models import CustomerAddress  # noqa: PLC0415  # Deferred: import cycle
        from apps.customers.customer_models import Customer  # noqa: PLC0415  # Deferred: import cycle
        from apps.orders.models import Order  # noqa: PLC0415  # Deferred: import cycle
        from apps.security.models import CustomerIPObservation  # noqa: PLC0415  # Deferred: import cycle

        for customer_id in customer_ids:
            name = f"{cls.ANONYMIZATION_MAP['first_name']()} {cls.ANONYMIZATION_MAP['last_name']()}"
            Customer.all_objects.filter(pk=customer_id).update(
                anonymized_at=timezone.now(),
                name=name,
                company_name="",
                primary_email=cls.ANONYMIZATION_MAP["email"](),
                primary_phone=cls.ANONYMIZATION_MAP["phone"](),
                website="",
                updated_at=timezone.now(),
            )
            # Other active members can have observations too; erasure belongs to the customer.
            CustomerIPObservation.objects.filter(customer_id=customer_id).delete()
            CustomerAddress.all_objects.filter(customer_id=customer_id).update(
                label="",
                address_line1=cls.ANONYMIZED_ADDRESS,
                address_line2="",
                city=cls.ANONYMIZED_ADDRESS,
                county="",
                postal_code="000000",
            )
            buyer = {
                "bill_to_name": name,
                "bill_to_email": cls.ANONYMIZATION_MAP["email"](),
                "bill_to_tax_id": "",
                "bill_to_registration_number": "",
                "bill_to_address1": cls.ANONYMIZED_ADDRESS,
                "bill_to_address2": "",
                "bill_to_city": cls.ANONYMIZED_ADDRESS,
                "bill_to_region": "",
                "bill_to_postal": "000000",
            }
            ProformaInvoice.objects.filter(customer_id=customer_id).update(**buyer)
            Invoice.objects.filter(customer_id=customer_id, locked_at__isnull=True).update(**buyer)
            Order.objects.filter(customer_id=customer_id).update(
                customer_name=name,
                customer_email=buyer["bill_to_email"],
                customer_company="",
                customer_vat_id="",
                billing_address={},
            )
            AuditService.log_simple_event(
                "data_anonymization_completed",
                description="Customer record anonymised (GDPR erasure)",
                metadata={"customer_id": str(customer_id)},
                actor_type="system",
            )

    ERASED_TICKET_TITLE = "Erased ticket"
    ERASED_TICKET_TEXT = "[Removed at the person's request]"

    @classmethod
    def _persons_addresses(cls, subject: ErasureSubject) -> tuple[set[str], set[int]]:
        """The person's email addresses, and the customers the erasure leaves to staff.

        A customer the erasure leaves to staff may be another owner's record (shared, or reached only
        through an inactive owner link): its email is not the person's. The person's own address
        always counts.
        """
        from apps.customers.customer_models import Customer  # noqa: PLC0415  # Deferred: import cycle
        from apps.users.models import CustomerMembership  # noqa: PLC0415  # Deferred: import cycle

        user = User.objects.filter(pk=subject.user_pk).first()
        owned_ids = CustomerMembership.objects.filter(
            user_id=subject.user_pk, role="owner", customer__customer_type="individual"
        ).values_list("customer_id", flat=True)
        solely_owned = set(cls._solely_owned_individuals(user)) if user is not None else set()
        left_for_staff = set(owned_ids) - solely_owned
        others = {
            email.lower()
            for email in Customer.all_objects.filter(pk__in=left_for_staff).values_list("primary_email", flat=True)
            if email
        }
        emails = {identifier.lower() for identifier in subject.identifiers if "@" in identifier} - others
        if user is not None and user.email:
            emails.add(user.email.lower())
        return emails, left_for_staff

    # What a scrubbed stored message keeps (the scrub itself lives with the delivery code).
    ERASED_EMAIL_ADDRESS = email_delivery.ERASED_EMAIL_ADDRESS
    ERASED_EMAIL_SUBJECT = email_delivery.ERASED_EMAIL_SUBJECT
    ERASED_ATTACHMENT_NAME = email_delivery.ERASED_ATTACHMENT_NAME

    @classmethod
    def _erase_emails(cls, subject: ErasureSubject) -> None:
        """Remove the person from every stored email that names them (#751 follow-up).

        A message naming the person in to, cc or bcc is found by the keyed digests of its recipients
        and scrubbed in place: recipients, subject, bodies, the provider's response and attachment
        names. Rows are never deleted, since notices reference them. A message not yet delivered is
        cancelled: it fails permanently and its claim is cleared, so a worker that claimed it earlier
        records nothing. The provider id stays as a tombstone: a late callback finds the erased row and
        writes nothing, instead of being buffered with the address. Buffered callbacks for the person's
        addresses are deleted. Only counts are logged.

        A message sent for an individual customer the person owns alone is theirs too, whatever address it
        went to: the customer's contact may have changed since, and the addresses are read as they are now.
        One addressed to another member of that customer is that member's, and is left alone.
        """
        from apps.notifications.delivery import (  # noqa: PLC0415  # Deferred: import cycle
            emails_naming,
            scrub_erased_emails,
        )
        from apps.notifications.models import (  # noqa: PLC0415  # Deferred: import cycle
            EmailLog,
            PendingDeliveryEvent,
            recipient_digest,
        )
        from apps.users.models import CustomerMembership  # noqa: PLC0415  # Deferred: import cycle

        emails, _left_for_staff = cls._persons_addresses(subject)
        person = User.objects.filter(pk=subject.user_pk).first()
        # Ownership established now, under the erasure's locks: the customers it anonymises.
        own_customers = set(cls._solely_owned_individuals(person)) if person is not None else set()
        if not emails and not own_customers:
            return
        found: set[Any] = set(emails_naming(emails))
        if own_customers:
            # A message for one of these customers is the person's unless its recipient is another member of
            # that same customer, compared as the recipient digests normalise addresses (a display name, case).
            members: dict[int, set[str]] = {}
            for customer_id, member_email in (
                CustomerMembership.objects.filter(customer_id__in=own_customers)
                .exclude(user_id=subject.user_pk)
                .values_list("customer_id", "user__email")
            ):
                if member_email:
                    members.setdefault(customer_id, set()).add(recipient_digest(member_email))
            for pk, customer_id, to_addr in EmailLog.objects.filter(customer_id__in=own_customers).values_list(
                "pk", "customer_id", "to_addr"
            ):
                if recipient_digest(to_addr or "") not in members.get(customer_id, set()):
                    found.add(pk)
        scrubbed, cancelled = scrub_erased_emails(found)
        buffered, _ = PendingDeliveryEvent.objects.filter(
            recipient_hash__in=[recipient_digest(email) for email in emails]
        ).delete()
        logger.info(
            f"🔒 [GDPR Deletion] Scrubbed {scrubbed} stored emails ({cancelled} cancelled), "
            f"{buffered} buffered callbacks deleted"
        )

    @classmethod
    def _erase_tickets(cls, subject: ErasureSubject) -> None:
        """Remove the person from support tickets (row 74, owner decision OF4).

        A ticket the person raised with no other member's reply on it is theirs: its text, contact
        details and comments are replaced, and its attachments deleted (their files once this
        commits). Any other ticket that names them keeps its content, including the person's own
        replies, and loses only the person's name and email: it may be another member's evidence.
        A customer reply with no author is the person's when its email is one of theirs, and
        another member's otherwise. The tickets are locked in pk order, as replies lock them.
        """
        from apps.tickets.models import (  # noqa: PLC0415  # Deferred: import cycle
            Ticket,
            TicketAttachment,
            TicketComment,
        )

        emails, left_for_staff = cls._persons_addresses(subject)

        def is_persons(author_id: int | None, author_email: str) -> bool:
            if author_id is not None:
                return author_id == subject.user_pk
            return author_email.lower() in emails

        mentions = Q(created_by_id=subject.user_pk) | Q(comments__author_id=subject.user_pk)
        for email in emails:
            mentions |= Q(contact_email__iexact=email) | Q(comments__author_email__iexact=email)
        ticket_ids = list(Ticket.objects.filter(mentions).values_list("pk", flat=True).distinct())
        tickets = Ticket.objects.select_for_update(of=("self",)).filter(pk__in=ticket_ids).order_by("pk")
        for ticket in tickets:
            replies = list(ticket.comments.values_list("pk", "comment_type", "author_id", "author_email"))
            persons = [pk for pk, _kind, author_id, email in replies if is_persons(author_id, email)]
            alone = (
                ticket.created_by_id == subject.user_pk
                and ticket.customer_id not in left_for_staff
                and all(is_persons(author_id, email) for _pk, kind, author_id, email in replies if kind == "customer")
            )
            if alone:
                Ticket.objects.filter(pk=ticket.pk).update(
                    title=cls.ERASED_TICKET_TITLE,
                    description=cls.ERASED_TICKET_TEXT,
                    contact_person="",
                    contact_email="",
                    contact_phone="",
                    satisfaction_comment="",
                )
                TicketComment.objects.filter(ticket=ticket).update(
                    content=cls.ERASED_TICKET_TEXT, author_name="", author_email=""
                )
                TicketAttachment.objects.filter(ticket=ticket).delete()  # Each file goes once this commits
                continue
            TicketComment.objects.filter(pk__in=persons).update(author_name="", author_email="")
            if ticket.contact_email.lower() in emails:
                Ticket.objects.filter(pk=ticket.pk).update(contact_person="", contact_email="", contact_phone="")

    @classmethod
    def _erase_audit_identity(cls, subject: ErasureSubject) -> None:
        """Remove the person from the audit log without destroying anyone else's evidence.

        The person's own events that no law requires are fully scrubbed. Identity removal keeps
        the rest: financial and contract evidence, events a staff member performed on the person,
        and the person's actions on other people's data (owner decision O2).
        """
        own, keep = cls._route_audit_events(subject)
        AuditRetentionService._anonymize_events(own)
        cls._remove_audit_identity(keep, subject)

    @classmethod
    def _route_audit_events(cls, subject: ErasureSubject) -> tuple[list[AuditEvent], list[AuditEvent]]:
        """Split the events concerning the person: their own, which erasure may destroy, and the rest.

        Their own events are about them or are actions of theirs on no object, performed by them
        or by nobody, and under no hold. An action of theirs on someone else's object is kept.
        """
        now = timezone.now()
        claims_cutoff = AuditRetentionService.claims_retention_cutoff(now)
        about_ids = set(events_about(subject).values_list("id", flat=True))
        own: list[AuditEvent] = []
        keep: list[AuditEvent] = []
        for event in events_concerning(subject):
            someone_else_acted = event.user_id is not None and event.user_id != subject.user_pk
            theirs = event.id in about_ids or (event.user_id == subject.user_pk and event.content_type_id is None)
            retained = AuditRetentionService.is_retained(event, now, claims_cutoff=claims_cutoff)
            if not theirs or someone_else_acted or retained:
                keep.append(event)
            else:
                own.append(event)
        keep.extend(proofs_concerning(subject))
        return own, keep

    @staticmethod
    def _remove_audit_identity(events: Iterable[AuditEvent], subject: ErasureSubject) -> None:
        removed_at = timezone.now().isoformat()
        with audit_mutation_allowed("gdpr_identity_removal"):
            for event in events:
                remove_identity(event, subject, removed_at=removed_at)

    @classmethod
    def _sweep_erasure(
        cls, subject: ErasureSubject, writes: ErasureWrites, deletion_request: ComplianceLog, earlier_logs: list[Any]
    ) -> None:
        """Remove the person from what the erasure itself wrote, from the request and their compliance records.

        Audit rows written by receivers during the erasure (a profile save, a membership deleted
        with the user) hold the identifiers the erasure removed elsewhere. Identity removal keeps
        what a row proves, so the proof that a CNP was cleared, which names no one, stays as written.
        """
        written = AuditEvent.objects.filter(pk__in=writes.audit_event_ids)
        cls._remove_audit_identity(written, subject)
        removed_at = timezone.now().isoformat()
        remove_compliance_identity(deletion_request, subject, removed_at=removed_at)
        log_ids = {*writes.compliance_log_ids, *earlier_logs} - {deletion_request.pk}
        for log in ComplianceLog.objects.filter(pk__in=log_ids):
            remove_compliance_identity(log, subject, removed_at=removed_at)

    @staticmethod
    def _clear_cnp(rows: models.QuerySet[Any], field: str, *, id_key: str, where: str) -> None:
        """Clear the CNP `field` on `rows`, and audit each cleared row without the value.

        The rows are locked by the caller's filter, never by the CNP, and only then is it read which
        have one. A locking read filtered on the CNP would skip, without waiting, a row a writer is
        giving a CNP right now, and that CNP would survive. The value itself is never read, so an
        unreadable CNP cannot block the erasure.
        """
        locked = list(rows.select_for_update(of=("self",)).order_by("pk").values_list("pk", flat=True))
        selected = list(
            rows.model._base_manager.filter(pk__in=locked, **{f"{field}__isnull": False}).values_list(
                "pk", "customer_id"
            )
        )
        selected_pks = [pk for pk, _customer_id in selected]
        rows.filter(pk__in=selected_pks).update(**{field: None})
        # Audit only what the update cleared. A row that left `rows` in between (an invoice issued
        # meanwhile) was not updated and keeps its CNP, so it must not be recorded as cleared.
        now_clear = set(
            rows.model._base_manager.filter(pk__in=selected_pks, **{f"{field}__isnull": True}).values_list(
                "pk", flat=True
            )
        )
        for pk, customer_id in selected:
            if pk not in now_clear:
                continue
            AuditService.log_simple_event(
                "data_anonymization_completed",
                description=f"CNP cleared from {where} (GDPR erasure)",
                metadata={"field": field, id_key: pk, "customer_id": str(customer_id)},
                actor_type="system",
            )

    @classmethod
    def _delete_user_data(cls, user: User) -> Result[str, str]:
        """Complete data deletion (only when legally permitted)"""

        original_email = user.email
        try:
            # One savepoint, as for anonymisation: a protected row refusing user.delete() rolls the
            # audit-event deletion and the export revocation back instead of committing them.
            with transaction.atomic():
                cls._revoke_user_exports(user)
                # Then the chain head, whatever the chain flag: every evidence writer takes it before any
                # event row, so the deletes below cannot lock events ahead of a retention run's head lock.
                AuditIntegrityService.lock_for_evidence_write(None)

                # The person's own events go, tombstoned first so the audit chain records an
                # authorised removal. The rest stay without the person: evidence the law still
                # requires (GDPR Art. 17(3)(b)), staff actions on them, and their actions on
                # other people's data. The lock was taken by the export revocation above.
                subject = capture_subject(user)
                own, keep = cls._route_audit_events(subject)
                AuditIntegrityService.delete_with_tombstones(own, "gdpr_erasure")
                cls._remove_audit_identity(keep, subject)

                with audit_mutation_allowed("gdpr_erasure"):
                    # Delete user account
                    user.delete()

            logger.info(f"✅ [GDPR Deletion] User {original_email} deleted successfully")
            return Ok("User data deleted successfully")

        except Exception as e:
            logger.error(f"🔥 [GDPR Deletion] Failed to delete user {original_email}: {e}")
            return Err(f"Deletion failed: {e!s}")

    @staticmethod
    def _revoke_user_exports(user: User) -> None:
        """Close the user's GDPR exports now, and delete their files once the erasure commits.

        The rows are locked (an export being generated finishes first), expired and, if not yet
        done, cancelled, so nothing more is downloaded or written. File deletes are not
        transactional, so they run after commit: a rolled-back erasure deletes no file. A delete
        that fails is retried by the daily cleanup, because the row keeps its path and is expired.
        """
        from .export_files import untrack_export_file  # noqa: PLC0415  # Deferred: import cycle

        # The person's row first, as export processing locks it: an export being generated
        # finishes before this runs, and one requested meanwhile is refused once this commits.
        list(User.objects.select_for_update().filter(pk=user.pk).values_list("pk", flat=True))
        exports = list(DataExport.objects.select_for_update().filter(requested_by=user).values_list("pk", "file_path"))
        if not exports:
            return
        export_ids = [export_id for export_id, _path in exports]
        DataExport.objects.filter(pk__in=export_ids).update(expires_at=timezone.now())
        DataExport.objects.filter(pk__in=export_ids, status__in=("pending", "processing")).update(
            status="failed", error_message="Cancelled by GDPR erasure"
        )
        for export_id, path in exports:
            if path:
                transaction.on_commit(partial(untrack_export_file, export_id, path), robust=True)


class GDPRConsentService:
    """
    🔒 GDPR consent management service (Article 7 - Conditions for consent)

    Features:
    - Consent withdrawal management
    - Consent history tracking
    - Marketing consent granular control
    - Audit trail for all consent changes
    """

    @staticmethod
    def _propagate_marketing_consent(user: User, *, consent: bool) -> None:
        """Mirror a user's marketing-consent decision onto the customers they belong to.

        The marketing send audience (notifications/tasks.py) selects on Customer.marketing_consent,
        so a consent change on the User alone never reaches the send path (#226). Applied across the
        user's CustomerMembership set — a user may belong to several customers.

        Direction matters, because Customer.marketing_consent is a single flag shared by every
        member of the customer:

        - Withdrawal (consent=False) is unconditional and fail-closed: one member opting out
          suppresses that customer's marketing. That is the GDPR-safe default.
        - Granting (consent=True) is NOT unconditional. Blindly setting the shared flag True when
          one member opts in would silently re-subscribe another member who had previously
          withdrawn. So a grant only re-enables a customer where NO member is currently withdrawn.
          The acting user is treated as consenting (they just granted), even if their own row has
          not been persisted yet at call time.

        Only ACTIVE memberships participate, in both directions: a user removed from a
        customer neither suppresses it nor blocks its re-enable with a stale withdrawal.

        Each customer is saved individually (not bulk-updated) with _consent_source set, so
        the per-Customer marketing_consent signal (customers/signals.py) records the flip on
        the customer's own consent trail with GDPR Art. 7 source attribution — complementing,
        not duplicating, the user-attributed gdpr_consent event the callers log.
        """
        from apps.customers.models import Customer  # noqa: PLC0415  # Deferred: avoids circular import
        from apps.users.models import CustomerMembership  # noqa: PLC0415  # Deferred: avoids circular import

        customer_ids = list(
            Customer.objects.filter(memberships__user=user, memberships__is_active=True)
            .values_list("id", flat=True)
            .distinct()
        )
        if not customer_ids:
            return

        if consent:
            # Block any customer that still has a withdrawn ACTIVE member OTHER than the acting
            # user (the acting user has just consented, so their own row does not block the grant).
            blocked_ids = set(
                CustomerMembership.objects.filter(
                    customer_id__in=customer_ids, is_active=True, user__accepts_marketing=False
                )
                .exclude(user_id=user.id)
                .values_list("customer_id", flat=True)
            )
            customer_ids = [cid for cid in customer_ids if cid not in blocked_ids]

        for customer in Customer.objects.filter(id__in=customer_ids).exclude(marketing_consent=consent).order_by("pk"):
            customer.marketing_consent = consent
            customer._consent_source = "gdpr_consent_service"  # type: ignore[attr-defined]  # transient signal-instance attr; read via getattr in customers.signals
            customer._consent_category = "marketing"  # type: ignore[attr-defined]  # transient signal-instance attr; read via getattr in customers.signals
            customer.save(update_fields=["marketing_consent", "updated_at"])

    @classmethod
    @transaction.atomic
    def withdraw_consent(cls, user: User, consent_types: list[str], request_ip: str | None = None) -> Result[str, str]:
        """Withdraw specific types of consent"""

        try:
            # Not "data_processing": it performs the account's contract and is no consent (ADR-0062).
            # Erasing the account is a deletion request (GDPRDeletionService).
            valid_types = ["marketing", "analytics", "cookies"]
            invalid_types = [ct for ct in consent_types if ct not in valid_types]
            if invalid_types:
                return Err(f"Invalid consent types: {invalid_types}")

            # The locked row, not the caller's instance (request.user): every write below names its
            # fields, so nothing changed meanwhile, such as an administrator's 2FA reset, is
            # written back (#689).
            user = User.objects.select_for_update().get(pk=user.pk)
            changes_made = []

            # Handle marketing consent withdrawal
            if "marketing" in consent_types and user.accepts_marketing:
                user.accepts_marketing = False
                user.save(update_fields=["accepts_marketing"])
                # The marketing send audience filters on Customer.marketing_consent, NOT this
                # User flag, so clearing the flag alone left the customer still receiving mail
                # (#226). Propagate to every customer the user belongs to.
                cls._propagate_marketing_consent(user, consent=False)
                changes_made.append("marketing_communications")

            if changes_made:
                # Each change above has already been written: the marketing flag by name, and the
                # anonymisation by _anonymize_user_records on this same locked instance.

                # Log consent withdrawal
                compliance_request = ComplianceEventRequest(
                    compliance_type="gdpr_consent",
                    reference_id=f"consent_withdrawal_{user.id}_{uuid.uuid4().hex[:8]}",
                    description=f"Consent withdrawn for: {', '.join(changes_made)}",
                    user=user,
                    status="success",
                    evidence={
                        "withdrawn_consents": consent_types,
                        "changes_made": changes_made,
                        "withdrawal_date": timezone.now().isoformat(),
                    },
                    metadata={"ip_address": request_ip},
                )
                AuditService.log_compliance_event(compliance_request)

            logger.info(f"✅ [GDPR Consent] Consent withdrawn for {user.email}: {changes_made}")
            return Ok(f"Consent withdrawn for: {', '.join(changes_made)}")

        except Exception as e:
            logger.error(f"🔥 [GDPR Consent] Failed to withdraw consent for {user.email}: {e}")
            # Err without raising would COMMIT any propagation already written — roll back.
            transaction.set_rollback(True)
            return Err(f"Consent withdrawal failed: {e!s}")

    @classmethod
    def get_consent_history(cls, user: User) -> list[ConsentHistoryEntry]:
        """Get user's consent history for transparency"""

        try:
            consent_logs = ComplianceLog.objects.filter(compliance_type="gdpr_consent", user=user).order_by(
                "-timestamp"
            )

            # ⚡ PERFORMANCE: Use list comprehension for better performance
            history: list[ConsentHistoryEntry] = [
                {
                    "timestamp": log.timestamp.isoformat(),
                    "action": log.description,
                    "description": log.description,  # Include both for backward compatibility
                    "status": log.status,
                    "evidence": log.evidence,
                }
                for log in consent_logs
            ]

            return history

        except Exception as e:
            logger.error(f"🔥 [GDPR Consent] Failed to get consent history for {user.email}: {e}")
            return []

    @classmethod
    @transaction.atomic
    def record_cookie_consent(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        cls,
        *,
        cookie_id: str,
        status: str,
        functional: bool = False,
        analytics: bool = False,
        marketing: bool = False,
        ip_address: str | None = None,
        user_agent: str = "",
        user_id: int | None = None,
        language: str = "",
    ) -> Result[CookieConsent, str]:
        """
        Record cookie consent from Portal (via GDPR API).

        Handles both anonymous (cookie_id only) and authenticated (user_id) consent.
        When user_id is provided with a cookie_id, also links any prior anonymous
        CookieConsent records with the same cookie_id to this user. The choice records the
        Cookie Policy release in force in the visitor's language.
        """
        from apps.common.legal import LegalDocument, current_legal_document  # noqa: PLC0415  # ADR-0007

        from .signals import (  # noqa: PLC0415  # Deferred: avoids circular import
            cookie_consent_updated,  # Circular: signals<->services  # Deferred: avoids circular import
        )

        try:
            status_map = {
                "accepted_all": "accepted_all",
                "accepted_essential": "accepted_essential",
                "customized": "customized",
                "withdrawn": "withdrawn",
            }
            consent_status = status_map.get(status, "customized")

            user = None
            if user_id is not None:
                with contextlib.suppress(User.DoesNotExist):
                    user = User.objects.get(id=user_id, is_active=True)

            policy = current_legal_document(LegalDocument.Kind.COOKIES, language)
            defaults = {
                "status": consent_status,
                "essential_cookies": True,
                "functional_cookies": functional,
                "analytics_cookies": analytics,
                "marketing_cookies": marketing,
                "ip_address": ip_address,
                "user_agent": (user_agent or "")[:500],
                "cookie_document": policy,
                "consent_version": policy.release if policy else "",
            }

            # Always use cookie_id as the SOLE lookup key — one cookie_id = one row.
            # Using user__isnull=True in the anonymous branch would create a second
            # row after the authenticated branch sets user, leading to
            # MultipleObjectsReturned on the next authenticated call.
            # When anonymous, user is omitted from defaults so existing user
            # associations are preserved (e.g., user logs out, updates preferences).
            if user:
                defaults["user"] = user

            consent, _created = CookieConsent.objects.update_or_create(
                cookie_id=cookie_id,
                defaults=defaults,
            )

            # Emit signal → triggers dual audit trail:
            # 1. AuditEvent (security monitoring)
            # 2. ComplianceLog (GDPR reporting)
            # See audit_cookie_consent_change() in signals.py
            cookie_consent_updated.send(
                sender=cls,
                consent=consent,
                user=user,
                ip_address=ip_address,
                user_agent=user_agent,
            )

            logger.info(
                f"✅ [GDPR Cookie] Consent recorded: "
                f"user={'anonymous' if not user else user.email}, status={consent_status}"
            )
            return Ok(consent)

        except Exception as e:
            logger.error(f"🔥 [GDPR Cookie] Failed to record consent: {e}")
            return Err(f"Failed to record cookie consent: {e!s}")

    @classmethod
    def get_cookie_consent_history(cls, user: User) -> list[dict[str, Any]]:
        """Get cookie consent records for a user."""
        try:
            consents = CookieConsent.objects.filter(user=user).order_by("-updated_at")
            return [
                {
                    "id": str(c.id),
                    "status": c.status,
                    "essential": c.essential_cookies,
                    "functional": c.functional_cookies,
                    "analytics": c.analytics_cookies,
                    "marketing": c.marketing_cookies,
                    "consent_version": c.consent_version,
                    "created_at": c.created_at.isoformat(),
                    "updated_at": c.updated_at.isoformat(),
                }
                for c in consents
            ]
        except Exception as e:
            logger.error(f"🔥 [GDPR Cookie] Failed to get cookie history for {user.email}: {e}")
            return []


# ===============================================================================
# BILLING AUDIT SERVICE
# ===============================================================================


class BillingAuditService:
    """
    🧾 Specialized billing audit service for Romanian compliance

    Features:
    - Invoice lifecycle event tracking
    - Payment processing audit trails
    - VAT and e-Factura compliance logging
    - Credit and balance management events
    - Romanian business law compliance
    """

    @staticmethod
    def log_invoice_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log invoice-related audit event with financial context

        Args:
            event_data: Business event data containing event type, invoice, and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # Build invoice-specific metadata
        invoice_metadata = {
            "invoice_number": event_data.business_object.number,
            "invoice_status": event_data.business_object.status,
            "customer_id": str(event_data.business_object.customer.id),
            "customer_name": event_data.business_object.bill_to_name
            or event_data.business_object.customer.company_name,
            "currency": event_data.business_object.currency.code,
            "total_amount": str(event_data.business_object.total),
            "total_cents": event_data.business_object.total_cents,
            "vat_amount": str(event_data.business_object.tax_amount),
            "vat_cents": event_data.business_object.tax_cents,
            "due_date": event_data.business_object.due_at.isoformat() if event_data.business_object.due_at else None,
            "issued_date": event_data.business_object.issued_at.isoformat()
            if event_data.business_object.issued_at
            else None,
            "is_overdue": event_data.business_object.is_overdue(),
            "romanian_compliance": {
                "efactura_id": event_data.business_object.efactura_id,
                "efactura_sent": event_data.business_object.efactura_sent,
                "efactura_sent_date": event_data.business_object.efactura_sent_date.isoformat()
                if event_data.business_object.efactura_sent_date
                else None,
            },
            **event_data.context.metadata,
        }

        # Enhanced context with invoice metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(invoice_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=event_data.business_object,
            old_values=event_data.old_values,
            new_values=event_data.new_values,
            description=event_data.description
            or f"Invoice {event_data.event_type.replace('_', ' ').title()}: {event_data.business_object.number}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_payment_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log payment-related audit event with transaction context

        Args:
            event_data: Business event data containing event type, payment, and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # Build payment-specific metadata
        payment_metadata = {
            "payment_id": str(event_data.business_object.id) if hasattr(event_data.business_object, "id") else None,
            "customer_id": str(event_data.business_object.customer.id),
            "customer_name": event_data.business_object.customer.company_name,
            "payment_method": event_data.business_object.payment_method,
            "amount": str(event_data.business_object.amount),
            "amount_cents": event_data.business_object.amount_cents,
            "currency": event_data.business_object.currency.code,
            "status": event_data.business_object.status,
            "gateway_txn_id": event_data.business_object.gateway_txn_id,
            "reference_number": event_data.business_object.reference_number,
            "received_at": event_data.business_object.received_at.isoformat(),
            "invoice_id": str(event_data.business_object.invoice.id) if event_data.business_object.invoice else None,
            "invoice_number": event_data.business_object.invoice.number if event_data.business_object.invoice else None,
            "financial_impact": True,
            **event_data.context.metadata,
        }

        # Enhanced context with payment metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(payment_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=event_data.business_object,
            old_values=event_data.old_values,
            new_values=event_data.new_values,
            description=event_data.description
            or f"Payment {event_data.event_type.replace('_', ' ').title()}: {event_data.business_object.amount} {event_data.business_object.currency.code}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_proforma_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log proforma-related audit event

        Args:
            event_data: Business event data containing event type, proforma, and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # Build proforma-specific metadata
        proforma_metadata = {
            "proforma_number": event_data.business_object.number,
            "customer_id": str(event_data.business_object.customer.id),
            "customer_name": event_data.business_object.bill_to_name
            or event_data.business_object.customer.company_name,
            "currency": event_data.business_object.currency.code,
            "total_amount": str(event_data.business_object.total),
            "total_cents": event_data.business_object.total_cents,
            "vat_amount": str(event_data.business_object.tax_amount),
            "vat_cents": event_data.business_object.tax_cents,
            "valid_until": event_data.business_object.valid_until.isoformat(),
            "is_expired": event_data.business_object.is_expired,
            "created_at": event_data.business_object.created_at.isoformat(),
            **event_data.context.metadata,
        }

        # Enhanced context with proforma metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(proforma_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=event_data.business_object,
            old_values=event_data.old_values,
            new_values=event_data.new_values,
            description=event_data.description
            or f"Proforma {event_data.event_type.replace('_', ' ').title()}: {event_data.business_object.number}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_credit_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log credit ledger audit event

        Args:
            event_data: Business event data containing event type, credit entry, and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # Build credit-specific metadata
        credit_metadata = {
            "customer_id": str(event_data.business_object.customer.id),
            "customer_name": event_data.business_object.customer.company_name,
            "delta_amount": str(event_data.business_object.delta),
            "delta_cents": event_data.business_object.delta_cents,
            "reason": event_data.business_object.reason,
            "invoice_id": str(event_data.business_object.invoice.id) if event_data.business_object.invoice else None,
            "payment_id": str(event_data.business_object.payment.id) if event_data.business_object.payment else None,
            "created_at": event_data.business_object.created_at.isoformat(),
            "financial_impact": True,
            **event_data.context.metadata,
        }

        # Enhanced context with credit metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(credit_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=event_data.business_object,
            description=event_data.description
            or f"Credit {event_data.event_type.replace('_', ' ').title()}: {event_data.business_object.delta} for {event_data.business_object.customer.company_name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


# ===============================================================================
# ORDERS AUDIT SERVICE
# ===============================================================================


class OrdersAuditService:
    """
    📦 Specialized orders audit service for order lifecycle tracking

    Features:
    - Complete order lifecycle event tracking
    - Order item changes and provisioning status
    - Customer order behavior analysis
    - Inventory and fulfillment audit trails
    - Romanian compliance for business orders
    """

    @staticmethod
    def log_order_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log order-related audit event with business context

        Args:
            event_data: Business event data containing event type, order, and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # Build order-specific metadata
        order_metadata = {
            "order_number": event_data.business_object.order_number,
            "order_status": event_data.business_object.status,
            "customer_id": str(event_data.business_object.customer.id),
            "customer_email": event_data.business_object.customer_email,
            "customer_name": event_data.business_object.customer_name,
            "customer_company": event_data.business_object.customer_company,
            "customer_vat_id": event_data.business_object.customer_vat_id,
            "currency": event_data.business_object.currency.code,
            "total_amount": str(event_data.business_object.total),
            "total_cents": event_data.business_object.total_cents,
            "subtotal_cents": event_data.business_object.subtotal_cents,
            "tax_cents": event_data.business_object.tax_cents,
            "discount_cents": event_data.business_object.discount_cents,
            "payment_method": event_data.business_object.payment_method,
            "transaction_id": event_data.business_object.transaction_id,
            "is_draft": event_data.business_object.is_draft,
            "is_paid": event_data.business_object.is_paid,
            "can_be_cancelled": event_data.business_object.can_be_cancelled,
            "created_at": event_data.business_object.created_at.isoformat(),
            "completed_at": event_data.business_object.completed_at.isoformat()
            if event_data.business_object.completed_at
            else None,
            "expires_at": event_data.business_object.expires_at.isoformat()
            if event_data.business_object.expires_at
            else None,
            "invoice_id": str(event_data.business_object.invoice.id) if event_data.business_object.invoice else None,
            "invoice_number": event_data.business_object.invoice.number if event_data.business_object.invoice else None,
            "source_tracking": {
                "source_ip": event_data.business_object.source_ip,
                "user_agent": event_data.business_object.user_agent[:200]
                if event_data.business_object.user_agent
                else None,  # Truncate for storage
                "referrer": event_data.business_object.referrer,
                "utm_source": event_data.business_object.utm_source,
                "utm_medium": event_data.business_object.utm_medium,
                "utm_campaign": event_data.business_object.utm_campaign,
            },
            "items_count": event_data.business_object.items.count()
            if hasattr(event_data.business_object, "items")
            else 0,
            **event_data.context.metadata,
        }

        # Enhanced context with order metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(order_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=event_data.business_object,
            old_values=event_data.old_values,
            new_values=event_data.new_values,
            description=event_data.description
            or f"Order {event_data.event_type.replace('_', ' ').title()}: {event_data.business_object.order_number}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_order_item_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log order item-related audit event with product context

        Args:
            event_data: Business event data containing event type, order item, and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # Build order item-specific metadata
        item_metadata = {
            "order_number": event_data.business_object.order.order_number,
            "order_status": event_data.business_object.order.status,
            "product_id": str(event_data.business_object.product.id),
            "product_name": event_data.business_object.product_name,
            "product_type": event_data.business_object.product_type,
            "billing_period": event_data.business_object.billing_period,
            "quantity": event_data.business_object.quantity,
            "unit_price": str(event_data.business_object.unit_price),
            "unit_price_cents": event_data.business_object.unit_price_cents,
            "setup_fee": str(event_data.business_object.setup_fee),
            "setup_cents": event_data.business_object.setup_cents,
            "tax_rate": str(event_data.business_object.tax_rate),
            "tax_amount": str(event_data.business_object.tax_amount),
            "tax_cents": event_data.business_object.tax_cents,
            "line_total": str(event_data.business_object.line_total),
            "line_total_cents": event_data.business_object.line_total_cents,
            "domain_name": event_data.business_object.domain_name,
            "provisioning_status": event_data.business_object.provisioning_status,
            "provisioning_notes": event_data.business_object.provisioning_notes,
            "provisioned_at": event_data.business_object.provisioned_at.isoformat()
            if event_data.business_object.provisioned_at
            else None,
            "service_id": str(event_data.business_object.service.id) if event_data.business_object.service else None,
            "config": event_data.business_object.config,
            **event_data.context.metadata,
        }

        # Enhanced context with order item metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(item_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=event_data.business_object,
            old_values=event_data.old_values,
            new_values=event_data.new_values,
            description=event_data.description
            or f"Order Item {event_data.event_type.replace('_', ' ').title()}: {event_data.business_object.product_name} in {event_data.business_object.order.order_number}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_provisioning_event(event_data: BusinessEventData) -> AuditEvent:
        """
        Log provisioning-related audit event

        Args:
            event_data: Business event data containing event type, business object (order_item or service), and context info
        """
        # Use default context if none provided
        event_data.context = _with_user(event_data.context, event_data.user)

        # For provisioning events, business_object can be either order_item or service
        # We need to handle both cases appropriately
        order_item = None
        service = None

        # Determine if business_object is an order_item or service
        if hasattr(event_data.business_object, "order"):
            # It's an order_item
            order_item = event_data.business_object
            service = getattr(order_item, "service", None)
        else:
            # It's a service, we need to get the related order_item
            service = event_data.business_object
            order_item = getattr(service, "order_item", None) if service else None

        # Build provisioning-specific metadata
        if order_item:
            provisioning_metadata = {
                "order_number": order_item.order.order_number,
                "order_item_id": str(order_item.id),
                "product_name": order_item.product_name,
                "product_type": order_item.product_type,
                "domain_name": order_item.domain_name,
                "provisioning_status": order_item.provisioning_status,
                "provisioning_notes": order_item.provisioning_notes,
                "config": order_item.config,
                "service_id": str(service.id) if service else None,
                "service_type": service.service_plan.plan_type if service else None,
                "customer_id": str(order_item.order.customer.id),
                "customer_name": order_item.order.customer_name,
                **event_data.context.metadata,
            }
            product_name = order_item.product_name
        else:
            # Fallback to service-only metadata
            provisioning_metadata = {
                "service_id": str(service.id) if service else None,
                "service_type": service.service_plan.plan_type if service else "unknown",
                **event_data.context.metadata,
            }
            product_name = service.service_name if service else "unknown service"

        # Enhanced context with provisioning metadata
        enhanced_context = AuditContext(
            user=event_data.context.user,
            ip_address=event_data.context.ip_address,
            user_agent=event_data.context.user_agent,
            request_id=event_data.context.request_id,
            session_key=event_data.context.session_key,
            metadata=serialize_metadata(provisioning_metadata),
            actor_type=event_data.context.actor_type,
        )

        # Create audit event data using the service as content object if available, otherwise order_item
        audit_event_data = AuditEventData(
            event_type=event_data.event_type,
            content_object=service or order_item or event_data.business_object,
            description=event_data.description
            or f"Provisioning {event_data.event_type.replace('_', ' ').title()}: {product_name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


class CustomersAuditService:
    """
    👤 Specialized customers audit service for customer lifecycle tracking

    Features:
    - Complete customer lifecycle event tracking
    - Customer profile changes and compliance monitoring
    - Tax profile modifications (Romanian CUI, VAT validation)
    - Billing profile updates and credit management
    - Address management with Romanian postal compliance
    - Payment method lifecycle and security tracking
    - GDPR consent tracking and marketing preferences
    - Customer interaction notes and feedback processing
    """

    @staticmethod
    def log_customer_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        customer: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log customer-related audit event with comprehensive context

        Args:
            event_type: Type of customer event (created, updated, status_changed, etc.)
            customer: Customer model instance
            user: User who triggered the event (if any)
            context: Additional audit context
            old_values: Previous values for comparison
            new_values: New values after change
            description: Human-readable description
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Identifiers and flags only (row 56): the record's values live in old_values and
        # new_values, where an erasure finds them, never copied into metadata.
        changed_fields = sorted(set(old_values or {}) | set(new_values or {})) if old_values else []
        customer_metadata = {
            "customer_id": str(customer.id),
            "customer_type": customer.customer_type,
            "status": customer.status,
            "changed_fields": changed_fields,
            "data_processing_consent": customer.data_processing_consent,
            "marketing_consent": customer.marketing_consent,
            "is_deleted": customer.is_deleted,
            # Compliance tracking
            "romanian_compliance": {
                "has_tax_profile": hasattr(customer, "tax_profile"),
                "has_billing_profile": hasattr(customer, "billing_profile"),
                "has_addresses": customer.addresses.exists() if hasattr(customer, "addresses") else False,
            },
            **context.metadata,
        }

        # Enhanced context with customer metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(customer_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=customer,
            old_values=old_values,
            new_values=new_values,
            description=description
            or f"Customer {event_type.replace('_', ' ').title()}: {customer.get_display_name()}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_tax_profile_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        tax_profile: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log customer tax profile audit event with Romanian compliance context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build tax profile-specific metadata
        tax_metadata = {
            "customer_id": str(tax_profile.customer.id),
            "customer_name": tax_profile.customer.get_display_name(),
            "cui": tax_profile.cui,
            "registration_number": tax_profile.registration_number,
            "is_vat_payer": tax_profile.is_vat_payer,
            "vat_number": tax_profile.vat_number,
            "vat_rate": float(tax_profile.vat_rate) if tax_profile.vat_rate is not None else None,
            "reverse_charge_eligible": tax_profile.reverse_charge_eligible,
            "cui_valid": tax_profile.validate_cui() if tax_profile.cui else None,
            # A Romanian CUI is stored as digits, without an RO prefix; foreign tax IDs keep theirs.
            "is_romanian_entity": is_romanian_cui(tax_profile.cui),
            "created_at": tax_profile.created_at.isoformat(),
            "updated_at": tax_profile.updated_at.isoformat(),
            **context.metadata,
        }

        # Enhanced context with tax profile metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(tax_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=tax_profile,
            old_values=old_values,
            new_values=new_values,
            description=description
            or f"Tax profile {event_type.replace('_', ' ').title()}: {tax_profile.customer.get_display_name()}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_billing_profile_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        billing_profile: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log customer billing profile audit event with financial context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build billing profile-specific metadata
        billing_metadata = {
            "customer_id": str(billing_profile.customer.id),
            "customer_name": billing_profile.customer.get_display_name(),
            "payment_terms": billing_profile.payment_terms,
            "credit_limit": float(billing_profile.credit_limit),
            "credit_limit_currency": default_selling_currency(),
            "preferred_currency": billing_profile.preferred_currency,
            "account_balances": {
                code: format(amount, ".2f") for code, amount in billing_profile.get_account_balances().items()
            },
            "created_at": billing_profile.created_at.isoformat(),
            "updated_at": billing_profile.updated_at.isoformat(),
            **context.metadata,
        }

        # Enhanced context with billing profile metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(billing_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=billing_profile,
            old_values=old_values,
            new_values=new_values,
            description=description
            or f"Billing profile {event_type.replace('_', ' ').title()}: {billing_profile.customer.get_display_name()}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_address_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        address: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log customer address audit event with Romanian compliance context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build address-specific metadata
        address_metadata = {
            "customer_id": str(address.customer.id),
            "customer_name": address.customer.get_display_name(),
            "is_primary": address.is_primary,
            "is_billing": address.is_billing,
            "label": address.label,
            "address_line1": address.address_line1,
            "address_line2": address.address_line2,
            "city": address.city,
            "county": address.county,
            "postal_code": address.postal_code,
            "country": address.country,
            "is_current": address.is_current,
            "version": address.version,
            "is_validated": address.is_validated,
            "validated_at": address.validated_at.isoformat() if address.validated_at else None,
            "full_address": address.get_full_address(),
            "is_romanian_address": normalize_country_code(address.country) == "RO",
            "created_at": address.created_at.isoformat(),
            "updated_at": address.updated_at.isoformat(),
            **context.metadata,
        }

        # Enhanced context with address metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(address_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=address,
            old_values=old_values,
            new_values=new_values,
            description=description
            or f"Address {event_type.replace('_', ' ').title()}: {address.customer.get_display_name()}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_payment_method_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        payment_method: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log customer payment method audit event with security context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build payment method-specific metadata (avoiding sensitive data)
        payment_metadata = {
            "customer_id": str(payment_method.customer.id),
            "customer_name": payment_method.customer.get_display_name(),
            "method_type": payment_method.method_type,
            "display_name": payment_method.display_name,
            "last_four": payment_method.last_four,
            "is_default": payment_method.is_default,
            "is_active": payment_method.is_active,
            "has_stripe_integration": bool(payment_method.stripe_payment_method_id),
            "has_bank_details": bool(payment_method.bank_details),
            "created_at": payment_method.created_at.isoformat(),
            "updated_at": payment_method.updated_at.isoformat(),
            # Security context
            "security_sensitive": True,
            "pci_compliance_required": payment_method.method_type in ["stripe_card", "bank_transfer"],
            **context.metadata,
        }

        # Enhanced context with payment method metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(payment_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=payment_method,
            old_values=old_values,
            new_values=new_values,
            description=description
            or f"Payment method {event_type.replace('_', ' ').title()}: {payment_method.customer.get_display_name()}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_note_event(
        event_type: str,
        note: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log customer note audit event with interaction context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build note-specific metadata
        note_metadata = {
            "customer_id": str(note.customer.id),
            "customer_name": note.customer.get_display_name(),
            "note_type": note.note_type,
            "title": note.title,
            "is_important": note.is_important,
            "is_private": note.is_private,
            "created_by": note.created_by.email if note.created_by else None,
            "created_at": note.created_at.isoformat(),
            "content_length": len(note.content) if note.content else 0,
            "is_feedback": note.note_type in ["complaint", "compliment"],
            **context.metadata,
        }

        # Enhanced context with note metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(note_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=note,
            description=description or f"Customer note {event_type.replace('_', ' ').title()}: {note.title}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


# ===============================================================================
# PROVISIONING AUDIT SERVICE
# ===============================================================================


class ProvisioningAuditService:
    """
    🔧 Provisioning audit service for PRAHO Platform
    Specialized audit logging for hosting service lifecycle management.

    Features:
    - Service plan creation, pricing changes, and availability updates
    - Service lifecycle events (provisioning, activation, suspension, termination)
    - Server infrastructure changes and capacity monitoring
    - Service relationships and dependency tracking
    - Service group coordination and billing management
    - Service domain binding and DNS configuration
    - Provisioning task execution and failure tracking
    - Romanian hosting compliance and security logging
    """

    @staticmethod
    def log_service_plan_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        service_plan: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log service plan audit event with pricing and availability context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build service plan-specific metadata
        plan_metadata = {
            "service_plan_id": str(service_plan.id),
            "service_plan_name": service_plan.name,
            "plan_type": service_plan.plan_type,
            "price_monthly_ron": float(service_plan.price_monthly),
            "price_quarterly_ron": float(service_plan.price_quarterly) if service_plan.price_quarterly else None,
            "price_annual_ron": float(service_plan.price_annual) if service_plan.price_annual else None,
            "setup_fee_ron": float(service_plan.setup_fee),
            "includes_vat": service_plan.includes_vat,
            "is_active": service_plan.is_active,
            "is_public": service_plan.is_public,
            "auto_provision": service_plan.auto_provision,
            "sort_order": service_plan.sort_order,
            "disk_space_gb": service_plan.disk_space_gb,
            "bandwidth_gb": service_plan.bandwidth_gb,
            "email_accounts": service_plan.email_accounts,
            "databases": service_plan.databases,
            "cpu_cores": service_plan.cpu_cores,
            "ram_gb": service_plan.ram_gb,
            "created_at": service_plan.created_at.isoformat(),
            "updated_at": service_plan.updated_at.isoformat(),
            # Romanian hosting context
            "romanian_vat_compliance": service_plan.includes_vat,
            "high_value_plan": float(service_plan.price_monthly) >= HIGH_VALUE_PLAN_THRESHOLD_RON,
            **context.metadata,
        }

        # Enhanced context with service plan metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(plan_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=service_plan,
            old_values=old_values,
            new_values=new_values,
            description=description or f"Service plan {event_type.replace('_', ' ').title()}: {service_plan.name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_server_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        server: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log server infrastructure audit event with capacity and resource context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build server-specific metadata
        server_metadata = {
            "server_id": str(server.id),
            "server_name": server.name,
            "hostname": server.hostname,
            "server_type": server.server_type,
            "status": server.status,
            "primary_ip": str(server.primary_ip),
            "secondary_ips": server.secondary_ips,
            "location": server.location,
            "datacenter": server.datacenter,
            "cpu_model": server.cpu_model,
            "cpu_cores": server.cpu_cores,
            "ram_gb": server.ram_gb,
            "disk_type": server.disk_type,
            "disk_capacity_gb": server.disk_capacity_gb,
            "os_type": server.os_type,
            "control_panel": server.control_panel,
            "provider": server.provider,
            "provider_instance_id": server.provider_instance_id,
            "monthly_cost_ron": float(server.monthly_cost),
            "max_services": server.max_services,
            "active_services_count": server.active_services_count,
            "is_active": server.is_active,
            # Resource utilization
            "cpu_usage_percent": float(server.cpu_usage_percent) if server.cpu_usage_percent else None,
            "ram_usage_percent": float(server.ram_usage_percent) if server.ram_usage_percent else None,
            "disk_usage_percent": float(server.disk_usage_percent) if server.disk_usage_percent else None,
            "resource_usage_average": server.resource_usage_average,
            # Timestamps
            "last_maintenance": server.last_maintenance.isoformat() if server.last_maintenance else None,
            "next_maintenance": server.next_maintenance.isoformat() if server.next_maintenance else None,
            "created_at": server.created_at.isoformat(),
            "updated_at": server.updated_at.isoformat(),
            # Server health context
            "is_overloaded": server.resource_usage_average > SERVER_OVERLOAD_THRESHOLD_PERCENT,
            "needs_maintenance": server.status == "maintenance",
            "is_critical_infrastructure": server.server_type in ["vps_host", "dedicated"],
            **context.metadata,
        }

        # Enhanced context with server metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(server_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=server,
            old_values=old_values,
            new_values=new_values,
            description=description or f"Server {event_type.replace('_', ' ').title()}: {server.name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_service_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        service: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log service lifecycle audit event with customer and billing context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build service-specific metadata; the renewal is read once (it queries the subscription).
        next_billing_date = service.get_next_billing_date()
        service_metadata = {
            "service_id": str(service.id),
            "service_name": service.service_name,
            "domain": service.domain,
            "username": service.username,
            "customer_id": str(service.customer.id),
            "customer_name": service.customer.get_display_name(),
            "customer_type": service.customer.customer_type,
            "service_plan_id": str(service.service_plan.id),
            "service_plan_name": service.service_plan.name,
            "service_plan_type": service.service_plan.plan_type,
            "server_id": str(service.server.id) if service.server else None,
            "server_name": service.server.name if service.server else None,
            "status": service.status,
            "billing_cycle": service.billing_cycle,
            "price_ron": float(service.price),
            "setup_fee_paid": service.setup_fee_paid,
            "auto_renew": service.auto_renew,
            # Resource usage
            "disk_usage_mb": service.disk_usage_mb,
            "bandwidth_usage_mb": service.bandwidth_usage_mb,
            "email_accounts_used": service.email_accounts_used,
            "databases_used": service.databases_used,
            # Service lifecycle timestamps
            "created_at": service.created_at.isoformat(),
            "activated_at": service.activated_at.isoformat() if service.activated_at else None,
            "suspended_at": service.suspended_at.isoformat() if service.suspended_at else None,
            "expires_at": service.expires_at.isoformat() if service.expires_at else None,
            "updated_at": service.updated_at.isoformat(),
            # Business context
            "is_overdue": service.is_overdue,
            "days_until_expiry": service.days_until_expiry,
            "next_billing_date": next_billing_date.isoformat() if next_billing_date else None,
            # Romanian compliance context
            "romanian_business_service": service.customer.customer_type == "company",
            "has_cui": bool(service.customer.get_tax_profile() and service.customer.get_tax_profile().cui),
            "suspension_reason": service.suspension_reason,
            "admin_notes": service.admin_notes[:200] if service.admin_notes else None,  # Truncate for audit
            # Provisioning context
            "last_provisioning_attempt": service.last_provisioning_attempt.isoformat()
            if service.last_provisioning_attempt
            else None,
            "has_provisioning_errors": bool(service.provisioning_errors),
            **context.metadata,
        }

        # Enhanced context with service metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(service_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=service,
            old_values=old_values,
            new_values=new_values,
            description=description or f"Service {event_type.replace('_', ' ').title()}: {service.service_name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_service_relationship_event(
        event_type: str,
        relationship: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log service relationship audit event with dependency context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build relationship-specific metadata
        relationship_metadata = {
            "relationship_id": str(relationship.id),
            "parent_service_id": str(relationship.parent_service.id),
            "parent_service_name": relationship.parent_service.service_name,
            "child_service_id": str(relationship.child_service.id),
            "child_service_name": relationship.child_service.service_name,
            "relationship_type": relationship.relationship_type,
            "billing_impact": relationship.billing_impact,
            "is_required": relationship.is_required,
            "auto_provision": relationship.auto_provision,
            "cascade_suspend": relationship.cascade_suspend,
            "cascade_terminate": relationship.cascade_terminate,
            "discount_percentage": float(relationship.discount_percentage),
            "fixed_discount_cents": relationship.fixed_discount_cents,
            "is_active": relationship.is_active,
            "notes": relationship.notes[:200] if relationship.notes else None,  # Truncate for audit
            "created_at": relationship.created_at.isoformat(),
            "updated_at": relationship.updated_at.isoformat(),
            # Business context
            "affects_billing": relationship.billing_impact in ["discounted", "included", "prorated"],
            "creates_dependency": relationship.is_required,
            "enables_automation": relationship.auto_provision,
            **context.metadata,
        }

        # Enhanced context with relationship metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(relationship_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=relationship,
            description=description
            or f"Service relationship {event_type.replace('_', ' ').title()}: {relationship.parent_service.service_name} → {relationship.child_service.service_name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_service_group_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        service_group: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log service group audit event with coordination and billing context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build service group-specific metadata
        group_metadata = {
            "service_group_id": str(service_group.id),
            "service_group_name": service_group.name,
            "description": service_group.description[:200] if service_group.description else None,  # Truncate for audit
            "group_type": service_group.group_type,
            "customer_id": str(service_group.customer.id),
            "customer_name": service_group.customer.get_display_name(),
            "status": service_group.status,
            "billing_cycle": service_group.billing_cycle,
            "auto_provision": service_group.auto_provision,
            "coordinated_billing": service_group.coordinated_billing,
            "total_services": service_group.total_services,
            "active_services": service_group.active_services,
            "notes": service_group.notes[:200] if service_group.notes else None,  # Truncate for audit
            "created_at": service_group.created_at.isoformat(),
            "updated_at": service_group.updated_at.isoformat(),
            # Business context
            "is_complex_package": service_group.group_type in ["package", "bundle"],
            "requires_coordination": service_group.coordinated_billing or service_group.auto_provision,
            "has_multiple_services": service_group.total_services > 1,
            **context.metadata,
        }

        # Enhanced context with service group metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(group_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=service_group,
            old_values=old_values,
            new_values=new_values,
            description=description or f"Service group {event_type.replace('_', ' ').title()}: {service_group.name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_provisioning_task_event(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        task: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log provisioning task audit event with execution and performance context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build provisioning task-specific metadata
        task_metadata = {
            "task_id": str(task.id),
            "task_type": task.task_type,
            "status": task.status,
            "service_id": str(task.service.id),
            "service_name": task.service.service_name,
            "customer_id": str(task.service.customer.id),
            "customer_name": task.service.customer.get_display_name(),
            "retry_count": task.retry_count,
            "max_retries": task.max_retries,
            "can_retry": task.can_retry,
            "duration_seconds": task.duration_seconds,
            "parameters": task.parameters,
            "result": task.result,
            "error_message": task.error_message[:500] if task.error_message else None,  # Truncate for audit
            # Timestamps
            "created_at": task.created_at.isoformat(),
            "started_at": task.started_at.isoformat() if task.started_at else None,
            "completed_at": task.completed_at.isoformat() if task.completed_at else None,
            "next_retry_at": task.next_retry_at.isoformat() if task.next_retry_at else None,
            "updated_at": task.updated_at.isoformat(),
            # Performance context
            "is_long_running": task.duration_seconds > LONG_RUNNING_TASK_THRESHOLD_SECONDS,
            "is_failing": task.status == "failed",
            "needs_retry": task.can_retry,
            "is_critical": task.task_type in ["create_service", "terminate_service"],
            **context.metadata,
        }

        # Enhanced context with provisioning task metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(task_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=task,
            old_values=old_values,
            new_values=new_values,
            description=description
            or f"Provisioning task {event_type.replace('_', ' ').title()}: {task.get_task_type_display()}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_service_domain_event(
        event_type: str,
        service_domain: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log service domain binding audit event with DNS and SSL context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build service domain-specific metadata
        domain_metadata = {
            "service_domain_id": str(service_domain.id),
            "service_id": str(service_domain.service.id),
            "service_name": service_domain.service.service_name,
            "domain_id": str(service_domain.domain.id),
            "domain_name": service_domain.domain.name,
            "full_domain_name": service_domain.full_domain_name,
            "domain_type": service_domain.domain_type,
            "subdomain": service_domain.subdomain,
            "dns_management": service_domain.dns_management,
            "ssl_enabled": service_domain.ssl_enabled,
            "ssl_type": service_domain.ssl_type,
            "email_routing": service_domain.email_routing,
            "catch_all_email": service_domain.catch_all_email,
            "redirect_url": service_domain.redirect_url,
            "redirect_type": service_domain.redirect_type,
            "is_active": service_domain.is_active,
            "notes": service_domain.notes[:200] if service_domain.notes else None,  # Truncate for audit
            "created_at": service_domain.created_at.isoformat(),
            "updated_at": service_domain.updated_at.isoformat(),
            # Technical context
            "requires_dns_config": service_domain.dns_management,
            "requires_ssl_setup": service_domain.ssl_enabled,
            "has_email_routing": service_domain.email_routing,
            "is_redirect": service_domain.domain_type == "redirect",
            "is_romanian_domain": service_domain.domain.name.endswith(".ro"),
            **context.metadata,
        }

        # Enhanced context with service domain metadata
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(domain_metadata),
            actor_type=context.actor_type,
        )

        # Create audit event data
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=service_domain,
            description=description
            or f"Service domain {event_type.replace('_', ' ').title()}: {service_domain.full_domain_name}",
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


# Global service instances
billing_audit_service = BillingAuditService()
orders_audit_service = OrdersAuditService()
customers_audit_service = CustomersAuditService()
provisioning_audit_service = ProvisioningAuditService()

# ===============================================================================
# AUDIT INTEGRITY MONITORING SERVICE
# ===============================================================================


# The stored form of an integrity MAC: HMAC-SHA256 as lowercase hex.
_MAC_HEX = re.compile(r"[0-9a-f]{64}")


class UnverifiableAuditEventError(ValueError):
    """The chain refuses an event whose MAC no longer verifies: it is quarantined, not retried."""


class AuditIntegrityService:
    """
    🔒 Enterprise audit data integrity monitoring service

    Features:
    - Cryptographic hash verification for immutable audit trails
    - Tampering detection and alerting system
    - Gap detection in audit sequence (missing events)
    - Data consistency checks across related events
    - Automatic integrity reports and health monitoring
    - GDPR compliance validation (required fields, retention periods)
    """

    HASH_VERSION = 3
    # Keyed stamp versions a row may carry. Only HASH_VERSION verifies once AUDIT_INTEGRITY_REQUIRE_V2
    # (require the current version) is on; v2 verifies during the upgrade window (ADR-0043).
    KEYED_HASH_VERSIONS: ClassVar[tuple[int, ...]] = (2, 3)
    RESERVED_METADATA_KEYS: ClassVar[frozenset[str]] = frozenset(
        {
            "integrity_hash",
            "integrity_hash_version",
            "integrity_key_id",
            # Written AFTER the MAC is computed, when a chain append fails (#313). It must be
            # excluded from the covered payload or a failed append would flip the row to
            # "MAC mismatch" — reporting a ledger problem as evidence tampering.
            "chain_link_pending",
            # Written when the chain refuses an event (its MAC no longer verifies): recovery skips it so
            # it cannot hold the queue head, and the verifier still reports it unlinked (#751 follow-up).
            "chain_link_quarantined",
        }
    )
    # The chain's own state on an event: carried through anything that rewrites metadata (anonymization,
    # identity removal), or the event would never be linked (#751 follow-up, M15).
    CHAIN_METADATA_KEYS: ClassVar[frozenset[str]] = frozenset({"chain_link_pending", "chain_link_quarantined"})
    # Chain-ledger schema version (#313), distinct from the per-row HASH_VERSION above.
    CHAIN_VERSION = 1
    CHAIN_PENDING_GRACE_SECONDS = 300
    CHAIN_PENDING_FUTURE_SKEW_SECONDS = 2

    @classmethod
    def verify_audit_integrity(
        cls, period_start: datetime, period_end: datetime, check_type: str = "hash_verification"
    ) -> Result[AuditIntegrityCheck, str]:
        """Verify audit data integrity for a given period.

        Never lies about its own health: a crash during verification persists an
        AuditIntegrityCheck(status="error") row OUTSIDE the failed transaction, so
        dashboards and schedulers count failures instead of seeing zero-by-construction.
        Err is returned only when even that error row cannot be written.
        """
        try:
            with transaction.atomic():
                events = AuditEvent.objects.filter(timestamp__gte=period_start, timestamp__lt=period_end).order_by(
                    "timestamp"
                )

                records_checked = events.count()
                issues_found = []

                # Convert QuerySet to list for methods that expect list[AuditEvent]
                events_list = list(events)

                if check_type == "hash_verification":
                    issues_found = cls._verify_hash_chain(events_list)
                elif check_type == "chain_verification":
                    issues_found = cls._verify_chain_ledger(period_start, period_end)
                elif check_type == "anchor_verification":
                    issues_found = cls._verify_chain_anchors()
                elif check_type == "sequence_check":
                    issues_found = cls._check_sequence_gaps(events_list)
                elif check_type == "gdpr_compliance":
                    issues_found = cls._check_gdpr_compliance(events_list)

                # Record the real chain-head MAC on the check row (replaces the dead v1 chain).
                hash_chain = cls._current_chain_head_mac()

                # Determine status
                status = "healthy"
                if issues_found:
                    critical_issues = [i for i in issues_found if i.get("severity") == "critical"]
                    status = "compromised" if critical_issues else "warning"
                elif records_checked == 0:
                    # An empty window in a live system means the audit stream stalled or the
                    # window is wrong — either way "healthy" would be a claim with no evidence.
                    status = "warning"
                    issues_found = [
                        {
                            "type": "empty_verification_window",
                            "severity": "warning",
                            "description": "No audit events found in the verification window; nothing was verified",
                        }
                    ]

                integrity_check = AuditIntegrityCheck.objects.create(
                    check_type=check_type,
                    period_start=period_start,
                    period_end=period_end,
                    status=status,
                    records_checked=records_checked,
                    issues_found=len(issues_found),
                    findings=issues_found,
                    hash_chain=hash_chain,
                    metadata={"check_timestamp": timezone.now().isoformat(), "checker": "AuditIntegrityService"},
                )

            # Alerts fire after the check row commits, for confirmed tampering only
            if status == "compromised":
                cls._create_integrity_alert(integrity_check, issues_found)

            logger.info(f"✅ [Audit Integrity] {check_type} check completed: {status} ({len(issues_found)} issues)")
            return Ok(integrity_check)

        except Exception as e:
            logger.error(f"🔥 [Audit Integrity] Verification failed: {e}")
            error_check = cls._persist_error_check(check_type, period_start, period_end, e)
            if error_check is not None:
                cls._create_integrity_alert(error_check, list(error_check.findings))
                return Ok(error_check)
            return Err(f"Integrity verification failed: {e!s}")

    @classmethod
    def _persist_error_check(
        cls, check_type: str, period_start: datetime, period_end: datetime, exc: Exception
    ) -> AuditIntegrityCheck | None:
        """Persist an error-status check row after a verification crash (W3).

        Runs in its own transaction so it survives the rollback of the failed
        verification; returns None only when the DB itself is unreachable.
        """
        try:
            with transaction.atomic():
                return AuditIntegrityCheck.objects.create(
                    check_type=check_type,
                    period_start=period_start,
                    period_end=period_end,
                    status="error",
                    records_checked=0,
                    issues_found=1,
                    findings=[
                        {
                            "type": "verification_error",
                            "severity": "critical",
                            "description": f"Integrity verification crashed before completion: {exc}",
                        }
                    ],
                    metadata={"check_timestamp": timezone.now().isoformat(), "checker": "AuditIntegrityService"},
                )
        except Exception:
            logger.error("🔥 [Audit Integrity] Could not persist error-status check row; DB unreachable")
            return None

    @staticmethod
    def _canonical_json(data: Any) -> str:
        """Canonical JSON for MAC payloads — stamp and verifier MUST share this exact encoding."""
        return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)

    @classmethod
    def _integrity_keys(cls) -> list[tuple[str, bytes]]:
        """Ordered MAC keys as (key_id, key): current first, then previous (rotation window).

        The current key resolves via the "audit-integrity" derivation domain
        (AUDIT_INTEGRITY_SECRET env when provisioned, else HKDF over SECRET_KEY) -
        stamping never silently degrades to unkeyed hashing. The previous key exists
        only while AUDIT_INTEGRITY_SECRET_PREVIOUS is set, derived from that material
        under the SAME domain so rotation does not change what the old secret derives to.
        """
        from apps.common.key_derivation import (  # noqa: PLC0415  # Deferred: avoids app-load cycle
            derive_key,
            derive_key_with_material,
        )

        current = derive_key("audit-integrity")
        keys: list[tuple[str, bytes]] = [(hashlib.sha256(current).hexdigest()[:8], current)]
        previous_material = os.environ.get("AUDIT_INTEGRITY_SECRET_PREVIOUS", "")
        if previous_material:
            previous = derive_key_with_material("audit-integrity", previous_material)
            previous_id = hashlib.sha256(previous).hexdigest()[:8]
            if previous_id != keys[0][0]:
                keys.append((previous_id, previous))
        return keys

    @classmethod
    def _integrity_payload(cls, event: AuditEvent, version: int) -> str:
        """The authenticated payload of a keyed stamp: the evidence, plus from v3 who and where.

        v2 covers the evidence fields and metadata (minus the reserved marker keys). It left out
        the actor and network identity because anonymization cleared them unsigned, which under v1
        made every anonymized row a false CRITICAL. Every writer of those fields now re-stamps
        (anonymization, identity removal, the user-delete detach), so v3 covers them too: an
        action can no longer be re-attributed to another person, address or session unnoticed.
        The version is part of the payload, so relabelling a stamp's version breaks it.
        """
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        covered_metadata = {k: v for k, v in metadata.items() if k not in cls.RESERVED_METADATA_KEYS}
        payload: dict[str, Any] = {
            "version": version,
            "id": str(event.id),
            "timestamp": event.timestamp.isoformat(),
            "action": event.action,
            "actor_type": event.actor_type,
            "is_sensitive": event.is_sensitive,
            "content_type_id": event.content_type_id,
            "object_id": event.object_id,
            "description": event.description,
            "old_values": event.old_values,
            "new_values": event.new_values,
            "category": event.category,
            "severity": event.severity,
            "metadata": covered_metadata,
        }
        if version >= 3:  # noqa: PLR2004  # the first version that covers identity
            payload.update(cls._persisted_identity(event))
        return cls._canonical_json(payload)

    @staticmethod
    def _persisted_identity(event: AuditEvent) -> dict[str, Any]:
        """The identity fields as the database will hand them back, so stamp and verify agree.

        An instance holds what the caller passed; the row holds what the field stored: a blank
        address is NULL, IPv6 is canonicalized, 1/"0" are booleans, and a numeric string id is an int.
        The session key and user agent are covered verbatim: every writer digests the key and caps the
        agent before it stamps, so a stored digest swapped for its raw key, or text appended past the
        cap, does not verify.
        """
        fields = AuditEvent._meta
        user_pk = AuditEvent.user.field.target_field
        ip_address = event.ip_address or None
        return {
            "user_id": None if event.user_id is None else user_pk.to_python(event.user_id),
            "ip_address": None if ip_address is None else fields.get_field("ip_address").get_prep_value(ip_address),
            "user_agent": event.user_agent or "",
            "request_id": str(event.request_id or ""),
            "session_key": event.session_key or "",
            "requires_review": fields.get_field("requires_review").to_python(event.requires_review),
        }

    @classmethod
    def _compute_event_mac(cls, event: AuditEvent, key: bytes, version: int | None = None) -> str:
        payload = cls._integrity_payload(event, cls.HASH_VERSION if version is None else version)
        return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()

    @classmethod
    def integrity_stamp_marker(cls, event: AuditEvent) -> dict[str, Any]:
        """Compute the current stamp for an event: keyed MAC + version + key id."""
        key_id, key = cls._integrity_keys()[0]
        return {
            "integrity_hash": cls._compute_event_mac(event, key),
            "integrity_hash_version": cls.HASH_VERSION,
            "integrity_key_id": key_id,
        }

    @classmethod
    def _is_authentic(cls, event: AuditEvent) -> bool:
        """Whether this row still carries the keyed stamp it was given: the gate for re-signing it.

        Nothing re-stamps, chains, tombstones or upgrades a row that fails this, so tampering is never
        laundered into a valid stamp. Legacy v1 and unmarked rows are never authentic (v1 is unkeyed:
        anyone can compute it). A v2 stamp counts only while AUDIT_INTEGRITY_REQUIRE_V2 is off (the
        upgrade window): a v2 MAC survives in each chain link, and replayed onto an upgraded row it
        would vouch for identity fields v2 never covered.
        """
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        stored_hash = metadata.get("integrity_hash")
        version = metadata.get("integrity_hash_version")
        # A malformed marker is simply not authentic: it must never raise and block a scrub or a delete.
        if not isinstance(stored_hash, str) or not _MAC_HEX.fullmatch(stored_hash):
            return False
        if isinstance(version, bool) or version not in cls.KEYED_HASH_VERSIONS:
            return False
        if version != cls.HASH_VERSION and bool(getattr(settings, "AUDIT_INTEGRITY_REQUIRE_V2", True)):
            return False
        keys = cls._integrity_keys()
        keys_by_id = dict(keys)
        key_id = metadata.get("integrity_key_id")
        candidates = (
            [keys_by_id[key_id]] if isinstance(key_id, str) and key_id in keys_by_id else [key for _, key in keys]
        )
        return any(hmac.compare_digest(cls._compute_event_mac(event, key, version), stored_hash) for key in candidates)

    # ---------------------------------------------------------------------------
    # #313 — hash-chain ledger crypto (distinct "audit-chain" key domain)
    # ---------------------------------------------------------------------------

    @classmethod
    def _chain_keys(cls) -> list[tuple[str, bytes]]:
        """Ordered chain-MAC keys as (key_id, key): current first, then previous.

        Mirrors _integrity_keys but resolves the DISTINCT "audit-chain" derivation domain
        (AUDIT_CHAIN_SECRET env when provisioned, else HKDF over SECRET_KEY). Keeping the
        chain key independent of the per-row MAC key is deliberate domain separation.
        """
        from apps.common.key_derivation import (  # noqa: PLC0415  # Deferred: avoids app-load cycle
            derive_key,
            derive_key_with_material,
        )

        current = derive_key("audit-chain")
        keys: list[tuple[str, bytes]] = [(hashlib.sha256(current).hexdigest()[:8], current)]
        previous_material = os.environ.get("AUDIT_CHAIN_SECRET_PREVIOUS", "")
        if previous_material:
            previous = derive_key_with_material("audit-chain", previous_material)
            previous_id = hashlib.sha256(previous).hexdigest()[:8]
            if previous_id != keys[0][0]:
                keys.append((previous_id, previous))
        return keys

    @classmethod
    def _chain_payload(  # noqa: PLR0913  # Each arg is one committed field of the MAC preimage; bundling them into a dict would hide what the chain actually signs.
        cls,
        *,
        sequence: int,
        prev_chain_mac: str,
        event_id: str,
        event_v2_mac: str,
        timestamp_iso: str,
        action: str,
        content_type_id: int | None,
        object_id: str,
        is_tombstone: bool,
    ) -> str:
        """Canonical preimage for a chain link.

        Covers the event's STABLE identity plus its per-row v2 MAC as of append time. The
        v2 MAC transitively covers all evidence (old/new values, metadata), so the chain
        need not re-hash evidence and a later anonymization re-stamp never rewrites a past
        link. A tombstone link (retention-deleted event) carries the stored identity with
        an empty event_v2_mac and is_tombstone=True.
        """
        return cls._canonical_json(
            {
                "v": cls.CHAIN_VERSION,
                "sequence": sequence,
                "prev_chain_mac": prev_chain_mac,
                "event_id": event_id,
                "event_v2_mac": event_v2_mac,
                "timestamp": timestamp_iso,
                "action": action,
                "content_type_id": content_type_id,
                "object_id": object_id,
                "is_tombstone": is_tombstone,
            }
        )

    # The fields an evidence rewrite (anonymization, identity removal) may change; nothing else is written.
    EVIDENCE_FIELDS: ClassVar[tuple[str, ...]] = (
        "user",
        "ip_address",
        "user_agent",
        "request_id",
        "session_key",
        "object_id",
        "description",
        "old_values",
        "new_values",
        "metadata",
    )

    @classmethod
    def lock_for_evidence_write(cls, event_pk: Any, alias: str | None = None) -> AuditEvent | None:
        """Lock the chain head, then the event, and return the event as it stands under the lock.

        Every read-modify-write of an event's evidence goes through here, in this order (the chain linker
        takes the head first too), so no writer saves over another's change from a stale read (#751
        follow-up, M14). The caller runs inside a transaction.
        """
        from apps.audit.models import AuditChainHead  # noqa: PLC0415  # avoid app-load cycle

        db = alias or "default"
        # Created if missing (before the first backfill): a head that does not exist locks nothing, and an
        # event lock taken first would invert the order against the backfill.
        AuditChainHead.objects.using(db).select_for_update().get_or_create(pk=1)
        return AuditEvent.objects.using(db).select_for_update().filter(pk=event_pk).first()

    @classmethod
    def _compute_chain_mac(cls, *, payload: str, key: bytes) -> str:
        return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()

    @classmethod
    def append_chain_link(cls, event: AuditEvent) -> None:
        """Append one hash-chain link for a freshly stamped audit event (#313).

        Serializes on the single AuditChainHead row via SELECT ... FOR UPDATE so
        concurrent appends get strictly increasing sequences and a correct prev-link.
        A bare DB sequence could not bind link N's prev_chain_mac to link N-1's chain_mac.

        Gated behind AUDIT_CHAIN_ENABLED and only runs once backfill_complete is set, so
        live appends never interleave with the historical backfill over the head lock.
        """
        from apps.audit.models import AuditChainHead, AuditChainLink  # noqa: PLC0415  # avoid app-load cycle

        alias = event._state.db or "default"
        with transaction.atomic(using=alias):
            head, _created = AuditChainHead.objects.using(alias).select_for_update().get_or_create(pk=1)
            if not head.backfill_complete:
                return
            # Head first, then the event, locked: an evidence rewrite takes the same order, so neither writes
            # over the other from a stale read.
            current = AuditEvent.objects.using(alias).select_for_update().filter(pk=event.pk).first()
            if current is None:
                return
            event = current
            if cls._verify_hash_chain([event]) or event.metadata.get("integrity_hash_version") != cls.HASH_VERSION:
                raise UnverifiableAuditEventError(f"Refusing to chain unverifiable audit event {event.pk}")
            pending_metadata = {**event.metadata, "chain_link_pending": False}
            if AuditChainLink.objects.using(alias).filter(event=event, is_tombstone=False).exists():
                with audit_mutation_allowed("chain_append"):
                    AuditEvent.objects.using(alias).filter(pk=event.pk).update(metadata=pending_metadata)
                return
            event_v2_mac = str(event.metadata["integrity_hash"])
            sequence = head.last_sequence + 1
            prev = head.last_chain_mac
            key_id, key = cls._chain_keys()[0]
            payload = cls._chain_payload(
                sequence=sequence,
                prev_chain_mac=prev,
                event_id=str(event.id),
                event_v2_mac=event_v2_mac,
                timestamp_iso=event.timestamp.isoformat(),
                action=event.action,
                content_type_id=event.content_type_id,
                object_id=event.object_id,
                is_tombstone=False,
            )
            mac = cls._compute_chain_mac(payload=payload, key=key)
            AuditChainLink.objects.using(alias).create(
                sequence=sequence,
                event=event,
                event_id_str=str(event.id),
                event_timestamp=event.timestamp,
                event_action=event.action,
                event_content_type_id=event.content_type_id,
                event_object_id=event.object_id,
                event_v2_mac=event_v2_mac,
                chain_mac=mac,
                prev_chain_mac=prev,
                key_id=key_id,
                is_tombstone=False,
            )
            AuditChainHead.objects.using(alias).filter(pk=1).update(last_sequence=sequence, last_chain_mac=mac)
            with audit_mutation_allowed("chain_append"):
                AuditEvent.objects.using(alias).filter(pk=event.pk).update(metadata=pending_metadata)

    @classmethod
    def append_tombstone_links(cls, events: list[AuditEvent]) -> int:
        """Append tombstone links recording a legitimate retention deletion (#313).

        Called BEFORE the events are deleted, while their identity is still readable. Without
        this, a retention delete is indistinguishable from an attacker's DELETE: the event row
        is gone and its live link's FK is nulled by SET_NULL, leaving nothing that says the
        removal was authorized. The tombstone is a NEW appended link (the original link is
        never rewritten — the ledger is append-only), so the chain still covers the removal.

        Returns the number of tombstones appended. Fail-open like the append hook: retention
        must not be blocked by a ledger problem, but a failure is loud in the log.

        A tombstone vouches that the removal was authorized, so it is signed only for an event that
        still carries its genuine stamp, read under the lock. A row tampered with first (backdated
        into a cleanup's reach, say) still goes, but untombstoned: its link stays an orphan and the
        verifier keeps reporting the deletion.
        """
        from apps.audit.models import AuditChainHead, AuditChainLink  # noqa: PLC0415  # avoid app-load cycle

        if not events or not getattr(settings, "AUDIT_CHAIN_ENABLED", False):
            return 0

        with transaction.atomic():
            head, _created = AuditChainHead.objects.select_for_update().get_or_create(pk=1)
            if not head.backfill_complete:
                return 0

            locked = list(AuditEvent.objects.select_for_update().filter(pk__in=[e.pk for e in events]).order_by("pk"))
            authentic: list[AuditEvent] = []
            for event in locked:
                if cls._is_authentic(event):
                    authentic.append(event)
                else:
                    logger.error(f"🔥 [Audit Chain] Event {event.pk} does not verify; deleted without a tombstone")

            sequence = head.last_sequence
            prev = head.last_chain_mac
            key_id, key = cls._chain_keys()[0]
            links = []
            for event in authentic:
                sequence += 1
                payload = cls._chain_payload(
                    sequence=sequence,
                    prev_chain_mac=prev,
                    event_id=str(event.id),
                    # A tombstone commits to identity only; the evidence MAC dies with the row.
                    event_v2_mac="",
                    timestamp_iso=event.timestamp.isoformat(),
                    action=event.action,
                    content_type_id=event.content_type_id,
                    object_id=event.object_id,
                    is_tombstone=True,
                )
                mac = cls._compute_chain_mac(payload=payload, key=key)
                links.append(
                    AuditChainLink(
                        sequence=sequence,
                        # Deliberately NOT linked to the event: it is about to be deleted, and
                        # the partial-unique constraint reserves the FK for the live link.
                        event=None,
                        event_id_str=str(event.id),
                        event_timestamp=event.timestamp,
                        event_action=event.action,
                        event_content_type_id=event.content_type_id,
                        event_object_id=event.object_id,
                        event_v2_mac="",
                        chain_mac=mac,
                        prev_chain_mac=prev,
                        key_id=key_id,
                        is_tombstone=True,
                    )
                )
                prev = mac

            AuditChainLink.objects.bulk_create(links)
            AuditChainHead.objects.filter(pk=1).update(last_sequence=sequence, last_chain_mac=prev)
            return len(links)

    @classmethod
    def delete_with_tombstones(
        cls,
        events: list[AuditEvent],
        reason: str,
        *,
        scope: Q | None = None,
        still_deletable: Callable[[AuditEvent], bool] | None = None,
    ) -> int:
        """Delete audit events, tombstoning each authentic one first so the chain records the removal.

        Every deleter goes through here (retention, erasure, the password-reset cleanup): an event
        deleted without its tombstone reads to the verifier exactly like an attacker's DELETE.

        The selection is re-applied to the rows as they stand under the chain-head and event locks
        (`scope` for the query, `still_deletable` for checks only Python can make). Otherwise a row
        made to match only while the caller selected, and restored before this re-read, would be
        deleted outside the policy with a genuine tombstone vouching for it.
        Fail-open on the ledger: a ledger fault must not block a deletion the law or the policy requires.
        """
        with transaction.atomic():
            # The head row lock is lock ordering, not ledger work: every evidence writer takes it, chain on or
            # off, so a failure here is a database failure and is not swallowed like a ledger fault below.
            cls.lock_for_evidence_write(None)
            locked_qs = AuditEvent.objects.select_for_update().filter(pk__in=[event.pk for event in events])
            if scope is not None:
                locked_qs = locked_qs.filter(scope)
            locked = [e for e in locked_qs.order_by("pk") if still_deletable is None or still_deletable(e)]
            if not locked:
                return 0
            try:
                cls.append_tombstone_links(locked)
            except Exception as e:
                logger.error(f"🔥 [Audit Chain] Failed to append tombstones ({reason}): {e}")
            with audit_mutation_allowed(reason):
                _total, per_model = AuditEvent.objects.filter(id__in=[event.id for event in locked]).delete()
            # Audit events only: reviews and alert links cascade with them and are not what was cleaned.
            return int(per_model.get(AuditEvent._meta.label, 0))

    # ---------------------------------------------------------------------------
    # #313 — external anchor over the chain head
    # ---------------------------------------------------------------------------

    @classmethod
    def _anchor_keys(cls) -> list[tuple[str, bytes]]:
        """Ordered anchor-MAC keys as (key_id, key): current first, then previous.

        Resolves the "audit-anchor" domain, kept separate from "audit-chain" so recovering
        the chain key does not let an attacker mint anchors that match a rewritten chain.
        """
        from apps.common.key_derivation import (  # noqa: PLC0415  # Deferred: avoids app-load cycle
            derive_key,
            derive_key_with_material,
        )

        current = derive_key("audit-anchor")
        keys: list[tuple[str, bytes]] = [(hashlib.sha256(current).hexdigest()[:8], current)]
        previous_material = os.environ.get("AUDIT_ANCHOR_SECRET_PREVIOUS", "")
        if previous_material:
            previous = derive_key_with_material("audit-anchor", previous_material)
            previous_id = hashlib.sha256(previous).hexdigest()[:8]
            if previous_id != keys[0][0]:
                keys.append((previous_id, previous))
        return keys

    @classmethod
    def _anchor_payload(cls, *, sequence: int, head_chain_mac: str, link_count: int) -> str:
        """Canonical preimage for an anchor.

        link_count is committed alongside the head so a truncation that also rewrites the
        head row cannot produce a chain matching any previously published anchor.
        """
        return cls._canonical_json(
            {
                "v": cls.CHAIN_VERSION,
                "sequence": sequence,
                "head_chain_mac": head_chain_mac,
                "link_count": link_count,
            }
        )

    @classmethod
    def publish_chain_anchor(cls) -> Result[dict[str, Any], str]:
        """Publish the current chain head to the configured external sink (#313).

        Run on a schedule. Each anchor pins "the chain reached at least this far", which is
        what makes tail truncation detectable — chaining alone cannot see it, because lopping
        off the tail leaves the surviving links internally consistent.
        """
        from apps.audit.models import AuditChainAnchor, AuditChainHead, AuditChainLink  # noqa: PLC0415

        head = AuditChainHead.objects.filter(pk=1).first()
        if head is None or not head.last_chain_mac:
            return Err("No chain head to anchor - run backfill_audit_chain first")

        # Bounded by the head we just read, NOT a bare count(): reading them as two unlocked
        # queries let an append land in between and sign (sequence=N, head_mac=N, count=N+1).
        # Verification then counts links <= N, gets N, and reports anchor_link_count_mismatch
        # forever against a legitimately signed anchor. Deriving the count from the sequence
        # makes the tuple self-consistent by construction, with no lock.
        link_count = AuditChainLink.objects.filter(sequence__lte=head.last_sequence).count()
        key_id, key = cls._anchor_keys()[0]
        payload = cls._anchor_payload(
            sequence=head.last_sequence, head_chain_mac=head.last_chain_mac, link_count=link_count
        )
        anchor_mac = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()

        sink_name = getattr(settings, "AUDIT_ANCHOR_SINK", "logfile")
        record = {
            "v": cls.CHAIN_VERSION,
            "sequence": head.last_sequence,
            "head_chain_mac": head.last_chain_mac,
            "link_count": link_count,
            "anchor_mac": anchor_mac,
            "key_id": key_id,
            "anchored_at": timezone.now().isoformat(),
        }

        # Publish to the sink FIRST. The external record is the actual control; the local row
        # is a convenience copy. Writing the local row on a sink failure would overstate the
        # protection an operator has.
        sink_result = cls._publish_to_anchor_sink(sink_name, record)
        if sink_result.is_err():
            return sink_result

        AuditChainAnchor.objects.create(
            sequence=head.last_sequence,
            head_chain_mac=head.last_chain_mac,
            link_count=link_count,
            anchor_mac=anchor_mac,
            key_id=key_id,
            sink=sink_name,
        )
        logger.info(f"⚓ [Audit Anchor] Published chain anchor seq={head.last_sequence} to {sink_name}")
        return Ok(record)

    @classmethod
    def _publish_to_anchor_sink(cls, sink_name: str, record: dict[str, Any]) -> Result[dict[str, Any], str]:
        """Dispatch an anchor record to the named sink.

        Sinks are deliberately dumb append-only writers. Adding an S3 Object Lock or external
        timestamping sink means adding a branch here, nothing else.
        """
        if sink_name == "none":
            # Explicit opt-out. Anchors still land in the local table, but there is NO external
            # evidence — tail truncation is undetectable in this mode. Loud on purpose.
            logger.warning("⚠️ [Audit Anchor] AUDIT_ANCHOR_SINK=none - anchors are not externally published")
            return Ok(record)

        if sink_name == "logfile":
            path = getattr(settings, "AUDIT_ANCHOR_LOG_PATH", "")
            if not path:
                return Err("AUDIT_ANCHOR_LOG_PATH is not configured")
            try:
                anchor_path = Path(path)
                anchor_path.parent.mkdir(parents=True, exist_ok=True)
                # Append-only open, one JSON record per line, flushed before returning so a
                # crash between here and the local row cannot lose the external evidence.
                with anchor_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as e:
                return Err(f"Anchor sink write failed: {e}")
            return Ok(record)

        return Err(f"Unknown anchor sink {sink_name!r}")

    @classmethod
    def read_anchor_sink_records(cls) -> Result[list[dict[str, Any]], str]:
        """Read back published anchors from the external sink.

        Returns the parsed records as a list: the file is read incrementally, but every
        record IS retained, so memory scales with anchor count. At hourly cadence that is
        fine for years; if it stops being fine, verify only anchors above a watermark
        rather than making this lazy, since callers corroborate against the local table.

        This is the copy that survives an attacker with database access, so it — not
        AuditChainAnchor — is the authority for verification.
        """
        sink_name = getattr(settings, "AUDIT_ANCHOR_SINK", "logfile")
        if sink_name == "none":
            return Err("AUDIT_ANCHOR_SINK=none - no external anchors exist to verify against")

        if sink_name == "logfile":
            path = getattr(settings, "AUDIT_ANCHOR_LOG_PATH", "")
            if not path:
                return Err("AUDIT_ANCHOR_LOG_PATH is not configured")
            anchor_path = Path(path)
            if not anchor_path.exists():
                return Err(f"Anchor sink {path} does not exist - anchors were never published or were removed")
            try:
                # Read line by line and tolerate bad lines INDIVIDUALLY. The sibling
                # verify_anchor_records is already per-record tolerant for exactly this
                # reason: an exception there would be a denial of verification an attacker
                # could trigger at will. So one junk line, or a torn write during log
                # rotation, must not blind the reader to every other anchor in the file.
                # Unparseable lines are surfaced as malformed records, never dropped.
                records = []
                with anchor_path.open(encoding="utf-8") as handle:
                    for line in handle:
                        if not line.strip():
                            continue
                        try:
                            records.append(json.loads(line))
                        except ValueError:
                            records.append({"malformed_line": True})
            except OSError as e:
                return Err(f"Anchor sink read failed: {e}")
            return Ok(records)

        return Err(f"Unknown anchor sink {sink_name!r}")

    @classmethod
    def _verify_chain_anchors(cls) -> list[dict[str, Any]]:
        """Check the live chain against EXTERNALLY published anchors (#313).

        For each anchor: the chain must still reach the anchored sequence, the link at that
        sequence must still carry the anchored head MAC, and the anchor's own MAC must verify
        under a known anchor key.

        Reads the sink, never the local AuditChainAnchor table. An attacker who can truncate
        the chain can equally delete local anchor rows, and a verifier that then found nothing
        to check would report healthy — turning the whole control off exactly when it matters.
        So this FAILS CLOSED: an unreadable sink is a critical finding, not a pass.

        The local table is retained only as corroboration: an anchor recorded locally but
        absent from the sink means the sink was tampered with after publication.
        """
        from apps.audit.models import AuditChainAnchor  # noqa: PLC0415  # avoid app-load cycle

        sink_result = cls.read_anchor_sink_records()
        if sink_result.is_err():
            return [
                {
                    "type": "anchor_sink_unavailable",
                    "severity": "critical",
                    "description": (
                        f"Cannot read external anchors: {sink_result.unwrap_err()}. "
                        f"Tail truncation cannot be ruled out."
                    ),
                }
            ]

        sink_records = sink_result.unwrap()
        if not sink_records:
            # A readable but EMPTY sink is not a pass. With no anchor to compare against there
            # is nothing pinning how far the chain must reach, so truncation cannot be ruled
            # out — the same fail-open trap as an unreadable sink, just quieter.
            return [
                {
                    "type": "anchor_sink_empty",
                    "severity": "critical",
                    "description": (
                        "External anchor sink contains no anchor records. Tail truncation "
                        "cannot be ruled out - run anchor_audit_chain."
                    ),
                }
            ]

        findings = cls.verify_anchor_records(sink_records)

        # Corroborate against the local copy: anything anchored locally but missing from the
        # sink means records were removed from the sink after they were written.
        # Only records that could actually be used to verify count as present. A malformed
        # line that merely carries the right sequence would otherwise suppress the
        # missing-anchor finding for it — precisely what an attacker overwriting the sink
        # would produce.
        sink_sequences = {record["sequence"] for record in sink_records if cls._anchor_record_is_well_formed(record)}
        findings.extend(
            {
                "type": "anchor_missing_from_sink",
                "severity": "critical",
                "description": (
                    f"Anchor for sequence {sequence} was recorded locally but is absent from the "
                    f"sink - published anchor records were removed"
                ),
            }
            for sequence in AuditChainAnchor.objects.values_list("sequence", flat=True)
            if sequence not in sink_sequences
        )
        return findings

    @staticmethod
    def _anchor_record_is_well_formed(anchor: Any) -> bool:
        """Whether an untrusted anchor record carries every field, at the right type."""
        if not isinstance(anchor, dict):
            return False
        # bool is a subclass of int, so it would otherwise pass as a sequence/count.
        if not all(
            isinstance(anchor.get(field), int) and not isinstance(anchor.get(field), bool)
            for field in ("sequence", "link_count")
        ):
            return False
        return all(isinstance(anchor.get(field), str) for field in ("head_chain_mac", "anchor_mac", "key_id"))

    @classmethod
    def verify_anchor_records(cls, anchors: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Verify the live chain against externally supplied anchor records (#313).

        Takes anchors as plain dicts precisely so an operator can feed in lines read back from
        the sink — the copy an in-database attacker could not reach.

        Anchor records are UNTRUSTED input: anyone able to append to the sink can write a
        record with missing or wrong-typed fields. A malformed record is reported as a critical
        finding and skipped, never allowed to raise — an exception here would abort the whole
        integrity check, which is a denial of verification an attacker could trigger at will.
        """
        from apps.audit.models import AuditChainLink  # noqa: PLC0415  # avoid app-load cycle

        findings: list[dict[str, Any]] = []
        keys_by_id = dict(cls._anchor_keys())

        for index, anchor in enumerate(anchors):
            if not cls._anchor_record_is_well_formed(anchor):
                findings.append(
                    {
                        "type": "anchor_record_malformed",
                        "severity": "critical",
                        "description": (
                            f"Anchor record at position {index} is malformed or has wrong field "
                            f"types - it cannot be used to verify the chain"
                        ),
                    }
                )
                continue

            sequence = anchor["sequence"]

            key = keys_by_id.get(anchor.get("key_id", ""))
            if key is None:
                findings.append(
                    {
                        "type": "anchor_unknown_key_id",
                        "severity": "critical",
                        "description": f"Anchor at sequence {sequence} uses unrecognized key id {anchor.get('key_id')}",
                    }
                )
                # Same reasoning as the mac-mismatch branch below: an anchor we cannot
                # authenticate proves nothing about the ledger, so comparing the live chain
                # against it would mint critical truncation findings from attacker-supplied
                # input (and cost two unbounded ledger queries per junk line).
                continue
            else:
                payload = cls._anchor_payload(
                    sequence=sequence,
                    head_chain_mac=anchor["head_chain_mac"],
                    link_count=anchor["link_count"],
                )
                expected = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, anchor["anchor_mac"]):
                    findings.append(
                        {
                            "type": "anchor_mac_mismatch",
                            "severity": "critical",
                            "description": f"Anchor at sequence {sequence} does not verify - forged or altered anchor",
                        }
                    )
                    # A forged anchor proves nothing about the chain; comparing against it would
                    # produce misleading follow-on findings.
                    continue

            link = AuditChainLink.objects.filter(sequence=sequence).first()
            if link is None:
                findings.append(
                    {
                        "type": "chain_truncated_below_anchor",
                        "severity": "critical",
                        "description": (
                            f"Chain no longer reaches anchored sequence {sequence} - "
                            f"the ledger tail was truncated after it was anchored"
                        ),
                    }
                )
                continue

            if not hmac.compare_digest(link.chain_mac, anchor["head_chain_mac"]):
                findings.append(
                    {
                        "type": "anchor_head_mismatch",
                        "severity": "critical",
                        "description": (
                            f"Link at anchored sequence {sequence} no longer carries the anchored "
                            f"head MAC - the chain was rewritten after it was anchored"
                        ),
                    }
                )

            live_count = AuditChainLink.objects.filter(sequence__lte=sequence).count()
            if live_count != anchor["link_count"]:
                findings.append(
                    {
                        "type": "anchor_link_count_mismatch",
                        "severity": "critical",
                        "description": (
                            f"Anchored {anchor['link_count']} links at or below sequence {sequence}, "
                            f"but the ledger now holds {live_count} - links were removed"
                        ),
                    }
                )

        return findings

    @classmethod
    def _current_chain_head_mac(cls) -> str:
        """The current chain-head MAC, for recording on an integrity-check row (#313).

        Replaces the dead v1 _generate_hash_chain: that computed an unkeyed SHA-256 over
        per-row v1 hashes that was written but never verified. The real chain head MAC is
        a meaningful, verifiable value.
        """
        from apps.audit.models import AuditChainHead  # noqa: PLC0415  # avoid app-load cycle

        head = AuditChainHead.objects.filter(pk=1).first()
        return head.last_chain_mac if head else ""

    @staticmethod
    def _link_identity_findings(link: Any) -> list[dict[str, Any]]:
        """A link must point at the event its MAC committed to, and a tombstone at none.

        The chain MAC is rebuilt from the link's stored identity, never from the live FK, so a link
        repointed at a forged event still verifies; and a forged event attached to a tombstone's FK
        reads as linked. Only the immutable identity is compared: anonymization rewrites object_id.
        `link` carries the live event's timestamp, action and content type as annotations.
        """
        if link.is_tombstone:
            if link.event_id is None:
                return []
            return [
                {
                    "type": "chain_tombstone_has_event",
                    "severity": "critical",
                    "description": (
                        f"Chain tombstone {link.sequence} for event {link.event_id_str} points at live event "
                        f"{link.event_id} - a tombstone never carries an event"
                    ),
                }
            ]
        if link.event_id is None:
            return []  # A deleted event: the orphan check decides whether a tombstone excuses it.
        # A NULL annotation on a set FK is a dangling reference: the event row is gone.
        if (
            str(link.event_id) != link.event_id_str
            or link.live_timestamp != link.event_timestamp
            or link.live_action != link.event_action
            or link.live_content_type_id != link.event_content_type_id
        ):
            return [
                {
                    "type": "chain_link_event_mismatch",
                    "severity": "critical",
                    "description": (
                        f"Chain link {link.sequence} committed to event {link.event_id_str} but points at "
                        f"event {link.event_id} whose identity differs - the link was repointed or the "
                        f"event's identity rewritten"
                    ),
                }
            ]
        return []

    @staticmethod
    def _head_rewound(last_walked_sequence: int) -> bool:
        """Whether the head sits behind links the walk saw, after a re-read.

        The head was read before the walk, so a concurrent append can leave the walk past it. Such an
        append committed its link and the head together, so a re-read head reaches the walk's end; a
        head reset to an earlier genuine link does not, and the next append would reuse its sequence.
        """
        from apps.audit.models import AuditChainHead  # noqa: PLC0415  # avoid app-load cycle

        current = AuditChainHead.objects.filter(pk=1).first()
        return current is None or current.last_sequence < last_walked_sequence

    @classmethod
    def _verify_chain_ledger(cls, period_start: datetime, period_end: datetime) -> list[dict[str, Any]]:
        """Walk the append-only chain ledger and detect insert/delete/reorder/tamper (#313).

        Chain integrity is a total-order property, so the ledger is walked contiguously from
        the genesis link — not windowed — regardless of the period passed for the enclosing
        check row. Findings: sequence gaps, broken prev-linkage, chain-MAC mismatch, links
        whose event row was deleted without a retention tombstone, events left marked
        chain_link_pending by a failed append, events with no link at all, a head that
        disagrees with the ledger, a link pointing at an event other than the one it committed
        to, and a tombstone pointing at any event.

        The walk deliberately does NOT compare a live event against the MAC its link
        committed to. Review proposed it (it would make live-row tampering detectable with
        no time window), but retention anonymization legitimately rewrites an event and
        re-stamps its MAC, so the comparison would report every anonymized row as tampered.
        Live-row tampering is the per-row hash_verification check's job; that check being
        windowed is pre-existing master behavior, tracked separately.
        """
        from apps.audit.models import AuditChainHead, AuditChainLink  # noqa: PLC0415  # avoid app-load cycle

        findings: list[dict[str, Any]] = []
        keys_by_id = dict(cls._chain_keys())
        # Read before the walk: links appended while the walk runs then lie beyond the head, never
        # behind it, so a busy ledger cannot read as truncated.
        head = AuditChainHead.objects.filter(pk=1).first()
        head_link: AuditChainLink | None = None

        # The live event's immutable identity, beside each link, without loading any evidence.
        walk = AuditChainLink.objects.annotate(
            live_timestamp=F("event__timestamp"),
            live_action=F("event__action"),
            live_content_type_id=F("event__content_type_id"),
        ).order_by("sequence")
        prev_link: AuditChainLink | None = None
        for link in walk.iterator():
            expected_seq = 1 if prev_link is None else prev_link.sequence + 1
            if link.sequence != expected_seq:
                findings.append(
                    {
                        "type": "chain_sequence_gap",
                        "severity": "critical",
                        "description": f"Chain sequence gap: expected {expected_seq}, found {link.sequence}",
                    }
                )
            expected_prev = "" if prev_link is None else prev_link.chain_mac
            if link.prev_chain_mac != expected_prev:
                findings.append(
                    {
                        "type": "chain_prev_link_broken",
                        "severity": "critical",
                        "description": f"Chain link {link.sequence} prev_chain_mac does not match prior link",
                    }
                )
            key = keys_by_id.get(link.key_id)
            if key is None:
                findings.append(
                    {
                        "type": "chain_unknown_key_id",
                        "severity": "critical",
                        "description": f"Chain link {link.sequence} stamped with unrecognized key id {link.key_id}",
                    }
                )
            else:
                # Build the preimage from the STORED identity snapshot, never the live FK, so a
                # retention-deleted (event=NULL) or anonymized event still verifies against what
                # the link committed to at append time.
                payload = cls._chain_payload(
                    sequence=link.sequence,
                    prev_chain_mac=link.prev_chain_mac,
                    event_id=link.event_id_str,
                    event_v2_mac=link.event_v2_mac,
                    timestamp_iso=link.event_timestamp.isoformat(),
                    action=link.event_action,
                    content_type_id=link.event_content_type_id,
                    object_id=link.event_object_id,
                    is_tombstone=link.is_tombstone,
                )
                if not hmac.compare_digest(cls._compute_chain_mac(payload=payload, key=key), link.chain_mac):
                    findings.append(
                        {
                            "type": "chain_mac_mismatch",
                            "severity": "critical",
                            "description": f"Chain link {link.sequence} MAC does not verify",
                        }
                    )
            findings.extend(cls._link_identity_findings(link))
            if head is not None and link.sequence == head.last_sequence:
                head_link = link
            prev_link = link

        # A non-tombstone link whose event row has vanished. SET_NULL means a raw
        # DELETE FROM audit_events nulls the FK while the link itself still verifies from its
        # snapshot — so without this check the ledger reports healthy after an attacker has
        # erased the actual evidence. Authorized retention deletes append a tombstone for the
        # same event_id_str, so the presence of one is what separates the two cases.
        # The head must agree with the ledger it summarizes. Deleting the tail leaves the
        # surviving links internally consistent — the walk above is clean by construction —
        # so without this the database can openly contradict itself and still verify. The
        # head is attacker-writable, so this is a free in-database tell, not a substitute
        # for the external anchor; it closes the window between the last anchor and now,
        # which is exactly the residual the runbook tells operators to shrink.
        if prev_link is not None and (head is None or not head.last_sequence):
            # A ledger with links and a head at genesis (or no head): reset, unless an append raced the read.
            if cls._head_rewound(prev_link.sequence):
                findings.append(
                    {
                        "type": "chain_head_ahead_of_ledger",
                        "severity": "critical",
                        "description": (
                            f"Chain head records no sequence but the ledger reaches {prev_link.sequence} - "
                            f"the head was reset"
                        ),
                    }
                )
        elif head is not None and head.last_sequence:
            if prev_link is None:
                findings.append(
                    {
                        "type": "chain_head_ahead_of_ledger",
                        "severity": "critical",
                        "description": (
                            f"Chain head records sequence {head.last_sequence} but the ledger is "
                            f"empty - every link was removed"
                        ),
                    }
                )
            elif (
                head_link is None or head_link.chain_mac != head.last_chain_mac or cls._head_rewound(prev_link.sequence)
            ):
                findings.append(
                    {
                        "type": "chain_head_ahead_of_ledger",
                        "severity": "critical",
                        "description": (
                            f"Chain head records sequence {head.last_sequence} but the ledger ends at "
                            f"{prev_link.sequence} - the ledger tail was truncated"
                        ),
                    }
                )

        # The orphan and its tombstone are read in one statement: a legitimate tombstone-and-delete
        # committing between two reads would otherwise show the orphan without its tombstone.
        tombstone = AuditChainLink.objects.filter(is_tombstone=True, event_id_str=OuterRef("event_id_str"))
        orphaned = AuditChainLink.objects.filter(event__isnull=True, is_tombstone=False).filter(~Exists(tombstone))
        findings.extend(
            {
                "type": "chain_link_event_deleted_without_tombstone",
                "severity": "critical",
                "description": (
                    f"Chain link {link.sequence} references event {link.event_id_str}, which no "
                    f"longer exists and has no retention tombstone - the event row was deleted"
                ),
            }
            for link in orphaned.order_by("sequence").iterator()
        )

        # Commit callbacks and the one-minute recovery schedule normally complete quickly.
        # A short grace period distinguishes that latency from work requiring intervention.
        pending_now = timezone.now()
        grace = (
            pending_now - timedelta(seconds=cls.CHAIN_PENDING_GRACE_SECONDS),
            pending_now + timedelta(seconds=cls.CHAIN_PENDING_FUTURE_SKEW_SECONDS),
        )
        findings.extend(
            {
                "type": "chain_link_pending",
                "severity": "info" if cls._within_pending_grace(event, grace) else "critical",
                "description": (f"Audit event {event.id} is waiting for chain linking"),
            }
            for event in AuditEvent.objects.filter(metadata__chain_link_pending=True).order_by("pk").iterator()
        )
        findings.extend(cls._unlinked_event_findings(period_start, period_end, grace))
        findings.extend(cls._reappeared_event_findings())
        return findings

    @classmethod
    def _within_pending_grace(cls, event: AuditEvent, grace: tuple[datetime, datetime]) -> bool:
        """A pending event the linker has not reached yet: recent, current, authentic, not quarantined.

        An attacker cannot obtain latency grace by flagging a forged or future-dated INSERT as pending:
        it fails the keyed MAC. Judged on the row as read, so an event committed mid-check is graded on
        its own state rather than on an earlier read of the pending set.
        """
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        return (
            metadata.get("chain_link_pending") is True
            and not metadata.get("chain_link_quarantined")
            and grace[0] <= event.timestamp <= grace[1]
            and metadata.get("integrity_hash_version") == cls.HASH_VERSION
            and cls._is_authentic(event)
        )

    @classmethod
    def _unlinked_event_findings(
        cls, period_start: datetime, period_end: datetime, grace: tuple[datetime, datetime]
    ) -> list[dict[str, Any]]:
        """Events with no live (non-tombstone) chain link: a forged INSERT, or a failed or pending append.

        Only a non-tombstone link counts: a tombstone never carries an event, and a forged row hung on
        a tombstone's FK must not read as linked.

        Once the operator asserts every event is chained (AUDIT_CHAIN_REQUIRE), any unlinked event is
        critical, globally. Before that, an unlinked event is usually a cutover leftover, so a genuine one
        stays informational and only inside the window. But the window is keyed to timestamp, which the
        attacker writes: a forged row backdated outside it was invisible to every check. So while the
        chain is on, every unlinked event is swept, and one whose keyed MAC does not verify is critical
        wherever it sits in time. A database attacker cannot produce a valid MAC; a leftover has one.
        """
        from apps.audit.models import AuditChainLink  # noqa: PLC0415  # avoid app-load cycle

        chain_required = bool(getattr(settings, "AUDIT_CHAIN_REQUIRE", False))
        chain_enabled = bool(getattr(settings, "AUDIT_CHAIN_ENABLED", False))
        live_link = AuditChainLink.objects.filter(event=OuterRef("pk"), is_tombstone=False)
        unlinked = AuditEvent.objects.filter(~Exists(live_link))
        if not chain_required and not chain_enabled:
            unlinked = unlinked.filter(timestamp__gte=period_start, timestamp__lt=period_end)

        findings: list[dict[str, Any]] = []
        for event in unlinked.order_by("pk").iterator():
            if cls._within_pending_grace(event, grace):
                continue
            if chain_required or (chain_enabled and not cls._is_authentic(event)):
                severity = "critical"
            elif period_start <= event.timestamp < period_end:
                severity = "info"
            else:
                continue
            findings.append(
                {
                    "type": "chain_link_missing_for_event",
                    "severity": severity,
                    "description": f"Audit event {event.id} has no chain link (forged insert or failed append)",
                }
            )
        return findings

    @classmethod
    def _reappeared_event_findings(cls) -> list[dict[str, Any]]:
        """A live event whose id the ledger recorded as removed: a deleted event re-inserted.

        Its MAC is genuine (it is the old row), so only the tombstone tells it apart. Ids are read in
        chunks; a malformed tombstone id is reported rather than allowed to abort the whole check.
        """
        from apps.audit.models import AuditChainLink  # noqa: PLC0415  # avoid app-load cycle

        findings: list[dict[str, Any]] = []
        tombstoned = AuditChainLink.objects.filter(is_tombstone=True).order_by("sequence")
        for chunk in itertools.batched(
            tombstoned.values_list("sequence", "event_id_str").iterator(), 1000, strict=False
        ):
            ids: list[uuid.UUID] = []
            for sequence, event_id_str in chunk:
                try:
                    ids.append(uuid.UUID(event_id_str))
                except (TypeError, ValueError):
                    findings.append(
                        {
                            "type": "chain_tombstone_malformed_id",
                            "severity": "critical",
                            "description": f"Chain tombstone {sequence} records a malformed event id",
                        }
                    )
            findings.extend(
                {
                    "type": "chain_tombstoned_event_reappeared",
                    "severity": "critical",
                    "description": (
                        f"Audit event {event_id} is live, but the ledger recorded its removal - a deleted "
                        f"event was re-inserted"
                    ),
                }
                for event_id in AuditEvent.objects.filter(id__in=ids).values_list("id", flat=True)
            )
        return findings

    @classmethod
    def _verify_hash_chain(cls, events: list[AuditEvent]) -> list[dict[str, Any]]:
        """Verify per-event integrity MACs (v2, keyed).

        NOTE (#313): despite the name this verifies PER-ROW MACs, not the chain — the real
        cryptographic chain lives in the ledger and is checked by _verify_chain_ledger. The
        rename to _verify_event_macs is deferred to its own change to avoid churning ~20 call
        sites across the test suite in this PR.

        v2 rows carry an HMAC-SHA256 over the evidence payload; the stamped key id
        selects the key, and both the current and previous keys are accepted so key
        rotation does not invalidate history (#313 keyed tier).

        Non-v2 rows (missing marker, v1, unknown version): with
        AUDIT_INTEGRITY_REQUIRE_V2 enabled (the post-cutover default) any such row is
        COMPROMISED — after the restamp cutover a stripped or downgraded marker is
        indistinguishable from an attacker laundering a tampered row. During the
        migration window (setting disabled) v1 rows verify under the legacy unkeyed
        algorithm and unmarked rows report as unverifiable legacy (info).
        """
        issues = []
        keys = cls._integrity_keys()
        keys_by_id = dict(keys)
        require_v2 = bool(getattr(settings, "AUDIT_INTEGRITY_REQUIRE_V2", True))

        for event in events:
            # One malformed row must not abort the whole sweep: the exception would
            # propagate to verify_audit_integrity's outer except and every other event in
            # the window would silently go unverified for this run.
            try:
                issue = cls._verify_single_event(event, keys, keys_by_id, require_v2=require_v2)
            except Exception as e:
                issue = {
                    "type": "verification_error",
                    "severity": "critical",
                    "event_id": str(event.id),
                    "timestamp": event.timestamp.isoformat(),
                    "description": f"Could not verify integrity hash: {e}",
                    "expected_hash": None,
                    "stored_hash": None,
                }
            if issue is not None:
                issues.append(issue)

        return issues

    @classmethod
    def _verify_single_event(  # noqa: PLR0911  # finding-type dispatch reads clearest as early returns
        cls,
        event: AuditEvent,
        keys: list[tuple[str, bytes]],
        keys_by_id: dict[str, bytes],
        *,
        require_v2: bool,
    ) -> dict[str, Any] | None:
        """Verify one event's integrity marker; return a finding dict or None if valid."""
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        stored_hash = metadata.get("integrity_hash")
        version = metadata.get("integrity_hash_version")

        # The current version always verifies; an older keyed version only in the upgrade window.
        if version == cls.HASH_VERSION or (version in cls.KEYED_HASH_VERSIONS and not require_v2):
            if stored_hash is None:
                # The stamp handler's failure fallback lands the version marker alone so
                # a write-time stamping failure surfaces here as critical, not as legacy.
                return {
                    "type": "missing_integrity_hash",
                    "severity": "critical",
                    "event_id": str(event.id),
                    "timestamp": event.timestamp.isoformat(),
                    "description": "Event has a version marker but no integrity hash - "
                    "stamping failed at write time or the hash was stripped",
                    "expected_hash": None,
                    "stored_hash": None,
                }
            key_id = metadata.get("integrity_key_id")
            candidates = [keys_by_id[key_id]] if key_id in keys_by_id else [key for _, key in keys]
            for key in candidates:
                if hmac.compare_digest(cls._compute_event_mac(event, key, version), stored_hash):
                    return None
            return {
                "type": "hash_mismatch",
                "severity": "critical",
                "event_id": str(event.id),
                "timestamp": event.timestamp.isoformat(),
                "description": "Event MAC mismatch - possible tampering detected"
                + ("" if key_id in keys_by_id else f" (unrecognized key id {key_id!r})"),
                "expected_hash": None,
                "stored_hash": stored_hash,
            }

        # Not the current version (missing, v1, an older keyed version, or unknown)
        if require_v2:
            return {
                "type": "integrity_marker_downgrade",
                "severity": "critical",
                "event_id": str(event.id),
                "timestamp": event.timestamp.isoformat(),
                "description": f"Event carries integrity marker version={version!r}, not the current "
                f"{cls.HASH_VERSION} - possible downgrade attack or unrestamped row",
                "expected_hash": None,
                "stored_hash": stored_hash,
            }

        # Migration window: legacy handling
        expected_v1 = cls._calculate_event_hash(event)
        if stored_hash is None:
            if version is not None:
                return {
                    "type": "missing_integrity_hash",
                    "severity": "critical",
                    "event_id": str(event.id),
                    "timestamp": event.timestamp.isoformat(),
                    "description": "Event has no integrity hash despite being written after "
                    "hashing was enabled - possible tampering",
                    "expected_hash": expected_v1,
                    "stored_hash": None,
                }
            return {
                "type": "unverifiable_legacy_event",
                "severity": "info",
                "event_id": str(event.id),
                "timestamp": event.timestamp.isoformat(),
                "description": "Event predates integrity hashing and cannot be verified",
                "expected_hash": expected_v1,
                "stored_hash": None,
            }
        if stored_hash != expected_v1:
            return {
                "type": "hash_mismatch",
                "severity": "critical",
                "event_id": str(event.id),
                "timestamp": event.timestamp.isoformat(),
                "description": "Event hash mismatch - possible tampering detected",
                "expected_hash": expected_v1,
                "stored_hash": stored_hash,
            }
        return None

    @classmethod
    def _check_sequence_gaps(cls, events: list[AuditEvent]) -> list[dict[str, Any]]:
        """Check for gaps in audit event sequence."""
        issues: list[dict[str, Any]] = []

        if not events:
            return issues

        # Check for time gaps that might indicate missing events
        for i in range(1, len(events)):
            prev_event = events[i - 1]
            current_event = events[i]

            time_gap = (current_event.timestamp - prev_event.timestamp).total_seconds()

            # Flag suspicious gaps (more than 1 hour with no events for active users)
            if (
                time_gap > ONE_HOUR_SECONDS
                and prev_event.user
                and current_event.user
                and cls._should_have_activity(prev_event, current_event)
            ):
                issues.append(
                    {
                        "type": "sequence_gap",
                        "severity": "warning",
                        "gap_start": prev_event.timestamp.isoformat(),
                        "gap_end": current_event.timestamp.isoformat(),
                        "gap_duration_seconds": int(time_gap),
                        "description": f"Suspicious gap in audit trail: {time_gap / 3600:.1f} hours",
                    }
                )

        return issues

    @classmethod
    def _check_gdpr_compliance(cls, events: list[AuditEvent]) -> list[dict[str, Any]]:
        """Check GDPR compliance of audit events."""
        issues = []

        for event in events:
            # An identity-removed row lacks the person and their network by design, and a deleted user's
            # rows lack the user.
            if isinstance(event.metadata, dict) and (
                event.metadata.get("identity_removed_at") or event.metadata.get("actor_deleted_at")
            ):
                continue
            # Check required fields for GDPR events
            if event.category in ["privacy", "data_protection"]:
                required_fields = ["user", "ip_address", "description"]
                missing_fields = [field for field in required_fields if not getattr(event, field, None)]

                if missing_fields:
                    issues.append(
                        {
                            "type": "gdpr_compliance",
                            "severity": "high",
                            "event_id": str(event.id),
                            "missing_fields": missing_fields,
                            "description": f"GDPR event missing required fields: {missing_fields}",
                        }
                    )

        return issues

    @classmethod
    def _calculate_event_hash(cls, event: AuditEvent) -> str:
        """Legacy v1 hash: UNKEYED SHA-256 over a field subset (#217).

        Kept only to verify pre-cutover rows during the migration window
        (AUDIT_INTEGRITY_REQUIRE_V2 disabled). New stamps are v2 keyed MACs via
        integrity_stamp_marker(); the restamp_audit_integrity command upgrades
        old rows, after which this path is dead.
        """
        # Create a canonical representation of the event
        data = {
            "id": str(event.id),
            "timestamp": event.timestamp.isoformat(),
            "user_id": str(event.user.id) if event.user else None,
            "action": event.action,
            "content_type_id": event.content_type_id,
            "object_id": event.object_id,
            "description": event.description,
            "ip_address": event.ip_address,
        }

        # Sort and serialize for consistent hashing
        canonical_data = json.dumps(data, sort_keys=True, default=str)
        return hashlib.sha256(canonical_data.encode()).hexdigest()

    @classmethod
    def _should_have_activity(cls, prev_event: AuditEvent, current_event: AuditEvent) -> bool:
        """Determine if there should have been activity between events."""
        # Simple heuristic: if both events are from the same user in a short session
        return bool(
            prev_event.user == current_event.user
            and prev_event.user
            and prev_event.session_key == current_event.session_key
            and prev_event.session_key
        )

    @classmethod
    def _create_integrity_alert(cls, integrity_check: AuditIntegrityCheck, issues: list[dict[str, Any]]) -> None:
        """Create alert for integrity issues."""
        try:
            critical_issues = [i for i in issues if i.get("severity") == "critical"]

            alert = AuditAlert.objects.create(
                alert_type="data_integrity",
                severity="critical" if critical_issues else "high",
                title="Audit Data Integrity Issues Detected",
                description=f"Integrity check found {len(issues)} issues in audit data from {integrity_check.period_start} to {integrity_check.period_end}",
                evidence={
                    "integrity_check_id": str(integrity_check.id),
                    "issues": issues,
                    "records_checked": integrity_check.records_checked,
                },
                metadata={"check_type": integrity_check.check_type, "auto_generated": True},
            )

            logger.warning(f"⚠️ [Audit Integrity] Alert created: {alert.id}")

        except Exception as e:
            logger.error(f"🔥 [Audit Integrity] Failed to create alert: {e}")


# ===============================================================================
# AUDIT RETENTION MANAGEMENT SERVICE
# ===============================================================================


class AuditRetentionService:
    """
    📅 Audit log retention management service (ADR-0043)

    Policy-driven (AuditRetentionPolicy rows), with two enforced invariants:
    - financial evidence survives at least the Romanian legal minimum regardless of
      what a policy says: it is held until `financial_retention_cutoff()` passes it;
    - anonymization is a full identity scrub with an explicit post-state, re-stamped
      with a fresh MAC when the row verified, idempotent across runs.
    """

    # Legea contabilității 82/1991 art. 25 (as amended by Legea 36/2023, in force 2023-01-15):
    # registers and supporting documents are kept 5 years counted from 1 July of the year after
    # the financial year they were drawn up in. A record from 2026 is kept until 2032-07-01.
    # Assumes a calendar financial year.
    FINANCIAL_RETENTION_YEARS = 5

    # Actions that are financial evidence whatever their name's prefix.
    FINANCIAL_ACTIONS: ClassVar[frozenset[str]] = frozenset(
        {
            "invoice_created",
            "invoice_paid",
            "invoice_issued",
            "invoice_voided",
            "payment_succeeded",
            "payment_failed",
            "payment_refunded",
            "vat_calculation_applied",
            "order_refund",
            "order_payment_failed",
        }
    )
    FINANCIAL_PREFIXES: ClassVar[tuple[str, ...]] = (
        "invoice_",
        "payment_",
        "proforma_",
        "credit_",
        "efactura_",
        "refund_",
        "order_refund_",
        "fiscal_correction_",
        "recurring_payment_",
        "subscription_payment_",
        "usage_invoice_",
        "vat_validation_",
        "provider_issuance_",
        "currency_conversion_",
        "tax_rule_",
    )
    # Matched by a financial prefix but not accounting evidence: saved-card administration
    # (which can carry the person's name and card digits) and reminder scheduling.
    NON_FINANCIAL_PREFIXES: ClassVar[tuple[str, ...]] = ("payment_method_", "payment_reminders_")
    # Events about these records are financial evidence whatever their action: generic
    # create/update/delete events on billing documents and money ledgers.
    FINANCIAL_PROMOTIONS_MODELS: ClassVar[frozenset[str]] = frozenset(
        {
            "giftcard",
            "giftcardtransaction",
            "giftcardpurchase",
            "giftcardfundingattempt",
            "giftcardfundingrefund",
            "giftcardreservation",
            "couponredemption",
            "tenderrefundcommand",
            "tenderrefundleg",
        }
    )

    @classmethod
    def financial_retention_cutoff(cls, now: datetime | None = None) -> datetime:
        """The instant before which financial evidence may be removed.

        A record drawn up in year Y is kept until 1 July of Y+1+5, on the operator's clock. So from 1 July
        of year N, records from N-6 and earlier are past it (cutoff 1 January of N-5); before
        1 July, records from N-7 and earlier (cutoff 1 January of N-6). The configured time zone
        is used explicitly, not the active one, which a request or task may have changed.
        """
        zone = timezone.get_default_timezone()
        local = (now or timezone.now()).astimezone(zone)
        years_back = (
            cls.FINANCIAL_RETENTION_YEARS if (local.month, local.day) >= (7, 1) else cls.FINANCIAL_RETENTION_YEARS + 1
        )
        return datetime(local.year - years_back, 1, 1, tzinfo=zone)

    @classmethod
    def is_held(cls, event: AuditEvent, now: datetime) -> bool:
        """Whether the law still requires this event: financial and newer than the cutoff."""
        return cls._is_financial_record(event) and event.timestamp >= cls.financial_retention_cutoff(now)

    # What a customer agreed to or was given: the evidence for a contractual claim.
    CLAIMS_ACTIONS: ClassVar[frozenset[str]] = frozenset(
        {
            "order_terms_accepted",
            "early_performance_requested",
            "terms_of_service_accepted",
            "terms_accepted",
            "privacy_policy_accepted",
            # What a customer was told about a database over-allowance, and what was done to their databases
            "database_overage_opened",
            "database_overage_notice_sent",
            "database_overage_hold_requested",
            "database_overage_hold_applied",
            "database_overage_release_requested",
            "database_overage_hold_released",
            "database_overage_extended",
            "database_overage_waived",
            "database_overage_closed",
            "database_hold_drift",
        }
    )
    # An order in one of these states was paid for, so its lifecycle events are contract evidence.
    CLAIMS_ORDER_STATUSES: ClassVar[frozenset[str]] = frozenset({"paid", "in_review", "provisioning", "completed"})

    @classmethod
    def claims_retention_cutoff(cls, now: datetime) -> datetime:
        """The oldest instant still inside the period for contractual claims."""
        return now - timedelta(days=SettingsService.get_integer_setting("audit.legal_claims_retention_days", 2190))

    @classmethod
    def is_held_for_claims(cls, event: AuditEvent, now: datetime, *, cutoff: datetime | None = None) -> bool:
        """Whether the event proves a contract term and the period for claims has not run out.

        A batch passes `cutoff` once: inside a transaction the setting is read uncached.
        """
        if event.timestamp < (cutoff or cls.claims_retention_cutoff(now)):
            return False
        if event.action in cls.CLAIMS_ACTIONS:
            return True
        if not event.content_type_id or not event.object_id:
            return False
        content_type = ContentType.objects.get_for_id(event.content_type_id)
        if (content_type.app_label, content_type.model) == ("orders", "order"):
            from apps.orders.models import Order  # noqa: PLC0415  # Deferred: import cycle

            # Ever paid, not only paid now: a paid order cancelled later is still a contract.
            statuses = cls.CLAIMS_ORDER_STATUSES
            return (
                Order.objects.filter(pk=event.object_id)
                .filter(Q(status__in=statuses) | Q(status_history__new_status__in=statuses))
                .exists()
            )
        if (content_type.app_label, content_type.model) == ("provisioning", "service"):
            from apps.provisioning.service_models import Service  # noqa: PLC0415  # Deferred: import cycle

            return Service.objects.filter(pk=event.object_id).exists()
        return False

    @classmethod
    def is_retained(cls, event: AuditEvent, now: datetime, *, claims_cutoff: datetime | None = None) -> bool:
        """Whether any hold keeps this event's content: financial evidence or contract evidence."""
        return cls.is_held(event, now) or cls.is_held_for_claims(event, now, cutoff=claims_cutoff)

    # Content types whose object_id identifies a person; anonymization replaces the
    # reference with a sentinel so the row stops pointing at the data subject.
    PERSON_BEARING_MODELS: ClassVar[frozenset[tuple[str, str]]] = frozenset(
        {
            ("users", "user"),
            ("users", "userprofile"),
            ("users", "customermembership"),
            ("customers", "customer"),
            ("customers", "customertaxprofile"),
            ("customers", "customerbillingprofile"),
            ("customers", "customeraddress"),
        }
    )
    ANONYMIZED_OBJECT_SENTINEL = "anonymized"
    ANONYMIZED_DESCRIPTION = "Anonymized under retention policy"

    @classmethod
    def _in_anonymized_post_state(cls, event: AuditEvent) -> bool:
        """Whether the row already is what anonymisation leaves: marked, and with nothing left."""
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        return (
            bool(metadata.get("anonymized"))
            and event.description == cls.ANONYMIZED_DESCRIPTION
            and event.user_id is None
            and not event.ip_address
            and not event.user_agent
            and not event.request_id
            and not event.session_key
            and event.old_values == {"anonymized": True}
            and event.new_values == {"anonymized": True}
        )

    @classmethod
    def _anonymized_post_state_query(cls) -> Q:
        """`_in_anonymized_post_state` in SQL: only a row with nothing left is skipped.

        has_key, not __anonymized=True: inside exclude(), SQL three-valued logic would make a
        missing JSON key drop exactly the un-anonymized rows. The other columns are never NULL.
        """
        return Q(
            metadata__has_key="anonymized",
            description=cls.ANONYMIZED_DESCRIPTION,
            user__isnull=True,
            ip_address__isnull=True,
            user_agent="",
            request_id="",
            session_key="",
            old_values={"anonymized": True},
            new_values={"anonymized": True},
        )

    # Metadata keys that survive anonymization. An ALLOWLIST by design: a blocklist
    # scrub silently retains any identifying key nobody thought to enumerate.
    INTEGRITY_MARKER_KEYS: ClassVar[tuple[str, ...]] = ("integrity_hash", "integrity_hash_version", "integrity_key_id")
    ANONYMIZE_METADATA_ALLOWLIST: ClassVar[frozenset[str]] = frozenset(
        {"category", "severity", "source_app", "is_sensitive", "requires_review"}
    )

    @classmethod
    def apply_retention_policies(cls, now: datetime | None = None) -> Result[dict[str, Any], str]:
        """Apply all active retention policies to audit data, as of one instant `now`."""

        now = now or timezone.now()
        try:
            policies = AuditRetentionPolicy.objects.filter(is_active=True)
            results: dict[str, Any] = {
                "policies_applied": 0,
                "events_processed": 0,
                "events_deleted": 0,
                "events_anonymized": 0,
                "errors": [],
            }

            for policy in policies:
                try:
                    result = cls._apply_single_policy(policy, now)
                    results["policies_applied"] += 1
                    results["events_processed"] += result.get("processed", 0)
                    results["events_deleted"] += result.get("deleted", 0)
                    results["events_anonymized"] += result.get("anonymized", 0)

                except Exception as e:
                    error_msg = f"Policy {policy.name} failed: {e}"
                    results["errors"].append(error_msg)
                    logger.error(f"🔥 [Retention] {error_msg}")

            # Log compliance event
            compliance_request = ComplianceEventRequest(
                compliance_type="data_retention",
                reference_id=f"retention_run_{timezone.now().strftime('%Y%m%d_%H%M%S')}",
                description=f"Retention policies applied: {results['policies_applied']} policies, {results['events_processed']} events processed",
                status="success" if not results["errors"] else "partial",
                evidence=results,
            )
            AuditService.log_compliance_event(compliance_request)

            logger.info(
                f"✅ [Retention] Policies applied: {results['policies_applied']} policies, {results['events_processed']} events processed"
            )
            return Ok(results)

        except Exception as e:
            logger.error(f"🔥 [Retention] Policy application failed: {e}")
            return Err(f"Retention policy application failed: {e!s}")

    @classmethod
    @transaction.atomic
    def _apply_single_policy(cls, policy: AuditRetentionPolicy, now: datetime | None = None) -> dict[str, int]:
        """Apply a single retention policy. The action EXECUTES after retention_days;
        mandatory policies protect against weaker replacement, not against running."""

        now = now or timezone.now()
        cutoff_date = now - timedelta(days=policy.retention_days)

        queryset = AuditEvent.objects.filter(timestamp__lt=cutoff_date, category=policy.category)
        if policy.severity:
            queryset = queryset.filter(severity=policy.severity)
        if policy.action == "anonymize":
            # Idempotency (W4): rows already in the anonymized post-state never re-enter, so a
            # second run performs zero mutations. A row only marked anonymized, or left half
            # scrubbed, still holds personal data and is scrubbed.
            queryset = queryset.exclude(cls._anonymized_post_state_query())

        events_to_process = list(queryset)
        result = {"processed": len(events_to_process), "deleted": 0, "anonymized": 0}

        if not events_to_process:
            return result

        if policy.action == "delete":
            result["deleted"] = cls._delete_events(events_to_process, policy, now)
        elif policy.action == "anonymize":
            # Anonymisation blanks the evidence (descriptions, old/new values), so financial
            # records the law still requires are held here too.
            claims_cutoff = cls.claims_retention_cutoff(now)
            held = [event for event in events_to_process if cls.is_retained(event, now, claims_cutoff=claims_cutoff)]
            if held:
                logger.info(
                    f"✅ [Retention] Held {len(held)} financial records from anonymisation (policy {policy.name})"
                )
            held_ids = {event.id for event in held}
            result["anonymized"] = cls._anonymize_events([e for e in events_to_process if e.id not in held_ids])
        else:
            # A stale row with a removed action (e.g. "archive") must surface as a
            # per-policy error, never quietly process zero events.
            raise ValueError(f"Unknown retention action {policy.action!r} on policy {policy.name}")

        return result

    @classmethod
    def _delete_events(cls, events: list[AuditEvent], policy: AuditRetentionPolicy, now: datetime | None = None) -> int:
        """Delete events, holding financial evidence to the legal minimum (W5).

        A financial record is deletable once both the policy window and the legal cutoff
        (`financial_retention_cutoff`) have passed it; until then it is held, even when the
        policy window has passed.
        """
        now = now or timezone.now()
        deletable_ids = []
        blocked = 0
        claims_cutoff = cls.claims_retention_cutoff(now)
        for event in events:
            if cls.is_retained(event, now, claims_cutoff=claims_cutoff):
                blocked += 1
                continue
            deletable_ids.append(event.id)

        if blocked:
            # Holding records the law requires is the normal case, not a problem.
            logger.info(
                f"✅ [Retention] Held {blocked} financial records until 5 years after 1 July following "
                f"their financial year (policy {policy.name})"
            )

        deleted_count = 0
        if deletable_ids:
            # #313 — record the removal in the chain ledger BEFORE deleting, while the events
            # are still readable. Fail-open: a ledger problem must not block a legally required
            # retention deletion, but it is logged loudly (the verifier will then see a live
            # link whose event vanished with no matching tombstone).
            # set() hoisted: rebuilding it per event made this quadratic over an unbounded
            # list inside an open transaction (~40s at 20k rows, hours at retention scale)
            # — and it sits ABOVE the AUDIT_CHAIN_ENABLED gate, so it ran even with the
            # ledger off, which falsified "deploying changes nothing".
            deletable_id_set = set(deletable_ids)
            deletable = [event for event in events if event.id in deletable_id_set]
            cutoff = (now or timezone.now()) - timedelta(days=policy.retention_days)
            scope = Q(timestamp__lt=cutoff, category=policy.category)
            if policy.severity:
                scope &= Q(severity=policy.severity)
            deleted_count = AuditIntegrityService.delete_with_tombstones(
                deletable,
                "retention_delete",
                scope=scope,
                still_deletable=lambda event: not cls.is_retained(event, now, claims_cutoff=claims_cutoff),
            )

        return deleted_count

    @classmethod
    def _anonymize_locked(cls, event: AuditEvent, anonymized_at: str) -> bool:
        """Anonymize one event the caller has locked; False when it already is anonymized."""
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        if cls._in_anonymized_post_state(event):
            return False
        # Judged before the scrub: a row tampered with first is still anonymized, but never re-signed.
        authentic = AuditIntegrityService._is_authentic(event)
        event.user = None
        event.ip_address = None
        event.user_agent = ""
        event.request_id = ""
        event.session_key = ""
        if (
            event.content_type is not None
            and (event.content_type.app_label, event.content_type.model) in cls.PERSON_BEARING_MODELS
        ):
            event.object_id = cls.ANONYMIZED_OBJECT_SENTINEL
        event.description = cls.ANONYMIZED_DESCRIPTION
        event.old_values = {"anonymized": True}
        event.new_values = {"anonymized": True}
        chain_keys = AuditIntegrityService.CHAIN_METADATA_KEYS
        event.metadata = {
            **{k: v for k, v in metadata.items() if k in cls.ANONYMIZE_METADATA_ALLOWLIST or k in chain_keys},
            "anonymized": True,
            "anonymized_at": anonymized_at,
        }
        # A fresh stamp over the anonymized content - without it the scrub itself would read as
        # tampering on the next verification sweep. A row that did not verify keeps its old stamp and
        # stays a finding: re-signing it would launder whatever was changed.
        if authentic:
            event.metadata.update(AuditIntegrityService.integrity_stamp_marker(event))
        else:
            # The old stamp travels with it, so the row still reads as the mismatch it is.
            event.metadata.update({k: metadata[k] for k in cls.INTEGRITY_MARKER_KEYS if k in metadata})
            logger.error(f"🔥 [Audit Integrity] Event {event.pk} does not verify; anonymized without a re-stamp")
        event.save(update_fields=list(AuditIntegrityService.EVIDENCE_FIELDS))
        return True

    @classmethod
    def _anonymize_events(cls, events: list[AuditEvent]) -> int:
        """Anonymize events to an explicit post-state, then re-stamp (Codex C3).

        Post-anonymization invariant: user cleared, request/session identifiers
        cleared, network identity cleared, person-bearing object references replaced
        with a sentinel, free-text evidence stubbed, metadata reduced to the
        allowlist. A row that verified is then re-stamped with a fresh MAC (metadata is
        MAC-covered, so the re-stamp is what keeps the row verifiable); a tampered row is not.
        """
        anonymized_count = 0
        anonymized_at = timezone.now().isoformat()

        with audit_mutation_allowed("retention_anonymize"):
            for stale in events:
                with transaction.atomic():
                    # Rewritten from the event as it stands under the chain head and event locks, never from
                    # the caller's earlier read: a link appended since keeps its chain state.
                    event = AuditIntegrityService.lock_for_evidence_write(stale.pk, stale._state.db)
                    if event is None or not cls._anonymize_locked(event, anonymized_at):
                        continue
                anonymized_count += 1

        if anonymized_count:
            AuditService.log_simple_event(
                event_type="data_anonymization_completed",
                user=None,
                content_object=None,
                description=f"Retention anonymization completed: {anonymized_count} events scrubbed",
                actor_type="system",
                metadata={"anonymized_count": anonymized_count},
            )

        return anonymized_count

    @classmethod
    def _is_financial_record(cls, event: AuditEvent) -> bool:
        """Financial evidence requiring the legal retention minimum.

        Explicit actions, financial prefixes and events about billing records or money ledgers -
        the old category catch-all made EVERY business_operation event "financial" and blocked
        all deletion.
        """
        if event.action.startswith(cls.NON_FINANCIAL_PREFIXES):
            return False
        if event.action in cls.FINANCIAL_ACTIONS or event.action.startswith(cls.FINANCIAL_PREFIXES):
            return True
        if not event.content_type_id:
            return False
        content_type = ContentType.objects.get_for_id(event.content_type_id)
        return content_type.app_label == "billing" or (
            content_type.app_label == "promotions" and content_type.model in cls.FINANCIAL_PROMOTIONS_MODELS
        )

    @classmethod
    def get_retention_status(cls) -> dict[str, Any]:
        """Retention status per active policy plus partition health (M4).

        Preserves the historical caller contract: entries keyed by scope with
        retention_days / action / events_past_retention / compliance_status, and
        table:* entries for partition status.
        """
        from apps.common.partitioning import EventPartitionService  # noqa: PLC0415  # ADR-0007

        status: dict[str, Any] = {}

        for policy in AuditRetentionPolicy.objects.filter(is_active=True):
            cutoff_date = timezone.now() - timedelta(days=policy.retention_days)
            scope = AuditEvent.objects.filter(category=policy.category)
            past = scope.filter(timestamp__lt=cutoff_date)
            if policy.severity:
                scope = scope.filter(severity=policy.severity)
                past = past.filter(severity=policy.severity)
            if policy.action == "anonymize":
                past = past.exclude(cls._anonymized_post_state_query())

            key = f"{policy.category}/{policy.severity}" if policy.severity else policy.category
            past_count = past.count()
            status[key] = {
                "policy": policy.name,
                "retention_days": policy.retention_days,
                "action": policy.action,
                "legal_basis": policy.legal_basis,
                "is_mandatory": policy.is_mandatory,
                "total_events": scope.count(),
                "events_past_retention": past_count,
                "compliance_status": "compliant" if past_count == 0 else "action_required",
            }

        partition_status = EventPartitionService().get_status()
        # "partitioned" / "unsupported_backend" → compliant (working as designed)
        _compliant_statuses = {"partitioned", "unsupported_backend"}
        for table_name, table_details in partition_status.items():
            raw_status = table_details.get("status", "unknown")
            status[f"table:{table_name}"] = {
                "retention_days": table_details.get("archive_retention_days"),
                "action": "partition_rotation",
                "legal_basis": "Operational partition retention",
                "total_partitions": len(table_details.get("attached_partitions", [])),
                "partitions_past_retention": 0,
                "compliance_status": "compliant" if raw_status in _compliant_statuses else "action_required",
                "partition_status": table_details,
            }

        return status


# ===============================================================================
# ADVANCED AUDIT SEARCH SERVICE
# ===============================================================================


class AuditSearchService:
    """
    🔍 Advanced audit search and filtering service

    Features:
    - Multi-criteria search (request_id, session_key, IP address, date ranges)
    - Advanced filter combinations (category + severity, user + action type)
    - Elasticsearch-style query builder interface
    - Saved search queries for common investigations
    - Real-time search suggestions and auto-completion
    """

    @classmethod
    def build_advanced_query(
        cls, filters: dict[str, Any], user: User
    ) -> tuple[models.QuerySet[Any, Any], dict[str, Any]]:
        """Build advanced audit query with multiple filters and performance optimization."""
        queryset: models.QuerySet[Any, Any] = AuditEvent.objects.select_related("user", "content_type")
        query_info = {"filters_applied": [], "performance_hints": [], "estimated_cost": "low"}
        filters = cls._limit_filters_for_viewer(filters, user)

        # Apply all filter groups
        queryset = cls._apply_basic_filters(queryset, filters, query_info)
        queryset = cls._apply_date_filters(queryset, filters, query_info)
        queryset = cls._apply_technical_filters(queryset, filters, query_info)
        queryset = cls._apply_content_filters(queryset, filters, query_info)
        queryset = cls._apply_advanced_filters(queryset, filters, query_info)

        # Add performance hints
        cls._add_performance_hints(query_info)

        return queryset.order_by("-timestamp"), query_info

    @classmethod
    def _apply_basic_filters(
        cls, queryset: models.QuerySet[Any, Any], filters: dict[str, Any], query_info: dict[str, Any]
    ) -> models.QuerySet[Any, Any]:
        """Apply basic entity filters (user, action, category, severity)."""
        filter_mappings = [
            ("user_ids", "user_id__in", "user_filter"),
            ("actions", "action__in", "action_filter"),
            ("categories", "category__in", "category_filter"),
            ("severities", "severity__in", "severity_filter"),
        ]

        for filter_key, django_filter, info_key in filter_mappings:
            if filters.get(filter_key):
                queryset = queryset.filter(**{django_filter: filters[filter_key]})
                query_info["filters_applied"].append(info_key)

        return queryset

    @classmethod
    def _apply_date_filters(
        cls, queryset: models.QuerySet[Any, Any], filters: dict[str, Any], query_info: dict[str, Any]
    ) -> models.QuerySet[Any, Any]:
        """Apply date range filters with timezone awareness."""
        if filters.get("start_date"):
            start_date = filters["start_date"]
            # Convert date to timezone-aware datetime at start of day
            if isinstance(start_date, date) and not isinstance(start_date, datetime):
                start_date = datetime.combine(start_date, datetime.min.time())
                start_date = timezone.make_aware(start_date) if timezone.is_naive(start_date) else start_date
            queryset = queryset.filter(timestamp__gte=start_date)
            query_info["filters_applied"].append("date_range_start")

        if filters.get("end_date"):
            end_date = filters["end_date"]
            # Convert date to timezone-aware datetime at end of day
            if isinstance(end_date, date) and not isinstance(end_date, datetime):
                end_date = datetime.combine(end_date, datetime.max.time())
                end_date = timezone.make_aware(end_date) if timezone.is_naive(end_date) else end_date
            queryset = queryset.filter(timestamp__lte=end_date)
            query_info["filters_applied"].append("date_range_end")

        return queryset

    @classmethod
    def _limit_filters_for_viewer(cls, filters: dict[str, Any], user: User) -> dict[str, Any]:
        """Only administrators may narrow by where someone connected from (#689).

        Every view and every saved search reaches the database through here, so a
        crafted URL or a shared search cannot get around the rule.
        """
        from .network_identity import can_see_network_identity  # noqa: PLC0415

        if can_see_network_identity(user):
            return filters
        limited = {key: value for key, value in filters.items() if key not in {"ip_addresses", "session_keys"}}
        # Recorded values can hold an address, a user agent or a session key, and a search
        # that matches them is an oracle for them, one character at a time. Other roles search
        # descriptions and action names only.
        limited["search_values"] = False
        return limited

    @classmethod
    def _apply_technical_filters(
        cls, queryset: models.QuerySet[Any, Any], filters: dict[str, Any], query_info: dict[str, Any]
    ) -> models.QuerySet[Any, Any]:
        """Apply technical filters (IP, request ID, session)."""
        list_filters = [
            ("ip_addresses", "ip_address__in", "ip_filter"),
            ("request_ids", "request_id__in", "request_id_filter"),
            ("session_keys", "session_key__in", "session_filter"),
        ]

        for filter_key, django_filter, info_key in list_filters:
            if filters.get(filter_key):
                filter_value = filters[filter_key]
                filter_list = filter_value if isinstance(filter_value, list) else [filter_value]
                if filter_key == "session_keys":
                    # Rows hold digests; a pasted raw key or a stored digest both match.
                    filter_list = [session_key_digest(value) for value in filter_list if value]
                queryset = queryset.filter(**{django_filter: filter_list})
                query_info["filters_applied"].append(info_key)

        if filters.get("content_types"):
            queryset = queryset.filter(content_type_id__in=filters["content_types"])
            query_info["filters_applied"].append("content_type_filter")

        return queryset

    @classmethod
    def _apply_content_filters(
        cls, queryset: models.QuerySet[Any, Any], filters: dict[str, Any], query_info: dict[str, Any]
    ) -> models.QuerySet[Any, Any]:
        """Apply content-based filters (text search, sensitivity)."""
        if filters.get("search_text"):
            search_text = filters["search_text"]
            matches = Q(description__icontains=search_text) | Q(action__icontains=search_text)
            if filters.get("search_values", True):
                matches |= Q(old_values__icontains=search_text) | Q(new_values__icontains=search_text)
            queryset = queryset.filter(matches)
            query_info["filters_applied"].append("text_search")
            query_info["estimated_cost"] = "medium"

        boolean_filters = [
            ("is_sensitive", "sensitivity_filter"),
            ("requires_review", "review_filter"),
        ]

        for filter_key, info_key in boolean_filters:
            if filters.get(filter_key) is not None:
                queryset = queryset.filter(**{filter_key: filters[filter_key]})
                query_info["filters_applied"].append(info_key)

        return queryset

    @classmethod
    def _apply_advanced_filters(
        cls, queryset: models.QuerySet[Any, Any], filters: dict[str, Any], query_info: dict[str, Any]
    ) -> models.QuerySet[Any, Any]:
        """Apply advanced value existence filters."""
        value_filters = [
            ("has_old_values", "old_values", "old_values_filter"),
            ("has_new_values", "new_values", "new_values_filter"),
        ]

        for filter_key, field_name, info_key in value_filters:
            if filters.get(filter_key) is not None:
                if filters[filter_key]:
                    queryset = queryset.exclude(**{field_name: {}})
                else:
                    queryset = queryset.filter(**{field_name: {}})
                query_info["filters_applied"].append(info_key)

        return queryset

    @classmethod
    def _add_performance_hints(cls, query_info: dict[str, Any]) -> None:
        """Add performance optimization hints to query info."""
        high_complexity_threshold = get_high_complexity_filter_threshold()
        if len(query_info["filters_applied"]) > high_complexity_threshold:
            query_info["estimated_cost"] = "high"
            query_info["performance_hints"].append("Consider using saved queries for complex searches")

        if "text_search" in query_info["filters_applied"] and len(query_info["filters_applied"]) == 1:
            query_info["performance_hints"].append("Add date range or user filters to improve search performance")

    @classmethod
    @transaction.atomic
    def save_search_query(
        cls, name: str, query_params: dict[str, Any], user: User, description: str = "", is_shared: bool = False
    ) -> Result[AuditSearchQuery, str]:
        """Save a search query for reuse."""

        try:
            # Check for duplicate names for this user
            existing = AuditSearchQuery.objects.filter(name=name, created_by=user).exists()

            if existing:
                return Err(f"Search query '{name}' already exists")

            search_query = AuditSearchQuery.objects.create(
                name=name, description=description, query_params=query_params, created_by=user, is_shared=is_shared
            )

            logger.info(f"✅ [Audit Search] Query saved: {name} by {user.email}")
            return Ok(search_query)

        except Exception as e:
            logger.error(f"🔥 [Audit Search] Failed to save query: {e}")
            return Err(f"Failed to save search query: {e!s}")

    @classmethod
    def get_search_suggestions(cls, query: str, user: User, limit: int = 10) -> dict[str, list[str]]:
        """Get search suggestions for auto-completion."""

        suggestions: dict[str, list[str]] = {"actions": [], "users": [], "ip_addresses": [], "descriptions": []}

        if not query or len(query) < MIN_SEARCH_QUERY_LENGTH:
            return suggestions

        try:
            # Action suggestions
            action_choices = [choice[0] for choice in AuditEvent.ACTION_CHOICES if query.lower() in choice[0].lower()]
            suggestions["actions"] = action_choices[:limit]

            from .network_identity import can_see_network_identity  # noqa: PLC0415

            # Accounts and addresses are for administrators only (#689); action names are for everyone.
            if not can_see_network_identity(user):
                return suggestions

            # User suggestions (staff only for privacy). Use the canonical is_staff_user so
            # role-only staff (staff_role set, is_staff=False) — who already pass the endpoint's
            # staff_required_strict guard — are treated consistently and not silently denied
            # suggestions (#271).
            if user.is_staff_user:
                users = User.objects.filter(
                    Q(email__icontains=query) | Q(first_name__icontains=query) | Q(last_name__icontains=query)
                ).values_list("email", flat=True)[:limit]
                suggestions["users"] = list(users)

            # IP address suggestions (recent ones)
            if cls._is_ip_like(query):
                recent_ips = (
                    AuditEvent.objects.filter(
                        ip_address__icontains=query, timestamp__gte=timezone.now() - timedelta(days=30)
                    )
                    # Order by the projected field so DISTINCT deduplicates before the limit.
                    .order_by("ip_address")
                    .values_list("ip_address", flat=True)
                    .distinct()[:limit]
                )
                suggestions["ip_addresses"] = [ip for ip in recent_ips if ip]

        except Exception as e:
            logger.warning(f"⚠️ [Audit Search] Suggestion generation failed: {e}")

        return suggestions

    @classmethod
    def _is_ip_like(cls, query: str) -> bool:
        """Check if query looks like an IP address."""
        ip_pattern = r"^\d{1,3}(\.\d{0,3}){0,3}$"
        return bool(re.match(ip_pattern, query))


# ===============================================================================
# TICKETS AUDIT SERVICE - SLA TRACKING
# ===============================================================================


class TicketsAuditService:
    """
    🎫 Streamlined tickets audit service for SLA tracking

    Features:
    - Ticket lifecycle event tracking (open/close only)
    - SLA compliance monitoring
    - Romanian customer service standards
    - Customer satisfaction metrics
    """

    @staticmethod
    def log_ticket_opened(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        ticket: Any,
        sla_metadata: dict[str, Any],
        should_escalate: bool = False,
        romanian_business_context: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log ticket creation event with SLA setup and Romanian business context

        Args:
            ticket: The created Ticket instance
            sla_metadata: SLA configuration and deadlines
            should_escalate: Whether ticket should be auto-escalated
            romanian_business_context: Romanian-specific customer data
            user: User who created the ticket (if available)
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build comprehensive ticket metadata
        ticket_metadata = {
            # Identifiers only (row 56): no title, customer name or contact, which the ticket holds.
            "ticket_number": ticket.ticket_number,
            "customer_id": str(ticket.customer.id),
            "priority": ticket.priority,
            "ticket_category": ticket.category.name if ticket.category else None,
            "source": ticket.source,
            "assigned_to_id": str(ticket.assigned_to_id) if ticket.assigned_to_id else None,
            "related_service_id": str(ticket.related_service.id) if ticket.related_service else None,
            "sla_tracking": sla_metadata,
            "auto_escalation_eligible": should_escalate,
            "romanian_context": romanian_business_context or {},
            "created_at": ticket.created_at.isoformat(),
            "status": ticket.status,
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(ticket_metadata),
            actor_type=context.actor_type or "support_system",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="support_ticket_created",
            content_object=ticket,
            description=f"Ticket {ticket.ticket_number} opened: {ticket.title[:100]}...",
            old_values={},
            new_values={
                "ticket_number": ticket.ticket_number,
                "title": ticket.title,
                "status": ticket.status,
                "priority": ticket.priority,
                "customer": ticket.customer.get_display_name(),
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_ticket_closed(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        ticket: Any,
        old_status: str,
        new_status: str,
        sla_performance: dict[str, Any],
        service_metrics: dict[str, Any],
        romanian_compliance: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log ticket closure event with comprehensive SLA performance analysis

        Args:
            ticket: The closed Ticket instance
            old_status: Previous ticket status
            new_status: New ticket status (resolved/closed)
            sla_performance: SLA compliance metrics
            service_metrics: Customer service quality metrics
            romanian_compliance: Romanian business compliance status
            user: User who closed the ticket (if available)
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Calculate resolution duration
        resolution_duration = None
        if ticket.closed_at:
            duration = ticket.closed_at - ticket.created_at
            resolution_duration = {
                "total_seconds": int(duration.total_seconds()),
                "hours": duration.total_seconds() / 3600,
                "business_days": duration.days,
                "human_readable": str(duration),
            }

        # Build comprehensive closure metadata
        closure_metadata = {
            "ticket_number": ticket.ticket_number,
            "customer_id": str(ticket.customer.id),
            "customer_name": ticket.customer.get_display_name(),
            "status_transition": f"{old_status} -> {new_status}",
            "resolution_duration": resolution_duration,
            "sla_performance": sla_performance,
            "service_quality": service_metrics,
            "satisfaction_data": {
                "rating": ticket.satisfaction_rating,
                "comment": bool(ticket.satisfaction_comment),
                "feedback_provided": ticket.satisfaction_rating is not None,
            },
            "closure_context": {
                "was_escalated": ticket.is_escalated,
                "final_agent": ticket.assigned_to.get_full_name() if ticket.assigned_to else None,
                "required_customer_input": ticket.is_awaiting_customer,
                "closure_method": "manual" if user else "automatic",
            },
            "compliance": romanian_compliance or {},
            "closed_at": timezone.now().isoformat(),
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(closure_metadata),
            actor_type=context.actor_type or "support_agent",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="support_ticket_closed",
            content_object=ticket,
            description=f"Ticket {ticket.ticket_number} closed: {old_status} -> {new_status} (SLA: {sla_performance.get('sla_grade', 'N/A')})",
            old_values={"status": old_status},
            new_values={
                "status": new_status,
                "resolved_at": ticket.closed_at.isoformat() if ticket.closed_at else None,
                "sla_compliant": sla_performance.get("overall_compliance", False),
                "resolution_grade": sla_performance.get("sla_grade", "N/A"),
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


# ===============================================================================
# PRODUCTS AUDIT SERVICE - CATALOG MANAGEMENT
# ===============================================================================


class ProductsAuditService:
    """
    🛒 Streamlined products audit service for catalog management

    Features:
    - Product creation and lifecycle tracking
    - Pricing changes for grandfathered customer protection
    - Availability changes affecting customer access
    - Romanian VAT compliance and hosting service categories
    """

    @staticmethod
    def log_product_created(
        product: Any,
        romanian_business_context: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log product creation event with Romanian hosting context

        Args:
            product: The created Product instance
            romanian_business_context: Romanian VAT and hosting compliance
            user: User who created the product (admin/staff)
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build product creation metadata
        product_metadata = {
            "product_id": str(product.id),
            "product_slug": product.slug,
            "product_name": product.name,
            "product_type": product.product_type,
            "module": product.module,
            "is_active": product.is_active,
            "is_public": product.is_public,
            "is_featured": product.is_featured,
            "includes_vat": product.includes_vat,
            "requires_domain": product.requires_domain,
            "sort_order": product.sort_order,
            "tags": product.tags,
            "created_at": product.created_at.isoformat(),
            "romanian_context": romanian_business_context or {},
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(product_metadata),
            actor_type=context.actor_type or "admin",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="product_created",
            content_object=product,
            description=f"Product created: {product.name} ({product.get_product_type_display()})",
            old_values={},
            new_values={
                "name": product.name,
                "product_type": product.product_type,
                "is_active": product.is_active,
                "includes_vat": product.includes_vat,
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_product_availability_changed(
        product: Any,
        changes: dict[str, Any],
        romanian_business_context: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log product availability changes affecting customer access

        Args:
            product: The modified Product instance
            changes: Dictionary of availability changes
            romanian_business_context: VAT compliance and impact assessment
            user: User who made the changes
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build availability change metadata
        availability_metadata = {
            "product_id": str(product.id),
            "product_name": product.name,
            "product_type": product.product_type,
            "changes": changes,
            "current_status": {
                "is_active": product.is_active,
                "is_public": product.is_public,
                "is_featured": product.is_featured,
                "includes_vat": product.includes_vat,
            },
            "customer_impact": changes.get("customer_impact_level", "low"),
            "romanian_context": romanian_business_context or {},
            "changed_at": timezone.now().isoformat(),
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(availability_metadata),
            actor_type=context.actor_type or "admin",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="product_availability_changed",
            content_object=product,
            description=f"Product availability changed: {product.name} - {', '.join(changes.keys())}",
            old_values={
                key: change.get("from")
                for key, change in changes.items()
                if isinstance(change, dict) and "from" in change
            },
            new_values={
                key: change.get("to") for key, change in changes.items() if isinstance(change, dict) and "to" in change
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_product_pricing_changed(  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        product_price: ProductPrice,
        change_type: str,
        changes: dict[str, Any],
        romanian_business_context: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log product pricing changes for grandfathered customer protection

        Args:
            product_price: The modified ProductPrice instance
            change_type: Type of pricing change ('price_created', 'price_updated')
            changes: Dictionary of pricing changes
            romanian_business_context: VAT compliance and billing context
            user: User who made the changes
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Accept the legacy key from older callers, but signals use the monthly model.
        price_change = changes.get("monthly_price_changed", changes.get("price_changed", {}))

        # Build pricing change metadata
        pricing_metadata = {
            "product_price_id": str(product_price.id),
            "product_id": str(product_price.product.id),
            "product_name": product_price.product.name,
            "product_type": product_price.product.product_type,
            "currency": product_price.currency.code,
            "billing_model": "simplified_monthly",
            "change_type": change_type,
            "changes": changes,
            "current_pricing": {
                "monthly_price_cents": product_price.monthly_price_cents,
                "monthly_price": float(product_price.monthly_price),
                "setup_cents": product_price.setup_cents,
                "setup_fee": float(product_price.setup_fee),
                "is_active": product_price.is_active,
                "promo_price_cents": product_price.promo_price_cents,
                "semiannual_discount_percent": float(product_price.semiannual_discount_percent),
                "annual_discount_percent": float(product_price.annual_discount_percent),
            },
            "business_impact": {
                "significant_change": price_change.get("significant", False),
                "price_increased": price_change.get("price_increased", False),
                "grandfathered_protection": price_change.get("price_increased", False),
            },
            "romanian_context": romanian_business_context or {},
            "changed_at": timezone.now().isoformat(),
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(pricing_metadata),
            actor_type=context.actor_type or "admin",
        )

        # Determine description based on change type
        if change_type == "price_created":
            description = (
                f"New pricing created: {product_price.product.name} - "
                f"{product_price.currency.code} {product_price.monthly_price:.2f} (monthly)"
            )
        elif price_change:
            old_amount = price_change.get("from_amount", 0)
            new_amount = price_change.get("to_amount", 0)
            percent_change = price_change.get("percent_change")
            percentage = f" ({percent_change:.1f}%)" if percent_change is not None else ""
            description = (
                f"Pricing updated: {product_price.product.name} - "
                f"{product_price.currency.code} {old_amount} → {new_amount}{percentage}"
            )
        else:
            description = f"Pricing updated: {product_price.product.name} - {', '.join(changes.keys())}"

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="product_pricing_changed",
            content_object=product_price,
            description=description,
            old_values={
                key: next(
                    (
                        change[field]
                        for field in ("from_cents", "from_amount", "from_percent", "from")
                        if field in change
                    ),
                    None,
                )
                for key, change in changes.items()
                if isinstance(change, dict) and any(k.startswith("from_") for k in change)
            },
            new_values={
                key: next(
                    (change[field] for field in ("to_cents", "to_amount", "to_percent", "to") if field in change), None
                )
                for key, change in changes.items()
                if isinstance(change, dict) and any(k.startswith("to_") for k in change)
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


# ===============================================================================
# INTEGRATIONS AUDIT SERVICE - WEBHOOK RELIABILITY MONITORING
# ===============================================================================


class DomainsAuditService:
    """
    🌐 Comprehensive domain management audit service

    Features:
    - Domain lifecycle tracking (registration, renewal, transfer, expiration)
    - TLD configuration and pricing change monitoring
    - Registrar management and API credential security
    - Domain security events (EPP codes, lock status, WHOIS privacy)
    - Romanian .ro domain compliance tracking
    - Cross-registrar operation logging
    """

    @staticmethod
    def log_domain_event(  # Domain audit requires multiple domain-specific parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        domain: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
        security_context: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """
        Log domain lifecycle and management events

        Args:
            event_type: Type of domain event (domain_registered, domain_renewed, etc.)
            domain: The Domain instance
            user: User performing the action (if applicable)
            context: Additional audit context
            old_values: Previous values for change tracking
            new_values: New values after change
            description: Human-readable event description
            security_context: Security-related metadata
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build domain event metadata
        domain_metadata = {
            "domain_id": str(domain.id),
            "domain_name": domain.name,
            "domain_status": domain.status,
            "registrar": domain.registrar.name if domain.registrar else None,
            "tld_extension": domain.tld.extension if domain.tld else None,
            "registration_date": domain.registered_at.isoformat() if domain.registered_at else None,
            "expiration_date": domain.expires_at.isoformat() if domain.expires_at else None,
            "auto_renew": domain.auto_renew,
            "whois_privacy": domain.whois_privacy,
            "domain_lock_status": domain.locked,
            "customer_id": str(domain.customer.id) if domain.customer else None,
            "nameservers": domain.nameservers if domain.nameservers else [],
            "old_values": old_values or {},
            "new_values": new_values or {},
            "security_context": security_context or {},
            **context.metadata,
        }

        # Enhanced context with domain-specific information
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(domain_metadata),
            actor_type=context.actor_type or ("user" if user else "system"),
        )

        # Generate description if not provided
        if not description:
            description = f"Domain {event_type.replace('_', ' ')}: {domain.name}"

        # Create audit event
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=domain,
            description=description,
            old_values=old_values or {},
            new_values=new_values or {},
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_tld_event(  # TLD audit requires multiple configuration parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        tld: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log TLD configuration and pricing changes

        Args:
            event_type: Type of TLD event (tld_created, tld_pricing_updated, etc.)
            tld: The TLD instance
            user: User performing the action
            context: Additional audit context
            old_values: Previous configuration values
            new_values: New configuration values
            description: Human-readable event description
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build TLD event metadata
        tld_metadata = {
            "tld_id": str(tld.id),
            "extension": tld.extension,
            "description": tld.description,
            "pricing": {
                "registration_cents": tld.registration_price_cents,
                "renewal_cents": tld.renewal_price_cents,
                "transfer_cents": tld.transfer_price_cents,
            },
            "is_active": tld.is_active,
            "old_values": old_values or {},
            "new_values": new_values or {},
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(tld_metadata),
            actor_type=context.actor_type or "user",
        )

        # Generate description if not provided
        if not description:
            description = f"TLD {event_type.replace('_', ' ')}: .{tld.extension}"

        # Create audit event
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=tld,
            description=description,
            old_values=old_values or {},
            new_values=new_values or {},
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_registrar_event(  # Registrar audit requires multiple security parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        registrar: Registrar,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
        security_sensitive: bool = False,
    ) -> AuditEvent:
        """
        Log registrar configuration and security events

        Args:
            event_type: Type of registrar event (registrar_created, api_credentials_updated, etc.)
            registrar: The Registrar instance
            user: User performing the action
            context: Additional audit context
            old_values: Previous configuration values
            new_values: New configuration values
            description: Human-readable event description
            security_sensitive: Whether this event involves sensitive security data
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build registrar event metadata (sanitize sensitive data)
        registrar_metadata = {
            "registrar_id": str(registrar.id),
            "registrar_name": registrar.name,
            "api_url": registrar.api_endpoint if not security_sensitive else "[REDACTED]",
            "is_active": registrar.status == "active",
            "supported_tlds": list(registrar.get_supported_tlds().values_list("extension", flat=True)),
            "security_event": security_sensitive,
            "old_values": old_values or {},
            "new_values": new_values or {},
            **context.metadata,
        }

        # Enhanced context with security classification
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(registrar_metadata),
            actor_type=context.actor_type or "user",
        )

        # Generate description if not provided
        if not description:
            action_desc = event_type.replace("_", " ")
            if security_sensitive:
                action_desc += " [SECURITY]"
            description = f"Registrar {action_desc}: {registrar.name}"

        # Create audit event
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=registrar,
            description=description,
            old_values=old_values or {},
            new_values=new_values or {},
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_domain_order_event(  # Order audit requires multiple order-specific parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        domain_order_item: Any,
        user: User | None = None,
        context: AuditContext | None = None,
        old_values: dict[str, Any] | None = None,
        new_values: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log domain order processing events

        Args:
            event_type: Type of order event (domain_order_created, domain_order_processed, etc.)
            domain_order_item: The DomainOrderItem instance
            user: User performing the action
            context: Additional audit context
            old_values: Previous order values
            new_values: New order values
            description: Human-readable event description
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build domain order event metadata
        order_metadata = {
            "order_item_id": str(domain_order_item.id),
            "order_id": str(domain_order_item.order.id) if domain_order_item.order else None,
            "domain_name": domain_order_item.domain_name,
            "action": domain_order_item.action,
            "registrar": domain_order_item.registrar.name if domain_order_item.registrar else None,
            "tld_extension": domain_order_item.tld.extension if domain_order_item.tld else None,
            "total_price_cents": domain_order_item.total_price_cents,
            "customer_id": str(domain_order_item.order.customer.id)
            if domain_order_item.order and domain_order_item.order.customer
            else None,
            "old_values": old_values or {},
            "new_values": new_values or {},
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(order_metadata),
            actor_type=context.actor_type or ("user" if user else "system"),
        )

        # Generate description if not provided
        if not description:
            description = f"Domain order {event_type.replace('_', ' ')}: {domain_order_item.domain_name} ({domain_order_item.action})"

        # Create audit event
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=domain_order_item,
            description=description,
            old_values=old_values or {},
            new_values=new_values or {},
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_domain_security_event(  # Security audit requires multiple security parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        event_type: str,
        domain: Any,
        security_action: str,
        user: User | None = None,
        context: AuditContext | None = None,
        security_metadata: dict[str, Any] | None = None,
        description: str | None = None,
    ) -> AuditEvent:
        """
        Log domain security-related events

        Args:
            event_type: Type of security event (epp_code_generated, domain_lock_changed, etc.)
            domain: The Domain instance
            security_action: Specific security action taken
            user: User performing the action
            context: Additional audit context
            security_metadata: Security-specific metadata
            description: Human-readable event description
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build security event metadata
        security_event_metadata = {
            "domain_id": str(domain.id),
            "domain_name": domain.name,
            "security_action": security_action,
            "registrar": domain.registrar.name if domain.registrar else None,
            "customer_id": str(domain.customer.id) if domain.customer else None,
            "security_metadata": security_metadata or {},
            "timestamp": timezone.now().isoformat(),
            **context.metadata,
        }

        # Log to security system (audit event created below via AuditService.log_event)
        logger.info(f"🔒 [Security] domain_{security_action}: {security_event_metadata}")

        # Enhanced context for audit system
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(security_event_metadata),
            actor_type=context.actor_type or "user",
        )

        # Generate description if not provided
        if not description:
            description = f"Domain security: {security_action} for {domain.name}"

        # Create audit event
        audit_event_data = AuditEventData(
            event_type=event_type,
            content_object=domain,
            description=description,
            old_values={},
            new_values={"security_action": security_action},
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


class SecurityAuditService:
    """
    🛡️ Security audit service for tracking security-related events

    Features:
    - Rate limiting violations
    - Authentication attacks
    - Suspicious activity patterns
    - IP-based threat monitoring
    """

    @staticmethod
    def log_rate_limit_event(
        event_data: RateLimitEventData, user: User | None = None, context: AuditContext | None = None
    ) -> AuditEvent:
        """
        Log rate limiting violations for security monitoring

        Args:
            event_data: Rate limit event data including endpoint, IP, user agent, etc.
            user: User if authenticated
            context: Additional audit context
        """
        context = _with_user(context, user)

        # Build rate limit metadata
        metadata = {
            "endpoint": event_data["endpoint"],
            "ip_address": event_data["ip_address"],
            "user_agent": event_data["user_agent"],
            "rate_limit_config": {
                "key": event_data["rate_limit_key"],
                "rate": event_data["rate_limit_rate"],
            },
            "security_classification": "rate_limit_violation",
            "risk_level": "medium",
            "timestamp": timezone.now().isoformat(),
        }

        # Add user information if authenticated
        if user:
            metadata["user_info"] = {
                "user_id": user.id,
                "email": user.email,
                "is_staff": user.is_staff,
                "last_login": user.last_login.isoformat() if user.last_login else None,
            }

        # Log security event (audit event created below via AuditEvent.objects.create)
        logger.info(f"🔒 [Security] rate_limit_violation: {metadata}")

        return AuditEvent.objects.create(
            category="security_event",
            action="rate_limit_exceeded",
            user=user,
            ip_address=event_data["ip_address"],
            user_agent=event_data["user_agent"],
            metadata=metadata,
            severity="medium",
            description=f"Rate limit exceeded for endpoint: {event_data['endpoint']}",
            # The limited endpoint is no stored object, and the user, when known, is the actor.
            content_type=None,
            object_id="",
        )


class IntegrationsAuditService:
    """
    🔌 Streamlined integrations audit service for webhook reliability monitoring

    Features:
    - Webhook delivery success/failure tracking
    - Third-party service health monitoring
    - Reliability metrics for SLA monitoring
    - Security logging for webhook attacks
    """

    @staticmethod
    def log_webhook_success(  # Webhook audit requires multiple related parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        webhook_event: Any,
        response_time_ms: int,
        response_status: int = 200,
        reliability_context: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log successful webhook delivery for reliability monitoring

        Args:
            webhook_event: The successful WebhookEvent instance
            response_time_ms: Response time in milliseconds
            response_status: HTTP status code from processing
            reliability_context: Service health and reliability metrics
            user: System user (if applicable)
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Build webhook success metadata
        success_metadata = {
            "webhook_id": str(webhook_event.id),
            "source": webhook_event.source,
            "event_type": webhook_event.event_type,
            "event_id": webhook_event.event_id,
            "performance_metrics": {
                "response_time_ms": response_time_ms,
                "response_status": response_status,
                "processing_duration": webhook_event.processing_duration.total_seconds()
                if webhook_event.processing_duration
                else None,
                "retry_count": webhook_event.retry_count,
            },
            "service_health": {
                "source_service": webhook_event.source,
                "delivery_successful": True,
                "endpoint_healthy": response_status < get_webhook_healthy_response_threshold(),
                "reliability_score": "high"
                if response_time_ms < WEBHOOK_FAST_RESPONSE_THRESHOLD_MS
                else "medium"
                if response_time_ms < WEBHOOK_MEDIUM_RESPONSE_THRESHOLD_MS
                else "low",
            },
            "security_context": {
                "ip_address": webhook_event.ip_address,
                "user_agent": webhook_event.user_agent,
                "signature_verified": bool(webhook_event.signature_hash),
                "signature_hash": webhook_event.signature_hash,
                "payload_size_bytes": len(str(webhook_event.payload)) if webhook_event.payload else 0,
            },
            "reliability_tracking": reliability_context or {},
            "processed_at": webhook_event.processed_at.isoformat() if webhook_event.processed_at else None,
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address or webhook_event.ip_address,
            user_agent=context.user_agent or webhook_event.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(success_metadata),
            actor_type=context.actor_type or "webhook_processor",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="webhook_delivery_success",
            content_object=webhook_event,
            description=f"Webhook delivered successfully: {webhook_event.source}.{webhook_event.event_type} ({response_time_ms}ms)",
            old_values={"status": "pending"},
            new_values={
                "status": "processed",
                "response_time_ms": response_time_ms,
                "response_status": response_status,
                "retry_count": webhook_event.retry_count,
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_webhook_failure(  # Webhook failure audit requires multiple error context parameters  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        webhook_event: Any,
        error_details: dict[str, Any],
        security_flags: dict[str, bool] | None = None,
        reliability_context: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log webhook delivery failure for reliability monitoring and security analysis

        Args:
            webhook_event: The failed WebhookEvent instance
            error_details: Failure details and error analysis
            security_flags: Security indicators for suspicious activity
            reliability_context: Service health degradation metrics
            user: System user (if applicable)
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Resolve once for both severity and retry-exhaustion metadata.
        max_retry_threshold = get_webhook_max_retry_threshold()
        failure_severity = "medium"
        if webhook_event.retry_count >= max_retry_threshold:  # Max retries exhausted
            failure_severity = "high"
        elif security_flags and any(security_flags.values()):
            failure_severity = "critical"  # Security concern
        elif error_details.get("error_type") == "timeout":
            failure_severity = "low"  # Temporary issue

        # Build webhook failure metadata
        failure_metadata = {
            "webhook_id": str(webhook_event.id),
            "source": webhook_event.source,
            "event_type": webhook_event.event_type,
            "event_id": webhook_event.event_id,
            "failure_analysis": {
                "error_message": webhook_event.error_message,
                "error_type": error_details.get("error_type", "unknown"),
                "error_category": error_details.get("category", "processing_error"),
                "failure_severity": failure_severity,
                "retry_count": webhook_event.retry_count,
                "retry_exhausted": webhook_event.retry_count >= max_retry_threshold,
                "next_retry_at": webhook_event.next_retry_at.isoformat() if webhook_event.next_retry_at else None,
            },
            "service_degradation": {
                "source_service": webhook_event.source,
                "service_health_impact": error_details.get("service_impact", "low"),
                "endpoint_availability": error_details.get("endpoint_status", "unknown"),
                "failure_pattern": error_details.get("pattern", "isolated"),
            },
            "security_indicators": security_flags
            if security_flags is not None
            else {
                "suspicious_ip": False,
                "malformed_payload": False,
                "invalid_signature": False,
                "rate_limit_exceeded": False,
                "repeated_failures": webhook_event.retry_count > get_webhook_suspicious_retry_threshold(),
            },
            "reliability_tracking": reliability_context or {},
            "failed_at": timezone.now().isoformat(),
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address or webhook_event.ip_address,
            user_agent=context.user_agent or webhook_event.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(failure_metadata),
            actor_type=context.actor_type or "webhook_processor",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="webhook_delivery_failure",
            content_object=webhook_event,
            description=f"Webhook delivery failed: {webhook_event.source}.{webhook_event.event_type} - {error_details.get('error_type', 'unknown error')} (attempt {webhook_event.retry_count})",
            old_values={"status": "pending"},
            new_values={
                "status": "failed",
                "error_message": webhook_event.error_message,
                "retry_count": webhook_event.retry_count,
                "failure_severity": failure_severity,
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)

    @staticmethod
    def log_webhook_retry_exhausted(  # Webhook retry exhaustion tracking needs comprehensive failure context  # audit trail fields  # noqa: PLR0913  # Business logic parameters
        webhook_event: Any,
        total_attempts: int,
        final_error: str,
        reliability_impact: dict[str, Any] | None = None,
        user: User | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """
        Log webhook retry exhaustion for reliability monitoring and alerting

        Args:
            webhook_event: The failed WebhookEvent instance
            total_attempts: Total number of delivery attempts
            final_error: Final error message after all retries
            reliability_impact: Service reliability degradation assessment
            user: System user (if applicable)
            context: Additional audit context
        """
        # Use default context if none provided
        context = _with_user(context, user)

        # Calculate retry timeline
        retry_timeline = None
        if webhook_event.received_at and webhook_event.processed_at:
            total_duration = webhook_event.processed_at - webhook_event.received_at
            retry_timeline = {
                "first_attempt": webhook_event.received_at.isoformat(),
                "final_attempt": webhook_event.processed_at.isoformat(),
                "total_duration_hours": total_duration.total_seconds() / 3600,
                "retry_backoff_successful": False,
            }

        # Build retry exhaustion metadata
        exhaustion_metadata = {
            "webhook_id": str(webhook_event.id),
            "source": webhook_event.source,
            "event_type": webhook_event.event_type,
            "event_id": webhook_event.event_id,
            "retry_analysis": {
                "total_attempts": total_attempts,
                "final_error": final_error,
                "retry_pattern": "exponential_backoff",
                "max_retries_reached": True,
                "timeline": retry_timeline,
            },
            "service_reliability": {
                "source_service": webhook_event.source,
                "persistent_failure": True,
                "requires_investigation": True,
                "sla_impact": reliability_impact.get("sla_breach", False) if reliability_impact else False,
                "customer_impact": reliability_impact.get("customer_impact_level", "medium")
                if reliability_impact
                else "medium",
            },
            "alerting_context": {
                "alert_required": True,
                "escalation_needed": total_attempts >= get_webhook_max_retry_threshold(),
                "ops_team_notification": True,
                "customer_notification_needed": reliability_impact.get("customer_visible", False)
                if reliability_impact
                else False,
            },
            "reliability_tracking": reliability_impact or {},
            "exhausted_at": timezone.now().isoformat(),
            **context.metadata,
        }

        # Enhanced context
        enhanced_context = AuditContext(
            user=context.user,
            ip_address=context.ip_address or webhook_event.ip_address,
            user_agent=context.user_agent or webhook_event.user_agent,
            request_id=context.request_id,
            session_key=context.session_key,
            metadata=serialize_metadata(exhaustion_metadata),
            actor_type=context.actor_type or "webhook_processor",
        )

        # Create audit event
        audit_event_data = AuditEventData(
            event_type="webhook_retry_exhausted",
            content_object=webhook_event,
            description=f"Webhook retry exhausted: {webhook_event.source}.{webhook_event.event_type} after {total_attempts} attempts - {final_error}",
            old_values={"status": "failed", "retry_count": total_attempts - 1},
            new_values={
                "status": "failed",
                "retry_count": total_attempts,
                "retry_exhausted": True,
                "requires_manual_intervention": True,
            },
        )

        return AuditService.log_event(audit_event_data, enhanced_context)


# Global service instances
audit_integrity_service = AuditIntegrityService()
audit_retention_service = AuditRetentionService()
audit_search_service = AuditSearchService()

# Global GDPR service instances
gdpr_export_service = GDPRExportService()
gdpr_deletion_service = GDPRDeletionService()
gdpr_consent_service = GDPRConsentService()
