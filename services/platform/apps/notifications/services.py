"""
Notification Services for PRAHO Platform
Comprehensive email notification system with multi-provider support, delivery tracking,
bounce handling, and Romanian compliance.

Features:
- Multi-provider email sending (AWS SES, SendGrid, Mailgun, SMTP)
- Database-driven email templates with localization (EN/RO)
- Email logging and delivery tracking
- Bounce and complaint handling with automatic suppression
- Rate limiting and throttling
- Async email sending via Django-Q2
- Audit logging integration
- GDPR-compliant unsubscribe management
"""

from __future__ import annotations

import contextlib
import html
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.utils import parseaddr
from typing import TYPE_CHECKING, Any, cast

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.mail import EmailMessage, EmailMultiAlternatives
from django.core.validators import validate_email
from django.db import Error, transaction
from django.template import Context, Template
from django.utils import timezone
from django.utils.html import strip_tags
from django.utils.translation import gettext as _

from apps.common import counters, validators
from apps.common.encryption import EncryptionError
from apps.common.utils import format_document_date, operator_today
from apps.notifications.attachments import AttachmentInput, ResolvedAttachment, resolve_attachments
from apps.notifications.models import (
    EmailAttachment,
    EmailCampaign,
    EmailLog,
    EmailPreference,
    EmailSuppression,
    EmailTemplate,
    PendingDeliveryEvent,
    normalize_recipient,
    suppression_hash,
    validate_email_subject,
    validate_template_content,
)
from apps.settings.services import SettingsService, get_brand_name, get_default_from_email, get_support_email

if TYPE_CHECKING:
    from apps.billing.models import Invoice
    from apps.customers.models import Customer
    from apps.users.models import User

logger = logging.getLogger(__name__)

# Security constants
MAX_CONTEXT_VALUE_LENGTH = 1000  # Maximum length for template context values
TEMPLATE_CACHE_PREFIX = "email_template:"
TEMPLATE_CACHE_TIMEOUT = 3600  # 1 hour
SUPPRESSION_CACHE_PREFIX = "email_suppressed:"
RATE_LIMIT_CACHE_PREFIX = "email_rate:"


def _portal_invoice_url(invoice: Invoice) -> str:
    """The customer's invoice page on the Portal, or "" (with a warning) when the Portal URL is unset."""
    from apps.users.services import portal_link  # noqa: PLC0415  # ADR-0007 cross-app import

    return portal_link(f"/billing/invoices/{invoice.number}/")


# ===============================================================================
# DATA CLASSES
# ===============================================================================


@dataclass
class EmailResult:
    """Result of an email sending operation."""

    success: bool
    message_id: str | None = None
    email_log_id: str | None = None
    error: str | None = None
    provider: str | None = None


# ===============================================================================
# VALIDATION FUNCTIONS
# ===============================================================================


def validate_template_context(context: dict[str, Any]) -> dict[str, Any]:
    """Validate template context for security."""
    if not context:
        return context

    # Check for dangerous keys that shouldn't be in templates
    dangerous_keys = [
        "__builtins__",
        "eval",
        "exec",
        "import",
        "password",
        "api_key",
        "token",
        "private_data",  # Sensitive data keys
    ]
    for key in context:
        if key in dangerous_keys:
            raise DjangoValidationError("Template context contains sensitive information")

    # Sanitize XSS in context values
    sanitized_context = {}
    for key, value in context.items():
        if isinstance(value, str):
            # Strip HTML tags to prevent XSS and truncate if too long
            cleaned_value = strip_tags(value)
            # Remove common XSS patterns that might remain after tag stripping
            xss_patterns = [
                r"javascript:",
                r"vbscript:",
                r"on\w+\s*=",  # inline event handlers like onerror=, onclick=
            ]
            for pattern in xss_patterns:
                cleaned_value = re.sub(pattern, "", cleaned_value, flags=re.IGNORECASE)
            # Remove alert('...') payloads entirely
            cleaned_value = re.sub(r"alert\s*\([^)]*\)", "", cleaned_value, flags=re.IGNORECASE)
            # Enforce per-value size limit
            if len(cleaned_value) > MAX_CONTEXT_VALUE_LENGTH:
                cleaned_value = cleaned_value[:MAX_CONTEXT_VALUE_LENGTH]
            sanitized_context[key] = cleaned_value
        else:
            sanitized_context[key] = value

    return sanitized_context


def render_template_safely(template_content: str, context: dict[str, Any], *, autoescape: bool = True) -> str:
    """Render template with security validation; plain-text parts (subjects, text bodies) pass autoescape=False."""
    # Validate template content first
    validate_template_content(template_content)

    # Validate and sanitize context
    value_truncated = False
    original_context = dict(context)
    sanitized_context = validate_template_context(context)
    for v in original_context.values():
        if isinstance(v, str) and len(v) > MAX_CONTEXT_VALUE_LENGTH:
            value_truncated = True

    # Use Django's template engine for rendering
    rendered: str
    try:
        template = Template(template_content)
        rendered = template.render(Context(sanitized_context, autoescape=autoescape))
    except Exception as e:
        logger.error(f"Template rendering error: {e}")
        # Fallback to simple string replacement
        rendered = template_content
        for key, value in sanitized_context.items():
            rendered = rendered.replace(f"{{{{ {key} }}}}", str(value))
            rendered = rendered.replace(f"{{{{{key}}}}}", str(value))

    # Enforce output size limit (500KB) to prevent DoS
    limit = 500_000
    trunc_mark = "[truncated]"
    if len(rendered) > limit:
        keep = max(0, limit - len(trunc_mark))
        rendered = rendered[:keep] + trunc_mark
    elif value_truncated and trunc_mark not in rendered:
        rendered = f"{rendered}{trunc_mark}"

    return rendered


# ===============================================================================
# EMAIL SUPPRESSION SERVICE
# ===============================================================================


def sendable_address(entry: str) -> bool:
    """Whether the worker's envelope check accepts this entry: a stored message it refuses is never sent."""
    try:
        validate_email(parseaddr(entry)[1])
    except DjangoValidationError:
        return False
    return True


class EmailSuppressionService:
    """
    Manage email suppression list for bounced/complained addresses.
    Uses database as source of truth with cache as read-through layer.
    Prevents sending to addresses that have bounced or complained.
    """

    # Cache timeout for suppression lookups (5 minutes)
    CACHE_TIMEOUT = 300

    @classmethod
    def is_suppressed(cls, email: str, *, essential: bool = False) -> bool:
        """
        Check if an email address is suppressed.

        A person who unsubscribed from marketing still gets what protects their account (essential
        mail, read from the database); a live delivery block stops both. Only a suppressed answer
        for ordinary mail is cached, so a stale "not suppressed" never reaches an opted-out address.
        """
        if essential:
            return EmailSuppression.is_suppressed(email, essential=True)
        email_hash = suppression_hash(email)
        cache_key = f"{SUPPRESSION_CACHE_PREFIX}{email_hash}"

        # Check cache first
        if cache.get(cache_key):
            return True

        # Check database
        is_suppressed = EmailSuppression.is_suppressed(email)
        if is_suppressed:
            cache.set(cache_key, True, timeout=cls.CACHE_TIMEOUT)

        return is_suppressed

    @classmethod
    def suppress_email(cls, email: str, reason: str, duration_days: int | None = None) -> None:
        """
        Add an email to the suppression list.

        Args:
            email: Email address to suppress
            reason: Reason for suppression (bounce, complaint, unsubscribe)
            duration_days: How long to suppress (None = permanent)
        """
        # Persist to database (source of truth)
        EmailSuppression.suppress(
            email=email,
            reason=reason,
            provider=getattr(settings, "EMAIL_PROVIDER", "smtp"),
            expires_days=duration_days,
        )

        # Update cache
        email_hash = suppression_hash(email)
        cache_key = f"{SUPPRESSION_CACHE_PREFIX}{email_hash}"
        cache.set(cache_key, True, timeout=cls.CACHE_TIMEOUT)

        logger.info(f"Email suppressed: {email[:3]}***@*** - reason: {reason}")

        # Log security event
        validators.log_security_event(
            "email_suppressed",
            {"email_hash": email_hash, "reason": reason},
        )

    @classmethod
    def deliverable(cls, addresses: list[str] | tuple[str, ...], *, essential: bool = False) -> list[str]:
        """The entries of one recipient list (To, CC or BCC) that may receive a message, in order (#934).

        An entry is dropped when it is empty, the address erasure writes, not exactly one mailbox, or suppressed.
        An erased person's address is a live block, so essential mail drops it too.
        """
        from apps.audit.person_events import is_anonymized_placeholder  # noqa: PLC0415  # Cross-app (ADR-0007)

        kept = []
        for entry in addresses:
            if not normalize_recipient(entry) or is_anonymized_placeholder(entry) or not sendable_address(entry):
                logger.info("⚠️ [Email] Skipping a recipient that is not one real mailbox")
            elif cls.is_suppressed(entry, essential=essential):
                logger.info(f"Skipping suppressed email: {entry[:3]}***")
            else:
                kept.append(entry)
        return kept

    @classmethod
    def lift_erased_block(cls, address: str, *, actor: User | None, reason: str) -> bool:
        """Lift an erased person's block on `address`, in one transaction (#934). False, writing nothing: no block.

        The suppression row first, then every undelivered message for the address is cancelled and scrubbed, so a
        lift never releases old mail. A marketing opt-out stays. One `erased_address_released` event records the
        acting user (staff, or the account that proved the mailbox) and the reason, with no address; if that write
        fails, the lift fails with it.
        """
        from apps.audit.services import AuditService  # noqa: PLC0415  # Cross-app (ADR-0007)
        from apps.notifications.delivery import emails_naming, scrub_erased_emails  # noqa: PLC0415  # Circular

        address = normalize_recipient(address) or address
        email_hash = suppression_hash(address)
        with transaction.atomic():
            blocked = (
                EmailSuppression.objects.select_for_update()
                .filter(email_hash=email_hash, reason=EmailSuppression.ERASED)
                .exists()
            )
            if not blocked:
                return False
            scrub_erased_emails(emails_naming([address], undelivered_only=True))
            lifted, _row = EmailSuppression.lift_block(email_hash, erased=True)
            cache.delete(f"{SUPPRESSION_CACHE_PREFIX}{email_hash}")
            AuditService.log_simple_event(
                "erased_address_released",
                user=actor,
                description="An erased person's address was released for mail again",
                metadata={"reason": reason},
                actor_type="user" if actor is not None else "system",
            )
        logger.info(f"🔓 [Email] An erased address was released ({reason})")
        return lifted

    @classmethod
    def unsuppress_email(cls, email: str) -> bool:
        """Lift an address's delivery block; a marketing opt-out stays, as only the person can withdraw it.

        An erased person's block is not lifted here (EmailSuppression.lift_block).
        """
        email_hash = suppression_hash(email)

        lifted, _row = EmailSuppression.lift_block(email_hash)

        # Invalidate cache
        cache_key = f"{SUPPRESSION_CACHE_PREFIX}{email_hash}"
        cache.delete(cache_key)

        return lifted


# ===============================================================================
# EMAIL RATE LIMITING
# ===============================================================================


class EmailRateLimiter:
    """Rate limiting for email sending to prevent abuse and stay within ESP limits."""

    @staticmethod
    def check_rate_limit(identifier: str = "global") -> tuple[bool, int]:
        """
        Check if rate limit allows sending.

        Returns:
            Tuple of (allowed: bool, remaining: int)
        """
        rate_config = getattr(settings, "EMAIL_RATE_LIMIT", {})
        max_per_minute = rate_config.get("MAX_PER_MINUTE", 50)

        cache_key = f"{RATE_LIMIT_CACHE_PREFIX}{identifier}:{timezone.now().strftime('%Y%m%d%H%M')}"
        try:
            current_count = counters.peek(cache_key)
        except Error:
            logger.error("🔥 [EmailRateLimiter] Counter store unavailable", exc_info=True)
            return False, 0

        allowed = current_count < max_per_minute
        remaining = max(0, max_per_minute - current_count)

        return allowed, remaining

    @staticmethod
    def increment_counter(identifier: str = "global") -> int:
        """
        Increment the rate limit counter atomically.

        Returns the new count after incrementing.
        """
        cache_key = f"{RATE_LIMIT_CACHE_PREFIX}{identifier}:{timezone.now().strftime('%Y%m%d%H%M')}"

        return counters.increment(cache_key, 120)

    @staticmethod
    def release_counter(identifier: str = "global") -> None:
        """Give back a reservation whose delivery did not happen, so an outage cannot burn the budget."""
        cache_key = f"{RATE_LIMIT_CACHE_PREFIX}{identifier}:{timezone.now().strftime('%Y%m%d%H%M')}"
        counters.release(cache_key)


# ===============================================================================
# EMAIL SERVICE
# ===============================================================================


# Delivery callbacks that change a message's status, and the statuses each may replace. A status never
# moves backwards: a bounce or a complaint is final, and a late "delivered" never overwrites it.
DELIVERY_STATUS_EVENTS: dict[str, frozenset[str]] = {
    "delivered": frozenset({"sent", "soft_bounced"}),
    "soft_bounced": frozenset({"sent"}),
    "bounced": frozenset({"sent", "delivered", "soft_bounced"}),
    "complained": frozenset({"sent", "delivered", "soft_bounced", "bounced"}),
}
PENDING_DELIVERY_EVENT_WINDOW = timedelta(days=2)


def apply_delivery_event(email_log: EmailLog, event_type: str, metadata: dict[str, Any] | None, now: Any) -> list[str]:
    """Apply one callback to a locked row; the fields changed (empty: nothing to write)."""
    if isinstance(email_log.provider_response, dict) and email_log.provider_response.get("erased"):
        return []  # Its recipient was erased: a late callback writes nothing about them
    fields: list[str] = []
    replaces = DELIVERY_STATUS_EVENTS.get(event_type)
    if replaces is not None and email_log.status in replaces:
        email_log.status = event_type
        fields.append("status")
        if event_type == "delivered":
            email_log.delivered_at = now
            fields.append("delivered_at")
    elif event_type == "opened" and not email_log.opened_at:
        email_log.opened_at = now
        fields.append("opened_at")
    elif event_type == "clicked" and not email_log.clicked_at:
        email_log.clicked_at = now
        fields.append("clicked_at")
    if metadata:
        current = email_log.provider_response if isinstance(email_log.provider_response, dict) else {}
        email_log.provider_response = {**current, f"{event_type}_event": metadata}
        fields.append("provider_response")
    return fields


def suppress_after_soft_bounce(recipient: str, now: datetime) -> None:
    """Suppress an address for 30 days once its soft bounces in the last week reach the threshold."""
    soft_bounce_count = EmailLog.objects.filter(
        to_addr=recipient,
        status="soft_bounced",
        sent_at__gte=now - timedelta(days=7),
    ).count()
    threshold = getattr(settings, "EMAIL_DELIVERABILITY", {}).get("SOFT_BOUNCE_THRESHOLD", 3)
    if soft_bounce_count >= threshold:
        EmailSuppressionService.suppress_email(recipient, "soft_bounce_threshold", duration_days=30)


def apply_pending_delivery_events(email_log: EmailLog) -> None:
    """Apply the callbacks that arrived before this row's provider id was recorded. The caller holds the lock."""
    pending = list(PendingDeliveryEvent.objects.filter(provider_id=email_log.provider_id).order_by("created_at"))
    if not pending:
        return
    fields: set[str] = set()
    for event in pending:
        fields.update(apply_delivery_event(email_log, event.event_type, event.metadata, event.created_at))
    if fields:
        email_log.save(update_fields=sorted(fields))
    PendingDeliveryEvent.objects.filter(pk__in=[event.pk for event in pending]).delete()
    if email_log.status != "soft_bounced":
        return
    soft_bounces = [event for event in pending if event.event_type == "soft_bounced" and event.recipient]
    if soft_bounces:
        # Counted once this commits, like a live callback: two replays for one address, each in its own
        # transaction, would otherwise each miss the other's bounce. The recipients are decrypted there
        # too, and robust: an unreadable recipient or a failed suppression never undoes the status just
        # recorded.
        transaction.on_commit(lambda: _suppress_replayed_soft_bounces(soft_bounces), robust=True)


def _suppress_replayed_soft_bounces(events: list[PendingDeliveryEvent]) -> None:
    """Count each address once, however many times the provider delivered its soft bounce."""
    recipients: dict[str, str] = {}  # Lower-cased address -> the address as the provider gave it
    for event in events:
        try:
            recipient = event.get_recipient()
        except Exception:
            logger.exception(f"🔥 [Email] Unreadable recipient on buffered callback {event.pk}")
            continue
        if recipient:
            recipients.setdefault(recipient.lower(), recipient)
    for recipient in recipients.values():
        suppress_after_soft_bounce(recipient, timezone.now())


@dataclass
class OutgoingEmail:
    """One message as written: what the row stores and what every send rebuilds."""

    to: list[str]
    subject: str
    body_text: str
    body_html: str | None = None
    from_email: str = ""
    reply_to: str | None = None
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)
    attachments: list[ResolvedAttachment] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)
    track_opens: bool = True
    track_clicks: bool = True
    customer: Customer | None = None
    sent_by: User | None = None
    template_key: str = ""
    priority: str = "normal"


def compose_message(message: OutgoingEmail, attachments: list[tuple[str, bytes, str]]) -> EmailMessage:
    """The one place a message is built, for the synchronous send and the worker alike."""
    msg: Any
    if message.body_html:
        msg = EmailMultiAlternatives(
            subject=message.subject,
            body=message.body_text,
            from_email=message.from_email,
            to=message.to,
            cc=message.cc,
            bcc=message.bcc,
            reply_to=[message.reply_to] if message.reply_to else None,
        )
        msg.attach_alternative(message.body_html, "text/html")
    else:
        msg = EmailMessage(
            subject=message.subject,
            body=message.body_text,
            from_email=message.from_email,
            to=message.to,
            cc=message.cc,
            bcc=message.bcc,
            reply_to=[message.reply_to] if message.reply_to else None,
        )
    for filename, content, mimetype in attachments:
        msg.attach(filename, content, mimetype)
    # ESP metadata Anymail backends read; a plain Django backend ignores these attributes.
    if message.tags:
        msg.tags = list(message.tags.keys())
        msg.metadata = message.tags
    msg.track_opens = message.track_opens
    msg.track_clicks = message.track_clicks
    return cast("EmailMessage", msg)


def stored_message(email_log: EmailLog) -> OutgoingEmail:
    """The message a row holds, decrypted: what a worker sends."""
    from apps.notifications.legacy import delivery_envelope  # noqa: PLC0415  # Deferred delivery validation

    envelope = delivery_envelope(email_log)
    meta = email_log.meta or {}
    return OutgoingEmail(
        to=list(envelope["to"]),
        subject=email_log.subject,
        body_text=email_log.get_decrypted_body_text(),
        body_html=email_log.get_decrypted_body_html() or None,
        from_email=email_log.from_addr,
        reply_to=email_log.reply_to or None,
        cc=list(envelope["cc"]),
        bcc=list(envelope["bcc"]),
        tags=dict(envelope["tags"]),
        track_opens=bool(meta.get("track_opens", True)),
        track_clicks=bool(meta.get("track_clicks", True)),
        template_key=email_log.template_key,
        priority=email_log.priority,
    )


def validate_email_log_subject(email_log: EmailLog, subject: str) -> str | None:
    """Reject invalid queued subjects permanently; return the persisted failure reason."""
    response = email_log.provider_response or {}
    if response.get("permanent_failure"):
        return str(response.get("final_error") or _("Email validation failed"))

    try:
        validate_email_subject(subject)
    except DjangoValidationError as exc:
        reason = "; ".join(exc.messages)
        email_log.status = "failed"
        email_log.provider_response = {**response, "final_error": reason, "permanent_failure": True}
        email_log.save(update_fields=["status", "provider_response"])
        logger.warning("⚠️ [Email] Permanent subject validation failure for %s: %s", email_log.pk, reason)
        return reason
    return None


class EmailService:
    """
    Comprehensive email notification service.

    Features:
    - Multi-provider email sending (AWS SES, SendGrid, Mailgun, SMTP)
    - Database-driven templates with localization
    - Delivery tracking and logging
    - Bounce/complaint handling
    - Rate limiting
    - Async support via Django-Q2
    - Simple fallback methods for direct email sending
    """

    # ===============================================================================
    # SIMPLE EMAIL SENDING (FALLBACK)
    # ===============================================================================

    @staticmethod
    def _send_email(recipient: str, subject: str, body: str, html_body: str | None = None) -> bool:
        """Internal method to send email using Django's email backend."""
        try:
            validate_email_subject(subject)
            # Runtime identity takes precedence only when a stored row exists.
            # Catalog defaults must not shadow the deployment's sender.
            from_email = get_default_from_email()

            email = EmailMultiAlternatives(
                subject=subject,
                body=body,
                from_email=from_email,
                to=[recipient],
            )

            if html_body:
                email.attach_alternative(html_body, "text/html")

            email.send(fail_silently=False)
            logger.info(f"📧 [Email] Successfully sent email to {recipient}: {subject}")
            return True

        except Exception as e:
            logger.error(f"🔥 [Email] Failed to send email to {recipient}: {e}")
            return False

    # ===============================================================================
    # CORE EMAIL SENDING
    # ===============================================================================

    @classmethod
    def send_email(  # noqa: PLR0913  # One public entry: its parameters
        cls,
        to: str | list[str],
        subject: str,
        body_text: str,
        body_html: str | None = None,
        from_email: str | None = None,
        reply_to: str | None = None,
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
        attachments: list[AttachmentInput] | None = None,
        customer: Customer | None = None,
        sent_by: User | None = None,
        template_key: str | None = None,
        priority: str = "normal",
        tags: dict[str, str] | None = None,
        track_opens: bool = True,
        track_clicks: bool = True,
        async_send: bool = True,
        essential: bool = False,
        require_async: bool = False,
    ) -> EmailResult:
        """
        Send an email with full tracking and logging.

        Args:
            to: Recipient email(s)
            subject: Email subject
            body_text: Plain text body
            body_html: HTML body (optional)
            from_email: Sender email (defaults to DEFAULT_FROM_EMAIL)
            reply_to: Reply-to address
            cc: CC recipients
            bcc: BCC recipients
            attachments: List of (filename, content, mimetype) tuples
            customer: Associated customer for logging
            sent_by: User who triggered the send
            template_key: Template key for logging
            priority: Email priority (low, normal, high, urgent)
            tags: ESP-specific metadata tags
            track_opens: Enable open tracking
            track_clicks: Enable click tracking
            async_send: Send asynchronously via Django-Q2
            essential: Account-protection mail (security notices): a marketing unsubscribe does not
                suppress it
            require_async: Refuse synchronous delivery and every synchronous fallback.

        Returns:
            EmailResult with success status and message ID
        """
        # Reject invalid subjects before sending, queueing retries, or creating logs.
        try:
            validate_email_subject(subject)
        except DjangoValidationError as exc:
            logger.warning("⚠️ [Email] Subject validation failed: %s", exc)
            return EmailResult(success=False, error="; ".join(exc.messages))

        # Normalize recipients
        recipients = [to] if isinstance(to, str) else to

        # Every list is checked before anything is stored: CC and BCC obey the same blocks as To (#934).
        active_recipients = EmailSuppressionService.deliverable(recipients, essential=essential)
        cc = EmailSuppressionService.deliverable(cc or [], essential=essential)
        bcc = EmailSuppressionService.deliverable(bcc or [], essential=essential)

        if not active_recipients:
            return EmailResult(
                success=False,
                error="All recipients are suppressed",
            )

        # Every attachment with its bytes: a reference is made from its source now, so its hash can be kept.
        try:
            parts = resolve_attachments(attachments)
        except Exception as exc:
            logger.warning("⚠️ [Email] Attachment could not be made: %s", exc)
            return EmailResult(success=False, error=f"Attachment could not be made: {exc}")
        message = OutgoingEmail(
            to=active_recipients,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            from_email=get_default_from_email() if from_email is None else from_email,
            reply_to=reply_to,
            cc=list(cc or []),
            bcc=list(bcc or []),
            attachments=parts,
            tags=dict(tags or {}),
            track_opens=track_opens,
            track_clicks=track_clicks,
            customer=customer,
            sent_by=sent_by,
            template_key=template_key or "",
            priority=priority,
        )
        # Raw bytes have no source to make them again, so they never travel through the task tables: such a
        # message is sent at once. References over the async cap are sent at once too (#358).
        if async_send and any(part.ref is None for part in parts):
            async_send = False
        if async_send and parts:
            cap = SettingsService.get_integer_setting("notifications.max_async_attachment_kb", 5120) * 1024
            if cap > 0 and sum(len(part.content) for part in parts) > cap:
                async_send = False
        if require_async and not async_send:
            return EmailResult(success=False, error="Required asynchronous delivery cannot use a synchronous fallback")

        try:
            return cls._dispatch(message, async_send=async_send, require_async=require_async)
        except EncryptionError as refused:
            # The message could not be stored sealed (a body that looks like ciphertext): nothing was kept.
            logger.error(f"🔥 [Email] Message refused, not stored: {refused}")
            return EmailResult(success=False, error=f"Message refused: {refused}")

    @classmethod
    def _dispatch(cls, message: OutgoingEmail, *, async_send: bool, require_async: bool = False) -> EmailResult:
        allowed, _remaining = EmailRateLimiter.check_rate_limit()
        if not allowed:
            logger.warning("Email rate limit exceeded")
            if async_send:
                return cls._queue_email_for_retry(message)
            return EmailResult(success=False, error="Rate limit exceeded")
        if async_send:
            return cls._send_async(message, require_async=require_async)
        return cls._send_now(message)

    @classmethod
    def _send_now(cls, message: OutgoingEmail) -> EmailResult:
        """Send at once; the row holds its claim from creation, as a worker's does."""
        provider = getattr(settings, "EMAIL_PROVIDER", "smtp")
        email_log = cls._create_email_log(message, provider=provider, status="sending")
        reserved = False
        try:
            from apps.notifications.delivery import (  # noqa: PLC0415  # Circular
                record_success,
                refuse_erased_dispatch,
                renew_claim,
            )

            # First, as the worker does: a block that landed after the entry check (#934).
            refused = refuse_erased_dispatch(str(email_log.id), email_log.claim_token)
            if refused is not None:
                raise RuntimeError(refused)
            msg = compose_message(message, [part.as_tuple() for part in message.attachments])
            # Reserve before delivery so a failed store or exhausted budget
            # cannot send an uncounted email.
            count = EmailRateLimiter.increment_counter()
            reserved = True
            maximum = getattr(settings, "EMAIL_RATE_LIMIT", {}).get("MAX_PER_MINUTE", 50)
            if count > maximum:
                raise DjangoValidationError(_("Rate limit exceeded"))
            if not renew_claim(str(email_log.id), email_log.claim_token):
                raise RuntimeError("Claim lost before sending")
            from apps.infrastructure.node_maintenance_delivery import (  # noqa: PLC0415  # Deferred feature policy.
                maintenance_dispatch_allowed,
            )

            if not maintenance_dispatch_allowed(str(email_log.id), email_log.claim_token):
                raise RuntimeError("Maintenance delivery is no longer permitted")
            from apps.provisioning.hosting_warning_delivery import (  # noqa: PLC0415 -- Same final gate as async delivery.
                warning_dispatch_allowed,
            )

            if not warning_dispatch_allowed(str(email_log.id), email_log.claim_token):
                raise RuntimeError("Hosting warning delivery is no longer permitted")
            from apps.billing.plan_change_delivery import (  # noqa: PLC0415  # Source-specific final policy.
                plan_change_dispatch_allowed,
            )

            if not plan_change_dispatch_allowed(str(email_log.id), email_log.claim_token):
                raise RuntimeError("Plan-change delivery is no longer permitted")
            from apps.provisioning.server_key_notice import (  # noqa: PLC0415  # Source-specific final policy.
                server_key_dispatch_allowed,
            )

            if not server_key_dispatch_allowed(str(email_log.id), email_log.claim_token):
                raise RuntimeError("Move notice delivery is no longer permitted")
            # Once more at the provider boundary; the reservation is given back below.
            refused = refuse_erased_dispatch(str(email_log.id), email_log.claim_token)
            if refused is not None:
                raise RuntimeError(refused)
            msg.send(fail_silently=False)
            reserved = False

            message_id = None
            response: dict[str, Any] = {}
            if hasattr(msg, "anymail_status"):
                message_id = msg.anymail_status.message_id
                response = {
                    "status": str(msg.anymail_status.status),
                    "esp_response": getattr(msg.anymail_status, "esp_response", {}),
                }
            record_success(str(email_log.id), email_log.claim_token, provider_id=message_id or "", response=response)

            logger.info(f"Email sent successfully: {message.subject[:50]}... to {message.to[0][:3]}***")

            return EmailResult(
                success=True,
                message_id=message_id,
                email_log_id=str(email_log.id),
                provider=provider,
            )

        except Exception as e:
            if reserved:
                # The reservation was taken but nothing was delivered.
                with contextlib.suppress(Error):
                    EmailRateLimiter.release_counter()
            from apps.notifications.delivery import record_sync_failure  # noqa: PLC0415  # Circular

            record_sync_failure(str(email_log.id), e, email_log.claim_token)

            logger.error(f"Email sending failed: {e}")

            return EmailResult(
                success=False,
                email_log_id=str(email_log.id),
                error=str(e),
                provider=provider,
            )

    @classmethod
    def _send_async(cls, message: OutgoingEmail, *, require_async: bool = False) -> EmailResult:
        """Store the whole message, then queue its id once the row has committed (never the content)."""
        provider = getattr(settings, "EMAIL_PROVIDER", "smtp")
        try:
            from django_q.tasks import async_task  # noqa: PLC0415  # Deferred: avoids circular import
        except ImportError:
            if require_async:
                return EmailResult(success=False, error="Asynchronous email queue is unavailable")
            # Django-Q2 not available, fall back to sync sending
            logger.warning("Django-Q2 not available, falling back to sync email sending")
            return cls._send_now(message)

        email_log = cls._create_email_log(message, provider=provider, status="queued")
        email_log_id = str(email_log.id)
        transaction.on_commit(
            lambda: async_task(
                "apps.notifications.tasks.send_email_task",
                email_log_id=email_log_id,
                task_name=f"email:{message.template_key or 'direct'}:{email_log_id}",
            ),
            # The caller's work has committed: an enqueue that fails must not be reported as its failure.
            # The row stays queued, and the queue sweep sends it once it is overdue.
            robust=True,
        )
        logger.info(f"Email queued for async sending: {message.subject[:50]}...")
        return EmailResult(success=True, email_log_id=email_log_id, provider=provider)

    @classmethod
    def _queue_email_for_retry(cls, message: OutgoingEmail) -> EmailResult:
        """Rate limited: store the whole message and schedule its id for later (#228: nothing is degraded).

        The retry is a one-off schedule at the due time, written in the message's transaction: the
        scheduler sees both once they commit, and neither without the other. (`async_task` has no delay:
        a `schedule=` argument is handed to the task itself.)
        """
        from apps.notifications.tasks import _schedule_email_retry  # noqa: PLC0415  # Circular

        provider = getattr(settings, "EMAIL_PROVIDER", "smtp")
        retry_delay = getattr(settings, "EMAIL_RETRY", {}).get("RETRY_DELAY_SECONDS", 60)
        with transaction.atomic():
            email_log = cls._create_email_log(message, provider=provider, status="queued")
            validation_error = validate_email_log_subject(email_log, message.subject)
            if validation_error is not None:
                return EmailResult(success=False, email_log_id=str(email_log.pk), error=validation_error)
            email_log_id = str(email_log.id)
            EmailLog.objects.filter(pk=email_log_id).update(
                next_attempt_at=timezone.now() + timedelta(seconds=retry_delay)
            )
            if not _schedule_email_retry(email_log_id, 0):
                logger.warning(f"⚠️ [Email] Retry for {email_log_id} not scheduled; the queue sweep sends it")
        return EmailResult(success=True, email_log_id=email_log_id, provider=provider)

    @staticmethod
    def _create_email_log(message: OutgoingEmail, *, provider: str, status: str) -> EmailLog:
        """Store the whole message, with its attachments by reference, in one transaction.

        A row created `sending` (the synchronous path) holds its claim from creation. Attachments with no
        source are marked: such a message is never resent, because it could not be resent whole.
        """
        claim: dict[str, Any] = {}
        if status == "sending":
            from apps.notifications.delivery import CLAIM_LEASE  # noqa: PLC0415  # Circular

            claim = {"claim_token": uuid.uuid4(), "lease_until": timezone.now() + CLAIM_LEASE, "delivery_attempts": 1}
        meta: dict[str, Any] = {"track_opens": message.track_opens, "track_clicks": message.track_clicks}
        if any(part.ref is None for part in message.attachments):
            meta["attachments_unrecoverable"] = True
        envelope = {"to": message.to, "cc": message.cc, "bcc": message.bcc, "tags": message.tags}
        with transaction.atomic():
            email_log = EmailLog.objects.create(
                to_addr=message.to[0],
                from_addr=message.from_email,
                reply_to=message.reply_to or "",
                subject=message.subject,
                body_text=message.body_text,
                body_html=message.body_html or "",
                envelope=json.dumps(envelope),
                meta=meta,
                template_key=message.template_key,
                customer=message.customer,
                sent_by=message.sent_by,
                priority=message.priority,
                provider=provider,
                status=status,
                **claim,
            )
            EmailAttachment.objects.bulk_create(
                [
                    EmailAttachment(
                        email_log=email_log,
                        position=position,
                        source_type=part.ref.source_type,
                        source_id=part.ref.source_id,
                        filename=part.filename,
                        sha256=part.sha256,
                        size=len(part.content),
                        language=part.language,
                    )
                    for position, part in enumerate(message.attachments)
                    if part.ref is not None
                ]
            )
        return email_log

    # ===============================================================================
    # TEMPLATE-BASED EMAIL SENDING
    # ===============================================================================

    @classmethod
    def send_template_email(  # notification template parameters  # noqa: PLR0913  # Business logic parameters
        cls,
        template_key: str,
        recipient: str,
        context: dict[str, Any],
        locale: str = "en",
        customer: Customer | None = None,
        sent_by: User | None = None,
        priority: str = "normal",
        reply_to: str | None = None,
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
        attachments: list[AttachmentInput] | None = None,
        async_send: bool = True,
        require_async: bool = False,
        essential: bool = False,
        **kwargs: Any,
    ) -> EmailResult:
        """
        Send an email using a database template.

        Args:
            template_key: Template identifier (e.g., 'invoice_issued')
            recipient: Recipient email address
            context: Template context variables
            locale: Language code (en, ro)
            customer: Associated customer
            sent_by: User who triggered the send
            priority: Email priority
            reply_to: Reply-to address
            cc: CC recipients
            bcc: BCC recipients
            attachments: File attachments
            async_send: Send asynchronously
            require_async: Refuse synchronous delivery and every synchronous fallback.

        Returns:
            EmailResult with send status
        """
        # Security logging
        try:
            recipient_domain = recipient.rsplit("@", maxsplit=1)[-1] if "@" in recipient else ""
            validators.log_security_event(
                event_type="template_email_send",
                details={
                    "template_key": template_key,
                    "recipient_domain": recipient_domain,
                    "context_keys": list(context.keys()),
                    "locale": locale,
                },
                request_ip=kwargs.get("request_ip"),
            )
        except Exception as e:
            logger.debug(f"Failed to log email attempt: {e}")

        # Get template from cache or database
        template = cls._get_template(template_key, locale)
        if not template:
            logger.error(f"Email template not found: {template_key} ({locale})")
            return EmailResult(
                success=False,
                error=f"Template not found: {template_key} ({locale})",
            )

        # Check if template is active
        if not template.is_active:
            logger.warning(f"Email template is inactive: {template_key}")
            return EmailResult(
                success=False,
                error=f"Template is inactive: {template_key}",
            )

        # Before the unsubscribe token: a refused recipient leaves nothing behind that names the address (#934).
        if not EmailSuppressionService.deliverable([recipient], essential=essential):
            return EmailResult(success=False, error="All recipients are suppressed")

        try:
            # Sanitize and validate context
            safe_context = validate_template_context(context)

            # Add default context variables
            safe_context.update(
                {
                    "company_name": settings.COMPANY_NAME,
                    "company_email": settings.COMPANY_EMAIL,
                    "company_website": settings.COMPANY_WEBSITE,
                    "brand_name": get_brand_name(),
                    "support_email": get_support_email(),
                    "current_year": operator_today().year,
                    "unsubscribe_url": cls._generate_unsubscribe_url(recipient, template_key),
                }
            )

            # Render subject and body
            subject = render_template_safely(template.subject, safe_context, autoescape=False)
            body_html = render_template_safely(template.body_html, safe_context)
            body_text = template.body_text
            body_text = (
                render_template_safely(body_text, safe_context, autoescape=False)
                if body_text
                else html.unescape(strip_tags(body_html))
            )

            # Send the email
            return cls.send_email(
                to=recipient,
                subject=subject,
                body_text=body_text,
                body_html=body_html,
                reply_to=reply_to,
                cc=cc,
                bcc=bcc,
                attachments=attachments,
                customer=customer,
                sent_by=sent_by,
                template_key=template_key,
                priority=priority,
                async_send=async_send,
                require_async=require_async,
                essential=essential,
                tags={"template": template_key, "locale": locale, "category": template.category},
            )

        except DjangoValidationError as e:
            logger.error(f"Template validation error: {e}")
            return EmailResult(
                success=False,
                error=f"Template validation error: {e}",
            )
        except Exception as e:
            logger.exception(f"Template email sending failed: {e}")
            return EmailResult(
                success=False,
                error=str(e),
            )

    @classmethod
    def _get_template(cls, template_key: str, locale: str = "en") -> EmailTemplate | None:
        """Get email template from cache or database."""
        cache_key = f"{TEMPLATE_CACHE_PREFIX}{template_key}:{locale}"

        # Try cache first
        template = cache.get(cache_key)
        if template is not None:
            return template if template != "NOT_FOUND" else None

        # Query database
        try:
            template = EmailTemplate.objects.get(key=template_key, locale=locale)
            cache.set(cache_key, template, timeout=TEMPLATE_CACHE_TIMEOUT)
            return template
        except EmailTemplate.DoesNotExist:
            # Try fallback to English if different locale requested
            if locale != "en":
                try:
                    template = EmailTemplate.objects.get(key=template_key, locale="en")
                    cache.set(cache_key, template, timeout=TEMPLATE_CACHE_TIMEOUT)
                    return template
                except EmailTemplate.DoesNotExist:
                    pass

            # Cache the not-found result to avoid repeated queries
            cache.set(cache_key, "NOT_FOUND", timeout=300)
            return None

    @staticmethod
    def _generate_unsubscribe_url(email: str, template_key: str) -> str:
        """Generate unsubscribe URL using opaque DB token (GDPR Art. 5 data minimization)."""
        from django.urls import reverse  # noqa: PLC0415

        from apps.notifications.models import UnsubscribeToken  # noqa: PLC0415

        token = UnsubscribeToken.objects.create(email=email, template_key=template_key)
        url_path = reverse("notifications:unsubscribe", kwargs={"token_id": token.id})
        from apps.users.services import platform_public_origin  # noqa: PLC0415  # ADR-0007 cross-app import

        # The reverse proxy publishes /notifications/unsubscribe/ on the Platform host.
        return f"{platform_public_origin()}{url_path}"

    @staticmethod
    def get_safe_email_preview(template_content: str, context: dict[str, Any]) -> str:
        """Render a preview safely and truncate for UI display."""
        rendered = render_template_safely(template_content, context)
        preview_limit = 500
        if len(rendered) > preview_limit:
            return rendered[:preview_limit] + "...[preview truncated]"
        return rendered

    # ===============================================================================
    # INVOICE & BILLING EMAIL METHODS
    # ===============================================================================

    @classmethod
    def send_invoice_created(cls, invoice: Invoice) -> EmailResult:
        """Send invoice created notification."""
        customer = invoice.customer
        from apps.customers.services import get_customer_locale  # noqa: PLC0415  # ADR-0007 cross-app import

        # Customer has no locale of its own: it is the primary user's language, Romanian by default.
        locale = get_customer_locale(customer)

        context = {
            "customer_name": customer.get_display_name(),
            "invoice_number": invoice.number,
            # Dates shown to the customer must be the Romanian calendar day, matching the PDF
            # and the date filed with ANAF — not the UTC day (#286). The template presents this
            # as the issue date, so it must derive from issued_at — created_at is the draft
            # instant and can be an earlier day; it only stands in when never formally issued.
            "invoice_date": format_document_date(invoice.issued_at or invoice.created_at),
            "total_amount": str(invoice.total),
            "currency": invoice.currency_id,
            "due_date": format_document_date(invoice.due_at) if invoice.due_at else "N/A",
            "invoice_url": _portal_invoice_url(invoice),
        }

        from apps.customers.recipients import NOTICE_HELD_ERROR, notice_recipient  # noqa: PLC0415  # ADR-0007

        recipient = notice_recipient(customer.pk, template_key="invoice_issued", document=invoice)
        if recipient is None:
            return EmailResult(success=False, error=NOTICE_HELD_ERROR)
        return cls.send_template_email(
            template_key="invoice_issued",
            recipient=recipient,
            context=context,
            locale=locale,
            customer=customer,
            priority="high",
        )

    @classmethod
    def send_invoice_paid(cls, invoice: Invoice) -> EmailResult:
        """Send invoice paid notification."""
        customer = invoice.customer
        from apps.customers.services import get_customer_locale  # noqa: PLC0415  # ADR-0007 cross-app import

        # Customer has no locale of its own: it is the primary user's language, Romanian by default.
        locale = get_customer_locale(customer)

        context = {
            "customer_name": customer.get_display_name(),
            "invoice_number": invoice.number,
            "total_amount": str(invoice.total),
            "currency": invoice.currency_id,
            "paid_date": format_document_date(invoice.paid_at or timezone.now()),
            "invoice_url": _portal_invoice_url(invoice),
        }

        from apps.customers.recipients import NOTICE_HELD_ERROR, notice_recipient  # noqa: PLC0415  # ADR-0007

        recipient = notice_recipient(customer.pk, template_key="payment_received", document=invoice)
        if recipient is None:
            return EmailResult(success=False, error=NOTICE_HELD_ERROR)
        return cls.send_template_email(
            template_key="payment_received",
            recipient=recipient,
            context=context,
            locale=locale,
            customer=customer,
            priority="normal",
        )

    @classmethod
    def send_payment_reminder(cls, invoice: Invoice) -> EmailResult:
        """Send payment reminder for unpaid invoice."""
        customer = invoice.customer
        from apps.customers.services import get_customer_locale  # noqa: PLC0415  # ADR-0007 cross-app import

        # Customer has no locale of its own: it is the primary user's language, Romanian by default.
        locale = get_customer_locale(customer)

        days_until_due = 0
        if invoice.due_at:
            days_until_due = (invoice.due_at - timezone.now()).days

        context = {
            "customer_name": customer.get_display_name(),
            "invoice_number": invoice.number,
            "total_amount": str(invoice.total),
            "currency": invoice.currency_id,
            "due_date": format_document_date(invoice.due_at) if invoice.due_at else "N/A",
            "days_until_due": max(0, days_until_due),
            "payment_url": _portal_invoice_url(invoice),  # The Portal invoice page carries the payment options
        }

        template_key = "payment_reminder" if days_until_due >= 0 else "payment_overdue"

        from apps.customers.recipients import NOTICE_HELD_ERROR, notice_recipient  # noqa: PLC0415  # ADR-0007

        recipient = notice_recipient(customer.pk, template_key=template_key, document=invoice)
        if recipient is None:
            return EmailResult(success=False, error=NOTICE_HELD_ERROR)
        return cls.send_template_email(
            template_key=template_key,
            recipient=recipient,
            context=context,
            locale=locale,
            customer=customer,
            priority="high",
        )

    # ===============================================================================
    # BULK EMAIL SENDING
    # ===============================================================================

    @classmethod
    def send_campaign(
        cls,
        campaign: EmailCampaign,
        recipients: list[tuple[str, dict[str, Any]]],  # List of (email, context) tuples
    ) -> dict[str, Any]:
        """
        Send an email campaign to multiple recipients.

        Args:
            campaign: The EmailCampaign model instance
            recipients: List of (email, personalized_context) tuples

        Returns:
            Dict with sent_count, failed_count, and details
        """
        template = campaign.template
        sent_count = 0
        failed_count = 0
        errors: list[dict[str, str]] = []

        # Update campaign status
        campaign.status = "sending"
        campaign.started_at = timezone.now()
        campaign.total_recipients = len(recipients)
        campaign.save()

        for email, context in recipients:
            try:
                result = cls.send_template_email(
                    template_key=template.key,
                    recipient=email,
                    context=context,
                    locale=template.locale,
                    async_send=True,  # Always async for bulk
                )

                if result.success:
                    sent_count += 1
                else:
                    failed_count += 1
                    errors.append({"email": email, "error": result.error or "Unknown error"})

            except Exception as e:
                failed_count += 1
                errors.append({"email": email, "error": str(e)})

        # Update campaign completion
        campaign.emails_sent = sent_count
        campaign.emails_failed = failed_count
        campaign.status = "sent" if failed_count == 0 else ("failed" if sent_count == 0 else "sent")
        campaign.completed_at = timezone.now()
        campaign.save()

        return {
            "sent_count": sent_count,
            "failed_count": failed_count,
            "errors": errors[:10],  # Limit error details
        }

    # ===============================================================================
    # WEBHOOK & TRACKING METHODS
    # ===============================================================================

    @classmethod
    def handle_delivery_event(
        cls,
        event_type: str,
        message_id: str,
        recipient: str,
        timestamp: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """
        Handle email delivery webhook event; a failure is logged and returns False.

        Args:
            event_type: Event type (delivered, bounced, complained, opened, clicked)
            message_id: Provider message ID
            recipient: Recipient email
            timestamp: Event timestamp
            metadata: Additional event data

        Returns:
            True if event was processed successfully
        """
        try:
            return cls.process_delivery_event(event_type, message_id, recipient, timestamp, metadata)
        except Exception as e:
            logger.exception(f"Failed to handle delivery event: {e}")
            return False

    @classmethod
    def process_delivery_event(
        cls,
        event_type: str,
        message_id: str,
        recipient: str,
        timestamp: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Apply a delivery event, raising on failure so a caller's transaction can roll back.

        Returns False when the message is not known yet (the event waits as a pending event).
        """
        now = timezone.now()
        # Suppression is about the address, so it applies whether or not the message is known yet.
        if event_type == "bounced":
            EmailSuppressionService.suppress_email(recipient, "hard_bounce")
        elif event_type == "complained":
            EmailSuppressionService.suppress_email(recipient, "complaint")
        with transaction.atomic():
            # Matched by provider id ONLY: matching by address put one message's bounce on another.
            email_log = (
                EmailLog.objects.select_for_update().filter(provider_id=message_id).first() if message_id else None
            )
            if email_log is None:
                if message_id and event_type in DELIVERY_STATUS_EVENTS:
                    # The send may not have recorded its provider id yet: applied when it does.
                    PendingDeliveryEvent.objects.create(
                        provider_id=message_id, event_type=event_type, metadata=metadata or {}, recipient=recipient
                    )
                logger.warning(f"No email log yet for delivery event: {message_id}")
                return False
            fields = apply_delivery_event(email_log, event_type, metadata, now)
            if fields:
                email_log.save(update_fields=fields)
        if event_type == "soft_bounced" and email_log.status == "soft_bounced":
            suppress_after_soft_bounce(recipient, now)

        logger.info(f"Processed {event_type} event for {recipient[:3]}***")
        return True

    # ===============================================================================
    # AUDIT LOGGING INTEGRATION
    # ===============================================================================

    @classmethod
    def log_email_audit_event(
        cls,
        event_type: str,
        email_log: EmailLog | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Log email-related audit event."""
        try:
            from apps.audit.services import (  # Circular: cross-app  # noqa: PLC0415  # Deferred: avoids circular import
                AuditEventData,
                AuditService,
            )

            event_data = AuditEventData(
                event_type=f"email_{event_type}",
                content_object=email_log,
                description=f"Email {event_type}: {email_log.subject if email_log else 'N/A'}",
            )
            AuditService.log_event(event_data)

        except Exception as e:
            logger.debug(f"Failed to log email audit event: {e}")


# ===============================================================================
# NOTIFICATION SERVICE (ORCHESTRATOR)
# ===============================================================================


class NotificationService:
    """
    Central notification service for sending alerts and notifications.
    Coordinates between email, SMS, and other notification channels.
    """

    @staticmethod
    def send_admin_alert(
        subject: str,
        message: str,
        alert_type: str = "info",
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """
        Send urgent notification to admin.

        Args:
            subject: Email subject
            message: Email body
            alert_type: Type of alert ('info', 'warning', 'critical', 'dispute')
            metadata: Additional context data

        Returns:
            True if notification was sent successfully
        """
        try:
            admin_emails = getattr(settings, "ADMIN_ALERT_EMAILS", None)
            if not admin_emails:
                # Fall back to ADMINS setting
                admins = getattr(settings, "ADMINS", [])
                admin_emails = [email for name, email in admins] if admins else []

            if not admin_emails:
                logger.warning("⚠️ [Notification] No admin email configured for alerts")
                return False

            # Format subject with alert type prefix
            type_prefixes = {
                "info": "[INFO]",
                "warning": "[WARNING]",
                "critical": "[CRITICAL]",
                "dispute": "[DISPUTE]",
            }
            prefix = type_prefixes.get(alert_type, "[ALERT]")
            full_subject = f"{prefix} {subject}"

            # Build email body
            body = f"{message}\n\n"
            if metadata:
                body += "Additional Details:\n"
                for key, value in metadata.items():
                    body += f"- {key}: {value}\n"

            # Send to all admin emails
            success_count = 0
            for admin_email in admin_emails:
                if EmailService._send_email(admin_email, full_subject, body):
                    success_count += 1

            logger.info(
                f"🔔 [Notification] Admin alert sent to {success_count}/{len(admin_emails)} recipients: {subject}"
            )
            return success_count > 0

        except Exception as e:
            logger.error(f"🔥 [Notification] Failed to send admin alert: {e}")
            return False

    @staticmethod
    def send_customer_notification(
        customer_id: str,
        notification_type: str,
        context: dict[str, Any],
    ) -> bool:
        """
        Send notification to a customer.

        Args:
            customer_id: Customer UUID
            notification_type: Type of notification (maps to template key)
            context: Template context

        Returns:
            True if notification was sent successfully
        """
        from apps.customers.models import (  # noqa: PLC0415  # Deferred: avoids circular import
            Customer,  # Circular: cross-app  # Deferred: avoids circular import
        )
        from apps.customers.services import get_customer_locale  # noqa: PLC0415

        try:
            customer = Customer.objects.get(id=customer_id)
            recipient = customer.primary_email

            if not recipient:
                logger.warning(f"⚠️ [Notification] No email for customer {customer_id}")
                return False

            result = EmailService.send_template_email(
                notification_type,
                recipient,
                context,
                locale=get_customer_locale(customer),
                customer=customer,
            )
            return result.success

        except Customer.DoesNotExist:
            logger.warning(f"⚠️ [Notification] Customer not found: {customer_id}")
            return False
        except Exception as e:
            logger.error(f"🔥 [Notification] Failed to send customer notification: {e}")
            return False


# ===============================================================================
# EMAIL PREFERENCE SERVICE
# ===============================================================================


class EmailPreferenceService:
    """
    Manage customer email preferences and unsubscribe handling.
    GDPR-compliant preference management.
    """

    @staticmethod
    def get_preferences(customer: Customer) -> dict[str, bool]:
        """Get email preferences for a customer."""
        preference = EmailPreference.objects.filter(customer=customer).first() or EmailPreference(customer=customer)
        return {
            "marketing": getattr(customer, "marketing_consent", True),
            "transactional": True,  # Always receive transactional emails
            "billing": True,  # Always receive billing emails
            "security": True,  # Always receive security emails
            "newsletters": getattr(customer, "marketing_consent", False),
            "quota_warnings": preference.quota_warnings,
        }

    @staticmethod
    def update_preferences(customer: Customer, preferences: dict[str, bool]) -> None:
        """Update email preferences for a customer with atomic consent tracking.

        Source attribution is threaded into the post_save signal via
        ``_consent_source`` on the locked instance so a single compliance audit
        record (the signal-driven one in apps.customers.signals) carries the
        origin. Issue #182 — drops a duplicate service-layer audit call.
        """
        from apps.customers.models import Customer as CustomerModel  # noqa: PLC0415

        if "quota_warnings" in preferences and type(preferences["quota_warnings"]) is not bool:
            raise ValueError("The quota warning preference must be an explicit boolean")
        with transaction.atomic():
            locked = CustomerModel.objects.select_for_update(of=("self",)).get(id=customer.id)
            if "quota_warnings" in preferences:
                preference, _created = EmailPreference.objects.select_for_update().get_or_create(customer=locked)
                preference.quota_warnings = preferences["quota_warnings"]
                preference.save(update_fields=["quota_warnings", "updated_at"])

            # "marketing" is the canonical key; "newsletters" is accepted as an alias.
            # If both are present, "marketing" wins so an explicit opt-out cannot be
            # silently reversed by a concurrently-sent "newsletters": True.
            if "marketing" in preferences:
                locked.marketing_consent = preferences["marketing"]
            elif "newsletters" in preferences:
                locked.marketing_consent = preferences["newsletters"]

            # The signal compares against the pre-save DB value, so we don't
            # need to gate the attribution here — if no consent change occurs,
            # the signal won't emit an audit event regardless.
            locked._consent_source = "preference_center"  # type: ignore[attr-defined]  # transient signal-instance attr; read via getattr in customers.signals
            locked.save(update_fields=["marketing_consent"])

    @staticmethod
    def can_send_category(customer: Customer, category: str) -> bool:
        """Check if we can send emails of a specific category to a customer."""
        if category == "quota_warnings":
            preference = EmailPreference.objects.filter(customer=customer).first() or EmailPreference(customer=customer)
            return preference.can_receive("quota_warnings")
        # Transactional emails always allowed
        if category in ["billing", "provisioning", "security", "system", "compliance"]:
            return True

        # Marketing requires consent
        if category == "marketing":
            return getattr(customer, "marketing_consent", False)

        # Default to allowing
        return True

    @staticmethod
    def process_unsubscribe(token_id: str, category: str | None = None) -> bool:
        """
        Process an unsubscribe request using opaque DB token.

        Token consumption and customer consent withdrawal are wrapped in a
        single atomic block to prevent partial state (token consumed but
        consent not withdrawn, or vice-versa).

        Args:
            token_id: UUID of the UnsubscribeToken
            category: Optional specific category to unsubscribe from

        Returns:
            True if unsubscribe was successful
        """
        from apps.customers.models import (  # noqa: PLC0415  # Deferred: avoids circular import
            Customer,  # Circular: cross-app  # Deferred: avoids circular import
        )
        from apps.notifications.models import UnsubscribeToken  # noqa: PLC0415

        try:
            with transaction.atomic():
                try:
                    token_obj = UnsubscribeToken.objects.select_for_update(of=("self",)).get(id=token_id)
                except (UnsubscribeToken.DoesNotExist, ValueError, DjangoValidationError):
                    # DoesNotExist: unknown token. ValueError / ValidationError:
                    # malformed UUID (Django's UUIDField.to_python raises ValidationError,
                    # not ValueError, for non-UUID strings on the legacy ?token=... path).
                    # Transient DB errors (OperationalError, lock timeouts) propagate
                    # to the outer handler instead of being silently reported as invalid.
                    logger.warning("⚠️ [Unsubscribe] Invalid or unknown token")
                    return False

                if not token_obj.consume():
                    logger.warning("⚠️ [Unsubscribe] Token already used or expired")
                    return False

                email = token_obj.email

                # Warning links change their explicit optional category. They
                # never withdraw unrelated marketing or global delivery choices.
                if category == "quota_warnings" or (
                    category is None and token_obj.template_key == "hosting_usage_warning"
                ):
                    from apps.notifications.models import EmailPreference  # noqa: PLC0415

                    customers = list(
                        Customer.objects.select_for_update(of=("self",))
                        .filter(
                            primary_email__iexact=email,
                            anonymized_at__isnull=True,
                            deleted_at__isnull=True,
                        )
                        .order_by("pk")
                    )
                    for warning_customer in customers:
                        preference, _created = EmailPreference.objects.select_for_update(of=("self",)).get_or_create(
                            customer=warning_customer
                        )
                        preference.quota_warnings = False
                        preference.save(update_fields=["quota_warnings", "updated_at"])
                    return True

                try:
                    customer = Customer.objects.select_for_update(of=("self",)).get(primary_email=email)
                except Customer.DoesNotExist:
                    EmailSuppressionService.suppress_email(email, "unsubscribe")
                    return True

                if category == "marketing" or category is None:
                    customer.marketing_consent = False
                # Source + category are threaded into the post_save signal so
                # the single compliance audit record records origin (issue #182).
                customer._consent_source = "unsubscribe_link"  # type: ignore[attr-defined]  # transient signal-instance attr; read via getattr in customers.signals
                customer._consent_category = category or "all_marketing"  # type: ignore[attr-defined]  # transient signal-instance attr; read via getattr in customers.signals
                customer.save(update_fields=["marketing_consent"])

                logger.info(f"✅ [Unsubscribe] Processed for {email[:3]}***")
                return True

        except Exception:
            # Never the token: it is the bearer secret of the unsubscribe link, still unused after this rollback.
            logger.exception("🔥 [Unsubscribe] Failed to process an unsubscribe token")
            return False
