"""Durable delivery attempts and provider failure classification."""

from __future__ import annotations

import json
import logging
import smtplib
from collections.abc import Iterable
from datetime import datetime, timedelta
from http import HTTPStatus
from typing import Any
from uuid import UUID, uuid4

from anymail.exceptions import (
    AnymailAPIError,
    AnymailConfigurationError,
    AnymailInvalidAddress,
    AnymailRecipientsRefused,
    AnymailSerializationError,
    AnymailUnsupportedFeature,
)
from django.core.mail import BadHeaderError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.common.encryption import DecryptionError
from apps.common.model_secrets import decrypt_model_secret
from apps.common.transactions import best_effort_atomic
from apps.notifications.legacy import LegacyEmailRecoveryRequiredError
from apps.notifications.models import EmailAttachment, EmailLog, EmailSuppression, recipient_digest_term
from apps.notifications.services import validate_email_log_subject
from apps.settings.services import SettingsService, get_default_from_email

logger = logging.getLogger(__name__)

DEFAULT_MAX_RETRIES = 3
# How long a claim holds. The provider send is bounded well below it (EMAIL_TIMEOUT), and the worker
# renews it immediately before the provider call, so a live sender is never reclaimed.
CLAIM_LEASE = timedelta(minutes=10)
# A row left `sending` before claims had leases (or by a crash before its lease was written) counts as
# abandoned only this long after it was created.
UNLEASED_SENDING_GRACE = timedelta(minutes=15)
SMTP_PERMANENT_FAILURE = 500
RETRYABLE_CLIENT_STATUSES = {
    HTTPStatus.REQUEST_TIMEOUT,
    HTTPStatus.CONFLICT,
    HTTPStatus.TOO_EARLY,
    HTTPStatus.TOO_MANY_REQUESTS,
}
AWS_TRANSIENT_ERROR_CODES = {
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestTimeout",
    "RequestTimeoutException",
    "ServiceUnavailable",
    "ServiceUnavailableException",
    "InternalFailure",
    "InternalError",
}


class InvalidRetryMetadataError(ValueError):
    """A corrupt row cannot safely decide its remaining attempt budget."""


def retry_index(row: EmailLog) -> int:
    response = row.provider_response or {}
    if not isinstance(response, dict):
        raise InvalidRetryMetadataError("Invalid email retry metadata")
    index: object = response.get("retry_count", 0)
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise InvalidRetryMetadataError("Invalid email retry counter")
    return max(index, row.delivery_attempts)


def max_retries() -> int:
    """The one retry budget: a message may be attempted `max_retries() + 1` times in all."""
    return max(0, SettingsService.get_integer_setting("notifications.email_max_retries", DEFAULT_MAX_RETRIES))


def retry_delay(attempts: int) -> timedelta:
    """The backoff before the next attempt, from settings.EMAIL_RETRY (the one place it is computed)."""
    from django.conf import settings  # noqa: PLC0415  # Read at call time; tests override it

    config = getattr(settings, "EMAIL_RETRY", {})
    base = config.get("RETRY_DELAY_SECONDS", 60)
    return timedelta(seconds=base * (2**attempts) if config.get("EXPONENTIAL_BACKOFF", True) else base)


def budget_spent(row: EmailLog) -> bool:
    return retry_index(row) >= max_retries() + 1


def _release(row: EmailLog) -> list[str]:
    row.claim_token = None
    row.lease_until = None
    return ["claim_token", "lease_until"]


def mark_permanent(row: EmailLog, reason: str) -> None:
    """A terminal failure. The caller holds the row lock (a status save keeps the audit signal)."""
    response = row.provider_response if isinstance(row.provider_response, dict) else {}
    row.status = "failed"
    row.provider_response = {**response, "final_error": reason, "permanent_failure": True}
    row.next_attempt_at = None
    row.save(update_fields=["status", "provider_response", "next_attempt_at", *_release(row)])


# Errors the operator must fix (credentials, configuration, the provider account) block sending instead of
# failing the message: it waits queued with this backoff, its attempt given back, until the fix lands. A
# message older than the block limit is given up, so a block never keeps one forever.
OPERATOR_BACKOFF = timedelta(minutes=30)
OPERATOR_BLOCK_LIMIT = timedelta(days=3)
OPERATOR_ALERT_WINDOW = timedelta(hours=6)
OPERATOR_ALERT_ACTION = "email_provider_blocked"
SMTP_OPERATOR_CODES = frozenset({530, 534, 535})  # Authentication required, mechanism refused, credentials refused
AWS_OPERATOR_ERROR_CODES = frozenset(
    {
        "MailFromDomainNotVerifiedException",
        "ConfigurationSetDoesNotExistException",
        "AccountSuspendedException",
        "SendingPausedException",
    }
)
API_OPERATOR_STATUSES = frozenset({HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN, HTTPStatus.NOT_FOUND})
# botocore's own errors when AWS credentials or the region are missing: raised before any request, so they
# carry no response or status. Matched by name, so this module does not import botocore.
AWS_SETUP_ERRORS = frozenset(
    {"NoCredentialsError", "PartialCredentialsError", "CredentialRetrievalError", "NoRegionError"}
)


def _aws_error_code(error: Exception) -> str | None:
    response = getattr(error, "response", None)
    if not isinstance(response, dict):
        response = getattr(error.__cause__, "response", None)
    details = response.get("Error") if isinstance(response, dict) else None
    code = details.get("Code") if isinstance(details, dict) else None
    return code if isinstance(code, str) else None


def operator_provider_error(error: Exception) -> str | None:
    """A key naming the provider error when the operator must fix the provider, else None.

    The key groups alerts: one per key per window. It names the error class, never a recipient.
    """
    code = _aws_error_code(error)
    if code in AWS_TRANSIENT_ERROR_CODES:
        return None  # Throttling and the like: retried as usual
    return _local_operator_error(error) or _provider_operator_error(error, code)


def _local_operator_error(error: Exception) -> str | None:
    """Refused before or at the provider's door: configuration, AWS credentials, SMTP authentication."""
    if isinstance(error, AnymailConfigurationError):
        return "configuration"
    for candidate in (error, error.__cause__):  # Anymail wraps botocore's error in an AnymailAPIError
        if candidate is not None and any(
            cls.__module__.startswith("botocore") and cls.__name__ in AWS_SETUP_ERRORS
            for cls in type(candidate).__mro__
        ):
            return "ses-credentials"
    if isinstance(error, smtplib.SMTPResponseException) and error.smtp_code in SMTP_OPERATOR_CODES:
        return f"smtp-{error.smtp_code}"
    return None


def _provider_operator_error(error: Exception, code: str | None) -> str | None:
    """Refused by the provider's API for the account or its configuration."""
    if code in AWS_OPERATOR_ERROR_CODES:
        return f"ses-{code}"
    status = _http_status(error)
    if isinstance(error, AnymailAPIError) and status in API_OPERATOR_STATUSES:
        return f"ses-{code}" if code else f"api-{status}"
    return None


def _http_status(error: Exception) -> object:
    """The provider's HTTP status: on the error, or (Anymail's SES backend) only in the boto response."""
    status: object = getattr(error, "status_code", None)
    if status is None:
        response = getattr(error, "response", None)
        if not isinstance(response, dict):
            response = getattr(error.__cause__, "response", None)
        metadata = response.get("ResponseMetadata") if isinstance(response, dict) else None
        if isinstance(metadata, dict):
            status = metadata.get("HTTPStatusCode")
    return status


def _block(row: EmailLog, key: str) -> bool:
    """The provider refuses for a reason the operator must fix. The caller holds the row lock; True: retry.

    The message waits queued with a long backoff and its attempt given back, so an outage longer than the
    retry budget still delivers once fixed. One staff alert per provider error per window.
    """
    now = timezone.now()
    if row.sent_at < now - OPERATOR_BLOCK_LIMIT:
        mark_exhausted(row)
        return False
    response = row.provider_response if isinstance(row.provider_response, dict) else {}
    row.status = "queued"
    row.delivery_attempts = max(row.delivery_attempts - 1, 0)
    row.operator_blocked_at = now
    row.next_attempt_at = now + OPERATOR_BACKOFF
    row.provider_response = {**response, "operator_error": key, "final_error": f"Provider blocked: {key}"}
    row.save(
        update_fields=[
            "status",
            "delivery_attempts",
            "operator_blocked_at",
            "next_attempt_at",
            "provider_response",
            *_release(row),
        ]
    )
    alert_operator(key)
    return True


def block_for_operator(email_log_id: str, token: UUID | None, key: str) -> bool:
    """Block this claim's message for a reason the operator must fix; True: a retry is due later."""
    with transaction.atomic():
        row = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if row is None or token is None or row.status != "sending" or row.claim_token != token:
            return False
        return _block(row, key)


def alert_operator(key: str) -> None:
    """Flag staff through the audit trail, once per provider error per window.

    The window is read from the audit trail itself, so every worker sees the same one. The write has its
    own savepoint: a failed alert never undoes the block just recorded.
    """
    from apps.audit.models import AuditEvent  # noqa: PLC0415  # Deferred: app registry
    from apps.audit.services import AuditContext, AuditEventData, AuditService  # noqa: PLC0415  # Circular

    since = timezone.now() - OPERATOR_ALERT_WINDOW
    if AuditEvent.objects.filter(action=OPERATOR_ALERT_ACTION, metadata__error_key=key, timestamp__gte=since).exists():
        return
    description = (
        f"Email sending is blocked ({key}): the provider's credentials, configuration or account, or this "
        "server's encryption keys, need fixing. Messages wait queued and are sent once it works."
    )
    logger.error(f"🔥 [Email] {description}")
    with best_effort_atomic(logger=logger, scope="Email", message="Provider alert failed"):
        AuditService.log_event(
            AuditEventData(event_type=OPERATOR_ALERT_ACTION, description=description),
            AuditContext(
                actor_type="system",
                metadata={"source_app": "notifications", "operational_event": True, "error_key": key},
            ),
        )


def mark_exhausted(row: EmailLog) -> None:
    """The retry budget is spent. The caller holds the row lock."""
    response = row.provider_response if isinstance(row.provider_response, dict) else {}
    row.status = "failed"
    row.provider_response = {**response, "final_error": "Email retry budget exhausted", "retry_exhausted": True}
    row.next_attempt_at = None
    row.save(update_fields=["status", "provider_response", "next_attempt_at", *_release(row)])


def claimable(row: EmailLog, now: datetime) -> bool:
    """Whether a worker may claim the row now: a due `queued` row, or a `sending` row nobody holds."""
    if row.status == "queued":
        return row.next_attempt_at is None or row.next_attempt_at <= now
    if row.status == "sending":
        if row.lease_until is not None:
            return row.lease_until < now
        return row.sent_at < now - UNLEASED_SENDING_GRACE
    return False  # sent, delivered, bounced, complained, failed: never sent again by a claim


def claim_delivery(
    email_log_id: str,
    subject: str | None = None,
    sender: str | None = None,
    supplied_retry: int = 0,
) -> tuple[EmailLog | None, dict[str, Any] | None]:
    """Claim the row for one send, or refuse. A claim writes a fresh `claim_token` and a lease.

    Every later write about this send (renewal, success, failure) must present that token: a worker
    whose lease expired and whose row another worker reclaimed writes nothing.
    """
    maximum = max_retries()
    with transaction.atomic():
        row = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if row is None:
            return None, {"success": False, "error": "EmailLog not found", "retry_scheduled": False}
        now = timezone.now()
        erased = (isinstance(row.meta, dict) and row.meta.get("erased")) or (
            isinstance(row.provider_response, dict) and row.provider_response.get("erased")
        )
        if not claimable(row, now) or erased:
            return row, {"success": False, "error": f"Not claimable: {row.status}", "retry_scheduled": False}
        try:
            if isinstance(supplied_retry, bool) or not isinstance(supplied_retry, int) or supplied_retry < 0:
                raise InvalidRetryMetadataError("Invalid email task retry counter")
            index = max(retry_index(row), supplied_retry)
        except InvalidRetryMetadataError as error:
            mark_permanent(row, str(error))
            return row, {"success": False, "error": str(error), "retry_scheduled": False}
        if (subject_error := validate_email_log_subject(row, row.subject if subject is None else subject)) is not None:
            return row, {"success": False, "error": subject_error, "retry_scheduled": False}
        if not row.envelope:
            raise LegacyEmailRecoveryRequiredError
        if index >= maximum + 1:
            mark_exhausted(row)
            return row, {
                "success": False,
                "error": "Email retry budget exhausted",
                "retry_scheduled": False,
                "max_retries_exceeded": True,
            }
        row.from_addr = sender if sender is not None else row.from_addr or get_default_from_email()
        row.status = "sending"
        row.delivery_attempts = index + 1
        row.claim_token = uuid4()
        row.lease_until = now + CLAIM_LEASE
        row.next_attempt_at = None
        row.save(
            update_fields=["status", "from_addr", "delivery_attempts", "claim_token", "lease_until", "next_attempt_at"]
        )
        return row, None


def renew_claim(email_log_id: str, token: UUID | None) -> bool:
    """Immediately before the provider call: the claim is still ours, renewed. False: send nothing."""
    with transaction.atomic():
        row = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if row is None or token is None or row.status != "sending" or row.claim_token != token:
            return False
        row.lease_until = timezone.now() + CLAIM_LEASE
        row.save(update_fields=["lease_until"])
        return True


def record_success(email_log_id: str, token: UUID | None, *, provider_id: str, response: dict[str, Any]) -> bool:
    """The send this claim made was accepted. Nothing is written for a claim that is no longer ours.

    Delivery callbacks that arrived before the provider id was known are applied here, under the same lock.
    """
    from apps.notifications.services import apply_pending_delivery_events  # noqa: PLC0415  # Circular

    with transaction.atomic():
        row = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if row is None or token is None or row.status != "sending" or row.claim_token != token:
            return False
        row.status = "sent"
        row.sent_at = timezone.now()
        row.operator_blocked_at = None  # The provider works again
        fields = ["status", "sent_at", "operator_blocked_at", *_release(row)]
        if provider_id:
            row.provider_id = provider_id
            fields.append("provider_id")
        if response:
            current = row.provider_response if isinstance(row.provider_response, dict) else {}
            row.provider_response = {**current, **response}
            fields.append("provider_response")
        row.save(update_fields=fields)
        if provider_id:
            apply_pending_delivery_events(row)
        return True


def permanent_provider_error(error: Exception) -> bool:
    if isinstance(
        error,
        (
            BadHeaderError,
            AnymailInvalidAddress,
            AnymailRecipientsRefused,
            AnymailSerializationError,
            AnymailUnsupportedFeature,
            AnymailConfigurationError,
            InvalidRetryMetadataError,
        ),
    ):
        return True
    if isinstance(error, smtplib.SMTPResponseException):
        return error.smtp_code >= SMTP_PERMANENT_FAILURE
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return bool(error.recipients) and all(
            code >= SMTP_PERMANENT_FAILURE for code, _message in error.recipients.values()
        )
    response = getattr(error, "response", None)
    if not isinstance(response, dict):
        response = getattr(error.__cause__, "response", None)
    code = _aws_error_code(error)
    # SES can throttle with HTTP 400, so provider semantics take precedence.
    if code in AWS_TRANSIENT_ERROR_CODES:
        return False
    if code in {
        "MessageRejected",
        "MailFromDomainNotVerifiedException",
        "ConfigurationSetDoesNotExistException",
        "AccountSuspendedException",
        "SendingPausedException",
    }:
        return True
    status: object = getattr(error, "status_code", None)
    metadata = response.get("ResponseMetadata") if isinstance(response, dict) else None
    if status is None and isinstance(metadata, dict):
        status = metadata.get("HTTPStatusCode")
    return (
        isinstance(error, AnymailAPIError)
        and isinstance(status, int)
        and HTTPStatus.BAD_REQUEST <= status < HTTPStatus.INTERNAL_SERVER_ERROR
        and status not in RETRYABLE_CLIENT_STATUSES
    )


# What a stored message that named an erased person keeps (#751 follow-up): the row stays, as notices
# reference it, with no recipient, subject, body or attachment name left.
ERASED_EMAIL_ADDRESS = "erased@erased.invalid"
ERASED_EMAIL_SUBJECT = "[erased]"
ERASED_ATTACHMENT_NAME = "erased"
ERASED_REFUSAL = "Recipient erased"
CLAIM_LOST = "Claim lost before sending"
_UNDELIVERED = ("queued", "sending", "failed")


def emails_naming(addresses: Iterable[str], *, undelivered_only: bool = False) -> list[Any]:
    """The stored messages naming any of these addresses in To, CC or BCC, by pk in order.

    Found by the keyed digests of their recipients (normalised, so a display name or case does not hide
    one), or by the To address of a row written before the digests existed.
    """
    names = Q()
    for address in addresses:
        if address:
            names |= Q(recipient_hashes__contains=recipient_digest_term(address)) | Q(to_addr__iexact=address)
    if not names:
        return []
    rows = EmailLog.objects.filter(names)
    if undelivered_only:
        rows = rows.filter(status__in=_UNDELIVERED)
    return sorted(rows.values_list("pk", flat=True))


def scrub_erased_emails(ids: Iterable[Any]) -> tuple[int, int]:
    """Remove an erased person from these stored messages, in place. Returns (scrubbed, cancelled).

    Recipients, subject, bodies, the provider's response and attachment names go; rows are never deleted.
    A message not yet delivered is cancelled: it fails permanently and its claim is cleared, so a worker
    that claimed it earlier records nothing. The provider id stays as a tombstone, so a late callback finds
    the erased row and writes nothing.
    """
    ids = sorted(ids)
    if not ids:
        return 0, 0
    with transaction.atomic():
        # Locked in pk order, as a worker locks one row at a time: its claim and record writes then wait.
        locked = list(
            EmailLog.objects.select_for_update().filter(pk__in=ids).order_by("pk").values_list("pk", "status")
        )
        undelivered = [pk for pk, status in locked if status in _UNDELIVERED]
        EmailLog.objects.filter(pk__in=undelivered).update(
            status="failed",
            claim_token=None,
            lease_until=None,
            next_attempt_at=None,
            provider_response={"erased": True, "permanent_failure": True, "error": "Recipient erased (GDPR)"},
        )
        EmailLog.objects.filter(pk__in=ids).exclude(pk__in=undelivered).update(provider_response={"erased": True})
        EmailLog.objects.filter(pk__in=ids).update(
            to_addr=ERASED_EMAIL_ADDRESS,
            reply_to="",
            subject=ERASED_EMAIL_SUBJECT,
            body_text="",
            body_html="",
            envelope=None,
            recipient_hashes=None,
            meta={"erased": True},
        )
        EmailAttachment.objects.filter(email_log_id__in=ids).update(filename=ERASED_ATTACHMENT_NAME)
    return len(ids), len(undelivered)


def _stored_recipients(row: EmailLog) -> list[str]:
    """Every recipient the row stores, read leniently: one invalid entry does not hide the others.

    The delivery check refuses a whole envelope for one bad entry; this read is for finding an erased
    person, so it keeps every string it can read. An envelope no key opens leaves the To address.
    """
    found = [row.to_addr]
    try:
        data = json.loads(decrypt_model_secret(row, "envelope", row.envelope or ""))
    except (DecryptionError, ValueError, TypeError):
        return found
    if isinstance(data, dict):
        for key in ("to", "cc", "bcc"):
            entries = data.get(key)
            if isinstance(entries, list):
                found.extend(entry for entry in entries if isinstance(entry, str))
    return found


def refuse_erased_dispatch(email_log_id: str, token: UUID | None) -> str | None:
    """Why a claimed message must not be sent, or None to send it (#934).

    A row that is gone, or no longer in this caller's claim, is refused before any recipient is read: the
    erasure sweep cancels and scrubs a claimed row, and a row scrubbed between the claim renewal and the
    provider call no longer names anyone to check. Its reason says which: a row the erasure scrubbed is
    "Recipient erased", any other "Claim lost before sending". Otherwise the stored To, CC and BCC are
    checked with a plain read; a hit locks the row in a short transaction and scrubs it while the claim is
    still this caller's.
    """
    row = EmailLog.objects.filter(pk=email_log_id).first()
    if row is None or token is None or row.status != "sending" or row.claim_token != token:
        erased = row is not None and isinstance(row.provider_response, dict) and row.provider_response.get("erased")
        logger.info(f"🔒 [Email] {email_log_id} not sent: it is no longer this sender's to send")
        return ERASED_REFUSAL if erased else CLAIM_LOST
    if not EmailSuppression.erased_among(_stored_recipients(row)):
        return None
    with transaction.atomic():
        locked = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if locked is not None and token is not None and locked.status == "sending" and locked.claim_token == token:
            scrub_erased_emails([locked.pk])
    logger.info(f"🔒 [Email] {email_log_id} not sent: a recipient is erased")
    return ERASED_REFUSAL


def record_sync_failure(email_log_id: str, error: Exception, token: UUID | None) -> None:
    """A synchronous send failed. It is not retried here: a retryable failure is left `failed`
    (the failed-email sweep may retry it asynchronously); a permanent one is marked permanent."""
    with transaction.atomic():
        row = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if row is None or token is None or row.status != "sending" or row.claim_token != token:
            return
        blocked = operator_provider_error(error)
        if blocked is not None:
            _block(row, blocked)  # The queue sweep sends it once its backoff is over
            return
        if permanent_provider_error(error):
            mark_permanent(row, str(error))
            return
        response = row.provider_response if isinstance(row.provider_response, dict) else {}
        row.status = "failed"
        row.provider_response = {**response, "error": str(error), "final_error": str(error)}
        row.save(update_fields=["status", "provider_response", *_release(row)])


def record_failure(email_log_id: str, error: Exception, token: UUID | None) -> tuple[EmailLog | None, bool]:
    """The send this claim made failed. (row, retry): nothing is written for a claim no longer ours."""
    maximum = max_retries()
    with transaction.atomic():
        row = EmailLog.objects.select_for_update().filter(pk=email_log_id).first()
        if row is None:
            return None, False
        if token is None or row.status != "sending" or row.claim_token != token:
            return row, False
        blocked = operator_provider_error(error)
        if blocked is not None:
            return row, _block(row, blocked)
        if permanent_provider_error(error):
            mark_permanent(row, str(error))
            return row, False
        response = row.provider_response if isinstance(row.provider_response, dict) else {}
        retry = row.delivery_attempts <= maximum
        row.status = "queued" if retry else "failed"
        # The due time is set in the same write, so no sweep sees a retryable row without one.
        row.next_attempt_at = timezone.now() + retry_delay(row.delivery_attempts) if retry else None
        row.provider_response = {
            **response,
            "retry_count": row.delivery_attempts,
            "final_error": str(error),
            "retry_exhausted": not retry,
        }
        row.save(update_fields=["status", "provider_response", "next_attempt_at", *_release(row)])
        return row, retry
