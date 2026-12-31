"""Telling a customer their site moved to another server, with the key its SFTP listener now serves (#787, plan D-4).

`record_move` runs inside the move's transaction, called by `sftp_account_changed` with the move's cause. It reads
the account's server again there and writes a notice only when it really changed: a staged change never produces one.

One predicate decides when the email is queued, and again at every provider dispatch of that email
(`server_key_dispatch_allowed`, called by the email pipeline right before it hands the message to the provider):

1. always: the notice is the account's latest, its target is the account's current server, and it is under 30 days
   old; the account is active and the customer has an address (otherwise it waits);
2. then, read at that moment: a target that takes customer SFTP needs its key enrolled now (none yet: the notice is
   deferred), and the email gives the target's host, port 2222 and that key's fingerprint, with the one-time "server
   key changed" warning; a target without customer SFTP gets the message that file access isn't available there,
   with no key and no deferral.

The email pipeline owns delivery and its retries. A notice binds the one email that may deliver it, with the branch
and the key it carries. The dispatch gate refuses (for good) an email whose notice was superseded, expired, or whose
branch or key no longer holds; a notice refused only because it must wait, or must say something else now, is
queued again later with a new email. The 5-minute SFTP task tries every waiting notice in turn, least recently
tried first, and records which queued ones a provider accepted.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID

from django.db import transaction
from django.utils import timezone

from .server_key_notice_models import NoticeBranch, NoticeStatus, ServerKeyNotice
from .sftp_push import node_takes_sftp

if TYPE_CHECKING:
    from collections.abc import Callable

    from .virtualmin_models import VirtualminAccount

logger = logging.getLogger(__name__)

NOTICE_LIFETIME = timedelta(days=30)
NOTICES_PER_PASS = 100
SFTP_TEMPLATE = "site_moved_server_key"
NO_FILE_ACCESS_TEMPLATE = "site_moved_no_file_access"
TEMPLATES = frozenset({SFTP_TEMPLATE, NO_FILE_ACCESS_TEMPLATE})
_WAITING = (NoticeStatus.PENDING, NoticeStatus.DEFERRED)
# A provider took it: later delivery events (a soft or hard bounce) do not undo the acceptance.
_ACCEPTED_EMAIL_STATES = frozenset(
    {"sent", "delivered", "opened", "clicked", "bounced", "soft_bounced", "complained", "unsubscribed"}
)


def _deliver_after_commit(notice_id: UUID) -> Callable[[], None]:
    # A named function: Django logs a robust callback's failure by its __qualname__, which a partial lacks.
    def deliver_server_key_notice() -> None:
        try:
            deliver(notice_id)
        except Exception:  # the move committed; the 5-minute pass tries the notice again
            logger.exception("🔥 [SFTP] Could not queue move notice %s; the next pass tries again", notice_id)

    return deliver_server_key_notice


def record_move(account: VirtualminAccount, previous_server_id: object, cause: tuple[str, object]) -> None:
    """Write the move's notice, in the move's transaction, if the account's server changed; queue it on commit."""
    from .sftp_customer import server_key_fingerprint  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminAccount as Account  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    current = Account.objects.filter(pk=account.pk).values_list("server_id", flat=True).first()
    if current is None or previous_server_id is None or str(current) == str(previous_server_id):
        return
    target = VirtualminServer.objects.get(pk=current)
    fingerprint = server_key_fingerprint(target) if node_takes_sftp(target) else ""
    kind, identifier = cause
    notice, created = ServerKeyNotice.objects.get_or_create(
        account_id=account.pk,
        cause_kind=str(kind),
        cause_id=str(identifier),
        defaults={
            "from_server_id": previous_server_id,
            "to_server_id": current,
            "fingerprint": fingerprint,
            "status": NoticeStatus.DEFERRED if node_takes_sftp(target) and not fingerprint else NoticeStatus.PENDING,
        },
    )
    if created:
        transaction.on_commit(_deliver_after_commit(notice.pk), robust=True)


@dataclass(frozen=True)
class _Decision:
    status: str  # the NoticeStatus to record; QUEUED means send
    branch: str = ""
    fingerprint: str = ""


def _decide(notice: ServerKeyNotice, account: VirtualminAccount, now: datetime) -> _Decision | None:  # noqa: PLR0911 -- one per outcome
    """The predicate, read now. None: leave the notice waiting (an inactive account, or no address yet)."""
    from .service_models import Service  # noqa: PLC0415 -- app cycle
    from .sftp_customer import server_key_fingerprint  # noqa: PLC0415 -- app cycle
    from .virtualmin_models import VirtualminServer  # noqa: PLC0415 -- app cycle

    latest = (
        ServerKeyNotice.objects.filter(account_id=notice.account_id)
        .order_by("-created_at", "-pk")
        .values_list("pk", flat=True)
        .first()
    )
    if latest != notice.pk or notice.to_server_id is None or account.server_id != notice.to_server_id:
        return _Decision(NoticeStatus.SUPERSEDED)
    if notice.created_at <= now - NOTICE_LIFETIME:
        return _Decision(NoticeStatus.EXPIRED)
    from apps.customers.models import Customer  # noqa: PLC0415  # Cross-app (ADR-0007)

    owner = Service.objects.filter(pk=account.service_id).values("customer_id")
    customer = Customer.all_objects.filter(pk__in=owner).values("primary_email", "deleted_at", "anonymized_at").first()
    if customer is None or customer["anonymized_at"] is not None:
        return _Decision(NoticeStatus.EXPIRED)  # erased: never mailed
    if account.status != "active" or customer["deleted_at"] is not None or not customer["primary_email"]:
        return None  # waits, creating no email, until the account, the customer or its address is back
    target = VirtualminServer.objects.get(pk=notice.to_server_id)
    if not node_takes_sftp(target):
        return _Decision(NoticeStatus.QUEUED, NoticeBranch.NO_FILE_ACCESS)
    enrolled = server_key_fingerprint(target)
    if not enrolled:
        return _Decision(NoticeStatus.DEFERRED)
    if notice.fingerprint and notice.fingerprint != enrolled:
        return _Decision(NoticeStatus.SUPERSEDED)  # the key was replaced: this notice would tell the wrong key
    return _Decision(NoticeStatus.QUEUED, NoticeBranch.SFTP, enrolled)


def _queue_email(account: VirtualminAccount, decision: _Decision) -> Any:
    """Store the notice's email for the pipeline to send; raises, rolling the queueing back, if it can't be stored."""
    from apps.customers.services import get_customer_locale  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.models import EmailLog  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.services import EmailService  # noqa: PLC0415  # Cross-app (ADR-0007)

    from .sftp_customer import PORT  # noqa: PLC0415 -- app cycle

    customer = account.service.customer
    sftp = decision.branch == NoticeBranch.SFTP
    context = {"customer_name": customer.get_display_name(), "domain": account.domain}
    if sftp:
        # The target machine's own name (the decision checked it is the account's server): the account's name may
        # still resolve to the source until its DNS moves.
        context |= {"host": account.server.hostname, "port": str(PORT), "fingerprint": decision.fingerprint}
    result = EmailService.send_template_email(
        template_key=SFTP_TEMPLATE if sftp else NO_FILE_ACCESS_TEMPLATE,
        recipient=customer.primary_email,
        context=context,
        locale=get_customer_locale(customer),
        customer=customer,
        async_send=True,
        require_async=True,  # the pipeline owns delivery and retries; its dispatch gate checks the notice again
        essential=True,  # it says how to tell the real server from an impostor
    )
    if not result.success or result.email_log_id is None:
        raise ValueError(f"The move notice email could not be stored: {result.error}")
    return EmailLog.objects.get(pk=result.email_log_id)


def deliver(notice_id: Any) -> bool:
    """Queue the notice's email if the predicate allows it now. True when queued.

    The customer row is locked before it is read, as a GDPR erasure locks it before scrubbing stored emails: an
    erasure in progress is waited for and then seen, and one that starts later scrubs this email. The email's
    foreign key is no help: Django defers its check to COMMIT.
    """
    from apps.customers.models import Customer  # noqa: PLC0415  # Cross-app (ADR-0007)

    from .account_locks import lock_account  # noqa: PLC0415 -- app cycle

    account_id = ServerKeyNotice.objects.filter(pk=notice_id).values_list("account_id", flat=True).first()
    if account_id is None:
        return False
    with transaction.atomic():
        # The account, then the notice, then the customer, then its email. The dispatch gate takes the same order
        # without the customer: it stores no email.
        locked = lock_account(account_id)
        notice = (
            ServerKeyNotice.objects.select_for_update(of=("self",)).filter(pk=notice_id, status__in=_WAITING).first()
        )
        if notice is None or locked is None:
            return False
        # By pk alone: a locking read that also filtered on anonymized_at would skip, without waiting, the row an
        # uncommitted erasure is changing. After a wait it returns the row as the erasure left it.
        customer = (
            Customer.all_objects.select_for_update(of=("self",))
            .filter(pk=locked.customer_id)
            .values("anonymized_at")
            .first()
        )
        now = timezone.now()
        erased = customer is None or customer["anonymized_at"] is not None
        decision = _Decision(NoticeStatus.EXPIRED) if erased else _decide(notice, locked.account, now)
        rows = ServerKeyNotice.objects.filter(pk=notice.pk)
        if decision is None or decision.status != NoticeStatus.QUEUED:
            # A waiting row touches updated_at too, so the next pass tries the others first.
            status = notice.status if decision is None else decision.status
            rows.update(status=status, updated_at=now)  # fsm-bypass: CharField notice status under its row lock
            return False
        account = type(locked.account).objects.select_related("service__customer", "server").get(pk=account_id)
        log = _queue_email(account, decision)
        rows.update(  # fsm-bypass: CharField notice status under its row lock
            status=NoticeStatus.QUEUED,
            branch=decision.branch,
            fingerprint=decision.fingerprint,
            email_log=log,
            queued_at=now,
            updated_at=now,
        )
    logger.info("✅ [SFTP] Queued the move notice for account %s (%s)", account_id, decision.branch)
    return True


def _refuse_orphan(identifier: UUID, claim_token: UUID | None) -> bool:
    """A move notice email that no notice owns never goes out; any other email passes."""
    from apps.notifications.delivery import mark_permanent  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.models import EmailLog  # noqa: PLC0415  # Cross-app (ADR-0007)

    template = EmailLog.objects.filter(pk=identifier).values_list("template_key", flat=True).first()
    if template not in TEMPLATES:
        return True
    with transaction.atomic():
        log = EmailLog.objects.select_for_update().filter(pk=identifier).first()
        if log is not None and log.status == "sending" and claim_token is not None and log.claim_token == claim_token:
            mark_permanent(log, "server_key_notice_missing")
    return False


def _current_address(customer_id: int | None) -> str:
    from apps.customers.models import Customer  # noqa: PLC0415  # Cross-app (ADR-0007)

    if customer_id is None:
        return ""
    address = Customer.objects.filter(pk=customer_id).values_list("primary_email", flat=True).first()
    return str(address or "").strip().lower()


def _recipient_current(log: Any, customer_id: int | None) -> bool:
    """The stored email is still for the account's current customer and address, and that address takes mail now."""
    from apps.notifications.models import EmailSuppression  # noqa: PLC0415  # Cross-app (ADR-0007)

    address = _current_address(customer_id)
    return (
        log.customer_id == customer_id
        and bool(address)
        and str(log.to_addr).strip().lower() == address
        and not EmailSuppression.is_suppressed(address, essential=True)
    )


def server_key_dispatch_allowed(email_log_id: str, claim_token: UUID | None) -> bool:
    """The final gate at the provider boundary. An unrelated email passes; a notice's email is checked again."""
    from apps.notifications.delivery import mark_permanent  # noqa: PLC0415  # Cross-app (ADR-0007)
    from apps.notifications.models import EmailLog  # noqa: PLC0415  # Cross-app (ADR-0007)

    from .account_locks import lock_account  # noqa: PLC0415 -- app cycle

    try:
        identifier = UUID(str(email_log_id))
    except ValueError:
        return True
    hint = ServerKeyNotice.objects.filter(email_log_id=identifier).values("pk", "account_id").first()
    if hint is None:
        return _refuse_orphan(identifier, claim_token)
    with transaction.atomic():
        locked = lock_account(hint["account_id"])
        notice = ServerKeyNotice.objects.select_for_update(of=("self",)).filter(pk=hint["pk"]).first()
        log = EmailLog.objects.select_for_update().filter(pk=identifier).first()
        if log is None or claim_token is None or log.claim_token != claim_token or log.status != "sending":
            return False
        if notice is None or locked is None or notice.email_log_id != log.pk or notice.status != NoticeStatus.QUEUED:
            mark_permanent(log, "server_key_notice_replaced")
            return False
        now = timezone.now()
        decision = _decide(notice, locked.account, now)
        if (
            decision is not None
            and decision.status == NoticeStatus.QUEUED
            and (decision.branch, decision.fingerprint) == (notice.branch, notice.fingerprint)
            and _recipient_current(log, locked.customer_id)
        ):
            return True
        # Wrong now. Superseded or expired for good; otherwise it waits, or says something else, with a new email.
        status = NoticeStatus.PENDING if decision is None or decision.status == NoticeStatus.QUEUED else decision.status
        ServerKeyNotice.objects.filter(pk=notice.pk).update(  # fsm-bypass: CharField notice status under its row lock
            status=status, email_log=None, queued_at=None, updated_at=now
        )
        mark_permanent(log, f"server_key_notice_{status}")
    logger.info("⚠️ [SFTP] The move notice for account %s was not sent now: %s", hint["account_id"], status)
    return False


def _failed_for_good(log: Any) -> bool:
    """No provider took it and the email queue will never send it again."""
    response = log.provider_response if isinstance(log.provider_response, dict) else {}
    return log.status == "rejected" or (
        log.status == "failed"
        and (response.get("permanent_failure") is True or response.get("retry_exhausted") is True)
    )


def _settle_queued(moment: datetime) -> None:
    """Record which queued notices a provider accepted.

    An email that failed for good is replaced once its customer has another address: the same address is not tried
    again, so a refusing mailbox never gets one email per pass. An email no longer on record is not sent again.
    """
    queued = ServerKeyNotice.objects.filter(status=NoticeStatus.QUEUED).select_related("email_log", "account__service")
    for notice in queued.order_by("updated_at")[:NOTICES_PER_PASS]:
        log = notice.email_log
        rows = ServerKeyNotice.objects.filter(
            pk=notice.pk, status=NoticeStatus.QUEUED, email_log_id=notice.email_log_id
        )
        if log is not None and log.status in _ACCEPTED_EMAIL_STATES:
            rows.update(status=NoticeStatus.SENT, sent_at=log.sent_at or moment)  # fsm-bypass: CharField notice status
        elif log is None or (isinstance(log.provider_response, dict) and log.provider_response.get("erased")):
            # Purged, or cancelled by a GDPR erasure: never sent again, to anyone.
            rows.update(status=NoticeStatus.EXPIRED, updated_at=moment)  # fsm-bypass: CharField notice status
        elif _failed_for_good(log):
            same = str(log.to_addr).strip().lower() == _current_address(notice.account.service.customer_id)
            if same:
                rows.update(status=NoticeStatus.EXPIRED, updated_at=moment)  # fsm-bypass: CharField notice status
            else:  # a new address gets one new email
                rows.update(  # fsm-bypass: CharField notice status
                    status=NoticeStatus.PENDING, email_log=None, queued_at=None, updated_at=moment
                )
        else:
            rows.update(updated_at=moment)  # still in the pipeline: look at the others first next time


def reconcile_notices(*, now: datetime | None = None) -> int:
    """The 5-minute pass: settle queued notices, then try the waiting ones, least recently tried first."""
    moment = now or timezone.now()
    _settle_queued(moment)
    waiting = ServerKeyNotice.objects.filter(status__in=_WAITING).order_by("updated_at", "pk")
    queued = 0
    for notice_id in list(waiting.values_list("pk", flat=True)[:NOTICES_PER_PASS]):
        try:
            queued += int(deliver(notice_id))
        except Exception:  # one notice's fault never stops the others; the next pass tries it again
            logger.exception("🔥 [SFTP] Could not queue move notice %s", notice_id)
            ServerKeyNotice.objects.filter(pk=notice_id).update(updated_at=moment)
    return queued
