"""One message per committed move of a site to another server: its new SFTP key, or that file access isn't there (#787).

A row is written in the move's own transaction, keyed by the move (its contract and migration id), only when the
account's server really changed. `server_key_notice` queues its email; the email pipeline delivers and retries it,
and checks it again at every provider dispatch. See that module for the rules.
"""

from __future__ import annotations

import uuid
from typing import ClassVar

from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _


class NoticeStatus(models.TextChoices):
    PENDING = "pending", _("Pending")  # waiting to be queued (an inactive account, or no address, waits here too)
    DEFERRED = "deferred", _("Deferred")  # the target takes customer SFTP but has no enrolled key yet
    QUEUED = "queued", _("Queued")  # its email is stored; the email pipeline sends and retries it
    SENT = "sent", _("Sent")  # a provider accepted its email
    SUPERSEDED = "superseded", _("Superseded")  # a later move or a key change made it wrong; kept for audit
    EXPIRED = "expired", _("Expired")  # not sendable within 30 days


class NoticeBranch(models.TextChoices):
    SFTP = "sftp", _("Customer SFTP, with the new key")
    NO_FILE_ACCESS = "no_file_access", _("No file access on the new server")


class ServerKeyNotice(models.Model):
    """The customer's message about one committed move of their site."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(
        "provisioning.VirtualminAccount", on_delete=models.CASCADE, related_name="server_key_notices"
    )
    cause_kind = models.CharField(max_length=24)
    cause_id = models.CharField(max_length=64)
    from_server = models.ForeignKey(
        "provisioning.VirtualminServer", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    to_server = models.ForeignKey(
        "provisioning.VirtualminServer", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    # The key the target's listener serves (praho-sshd-config-sftp's HostKey), as enrolled; empty until known.
    fingerprint = models.CharField(max_length=64, blank=True, default="")
    status = models.CharField(max_length=12, choices=NoticeStatus.choices, default=NoticeStatus.PENDING)
    branch = models.CharField(max_length=16, choices=NoticeBranch.choices, blank=True, default="")
    # The one email that may deliver this notice; the dispatch gate refuses any other.
    email_log = models.OneToOneField(
        "notifications.EmailLog", null=True, blank=True, on_delete=models.SET_NULL, related_name="server_key_notice"
    )
    queued_at = models.DateTimeField(null=True, blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "provisioning_server_key_notices"
        db_table_comment = (
            "One customer message per committed move of a site to another server: the new SFTP key, or that "
            "file access is not available there (#787)"
        )
        verbose_name = _("Server Key Notice")
        verbose_name_plural = _("Server Key Notices")
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=("account", "cause_kind", "cause_id"), name="server_key_notice_per_move"),
            models.CheckConstraint(condition=Q(status__in=NoticeStatus.values), name="server_key_notice_status"),
        ]
        indexes: ClassVar[list[models.Index]] = [
            # Each pass takes the least recently tried: a waiting notice touches updated_at, so none starves.
            models.Index(fields=("status", "updated_at"), name="server_key_notice_due"),
        ]

    def __str__(self) -> str:
        return f"Server key notice for {self.account_id} ({self.cause_kind} {self.cause_id}): {self.status}"
