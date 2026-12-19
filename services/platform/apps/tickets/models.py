"""
Support ticket models for PRAHO Platform
Romanian hosting provider customer support system.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable
from typing import Any, ClassVar

from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_fsm import FSMField, transition

from apps.common.constants import FILE_SIZE_CONVERSION_FACTOR_FLOAT
from apps.common.utils import operator_today


class SupportCategory(models.Model):
    """Support ticket categories"""

    name = models.CharField(max_length=100, verbose_name=_("Category Name"))
    name_en = models.CharField(max_length=100, verbose_name=_("Name (EN)"))
    description = models.TextField(blank=True, verbose_name=_("Description"))

    # Romanian specific categories
    icon = models.CharField(max_length=50, default="help-circle", verbose_name=_("Icon"))
    color = models.CharField(max_length=7, default="#3B82F6", verbose_name=_("Color"))

    # Category settings
    # Auto-assignment and priority settings (SLA removed)

    # Auto-assignment
    auto_assign_to = models.ForeignKey(
        "users.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        limit_choices_to={"staff_role__in": ["support", "admin"]},
        verbose_name=_("Auto Assign To"),
    )

    is_active = models.BooleanField(default=True, verbose_name=_("Active"))
    sort_order = models.PositiveIntegerField(default=0, verbose_name=_("Sort Order"))

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "ticket_categories"
        verbose_name = _("Support Category")
        verbose_name_plural = _("Support Categories")
        ordering: ClassVar[tuple[str, ...]] = ("sort_order", "name")

    def __str__(self) -> str:
        return self.name


class Ticket(models.Model):
    """Customer support ticket"""

    STATUS_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("open", _("Open")),
        ("in_progress", _("In Progress")),
        ("waiting_on_customer", _("Waiting on Customer")),
        ("closed", _("Closed")),
    )

    RESOLUTION_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("fixed", _("Fixed")),
        ("invalid", _("Invalid")),
        ("duplicate", _("Duplicate")),
        ("by_design", _("By Design")),
        ("refunded", _("Refunded")),
        ("cancelled", _("Cancelled")),
        ("auto_closed", _("Auto Closed")),
        ("other", _("Other")),
    )

    PRIORITY_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("low", _("Low")),
        ("normal", _("Normal")),
        ("high", _("High")),
        ("urgent", _("Urgent")),
        ("critical", _("Critical")),
    )

    SOURCE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("web", _("Website")),
        ("email", _("Email")),
        ("phone", _("Phone")),
        ("chat", _("Chat")),
        ("api", _("API")),
        ("internal", _("Internal")),
    )

    # Ticket identification
    ticket_number = models.CharField(max_length=20, unique=True, verbose_name=_("Ticket Number"))

    # Basic info
    title = models.CharField(max_length=200, verbose_name=_("Title"))
    description = models.TextField(verbose_name=_("Description"))

    # Customer and assignment
    customer = models.ForeignKey(
        "customers.Customer", on_delete=models.CASCADE, related_name="tickets", verbose_name=_("Customer")
    )
    contact_person = models.CharField(max_length=100, blank=True, verbose_name=_("Contact Person"))
    contact_email = models.EmailField(blank=True, verbose_name=_("Contact Email"))
    contact_phone = models.CharField(max_length=20, blank=True, verbose_name=_("Contact Phone"))

    # Classification
    category = models.ForeignKey(SupportCategory, on_delete=models.SET_NULL, null=True, verbose_name=_("Category"))
    priority = models.CharField(max_length=20, choices=PRIORITY_CHOICES, default="normal", verbose_name=_("Priority"))
    status = FSMField(max_length=30, choices=STATUS_CHOICES, default="open", protected=True, verbose_name=_("Status"))
    source = models.CharField(max_length=20, choices=SOURCE_CHOICES, default="web", verbose_name=_("Source"))

    # Assignment
    assigned_to = models.ForeignKey(
        "users.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        limit_choices_to=models.Q(staff_role__in=["support", "admin", "manager"]) | models.Q(is_superuser=True),
        related_name="assigned_tickets",
        verbose_name=_("Assigned To"),
    )
    assigned_at = models.DateTimeField(null=True, blank=True, verbose_name=_("Assigned At"))

    # Service relation
    related_service = models.ForeignKey(
        "provisioning.Service",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tickets",
        verbose_name=_("Related Service"),
    )

    # Generic relation for other objects
    content_type = models.ForeignKey(ContentType, on_delete=models.CASCADE, null=True, blank=True)
    object_id = models.CharField(
        max_length=36, blank=True, default="", db_index=True
    )  # 36 chars for UUIDs, integers fit fine
    related_object = GenericForeignKey("content_type", "object_id")

    # Resolution tracking
    resolution_code = models.CharField(
        max_length=20, choices=RESOLUTION_CHOICES, blank=True, default="", verbose_name=_("Resolution Code")
    )
    closed_at = models.DateTimeField(null=True, blank=True, verbose_name=_("Closed At"))

    # Customer interaction tracking
    customer_replied_at = models.DateTimeField(null=True, blank=True, verbose_name=_("Customer Last Reply"))
    has_customer_replied = models.BooleanField(default=False, verbose_name=_("Customer Replied"))

    # Time tracking
    estimated_hours = models.DecimalField(
        max_digits=5, decimal_places=2, null=True, blank=True, verbose_name=_("Estimated Hours")
    )
    actual_hours = models.DecimalField(max_digits=5, decimal_places=2, default=0, verbose_name=_("Actual Hours"))

    # Customer satisfaction
    satisfaction_rating = models.PositiveIntegerField(
        null=True, blank=True, verbose_name=_("Satisfaction Rating (1-5)")
    )
    satisfaction_comment = models.TextField(blank=True, verbose_name=_("Satisfaction Comment"))

    # Flags
    is_escalated = models.BooleanField(default=False, verbose_name=_("Escalated"))
    is_public = models.BooleanField(default=True, verbose_name=_("Public for Customer"))

    # Audit
    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Created At"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Updated At"))
    created_by = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, related_name="created_tickets")

    # Private attributes for signal handling
    _old_status: str | None = None

    class Meta:
        db_table = "tickets"
        verbose_name = _("Support Ticket")
        verbose_name_plural = _("Support Tickets")
        ordering: ClassVar[tuple[str, ...]] = ("-created_at",)
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["customer", "status"]),
            models.Index(fields=["assigned_to", "status"]),
            models.Index(fields=["status", "priority"]),
            models.Index(fields=["status", "updated_at"], name="tickets_status_updated_idx"),
            models.Index(fields=["category"]),
            models.Index(fields=["ticket_number"]),
        )
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(
                condition=models.Q(status__in=["open", "in_progress", "waiting_on_customer", "closed"]),
                name="ticket_status_valid_values",
            ),
        ]

    def __str__(self) -> str:
        return f"#{self.ticket_number}: {self.title}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self.ticket_number:
            self.ticket_number = self._generate_ticket_number()

        super().save(*args, **kwargs)

    def refresh_from_db(
        self,
        using: str | None = None,
        fields: Iterable[str] | None = None,
        from_queryset: models.QuerySet[Ticket] | None = None,
    ) -> None:
        """Override to allow refresh_from_db to work with FSMField(protected=True).

        See orders.Order.refresh_from_db for the full explanation.
        """
        fsm_fields = ["status"]
        if fields is not None:
            fields_set = set(fields)
            fsm_fields = [f for f in fsm_fields if f in fields_set]
        saved = {f: self.__dict__.pop(f) for f in fsm_fields if f in self.__dict__}
        try:
            super().refresh_from_db(using=using, fields=fields, from_queryset=from_queryset)
        except Exception:
            self.__dict__.update(saved)
            raise

    @transition(field=status, source=["open", "waiting_on_customer"], target="in_progress")
    def start_work(self) -> None:
        """Start working on the ticket."""

    @transition(field=status, source=["open", "in_progress"], target="waiting_on_customer")
    def wait_on_customer(self) -> None:
        """Wait for customer response."""

    @transition(field=status, source=["open", "in_progress", "waiting_on_customer"], target="closed")
    def close(self) -> None:
        """Close the ticket."""
        from apps.provisioning.service_request_models import ServiceRequest  # noqa: PLC0415 -- cross-app invariant

        if ServiceRequest.objects.filter(ticket_id=self.pk, status__in=["pending", "approved"]).exists():
            raise ValueError(_("Staff must reject or complete the service request before closing this ticket."))
        self.closed_at = timezone.now()

    @transition(field=status, source="closed", target="open")
    def reopen(self) -> None:
        """Reopen a closed ticket."""
        self.closed_at = None

    @transition(field=status, source="waiting_on_customer", target="open")
    def back_to_queue(self) -> None:
        """Return ticket to open queue (e.g., customer replied but no agent assigned)."""

    def _generate_ticket_number(self) -> str:
        """Generate cryptographically random, unique ticket number.

        Format: TK{YEAR}-{8_RANDOM_CHARS} where chars are A-Z0-9.
        Handles collisions by retrying with a new random suffix.
        """
        year = operator_today().year
        prefix = f"TK{year}-"
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

        for _attempt in range(10):  # Bounded retries to avoid infinite loops
            suffix = "".join(secrets.choice(alphabet) for _ in range(8))
            candidate = f"{prefix}{suffix}"
            if not Ticket.objects.filter(ticket_number=candidate).exists():
                return candidate

        # Fallback: return last generated candidate even if rare collision persists
        return candidate

    @property
    def is_awaiting_customer(self) -> bool:
        """Check if ticket is waiting on customer response"""
        return bool(self.status == "waiting_on_customer")

    @property
    def customer_replied_recently(self) -> bool:
        """Check if customer has replied recently (for badge display)"""
        return bool(self.has_customer_replied and self.status != "waiting_on_customer")

    def get_priority_color(self) -> str:
        """Get color for priority display"""
        colors = {
            "low": "#10B981",  # Green
            "normal": "#3B82F6",  # Blue
            "high": "#F59E0B",  # Amber
            "urgent": "#EF4444",  # Red
            "critical": "#7C2D12",  # Dark red
        }
        return colors.get(self.priority, "#6B7280")

    def get_status_color(self) -> str:
        """Get color for status display"""
        colors = {
            "open": "#3B82F6",  # Blue
            "in_progress": "#8B5CF6",  # Purple
            "waiting_on_customer": "#F59E0B",  # Amber
            "closed": "#6B7280",  # Gray
        }
        return colors.get(self.status, "#6B7280")


class TicketComment(models.Model):
    """Comments/replies on support tickets"""

    COMMENT_TYPE_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("customer", _("Customer")),
        ("support", _("Support")),
        ("internal", _("Internal")),
        ("system", _("System")),
    )

    REPLY_ACTION_CHOICES: ClassVar[tuple[tuple[str, Any], ...]] = (
        ("reply", _("Reply")),
        ("reply_and_wait", _("Reply & set Waiting on Customer")),
        ("internal_note", _("Internal note")),
        ("close_with_resolution", _("Close with resolution")),
    )

    ticket = models.ForeignKey(Ticket, on_delete=models.CASCADE, related_name="comments", verbose_name=_("Ticket"))

    content = models.TextField(verbose_name=_("Content"))
    comment_type = models.CharField(
        max_length=20, choices=COMMENT_TYPE_CHOICES, default="support", verbose_name=_("Comment Type")
    )

    # Author (can be staff or customer)
    author = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, blank=True, verbose_name=_("Author"))
    author_name = models.CharField(max_length=100, blank=True, verbose_name=_("Author Name"))
    author_email = models.EmailField(blank=True, verbose_name=_("Author Email"))

    # Visibility
    is_public = models.BooleanField(default=True, verbose_name=_("Public"))
    is_solution = models.BooleanField(default=False, verbose_name=_("Is Solution"))

    # Agent reply actions (for support/internal comments)
    reply_action = models.CharField(
        max_length=30, choices=REPLY_ACTION_CHOICES, default="", blank=True, verbose_name=_("Reply Action")
    )
    sets_waiting_on_customer = models.BooleanField(default=False, verbose_name=_("Sets Waiting on Customer"))

    # Time tracking
    time_spent = models.DecimalField(max_digits=5, decimal_places=2, default=0, verbose_name=_("Time Spent (hours)"))

    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Created At"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Updated At"))

    class Meta:
        db_table = "ticket_comments"
        verbose_name = _("Ticket Comment")
        verbose_name_plural = _("Ticket Comments")
        ordering: ClassVar[tuple[str, ...]] = ("created_at",)
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["ticket", "created_at"]),
            models.Index(fields=["comment_type"]),
            models.Index(fields=["is_public"]),
        )

    def __str__(self) -> str:
        return f"Comment pe {self.ticket.ticket_number} de {self.get_author_name()}"

    @staticmethod
    def public_q(prefix: str = "") -> models.Q:
        """THE customer-visibility predicate for comments, as a reusable Q (#278).

        Every surface — web view filters, API serializer filters, prefetches, and the
        list-count annotation (which needs a ``comments__`` relation prefix) — must build
        its filter from this one definition, so a future policy change lands everywhere
        at once instead of drifting across parallel inline copies.
        """
        return models.Q(**{f"{prefix}is_public": True})

    @staticmethod
    def visible_to(comments: models.QuerySet[TicketComment], user: Any) -> models.QuerySet[TicketComment]:
        """Canonical non-staff visibility filter for ticket comments (#278).

        ``is_public`` is the single source of truth. Previously the web views filtered on
        ``comment_type__in=("customer", "support")`` while the API filtered on ``is_public``
        and the template gated on ``comment_type != "internal"`` — three predicates that
        agree only because every production producer happens to set the two fields from the
        same expression. They are independent columns with no constraint tying them, so a
        ``system`` comment (hidden by the web filter, shown by the API) or a ``support``
        comment with ``is_public=False`` (the reverse) would diverge between surfaces.

        Route every non-staff comment query through here (or ``public_q()`` where a bare
        queryset filter or relation-prefixed Q is needed) so a future producer cannot
        reintroduce that split.
        """
        if getattr(user, "is_staff_user", False):
            return comments
        return comments.filter(TicketComment.public_q())

    @property
    def is_visible_to_customer(self) -> bool:
        """Row-level counterpart to visible_to(), for templates and per-object checks."""
        return self.is_public

    def get_author_name(self) -> str:
        """Get comment author name"""
        if self.author:
            return self.author.get_full_name()
        return self.author_name or "Anonim"


def attachment_upload_to(instance: TicketAttachment, filename: str) -> str:
    """Store a new attachment under a random name; the name it was uploaded with stays in ``filename``.

    A stored name used to be the uploader's filename, which could be guessed and could carry a
    person's data. Rows stored before this keep their names and stay readable.
    """
    from .security import generate_secure_filename  # noqa: PLC0415  # Deferred: security imports settings services

    return f"tickets/attachments/{generate_secure_filename(filename)}"


class TicketAttachment(models.Model):
    """File attachments for tickets"""

    ticket = models.ForeignKey(Ticket, on_delete=models.CASCADE, related_name="attachments", verbose_name=_("Ticket"))
    comment = models.ForeignKey(
        TicketComment,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="attachments",
        verbose_name=_("Comment"),
    )

    file = models.FileField(upload_to=attachment_upload_to, verbose_name=_("File"))
    filename = models.CharField(max_length=255, verbose_name=_("Filename"))
    file_size = models.PositiveIntegerField(verbose_name=_("File Size"))
    content_type = models.CharField(max_length=100, verbose_name=_("Content Type"))

    uploaded_by = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, verbose_name=_("Uploaded By"))
    uploaded_at = models.DateTimeField(auto_now_add=True, verbose_name=_("Uploaded At"))

    class Meta:
        db_table = "ticket_attachments"
        verbose_name = _("Ticket Attachment")
        verbose_name_plural = _("Ticket Attachments")
        ordering: ClassVar[tuple[str, ...]] = ("uploaded_at",)
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["ticket"]),
            models.Index(fields=["comment"]),
        )

    def __str__(self) -> str:
        return f"{self.filename} - {self.ticket.ticket_number}"

    @staticmethod
    def customer_visible_q(prefix: str = "") -> models.Q:
        """THE comment-visibility predicate for attachments, as a reusable Q (#278).

        An attachment follows its parent comment: visible iff the comment is public.
        ``comment`` is nullable — a ticket-level attachment (comment IS NULL) is
        customer-visible, matching the web download endpoint's long-standing behavior.
        A bare ``comment__is_public=True`` filter silently DROPS those rows (LEFT-join
        three-valued logic), which made them invisible in counts/lists while both
        download endpoints still served them — use this Q, never an inline filter.

        Scope note: this expresses COMMENT visibility only. There is no malware
        quarantine: attachments are type-checked on upload and only ever served as
        downloads (ADR-0063).
        """
        return models.Q(**{f"{prefix}comment__isnull": True}) | models.Q(**{f"{prefix}comment__is_public": True})

    def get_file_size_display(self) -> str:
        """Human readable file size"""
        size: float = float(self.file_size)
        for unit in ["B", "KB", "MB", "GB"]:
            if size < FILE_SIZE_CONVERSION_FACTOR_FLOAT:
                return f"{size:.1f} {unit}"
            size /= FILE_SIZE_CONVERSION_FACTOR_FLOAT
        return f"{size:.1f} TB"


class TicketWorklog(models.Model):
    """Work time tracking for tickets"""

    ticket = models.ForeignKey(Ticket, on_delete=models.CASCADE, related_name="worklogs", verbose_name=_("Ticket"))

    user = models.ForeignKey("users.User", on_delete=models.CASCADE, verbose_name=_("User"))

    description = models.TextField(verbose_name=_("Activity Description"))
    time_spent = models.DecimalField(max_digits=5, decimal_places=2, verbose_name=_("Time Spent (hours)"))

    # Billing
    is_billable = models.BooleanField(default=False, verbose_name=_("Billable"))
    hourly_rate = models.DecimalField(
        max_digits=8, decimal_places=2, null=True, blank=True, verbose_name=_("Hourly Rate")
    )

    work_date = models.DateField(verbose_name=_("Work Date"))
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "ticket_worklogs"
        verbose_name = _("Ticket Worklog")
        verbose_name_plural = _("Ticket Worklogs")
        ordering: ClassVar[tuple[str, ...]] = ("-work_date",)
        indexes: ClassVar[tuple[models.Index, ...]] = (
            models.Index(fields=["ticket", "work_date"]),
            models.Index(fields=["user", "work_date"]),
            models.Index(fields=["is_billable"]),
        )

    def __str__(self) -> str:
        return f"{self.user.get_full_name()} - {self.time_spent}h pe {self.ticket.ticket_number}"

    @property
    def total_cost(self) -> float:
        """Calculate total cost if billable"""
        if self.is_billable and self.hourly_rate:
            return float(self.time_spent * self.hourly_rate)
        return 0.0
