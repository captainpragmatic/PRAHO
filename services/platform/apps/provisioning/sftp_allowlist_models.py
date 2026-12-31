"""The customer SFTP allowlist that Platform owns and pushes to each node as a full list (#787, ADR-0073).

`SftpAllowedNetwork` is one network an account may reach its node's SFTP listener from, until it expires.
`SftpNodeState` is the push bookkeeping for one node: the generations sent and applied, and the revision of
Platform's wish the node has acknowledged. Every write of either goes through `sftp_allowlist` and
`sftp_push`, which audit and lock; the models refuse writes that would skip the network rule.
"""

from __future__ import annotations

import uuid
from typing import Any, ClassVar

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from .sftp_networks import canonical_sftp_network

_RULE_FIELDS = frozenset({"network", "family"})
_UNCHECKED = "SFTP networks are written through sftp_allowlist, which applies the network rule."


class UncheckedNetworkWriteError(Exception):
    """A write would store a network the rule never saw."""


class SftpAllowedNetworkQuerySet(models.QuerySet["SftpAllowedNetwork"]):
    def update(self, **kwargs: Any) -> int:
        if _RULE_FIELDS & set(kwargs):
            raise UncheckedNetworkWriteError(_UNCHECKED)
        return super().update(**kwargs)

    def bulk_create(self, *args: Any, **kwargs: Any) -> list[SftpAllowedNetwork]:
        raise UncheckedNetworkWriteError(_UNCHECKED)

    def bulk_update(self, objs: Any, fields: Any, *args: Any, **kwargs: Any) -> int:
        if _RULE_FIELDS & set(fields):
            raise UncheckedNetworkWriteError(_UNCHECKED)
        return super().bulk_update(objs, fields, *args, **kwargs)


class SftpAllowedNetwork(models.Model):
    """One network an account may log in to SFTP from, until `expires_at`."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(
        "provisioning.VirtualminAccount", on_delete=models.CASCADE, related_name="sftp_networks"
    )
    network = models.CharField(max_length=43)
    family = models.PositiveSmallIntegerField(choices=((4, "IPv4"), (6, "IPv6")))
    label = models.CharField(max_length=100, blank=True, default="")
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = SftpAllowedNetworkQuerySet.as_manager()

    class Meta:
        db_table = "provisioning_sftp_allowed_networks"
        db_table_comment = (
            "Customer SFTP allowlist: the networks one hosting account may connect from, each expiring (#787)"
        )
        base_manager_name = "objects"
        verbose_name = _("SFTP Allowed Network")
        verbose_name_plural = _("SFTP Allowed Networks")
        ordering: ClassVar[list[str]] = ["account", "network"]
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=("account", "network"), name="unique_sftp_network_per_account"),
            models.CheckConstraint(condition=Q(family__in=[4, 6]), name="sftp_network_family"),
        ]

    def __str__(self) -> str:
        return f"{self.network} until {self.expires_at:%Y-%m-%d}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Every save re-applies the rule to the stored form; a partial save of the rule's fields is refused."""
        if args:
            raise TypeError("SftpAllowedNetwork.save takes keyword arguments only")
        if kwargs.get("update_fields") is not None:
            kwargs["update_fields"] = update_fields = frozenset(kwargs["update_fields"])
            if _RULE_FIELDS & update_fields and not update_fields >= _RULE_FIELDS:
                raise UncheckedNetworkWriteError(_UNCHECKED)
        network, family = canonical_sftp_network(self.network)
        if network != self.network or family != self.family:
            raise UncheckedNetworkWriteError(_UNCHECKED)
        super().save(*args, **kwargs)


class SftpNodeState(models.Model):
    """One node's push bookkeeping. Generations only ever grow; revisions say which wish the node has seen."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    server = models.OneToOneField(
        "provisioning.VirtualminServer", on_delete=models.CASCADE, related_name="sftp_node_state"
    )
    generation = models.PositiveBigIntegerField(default=0)
    in_flight_generation = models.PositiveBigIntegerField(null=True, blank=True)
    applied_generation = models.PositiveBigIntegerField(default=0)
    applied_digest = models.CharField(max_length=64, blank=True, default="")
    applied_at = models.DateTimeField(null=True, blank=True)
    desired_revision = models.PositiveBigIntegerField(default=0)
    acked_revision = models.PositiveBigIntegerField(default=0)
    push_requested_at = models.DateTimeField(null=True, blank=True)
    revoke_requested_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=255, blank=True, default="")
    next_retry_at = models.DateTimeField(null=True, blank=True)
    # The list the failed push carried: the retry wait holds only while Platform still wants that same list.
    failed_digest = models.CharField(max_length=64, blank=True, default="")
    # The accounts the node left out of the applied list, by username, with the helper's reason code.
    applied_omitted = models.JSONField(default=dict, blank=True)
    # What the node acknowledged, per account (#787): {"node_identity", "generation", "entries": {account id: digest
    # of the complete wire entry as sent}}. "Applied" for the customer page is read from this, never from revisions.
    applied_accounts = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "provisioning_sftp_node_states"
        db_table_comment = (
            "Per-node SFTP allowlist push state: generations, revisions, acknowledgement and failures (#787)"
        )
        verbose_name = _("SFTP Node State")
        verbose_name_plural = _("SFTP Node States")
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(condition=Q(applied_generation__lte=models.F("generation")), name="sftp_applied_le"),
            models.CheckConstraint(condition=Q(acked_revision__lte=models.F("desired_revision")), name="sftp_acked_le"),
        ]

    def __str__(self) -> str:
        return f"SFTP state of {self.server_id}: applied {self.applied_generation} of {self.generation}"
