"""Bound restore scope before any safety backup, target hold or destructive callback."""

from __future__ import annotations

import re
import tarfile
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from django.core.exceptions import ValidationError
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from .virtualmin_models import VirtualminAccount, VirtualminServer
from .virtualmin_node_capability import destination_refusal, new_destination_refusal, sftp_destination_refusal
from .virtualmin_validators import WEB_ONLY_VIRTUALMIN_FEATURES

if TYPE_CHECKING:
    from collections.abc import Mapping

MAX_NATIVE_METADATA_BYTES = 1024 * 1024
DEFAULT_PLAN_FIELDS = frozenset(
    {
        "aliasdomslimit",
        "aliaslimit",
        "bwlimit",
        "capabilities",
        "dbslimit",
        "domslimit",
        "featurelimits",
        "file",
        "forceunder",
        "id",
        "ipfollow",
        "mailboxlimit",
        "migrate",
        "name",
        "nodbname",
        "norename",
        "quota",
        "realdomslimit",
        "safeunder",
        "uquota",
    }
)
NATIVE_FEATURE_FIELDS = frozenset(
    {
        *WEB_ONLY_VIRTUALMIN_FEATURES,
        "dns",
        "mail",
        "ftp",
        "spam",
        "virus",
        "webmin",
        "status",
        "postgres",
        "virtualmin-awstats",
        "virtualmin-goaccess",
        "virtualmin-mailman",
        "virtualmin-dav",
        "virtualmin-sqlite",
    }
)


def _live_source_domain_id(server: VirtualminServer, account: VirtualminAccount) -> str:
    from .virtualmin_gateway import (  # noqa: PLC0415 -- native boundary
        VirtualminConfig,
        VirtualminGateway,
        listing_attribute,
    )
    from .virtualmin_migration_service import (  # noqa: PLC0415 -- shared native listing contract
        list_migration_domains,
    )

    listing = list_migration_domains(VirtualminGateway(VirtualminConfig(server=server)))
    if listing.is_err():
        raise ValidationError(_("The original source domain cannot be verified before rollback."))
    rows = [row for row in listing.unwrap() if row["domain"] == account.domain]
    if len(rows) != 1 or rows[0]["username"] != account.virtualmin_username or rows[0]["enabled"] is None:
        raise ValidationError(_("Source rollback requires the existing domain and its original owner."))
    return str(listing_attribute(rows[0]["attributes"], "ID"))


ERASED_BACKUP_REFUSAL = _(
    "The customer was erased after this backup was taken; restoring it would bring their data back."
)


def customer_erased_at(account: VirtualminAccount) -> datetime | None:
    """When the account's customer was erased (GDPR art. 17), read fresh: an erasure can land mid-restore."""
    from .service_models import Service  # noqa: PLC0415 -- app cycle

    return Service.objects.filter(pk=account.service_id).values_list("customer__anonymized_at", flat=True).first()


def erased_backup_refusal(account: VirtualminAccount, metadata: Mapping[str, object]) -> str | None:
    """Why a backup would bring back an erased customer's data, or None.

    A backup counts from its start. One whose time cannot be read is refused, because it cannot be
    shown to come after the erasure. For a pair, call this for both: the base's files are restored too.
    """
    erased_at = customer_erased_at(account)
    if erased_at is None:
        return None
    try:
        created_at = datetime.fromisoformat(str(metadata.get("created_at")))
    except ValueError:
        created_at = None
    if created_at is None or timezone.is_naive(created_at) or created_at <= erased_at:
        return str(ERASED_BACKUP_REFUSAL)
    return None


def prepare_restore_params(  # noqa: PLR0913 -- archive identity, target identity and overwrite consent are separate inputs.
    account: VirtualminAccount,
    server: VirtualminServer,
    archive: Path,
    metadata: Mapping[str, object],
    *,
    source: str,
    force: bool,
    restore_configuration: bool = False,
    admitted_migration: bool = False,
) -> dict[str, object]:
    """Re-read capability and inspect before mutation; legacy full-stack rollback is explicit and bounded.

    admitted_migration: the restore belongs to a migration admitted as new work already, so its target keeps the
    committed-work authority (destination_refusal) even if it is on a base profile (ADR-0078 section 6).
    """
    # A migration copies the live site; recovery, which does restore backups, checks its own manifests.
    if not admitted_migration and (erased := erased_backup_refusal(account, metadata)):
        raise ValidationError(erased)
    current = VirtualminServer.objects.get(pk=server.pk)
    if admitted_migration:
        refusal = destination_refusal(current)
    else:
        refusal = restore_destination_refusal(account, current, force=force)
    if refusal:
        raise ValidationError(refusal)
    if current.security_state == "acknowledged_source_only":
        validate_source_rollback(
            account, current, metadata, live_domain_id=_live_source_domain_id(current, account), force=force
        )
        return {"domain": account.domain, "source": source, "all-features": "", "only-existing": ""}
    # Every other admitted destination holds a verified review (ADR-0078), so its archive is inspected.
    inspect_web_archive(
        archive, account.domain, metadata.get("domain_features"), restore_configuration=restore_configuration
    )
    return {
        "domain": account.domain,
        "source": source,
        "feature": (["virtualmin"] if restore_configuration else []) + list(WEB_ONLY_VIRTUALMIN_FEATURES),
        "only-features": "",
    }


def is_source_rollback(params: Mapping[str, object]) -> bool:
    """Whether prepare_restore_params admitted this restore as an acknowledged source's in-place rollback.

    Only that path selects every feature of the exact live domain (ADR-0060). It confers no destination authority.
    """
    return "all-features" in params


def inplace_source_rollback_candidate(account: VirtualminAccount, server: VirtualminServer, *, force: bool) -> bool:
    """Admission exception only; execution still requires the exact live native domain ID."""
    return (
        force
        and server.security_state == "acknowledged_source_only"
        and not server.security_operation
        and VirtualminAccount.objects.filter(pk=account.pk, server_id=server.pk).exists()
    )


def restore_destination_refusal(account: VirtualminAccount, server: VirtualminServer, *, force: bool) -> str | None:
    current = VirtualminServer.objects.get(pk=server.pk)
    if account.server_id != current.pk and (sftp := sftp_destination_refusal(account.server, current)):
        return str(sftp)
    refusal = new_destination_refusal(current)
    if refusal and inplace_source_rollback_candidate(account, current, force=force):
        return None
    return refusal


def validate_source_rollback(
    account: VirtualminAccount,
    server: VirtualminServer,
    metadata: Mapping[str, object],
    *,
    live_domain_id: str,
    force: bool,
) -> None:
    """A source acknowledgment permits restoration of the SAME existing domain only."""
    current = VirtualminServer.objects.get(pk=server.pk)
    if (
        not inplace_source_rollback_candidate(account, current, force=force)
        or re.fullmatch(r"[0-9]{1,30}", live_domain_id) is None
        or metadata.get("virtualmin_domain_id") != live_domain_id
        or str(metadata.get("node_id")) != str(server.pk)
        or str(metadata.get("praho_service_id")) != str(account.service_id)
        or metadata.get("domain") != account.domain
    ):
        raise ValidationError(_("Source rollback must match the original node, account and existing native domain ID."))


def _configuration_plan_member(suffix: str, size: int) -> bool:
    if suffix in {"virtualmin", "virtualmin_ssl_cert", "virtualmin_ssl_key", "virtualmin_ssl_ca"}:
        return False
    if suffix == "virtualmin_scripts" and size == 0:
        return False  # The native no-script-log marker, not a script archive.
    if suffix == "virtualmin_plan":
        return True
    raise ValidationError(_("Restore requires review of unsupported native configuration bookkeeping."))


def _read_native_member(bundle: tarfile.TarFile, member: tarfile.TarInfo, previous: bytes | None) -> bytes:
    if previous is not None or member.size > MAX_NATIVE_METADATA_BYTES:
        raise ValidationError(_("Native restore metadata is duplicated or oversized."))
    stream = bundle.extractfile(member)
    if stream is None:
        raise ValidationError(_("Native restore metadata cannot be inspected."))
    return stream.read(MAX_NATIVE_METADATA_BYTES + 1)


def _native_archive_metadata(archive: Path, domain: str, *, restore_configuration: bool) -> tuple[bytes, bytes | None]:
    """Read one bounded metadata member while refusing unrelated service payloads."""
    metadata: bytes | None = None
    plan: bytes | None = None
    with tarfile.open(archive, "r|gz") as bundle:
        for member in bundle:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValidationError(_("Restore archive contains unsafe paths."))
            if not member.isfile():
                if member.isdir() and path.as_posix() in {".", ".backup"}:
                    continue
                raise ValidationError(_("Restore archive contains an unexpected native member."))
            parts = path.parts[1:] if path.parts[:1] == (".backup",) else path.parts
            if len(parts) != 1 or not parts[0].startswith(domain + "_"):
                raise ValidationError(_("Restore archive includes another domain or unknown native layout."))
            suffix = parts[0].removeprefix(domain + "_")
            feature = re.split(r"[_\.\-]", suffix, maxsplit=1)[0]
            if feature not in {*WEB_ONLY_VIRTUALMIN_FEATURES, "virtualmin"}:
                raise ValidationError(_("Archive holds ancillary services; use component-scoped website migration."))
            if restore_configuration and feature == "virtualmin" and _configuration_plan_member(suffix, member.size):
                plan = _read_native_member(bundle, member, plan)
            if suffix == "virtualmin":
                metadata = _read_native_member(bundle, member, metadata)
    if metadata is None or len(metadata) > MAX_NATIVE_METADATA_BYTES or b"\0" in metadata:
        raise ValidationError(_("Inspect the backup's missing or invalid native feature metadata before restoring."))
    return metadata, plan


def _native_fields(metadata: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in metadata.decode().splitlines():
        key, separator, value = line.partition("=")
        if separator:
            if key in fields:
                raise ValidationError(_("Native restore metadata contains duplicate fields."))
            fields[key] = value
    return fields


def _validate_default_plan(plan: bytes, metadata: dict[str, str]) -> None:
    """Only the qualified native default limit record may be recreated, never another global plan."""
    fields = _native_fields(plan)
    identity = {"id": "0", "name": "Default Plan", "file": "/etc/webmin/virtual-server/plans/0"}
    if (
        b"\0" in plan
        or metadata.get("plan") != "0"
        or set(fields) != DEFAULT_PLAN_FIELDS
        or any(fields.get(key) != value for key, value in identity.items())
        or fields.get("capabilities") != ""
        or fields.get("featurelimits") != ""
        or any(value and re.fullmatch(r"[0-9]+", value) is None for key, value in fields.items() if key not in identity)
    ):
        raise ValidationError(_("Restore requires review of a non-default or unsupported native plan."))


def inspect_web_archive(
    archive: Path, domain: str, declared_features: object = None, *, restore_configuration: bool = False
) -> tuple[str, ...]:
    """Inspect native metadata and member scope without extracting customer files or logging credentials."""
    metadata, plan = _native_archive_metadata(archive, domain, restore_configuration=restore_configuration)
    fields = _native_fields(metadata)
    if fields.get("dom") != domain:
        raise ValidationError(_("Native restore metadata belongs to another domain."))
    if plan is not None:
        _validate_default_plan(plan, fields)
    native_features = {name for name in NATIVE_FEATURE_FIELDS if fields.get(name) == "1"}
    if not {"unix", "dir", "web"} <= native_features or native_features - set(WEB_ONLY_VIRTUALMIN_FEATURES):
        raise ValidationError(_("Archive enables ancillary or unclassified services; use component-scoped migration."))
    if declared_features is not None and (
        not isinstance(declared_features, list)
        or any(not isinstance(feature, str) for feature in declared_features)
        or len(declared_features) != len(set(declared_features))
        or set(declared_features) != native_features
    ):
        raise ValidationError(_("Backup feature manifest differs from the inspected native archive."))
    return tuple(name for name in WEB_ONLY_VIRTUALMIN_FEATURES if name in native_features)
