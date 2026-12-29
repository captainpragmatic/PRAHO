"""
Sync catalog metadata and perform explicitly registered, one-time setting activations.

Ordinary sync preserves overrides; deployment-fallback defaults and retired rows are removed.
--force resets only settings without deployment fallbacks. Activations are one-time.
"""

from __future__ import annotations

import logging
from decimal import DecimalException

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.common.encryption import DecryptionError, EncryptionError, is_encrypted
from apps.common.model_secrets import decrypt_model_secret
from apps.settings.catalog import CATALOG, SettingDef
from apps.settings.models import SettingActivation, SystemSetting
from apps.settings.services import NETWORK_PAIR_KEYS, SettingsService

logger = logging.getLogger(__name__)

# Later foundation consumers register old catalog default -> previously enforced value here.
# Equal pairs can register an activation whose catalog default does not change.
DEFAULT_VALUE_MIGRATIONS: dict[str, tuple[object, object]] = {
    "audit.compliant_score_threshold": (90, 90),
    "audit.high_complexity_filter_threshold": (5, 5),
    "audit.max_files_displayed": (5, 5),
    "audit.max_violations_displayed": (10, 10),
    "audit.partial_score_threshold": (70, 70),
    "audit.webhook_healthy_response_threshold": (300, 300),
    "audit.webhook_max_retry_threshold": (5, 5),
    "audit.webhook_suspicious_retry_threshold": (3, 3),
    "billing.event_grace_period_hours": (24, 24),
    "billing.metering_task_timeout": (300, 60),
    "billing.subscription_grace_period_days": (7, 7),
    "common.cache_timeout_medium": (300, 300),
    "common.cache_timeout_short": (60, 60),
    "common.default_orphans": (3, 3),
    "common.max_header_json_length": (1000, 1000),
    "common.max_summarized_args": (3, 3),
    "common.proximity_line_threshold": (5, 5),
    "common.query_warning_threshold": (10, 10),
    "common.sql_display_limit": (200, 200),
    "common.value_summary_limit": (50, 50),
    # #436: panel certificate trust gate, off until the drill proved issuance.
    "infrastructure.require_trusted_panel_certificate": (False, True),
    "notifications.max_name_length": (100, 200),
    "notifications.max_subject_length": (200, 200),
    "notifications.max_template_size": (102400, 100000),
    "orders.max_payment_failures_before_fail": (3, 3),
    "orders.max_search_query_length": (200, 100),
    "orders.task_time_limit": (900, 900),
    "products.max_json_content_size": (102400, 10000),
    "products.max_price_cents": (10000000000, 100000000),
    "promotions.max_code_generation_attempts": (100, 100),
    "provisioning.cache_timeout": (3600, 3600),
    "provisioning.max_concurrent_health_checks": (5, 10),
    "provisioning.max_error_display": (10, 3),
    "provisioning.max_username_uniqueness_attempts": (10, 1000),
    "provisioning.overall_health_check_timeout": (30, 300),
    "provisioning.ssh_timeout": (30, 30),
    "provisioning.sudo_command_timeout": (60, 60),
    "provisioning.task_soft_time_limit": (600, 600),
    "provisioning.task_time_limit": (1200, 900),
    "security.registration_rate_limit_per_ip": (5, 5),
}
RETIRED_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "billing.alert_cooldown_hours",
        "billing.max_payment_retry_attempts",
        "billing.task_max_retries",
        "billing.task_retry_delay_seconds",
        "common.cache_timeout_long",
        "common.cache_timeout_very_long",
        "efactura.metrics.prefix",
        "efactura.polling.interval_seconds",
        "efactura.polling.stale_submission_hours",
        "efactura.storage.archive_retention_years",
        "efactura.storage.pdf_path",
        "efactura.submission.deadline_days",
        "efactura.submission.deadline_warning_hours",
        "efactura.vat.rate_reduced_1",
        "efactura.vat.rate_reduced_2",
        "efactura.vat.rate_standard",
        "efactura.vat.rate_zero",
        "notifications.max_recipients_per_batch",
        "orders.task_soft_time_limit",
        "provisioning.bulk_operation_threshold",
        "provisioning.health_check_timeout_seconds",
        "provisioning.long_provisioning_threshold_minutes",
        "provisioning.resource_usage_alert_threshold",
        "provisioning.server_overload_threshold",
        "users.credential_max_age_days",
        "users.credential_rotation_retry_limit",
        # Shared-device mode had no caller, so its timeout changed nothing.
        "users.shared_device_timeout_minutes",
        "virtualmin.auth_health_check_interval_seconds",
        "virtualmin.backup_compression_enabled",
        "virtualmin.backup_retention_days",
        "virtualmin.connection_pool_size",
        "virtualmin.hostname",
        "virtualmin.log_retention_days",
        "virtualmin.monitoring_enabled",
        "virtualmin.mysql_enabled",
        "virtualmin.php_version_default",
        "virtualmin.port",
        "virtualmin.postgresql_enabled",
        "virtualmin.ssl_auto_renewal_enabled",
        "virtualmin.ssl_verify",
    }
)
ACTIVATION_VERSION = "wp18-v1"
DEPLOYMENT_FALLBACK_VERSION = "deployment-fallback-v1"

_METADATA_FIELDS = ("name", "description", "help_text", "data_type", "is_sensitive", "is_required", "category")


def _row_defaults(definition: SettingDef) -> dict[str, object]:
    return {
        "name": definition.label,
        "description": definition.help_text or _("System setting: %(key)s") % {"key": definition.key},
        "help_text": definition.help_text,
        "category": definition.group,
        "data_type": definition.data_type,
        "is_sensitive": definition.sensitive,
        "is_required": bool(definition.validation and definition.validation.get("required")),
        "default_value": definition.default,
    }


def _reconcile(setting: SystemSetting, definition: SettingDef, force: bool, rewrite: bool) -> list[str]:
    defaults = _row_defaults(definition)
    dirty_fields: list[str] = []
    unreadable = False
    if (
        setting.is_sensitive
        and not definition.sensitive
        and setting.value is not None
        and is_encrypted(str(setting.value))
    ):
        try:
            setting.value = decrypt_model_secret(setting, "value", str(setting.value))
            dirty_fields.append("value")
        except DecryptionError:
            # One unreadable secret must not stop setup (and every deploy with it). Kept sensitive, since
            # its value is still ciphertext; once it is replaced, the next run finishes the downgrade.
            unreadable = True
            logger.warning(f"⚠️ [Settings] {setting.key}: stored value cannot be decrypted; kept sensitive, replace it")
    if (
        setting.is_sensitive
        and definition.sensitive
        and setting.value not in (None, "")
        and not (isinstance(setting.value, str) and is_encrypted(setting.value))
    ):
        dirty_fields.append("value")  # Left in plaintext by an earlier hook: the save seals it
    for field_name in _METADATA_FIELDS:
        if unreadable and field_name == "is_sensitive":
            continue
        if getattr(setting, field_name) != defaults[field_name]:
            setattr(setting, field_name, defaults[field_name])
            dirty_fields.append(field_name)
    try:
        default_differs = setting.get_typed_default_value() != definition.default
    except DecryptionError:
        default_differs = True  # Unreadable: the catalogue default replaces it
    if default_differs:
        setting.default_value = definition.default
        dirty_fields.append("default_value")
    if (force or rewrite) and setting.value != definition.default:
        setting.value = definition.default
        dirty_fields.append("value")
    if dirty_fields:
        try:
            # Its own savepoint: setup runs as one transaction, and one value that cannot be sealed must
            # not stop it (or the deploy that runs it). The row is left as it was.
            with transaction.atomic():
                setting.save(update_fields=[*dict.fromkeys(dirty_fields), "updated_at"])
        except (EncryptionError, DecryptionError) as refused:
            # DecryptionError includes a keyring that lacks the key: the row waits for the right keys.
            logger.warning(f"⚠️ [Settings] {setting.key}: left as it was, its value cannot be sealed: {refused}")
            return []
    return dirty_fields


def _network_pair_reset_kept(
    key: str, force: bool, kept: set[str] | None, category_filter: str | None, messages: list[str]
) -> set[str] | None:
    """--force resets the node admin allowlist and Platform's egress only together, and only if the result holds.

    Judged once, when the key-ordered loop reaches the first of the pair."""
    if not force or key not in NETWORK_PAIR_KEYS or kept is not None:
        return kept
    final = {
        definition.key: definition.default
        for definition in CATALOG
        if definition.key in NETWORK_PAIR_KEYS and (not category_filter or definition.group == category_filter)
    }
    refusal = SettingsService.network_pair_refusal(final)
    if refusal is None:
        return set()
    messages.append(
        _("  ⚠️ Kept: %(keys)s (%(reason)s)") % {"keys": ", ".join(sorted(final)), "reason": refusal.message}
    )
    return set(final)


def _activation_receipt(key: str, version: str = ACTIVATION_VERSION) -> SettingActivation:
    SettingActivation.objects.get_or_create(key=key, defaults={"version": version})
    return SettingActivation.objects.select_for_update().get(key=key)


def _retained_value_is_effective(setting: SystemSetting, definition: SettingDef) -> bool:
    if setting.value is None:
        return False
    validator = SystemSetting(data_type=definition.data_type)
    try:
        value = setting.get_typed_value()
        # The boolean getter accepts every non-null value via string coercion or bool().
        if definition.data_type == "boolean":
            return True
        # The list getter accepts lists and every string, including non-JSON strings.
        if definition.data_type == "list":
            return isinstance(value, list | str)
        validator._validate_value(value, "value")
    except (ValidationError, ValueError, TypeError, DecimalException, DecryptionError):
        return False  # An unreadable value takes no effect
    return True


def _classify_activation(
    setting: SystemSetting,
    definition: SettingDef,
    transition: tuple[object, object] | None,
    activate: bool,
    messages: list[str],
) -> tuple[bool, bool]:
    if not activate or transition is None:
        return False, False
    if setting.value == transition[0]:
        if setting.value != definition.default:
            messages.append(
                _("  🔄 Rewrote: %(key)s: %(old)s → %(new)s")
                % {"key": definition.key, "old": transition[0], "new": definition.default}
            )
        return True, False
    if _retained_value_is_effective(setting, definition):
        messages.append(_("  ⚠️ Stored value now takes effect: %(key)s") % {"key": definition.key})
        return False, True
    messages.append(_("  ✅ Fallback-only value retained: %(key)s") % {"key": definition.key})
    return False, False


def _activation_alert(retained: dict[str, object], enforced: dict[str, object]) -> None:
    if not retained:
        return
    from apps.audit.models import AuditAlert  # noqa: PLC0415  # ADR-0007

    keys = ", ".join(sorted(retained))
    AuditAlert.objects.create(
        alert_type="data_integrity",
        severity="warning",
        status="active",
        title=_("Settings activation: stored value now takes effect"),
        description=_(
            "The stored value now takes effect for these settings: %(keys)s. "
            "Review the retained configuration; its provenance is unknown."
        )
        % {"keys": keys},
        evidence={"previous_enforced_values": enforced, "retained_values": retained},
        metadata={"activation_version": ACTIVATION_VERSION, "keys": sorted(retained)},
    )
    transaction.on_commit(lambda: logger.warning("⚠️ [Settings] Stored value now takes effect: %s", keys))


def _retire_settings(category_filter: str | None, messages: list[str]) -> None:
    retired = SystemSetting.objects.select_for_update().filter(key__in=RETIRED_SETTING_KEYS).order_by("key")
    if category_filter:
        retired = retired.filter(category=category_filter)
    for setting in retired:
        key = setting.key
        setting.delete()
        messages.append(_("  🗑️ Deleted retired setting: %(key)s") % {"key": key})


def _sync_deployment_fallback(definition: SettingDef, messages: list[str]) -> None:
    """Clean up legacy seeds once; every later stored value is an explicit override."""
    receipt = _activation_receipt(definition.key, version=DEPLOYMENT_FALLBACK_VERSION)
    if receipt.version != DEPLOYMENT_FALLBACK_VERSION:
        # One receipt row per key: a receipt from an earlier activation does not record this clean-up.
        receipt.version = DEPLOYMENT_FALLBACK_VERSION
        receipt.completed_at = None
        receipt.save(update_fields=["version", "completed_at"])
    activate = receipt.completed_at is None
    setting = SystemSetting.objects.select_for_update().filter(key=definition.key).first()
    if setting is not None:
        if activate and setting.value == definition.default:
            setting.delete()
            messages.append(_("  🗑️ Removed deployment-fallback default: %(key)s") % {"key": definition.key})
        else:
            # Neither --force nor a later catalog sync may reset deployment overrides.
            _reconcile(setting, definition, force=False, rewrite=False)
            messages.append(_("  ✅ Retained deployment-fallback override: %(key)s") % {"key": definition.key})
    if activate:
        receipt.completed_at = timezone.now()
        receipt.save(update_fields=["completed_at"])


class Command(BaseCommand):
    help = _("Create missing settings, reconcile metadata and apply registered one-time activations")

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--force", action="store_true", help=_("Also reset values to catalog defaults"))
        parser.add_argument("--category", type=str, help=_("Only sync settings for a specific group"))

    def handle(self, *args: object, **options: object) -> None:
        force = bool(options.get("force", False))
        category_filter = str(options["category"]) if options.get("category") else None
        messages: list[str] = []
        created = updated = unchanged = 0
        retained: dict[str, object] = {}
        enforced: dict[str, object] = {}
        pair_kept: set[str] | None = None  # judged when the loop reaches the pair, keeping the key lock order

        with transaction.atomic():
            _retire_settings(category_filter, messages)

            # Match apply_change_set(): overlapping settings must always lock in key order.
            for definition in sorted(CATALOG, key=lambda item: item.key):
                if category_filter and definition.group != category_filter:
                    continue
                if definition.key in RETIRED_SETTING_KEYS:
                    raise CommandError(_("Retired setting is still in the catalog: %(key)s") % {"key": definition.key})

                if definition.deployment_fallback:
                    _sync_deployment_fallback(definition, messages)
                    continue

                transition = DEFAULT_VALUE_MIGRATIONS.get(definition.key)
                receipt = _activation_receipt(definition.key) if transition is not None else None
                activate = receipt is not None and receipt.completed_at is None
                if transition is not None and transition[1] != definition.default:
                    raise CommandError(
                        _("Activation default disagrees with the catalog: %(key)s") % {"key": definition.key}
                    )

                setting, was_created = SystemSetting.objects.select_for_update().get_or_create(
                    key=definition.key,
                    defaults={**_row_defaults(definition), "value": definition.default},
                )
                rewrite, effective = _classify_activation(
                    setting, definition, transition, activate and not was_created and not force, messages
                )
                if effective:
                    retained[definition.key] = "(hidden)" if definition.sensitive else setting.value
                    enforced[definition.key] = definition.default

                pair_kept = _network_pair_reset_kept(definition.key, force, pair_kept, category_filter, messages)
                row_force = force and definition.key not in (pair_kept or set())
                if was_created:
                    created += 1
                    messages.append(_("  ✅ Created: %(key)s") % {"key": definition.key})
                else:
                    dirty_fields = _reconcile(setting, definition, row_force, rewrite)
                    if dirty_fields:
                        updated += 1
                        messages.append(
                            _("  🔄 Reconciled: %(key)s (%(fields)s)")
                            % {"key": definition.key, "fields": ", ".join(dirty_fields)}
                        )
                    else:
                        unchanged += 1
                if activate and receipt is not None:
                    receipt.completed_at = timezone.now()
                    receipt.save(update_fields=["completed_at"])

            _activation_alert(retained, enforced)

        self.stdout.write(self.style.SUCCESS(_("🚀 Syncing system settings with the catalog...")))
        for message in messages:
            self.stdout.write(message)
        self.stdout.write(self.style.SUCCESS(_("\n📊 Sync summary:")))
        self.stdout.write(_("  • Created: %(count)s") % {"count": created})
        self.stdout.write(_("  • Reconciled: %(count)s") % {"count": updated})
        self.stdout.write(_("  • Unchanged: %(count)s") % {"count": unchanged})
        self.stdout.write(self.style.SUCCESS(_("✅ Settings catalog sync complete!")))
