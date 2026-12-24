"""
System Settings service layer for PRAHO Platform
Centralized configuration management with Redis caching and type safety.
"""

from __future__ import annotations

import decimal
import ipaddress
import json
import logging
import re
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any, ClassVar, Final, cast

from django.conf import settings as django_settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils.translation import gettext_lazy as _

from apps.common.operator import operator_country
from apps.common.security_decorators import (
    atomic_with_retry,
    audit_service_call,
    monitor_performance,
)
from apps.common.types import Err, Ok, Result

from .catalog import CATALOG_BY_KEY, is_sensitive_key, validation_rules_for_key
from .catalog import DEFAULTS as CATALOG_DEFAULTS
from .models import SystemSetting

ADMIN_CIDRS_KEY: Final = "infrastructure.node_admin_allowed_cidrs"
EGRESS_CIDRS_KEY: Final = "infrastructure.platform_egress_cidrs"
# Locked and judged together: the egress networks must stay inside the admin allowlist (ADR-0073).
NETWORK_PAIR_KEYS: Final = (ADMIN_CIDRS_KEY, EGRESS_CIDRS_KEY)

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)


def _network_covered(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    allowed: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    for candidate in allowed:
        if isinstance(network, ipaddress.IPv4Network) and isinstance(candidate, ipaddress.IPv4Network):
            if network.subnet_of(candidate):
                return True
        elif (
            isinstance(network, ipaddress.IPv6Network)
            and isinstance(candidate, ipaddress.IPv6Network)
            and network.subnet_of(candidate)
        ):
            return True
    return False


# Context-local no-row previews reuse consumers without altering other requests or tasks.
_DEPLOYMENT_READ_KEYS: ContextVar[frozenset[str]] = ContextVar("deployment_read_keys", default=frozenset())

# Type alias for setting values
SettingValue = str | int | bool | Decimal | list[Any] | dict[str, Any] | None

# Settings validation constants
SETTING_KEY_MIN_PARTS = 2  # category.name
SETTING_KEY_MAX_PARTS = 3  # category.section.name (e-Factura namespace)

# Registry defaults are cached briefly so a later row creation becomes visible fast
DEFAULT_FALLBACK_CACHE_TIMEOUT = 300

# Distinguishes "cached None" from a cache miss; never stored, only used as cache.get default
_CACHE_MISS: Final = object()

_TRUTHY_STRINGS: Final = frozenset({"true", "1", "on", "yes"})
_FALSY_STRINGS: Final = frozenset({"false", "0", "off", "no", ""})


@dataclass
class SettingUpdate:
    """📝 Data structure for setting update operations"""

    key: str
    value: Any
    user_id: int | None = None
    reason: str | None = None


@dataclass
class SettingValidationError:
    """🚨 Setting validation error details"""

    key: str
    field: str
    message: str
    code: str


@dataclass
class ChangeSetConflict:
    """⚠️ Change-set entry whose baseline no longer matches the database"""

    key: str
    server_updated_at: str | None


@dataclass
class ChangeSetError:
    """🚨 Aggregate failure of a change-set application"""

    code: str  # "empty" | "validation" | "conflict"
    errors: list[SettingValidationError] = field(default_factory=list)
    conflicts: list[ChangeSetConflict] = field(default_factory=list)


@dataclass
class ChangeSetOutcome:
    """✅ Applied change set — fresh rows for the UI to rebaseline on"""

    change_set_id: str
    settings: dict[str, SystemSetting | None]


class SettingsService:
    """⚙️ Centralized settings management with caching and validation"""

    # Cache configuration
    CACHE_PREFIX: ClassVar[str] = "praho_setting"
    CACHE_TIMEOUT: ClassVar[int] = 3600  # 1 hour
    CACHE_VERSION: ClassVar[int] = 1

    # Single source of truth: the settings catalog (ADR-0042)
    DEFAULT_SETTINGS: ClassVar[dict[str, Any]] = dict(CATALOG_DEFAULTS)

    # Zero cannot represent a usable attempt or blocking operation budget.
    # Keep this guard scoped: other settings deliberately use zero to disable retries,
    # expire caches, or deny requests, and deployment-owned fallbacks remain separate.
    _POSITIVE_OPERATIONAL_INTEGER_KEYS: ClassVar[frozenset[str]] = frozenset(
        {
            "billing.efactura_api_max_retries",
            "customers.task_soft_time_limit",
            "customers.task_time_limit",
            "infrastructure.health_check_timeout_seconds",
            "infrastructure.network_probe_timeout_seconds",
            "orders.task_time_limit",
            "provisioning.ssh_timeout",
            "provisioning.sudo_command_timeout",
            "provisioning.task_soft_time_limit",
            "provisioning.task_time_limit",
            "virtualmin.max_retries",
        }
    )

    @classmethod
    def _get_cache_key(cls, key: str) -> str:
        """Generate cache key for setting"""
        return f"{cls.CACHE_PREFIX}:{key}"

    @classmethod
    def _get_cache_token_key(cls, key: str) -> str:
        """Keep invalidation tokens in a namespace separate from setting values."""
        return f"{cls.CACHE_PREFIX}_token:{key}"

    @classmethod
    @monitor_performance()
    def get_setting(cls, key: str, default: Any = None) -> SettingValue:
        """
        🔍 Get setting value with caching

        Args:
            key: Setting key (e.g., 'billing.proforma_validity_days')
            default: Default value if setting not found

        Returns:
            Setting value or default
        """
        # Shared cache entries describe committed state. Transactions must read
        # their own writes and must never publish values that could roll back.
        # Signal invalidation remains deferred until commit for other readers.
        use_cache = transaction.get_connection(SystemSetting.objects.db).get_autocommit()
        cache_key = cls._get_cache_key(key)
        if use_cache:
            cached_value = cache.get(cache_key, _CACHE_MISS, version=cls.CACHE_VERSION)
            if cached_value is not _CACHE_MISS:
                logger.debug("✅ [Settings] Cache hit for key: %s", key)
                return cast("SettingValue", cached_value)

        token_key = cls._get_cache_token_key(key)
        t0: object = None
        if use_cache:
            t0 = cache.get_or_set(token_key, uuid.uuid4().hex, timeout=None, version=cls.CACHE_VERSION)
        # Seed a nonexpiring token so eviction or a cache-wide clear cannot recreate a None -> None ABA.
        # W's token before t0 means W committed before this DB read, which sees the new value.
        # Between t0 and t1, R deletes its publication if the token changed or is missing;
        # after t1, W's subsequent delete removes it.
        try:
            setting = SystemSetting.objects.get(key=key)
        except SystemSetting.DoesNotExist:
            fallback_value = cls.DEFAULT_SETTINGS.get(key, default)
            if use_cache:
                cache.set(cache_key, fallback_value, timeout=DEFAULT_FALLBACK_CACHE_TIMEOUT, version=cls.CACHE_VERSION)
                t1 = cache.get(token_key, version=cls.CACHE_VERSION)
                if t1 is None or t1 != t0:
                    cache.delete(cache_key, version=cls.CACHE_VERSION)
            logger.warning("⚠️ [Settings] Using default for missing key: %s", key)
            return cast("SettingValue", fallback_value)

        if setting.is_sensitive:
            logger.debug("⚡ [Settings] Database hit for key: %s (sensitive, not cached)", key)
            return setting.get_typed_value()

        value = setting.get_typed_value()
        if use_cache:
            cache.set(cache_key, value, timeout=cls.CACHE_TIMEOUT, version=cls.CACHE_VERSION)
            t1 = cache.get(token_key, version=cls.CACHE_VERSION)
            if t1 is None or t1 != t0:
                cache.delete(cache_key, version=cls.CACHE_VERSION)
        logger.debug("⚡ [Settings] Database hit for key: %s (cache enabled: %s)", key, use_cache)
        return value

    @classmethod
    def get_stored_setting(cls, key: str) -> SettingValue:
        """Read only the stored row, without consulting catalog defaults or their cache."""
        if key in _DEPLOYMENT_READ_KEYS.get():
            return None
        try:
            setting = SystemSetting.objects.get(key=key)
        except SystemSetting.DoesNotExist:
            return None
        return setting.get_typed_value()

    @classmethod
    def _is_sensitive_key(cls, key: str) -> bool:
        """Catalog-flag sensitivity (name-pattern fallback for unknown ad-hoc keys)"""
        return is_sensitive_key(key)

    @classmethod
    def _coerce_value(cls, key: str, data_type: str, value: Any) -> Any:  # noqa: C901, PLR0911, PLR0912  # Canonical per-type coercion table
        """
        🔬 Coerce raw input to the canonical Python value for data_type.

        Strict on purpose: bool is not an integer, decimals must be finite,
        lists must parse to lists. Raises ValidationError with a clear message.
        """
        if data_type == "boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in _TRUTHY_STRINGS:
                    return True
                if lowered in _FALSY_STRINGS:
                    return False
            raise ValidationError(_("%(key)s: value must be a boolean") % {"key": key})
        if data_type == "integer":
            if isinstance(value, bool):
                raise ValidationError(_("%(key)s: value must be an integer, not a boolean") % {"key": key})
            if isinstance(value, int):
                return value
            if isinstance(value, str):
                try:
                    return int(value.strip())
                except ValueError as e:
                    raise ValidationError(_("%(key)s: value must be an integer") % {"key": key}) from e
            raise ValidationError(_("%(key)s: value must be an integer") % {"key": key})
        if data_type == "decimal":
            if isinstance(value, bool):
                raise ValidationError(_("%(key)s: value must be a decimal number") % {"key": key})
            try:
                decimal_value = Decimal(str(value).strip())
            except decimal.InvalidOperation as e:
                raise ValidationError(_("%(key)s: value must be a decimal number") % {"key": key}) from e
            if not decimal_value.is_finite():
                raise ValidationError(_("%(key)s: decimal value must be finite") % {"key": key})
            return decimal_value
        if data_type in ("list", "json"):
            parsed = _safe_json_loads(value) if isinstance(value, str) else value
            if data_type == "list" and not isinstance(parsed, list):
                raise ValidationError(_("%(key)s: value must be a JSON list") % {"key": key})
            rules = validation_rules_for_key(key)
            if data_type == "list" and rules.get("item_type") == "integer":
                integer_items: list[int] = []
                for item in parsed:
                    if isinstance(item, bool):
                        raise ValidationError(_("%(key)s: list values must be integers") % {"key": key})
                    if isinstance(item, int):
                        integer_items.append(item)
                        continue
                    if isinstance(item, str):
                        try:
                            integer_items.append(int(item.strip()))
                            continue
                        except ValueError:
                            pass
                    raise ValidationError(_("%(key)s: list values must be integers") % {"key": key})
                return integer_items
            return parsed
        # string
        if not isinstance(value, str):
            raise ValidationError(_("%(key)s: value must be a string") % {"key": key})
        # Surrounding whitespace is never meaningful in a setting and breaks exact comparisons
        return value.strip()

    @classmethod
    def _validation_rules_for(cls, setting: SystemSetting) -> dict[str, Any]:
        """Catalog-owned validation rules (the model's validation_rules field is retired)"""
        return validation_rules_for_key(setting.key)

    @classmethod
    def _apply_rules(cls, key: str, rules: dict[str, Any], value: Any) -> None:
        """📏 Enforce min/max/choices/pattern rules against a coerced value"""
        if not rules:
            return
        minimum = rules.get("min")
        if minimum is not None and isinstance(value, int | Decimal) and value < Decimal(str(minimum)):
            raise ValidationError(_("%(key)s: value must be at least %(min)s") % {"key": key, "min": minimum})
        maximum = rules.get("max")
        if maximum is not None and isinstance(value, int | Decimal) and value > Decimal(str(maximum)):
            raise ValidationError(_("%(key)s: value must be at most %(max)s") % {"key": key, "max": maximum})
        choices = rules.get("choices")
        if choices is not None and value not in choices:
            raise ValidationError(
                _("%(key)s: value must be one of %(choices)s") % {"key": key, "choices": ", ".join(map(str, choices))}
            )
        pattern = rules.get("pattern")
        if pattern is not None and isinstance(value, str) and re.fullmatch(pattern, value) is None:
            raise ValidationError(_("%(key)s: value does not match the required pattern") % {"key": key})
        mapping_value_type = rules.get("mapping_value_type")
        if mapping_value_type == "integer" and (
            not isinstance(value, dict)
            or any(not isinstance(item, int) or isinstance(item, bool) for item in value.values())
        ):
            raise ValidationError(_("%(key)s: all JSON object values must be integers") % {"key": key})
        cls._apply_list_rules(key, rules, value)

    @classmethod
    def _apply_list_rules(cls, key: str, rules: dict[str, Any], value: Any) -> None:
        """📏 Enforce list-shape rules (size, item type/bounds, uniqueness, order)"""
        min_items = rules.get("min_items")
        if min_items is not None and isinstance(value, list) and len(value) < int(min_items):
            raise ValidationError(
                _("%(key)s: list must contain at least %(min_items)s item(s)") % {"key": key, "min_items": min_items}
            )
        item_type = rules.get("item_type")
        if item_type == "string" and (not isinstance(value, list) or any(not isinstance(item, str) for item in value)):
            raise ValidationError(_("%(key)s: list values must be strings") % {"key": key})
        if item_type == "integer" and (
            not isinstance(value, list) or any(not isinstance(item, int) or isinstance(item, bool) for item in value)
        ):
            raise ValidationError(_("%(key)s: list values must be integers") % {"key": key})
        item_choices = rules.get("item_choices")
        if item_choices is not None and isinstance(value, list) and any(item not in item_choices for item in value):
            raise ValidationError(
                _("%(key)s: list values must be among %(choices)s")
                % {"key": key, "choices": ", ".join(map(str, item_choices))}
            )
        if rules.get("item_format") == "ip_network" and isinstance(value, list):
            for item in value:
                if not cls._is_specific_ip_network(item):
                    raise ValidationError(
                        _("%(key)s: '%(item)s' is not an IP address or network with no host bits set")
                        % {"key": key, "item": item}
                    )
        item_minimum = rules.get("item_min")
        if item_minimum is not None and isinstance(value, list) and any(item < int(item_minimum) for item in value):
            raise ValidationError(
                _("%(key)s: list values must be at least %(item_min)s") % {"key": key, "item_min": item_minimum}
            )
        if (
            rules.get("unique_items")
            and isinstance(value, list)
            and any(item in value[:index] for index, item in enumerate(value))
        ):
            raise ValidationError(_("%(key)s: list values must be unique") % {"key": key})
        order = rules.get("order")
        if order == "descending" and isinstance(value, list) and value != sorted(value, reverse=True):
            raise ValidationError(_("%(key)s: list values must be in descending order") % {"key": key})

    @staticmethod
    def _is_specific_ip_network(item: object) -> bool:
        """An address or a strict network (no host bits), never the catch-all /0."""
        if not isinstance(item, str) or item != item.strip() or not item:
            return False
        try:
            network = ipaddress.ip_network(item, strict=True)
        except ValueError:
            return False
        return network.prefixlen > 0

    @classmethod
    def _validation_error(cls, key: str, exc: ValidationError) -> SettingValidationError:
        """Convert a Django ValidationError into the service error dataclass"""
        message = str(exc.message_dict) if hasattr(exc, "message_dict") else "; ".join(exc.messages)
        return SettingValidationError(key=key, field="value", message=message, code="validation_error")

    @classmethod
    def _currency_switch_guard(cls, key: str, value: Any) -> SettingValidationError | None:
        from apps.billing.currency_policy import validate_currency_switch  # noqa: PLC0415  # ADR-0007

        try:
            validate_currency_switch(value)
        except (ValidationError, ValueError, AttributeError) as exc:
            return SettingValidationError(key=key, field="value", message=str(exc), code="switch_blocked")
        return None

    @classmethod
    def _hosting_dns_guard(cls, key: str, value: Any) -> SettingValidationError | None:
        from apps.provisioning.account_hostname_config import setting_refusal  # noqa: PLC0415  # ADR-0007

        refusal = setting_refusal(key, value)
        if refusal is None:
            return None
        code, message = refusal
        return SettingValidationError(key=key, field="value", message=message, code=code)

    @classmethod
    def _semantic_guard(cls, key: str, value: Any) -> SettingValidationError | None:
        """Refusals that depend on live system state, not on the value's shape.

        Catalog rules answer "is this well-formed for this key". A few keys also
        depend on what the system is currently doing — whether work is in flight,
        whether the integration being selected is even usable. That question can
        only be asked against live state, so it is asked here.

        Here specifically, and not in a view: this is the one write chokepoint every
        caller reaches, single-key and change-set alike, so the guard cannot be
        sidestepped by the admin, a management command, a data migration or a direct
        service call. It runs inside the caller's transaction, on the normalised value
        and after the setting's row lock is held, so two operators racing the same
        switch cannot both be told yes.
        """
        keyed_guard = cls._currency_switch_guard if key == "billing.default_currency" else None
        if key.startswith("dns.account_"):
            keyed_guard = cls._hosting_dns_guard
        if keyed_guard is not None:
            return keyed_guard(key, value)
        if key != "billing.invoice_issuer":
            return None

        from apps.billing.issuers.base import (  # noqa: PLC0415  # ADR-0007
            get_registered_issuers,
            issuer_serves_operator,
        )
        from apps.billing.issuers.policy import can_switch_invoice_issuer  # noqa: PLC0415  # ADR-0007

        target = str(value or "").strip()
        if not issuer_serves_operator(target):
            # Refusing here is what lets `default_issuer_provider()` stay non-raising
            # inside the payment-convergence transaction: an unknown issuer, or one bound
            # to another country, never reaches storage, so it never has to be survived at read time.
            available = [name for name in get_registered_issuers() if issuer_serves_operator(name)]
            return SettingValidationError(
                key=key,
                field="value",
                message=f"Invoice issuer '{target}' is not available. Available: {', '.join(available)}.",
                code="unknown_issuer",
            )

        if target == str(cls.get_setting(key, "") or "").strip():
            # Re-saving the current value is not a switch. Running the preflight on it
            # would let unrelated in-flight work block an unrelated settings save.
            return None

        # `probe_provider=False` is load-bearing: this runs inside `update_setting`'s
        # retrying atomic block, and a credential probe here would hold row locks
        # across a SmartBill HTTP call and re-issue it on every retry.
        outcome = can_switch_invoice_issuer(target, probe_provider=False)
        if isinstance(outcome, Err):
            return SettingValidationError(
                key=key,
                field="value",
                message=" ".join(f"{blocker.reason}: {blocker.detail}" for blocker in outcome.error),
                code="switch_blocked",
            )
        return None

    @classmethod
    def _normalise_and_check(
        cls, key: str, data_type: str, rules: dict[str, Any], value: Any
    ) -> Result[Any, SettingValidationError]:
        """Coerce and normalise ``value``, then run the semantic guard and the catalog rules on it.

        The guard judges the value that would be stored, never the raw input, so a padded
        " smartbill " is the same question as "smartbill". It runs after the row lock
        (a missing row is arbitrated by the creation savepoint, and a lost create race
        comes back through the locked path), and before the catalog rules so a typo in an
        issuer name still reports ``unknown_issuer`` rather than a bare "not one of".
        """
        try:
            coerced = cls._coerce_value(key, data_type, value)
        except ValidationError as e:
            return Err(cls._validation_error(key, e))
        guard = cls._semantic_guard(key, coerced)
        if guard is not None:
            return Err(guard)
        try:
            cls._apply_rules(key, rules, coerced)
        except ValidationError as e:
            return Err(cls._validation_error(key, e))
        return Ok(coerced)

    @classmethod
    def _write_setting_locked(  # noqa: PLR0911, PLR0913  # Distinct validation/conflict outcomes; keyword-only write context
        cls,
        key: str,
        value: Any,
        *,
        user_id: int | None = None,
        reason: str | None = None,
        change_set_id: str | None = None,
        require_absent_on_create: bool = False,
        pending: dict[str, object] | None = None,
    ) -> Result[SystemSetting, SettingValidationError]:
        """
        🔒 Write one setting under row lock. The caller owns the enclosing transaction.

        ``pending`` is the rest of a change set: a paired setting is judged against the
        values the whole set leaves behind, not the ones it is replacing.

        No retry decorator and no broad exception handling here — callers decide
        retry and rollback policy. Creation happens inside a savepoint so a lost
        create race cannot poison the caller's transaction.
        """
        if key in NETWORK_PAIR_KEYS:
            # Both rows of the pair, in key order, before either is read: the same order the change set uses.
            cls._lock_network_pair()
        try:
            setting = SystemSetting.objects.select_for_update(of=("self",)).get(key=key)
        except SystemSetting.DoesNotExist:
            definition = CATALOG_BY_KEY.get(key)
            data_type = definition.data_type if definition else cls._infer_data_type(value)
            # Catalog rules apply on the FIRST write too — the creation branch
            # must not persist an out-of-range value just because the row did
            # not exist yet (review of #377).
            normalised = cls._normalise_and_check(key, data_type, validation_rules_for_key(key), value)
            if isinstance(normalised, Err):
                return normalised
            coerced = normalised.value
            if pair_refusal := cls._network_pair_guard(key, coerced, pending):
                return Err(pair_refusal)
            try:
                with transaction.atomic():
                    setting = SystemSetting(
                        key=key,
                        name=cls._generate_name_from_key(key),
                        description=f"System setting: {key}",
                        category=key.split(".", maxsplit=1)[0] if "." in key else "system",
                        data_type=data_type,
                        value=cls._prepare_value_for_json(coerced, data_type),
                        default_value=cls._prepare_value_for_json(cls.DEFAULT_SETTINGS.get(key, coerced), data_type),
                        # Stamp sensitivity BEFORE the first save so the initial write
                        # is encrypted and never enters the cache as a plain value.
                        is_sensitive=cls._is_sensitive_key(key),
                    )
                    setting._audit_context = {
                        "user_id": user_id,
                        "reason": reason,
                        "change_set_id": change_set_id,
                        "old_value": None,
                        "new_value": "(hidden)" if setting.is_sensitive else str(coerced),
                    }
                    try:
                        setting.full_clean()
                    except ValidationError as e:
                        return Err(cls._validation_error(key, e))
                    setting.save()
            except IntegrityError:
                if require_absent_on_create:
                    return Err(
                        SettingValidationError(
                            key=key,
                            field="baseline",
                            message="Setting was created concurrently",
                            code="create_conflict",
                        )
                    )
                setting = SystemSetting.objects.select_for_update(of=("self",)).get(key=key)
            else:
                cls._log_setting_write(setting, user_id=user_id, reason=reason)
                return Ok(setting)

        # str() forces lazy translation proxies (boolean displays are gettext-lazy) into
        # real strings — raw proxies fail JSON serialization at the audit INSERT.
        old_display = str(setting.get_display_value())
        normalised = cls._normalise_and_check(key, setting.data_type, cls._validation_rules_for(setting), value)
        if isinstance(normalised, Err):
            return normalised
        coerced = normalised.value
        if pair_refusal := cls._network_pair_guard(key, coerced, pending):
            return Err(pair_refusal)

        setting.value = cls._prepare_value_for_json(coerced, setting.data_type)
        setting._audit_context = {
            "user_id": user_id,
            "reason": reason,
            "change_set_id": change_set_id,
            "old_value": old_display,
            "new_value": str(setting.get_display_value()),
        }
        try:
            setting.full_clean()
        except ValidationError as e:
            return Err(cls._validation_error(key, e))
        setting.save(update_fields=["value", "updated_at"])
        cls._log_setting_write(setting, user_id=user_id, reason=reason)
        return Ok(setting)

    @staticmethod
    def _lock_network_pair() -> dict[str, SystemSetting]:
        """Lock the existing rows of the admin and egress pair, in key order.

        A row that does not exist yet holds its catalog default, an empty list. A first write racing
        the other key's first write can then only be refused (an egress needs a non-empty admin list),
        never leave an egress network outside the admin allowlist.
        """
        return {
            row.key: row
            for row in SystemSetting.objects.select_for_update(of=("self",))
            .filter(key__in=NETWORK_PAIR_KEYS)
            .order_by("key")
        }

    @classmethod
    def network_pair_refusal(cls, final: dict[str, object]) -> SettingValidationError | None:
        """The pair as `final` would leave it; a key not in `final` keeps its stored value. Locks both rows."""
        for key in NETWORK_PAIR_KEYS:
            if key in final and (refusal := cls._network_pair_guard(key, final[key], final)):
                return refusal
        return None

    @classmethod
    def _network_pair_guard(
        cls, key: str, value: object, pending: dict[str, object] | None
    ) -> SettingValidationError | None:
        """Platform's egress must stay inside the node admin allowlist (ADR-0073), judged on final values."""
        if key not in NETWORK_PAIR_KEYS:
            return None
        rows = cls._lock_network_pair()

        def final(name: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
            if name == key:
                raw: object = value
            elif pending is not None and name in pending:
                raw = pending[name]
            elif name in rows:
                raw = rows[name].get_typed_value()
            else:
                raw = []
            networks = []
            for item in raw if isinstance(raw, list) else []:
                try:
                    networks.append(ipaddress.ip_network(str(item).strip(), strict=False))
                except ValueError:
                    continue  # Its own key's validation refuses it; this guard judges coverage only.
            return networks

        egress = final(EGRESS_CIDRS_KEY)
        admin = final(ADMIN_CIDRS_KEY)
        outside = [str(network) for network in egress if not _network_covered(network, admin)]
        if outside:
            return SettingValidationError(
                key=key,
                field="value",
                message="Platform egress must stay inside the node admin allowlist: " + ", ".join(outside),
                code="egress_not_admin",
            )
        if not egress and key == EGRESS_CIDRS_KEY:
            from apps.provisioning.node_security_profiles import _SFTP_PROFILES  # noqa: PLC0415  # ADR-0007
            from apps.provisioning.virtualmin_models import VirtualminServer  # noqa: PLC0415  # ADR-0007

            if VirtualminServer.objects.filter(security_policy_version__in=_SFTP_PROFILES).exists():
                return SettingValidationError(
                    key=key,
                    field="value",
                    message="Platform egress is required while any node offers customer SFTP",
                    code="egress_required",
                )
        return None

    @classmethod
    def _log_setting_write(cls, setting: SystemSetting, *, user_id: int | None, reason: str | None) -> None:
        """Log a settings write with sensitive values masked"""
        logger.info(
            "✅ [Settings] Updated setting %s to %s by user %s: %s",
            setting.key,
            setting.get_display_value(),
            user_id or "system",
            reason or "no reason provided",
        )

    @classmethod
    @monitor_performance()
    def get_boolean_setting(cls, key: str, default: bool = False) -> bool:
        """🔄 Get boolean setting with type safety"""
        value = cls.get_setting(key, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() in ("true", "1", "yes", "on")
        return bool(value)

    @classmethod
    @monitor_performance()
    def get_integer_setting(cls, key: str, default: int = 0) -> int:
        """🔢 Get integer setting with type safety and legacy operational budget guards."""
        value = cls.get_setting(key, default)
        try:
            integer_value = int(cast("int | str", value))
        except (ValueError, TypeError):
            logger.warning("⚠️ [Settings] Invalid integer value for %s: %s", key, value)
            return default

        if integer_value <= 0 and key in cls._POSITIVE_OPERATIONAL_INTEGER_KEYS:
            fallback = cast("int", CATALOG_DEFAULTS[key])
            logger.warning(
                "⚠️ [Settings] Ignoring non-positive integer value for %s: %s; using default %s",
                key,
                integer_value,
                fallback,
            )
            return fallback
        return integer_value

    @classmethod
    @monitor_performance()
    def get_decimal_setting(cls, key: str, default: Decimal | None = None) -> Decimal:
        """💰 Get decimal setting with type safety"""
        value = cls.get_setting(key, default)
        try:
            return Decimal(str(value))
        except (ValueError, TypeError, decimal.InvalidOperation):
            logger.warning("⚠️ [Settings] Invalid decimal value for %s: %s", key, value)
            return default or Decimal("0")

    @classmethod
    @monitor_performance()
    def get_list_setting(cls, key: str, default: list[Any] | None = None) -> list[Any]:
        """📋 Get list setting with type safety"""
        value = cls.get_setting(key, default or [])
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, list) else [parsed]
            except json.JSONDecodeError:
                return [value]
        return default or []

    @classmethod
    @atomic_with_retry()
    @audit_service_call("setting_update")
    @monitor_performance()
    def update_setting(
        cls, key: str, value: Any, user_id: int | None = None, reason: str | None = None
    ) -> Result[SystemSetting, SettingValidationError]:
        """
        📝 Update system setting with validation and caching

        Uses select_for_update to prevent race conditions when multiple
        processes try to update the same setting simultaneously.

        Args:
            key: Setting key
            value: New value
            user_id: User making the change
            reason: Reason for the change

        Returns:
            Result with updated setting or validation error
        """
        try:
            return cls._write_setting_locked(key, value, user_id=user_id, reason=reason)
        except Exception as e:
            logger.error("🔥 [Settings] Unexpected error updating %s: %s", key, str(e))
            return Err(
                SettingValidationError(key=key, field="system", message=f"Unexpected error: {e!s}", code="system_error")
            )

    @staticmethod
    def _audit_override_clear(
        row: SystemSetting,
        *,
        user_id: int | None,
        reason: str | None,
        change_set_id: str,
    ) -> None:
        """Persist the attributed transition before deleting the override in the same transaction."""
        from apps.audit.services import AuditService  # noqa: PLC0415  # ADR-0007
        from apps.users.models import User  # noqa: PLC0415  # ADR-0007

        sensitive = row.is_sensitive or CATALOG_BY_KEY[row.key].sensitive
        user = User.objects.filter(pk=user_id).first() if user_id is not None else None
        AuditService.log_simple_event(
            event_type="setting_override_cleared",
            user=user,
            actor_type="user" if user is not None else "system",
            content_object=row,
            description=str(_("Setting override cleared: %(key)s")) % {"key": row.key},
            old_values={"value": "(hidden)" if sensitive else str(row.get_display_value())},
            new_values={"value": "inherited"},
            metadata={
                "setting_key": row.key,
                "reason": reason,
                "change_set_id": change_set_id,
                "is_sensitive": sensitive,
                "inherited": True,
            },
        )

    @classmethod
    @monitor_performance()
    def apply_change_set(  # noqa: C901, PLR0912  # Validation, locking, and write phases in one auditable unit
        cls,
        changes: dict[str, object],
        baselines: dict[str, str | None],
        user_id: int | None = None,
        reason: str | None = None,
        *,
        allow_sensitive_clear: bool = False,
    ) -> Result[ChangeSetOutcome, ChangeSetError]:
        """
        📦 Apply a set of non-sensitive setting changes atomically.

        All-or-nothing: static validation first, then all target rows are locked
        in deterministic key order, baselines are compared under lock (verbatim
        ISO-string comparison against updated_at), and only then are writes made.
        Any failure rolls the whole set back. Sensitive keys are rejected —
        secrets change only through the dedicated credential endpoints.

        Baselines: the server-rendered `updated_at.isoformat()` per key, or None
        when the form was rendered without a database row for that key.
        """
        if not changes:
            return Err(ChangeSetError(code="empty"))

        errors: list[SettingValidationError] = []
        # The values the set leaves behind, as stored: a paired setting is judged on these, never on raw input.
        normalized: dict[str, object] = {}
        for key, value in changes.items():
            if key not in cls.DEFAULT_SETTINGS:
                errors.append(
                    SettingValidationError(key=key, field="key", message="Unknown setting key", code="unknown_key")
                )
                continue
            # Only the dedicated credential endpoint may request a sensitive clear.
            if (
                value is None
                and CATALOG_BY_KEY[key].deployment_fallback
                and (not cls._is_sensitive_key(key) or allow_sensitive_clear)
            ):
                continue
            if cls._is_sensitive_key(key):
                errors.append(
                    SettingValidationError(
                        key=key,
                        field="key",
                        message="Sensitive settings change only through the credential endpoints",
                        code="sensitive_key",
                    )
                )
                continue
            try:
                normalized[key] = cls._coerce_value(key, CATALOG_BY_KEY[key].data_type, value)
            except ValidationError as e:
                errors.append(cls._validation_error(key, e))
        if errors:
            return Err(ChangeSetError(code="validation", errors=errors))

        change_set_id = str(uuid.uuid4())
        applied: dict[str, SystemSetting | None] = {}
        conflicts: list[ChangeSetConflict] = []
        with transaction.atomic():
            sorted_keys = sorted(changes)
            # A set touching either network key also locks the other, so every writer of the pair takes
            # the same global key order.
            lock_keys = sorted(
                set(sorted_keys) | (set(NETWORK_PAIR_KEYS) if set(changes) & set(NETWORK_PAIR_KEYS) else set())
            )
            locked = {
                setting.key: setting
                for setting in SystemSetting.objects.select_for_update(of=("self",))
                .filter(key__in=lock_keys)
                .order_by("key")
            }
            for key in sorted_keys:
                row = locked.get(key)
                baseline = baselines.get(key)
                if row is None:
                    if baseline is not None:
                        conflicts.append(ChangeSetConflict(key=key, server_updated_at=None))
                elif row.is_sensitive and not (
                    allow_sensitive_clear and changes[key] is None and CATALOG_BY_KEY[key].deployment_fallback
                ):
                    errors.append(
                        SettingValidationError(
                            key=key,
                            field="key",
                            message="Sensitive settings change only through the credential endpoints",
                            code="sensitive_key",
                        )
                    )
                elif baseline is None or baseline != row.updated_at.isoformat():
                    conflicts.append(ChangeSetConflict(key=key, server_updated_at=row.updated_at.isoformat()))
            if errors or conflicts:
                transaction.set_rollback(True)
                return Err(
                    ChangeSetError(code="conflict" if conflicts else "validation", errors=errors, conflicts=conflicts)
                )

            for key in sorted_keys:
                if changes[key] is None and CATALOG_BY_KEY[key].deployment_fallback:
                    row = locked.get(key)
                    if row is not None:
                        cls._audit_override_clear(row, user_id=user_id, reason=reason, change_set_id=change_set_id)
                        row.delete()
                    applied[key] = None
                    continue
                result = cls._write_setting_locked(
                    key,
                    changes[key],
                    user_id=user_id,
                    reason=reason,
                    change_set_id=change_set_id,
                    require_absent_on_create=key not in locked,
                    pending=normalized,
                )
                match result:
                    case Ok(setting):
                        applied[key] = setting
                    case Err(error):
                        transaction.set_rollback(True)
                        if error.code == "create_conflict":
                            return Err(
                                ChangeSetError(
                                    code="conflict",
                                    conflicts=[ChangeSetConflict(key=key, server_updated_at=None)],
                                )
                            )
                        return Err(ChangeSetError(code="validation", errors=[error]))

        logger.info(
            "✅ [Settings] Applied change set %s (%d settings) by user %s",
            change_set_id,
            len(applied),
            user_id or "system",
        )
        return Ok(ChangeSetOutcome(change_set_id=change_set_id, settings=applied))

    @classmethod
    def _prepare_value_for_json(cls, value: Any, data_type: str) -> Any:
        """Prepare value for JSON serialization based on data type"""
        if data_type == "decimal" and isinstance(value, Decimal):
            return str(value)
        elif data_type == "decimal" and not isinstance(value, Decimal):
            # Convert to Decimal first, then to string
            return str(Decimal(str(value)))
        return value

    @classmethod
    def _generate_name_from_key(cls, key: str) -> str:
        """Generate human-readable name from setting key"""
        return key.replace("_", " ").replace(".", " - ").title()

    @classmethod
    def _infer_data_type(cls, value: Any) -> str:
        """Infer data type from value"""
        if isinstance(value, bool):
            return "boolean"
        elif isinstance(value, int):
            return "integer"
        elif isinstance(value, float | Decimal):
            return "decimal"
        elif isinstance(value, list):
            return "list"
        elif isinstance(value, dict):
            return "json"
        else:
            return "string"

    @classmethod
    def _clear_setting_cache(cls, key: str) -> None:
        """Invalidate in-flight publications before deleting the cached value."""
        cache.set(cls._get_cache_token_key(key), uuid.uuid4().hex, timeout=None, version=cls.CACHE_VERSION)
        cache_key = cls._get_cache_key(key)
        cache.delete(cache_key, version=cls.CACHE_VERSION)
        logger.debug("🧹 [Settings] Cleared cache for key: %s", key)

    @classmethod
    @monitor_performance()
    def bulk_update_settings(
        cls, updates: list[SettingUpdate], user_id: int | None = None
    ) -> Result[list[SystemSetting], list[SettingValidationError]]:
        """
        📦 Bulk update multiple settings

        Args:
            updates: List of setting updates
            user_id: User making the changes

        Returns:
            Result with updated settings or list of errors
        """
        updated_settings: list[SystemSetting] = []
        errors: list[SettingValidationError] = []

        for update in updates:
            result = cls.update_setting(
                key=update.key, value=update.value, user_id=user_id or update.user_id, reason=update.reason
            )

            match result:
                case Ok(value):
                    updated_settings.append(value)
                case Err(error):
                    errors.append(error)

        if errors:
            return Err(errors)

        logger.info("✅ [Settings] Bulk updated %d settings", len(updated_settings))
        return Ok(updated_settings)

    @classmethod
    @monitor_performance()
    def reset_setting_to_default(
        cls, key: str, user_id: int | None = None
    ) -> Result[SystemSetting, SettingValidationError]:
        """
        🔄 Reset setting to its default value

        Args:
            key: Setting key
            user_id: User making the change

        Returns:
            Result with reset setting or error
        """
        default_value = cls.DEFAULT_SETTINGS.get(key)
        if default_value is None:
            return Err(
                SettingValidationError(
                    key=key, field="default", message=f"No default value defined for setting: {key}", code="no_default"
                )
            )

        return cls.update_setting(key=key, value=default_value, user_id=user_id, reason="Reset to default value")

    @classmethod
    @monitor_performance()
    def get_settings_by_category(cls, category: str) -> dict[str, SettingValue]:
        """
        📂 Get all settings for a specific category

        Args:
            category: Setting category (e.g., 'billing')

        Returns:
            Dictionary of setting key -> value
        """
        try:
            settings = SystemSetting.objects.filter(category=category).select_related()
            result = {}

            for setting in settings:
                result[setting.key] = setting.get_typed_value()

            # Add any missing defaults for this category
            for key, default_value in cls.DEFAULT_SETTINGS.items():
                if key.startswith(f"{category}.") and key not in result:
                    result[key] = default_value

            logger.debug("📂 [Settings] Retrieved %d settings for category: %s", len(result), category)
            return result

        except Exception as e:
            logger.error("🔥 [Settings] Error getting settings for category %s: %s", category, str(e))
            return {}

    @classmethod
    @monitor_performance()
    def clear_all_cache(cls) -> None:
        """🧹 Clear all settings cache"""
        # Missing catalog rows can have cached defaults too.
        try:
            keys = cls.DEFAULT_SETTINGS.keys() | set(SystemSetting.objects.values_list("key", flat=True))
            cleared_count = 0

            for key in keys:
                cache.set(cls._get_cache_token_key(key), uuid.uuid4().hex, timeout=None, version=cls.CACHE_VERSION)
                cache_key = cls._get_cache_key(key)
                if cache.delete(cache_key, version=cls.CACHE_VERSION):
                    cleared_count += 1

            logger.info("🧹 [Settings] Cleared %d cached settings", cleared_count)

        except Exception as e:
            logger.error("🔥 [Settings] Error clearing cache: %s", str(e))

    @classmethod
    def validate_setting_key(cls, key: str) -> bool:
        """🔍 Validate setting key format"""
        if not key or "." not in key:
            return False

        parts = key.split(".")
        if not (SETTING_KEY_MIN_PARTS <= len(parts) <= SETTING_KEY_MAX_PARTS):
            return False

        category = parts[0]
        return category.isalnum() and all(part.replace("_", "").replace("-", "").isalnum() for part in parts[1:])

    @classmethod
    def get_settings_info(cls) -> dict[str, dict[str, Any]]:
        """📊 Get system settings information for monitoring"""
        try:
            total_settings = SystemSetting.objects.count()
            categories = SystemSetting.objects.values("category").distinct().count()

            # Cache statistics
            cached_keys = 0
            for key in cls.DEFAULT_SETTINGS:
                cache_key = cls._get_cache_key(key)
                if cache.get(cache_key, version=cls.CACHE_VERSION) is not None:
                    cached_keys += 1

            return {
                "database": {
                    "total_settings": total_settings,
                    "categories": categories,
                },
                "cache": {
                    "cached_keys": cached_keys,
                    "cache_timeout": cls.CACHE_TIMEOUT,
                    "cache_prefix": cls.CACHE_PREFIX,
                },
                "defaults": {
                    "total_defaults": len(cls.DEFAULT_SETTINGS),
                },
            }

        except Exception as e:
            logger.error("🔥 [Settings] Error getting settings info: %s", str(e))
            return {}


def get_default_from_email() -> str:
    """Prefer an explicit sender; absent or empty values inherit the deployment."""
    stored = SettingsService.get_stored_setting("company.email_noreply")
    if stored in (None, ""):
        return django_settings.DEFAULT_FROM_EMAIL
    return str(stored)


def get_brand_name() -> str:
    """The name customers see (portal, emails, authenticator apps); PRAHO's own until a deployment sets one."""
    return str(SettingsService.get_setting("company.brand_name") or CATALOG_BY_KEY["company.brand_name"].default)


def get_support_email() -> str:
    """The support address customers are told to write to."""
    return str(SettingsService.get_setting("company.email_support") or "")


def get_default_country() -> str:
    """Initial country for new customers: staff's choice, else the country the operator is established in."""
    stored = SettingsService.get_stored_setting("system.default_country")
    if stored in (None, ""):
        return operator_country()
    return str(stored)


def get_portal_public_base_url() -> str:
    """Where customer links point: staff's own URL, else https:// and the deployment's PORTAL_DOMAIN."""
    stored = SettingsService.get_stored_setting("portal.public_base_url")
    if stored in (None, ""):
        domain = str(getattr(django_settings, "PORTAL_DOMAIN", "") or "").strip()
        return f"https://{domain}" if domain else ""
    return str(stored)


def get_company_legal_name() -> str:
    """The operator's public legal name: staff's own, else the seller name invoices are issued under."""
    stored = SettingsService.get_stored_setting("company.legal_name")
    if stored in (None, ""):
        return str(django_settings.COMPANY_NAME)
    return str(stored)


def _efactura_deployment_value(key: str) -> object:
    """Use the consumer's deployment/default tiers and type conversion without reading a row."""
    from apps.billing.efactura.settings import EFacturaSettings  # noqa: PLC0415  # ADR-0007

    class DeploymentSettings(EFacturaSettings):
        @property
        def settings_service(self) -> None:
            return None

    reader = DeploymentSettings()
    definition = CATALOG_BY_KEY[key]
    if key == "efactura.environment":
        return reader.environment.value
    if definition.data_type == "boolean":
        return reader._get_bool(key, bool(definition.default))
    if definition.data_type == "integer":
        return reader._get_int(key, int(str(definition.default)))
    if definition.data_type == "decimal":
        return reader._get_decimal(key, str(definition.default))
    if definition.data_type == "string":
        return reader._get_string(key, str(definition.default))
    return cast("object", reader._get_setting(key))


# Keys whose consumer resolves its own inheritance: the fallback is what that resolver reads with no row.
_RESOLVED_FALLBACKS: dict[str, Callable[[], object]] = {
    "company.email_noreply": get_default_from_email,
    "company.legal_name": get_company_legal_name,
    "portal.public_base_url": get_portal_public_base_url,
    "system.default_country": get_default_country,
}


def get_deployment_fallback(key: str) -> object:
    """Resolve the same inherited value as the consumer, even while an override exists."""
    oauth_fields = {
        "efactura.oauth.client_id": "client_id",
        "efactura.oauth.client_secret": "client_secret",
    }
    keys = frozenset(oauth_fields) if key in oauth_fields else frozenset({key})
    token = _DEPLOYMENT_READ_KEYS.set(keys)
    try:
        if resolver := _RESOLVED_FALLBACKS.get(key):
            return resolver()
        if key.startswith("efactura.company."):
            from apps.billing.efactura.xml_builder import (  # noqa: PLC0415  # ADR-0007
                _supplier_setting,
                get_supplier_info,
            )

            supplier = get_supplier_info()
            fallbacks: dict[str, str] = {
                "efactura.company.name": supplier.name,
                "efactura.company.cui": supplier.tax_id,
                "efactura.company.registration_number": supplier.registration_number,
                "efactura.company.street": supplier.street,
                "efactura.company.city": supplier.city,
                "efactura.company.postal_code": supplier.postal_code,
                "efactura.company.country_code": supplier.country_code,
                "efactura.company.email": supplier.email,
                "efactura.company.phone": supplier.phone,
                "efactura.company.bank_account": cast("str", getattr(django_settings, "COMPANY_BANK_ACCOUNT", "")),
                "efactura.company.bank_name": cast("str", getattr(django_settings, "COMPANY_BANK_NAME", "")),
            }
            return _supplier_setting(key, fallbacks[key])
        if key in oauth_fields:
            from apps.billing.efactura.client import EFacturaConfig  # noqa: PLC0415  # ADR-0007

            config = EFacturaConfig.from_settings(environment="test")
            return cast("str", getattr(config, oauth_fields[key]))
        if key.startswith("efactura."):
            return _efactura_deployment_value(key)
        # Virtualmin quotas are owned by the selected server, rather than a Django setting.
        return None
    finally:
        _DEPLOYMENT_READ_KEYS.reset(token)


# ===============================================================================
# JSON SECURITY UTILITIES
# ===============================================================================

MAX_JSON_SIZE = 1024 * 1024  # 1MB limit
MAX_JSON_DEPTH = 10  # Prevent stack overflow


def _safe_json_loads(json_string: str) -> Any:
    """🔒 Safely parse JSON with size and depth limits to prevent DoS attacks"""

    # Check size limit
    if len(json_string.encode("utf-8")) > MAX_JSON_SIZE:
        raise ValidationError(_("JSON too large - exceeds 1MB limit"))

    # Parse with depth checking
    def parse_with_depth_check(obj: Any, current_depth: int = 0) -> Any:
        if current_depth > MAX_JSON_DEPTH:
            raise ValidationError(_("JSON too deeply nested"))

        if isinstance(obj, dict):
            return {k: parse_with_depth_check(v, current_depth + 1) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [parse_with_depth_check(item, current_depth + 1) for item in obj]
        else:
            return obj

    try:
        # First parse the JSON normally
        parsed_data = json.loads(json_string)

        # Then check depth recursively
        return parse_with_depth_check(parsed_data)

    except json.JSONDecodeError as e:
        raise ValidationError(_("Invalid JSON format: %(error)s") % {"error": str(e)}) from e
    except RecursionError as e:
        raise ValidationError(_("JSON nesting too deep - exceeds %(depth)s levels") % {"depth": MAX_JSON_DEPTH}) from e
