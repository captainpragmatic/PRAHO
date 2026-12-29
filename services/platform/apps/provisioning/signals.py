"""
Provisioning signals for PRAHO Platform
General service lifecycle management for Romanian hosting compliance.

Includes:
- Service plan creation, updates, and pricing changes
- Service lifecycle events (creation, activation, suspension, termination)
- Server provisioning and resource management
- Service relationships and dependency tracking
- Service group management and coordination
- Service domain binding and DNS management
- Provisioning task automation and monitoring
- Romanian hosting compliance logging

Note: Virtualmin-specific signals are in virtualmin_signals.py
"""

import logging
from typing import Any

from django.db import transaction
from django.db.models.signals import post_delete, post_init, post_save, pre_delete
from django.dispatch import receiver
from django.utils import timezone

from apps.audit.services import (
    AuditContext,
    AuditEventData,
    AuditService,
    actor_context,
)
from apps.audit.switches import audit_signals_disabled
from apps.common.transactions import best_effort_atomic
from apps.settings.services import SettingsService

from .hosted_zone_ownership import save_field_intent
from .models import (
    ProvisioningTask,
    Server,
    Service,
    ServiceDomain,
    ServiceGroup,
    ServicePlan,
    ServicePlanPrice,
    VirtualminAccount,
)
from .security_utils import (
    IdempotencyManager,
    ProvisioningErrorClassifier,
    ProvisioningParametersValidator,
    SecureTaskParameters,
    log_security_event_safe,
    sanitize_log_parameters,
)
from .virtualmin_tasks import VirtualminProvisioningParams, provision_virtualmin_account_async
from .virtualmin_validators import DEFAULT_VIRTUALMIN_TEMPLATE

logger = logging.getLogger(__name__)


@receiver(post_save, sender=ServicePlanPrice)
def audit_service_plan_price(
    sender: type[ServicePlanPrice], instance: ServicePlanPrice, created: bool, **kwargs: Any
) -> None:
    if audit_signals_disabled():
        return
    AuditService.log_simple_event(
        event_type="create" if created else "update",
        content_object=instance,
        description=f"Service plan price {'created' if created else 'updated'}: {instance.service_plan_id}/{instance.currency_id}",
        new_values={
            "currency": instance.currency_id,
            "monthly_price_cents": instance.monthly_price_cents,
            "quarterly_price_cents": instance.quarterly_price_cents,
            "semiannual_price_cents": instance.semiannual_price_cents,
            "annual_price_cents": instance.annual_price_cents,
            "setup_cents": instance.setup_cents,
            "is_active": instance.is_active,
        },
    )


# Constants for magic values used in signal handlers
DEFAULT_TEMPLATE_NAME = DEFAULT_VIRTUALMIN_TEMPLATE

# ===============================================================================
# BUSINESS CONSTANTS
# ===============================================================================

# Module-level defaults for SettingsService fallbacks
_DEFAULT_HIGH_VALUE_PLAN_THRESHOLD_CENTS = 50000  # 500 RON in cents
# Structural constants (not configurable via SettingsService)
ENTERPRISE_DISK_THRESHOLD = 100  # 100 GB threshold for enterprise plans
MAX_SERVICES_WARNING_THRESHOLD = 0.8  # 80% of max services capacity
PRICE_CHANGE_DETECTION_THRESHOLD = 0.01  # Minimum price change detection (1 cent)
SIGNIFICANT_PRICE_CHANGE_PERCENTAGE = 25  # 25% price change threshold for security alerts
CRITICAL_SERVICE_DOWNTIME_THRESHOLD = 5  # 5 minutes critical service downtime

# ===============================================================================
# MODEL LIFECYCLE COVERAGE SIGNALS
# ===============================================================================


def _log_provisioning_model_event(  # Django signal parameters  # noqa: PLR0913  # Business logic parameters
    *,
    event_type: str,
    instance: Any,
    description: str,
    new_values: dict[str, Any] | None = None,
    old_values: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Log lightweight provisioning model lifecycle events."""
    if audit_signals_disabled():
        return

    try:
        event_metadata = {
            "source_app": "provisioning",
            "model_lifecycle": True,
        }
        if metadata:
            event_metadata.update(metadata)

        # Savepoint: a failed audit INSERT must not poison the caller's transaction.
        with transaction.atomic():
            AuditService.log_event(
                AuditEventData(
                    event_type=event_type,
                    content_object=instance,
                    old_values=old_values or {},
                    new_values=new_values or {},
                    description=description,
                ),
                context=actor_context(metadata=event_metadata),
            )
    except Exception as e:
        logger.exception(f"🔥 [Provisioning Lifecycle] Failed to log {event_type}: {e}")


@receiver(post_save, sender=ProvisioningTask)
def audit_provisioning_task_lifecycle(
    sender: type[ProvisioningTask], instance: ProvisioningTask, created: bool, **kwargs: Any
) -> None:
    """Audit lifecycle events for ProvisioningTask model."""
    event_type = "provisioning_task_created" if created else "provisioning_task_updated"
    _log_provisioning_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Provisioning task {instance.id} {'created' if created else 'updated'}",
        new_values={
            "task_id": str(instance.id),
            "service_id": str(instance.service_id),
            "task_type": instance.task_type,
            "status": instance.status,
            "retry_count": instance.retry_count,
        },
        metadata={"model": "ProvisioningTask"},
    )


@receiver(pre_delete, sender=ProvisioningTask)
def audit_provisioning_task_deleted(sender: type[ProvisioningTask], instance: ProvisioningTask, **kwargs: Any) -> None:
    """Audit deletion events for ProvisioningTask model."""
    _log_provisioning_model_event(
        event_type="provisioning_task_deleted",
        instance=instance,
        description=f"Provisioning task {instance.id} deleted",
        old_values={
            "task_id": str(instance.id),
            "service_id": str(instance.service_id),
            "task_type": instance.task_type,
            "status": instance.status,
            "retry_count": instance.retry_count,
        },
        metadata={"model": "ProvisioningTask"},
    )


@receiver(post_save, sender=ServiceGroup)
def audit_service_group_lifecycle(
    sender: type[ServiceGroup], instance: ServiceGroup, created: bool, **kwargs: Any
) -> None:
    """Audit lifecycle events for ServiceGroup model."""
    event_type = "service_group_created" if created else "service_group_updated"
    _log_provisioning_model_event(
        event_type=event_type,
        instance=instance,
        description=f"Service group '{instance.name}' {'created' if created else 'updated'}",
        new_values={
            "group_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "name": instance.name,
            "group_type": instance.group_type,
            "status": instance.status,
        },
        metadata={"model": "ServiceGroup"},
    )


@receiver(pre_delete, sender=ServiceGroup)
def audit_service_group_deleted(sender: type[ServiceGroup], instance: ServiceGroup, **kwargs: Any) -> None:
    """Audit deletion events for ServiceGroup model."""
    _log_provisioning_model_event(
        event_type="service_group_deleted",
        instance=instance,
        description=f"Service group '{instance.name}' deleted",
        old_values={
            "group_id": str(instance.id),
            "customer_id": str(instance.customer_id),
            "name": instance.name,
            "group_type": instance.group_type,
            "status": instance.status,
        },
        metadata={"model": "ServiceGroup"},
    )


# ===============================================================================
# SERVICE PLAN SIGNALS
# ===============================================================================


@receiver(post_save, sender=ServicePlan)
def handle_service_plan_created_or_updated(
    sender: type[ServicePlan], instance: ServicePlan, created: bool, **kwargs: Any
) -> None:
    """
    Handle service plan creation and updates.

    Triggers:
    - Audit logging for plan changes
    - Price change notifications for significant modifications
    - Compliance logging for high-value plans
    - Security alerts for suspicious price changes
    """
    # Check if audit signals are disabled (for testing)
    if audit_signals_disabled():
        return

    try:
        if created:
            # Use helper function for modularity and testability
            _handle_new_service_plan_creation(instance)

        else:
            # Handle plan updates
            update_fields = kwargs.get("update_fields")

            if update_fields:
                # Check for price changes
                if any(
                    field in update_fields
                    for field in ["price_monthly", "price_quarterly", "price_annual", "setup_fee"]
                ):
                    logger.info(f"💰 [ServicePlan] Price change detected for {instance.name}")

                # Check for status changes
                if "is_active" in update_fields:
                    # Savepoint: a failed audit INSERT must not poison the caller's transaction.
                    with transaction.atomic():
                        AuditService.log_event(
                            AuditEventData(
                                event_type="service_plan_status_changed",
                                content_object=instance,
                                new_values={"is_active": instance.is_active},
                                description=f"Service plan '{instance.name}' status changed to {'active' if instance.is_active else 'inactive'}",
                            ),
                            context=AuditContext(
                                actor_type="system",
                                metadata={
                                    "source_app": "provisioning",
                                    "compliance_event": True,
                                    "status_change": True,
                                },
                            ),
                        )

    except Exception as e:
        logger.exception(f"🔥 [ServicePlan] Failed to process plan signals: {e}")


# ===============================================================================
# SERVICE LIFECYCLE SIGNALS
# ===============================================================================


@receiver(post_save, sender=Service)
def audit_service_lifecycle_events(sender: type[Service], instance: Service, created: bool, **kwargs: Any) -> None:
    """
    Audit service lifecycle events for Romanian compliance and operational tracking.

    Logs:
    - Service creation, activation, suspension, and termination
    - Plan changes and pricing updates
    - Status changes and administrative actions
    - Customer relationship changes
    """
    # Check if audit signals are disabled (for testing)
    if audit_signals_disabled():
        return

    try:
        if created:
            # Use helper function for modularity and testability
            _handle_new_service_creation(instance)

        else:
            # Handle service updates. The caller's fields, not the ownership fence's SQL subset.
            update_fields = save_field_intent(instance, kwargs.get("update_fields"))

            if update_fields and "status" in update_fields:
                # Log status change
                # Savepoint: a failed audit INSERT must not poison the caller's transaction.
                with transaction.atomic():
                    AuditService.log_event(
                        AuditEventData(
                            event_type="service_status_changed",
                            content_object=instance,
                            new_values={"status": instance.status},
                            description=f"Service '{instance.service_name}' status changed to {instance.status}",
                        ),
                        context=AuditContext(
                            actor_type="system",
                            metadata={
                                "source_app": "provisioning",
                                "compliance_event": True,
                                "service_lifecycle": True,
                                "status_change": True,
                                "customer_id": str(instance.customer.id),
                                "requires_billing_update": instance.status in ["suspended", "terminated"],
                            },
                        ),
                    )

    except Exception as e:
        logger.exception(f"🔥 [Service] Failed to audit service lifecycle: {e}")


@receiver(post_save, sender=Service)
def handle_service_virtualmin_reconciliation(
    sender: type[Service], instance: Service, created: bool, **kwargs: Any
) -> None:
    """
    Queue Virtualmin state reconciliation on Service status changes.

    Deliberately SEPARATE from the audit handler: hosting propagation is
    business logic, not auditing, so it must not be silenced by
    DISABLE_AUDIT_SIGNALS, and it must not die when audit logging does
    (#325 defect 7 — the provisioning trigger used to live inside the audit
    handler).

    Reconcile-not-command: the task reads the COMMITTED Service+account
    state and converges Virtualmin to it, so stale commands and
    multi-transition ordering races cannot occur; duplicate enqueues are
    harmless. Enqueue happens on_commit so work for a rolled-back transition
    never runs. That does not assume an open atomic: a caller saving in
    autocommit has already committed, and on_commit then runs immediately.
    Either way the task only ever sees committed state.
    """
    if kwargs.get("raw"):
        return  # loaddata fixtures must never trigger real provisioning

    update_fields = save_field_intent(instance, kwargs.get("update_fields"))
    # A bare save() (update_fields=None) cannot prove status did NOT change —
    # reconciliation is idempotent and on_commit, so err on running it.
    status_changed = created or update_fields is None or "status" in update_fields
    if not status_changed:
        return

    service_id = str(instance.pk)

    def _enqueue() -> None:
        with best_effort_atomic(logger=logger, scope="Provisioning", message="Reconciliation enqueue failed"):
            from apps.provisioning.virtualmin_tasks import (  # noqa: PLC0415  # ADR-0007
                reconcile_virtualmin_service_state_async,
            )

            reconcile_virtualmin_service_state_async(service_id)

    transaction.on_commit(_enqueue)


# ===============================================================================
# SERVER MANAGEMENT SIGNALS
# ===============================================================================


@receiver(post_save, sender=Server)
def audit_server_management_events(sender: type[Server], instance: Server, created: bool, **kwargs: Any) -> None:
    """
    Audit server management events for infrastructure tracking and compliance.

    Logs server creation, configuration changes, and capacity monitoring.
    """
    # Check if audit signals are disabled (for testing)
    if audit_signals_disabled():
        return

    try:
        if created:
            # Use helper function for modularity and testability
            _handle_new_server_creation(instance)

        else:
            # Handle server updates
            update_fields = kwargs.get("update_fields")

            # When save() is called without update_fields, we need to detect changes differently
            # For now, let's log any server update that's not creation
            if update_fields is None or (update_fields and "status" in update_fields):
                # Always log status changes since we can't easily detect field changes in signals
                # Savepoint: a failed audit INSERT must not poison the caller's transaction.
                with transaction.atomic():
                    AuditService.log_event(
                        AuditEventData(
                            event_type="server_status_changed",
                            content_object=instance,
                            new_values={"status": instance.status},
                            description=f"Server '{instance.name}' status changed to {instance.status}",
                        ),
                        context=AuditContext(
                            actor_type="system",
                            metadata={
                                "source_app": "provisioning",
                                "infrastructure_event": True,
                                "server_management": True,
                                "status_change": True,
                                "server_hostname": instance.hostname,
                                "requires_monitoring_update": True,
                            },
                        ),
                    )

                logger.info(f"🖥️ [Server] Status changed: {instance.name} -> {instance.status}")

    except Exception as e:
        logger.exception(f"🔥 [Server] Failed to audit server management: {e}")


# ===============================================================================
# SERVICE DOMAIN SIGNALS
# ===============================================================================


@receiver(post_save, sender=ServiceDomain)
def handle_service_domain_changes(
    sender: type[ServiceDomain], instance: ServiceDomain, created: bool, **kwargs: Any
) -> None:
    """
    Handle service domain binding and DNS management events.

    Triggers provisioning tasks for DNS configuration and SSL certificate management.
    """
    # Check if audit signals are disabled (for testing)
    if audit_signals_disabled():
        return

    try:
        if created:
            # Log domain binding
            # Savepoint: a failed audit INSERT must not poison the caller's transaction.
            with transaction.atomic():
                AuditService.log_event(
                    AuditEventData(
                        event_type="service_domain_bound",
                        content_object=instance,
                        new_values={
                            "domain": instance.full_domain_name,
                            "service_id": str(instance.service.id),
                            "domain_type": instance.domain_type,
                            "ssl_enabled": instance.ssl_enabled,
                            "dns_management": instance.dns_management,
                        },
                        description=f"Domain '{instance.full_domain_name}' bound to service {instance.service.service_name}",
                    ),
                    context=AuditContext(
                        actor_type="system",
                        metadata={
                            "source_app": "provisioning",
                            "service_domain": True,
                            "dns_management": True,
                            "domain_binding": True,
                            "requires_dns_configuration": instance.dns_management,
                            "requires_ssl_provisioning": instance.ssl_enabled,
                        },
                    ),
                )

            logger.info(f"🌐 [ServiceDomain] Bound: {instance.full_domain_name} to {instance.service.service_name}")

    except Exception as e:
        logger.exception(f"🔥 [ServiceDomain] Failed to handle domain changes: {e}")


@receiver(post_save, sender=ServiceDomain)
@receiver(post_delete, sender=ServiceDomain)
def reconcile_hosting_on_domain_binding_change(
    sender: type[ServiceDomain], instance: ServiceDomain, **kwargs: Any
) -> None:
    """Binding or unbinding a domain can change whether its service's hosting is on (ADR-0051).

    Not behind DISABLE_AUDIT_SIGNALS, for the same reason as the Service reconcile receiver:
    this is hosting state, not auditing. Queued on commit so the reconciler reads the
    binding that committed; a lost enqueue is re-found by the divergence sweep.
    """
    if kwargs.get("raw"):
        return

    service_id = str(instance.service_id)

    def _enqueue() -> None:
        try:
            from apps.provisioning.virtualmin_tasks import (  # noqa: PLC0415  # Deferred: avoids circular import
                reconcile_virtualmin_service_state_async,  # Circular: cross-app
            )

            reconcile_virtualmin_service_state_async(service_id)
        except Exception as e:
            logger.exception(f"🔥 [ServiceDomain] Failed to queue a hosting reconcile for {service_id}: {e}")

    transaction.on_commit(_enqueue)


# ===============================================================================
# PROVISIONING TASK SIGNALS
# ===============================================================================


# Provisioning task signals would go here if needed
# Currently handled by the task system itself


# ===============================================================================
# HELPER FUNCTIONS FOR TESTING AND MODULARITY
# ===============================================================================


def _handle_new_service_plan_creation(instance: ServicePlan) -> None:
    """
    Internal helper function for handling new service plan creation.
    Separated for testability and modularity.
    """
    from apps.billing.currency_service import default_selling_currency  # noqa: PLC0415
    from apps.billing.currency_thresholds import get_currency_threshold_cents  # noqa: PLC0415

    # create() keeps values as given until the row is reloaded, so they may still be strings.
    # Read them through their fields, or "45.00" * 100 repeats the text and the comparison raises.
    price_monthly = ServicePlan._meta.get_field("price_monthly").to_python(instance.price_monthly)
    disk_space_gb = ServicePlan._meta.get_field("disk_space_gb").to_python(instance.disk_space_gb)

    # Legacy plan fields are in the default selling currency; explicit retail rows have their own price audit.
    legacy_currency = default_selling_currency()
    # Savepoint: a failed audit INSERT must not poison the caller's transaction.
    with transaction.atomic():
        AuditService.log_event(
            AuditEventData(
                event_type="service_plan_created",
                content_object=instance,
                new_values={
                    "name": instance.name,
                    "plan_type": instance.plan_type,
                    "price_monthly": float(price_monthly),
                    "price_quarterly": float(instance.price_quarterly) if instance.price_quarterly else None,
                    "price_annual": float(instance.price_annual) if instance.price_annual else None,
                    "setup_fee": float(instance.setup_fee) if instance.setup_fee else None,
                    "is_active": instance.is_active,
                    "is_public": instance.is_public,
                },
                description=(
                    f"Service plan '{instance.name}' created with monthly price {instance.price_monthly} {legacy_currency}"
                ),
            ),
            context=AuditContext(
                actor_type="system",
                metadata={
                    "source_app": "provisioning",
                    "compliance_event": True,
                    "pricing_event": True,
                    "currency": legacy_currency,
                    "high_value_plan": price_monthly * 100
                    >= get_currency_threshold_cents(
                        "provisioning.high_value_thresholds_cents",
                        legacy_currency,
                        legacy_threshold=SettingsService.get_integer_setting(
                            "provisioning.high_value_plan_threshold_cents",
                            _DEFAULT_HIGH_VALUE_PLAN_THRESHOLD_CENTS,
                        ),
                    ),
                    "enterprise_plan": bool(disk_space_gb and disk_space_gb >= ENTERPRISE_DISK_THRESHOLD),
                },
            ),
        )

    logger.info(f"✅ [ServicePlan] Created plan: {instance.name} at {instance.price_monthly} RON/month")


def _handle_new_server_creation(instance: Server) -> None:
    """
    Internal helper function for handling new server creation.
    Separated for testability and modularity.
    """
    # Log server registration
    # Savepoint: a failed audit INSERT must not poison the caller's transaction.
    with transaction.atomic():
        AuditService.log_event(
            AuditEventData(
                event_type="server_registered",
                content_object=instance,
                new_values={
                    "name": instance.name,
                    "hostname": instance.hostname,
                    "server_type": instance.server_type,
                    "location": instance.location,
                    "capacity": instance.max_services,
                    "status": instance.status,
                },
                description=f"Server '{instance.name}' registered at {instance.hostname}",
            ),
            context=AuditContext(
                actor_type="system",
                metadata={
                    "source_app": "provisioning",
                    "infrastructure_event": True,
                    "server_management": True,
                    "server_hostname": instance.hostname,
                    "server_type": instance.server_type,
                },
            ),
        )

    logger.info(f"🖥️ [Server] Registered: {instance.name} ({instance.hostname}) - {instance.server_type}")


def _handle_new_service_creation(instance: Service) -> None:
    """
    Internal helper function for handling new service creation.
    Separated for testability and modularity.
    """
    from apps.billing.currency_thresholds import get_currency_threshold_cents  # noqa: PLC0415

    # Log service creation
    # Savepoint: a failed audit INSERT must not poison the caller's transaction.
    with transaction.atomic():
        AuditService.log_event(
            AuditEventData(
                event_type="service_created",
                content_object=instance,
                new_values={
                    "service_name": instance.service_name,
                    "domain": instance.domain,
                    "customer_id": str(instance.customer.id),
                    "service_plan_id": str(instance.service_plan.id) if instance.service_plan else None,
                    "billing_cycle": instance.billing_cycle,
                    "price": float(instance.price),
                    "status": instance.status,
                },
                description=f"Service '{instance.service_name}' created for customer {instance.customer.company_name}",
            ),
            context=AuditContext(
                actor_type="system",
                metadata={
                    "source_app": "provisioning",
                    "compliance_event": True,
                    "service_lifecycle": True,
                    "customer_id": str(instance.customer.id),
                    "billing_cycle": instance.billing_cycle,
                    "currency": instance.currency.code,
                    "high_value_service": instance.price * 100
                    >= get_currency_threshold_cents(
                        "provisioning.high_value_thresholds_cents",
                        instance.currency.code,
                        legacy_threshold=SettingsService.get_integer_setting(
                            "provisioning.high_value_plan_threshold_cents",
                            _DEFAULT_HIGH_VALUE_PLAN_THRESHOLD_CENTS,
                        ),
                    ),
                },
            ),
        )

    logger.info(f"✅ [Service] Created: {instance.service_name} for {instance.customer.company_name}")


def _validate_service_for_provisioning(service: Service) -> bool:
    """Check if service requires and is ready for provisioning."""
    if not service.requires_hosting_account():
        logger.info(f"⏭️ [AutoProvisioning] Service {service.service_name} doesn't require hosting account")
        return False
    return True


def _check_existing_virtualmin_account(service: Service) -> bool:
    """Check if service already has a VirtualMin account."""
    if hasattr(service, "virtualmin_account") and service.virtualmin_account:
        logger.info(f"⏭️ [AutoProvisioning] VirtualMin account already exists for {service.service_name}")
        return True
    return False


def _get_and_validate_primary_domain(service: Service) -> str | None:
    """Get and validate primary domain for the service."""
    primary_domain = service.get_primary_domain()
    if not primary_domain:
        logger.warning(f"⚠️ [AutoProvisioning] No primary domain found for service {service.service_name}")
        return None
    return primary_domain


def _validate_provisioning_parameters(service_id_str: str, primary_domain: str) -> tuple[bool, dict[str, str]]:
    """Validate all provisioning parameters."""
    try:
        validated_service_id = ProvisioningParametersValidator.validate_service_id(service_id_str)
        validated_domain = ProvisioningParametersValidator.validate_domain(primary_domain)
        validated_template = ProvisioningParametersValidator.validate_template(DEFAULT_TEMPLATE_NAME)

        return True, {"service_id": validated_service_id, "domain": validated_domain, "template": validated_template}
    except Exception as validation_error:
        logger.error(f"❌ [AutoProvisioning] Parameter validation failed: {validation_error}")
        log_security_event_safe(
            "virtualmin_parameter_validation_failed",
            {"error": str(validation_error), "original_domain": primary_domain},
            service_id_str,
            primary_domain,
        )
        return False, {}


def _handle_idempotency_check(service_id: str, operation_params: dict[str, Any]) -> tuple[bool, str | None]:
    """Handle idempotency check for the operation."""
    idempotency_key = IdempotencyManager.generate_key(service_id, "auto_provision", operation_params)

    is_new, _existing_result = IdempotencyManager.check_and_set(
        idempotency_key, {"status": "in_progress", "started_at": timezone.now().isoformat()}
    )

    if not is_new:
        logger.info(f"⏭️ [AutoProvisioning] Operation already in progress (key: {idempotency_key[:16]}...)")
        return False, idempotency_key

    return True, idempotency_key


def _prepare_secure_parameters(validated_params: dict[str, str]) -> tuple[bool, SecureTaskParameters | None]:
    """Prepare and encrypt secure parameters for the task."""
    raw_params: VirtualminProvisioningParams = {
        "service_id": validated_params["service_id"],
        "domain": validated_params["domain"],
        "username": None,  # Will be generated automatically
        "password": None,  # Will be generated automatically
        "template": validated_params["template"],
        "server_id": None,  # Will be selected automatically by load balancer
    }

    try:
        secure_params = SecureTaskParameters.create(dict(raw_params))
        return True, secure_params
    except Exception as encryption_error:
        logger.error(f"🔥 [AutoProvisioning] Parameter encryption failed: {encryption_error}")
        log_security_event_safe(
            "virtualmin_parameter_encryption_failed",
            {"error": str(encryption_error)},
            validated_params["service_id"],
            validated_params["domain"],
        )
        return False, None


def _schedule_provisioning_task(
    secure_params: SecureTaskParameters, validated_params: dict[str, str]
) -> tuple[bool, str | None]:
    """Schedule the async provisioning task."""
    task_id = None
    with best_effort_atomic(logger=logger, scope="AutoProvisioning", message="Task scheduling failed"):
        task_id = provision_virtualmin_account_async(secure_params)
    if task_id is not None:
        return True, task_id

    log_security_event_safe(
        "virtualmin_task_scheduling_failed",
        {"error": "Task scheduling failed"},
        validated_params["service_id"],
        validated_params["domain"],
    )
    return False, None


def _log_audit_event(service: Service, audit_data: dict[str, Any]) -> None:
    """Log audit event for the provisioning operation."""
    try:
        # Savepoint: a failed audit INSERT must not poison the caller's transaction.
        with transaction.atomic():
            AuditService.log_event(
                AuditEventData(
                    event_type="virtualmin_auto_provisioning_scheduled",
                    content_object=service,
                    new_values={
                        "domain": audit_data["domain"],
                        "task_id": audit_data["task_id"],
                        "service_id": audit_data["service_id"],
                        "customer_id": str(service.customer.id),
                        "idempotency_key": audit_data["idempotency_key"][:16] + "...",  # Truncated for security
                        "parameter_hash": audit_data["parameter_hash"][:16] + "...",
                    },
                    description=f"Automatic VirtualMin provisioning scheduled for domain '{audit_data['domain']}'",
                ),
                context=AuditContext(
                    actor_type="system",
                    metadata={
                        "source_app": "provisioning",
                        "provisioning_event": True,
                        "automatic_provisioning": True,
                        "service_lifecycle": True,
                        "domain": audit_data["domain"],
                        "task_id": audit_data["task_id"],
                        "customer_id": str(service.customer.id),
                        "security_enhanced": True,
                        "correlation_id": audit_data["correlation_id"],
                    },
                ),
            )
    except Exception as audit_error:
        logger.warning(f"⚠️ [AutoProvisioning] Audit logging failed (non-critical): {audit_error}")


def _lock_automatic_provisioning_service(service: Service) -> Service:
    """Use cancellation's Customer -> Service boundary and recheck the routing hint."""
    from apps.billing.recurring_locking import lock_recurring_collection_customer  # noqa: PLC0415

    customer = lock_recurring_collection_customer(service.customer_id)
    current = Service.objects.select_for_update(of=("self",)).get(pk=service.pk)
    if current.customer_id != customer.pk:
        raise ValueError("Service customer changed during provisioning admission")
    current.customer = customer
    return current


def _trigger_automatic_virtualmin_provisioning(service: Service) -> None:
    """
    Trigger automatic VirtualMin account creation when service becomes active.

    SECURITY FIXES APPLIED:
    1. Race condition protection with atomic database operations
    2. Input validation and sanitization for all parameters
    3. Secure parameter handling with encryption
    4. Proper error classification and state management
    5. Idempotency key management to prevent duplicate operations

    Args:
        service: The Service instance that became active
    """
    service_id_str = str(service.id)
    correlation_id = f"auto_provision_{service_id_str}"

    # Initialize secure logging context
    safe_log_ctx = {
        "service_id": service_id_str,
        "service_name": service.service_name,
        "customer_id": str(service.customer.id),
        "correlation_id": correlation_id,
    }

    try:
        # Step 1-3: Validate service requirements and setup
        if not _validate_service_for_provisioning(service):
            return

        # Step 2: RACE CONDITION FIX - Use atomic transaction with select_for_update
        with transaction.atomic():
            # Lock the service row to prevent concurrent provisioning attempts
            locked_service = _lock_automatic_provisioning_service(service)

            # Perform all validation checks within transaction
            if not _validate_service_for_provisioning(locked_service) or _check_existing_virtualmin_account(
                locked_service
            ):
                return

            primary_domain = _get_and_validate_primary_domain(locked_service)
            is_valid, validated_params = (
                _validate_provisioning_parameters(service_id_str, primary_domain) if primary_domain else (False, {})
            )

            # Early exit for any validation failures
            if not primary_domain or not is_valid:
                return

            safe_log_ctx["domain"] = validated_params["domain"]

            # Step 4-5: Idempotency check and parameter preparation
            operation_params = {**validated_params, "operation": "auto_provision"}
            is_new_operation, idempotency_key = _handle_idempotency_check(
                validated_params["service_id"], operation_params
            )

            if not is_new_operation:
                return

            params_prepared, secure_params = _prepare_secure_parameters(validated_params)
            if not params_prepared or secure_params is None:
                if idempotency_key:
                    IdempotencyManager.clear(idempotency_key)
                return

            safe_log_ctx["parameter_hash"] = secure_params.parameter_hash[:16]

        # Step 6: Schedule async provisioning task (outside transaction to avoid deadlock)
        task_scheduled, task_id = _schedule_provisioning_task(secure_params, validated_params)
        if not task_scheduled or task_id is None:
            if idempotency_key:
                IdempotencyManager.clear(idempotency_key)
            return

        safe_log_ctx["task_id"] = task_id

        # Step 7: Update idempotency with task ID
        if idempotency_key:
            IdempotencyManager.complete(
                idempotency_key, {"status": "scheduled", "task_id": task_id, "scheduled_at": timezone.now().isoformat()}
            )

        # Step 8: Secure audit logging
        assert secure_params is not None  # We checked earlier and returned if None
        audit_data = {
            "domain": validated_params["domain"],
            "task_id": task_id,
            "service_id": validated_params["service_id"],
            "idempotency_key": idempotency_key,
            "parameter_hash": secure_params.parameter_hash,
            "correlation_id": correlation_id,
        }
        _log_audit_event(service, audit_data)

        # Success logging
        logger.info(
            f"🚀 [AutoProvisioning] Scheduled secure VirtualMin provisioning: {sanitize_log_parameters(safe_log_ctx)}"
        )

    except Exception as e:
        error_type = ProvisioningErrorClassifier.classify_error(str(e))

        logger.error(f"🔥 [AutoProvisioning] Critical error in secure provisioning: {e}")

        # Log security event for critical errors
        log_security_event_safe(
            "virtualmin_auto_provisioning_critical_error",
            {
                "error": str(e),
                "error_type": error_type.value,
                "context": safe_log_ctx,
            },
            service_id_str,
        )

        # Clear any partial idempotency state
        if "idempotency_key" in locals() and idempotency_key:
            IdempotencyManager.clear(idempotency_key)
        raise


# ===============================================================================
# CUSTOMER SFTP (#787): the hosting policy decides who may log in
# ===============================================================================


_SFTP_SEEN = "_sftp_access_seen"
_SERVICE_ACCESS = ("status",)
_DOMAIN_ACCESS = ("status", "name")
_BINDING_ACCESS = ("service_id", "domain_id")


def _sftp_remember(instance: Any, fields: tuple[str, ...]) -> None:
    """Keep the access-relevant values as loaded (or as last saved); a deferred field is simply not remembered."""
    instance.__dict__[_SFTP_SEEN] = {name: instance.__dict__[name] for name in fields if name in instance.__dict__}


def _sftp_change(
    instance: Any, fields: tuple[str, ...], update_fields: Any
) -> tuple[dict[str, Any], dict[str, Any], set[str]] | None:
    """(seen, persisted, changed) for the access-relevant fields, or None when the save changed none of them.

    `seen` holds the values last known to be in the database (a field never seen, deferred or set on an instance not
    loaded from it, is absent: the caller assumes the worst). Only the fields this save wrote advance `persisted`; a
    value assigned but left out of update_fields is still unsaved, and a later save that writes it is still a change.
    """
    names = None if update_fields is None else set(update_fields)
    written = {name for name in fields if names is None or name in names or name.removesuffix("_id") in names}
    seen = dict(instance.__dict__.get(_SFTP_SEEN) or {})
    persisted = {**seen, **{name: instance.__dict__[name] for name in written if name in instance.__dict__}}
    instance.__dict__[_SFTP_SEEN] = persisted
    changed = {name for name in written if name not in seen or seen[name] != persisted.get(name)}
    return (seen, persisted, changed) if changed else None


def _sftp_policy_changed(service_ids: set[Any], *, revoke: bool) -> None:
    """A Service, a bound Domain or a binding changed who may log in: its accounts' nodes push again (plan 3.5).

    Not behind DISABLE_AUDIT_SIGNALS: this is access, not auditing. A write through `.update()` skips the
    receivers; the 5-minute reconcile recomputes every node anyway. `revoke` only when access may have shrunk.
    """
    if not service_ids:
        return
    from .sftp_push import sftp_access_changed  # noqa: PLC0415 -- app cycle

    servers = VirtualminAccount.objects.filter(service_id__in=service_ids).values_list("server_id", flat=True)
    sftp_access_changed(*set(servers), revoke=revoke)


def _holds_hosting_off(domain_id: Any) -> bool:
    from django.apps import apps  # noqa: PLC0415 -- the domains app is loaded by the time this runs

    domain = apps.get_model("domains", "Domain")
    return bool(domain.objects.filter(pk=domain_id, status__in=domain.HOSTING_DISABLING_STATUSES).exists())


@receiver(post_init, sender=Service)
def sftp_remember_service(sender: type[Service], instance: Service, **kwargs: Any) -> None:
    _sftp_remember(instance, _SERVICE_ACCESS)


@receiver(post_save, sender=Service)
def sftp_on_service_save(sender: type[Service], instance: Service, created: bool = False, **kwargs: Any) -> None:
    """Hosting is on only while the Service is active (ADR-0051): only crossing that line changes SFTP access."""
    if kwargs.get("raw") or created:  # a new service has no hosting account yet
        _sftp_remember(instance, _SERVICE_ACCESS)
        return
    change = _sftp_change(instance, _SERVICE_ACCESS, kwargs.get("update_fields"))
    if change is None:
        return
    seen, persisted, _changed = change
    active = persisted.get("status") == "active"
    if "status" in seen and (seen["status"] == "active") == active:
        return
    _sftp_policy_changed({instance.pk}, revoke=not active)


@receiver(post_delete, sender=Service)
def sftp_on_service_delete(sender: type[Service], instance: Service, **kwargs: Any) -> None:
    _sftp_policy_changed({instance.pk}, revoke=True)


@receiver(post_init, sender=ServiceDomain)
def sftp_remember_domain_binding(sender: type[ServiceDomain], instance: ServiceDomain, **kwargs: Any) -> None:
    _sftp_remember(instance, _BINDING_ACCESS)


@receiver(post_save, sender=ServiceDomain)
def sftp_on_domain_binding_save(
    sender: type[ServiceDomain], instance: ServiceDomain, created: bool = False, **kwargs: Any
) -> None:
    """A binding matters only to a domain that holds hosting off (domain_veto)."""
    if kwargs.get("raw"):
        return
    if created:
        _sftp_remember(instance, _BINDING_ACCESS)
        if _holds_hosting_off(instance.domain_id):
            _sftp_policy_changed({instance.service_id}, revoke=True)
        return
    change = _sftp_change(instance, _BINDING_ACCESS, kwargs.get("update_fields"))
    if change is not None:  # a binding moved to another service or domain: rare, so both sides, revoke assumed
        seen, persisted, _changed = change
        services = {seen.get("service_id"), persisted.get("service_id"), instance.__dict__.get("service_id")}
        _sftp_policy_changed(services - {None}, revoke=True)


@receiver(post_delete, sender=ServiceDomain)
def sftp_on_domain_binding_delete(sender: type[ServiceDomain], instance: ServiceDomain, **kwargs: Any) -> None:
    """The hold goes with the binding: a grant, never a revocation. Read only loaded fields: the row is gone."""
    service_id, domain_id = instance.__dict__.get("service_id"), instance.__dict__.get("domain_id")
    if kwargs.get("raw") or service_id is None:
        return  # an unloaded service is left to the reconcile
    if domain_id is None or _holds_hosting_off(domain_id):
        _sftp_policy_changed({service_id}, revoke=False)


@receiver(post_delete, sender=VirtualminAccount)
def sftp_on_account_delete(sender: type[VirtualminAccount], instance: VirtualminAccount, **kwargs: Any) -> None:
    """A deleted account (its Service's cascade included) leaves its node's list: the server is on the instance."""
    if not kwargs.get("raw") and instance.server_id:
        from .sftp_push import sftp_access_changed  # noqa: PLC0415 -- app cycle

        sftp_access_changed(instance.server_id)


def sftp_remember_domain(sender: type[Any], instance: Any, **kwargs: Any) -> None:
    _sftp_remember(instance, _DOMAIN_ACCESS)


def sftp_on_domain_change(sender: type[Any], instance: Any, created: bool = False, **kwargs: Any) -> None:
    """A bound domain holds hosting off while its status is in HOSTING_DISABLING_STATUSES (domain_veto).

    Only crossing into or out of that set, or renaming a domain that holds hosting off (the veto matches by name),
    changes access. A new domain has no binding yet; a deleted one took its bindings, and their receivers, with it.
    """
    if kwargs.get("raw") or created or kwargs.get("signal") is post_delete:
        _sftp_remember(instance, _DOMAIN_ACCESS)
        return
    change = _sftp_change(instance, _DOMAIN_ACCESS, kwargs.get("update_fields"))
    if change is None:
        return
    seen, persisted, changed = change
    holding_statuses = type(instance).HOSTING_DISABLING_STATUSES
    holding = "status" not in persisted or persisted["status"] in holding_statuses  # unknown: assume it holds
    if "status" in seen:
        held = seen["status"] in holding_statuses
        if not held and not holding:
            return
        if held == holding and "name" not in changed:
            return
    bound = ServiceDomain.objects.filter(domain_id=instance.pk).values_list("service_id", flat=True)
    _sftp_policy_changed(set(bound), revoke=holding)


def _connect_domain_receivers() -> None:
    from django.apps import apps  # noqa: PLC0415 -- the domains app is loaded by the time this module is

    domain = apps.get_model("domains", "Domain")
    post_init.connect(sftp_remember_domain, sender=domain, dispatch_uid="provisioning_sftp_remember_domain")
    post_save.connect(sftp_on_domain_change, sender=domain, dispatch_uid="provisioning_sftp_on_domain_save")
    post_delete.connect(sftp_on_domain_change, sender=domain, dispatch_uid="provisioning_sftp_on_domain_delete")


_connect_domain_receivers()
