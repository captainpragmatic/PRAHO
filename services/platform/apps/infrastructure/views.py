"""
Infrastructure Views

Staff interface for managing node deployments, providers, and configurations.
"""

import logging
from collections.abc import Callable
from datetime import datetime
from decimal import Decimal
from functools import wraps
from typing import TYPE_CHECKING, Any, cast

from django.utils import timezone as tz
from django.utils.dateparse import parse_datetime

if TYPE_CHECKING:
    from apps.users.models import User

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db import DatabaseError, InterfaceError, models, transaction
from django.db.models import Count, Prefetch, Q
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.common.pagination import pagination_query
from apps.infrastructure.audit_service import InfrastructureAuditContext, InfrastructureAuditService
from apps.infrastructure.provider_config import get_provider_sync_fn, get_provider_token, store_provider_token
from apps.infrastructure.provider_sync import PROVIDERS_WITH_LOCATION_DATA
from apps.settings.services import SettingsService

from .ansible_service import uncovered_platform_egress
from .cloud_destroy_service import DestroyApproval, approve_destroy, inspect_destroy
from .deployment_preflight import deployment_configuration_issues, validate_deployment_dns_zone
from .forms import (
    CloudProviderForm,
    DeploymentDestroyForm,
    HostnameConfirmationForm,
    NodeDeploymentForm,
    NodeSizeForm,
)
from .maintenance import MAINTENANCE_ACTION_PLAYBOOKS
from .models import (
    CloudProvider,
    DriftCheck,
    DriftRemediationRequest,
    DriftReport,
    NodeDeployment,
    NodeDeploymentLog,
    NodeRegion,
    NodeSize,
)
from .permissions import (
    can_deploy_nodes,
    can_destroy_nodes,
    can_manage_deployments,
    can_manage_regions,
    require_deploy_permission,
    require_deployment_management,
    require_destroy_permission,
    require_infrastructure_view,
    require_provider_management,
    require_region_management,
    require_size_management,
)
from .tasks import (
    OperationReservationError,
    queue_deploy_node,
    queue_destroy_node,
    queue_maintenance,
    queue_reboot_node,
    queue_redeploy_node,
    queue_retry_deployment,
    queue_start_node,
    queue_stop_node,
    queue_sync_providers,
    queue_upgrade_node,
)

logger = logging.getLogger(__name__)


def _handle_native_admission(
    view: Callable[[HttpRequest, int], HttpResponse],
) -> Callable[[HttpRequest, int], HttpResponse]:
    @wraps(view)
    def guarded(request: HttpRequest, pk: int) -> HttpResponse:
        try:
            return view(request, pk)
        except ValidationError as exc:
            messages.error(request, "; ".join(exc.messages))
            return redirect("infrastructure:deployment_detail", pk=pk)

    return guarded


def _provider_credentials_help(provider: CloudProvider) -> SafeString:
    action = format_html(
        '<a class="underline" href="{}">{}</a>',
        reverse("infrastructure:provider_edit", args=[provider.pk]) + "#id_api_token",
        _("Configure provider credentials"),
    )
    return format_html(
        str(_("No API token found for provider {provider}. {action}")), provider=provider.name, action=action
    )


DEPLOYMENT_DRAFT_FIELDS = (
    "environment",
    "node_type",
    "provider",
    "region",
    "node_size",
    "panel_type",
    "display_name",
    "backup_enabled",
    "source_node",
)
DEPLOYMENT_DRAFT_TTL = 1800

# Items per page for list views
ITEMS_PER_PAGE = 25
# The longest posted primary key accepted before it is parsed (a bigint has 19 digits).
_MAX_ID_DIGITS = 12


def _get_status_variant(status: str) -> str:
    """Get badge variant for deployment status."""
    return {
        "pending": "secondary",
        "provisioning_node": "info",
        "configuring_dns": "info",
        "installing_panel": "info",
        "configuring_backups": "info",
        "validating": "info",
        "registering": "info",
        "completed": "success",
        "failed": "danger",
        "destroying": "warning",
        "destroyed": "secondary",
        "stopped": "secondary",
    }.get(status, "secondary")


def _get_status_icon(status: str) -> str:
    """Get icon for deployment status."""
    return {
        "pending": "clock",
        "provisioning_node": "server",
        "configuring_dns": "globe",
        "installing_panel": "terminal",
        "configuring_backups": "terminal",
        "validating": "check-circle",
        "registering": "user-plus",
        "completed": "check",
        "failed": "x-circle",
        "destroying": "trash-2",
        "destroyed": "archive",
        "stopped": "pause-circle",
    }.get(status, "help-circle")


# ===============================================================================
# DASHBOARD
# ===============================================================================


@login_required
@require_infrastructure_view
def deployment_dashboard(request: HttpRequest) -> HttpResponse:
    """Infrastructure deployment dashboard with overview statistics."""

    # Get deployment statistics
    total_deployments = NodeDeployment.objects.count()
    active_deployments = NodeDeployment.objects.filter(status="completed").count()
    pending_deployments = NodeDeployment.objects.filter(
        status__in=[status for status in NodeDeployment.POLLING_STATUSES if status != "destroying"]
    ).count()
    failed_deployments = NodeDeployment.objects.filter(status="failed").count()

    # Recent deployments
    recent_deployments = NodeDeployment.objects.select_related(
        "provider", "region", "node_size", "panel_type"
    ).order_by("-created_at")[:5]

    # Provider statistics
    providers = CloudProvider.objects.filter(is_active=True).annotate(deployment_count=models.Count("deployments"))

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure"},
    ]

    context = {
        "page_title": "Infrastructure Dashboard",
        "breadcrumb_items": breadcrumb_items,
        "total_deployments": total_deployments,
        "active_deployments": active_deployments,
        "pending_deployments": pending_deployments,
        "failed_deployments": failed_deployments,
        "recent_deployments": recent_deployments,
        "providers": providers,
        "deployment_enabled": SettingsService.get_setting("node_deployment.enabled", True),
    }

    return render(request, "infrastructure/dashboard.html", context)


# ===============================================================================
# NODE DEPLOYMENTS
# ===============================================================================


@login_required
@require_infrastructure_view
def deployment_list(request: HttpRequest) -> HttpResponse:
    """List all node deployments with filtering."""

    deployments = NodeDeployment.objects.select_related(
        "provider", "region", "node_size", "panel_type", "initiated_by"
    ).order_by("-created_at")

    # Apply filters
    env_filter = request.GET.get("environment")
    type_filter = request.GET.get("node_type")
    provider_filter = request.GET.get("provider")
    status_filter = request.GET.get("status")
    search_query = request.GET.get("search", "").strip()

    if env_filter:
        deployments = deployments.filter(environment=env_filter)
    if type_filter:
        deployments = deployments.filter(node_type=type_filter)
    if provider_filter:
        deployments = deployments.filter(provider_id=provider_filter)
    if status_filter:
        deployments = deployments.filter(status=status_filter)
    if search_query:
        deployments = deployments.filter(
            models.Q(hostname__icontains=search_query)
            | models.Q(display_name__icontains=search_query)
            | models.Q(ipv4_address__icontains=search_query)
        )

    # Pagination
    paginator = Paginator(deployments, ITEMS_PER_PAGE)
    page_number = request.GET.get("page")
    deployments_page = paginator.get_page(page_number)

    # Prepare table data
    table_data = [
        {
            "id": str(deployment.id),
            "hostname": deployment.hostname,
            "display_name": deployment.display_name,
            "environment": deployment.get_environment_display(),
            "environment_code": deployment.environment,
            "node_type": deployment.get_node_type_display(),
            "node_type_code": deployment.node_type,
            "provider": deployment.provider.name if deployment.provider else "N/A",
            "region": f"{deployment.region.country_code.upper()} / {deployment.region.normalized_code}"
            if deployment.region
            else "N/A",
            "status": {
                "text": deployment.get_status_display(),
                "variant": _get_status_variant(deployment.status),
                "icon": _get_status_icon(deployment.status),
            },
            "ipv4": deployment.ipv4_address or "-",
            "created_at": deployment.created_at,
            "detail_url": reverse("infrastructure:deployment_detail", args=[deployment.id]),
        }
        for deployment in deployments_page
    ]

    # Get filter options
    providers = CloudProvider.objects.filter(is_active=True).order_by("name")

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments"},
    ]

    context = {
        "page_title": "Node Deployments",
        "breadcrumb_items": breadcrumb_items,
        "deployments_page": deployments_page,
        "extra_params": pagination_query(request),
        "table_data": table_data,
        "filters": {
            "environment": env_filter,
            "node_type": type_filter,
            "provider": provider_filter,
            "status": status_filter,
            "search": search_query,
            "providers": providers,
            "environment_choices": NodeDeployment.ENVIRONMENT_CHOICES,
            "node_type_choices": NodeDeployment.NODE_TYPE_CHOICES,
            "status_choices": NodeDeployment.STATUS_CHOICES,
        },
        "can_create": SettingsService.get_setting("node_deployment.enabled", True),
        "create_url": reverse("infrastructure:deployment_create"),
    }

    return render(request, "infrastructure/deployment_list.html", context)


@login_required
@require_deploy_permission
def deployment_create(request: HttpRequest) -> HttpResponse:
    """Create new node deployment."""

    issues = deployment_configuration_issues()
    if issues:
        if request.method == "POST":
            request.session["node_deployment_draft"] = {
                "created_at": timezone.now().timestamp(),
                "values": {key: request.POST[key][:256] for key in DEPLOYMENT_DRAFT_FIELDS if key in request.POST},
            }
            request.session["node_deployment_draft"]["values"]["backup_enabled"] = bool(
                request.POST.get("backup_enabled")
            )
        return render(request, "infrastructure/deployment_prerequisites.html", {"issues": issues})

    raw_dns_zone = str(SettingsService.get_setting("node_deployment.dns_default_zone", "") or "")
    zone_result = validate_deployment_dns_zone(raw_dns_zone)
    if zone_result.is_err():
        messages.error(request, zone_result.unwrap_err())
        return redirect("infrastructure:deployment_list")
    dns_zone = zone_result.unwrap()

    if request.method == "GET" and (uncovered := uncovered_platform_egress()):
        messages.warning(
            request,
            _(
                "Platform source addresses %(addresses)s are missing from the node admin allowlist. "
                "The node firewall drops Platform's connections from these addresses, so a deploy that connects "
                "from one of them fails at hardening."
            )
            % {"addresses": ", ".join(uncovered)},
        )

    if request.method == "POST":
        form = NodeDeploymentForm(request.POST, dns_zone=dns_zone)
        if form.is_valid():
            token_result = get_provider_token(form.cleaned_data["provider"])
            if token_result.is_err():
                from apps.settings.setup_checklist import SetupItem  # noqa: PLC0415

                provider = form.cleaned_data["provider"]
                issue = SetupItem(
                    "credentials",
                    str(_("Provider credentials")),
                    str(_("Configure a valid API token before creating this deployment.")),
                    reverse("infrastructure:provider_edit", args=[provider.pk]),
                    False,
                )
                request.session["node_deployment_draft"] = {
                    "created_at": timezone.now().timestamp(),
                    "values": {key: request.POST[key][:256] for key in DEPLOYMENT_DRAFT_FIELDS if key in request.POST},
                }
                request.session["node_deployment_draft"]["values"]["backup_enabled"] = bool(
                    request.POST.get("backup_enabled")
                )
                return render(request, "infrastructure/deployment_prerequisites.html", {"issues": [issue]})
            deployment = form.save(commit=False)
            deployment.initiated_by = request.user
            deployment.triggered_by_failover = deployment.source_node_id is not None

            # Atomic block to prevent race conditions on node number assignment
            with transaction.atomic():
                # Auto-generate node number
                deployment.node_number = NodeDeployment.get_next_node_number(
                    environment=deployment.environment,
                    node_type=deployment.node_type,
                    provider=deployment.provider,
                    region=deployment.region,
                )

                # Generate hostname
                deployment.hostname = deployment.generate_hostname()

                # Set DNS zone from settings
                deployment.dns_zone = dns_zone

                deployment.save()

            # Queue deployment task — token fetched from vault at execution time (not serialized)
            task_id = queue_deploy_node(
                deployment_id=deployment.id,
                provider_id=deployment.provider.id,
                user_id=request.user.id,
            )

            # Audit: node_deployment_created is emitted once by the post_save
            # signal handler (signals.py) — no explicit call here, or the
            # event would be duplicated.

            messages.success(
                request,
                f"Deployment '{deployment.hostname}' created and queued for provisioning.",
            )
            logger.info(f"[Deployment] Created {deployment.hostname} by {request.user.email}, task_id={task_id}")  # type: ignore[union-attr]
            request.session.pop("node_deployment_draft", None)
            return redirect("infrastructure:deployment_detail", pk=deployment.id)
    else:
        draft = request.session.get("node_deployment_draft", {})
        initial = (
            draft.get("values", {})
            if isinstance(draft.get("created_at"), (int, float))
            and timezone.now().timestamp() - draft["created_at"] < DEPLOYMENT_DRAFT_TTL
            else {}
        )
        form = NodeDeploymentForm(initial=initial, dns_zone=dns_zone)

    # Get data for JS
    providers = list(CloudProvider.objects.filter(is_active=True).values("id", "name", "code"))
    regions = list(
        NodeRegion.objects.filter(is_active=True)
        .select_related("provider")
        .values("id", "name", "provider_id", "country_code", "normalized_code", "city")
    )
    # One entry per size, with the active regions it is offered in (a .values() join would repeat sizes)
    sizes = [
        {
            "id": size.id,
            "name": size.name,
            "display_name": size.display_name,
            "provider_id": size.provider_id,
            "vcpus": size.vcpus,
            "memory_gb": size.memory_gb,
            "disk_gb": size.disk_gb,
            "monthly_cost_eur": size.monthly_cost_eur,
            "max_domains": size.max_domains,
            "region_ids": [region.id for region in size.available_regions.all()],
        }
        for size in NodeSize.objects.filter(is_active=True).prefetch_related(
            Prefetch("available_regions", queryset=NodeRegion.objects.filter(is_active=True))
        )
    ]

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
        {"text": "Create"},
    ]

    context = {
        "page_title": "Deploy New Node",
        "breadcrumb_items": breadcrumb_items,
        "form": form,
        "providers_data": providers,
        "deployment_form_data": {
            key: str(form[key].value() or "") for key in ("environment", "node_type", "provider", "region", "node_size")
        },
        "backup_checked": bool(form.data.get("backup_enabled"))
        if form.is_bound
        else bool(form.initial.get("backup_enabled", form.fields["backup_enabled"].initial)),
        "regions_data": regions,
        "sizes_data": sizes,
        "dns_zone": dns_zone,
        "form_action": reverse("infrastructure:deployment_create"),
        "cancel_url": reverse("infrastructure:deployment_list"),
    }

    return render(request, "infrastructure/deployment_create.html", context)


@login_required
@require_infrastructure_view
def deployment_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """Deployment detail view with logs and actions."""

    deployment = get_object_or_404(
        NodeDeployment.objects.select_related(
            "provider", "region", "node_size", "panel_type", "initiated_by", "virtualmin_server"
        ),
        id=pk,
    )

    # Get recent logs
    logs = NodeDeploymentLog.objects.filter(deployment=deployment).order_by("-created_at")[:50]

    progress_percentage = NodeDeployment.PROGRESS_PERCENT.get(deployment.status, 0)

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
        {"text": deployment.hostname},
    ]

    # Pre-compute progress step for template (0-6 range matching 6 stages)
    progress_step = min(progress_percentage // 16, 6)
    destroy_plan = deployment.destroy_plans.first()

    context = {
        "page_title": f"Deployment: {deployment.hostname}",
        "breadcrumb_items": breadcrumb_items,
        "deployment": deployment,
        "logs": logs,
        "progress_percentage": progress_percentage,
        "progress_step": progress_step,
        "destroy_plan": destroy_plan,
        "cloud_cleanup_outcomes": destroy_plan.cleanup_outcomes.order_by("kind", "resource_id") if destroy_plan else [],
        "stages": ["SSH Key", "Provision", "DNS", "Ansible", "Validate", "Register"],
        "status_variant": _get_status_variant(deployment.status),
        "status_icon": _get_status_icon(deployment.status),
        "can_retry": deployment.can_retry,
        "can_redeploy": (
            deployment.status in ("failed", "destroyed")
            and (deployment.never_got_a_server or deployment.proved_empty)
            and not deployment.needs_reconciliation
            and can_deploy_nodes(cast("User", request.user))
            and can_destroy_nodes(cast("User", request.user))
        ),
        "can_destroy": deployment.status in ("completed", "failed", "stopped")
        or (deployment.status == "destroying" and deployment.needs_reconciliation),
        "can_deploy": can_deploy_nodes(cast("User", request.user)),
        "can_manage": can_manage_deployments(cast("User", request.user)),
        "is_in_progress": deployment.should_poll,
        "is_running": deployment.status in NodeDeployment.POLLING_STATUSES,
        "operation_queued": deployment.operation_queued,
        "fqdn": f"{deployment.hostname}.{deployment.dns_zone}" if deployment.dns_zone else deployment.hostname,
    }

    # The provider-cleanup section polls this view and selects itself: answer that poll with the section
    # alone. A whole page re-parsed in the browser carries style elements nonce'd for another response,
    # which the CSP reports on every poll (#206).
    if request.headers.get("HX-Target") == "provider-cleanup":
        return render(request, "infrastructure/partials/provider_cleanup.html", context)

    if deployment.virtualmin_server is not None:
        from .node_maintenance_views import node_maintenance_context  # noqa: PLC0415  # Read-only status card.

        context.update(node_maintenance_context(deployment.virtualmin_server, request))
    else:
        from .node_maintenance_views import (  # noqa: PLC0415  # Read-only unbound status card.
            direct_maintenance_context,  # Unbound node operation review.
        )

        context.update(direct_maintenance_context(request, deployment_id=deployment.pk))

    return render(request, "infrastructure/deployment_detail.html", context)


@login_required
@require_infrastructure_view
def deployment_logs(request: HttpRequest, pk: int) -> HttpResponse:
    """Full deployment logs view."""

    deployment = get_object_or_404(NodeDeployment, id=pk)
    logs = NodeDeploymentLog.objects.filter(deployment=deployment).order_by("created_at")

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
        {"text": deployment.hostname, "url": reverse("infrastructure:deployment_detail", args=[deployment.id])},
        {"text": "Logs"},
    ]

    context = {
        "page_title": f"Logs: {deployment.hostname}",
        "breadcrumb_items": breadcrumb_items,
        "deployment": deployment,
        "logs": logs,
    }

    return render(request, "infrastructure/deployment_logs.html", context)


@login_required
@require_deploy_permission
@require_POST
def deployment_retry(request: HttpRequest, pk: int) -> HttpResponse:
    """Retry a failed deployment."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    if deployment.status != "failed":
        messages.error(request, _("Can only retry failed deployments."))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    # Validate token exists before queuing (fail fast)
    token_result = get_provider_token(deployment.provider)

    if token_result.is_err():
        messages.error(request, _provider_credentials_help(deployment.provider))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    try:
        task_id = queue_retry_deployment(
            deployment_id=deployment.id,
            provider_id=deployment.provider_id,
            user_id=request.user.id,
        )
    except OperationReservationError as refused:
        messages.error(request, str(refused))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    messages.success(request, f"Retry queued for deployment '{deployment.hostname}'.")
    logger.info(f"[Deployment] Retry queued for {deployment.hostname} by {request.user.email}, task_id={task_id}")  # type: ignore[union-attr]

    return redirect("infrastructure:deployment_detail", pk=deployment.id)


@login_required
@require_destroy_permission
@require_http_methods(["GET", "POST"])
def deployment_destroy(request: HttpRequest, pk: int) -> HttpResponse:
    """Destroy a deployment."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    parked = deployment.status == "destroying" and deployment.needs_reconciliation  # resumable teardown
    if deployment.status not in ("completed", "failed", "stopped") and not parked:
        messages.error(request, f"Cannot destroy deployment in status '{deployment.get_status_display()}'.")
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    preview = None
    inventory_error = ""
    token_result = get_provider_token(deployment.provider)
    if token_result.is_err():
        inventory_error = _provider_credentials_help(deployment.provider)
    else:
        try:
            preview = inspect_destroy(deployment, token_result.unwrap())
        except (ValidationError, ValueError) as error:
            inventory_error = str(error)
    form = DeploymentDestroyForm(
        request.POST if request.method == "POST" else None,
        hostname=deployment.hostname,
        initial={"resource_digest": preview.digest if preview else ""},
        manual_backup_ids=tuple(item.resource_id for item in preview.decisions if item.kind == "backup")
        if preview is not None and preview.capabilities.backup_retention == "manual"
        else (),
    )
    if request.method == "POST" and form.is_valid() and preview is not None:
        try:
            plan = approve_destroy(
                deployment,
                token_result.unwrap(),
                cast("User", request.user),
                DestroyApproval(
                    form.cleaned_data["confirm_hostname"],
                    form.cleaned_data["resource_digest"],
                    form.cleaned_data["provider_restore_points"],
                    form.cleaned_data["retention_reason"],
                    form.provider_snapshot_mappings(),
                ),
            )
        except ValidationError as changed:
            messages.error(request, str(changed))
            return redirect("infrastructure:deployment_destroy", pk=deployment.id)
        try:
            task_id = queue_destroy_node(
                deployment_id=deployment.id,
                provider_id=deployment.provider_id,
                user_id=request.user.id,
                plan_id=str(plan.pk),
            )
        except OperationReservationError as refused:
            messages.error(request, str(refused))
            return redirect("infrastructure:deployment_detail", pk=deployment.id)
        messages.success(request, f"Destruction queued for deployment '{deployment.hostname}'.")
        logger.info(
            f"[Deployment] Destroy queued for {deployment.hostname} by {cast('User', request.user).email}, task_id={task_id}"
        )
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
        {"text": deployment.hostname, "url": reverse("infrastructure:deployment_detail", args=[deployment.id])},
        {"text": "Destroy"},
    ]

    context = {
        "page_title": f"Destroy: {deployment.hostname}",
        "breadcrumb_items": breadcrumb_items,
        "deployment": deployment,
        "form": form,
        "resource_options": preview.options if preview is not None else [],
        "inventory_error": inventory_error,
        "inventory_ready": preview is not None,
        "form_action": reverse("infrastructure:deployment_destroy", args=[deployment.id]),
        "cancel_url": reverse("infrastructure:deployment_detail", args=[deployment.id]),
    }

    return render(request, "infrastructure/deployment_destroy.html", context)


@login_required
@require_deploy_permission
@require_destroy_permission
@require_http_methods(["GET", "POST"])
def deployment_redeploy(request: HttpRequest, pk: int) -> HttpResponse:
    """Re-deploy a failed or destroyed deployment, keeping its hostname (never got a server, or proved empty)."""
    from .deployment_service import NodeDeploymentService  # noqa: PLC0415  # Deferred: avoids loading Ansible

    deployment = get_object_or_404(NodeDeployment, id=pk)
    available_sizes = NodeSize.offered_in(deployment.region).order_by("monthly_cost_eur")
    form = HostnameConfirmationForm(request.POST or None, hostname=deployment.hostname)
    size_id = str(request.POST.get("new_size", ""))
    # ASCII digits of a sane length only: "²" passes isdigit(), and a huge number overflows the column.
    valid_id = size_id.isascii() and size_id.isdecimal() and len(size_id) <= _MAX_ID_DIGITS
    new_size = available_sizes.filter(id=int(size_id)).first() if valid_id else None
    if request.method == "POST" and form.is_valid():
        refusal = (
            NodeDeploymentService._redeploy_refusal(deployment, new_size)
            if new_size is not None
            else str(_("Choose a size sold in this region."))
        )
        if refusal or new_size is None:
            messages.error(request, refusal)
        elif get_provider_token(deployment.provider).is_err():
            messages.error(request, _provider_credentials_help(deployment.provider))
        else:
            try:
                task_id = queue_redeploy_node(
                    deployment_id=deployment.id,
                    provider_id=deployment.provider_id,
                    new_size_id=new_size.id,
                    user_id=request.user.id,
                )
            except OperationReservationError as refused:
                messages.error(request, str(refused))
            else:
                messages.success(request, _("Re-deploy queued for '%(hostname)s'.") % {"hostname": deployment.hostname})
                logger.info(f"✅ [Deployment] Re-deploy queued for {deployment.hostname}, task_id={task_id}")
                return redirect("infrastructure:deployment_detail", pk=deployment.id)

    context = {
        "page_title": _("Re-deploy: %(hostname)s") % {"hostname": deployment.hostname},
        "breadcrumb_items": [
            {"text": "Management", "url": "/dashboard/"},
            {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
            {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
            {"text": deployment.hostname, "url": reverse("infrastructure:deployment_detail", args=[deployment.id])},
            {"text": _("Re-deploy")},
        ],
        "deployment": deployment,
        "form": form,
        "available_sizes": available_sizes,
        "form_action": reverse("infrastructure:deployment_redeploy", args=[deployment.id]),
        "cancel_url": reverse("infrastructure:deployment_detail", args=[deployment.id]),
    }
    return render(request, "infrastructure/deployment_redeploy.html", context)


# ===============================================================================
# LIFECYCLE OPERATIONS
# ===============================================================================


@login_required
@require_deployment_management
@require_http_methods(["GET", "POST"])
@_handle_native_admission
def deployment_upgrade(request: HttpRequest, pk: int) -> HttpResponse:
    """Upgrade a deployment to a new size."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    if deployment.status != "completed":
        messages.error(request, _("Can only upgrade running nodes."))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    # Sizes the node can be resized to: active and still sold in its region
    available_sizes = (
        NodeSize.offered_in(deployment.region).exclude(id=deployment.node_size_id).order_by("monthly_cost_eur")
    )

    if request.method == "POST":
        new_size_id = request.POST.get("new_size")
        if not new_size_id:
            messages.error(request, _("Please select a new size."))
        else:
            try:
                new_size = available_sizes.get(id=new_size_id)

                # Validate token exists before queuing (fail fast)
                token_result = get_provider_token(deployment.provider)
                if token_result.is_err():
                    messages.error(request, _provider_credentials_help(deployment.provider))
                    return redirect("infrastructure:deployment_detail", pk=deployment.id)

                task_id = queue_upgrade_node(
                    deployment_id=deployment.id,
                    new_size_id=new_size.id,
                    provider_id=deployment.provider_id,
                    user_id=request.user.id,
                )

                messages.success(
                    request,
                    f"Upgrade to '{new_size.name}' queued for '{deployment.hostname}'.",
                )
                logger.info(
                    f"[Deployment] Upgrade queued for {deployment.hostname} to {new_size.name} "
                    f"by {request.user.email}, task_id={task_id}"  # type: ignore[union-attr]
                )

                return redirect("infrastructure:deployment_detail", pk=deployment.id)

            except NodeSize.DoesNotExist:
                messages.error(request, _("Invalid size selected."))

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
        {"text": deployment.hostname, "url": reverse("infrastructure:deployment_detail", args=[deployment.id])},
        {"text": "Upgrade"},
    ]

    context = {
        "page_title": f"Upgrade: {deployment.hostname}",
        "breadcrumb_items": breadcrumb_items,
        "deployment": deployment,
        "available_sizes": available_sizes,
        "current_size": deployment.node_size,
        "form_action": reverse("infrastructure:deployment_upgrade", args=[deployment.id]),
        "cancel_url": reverse("infrastructure:deployment_detail", args=[deployment.id]),
    }

    return render(request, "infrastructure/deployment_upgrade.html", context)


@login_required
@require_deployment_management
@require_POST
@_handle_native_admission
def deployment_stop(request: HttpRequest, pk: int) -> HttpResponse:
    """Stop (power off) a deployment."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    if deployment.status != "completed":
        messages.error(request, _("Can only stop running nodes."))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    # Validate token exists before queuing (fail fast)
    token_result = get_provider_token(deployment.provider)
    if token_result.is_err():
        messages.error(request, _provider_credentials_help(deployment.provider))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    task_id = queue_stop_node(
        deployment_id=deployment.id,
        provider_id=deployment.provider_id,
        user_id=request.user.id,
        force=request.POST.get("force") == "on",
    )

    messages.success(request, f"Stop queued for '{deployment.hostname}'.")
    logger.info(f"[Deployment] Stop queued for {deployment.hostname} by {request.user.email}, task_id={task_id}")  # type: ignore[union-attr]

    return redirect("infrastructure:deployment_detail", pk=deployment.id)


@login_required
@require_deployment_management
@require_POST
@_handle_native_admission
def deployment_start(request: HttpRequest, pk: int) -> HttpResponse:
    """Start (power on) a deployment."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    if deployment.status != "stopped":
        messages.error(request, _("Can only start stopped nodes."))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    # Validate token exists before queuing (fail fast)
    token_result = get_provider_token(deployment.provider)
    if token_result.is_err():
        messages.error(request, _provider_credentials_help(deployment.provider))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    task_id = queue_start_node(
        deployment_id=deployment.id,
        provider_id=deployment.provider_id,
        user_id=request.user.id,
    )

    messages.success(request, f"Start queued for '{deployment.hostname}'.")
    logger.info(f"[Deployment] Start queued for {deployment.hostname} by {request.user.email}, task_id={task_id}")  # type: ignore[union-attr]

    return redirect("infrastructure:deployment_detail", pk=deployment.id)


@login_required
@require_deployment_management
@require_POST
@_handle_native_admission
def deployment_reboot(request: HttpRequest, pk: int) -> HttpResponse:
    """Reboot a deployment."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    if deployment.status != "completed":
        messages.error(request, _("Can only reboot running nodes."))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    # Validate token exists before queuing (fail fast)
    token_result = get_provider_token(deployment.provider)
    if token_result.is_err():
        messages.error(request, _provider_credentials_help(deployment.provider))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    task_id = queue_reboot_node(
        deployment_id=deployment.id,
        provider_id=deployment.provider_id,
        user_id=request.user.id,
    )

    messages.success(request, f"Reboot queued for '{deployment.hostname}'.")
    logger.info(f"[Deployment] Reboot queued for {deployment.hostname} by {request.user.email}, task_id={task_id}")  # type: ignore[union-attr]

    return redirect("infrastructure:deployment_detail", pk=deployment.id)


@login_required
@require_deploy_permission
@require_http_methods(["GET", "POST"])
@_handle_native_admission
def deployment_maintenance(request: HttpRequest, pk: int) -> HttpResponse:
    """Run maintenance tasks on a deployment."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    if deployment.status != "completed":
        messages.error(request, _("Can only run maintenance on running nodes."))
        return redirect("infrastructure:deployment_detail", pk=deployment.id)

    # Available maintenance playbooks
    playbook_options = [
        {"id": "security", "name": "Security Hardening", "description": "Apply security hardening configurations"}
    ]

    if request.method == "POST":
        selected_playbooks = request.POST.getlist("playbooks")
        if not selected_playbooks:
            messages.error(request, _("Please select at least one maintenance task."))
        elif any(action not in MAINTENANCE_ACTION_PLAYBOOKS for action in selected_playbooks):
            messages.error(request, _("One or more maintenance tasks are unsupported."))
        else:
            # Queue maintenance task
            task_id = queue_maintenance(
                deployment_id=deployment.id,
                playbooks=selected_playbooks,
                user_id=request.user.id,
            )

            playbook_names = ", ".join(selected_playbooks)
            messages.success(
                request,
                f"Maintenance tasks ({playbook_names}) queued for '{deployment.hostname}'.",
            )
            logger.info(
                f"[Deployment] Maintenance queued for {deployment.hostname} "
                f"({playbook_names}) by {request.user.email}, task_id={task_id}"  # type: ignore[union-attr]
            )

            return redirect("infrastructure:deployment_detail", pk=deployment.id)

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Deployments", "url": reverse("infrastructure:deployment_list")},
        {"text": deployment.hostname, "url": reverse("infrastructure:deployment_detail", args=[deployment.id])},
        {"text": "Maintenance"},
    ]

    context = {
        "page_title": f"Maintenance: {deployment.hostname}",
        "breadcrumb_items": breadcrumb_items,
        "deployment": deployment,
        "playbook_options": playbook_options,
        "form_action": reverse("infrastructure:deployment_maintenance", args=[deployment.id]),
        "cancel_url": reverse("infrastructure:deployment_detail", args=[deployment.id]),
    }

    return render(request, "infrastructure/deployment_maintenance.html", context)


# ===============================================================================
# HTMX PARTIALS
# ===============================================================================


@login_required
@require_infrastructure_view
@require_GET
def deployment_status_partial(request: HttpRequest, pk: int) -> HttpResponse:
    """HTMX partial for deployment status updates."""

    deployment = get_object_or_404(NodeDeployment, id=pk)

    progress_percentage = NodeDeployment.PROGRESS_PERCENT.get(deployment.status, 0)
    # Pre-compute progress step for template (0-6 range matching 6 stages)
    progress_step = min(progress_percentage // 16, 6)

    context = {
        "deployment": deployment,
        "progress_percentage": progress_percentage,
        "progress_step": progress_step,
        "stages": ["SSH Key", "Provision", "DNS", "Ansible", "Validate", "Register"],
        "status_variant": _get_status_variant(deployment.status),
        "status_icon": _get_status_icon(deployment.status),
        "is_in_progress": deployment.should_poll,
        "is_running": deployment.status in NodeDeployment.POLLING_STATUSES,
        "operation_queued": deployment.operation_queued,
    }

    return render(request, "infrastructure/partials/deployment_status.html", context)


@login_required
@require_infrastructure_view
@require_GET
def deployment_logs_partial(request: HttpRequest, pk: int) -> HttpResponse:
    """HTMX partial for deployment logs."""

    deployment = get_object_or_404(NodeDeployment, id=pk)
    logs = NodeDeploymentLog.objects.filter(deployment=deployment).order_by("-created_at")[:20]

    context = {
        "logs": logs,
    }

    return render(request, "infrastructure/partials/deployment_logs.html", context)


# ===============================================================================
# API ENDPOINTS
# ===============================================================================


@login_required
@require_infrastructure_view
@require_GET
def hostname_preview_api(request: HttpRequest) -> JsonResponse:
    """API endpoint for hostname preview."""

    environment = request.GET.get("environment", "prd")
    node_type = request.GET.get("node_type", "sha")
    provider_id = request.GET.get("provider")
    region_id = request.GET.get("region")

    if not provider_id or not region_id:
        return JsonResponse({"hostname": "---", "error": "Missing provider or region"})

    try:
        provider = CloudProvider.objects.get(id=provider_id)
        region = NodeRegion.objects.get(id=region_id)

        # Get next available number
        next_number = NodeDeployment.get_next_node_number(
            environment=environment,
            node_type=node_type,
            provider=provider,
            region=region,
        )

        hostname = f"{environment}-{node_type}-{provider.code}-{region.country_code}-{region.normalized_code}-{next_number:03d}"
        dns_zone = SettingsService.get_setting("node_deployment.dns_default_zone", "")
        fqdn = f"{hostname}.{dns_zone}" if dns_zone else hostname

        return JsonResponse(
            {
                "hostname": hostname,
                "fqdn": fqdn,
                "next_number": next_number,
            }
        )

    except (CloudProvider.DoesNotExist, NodeRegion.DoesNotExist) as e:
        return JsonResponse({"hostname": "---", "error": str(e)})


@login_required
@require_infrastructure_view
def provider_list(request: HttpRequest) -> HttpResponse:
    """List cloud providers."""

    providers = CloudProvider.objects.annotate(
        deployment_count=models.Count("deployments", distinct=True),
        region_count=models.Count("regions", distinct=True),
        size_count=models.Count("sizes", distinct=True),
    ).order_by("name")

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Providers"},
    ]

    context = {
        "page_title": "Cloud Providers",
        "breadcrumb_items": breadcrumb_items,
        "providers": providers,
        "create_url": reverse("infrastructure:provider_create"),
    }

    return render(request, "infrastructure/provider_list.html", context)


@login_required
@require_provider_management
@require_POST
def sync_providers(request: HttpRequest) -> HttpResponse:
    """Trigger provider catalog sync from APIs (HTMX endpoint)."""
    active_providers = CloudProvider.objects.filter(is_active=True)

    if not active_providers.exists():
        messages.warning(request, _("No active providers configured."))
        return redirect("infrastructure:provider_list")

    for provider in active_providers:
        sync_fn = get_provider_sync_fn(provider.provider_type)
        if not sync_fn:
            continue  # No sync function registered for this provider type

        token_result = get_provider_token(provider)
        if token_result.is_err():
            messages.warning(request, _provider_credentials_help(provider))
            continue

        result = sync_fn(token=token_result.unwrap())
        if result.is_err():
            messages.error(
                request,
                _("Sync failed for %(name)s: %(error)s") % {"name": provider.name, "error": result.unwrap_err()},
            )
        else:
            sync_result = result.unwrap()
            messages.success(
                request,
                _("%(name)s sync: %(summary)s") % {"name": provider.name, "summary": sync_result.summary},
            )

    return redirect("infrastructure:provider_list")


@login_required
@require_provider_management
def provider_create(request: HttpRequest) -> HttpResponse:
    """Create new cloud provider."""
    form = CloudProviderForm(request.POST) if request.method == "POST" else CloudProviderForm()

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Providers", "url": reverse("infrastructure:provider_list")},
        {"text": "Create"},
    ]
    context = {
        "page_title": "Create Provider",
        "breadcrumb_items": breadcrumb_items,
        "form": form,
        "form_action": reverse("infrastructure:provider_create"),
        "cancel_url": reverse("infrastructure:provider_list"),
    }

    if request.method == "POST" and form.is_valid():
        provider = form.save(commit=False)
        api_token = form.cleaned_data.get("api_token")

        try:
            with transaction.atomic():
                provider.save()
                if api_token:
                    store_result = store_provider_token(provider, api_token, user=request.user)
                    if store_result.is_err():
                        raise ValueError(store_result.unwrap_err())
                    provider.credential_identifier = store_result.unwrap()
                    provider.save(update_fields=["credential_identifier"])
        except ValueError as e:
            messages.error(request, _("Failed to store API token: %(error)s") % {"error": str(e)})
            return render(request, "infrastructure/provider_form.html", context)

        # Audit: provider created
        try:
            audit_ctx = InfrastructureAuditContext(
                user=request.user if request.user.is_authenticated else None, request=request
            )
            InfrastructureAuditService.log_provider_created(provider, audit_ctx)
        except (DatabaseError, InterfaceError, OSError):
            logger.warning("⚠️ [Audit] Failed to log provider creation for %s", provider.name, exc_info=True)

        messages.success(request, f"Provider '{provider.name}' created successfully.")
        return redirect("infrastructure:provider_list")

    return render(request, "infrastructure/provider_form.html", context)


@login_required
@require_provider_management
def provider_edit(request: HttpRequest, pk: int) -> HttpResponse:
    """Edit cloud provider."""
    provider = get_object_or_404(CloudProvider, id=pk)

    if request.method == "POST":
        form = CloudProviderForm(request.POST, instance=provider)
    else:
        form = CloudProviderForm(instance=provider)

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Providers", "url": reverse("infrastructure:provider_list")},
        {"text": provider.name},
    ]
    context = {
        "page_title": f"Edit Provider: {provider.name}",
        "breadcrumb_items": breadcrumb_items,
        "form": form,
        "provider": provider,
        "form_action": reverse("infrastructure:provider_edit", args=[provider.id])
        + ("?return_to=node-deploy" if request.GET.get("return_to") == "node-deploy" else ""),
        "cancel_url": reverse("infrastructure:deployment_create")
        if request.GET.get("return_to") == "node-deploy"
        else reverse("infrastructure:provider_list"),
    }

    if request.method == "POST" and form.is_valid():
        # Capture old values for audit trail
        old_values = {
            "name": provider.name,
            "code": provider.code,
            "provider_type": provider.provider_type,
            "is_active": provider.is_active,
        }

        provider = form.save(commit=False)
        api_token = form.cleaned_data.get("api_token")

        try:
            with transaction.atomic():
                provider.save()
                if api_token:
                    store_result = store_provider_token(provider, api_token, user=request.user)
                    if store_result.is_err():
                        raise ValueError(store_result.unwrap_err())
                    provider.credential_identifier = store_result.unwrap()
                    provider.save(update_fields=["credential_identifier"])
        except ValueError as e:
            messages.error(request, _("Failed to store API token: %(error)s") % {"error": str(e)})
            return render(request, "infrastructure/provider_form.html", context)

        # Audit: provider updated
        try:
            audit_ctx = InfrastructureAuditContext(
                user=request.user if request.user.is_authenticated else None, request=request
            )
            InfrastructureAuditService.log_provider_updated(provider, old_values, audit_ctx)
        except (DatabaseError, InterfaceError, OSError):
            logger.warning("⚠️ [Audit] Failed to log provider update for %s", provider.name, exc_info=True)

        messages.success(request, f"Provider '{provider.name}' updated successfully.")
        if request.GET.get("return_to") == "node-deploy":
            return redirect("infrastructure:deployment_create")
        return redirect("infrastructure:provider_list")

    return render(request, "infrastructure/provider_form.html", context)


@login_required
@require_infrastructure_view
def size_list(request: HttpRequest) -> HttpResponse:
    """List node sizes."""

    sizes = NodeSize.objects.select_related("provider").order_by("provider__name", "sort_order")

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Node Sizes"},
    ]

    context = {
        "page_title": "Node Sizes",
        "breadcrumb_items": breadcrumb_items,
        "sizes": sizes,
        "create_url": reverse("infrastructure:size_create"),
    }

    return render(request, "infrastructure/size_list.html", context)


def _refresh_offer(size: NodeSize) -> bool:
    """Reset where a size staff created, re-identified or reactivated is offered.

    A provider that reports where each size is sold (Hetzner) leaves it to the provider sync: the
    size is offered nowhere until the sync records its locations. Any other provider offers it in
    every active region. Returns True when the caller must queue a provider sync.
    """
    if size.provider.provider_type in PROVIDERS_WITH_LOCATION_DATA:
        size.available_regions.clear()
        return True
    size.available_regions.set(NodeRegion.objects.filter(provider=size.provider, is_active=True))
    return False


def _queue_catalogue_sync(request: HttpRequest, reason: str) -> None:
    """Queue a provider sync (after the caller's transaction) and tell staff why."""
    try:
        queue_sync_providers()
    except Exception:  # The change stands; the daily sync records the locations instead.
        logger.warning("⚠️ [Infrastructure] Could not queue a provider sync", exc_info=True)
        messages.warning(
            request, _("%(reason)s The provider sync could not be queued; run Sync providers.") % {"reason": reason}
        )
        return
    messages.info(request, _("%(reason)s A provider sync was queued to record it.") % {"reason": reason})


@login_required
@require_size_management
def size_create(request: HttpRequest) -> HttpResponse:
    """Create new node size."""

    if request.method == "POST":
        form = NodeSizeForm(request.POST)
        if form.is_valid():
            with transaction.atomic():
                size = form.save()
                needs_sync = _refresh_offer(size)
            if needs_sync:
                _queue_catalogue_sync(request, str(_("The regions this size is sold in are not known yet.")))
            messages.success(request, f"Size '{size.name}' created successfully.")
            return redirect("infrastructure:size_list")
    else:
        form = NodeSizeForm()

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Node Sizes", "url": reverse("infrastructure:size_list")},
        {"text": "Create"},
    ]

    context = {
        "page_title": "Create Node Size",
        "breadcrumb_items": breadcrumb_items,
        "form": form,
        "form_action": reverse("infrastructure:size_create"),
        "cancel_url": reverse("infrastructure:size_list"),
    }

    return render(request, "infrastructure/size_form.html", context)


@login_required
@require_size_management
def size_edit(request: HttpRequest, pk: int) -> HttpResponse:
    """Edit node size."""

    size = get_object_or_404(NodeSize, id=pk)

    if request.method == "POST":
        form = NodeSizeForm(request.POST, instance=size)
        if form.is_valid():
            with transaction.atomic():
                size = form.save()
                changed = set(form.changed_data)
                # Another provider or type: the regions recorded for the old identity no longer apply.
                # A reactivated size offered nowhere would stay undeployable until the next sync.
                reidentified = bool({"provider", "provider_type_id"} & changed)
                reactivated = "is_active" in changed and size.is_active and not size.available_regions.exists()
                needs_sync = _refresh_offer(size) if reidentified or reactivated else False
            if needs_sync:
                _queue_catalogue_sync(request, str(_("The regions this size is sold in are not known yet.")))
            messages.success(request, f"Size '{size.name}' updated successfully.")
            return redirect("infrastructure:size_list")
    else:
        form = NodeSizeForm(instance=size)

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Node Sizes", "url": reverse("infrastructure:size_list")},
        {"text": size.name},
    ]

    context = {
        "page_title": f"Edit Size: {size.name}",
        "breadcrumb_items": breadcrumb_items,
        "form": form,
        "size": size,
        "form_action": reverse("infrastructure:size_edit", args=[size.id]),
        "cancel_url": reverse("infrastructure:size_list"),
    }

    return render(request, "infrastructure/size_form.html", context)


@login_required
@require_infrastructure_view
def region_list(request: HttpRequest) -> HttpResponse:
    """List node regions."""

    regions = NodeRegion.objects.select_related("provider").order_by("provider__name", "country_code", "name")

    # Group by provider
    providers_with_regions: dict[str, Any] = {}
    for region in regions:
        provider_name = region.provider.name
        if provider_name not in providers_with_regions:
            providers_with_regions[provider_name] = []
        providers_with_regions[provider_name].append(region)

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Regions"},
    ]

    context = {
        "page_title": "Node Regions",
        "breadcrumb_items": breadcrumb_items,
        "providers_with_regions": providers_with_regions,
        # region_toggle's own rule, so the toggle is never offered to someone it refuses.
        "can_manage_regions": can_manage_regions(cast("User", request.user)),
    }

    return render(request, "infrastructure/region_list.html", context)


@login_required
@require_region_management
@require_POST
def region_toggle(request: HttpRequest, pk: int) -> HttpResponse:
    """Toggle region active status."""

    region = get_object_or_404(NodeRegion, id=pk)
    needs_sync = False
    with transaction.atomic():
        region.is_active = not region.is_active
        region.save()
        # A provider that reports where sizes are sold: a region no size lists (disabled before the
        # catalogue tracked regions) is left to the sync, which is queued. Any other provider offers
        # every active size there, including sizes created while the region was disabled.
        if region.is_active:
            if region.provider.provider_type not in PROVIDERS_WITH_LOCATION_DATA:
                region.available_sizes.set(NodeSize.objects.filter(provider_id=region.provider_id, is_active=True))
            elif not region.available_sizes.exists():
                needs_sync = True
    if needs_sync:
        _queue_catalogue_sync(request, str(_("The sizes sold in this region are not known yet.")))

    # Audit: region toggled
    try:
        audit_ctx = InfrastructureAuditContext(
            user=request.user if request.user.is_authenticated else None, request=request
        )
        InfrastructureAuditService.log_region_toggled(region, audit_ctx)
    except (DatabaseError, InterfaceError, OSError):
        logger.warning("⚠️ [Audit] Failed to log region toggle for %s", region.name, exc_info=True)

    action = "enabled" if region.is_active else "disabled"
    messages.success(request, f"Region '{region.name}' {action}.")

    if request.headers.get("HX-Request"):
        # Return updated row for HTMX
        return render(
            request, "infrastructure/partials/region_row.html", {"region": region, "can_manage_regions": True}
        )

    return redirect("infrastructure:region_list")


# ===============================================================================
# COST TRACKING
# ===============================================================================


@login_required
@require_infrastructure_view
def cost_dashboard(request: HttpRequest) -> HttpResponse:
    """Cost tracking dashboard with summary and trends."""

    from apps.infrastructure.cost_service import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_cost_tracking_service,  # Circular: cross-app  # Deferred: avoids circular import
    )

    service = get_cost_tracking_service()

    # Current month summary
    now = timezone.now()
    current_month_summary = service.get_monthly_summary(now.year, now.month)

    # Previous month for comparison
    if now.month == 1:
        prev_year, prev_month = now.year - 1, 12
    else:
        prev_year, prev_month = now.year, now.month - 1
    prev_month_summary = service.get_monthly_summary(prev_year, prev_month)

    # Calculate month-over-month change
    if prev_month_summary.total_eur > 0:
        mom_change = (
            (current_month_summary.total_eur - prev_month_summary.total_eur) / prev_month_summary.total_eur * 100
        )
    else:
        mom_change = Decimal("0")

    # Month-to-date summary
    mtd_summary = service.get_current_month_to_date()

    # Projected monthly cost
    days_in_month = 30  # Approximate
    days_elapsed = now.day
    if days_elapsed > 0:
        projected_total = (mtd_summary.total_eur / Decimal(days_elapsed)) * Decimal(days_in_month)
    else:
        projected_total = Decimal("0")

    # Provider breakdown for current month
    month_start = timezone.make_aware(datetime(now.year, now.month, 1))
    provider_breakdown = service.get_provider_breakdown(month_start, now)

    # Top deployments by cost (current month)
    deployment_breakdown = service.get_deployment_breakdown(month_start, now)[:5]

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Costs"},
    ]

    context = {
        "page_title": "Infrastructure Costs",
        "breadcrumb_items": breadcrumb_items,
        "current_month_summary": current_month_summary,
        "prev_month_summary": prev_month_summary,
        "mom_change": mom_change,
        "mtd_summary": mtd_summary,
        "projected_total": projected_total,
        "provider_breakdown": provider_breakdown,
        "top_deployments": deployment_breakdown,
        "current_year": now.year,
        "current_month": now.month,
    }

    return render(request, "infrastructure/cost_dashboard.html", context)


@login_required
@require_infrastructure_view
def cost_history(request: HttpRequest) -> HttpResponse:
    """Monthly cost history view."""
    from calendar import month_name  # noqa: PLC0415  # Deferred: avoids circular import

    from apps.infrastructure.cost_service import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_cost_tracking_service,  # Circular: cross-app  # Deferred: avoids circular import
    )

    service = get_cost_tracking_service()
    now = timezone.now()

    # Get cost history for last 12 months
    history = []
    for i in range(12):
        if now.month - i > 0:
            year = now.year
            month = now.month - i
        else:
            year = now.year - 1
            month = 12 + (now.month - i)

        summary = service.get_monthly_summary(year, month)
        history.append(
            {
                "year": year,
                "month": month,
                "month_name": month_name[month],
                "summary": summary,
            }
        )

    breadcrumb_items = [
        {"text": "Management", "url": "/dashboard/"},
        {"text": "Infrastructure", "url": reverse("infrastructure:dashboard")},
        {"text": "Costs", "url": reverse("infrastructure:cost_dashboard")},
        {"text": "History"},
    ]

    context = {
        "page_title": "Cost History",
        "breadcrumb_items": breadcrumb_items,
        "history": history,
    }

    return render(request, "infrastructure/cost_history.html", context)


@login_required
@require_infrastructure_view
@require_GET
def cost_api_summary(request: HttpRequest) -> JsonResponse:
    """API endpoint for cost summary data."""
    from apps.infrastructure.cost_service import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_cost_tracking_service,  # Circular: cross-app  # Deferred: avoids circular import
    )

    year_str = request.GET.get("year")
    month_str = request.GET.get("month")

    if not year_str or not month_str:
        now = timezone.now()
        year = now.year
        month = now.month
    else:
        year = int(year_str)
        month = int(month_str)

    service = get_cost_tracking_service()
    summary = service.get_monthly_summary(year, month)

    return JsonResponse(
        {
            "year": year,
            "month": month,
            "total_eur": str(summary.total_eur),
            "compute_eur": str(summary.compute_eur),
            "bandwidth_eur": str(summary.bandwidth_eur),
            "storage_eur": str(summary.storage_eur),
            "node_count": summary.node_count,
        }
    )


# =============================================================================
# Drift Detection & Remediation Views
# =============================================================================


@login_required
@require_infrastructure_view
@require_GET
def drift_dashboard(request: HttpRequest) -> HttpResponse:
    """Summary of all deployments with drift status."""
    deployments = (
        NodeDeployment.objects.filter(status="completed")
        .select_related("provider", "node_size", "region")
        .annotate(
            unresolved_count=Count("drift_reports", filter=Q(drift_reports__resolved=False), distinct=True),
            pending_remediations=Count(
                "remediation_requests",
                filter=Q(remediation_requests__status="pending_approval"),
                distinct=True,
            ),
        )
    )

    # Prefetch latest drift check per deployment (2 queries instead of N+1)
    latest_check_ids = (
        DriftCheck.objects.filter(deployment__in=deployments)
        .values("deployment_id")
        .annotate(latest_id=models.Max("id"))
        .values_list("latest_id", flat=True)
    )
    latest_checks = {check.deployment_id: check for check in DriftCheck.objects.filter(id__in=latest_check_ids)}

    deployment_data = [
        {
            "deployment": deployment,
            "latest_check": latest_checks.get(deployment.pk),
            "unresolved_count": deployment.unresolved_count,
            "pending_remediations": deployment.pending_remediations,
        }
        for deployment in deployments
    ]

    return render(
        request,
        "infrastructure/drift/dashboard.html",
        {
            "deployment_data": deployment_data,
            "total_unresolved": sum(d["unresolved_count"] for d in deployment_data),
            "total_pending": sum(d["pending_remediations"] for d in deployment_data),
        },
    )


@login_required
@require_infrastructure_view
@require_GET
def drift_deployment_detail(request: HttpRequest, deployment_pk: int) -> HttpResponse:
    """Drift history for a single deployment."""
    deployment = get_object_or_404(NodeDeployment, pk=deployment_pk)

    checks = DriftCheck.objects.filter(deployment=deployment).order_by("-created_at")[:50]
    reports = DriftReport.objects.filter(deployment=deployment).order_by("-created_at")[:100]
    remediations = DriftRemediationRequest.objects.filter(deployment=deployment).order_by("-created_at")[:50]

    return render(
        request,
        "infrastructure/drift/deployment_detail.html",
        {
            "deployment": deployment,
            "checks": checks,
            "reports": reports,
            "remediations": remediations,
        },
    )


@login_required
@require_infrastructure_view
@require_GET
def drift_remediation_list(request: HttpRequest) -> HttpResponse:
    """Pending remediation requests."""
    status_filter = request.GET.get("status", "pending_approval")
    remediations = (
        DriftRemediationRequest.objects.filter(status=status_filter)
        .select_related("deployment", "report", "requested_by")
        .order_by("-created_at")
    )

    paginator = Paginator(remediations, 25)
    page = paginator.get_page(request.GET.get("page"))

    return render(
        request,
        "infrastructure/drift/remediation_list.html",
        {
            "page_obj": page,
            "status_filter": status_filter,
            "status_options": DriftRemediationRequest.STATUS_CHOICES,
        },
    )


def _execute_remediation_async(request_pk: int) -> dict[str, Any]:
    """Deprecated shim for tasks queued before the move to tasks.execute_remediation_task."""
    from apps.infrastructure.tasks import execute_remediation_task  # noqa: PLC0415  # Deferred: avoids circular import

    return execute_remediation_task(request_pk)


@login_required
@require_deployment_management
@require_POST
def drift_remediation_approve(request: HttpRequest, pk: int) -> HttpResponse:
    """Approve a remediation request and queue execution asynchronously."""
    from apps.infrastructure.drift_remediation import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_drift_remediation_service,  # Circular: cross-app
    )

    user = cast("User", request.user)
    # ADR-0029: a remediation that reboots the server needs the restart itself
    # explicitly confirmed (a separate checkbox on the approval form).
    restart_approved = request.POST.get("restart_approved") in ("1", "true", "on", "yes")
    service = get_drift_remediation_service()
    result = service.approve_remediation(pk, user, restart_approved=restart_approved)

    if result.is_ok():
        messages.success(request, _("Remediation approved. Execution queued."))
    else:
        messages.error(request, str(result.unwrap_err()))

    return redirect("infrastructure:drift_remediation_list")


@login_required
@require_deployment_management
@require_POST
def drift_remediation_reject(request: HttpRequest, pk: int) -> HttpResponse:
    """Reject a remediation request."""
    from apps.infrastructure.drift_remediation import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_drift_remediation_service,  # Circular: cross-app
    )

    user = cast("User", request.user)
    reason = request.POST.get("reason", "")
    service = get_drift_remediation_service()
    result = service.reject_remediation(pk, user, reason)

    if result.is_ok():
        messages.success(request, _("Remediation rejected."))
    else:
        messages.error(request, str(result.unwrap_err()))

    return redirect("infrastructure:drift_remediation_list")


@login_required
@require_deployment_management
@require_POST
def drift_remediation_schedule(request: HttpRequest, pk: int) -> HttpResponse:
    """Schedule a remediation for a maintenance window."""
    from apps.infrastructure.drift_remediation import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_drift_remediation_service,  # Circular: cross-app
    )

    user = cast("User", request.user)
    scheduled_for_str = request.POST.get("scheduled_for", "")

    if not scheduled_for_str:
        messages.error(request, _("Scheduled time is required."))
        return redirect("infrastructure:drift_remediation_list")

    try:
        scheduled_for = parse_datetime(scheduled_for_str)
        if scheduled_for is None:
            raise ValueError("Could not parse datetime")
        if scheduled_for.tzinfo is None:
            scheduled_for = tz.make_aware(scheduled_for)
    except ValueError:
        messages.error(request, _("Invalid date format."))
        return redirect("infrastructure:drift_remediation_list")

    service = get_drift_remediation_service()
    result = service.schedule_remediation(pk, user, scheduled_for)

    if result.is_ok():
        messages.success(request, _("Remediation scheduled."))
    else:
        messages.error(request, str(result.unwrap_err()))

    return redirect("infrastructure:drift_remediation_list")


@login_required
@require_deployment_management
@require_POST
def drift_remediation_accept(request: HttpRequest, pk: int) -> HttpResponse:
    """Accept drift (update DB to match actual state)."""
    from apps.infrastructure.drift_remediation import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_drift_remediation_service,  # Circular: cross-app
    )

    user = cast("User", request.user)
    service = get_drift_remediation_service()
    result = service.accept_drift(pk, user)

    if result.is_ok():
        messages.success(request, _("Drift accepted. Database updated to match actual state."))
    else:
        messages.error(request, str(result.unwrap_err()))

    return redirect("infrastructure:drift_remediation_list")


@login_required
@require_deployment_management
@require_POST
def drift_report_dismiss(request: HttpRequest, pk: int) -> HttpResponse:
    """Dismiss a low/moderate drift report that has no remediation request."""
    from apps.infrastructure.drift_remediation import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_drift_remediation_service,  # Circular: cross-app
    )

    user = cast("User", request.user)
    service = get_drift_remediation_service()
    result = service.dismiss_report(pk, user)

    if result.is_ok():
        messages.success(request, _("Drift report dismissed."))
    else:
        messages.error(request, str(result.unwrap_err()))

    return redirect("infrastructure:drift_dashboard")


def _run_single_drift_scan(deployment_pk: int) -> dict[str, Any]:
    """Async task helper: scan a single deployment for drift."""
    from apps.infrastructure.drift_scanner import (  # noqa: PLC0415  # Deferred: avoids circular import
        get_drift_scanner_service,  # Circular: cross-app  # Deferred: avoids circular import
    )

    deployment = NodeDeployment.objects.get(pk=deployment_pk)
    scanner = get_drift_scanner_service()
    result = scanner.scan_deployment(deployment)
    if result.is_ok():
        return {"findings": len(result.unwrap())}
    return {"error": result.unwrap_err()}


@login_required
@require_deployment_management
@require_POST
def drift_scan_trigger(request: HttpRequest, deployment_pk: int) -> HttpResponse:
    """Manually trigger a drift scan for a deployment."""
    from django_q.tasks import (  # noqa: PLC0415  # Deferred: avoids circular import
        async_task,  # Deferred: django-q task  # Deferred: avoids circular import
    )

    deployment = get_object_or_404(NodeDeployment, pk=deployment_pk)

    # Queue async instead of blocking the request
    async_task(
        _run_single_drift_scan,
        deployment_pk,
        task_name=f"drift_scan_{deployment.hostname}",
    )
    messages.info(request, _("Drift scan queued. Results will appear shortly."))
    return redirect("infrastructure:drift_deployment_detail", deployment_pk=deployment_pk)
